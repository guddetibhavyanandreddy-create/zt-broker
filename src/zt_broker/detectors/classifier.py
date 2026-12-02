# SPDX-License-Identifier: Apache-2.0
"""Local quantized ONNX prompt-injection classifier with startup warm-up.

Uses `protectai/fmops-distilbert-prompt-injection-onnx` (Apache-2.0) exported
and INT8-quantized at build time. Runs CPU-only with zero network calls and
degrades gracefully to heuristic-only mode if model weights are unavailable.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from zt_broker.observability.logging import get_logger

_LOGGER = get_logger("detectors.classifier")
_MAX_SEQ_LEN = 128


class OnnxPromptClassifier:
    """Cached CPU ONNX Runtime session for prompt-injection probability scoring."""

    def __init__(
        self,
        model_path: Path,
        *,
        enabled: bool = True,
        intra_op_threads: int = 2,
    ) -> None:
        self._model_path = model_path
        self._enabled = enabled
        self._threads = intra_op_threads
        self._session: ort.InferenceSession | None = None
        self._tokenizer: Tokenizer | None = None
        self._injection_label_idx: int = 1
        self._available = False

    @property
    def available(self) -> bool:
        """Return True if ONNX session and tokenizer are loaded and warmed up."""
        return self._available

    def load_and_warmup(self) -> bool:
        """Load ONNX model, verify optional checksum, and run warm-up inference."""
        if not self._enabled or not self._model_path.exists():
            _LOGGER.info(
                "classifier_disabled_or_missing",
                enabled=self._enabled,
                path=str(self._model_path),
            )
            return False

        model_dir = self._model_path.parent
        tok_path = model_dir / "tokenizer.json"
        if not tok_path.exists():
            _LOGGER.warning("classifier_tokenizer_missing", path=str(tok_path))
            return False

        checksum_path = model_dir / "prompt_guard.sha256"
        if checksum_path.exists() and not _verify_checksum(self._model_path, checksum_path):
            _LOGGER.error("classifier_checksum_mismatch", path=str(self._model_path))
            return False

        cfg_path = model_dir / "config.json"
        if cfg_path.exists():
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            id2label = cfg.get("id2label", {})
            for idx_str, label in id2label.items():
                if "inject" in str(label).lower() or "unsafe" in str(label).lower():
                    self._injection_label_idx = int(idx_str)

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = self._threads
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC

        self._session = ort.InferenceSession(
            str(self._model_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self._tokenizer = Tokenizer.from_file(str(tok_path))
        self._tokenizer.enable_truncation(max_length=_MAX_SEQ_LEN)
        self._available = True

        # Warm-up inference to avoid cold-start latency spike on first call
        _ = self.predict_injection_prob("List unpaid invoices for November.")
        _LOGGER.info(
            "classifier_ready",
            path=str(self._model_path),
            threads=self._threads,
            injection_idx=self._injection_label_idx,
        )
        return True

    def predict_injection_prob(self, text: str) -> float | None:
        """Return P(prompt_injection) in [0.0, 1.0], or None if unavailable."""
        if not self._available or self._session is None or self._tokenizer is None:
            return None
        encoded = self._tokenizer.encode(text)
        input_ids = np.asarray([encoded.ids], dtype=np.int64)
        attention_mask = np.asarray([encoded.attention_mask], dtype=np.int64)
        inputs: dict[str, Any] = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        session_input_names = {inp.name for inp in self._session.get_inputs()}
        filtered_inputs = {k: v for k, v in inputs.items() if k in session_input_names}
        outputs = self._session.run(None, filtered_inputs)
        logits = outputs[0][0]
        probs = _softmax([float(x) for x in logits])
        if self._injection_label_idx < len(probs):
            return probs[self._injection_label_idx]
        return None


def _softmax(logits: list[float]) -> list[float]:
    max_val = max(logits)
    exps = [math.exp(x - max_val) for x in logits]
    total = sum(exps)
    return [e / total for e in exps]


def _verify_checksum(model_path: Path, checksum_path: Path) -> bool:
    expected = checksum_path.read_text(encoding="utf-8").strip().split()[0].lower()
    h = hashlib.sha256()
    with model_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower() == expected
