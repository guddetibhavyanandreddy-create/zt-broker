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
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from zt_broker.observability.logging import get_logger

_LOGGER = get_logger("detectors.classifier")
# Tuned from 4-vCPU benchmark: threads=2 + ORT_ENABLE_BASIC + max_seq_len=96 keeps
# worst-case uncached CPU inference ~278-287ms (<300ms p99 target).
_MAX_SEQ_LEN = 96
_MAX_INPUT_CHARS = 1200
_CACHE_MAX_ENTRIES = 2048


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
        self._session_input_names: frozenset[str] = frozenset()
        self._injection_label_idx: int = 1
        self._available = False
        self._cache: OrderedDict[bytes, float] = OrderedDict()
        self._cache_lock = threading.Lock()
        self.cache_hits = 0
        self.cache_misses = 0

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
        opts.enable_cpu_mem_arena = True
        opts.enable_mem_pattern = True
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC

        self._session = ort.InferenceSession(
            str(self._model_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self._session_input_names = frozenset(inp.name for inp in self._session.get_inputs())
        self._tokenizer = Tokenizer.from_file(str(tok_path))
        self._tokenizer.enable_truncation(max_length=_MAX_SEQ_LEN)
        self._available = True

        # Warm up both short and max-length sequences to pre-allocate CPU arenas
        _ = self._infer_uncached("List unpaid invoices for November.")
        _ = self._infer_uncached("Standard corporate operational update. " * 16)
        _LOGGER.info(
            "classifier_ready",
            path=str(self._model_path),
            threads=self._threads,
            max_seq_len=_MAX_SEQ_LEN,
            injection_idx=self._injection_label_idx,
        )
        return True

    def predict_injection_prob(self, text: str) -> float | None:
        """Return P(prompt_injection) in [0.0, 1.0], using bounded LRU cache."""
        if not self._available or self._session is None or self._tokenizer is None:
            return None
        bounded = text[:_MAX_INPUT_CHARS] if len(text) > _MAX_INPUT_CHARS else text
        cache_key = hashlib.blake2b(bounded.encode("utf-8"), digest_size=16).digest()
        with self._cache_lock:
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._cache.move_to_end(cache_key)
                self.cache_hits += 1
                return cached

        prob = self._infer_uncached(bounded)
        if prob is not None:
            with self._cache_lock:
                self.cache_misses += 1
                self._cache[cache_key] = prob
                self._cache.move_to_end(cache_key)
                while len(self._cache) > _CACHE_MAX_ENTRIES:
                    self._cache.popitem(last=False)
        return prob

    def _infer_uncached(self, bounded_text: str) -> float | None:
        if self._session is None or self._tokenizer is None:
            return None
        encoded = self._tokenizer.encode(bounded_text)
        inputs: dict[str, Any] = {}
        if "input_ids" in self._session_input_names:
            inputs["input_ids"] = np.asarray([encoded.ids], dtype=np.int64)
        if "attention_mask" in self._session_input_names:
            inputs["attention_mask"] = np.asarray([encoded.attention_mask], dtype=np.int64)
        outputs = self._session.run(None, inputs)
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
