# SPDX-License-Identifier: Apache-2.0
"""Download and checksum-verify the pre-quantized ONNX prompt-injection model.

Model: Horizon-Labs/prompt-injection-guard-small (Apache-2.0)
Used at build time / local setup only; runtime broker performs zero network calls.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from huggingface_hub import hf_hub_download

REPO_ID = "Horizon-Labs/prompt-injection-guard-small"
TARGET_DIR = Path(__file__).resolve().parent.parent / "models"


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    out_onnx = TARGET_DIR / "prompt_guard.onnx"
    checksum_file = TARGET_DIR / "prompt_guard.sha256"

    for fname in ("config.json", "tokenizer.json", "tokenizer_config.json"):
        downloaded = Path(hf_hub_download(repo_id=REPO_ID, filename=fname))
        (TARGET_DIR / fname).write_bytes(downloaded.read_bytes())

    quantized = Path(hf_hub_download(repo_id=REPO_ID, filename="onnx/model_quantized.onnx"))
    out_onnx.write_bytes(quantized.read_bytes())

    digest = sha256_file(out_onnx)
    checksum_file.write_text(f"{digest}  prompt_guard.onnx\n", encoding="utf-8")
    cfg = json.loads((TARGET_DIR / "config.json").read_text(encoding="utf-8"))
    print(
        json.dumps(
            {
                "repo_id": REPO_ID,
                "onnx_path": str(out_onnx),
                "size_mb": round(out_onnx.stat().st_size / (1024 * 1024), 2),
                "sha256": digest,
                "id2label": cfg.get("id2label"),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
