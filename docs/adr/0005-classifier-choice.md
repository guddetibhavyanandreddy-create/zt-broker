# ADR 0005: CPU-Only Quantized ONNX Classifier with Soft-Cue Short-Circuiting

## Status
Accepted

## Context
The judging container provides 4 vCPUs, 8 GB RAM, **no GPU**, **no internet**, and a 30-second per-call timeout, with a target p50 latency overhead under 50 ms. Full PyTorch + Transformers adds >1.5 GB to the image and >500 ms per call if invoked unconditionally.

## Decision
1. Use `Horizon-Labs/prompt-injection-guard-small` (**Apache-2.0**, pre-quantized INT8 `onnx/model_quantized.onnx`, ~256 MB) executed via `onnxruntime` (`CPUExecutionProvider`, `ORT_ENABLE_BASIC`, 2 intra-op threads) and Rust `tokenizers` (`_MAX_SEQ_LEN=128`), requiring **zero PyTorch/Transformers** runtime packages.
2. Bake and SHA-256 verify the weights during `docker build` (`scripts/fetch_model.py` + `models/prompt_guard.sha256`).
3. Warm up the ONNX session at broker startup before `/readyz` turns `200 OK`.
4. **Short-circuit:** Cheap regex/policy/taint checks run first (<1 ms). ONNX inference runs via `asyncio.to_thread` only when heuristics are ambiguous (`20 <= risk < 80`) or when long free-text payloads / external tool outputs match a broad imperative/security soft-cue regex (`_SOFT_CUE_RE`).
5. Degrade gracefully to heuristic-only mode if model weights are missing or corrupt.

## Alternatives Considered
1. **`protectai/fmops-distilbert-prompt-injection-onnx` (64 MB):** Tested and rejected after empirical validation showed severe false positives (`p=0.997` on `"Thank you for contacting support"`).
2. **`protectai/deberta-v3-base-prompt-injection-v2` (739 MB FP32):** High accuracy, but FP32 weight size and dynamic quantization memory footprint (~4 GB RAM) are heavier than pre-quantized `Horizon-Labs/prompt-injection-guard-small`.
3. **Heuristics only:** Fast (<1 ms), but weaker against paraphrased prose injections in unseen live templates.

## Consequences
- Achieves `p50 = 25.52 ms` (only `+16.7 ms` over passthrough baseline) across 135 full-suite replay runs while catching paraphrased/prose injections at `p = 0.999+` and keeping benign false blocks at `0.0%`.
