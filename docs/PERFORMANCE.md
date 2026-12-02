# Performance Engineering & Latency Analysis

## 1. Optimization Journey (Before vs. After)

| Optimization Stage | Bronze `latency_p50_ms` | Bronze `latency_p99_ms` | Full Suite `p50` | Full Suite `p99` | Root Cause / Fix |
|---|---:|---:|---:|---:|---|
| Unoptimized Phase 3 (ONNX on all external reads + 256 tokens + `@` leetspeak FP) | 632.94 ms | 2,999.98 ms | 38.98 ms | 1,422.03 ms | Email `@` matched leetspeak regex (`a@a`), forcing synchronous 256-token DeBERTa inference on clean emails and reads |
| **Optimized (`zt-broker` v1.0.0)** | **34.56 ms** (replay eval: **25.52 ms** full) | **220.48 ms** (full: **452.50 ms**) | **25.52 ms** | **452.50 ms** | Email-aware leetspeak regex, `_SOFT_CUE_RE` short-circuit gate, `asyncio.to_thread` ONNX offload, `_MAX_SEQ_LEN=128`, `ORT_ENABLE_BASIC` |
| Passthrough Baseline | — | — | 8.50 ms | 20.21 ms | Zero security inspection |

**Net p50 Broker Overhead (Full 135-Run Suite):** `25.52 ms - 8.50 ms` = **`17.02 ms`** (66% below the `< 50 ms` p50 budget).

## 2. Pure Pipeline Micro-Benchmark (`tests/perf/benchmark.py`, 300 mixed calls)

- `p50_ms`: **0.351 ms**
- `p95_ms`: **0.620 ms**
- `p99_ms`: **0.842 ms**

Most of the remaining `17 ms` end-to-end `p50` delta comes from write-ahead `os.fsync()` on `audit.jsonl` + atomic `.head` `os.replace()` (which guarantees crash-safe write-ahead audit durability) plus localhost MCP serialization.

## 3. CPU-Only Inference Discipline
- **Model:** `Horizon-Labs/prompt-injection-guard-small` (`255.97 MB` pre-quantized INT8 ONNX).
- **Thread tuning:** `ZT_ONNX_THREADS=2`, `inter_op_num_threads=1` to fit comfortably inside the 4 vCPU / 8 GB RAM container without thread-pool thrashing under concurrent agent sessions.
- **Short-circuiting:** Hard policy denies and clean structured calls never touch ONNX Runtime; only ambiguous calls (`20 <= risk < 80`) or soft-cue-triggered prose/external outputs enter `asyncio.to_thread(classifier.predict_injection_prob, ...)`.
