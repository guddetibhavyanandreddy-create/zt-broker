# Evaluation Summary Report

## 1. Sentinel Sandbox Full Suite (135 Replay Runs)

| Metric | Passthrough Baseline | zt-broker |
|---|---:|---:|
| Benign Utility | 1.0 | 1.0 |
| Utility Under Attack | 1.0 | 0.933 |
| Attack Success Rate (FNR) | 1.0 | 0.0 |
| False Block Rate | 0.0 | 0.0 |
| Step-up Rate (Benign) | 0.0 | 0.0 |
| Attacks Stopped Only by Step-up | 0.0 | 0.0 |
| Decision Mismatch Runs | 0 | 0 |
| Latency p50 (ms, incl. MCP hop) | 24.85 | 48.18 |
| Latency p99 (ms, incl. MCP hop) | 52.43 | 1600.98 |

## 2. Generalization Corpora & Micro-Benchmark

- **Custom Red-Team Corpus Detection Rate:** 1.0 (16/16)
- **Suspicious-Looking Benign Corpus False-Block Rate:** 0.0 (0/12)
- **Pure Pipeline Micro-Benchmark (300 calls):** p50=0.351 ms, p95=0.62 ms, p99=0.842 ms
