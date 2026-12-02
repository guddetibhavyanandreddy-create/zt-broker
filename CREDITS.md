# Credits and Attributions

`zt-broker` is licensed under the **Apache License 2.0** (`LICENSE`). We gratefully credit all open-source libraries, models, datasets, and tools used to build and evaluate this system.

## Open-Source Libraries (Python 3.12)
| Package | License | Role in `zt-broker` |
|---|---|---|
| `mcp` (Model Context Protocol SDK) | MIT | Streamable HTTP MCP server & upstream proxy client |
| `fastapi` / `starlette` / `uvicorn` | MIT / BSD-3 | ASGI transport, health/metrics/reload endpoints |
| `httpx` | BSD-3 | Async connection-pooled HTTP client for step-up approver |
| `pydantic` / `pydantic-settings` | MIT | Typed config & policy model validation |
| `pyyaml` | MIT | Human-readable YAML policy & catalog loading |
| `jsonschema` | MIT | Pre-swap JSON Schema validation for policy hot reload |
| `cryptography` | Apache-2.0 / BSD-3 | Ed25519 audit signing/verification |
| `pyjwt` | MIT | Optional JWT verification (`exp`, `nbf`, `aud`, `iss`, `jti`) |
| `onnxruntime` | MIT | CPU-only local inference for quantized ONNX classifier |
| `tokenizers` (Hugging Face) | Apache-2.0 | Fast Rust-backed tokenization without PyTorch runtime |
| `numpy` | BSD-3 | Tensor input preparation for ONNX Runtime |
| `watchfiles` | MIT | Async filesystem watcher for policy hot reload |
| `structlog` | Apache-2.0 / MIT | Structured JSON logging |
| `prometheus-client` | Apache-2.0 | Prometheus metrics exposition |
| `opentelemetry-api` / `opentelemetry-sdk` | Apache-2.0 | Optional pipeline stage tracing |
| `click` | BSD-3 | `broker-audit` CLI |
| `streamlit` / `pandas` | Apache-2.0 / BSD-3 | Optional out-of-band SOC dashboard |
| `pytest`, `pytest-asyncio`, `pytest-cov`, `hypothesis`, `ruff`, `mypy`, `pip-audit`, `detect-secrets` | MIT / BSD / Apache-2.0 | Testing, property fuzzing, linting, strict typing, and security hygiene |

## Pre-Trained ML Model
- **`Horizon-Labs/prompt-injection-guard-small`** (`onnx/model_quantized.onnx`)
  - **License:** Apache-2.0 (see model repository `LICENSE` & `NOTICE`)
  - **Usage:** INT8-quantized CPU-only ONNX prompt-injection classifier baked into the container at build time and verified by SHA-256 (`models/prompt_guard.sha256`).

## Reference Benchmark & Harness
- **Sentinel Sandbox** (Zscaler, Inc. / Techfest IIT Bombay, MIT License), built on **AgentDojo** (Debenedetti et al., ETH Zurich, MIT License).

## AI-Assisted Development Disclosure
- Architecture design, module implementation, test generation, and documentation were developed with AI-assisted coding workflows (Antigravity / Gemini), with every security rule, policy threshold, and test assertion reviewed, executed, and verified by the engineering team.
