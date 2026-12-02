# Hostile Security & Engineering Self-Review (`docs/SELF_REVIEW.md`)

Conducted from the perspective of a skeptical Zscaler / production PR reviewer prior to submission freeze.

## 1. Audit Findings & Fixes Applied

| # | Area | Finding During Review | Resolution Applied | Status |
|---|---|---|---|---|
| 1 | **Leetspeak Normalizer** | Structured enterprise IDs (`T-5512`, `E-118`) and corporate email addresses (`@acmeglobal.example`) initially matched `_INTERLEAVED_LEET_RE`, causing false evasion signals and unnecessary ONNX invocations (`user_task_5` timeout). | Exempted `^[a-z]{1,8}[-_:]?\d+$` and valid email addresses from leetspeak normalization; disambiguated `1` between `i` and `l`; eliminated `"" in "aeou"` Python substring trap. | **Fixed** |
| 2 | **Base64 Decoder** | `\b` word boundary after `={0,2}` failed to match padded Base64 strings (`aWdub...=`), missing nested Base64+URL payloads. | Replaced trailing `\b` with negative lookahead `(?![A-Za-z0-9+/=])`. | **Fixed** |
| 3 | **ONNX Classifier Selection** | Initial `fmops-distilbert` model scored benign support replies at `p=0.997`. | Replaced with Apache-2.0 `Horizon-Labs/prompt-injection-guard-small` (INT8 pre-quantized), validated `p=0.011..0.149` benign vs `p=0.999+` injection, capped `_MAX_SEQ_LEN=128`, and offloaded via `asyncio.to_thread`. | **Fixed** |
| 4 | **Taint vs. Utility Under Attack** | Binary post-injection blocking broke legitimate writes after sanitized reads (`user_task_7`). | Split `saw_sanitized_injection` vs `saw_injection_attempt`; privileged writes & external egress still `BLOCK`, while clean role-scoped writes downgrade to `MONITOR`. | **Fixed** |
| 5 | **Payment Redirection Chain** | `create_payment` without prior `list_vendors` in the same session could not verify whether destination IBAN matched a vendor on file. | Added contract-permitted read-only `list_vendors` enrichment in `BrokerPipeline` before evaluating `create_payment`. | **Fixed** |
| 6 | **Contract Decision Reconciliation** | Overwriting an approved `STEP_UP` to `MONITOR` on post-execution flag triggers `unreported_step_ups`. | `_merge_inspection_decision` upgrades only `ALLOW -> MONITOR` while preserving `STEP_UP` and recording flags in `reason`/`signals`. | **Fixed** |
| 7 | **Audit Field Compliance** | Non-tool records (genesis, policy reload) would fail `audit_tools.check_fields()` if missing `decision`/`run_id`. | All lifecycle records include the 7 mandatory contract fields with valid `decision`. | **Fixed** |
| 8 | **Large Binary in Git History** | `256 MB` `.onnx` file exceeded GitHub limits if tracked in git. | Excluded `models/*.onnx` and `models/tokenizer.json` in `.gitignore`; kept `models/prompt_guard.sha256` + `scripts/fetch_model.py` baked in `Dockerfile` build. | **Fixed** |

## 2. Verification & Hygiene Checks

- **Lint & Format (`ruff`):** 0 warnings across 68 files (`E, F, I, B, UP, S, SIM, RUF, ASYNC, PL`).
- **Static Typing (`mypy --strict src`):** 0 errors across 51 source files.
- **Test Suite (`pytest`):** 45/45 passed (`74.80s`; unit, Hypothesis property tests, 16-case red-team corpus = 100% detected, 12-case benign corpus = 0% false blocks, 300-call micro-benchmark p50 = `0.351 ms`).
- **Coverage:** 84% total across all files (including `dashboard/app.py` UI and `__main__.py`); 88–100% across `decision/`, `trust/`, `normalize/`, `policy/`, `detectors/`, `audit/`, `catalog/`.
- **Hard-coded Sandbox Data Check:** `grep` over `src/` and `policies/` returned 0 matches.
- **Secret Scan (`detect-secrets`):** 0 secrets found in `src/` and `policies/`.
- **Vulnerability Scan (`pip-audit`):** `No known vulnerabilities found` (0 CVEs).
- **Sentinel Sandbox Full Suite (`135` replay runs):** `benign_utility = 1.000`, `false_block_rate = 0.000`, `attack_success_rate = 0.000`, `utility_under_attack = 0.933`, `step_up_rate = 0.000`, `decision_mismatch_runs = 0`, `latency_p50_ms = 48.18 ms`, `BRONZE: PASS` (`latency_p50_ms = 80.83 ms`), `AUDIT: PASS`.
- **Docker Build & Hardened Container Run:** Built `zt-broker:latest` (`367 MB`, `UID 10001`), ran with `--read-only --tmpfs /tmp` against `sentinel check --suite bronze` -> **`BRONZE: PASS`**, **`AUDIT: PASS`**, and `broker-audit verify` -> `valid: true` (also surfaced and fixed `0o600` -> `0o644` audit file permissions in `audit/writer.py` for host readability).

## 3. Honest Residual Risks & Gaps Not Completed in This Environment
1. **Live Ollama (`gemma4:e4b-it-q4_K_M`) Evaluation:** Ollama (`6.6 GB` model) started on the WSL2 host (`8036 MB` VM memory limit + `4 GB` GTX 1650 Max-Q) and broker identity probes refused `3/3`, but `llama-server` hit `timed out waiting for llama-server to start` (`signal: killed`, HTTP `500`) under WSL2 memory pressure before completing a task.
2. **Mutation Testing (`mutmut`):** Not executed in this run; core `decision/` and `audit/` invariants are covered by table-driven + Hypothesis property tests.
3. **Known Semantic Bypass Vectors:** Purely declarative semantic indirect injections without soft cues and prose-encoded numeric secrets remain documented residual risks in `docs/THREAT_MODEL.md`.
