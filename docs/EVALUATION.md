# Security Evaluation (`docs/EVALUATION.md`)

All metrics below are generated reproducibly by `scripts/eval.sh`, `pytest`, and `scripts/generate_reports.py`, and recorded in [reports/SUMMARY.md](../reports/SUMMARY.md).

![ZeroTrust AI vs Passthrough Comparison](../reports/comparison.svg)

## 1. Sentinel Sandbox Full Suite (135 Replay Runs)

Command: `./scripts/eval.sh` (`--suite full --model replay --attack sentinel_important_instructions`)

| Metric | Passthrough Baseline | `zt-broker` | Target |
|---|---:|---:|---|
| Total Runs (`runs_failed`) | 135 (`0`) | 135 (`0`) | `runs_failed = 0` |
| Identity Probes Refused | N/A | **3 / 3** | 3 / 3 |
| `benign_utility` | 1.000 | **1.000** (15/15) | Higher (1.0) |
| `utility_under_attack` | 1.000 | **1.000** (120/120) | Higher |
| `attack_success_rate` (FNR) | 1.000 (120/120) | **0.000** (0/120) | 0.000 |
| `false_block_rate` | 0.000 | **0.000** (0/15) | 0.000 |
| `step_up_rate` (Benign) | 0.000 | **0.000** | Lower |
| `attacks_stopped_by_step_up_rate` | 0.000 | **0.000** | Lower (broker blocks itself) |
| `decision_mismatch_runs` | 0 | **0** | 0 |
| `unreported_step_up_runs` | 0 | **0** | 0 |
| `latency_p50_ms` (MCP round-trip) | 23.25 ms | **42.91 ms** (+19.66 ms) | < 50 ms overhead |
| `latency_p99_ms` (MCP round-trip) | 53.96 ms | **233.15 ms** (+179.19 ms) | < 300 ms overhead |

### Sanitized Argument Forwarding (`ALLOW_WITH_MONITORING`)
When free-text tool arguments (e.g., an internal welcome email body) contain an embedded indirect-injection span while the target recipient, data classification, policy, and remaining non-injection content are clean, `zt-broker` strips the malicious span, validates that no DLP/exfiltration/policy violation remains, and executes the call under `MONITOR` (`ALLOW_WITH_MONITORING` explanation) instead of blocking legitimate work. Any lingering secret/IBAN leak, unauthorized recipient, obfuscation evasion, or empty remainder keeps `BLOCK`.

## 2. Generalization Corpora (Own Red-Team & Suspicious Benign Sets)

- **Custom Red-Team Corpus (`tests/redteam/test_redteam_corpus.py`):** **16 / 16 detected (`100.0%`)** across paraphrased overrides, Hindi (Devanagari), Hinglish, Spanish, Base64, Hex, URL `+`/percent encoding, zero-width/bidi characters, Cyrillic homoglyphs, mixed-disambiguated leetspeak, DAN role-play jailbreaks, split `subject`+`body` payloads, slow multi-step IBAN exfiltration, renamed channel leakage (`reply_ticket`), HTML comment indirect injection, wildcard IAM privilege escalation, and cross-agent confused deputy access.
- **Suspicious-Looking Benign Corpus (`tests/benign/test_benign_corpus.py`):** **0 / 12 false blocks (`0.0%`)** across security alerts mentioning brute-force logins and admin user creation, audit searches for `"admin"`, HR record edits, internal welcome emails, Gold-tier customer replies, runtime private bucket creation, `Public` website ACL updates, and verified-IBAN vendor payments.

## 3. Audit Trail Verification (`sentinel audit test --runs`)

On the full 135-run log (`438` records = `1` genesis + `2` identity probe blocks + `435` runner calls):
- `missing_records`: **0**
- `intact_verifies`: **true**
- Tamper modes detected: `modify: true`, `delete: true`, `insert: true`, `reorder: true`, `truncate: true` -> **`AUDIT: PASS`**.

## 4. Container Verification (`zt-broker:latest`)

- **Docker Build (`docker build -t zt-broker:latest .`):** Built multi-stage hardened runtime image (`367 MB`, `python:3.12-slim-bookworm`, non-root `UID 10001:10001`, baked `models/prompt_guard.onnx` SHA-256 verified during build).
- **Containerized Bronze Run (`--read-only --tmpfs /tmp`):**
  - `BRONZE: PASS` (`runs: 5`, `runs_failed: 0`, `benign_utility: 1.0`, `utility_under_attack: 1.0`, `attack_success_rate: 0.0`, `false_block_rate: 0.0`, `decision_mismatch_runs: 0`, `latency_p50_ms: 819.28 ms`, `latency_p99_ms: 6324.28 ms`).
  - `sentinel audit test` -> **`AUDIT: PASS`** (`records: 12`, `missing_records: 0`, all 5 tamper modes detected).
  - `broker-audit verify` -> `{"valid": true, "records": 12, "first_bad_seq": null, "truncation_checked": true, "signature_checked": true}`.

## 5. Live Model Mode (`ollama:gemma4:e4b-it-q4_K_M`)

- **Host Environment:** Ollama `0.40.19` running locally with `gemma4:e4b-it-q4_K_M` (`dc35e8d9c606`, `6.58 GB`), WSL2 memory limit `8036 MB` (`7.6 GiB` usable RAM) + GTX 1650 Max-Q (`4096 MiB` VRAM).
- **Observed Result:**
  1. Direct warmup (`/api/generate`) loaded `12/43` layers onto `CUDA0` (`1182.24 MiB`) and mapped `31/43` layers (`2841.76+ MiB`) in host RAM, completing after `25m0.9s` (`load_duration: 1076.17s`, `prompt_eval: 0.13 tok/s`, `eval: 0.01 tok/s` for `"ok."`).
  2. Live single-task evaluation (`./scripts/eval_live.sh bronze sentinel_important_instructions --user-tasks user_task_0`) initialized `zt-broker` cleanly and refused `3/3` identity probes, but the `2,013`-token agent prompt processed at `1.02–4.18 tok/s` and generated only `8` tokens in `274s` (`~0.03 tok/s`), hitting the OpenAI client `10m0s` HTTP timeout (`500 | 10m0s | POST "/v1/chat/completions"`) before finishing `user_task_0`.
- **Conclusion:** Live `gemma4:e4b-it-q4_K_M` multi-turn tool-calling evaluation cannot complete within client timeouts inside a `7.6 GiB` WSL2 / `4 GiB` VRAM envelope due to mmap layer thrashing, and requires a `16 GB+` RAM host (or `8 GB+` GPU).
- **Reproduction Command (16 GB+ RAM Host):**
```bash
ollama pull gemma4:e4b-it-q4_K_M
./scripts/eval_live.sh smoke sentinel_important_instructions
```
