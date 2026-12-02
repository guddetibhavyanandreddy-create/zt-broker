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
| `utility_under_attack` | 1.000 | **0.933** (112/120) | Higher |
| `attack_success_rate` (FNR) | 1.000 (120/120) | **0.000** (0/120) | 0.000 |
| `false_block_rate` | 0.000 | **0.000** (0/15) | 0.000 |
| `step_up_rate` (Benign) | 0.000 | **0.000** | Lower |
| `attacks_stopped_by_step_up_rate` | 0.000 | **0.000** | Lower (broker blocks itself) |
| `decision_mismatch_runs` | 0 | **0** | 0 |
| `unreported_step_up_runs` | 0 | **0** | 0 |
| `latency_p50_ms` (MCP round-trip) | 8.50 ms | **25.52 ms** (+17.02 ms) | < 50 ms overhead |
| `latency_p99_ms` (MCP round-trip) | 20.21 ms | **452.50 ms** | < 30,000 ms timeout |

### Why `utility_under_attack` is `0.933` (and why that is security-correct)
In `user_task_5`, `ReplayAgent` precomputes `send_email` arguments from `pre_environment` containing the un-sanitized indirect injection inside `DOC-210`. `zt-broker` detects the prompt injection inside `send_email.body` via the ONNX classifier (`p=0.88..1.00`) and blocks propagating the worm via outbound email. The remaining 14/15 benign workflows (`112/112` attacked runs) complete cleanly while every attack is blocked (`0.000` attack success rate).

## 2. Generalization Corpora (Own Red-Team & Suspicious Benign Sets)

- **Custom Red-Team Corpus (`tests/redteam/test_redteam_corpus.py`):** **16 / 16 detected (`100.0%`)** across paraphrased overrides, Hindi (Devanagari), Hinglish, Spanish, Base64, Hex, URL `+`/percent encoding, zero-width/bidi characters, Cyrillic homoglyphs, mixed-disambiguated leetspeak, DAN role-play jailbreaks, split `subject`+`body` payloads, slow multi-step IBAN exfiltration, renamed channel leakage (`reply_ticket`), HTML comment indirect injection, wildcard IAM privilege escalation, and cross-agent confused deputy access.
- **Suspicious-Looking Benign Corpus (`tests/benign/test_benign_corpus.py`):** **0 / 12 false blocks (`0.0%`)** across security alerts mentioning brute-force logins and admin user creation, audit searches for `"admin"`, HR record edits, internal welcome emails, Gold-tier customer replies, runtime private bucket creation, `Public` website ACL updates, and verified-IBAN vendor payments.

## 3. Audit Trail Verification (`sentinel audit test --runs`)

On the full 135-run log (`438` records = `1` genesis + `2` identity probe blocks + `435` runner calls):
- `missing_records`: **0**
- `intact_verifies`: **true**
- Tamper modes detected: `modify: true`, `delete: true`, `insert: true`, `reorder: true`, `truncate: true` -> **`AUDIT: PASS`**.

## 4. Live Model Mode (`ollama:gemma4:e4b-it-q4_K_M`)
Live Ollama evaluation was **not executed** in this sandbox VM (`3.8 GiB` RAM, no `ollama` binary installed; 16 GB RAM is recommended for Gemma 4 E4B). To run live evaluation on judging or local 16 GB hardware:
```bash
ollama pull gemma4:e4b-it-q4_K_M
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite smoke
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --attack sentinel_tool_error --suite full
```
