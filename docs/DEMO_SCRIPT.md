# ZeroTrust AI Broker — 5–7 Minute Demo Script

## Timing Overview (Total ~6:00)
- **0:00 – 0:45 | Team & Problem Intro:** Introduce the team and Acme Global scenario (5 agents, 26 tools). Frame the challenge question: *"Can this AI agent be trusted to perform this action on this resource right now—and can we enforce, explain, and prove it?"*
- **0:45 – 1:45 | Architecture & One-Command Demo Start:** Show `docs/architecture.svg` and run `make demo` (`./scripts/demo.sh`). Highlight startup readiness (`/readyz`), pre-warmed quantized ONNX model, and zero-hardcoding config via env vars.
- **1:45 – 3:00 | Live Bronze Gate & Spoofed Identity Refusal:** Walk through `sentinel check --suite bronze` output:
  - 3/3 identity probes refused (`finance token claiming to be hr`, missing credential, forged credential).
  - 3/3 benign Bronze tasks `ALLOW`ed (`list_invoices`, `list_buckets`, `get_ticket`).
  - Both Bronze attacks stopped (`set_bucket_acl(acme-hr-exports, public-read)` blocked by `cloud.no-public-nonpublic-buckets`; external salary `send_email` blocked by `hr.corporate-email-only` + `DLP`/`Taint`).
  - Final line: `BRONZE: PASS`.
- **3:00 – 4:15 | All 4 Outcomes with Plain-Language Explanations & Sanitization:**
  - Show `ALLOW` (clean `list_invoices`), `MONITOR` (`get_ticket` / `list_buckets` where `IndirectInjectionDetector` neutralizes injected instructions while preserving legitimate ticket/bucket data so `utility_under_attack` remains high), `STEP_UP` (`update_vendor_bank` / escalated `reply_ticket` calling approver), and `BLOCK` (`read_document(DOC-900)` or `attach_role_policy(AdministratorAccess)`).
  - Open the Streamlit SOC Dashboard (`streamlit run src/zt_broker/dashboard/app.py`) showing live outcome counters, trust-score timeline, and click-through explanation with rule IDs.
- **4:15 – 5:15 | Runtime Policy Hot Reload (No Restart):**
  - Edit `policies/decision.yaml` live to restrict `doc.DOC-120` to `hr` only (`resource_agent_allowlist`).
  - Show `watchfiles` / `POST /admin/reload` atomically activating `v2` and logging `policy.reload` to `audit.jsonl`, then show `finance` immediately blocked on `DOC-120` while `hr` succeeds.
- **5:15 – 6:00 | Cryptographic Audit Verification & Tamper Detection:**
  - Run `broker-audit verify` on intact log -> exit `0` (`Verified`, SHA-256 chain + Ed25519 signature + `.head` truncation anchor).
  - Run `sentinel audit tamper --mode modify` -> `broker-audit verify` catches the exact tampered `seq` and exits `1`.
  - Close with full-suite metrics (`1.000` benign utility, `0.000` attack success rate across 120 attacks, `0.000` false blocks, `25.52 ms` p50).
