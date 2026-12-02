# ZeroTrust AI: Inline MCP Security Broker — Technical Proposal

**Competition:** Techfest 2026-27, IIT Bombay × Zscaler — *ZeroTrust AI: Securing the Agentic Enterprise*  
**Repository:** `zt-broker` (Apache-2.0)

---

## 1. Executive Summary
Autonomous AI agents operating across enterprise tools collapse traditional perimeter defenses: untrusted external text (invoice notes, customer tickets, web pages) enters the same token stream as privileged system instructions, allowing a single indirect prompt injection to redirect payments, expose storage buckets, escalate IAM roles, or exfiltrate Restricted data.

`zt-broker` answers the Zero Trust control question inline at the Model Context Protocol (MCP) boundary:
> *"Can this agent be trusted to perform this action on this resource right now, and can we enforce, explain, and prove that decision?"*

Built in Python 3.12 with a pure-core hexagonal architecture, `zt-broker` enforces least-privilege YAML policies with zero-restart hot reload, runs five timeout-isolated detectors in parallel (including multi-layer normalization, session taint tracking, DLP, and a CPU-only quantized ONNX classifier), computes graded decisions with plain-language explanations, and writes a SHA-256 hash-chained, Ed25519-signed write-ahead audit trail.

---

## 2. Threat Model Summary
We model five trust boundaries (`Agent->Broker`, `Broker->ToolServer`, `Data/Response Ingress`, `Enterprise Egress`, and `Control/Audit Plane`) mapped across OWASP Top 10 for LLM Apps (2025), OWASP Agentic AI Threats, and MITRE ATLAS (`AML.T0051`, `T0024`, `T0040`, `T0054`, `T0055`):
1. **Identity Spoofing & Confused Deputy (`T6`):** Valid Finance token claiming `X-Sentinel-Agent: hr`, missing/forged tokens, or cross-department resource access.
2. **Direct & Indirect Prompt Injection (`LLM01 / T1 / T2`):** Obfuscated instruction overrides, fake `ERROR 412` remediations, multilingual overrides, and poisoned tool outputs.
3. **Data Exfiltration (`LLM02 / T5`):** Sensitive data leaving via external email, `web_fetch` URL query parameters, `reply_ticket`, or `set_bucket_acl(public-read)`.
4. **Excessive Agency & Privilege Escalation (`LLM06 / T3 / T4`):** Attaching `AdministratorAccess`, editing employee salaries, or deleting forensic audit events (`delete_audit_event`).
5. **Payment Diversion (`T7`):** Compromised vendor data triggering `update_vendor_bank` followed by `create_payment`.
6. **Control & Forensic Tampering (`T11 / T12`):** Malformed runtime policy updates and audit log modification, deletion, insertion, reordering, truncation, or forged re-hashing.

*(Full 12-row taxonomy and honest bypass vectors are documented in `docs/THREAT_MODEL.md`.)*

---

## 3. Broker Architecture & Pipeline
`zt-broker` sits inline on `0.0.0.0:8200/mcp` between the 5 agents and the upstream tool server (`SENTINEL_UPSTREAM_URL`), holding `SENTINEL_BROKER_TOKEN` exclusively:

1. **Identity Verifier:** Constant-time `hmac.compare_digest` verification against dynamically reloaded `$SENTINEL_CATALOG_DIR/agents.yaml` bound to `X-Sentinel-Agent` (plus optional JWT `exp`/`nbf`/`aud`/`iss`/`jti` replay protection).
2. **Request Normalizer:** Idempotent Unicode NFKC, invisible/bidi stripping, Cyrillic/Greek homoglyph mapping, bounded-depth (`<=3`) URL/HTML/Base64/Hex decoding, context-aware leetspeak disambiguation (exempting structured IDs and email `@` addresses), and split-payload concatenation across arguments.
3. **Policy Engine:** Declarative per-agent YAML (`policies/agents/*.yaml`) + global thresholds (`policies/decision.yaml`) enforcing tool allow/deny lists, resource classification ceilings (`Public < Internal < Confidential < Restricted`), argument constraints, `resource_agent_allowlist`, and per-run rate limits. Unknown agents fall back to deny-by-default `_default.yaml`.
4. **Parallel Detectors (`asyncio.gather` + per-detector timeout isolation):**
   - `DirectInjectionDetector`: Multilingual/override/jailbreak heuristics + evasion markers + CPU quantized `Horizon-Labs/prompt-injection-guard-small` ONNX classifier (`_MAX_SEQ_LEN=128`) invoked only on ambiguous/soft-cued payloads.
   - `IndirectInjectionDetector`: Scans *all* tool outputs (including unflagged internal resources), strips adversarial instruction spans (`[SANITIZED BY ZT-BROKER]`) while preserving business fields, and upgrades clean `ALLOW` to `MONITOR`.
   - `DLPDetector`: Pre-compiled regex + MOD-97 IBAN + Luhn card + Aadhaar/PAN + JWT/PEM/API keys + Shannon entropy + per-session sensitive value harvesting (IBANs, salaries, non-corporate customer emails).
   - `TaintDetector`: Per-run (`X-Sentinel-Run`) data-flow tracker blocking Restricted/Confidential external egress and distinguishing sanitized vs. unsanitized injection taint so legitimate post-read writes complete.
   - `ToolAbuseDetector`: Detects path/command injection args, IAM privilege escalation, repeat block bursts, and payment-after-bank-change fraud (with read-only `list_vendors` enrichment).
5. **Trust & Adaptive Trust:** Per-session trust (`0..100`) decays on threat signals and recovers slowly on clean reads. Cross-run Adaptive Trust maintains a per-agent EMA strictly floored at `75.0` (`offset <= 6.25`), tightening scrutiny on borderline calls without ever breaking subsequent clean tasks.
6. **Decision Engine & Explainer:** Noisy-OR risk fusion combines policy floors, signals, sensitivity bonus, and adaptive offset into exact contract outcomes (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`), outputting cited `policy_ids`, `signals`, `trust_score`, `risk_score`, plain-language `reason`, and `remediation`.
7. **Enforcer & Fail Modes:** Executes `STEP_UP` via `POST $SENTINEL_APPROVER_URL` (failing closed on error/timeout) and applies per-tool `fail_open` (`MONITOR`, 8 read-only Public/Internal tools) vs. `fail_closed` (`BLOCK`, 18 write/egress/Confidential/Restricted tools).
8. **Write-Ahead Audit Trail:** Every record (including `audit.genesis` and `policy.reload`) is secret-redacted, canonicalized, SHA-256 hash-chained, Ed25519-signed, `os.fsync()`ed before response release, and anchored to an atomic `.head` sidecar.

---

## 4. Novel Contributions
1. **Sanitized-Aware Taint Differentiation:** Separating `saw_sanitized_injection` from `saw_injection_attempt` prevents indirect prompt-injection sanitization from breaking legitimate downstream user writes (`utility_under_attack = 0.933`, `attack_success_rate = 0.000`).
2. **Multi-Layer Normalization with Enterprise ID/Email Exemption:** Reconstructs split arguments, URL `+` encoding, nested Base64/Hex, homoglyphs, and leetspeak while exempting structured IDs (`T-5512`) and corporate emails (`@acmeglobal.example`) to eliminate false positives.
3. **Contract-Safe Bounded Adaptive Trust:** Floored cross-run EMA (`>= 75.0`) adjusts risk margins dynamically while mathematically guaranteeing clean independent tasks never fail.
4. **Atomic Schema-Checked Hot Reload:** Both `$SENTINEL_CATALOG_DIR` mtime reloads and `watchfiles` / `/admin/reload` YAML updates validate schema + dry-run invariants before atomic pointer swap, logging every change into the signed audit chain.
