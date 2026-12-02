# Security Policy

## Scope & Threat Model
`zt-broker` acts as an inline Zero Trust control point between autonomous AI agents and enterprise MCP tools. Our comprehensive threat model (mapped to OWASP Top 10 for LLM Apps 2025, OWASP Agentic AI Threats, and MITRE ATLAS) is maintained in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Security Controls Built into the Broker
- **Constant-time credential verification:** `hmac.compare_digest` against dynamically reloaded catalog credentials, bound strictly to `X-Sentinel-Agent`.
- **Fail-closed defaults:** Unverified identities, missing/unreachable step-up approvers, write-ahead audit failures on non-Public tools, and detector errors on write/egress/Confidential/Restricted tools all fail closed (`BLOCK`).
- **Secret-safe logging:** Credentials, bearer tokens, PEM keys, JWTs, and sensitive argument keys are redacted with deterministic SHA-256 forensic prefixes before writing to logs or `audit.jsonl`.
- **Container hardening:** Non-root UID `10001`, compatible with `--read-only` root filesystem, zero runtime network calls outside configured sandbox endpoints, and build-time SHA-256 verification of baked ONNX weights.

## Reporting a Vulnerability
Please report security issues responsibly by opening a private security advisory or contacting the maintainers directly before public disclosure. Do not submit real enterprise, customer, or personal data in bug reports.
