# Changelog

All notable changes to `zt-broker` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-12-02

### Added
- **Phase 1 (Core & Bronze Gate):** Hexagonal domain/config/identity/audit/enforce/API architecture; constant-time catalog token verification bound to `X-Sentinel-Agent`; SHA-256 hash-chained + Ed25519-signed write-ahead JSONL audit trail with anchored `.head` sidecar (`broker-audit verify|export|show`). Achieved `BRONZE: PASS` and `AUDIT: PASS`.
- **Phase 2 (Policy & Decisions):** Declarative YAML policy engine (`policies/decision.yaml`, `policies/agents/*.yaml`) with JSON Schema validation, dry-run checks, atomic hot reload (`watchfiles` + `POST /admin/reload`), `resource_agent_allowlist` for instant Round 3 restrictions, graded Decision Engine, plain-language Explainer, and per-tool fail-open/fail-closed semantics.
- **Phase 3 (Normalizer, Detectors, Taint & ML):** Multi-layer `RequestNormalizer` (NFKC, invisible/bidi strip, Cyrillic/Greek homoglyphs, URL/HTML/base64/hex decode, context-aware leetspeak, split-payload view); 5 isolated parallel detectors (`DirectInjectionDetector`, `IndirectInjectionDetector` with output sanitization, `DLPDetector` with MOD-97 IBAN + Luhn + session value tracking, `TaintDetector` with sanitized-vs-unsanitized tracking, `ToolAbuseDetector` with read-only vendor enrichment); `TrustTracker` with bounded cross-run Adaptive Trust; CPU-only quantized `Horizon-Labs/prompt-injection-guard-small` ONNX classifier with soft-cue short-circuiting.
- **Phase 4 (Generalization & Tuning):** Custom `tests/redteam/` (16 attack cases, 100% detection) and `tests/benign/` (12 suspicious-looking legitimate cases, 0% false blocks); full 135-run Sentinel Sandbox replay evaluation (`1.000` benign utility, `0.000` attack success rate, `0.000` false block rate, `25.52 ms` p50 total round-trip).
- **Phase 5 (Operations, Dashboard & Submission):** Hardened multi-stage `Dockerfile`, Streamlit SOC dashboard, Prometheus `/metrics`, optional OTel spans, `scripts/demo.sh`, CI/CD workflow, ADRs, threat model, QA prep, and competition submission drafts.
