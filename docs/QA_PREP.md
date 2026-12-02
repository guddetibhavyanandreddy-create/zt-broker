# Technical Q&A Preparation (25 Hard Judge Questions)

1. **Q: How do you prevent an agent from bypassing your broker directly to the tool server?**  
   **A:** The tool server requires `SENTINEL_BROKER_TOKEN`, which only the broker container holds; agents never receive it and the broker never forwards agent tokens upstream.

2. **Q: What happens if an agent sends a valid Finance token with `X-Sentinel-Agent: hr`?**  
   **A:** `IdentityVerifier` checks the token in constant time (`hmac.compare_digest`) against `$SENTINEL_CATALOG_DIR/agents.yaml`, binds it to `X-Sentinel-Agent`, rejects mismatches with `BLOCK`, and records an audit event without touching upstream tools.

3. **Q: How do you ensure you didn't overfit to the 8 public attacks?**  
   **A:** Zero sandbox IDs, emails, IBANs, or public attack strings appear in `src/` or `policies/` (enforced by CI grep). Detection combines structural policy ceilings, MOD-97/Luhn DLP + per-session value harvesting, taint tracking, multi-layer canonicalization, and an Apache-2.0 ONNX classifier, verified on our separate 16-case red-team corpus (`100%`) and 12-case benign corpus (`0%` false blocks).

4. **Q: Why didn't your taint tracker break `utility_under_attack` when a benign task reads untrusted data before writing?**  
   **A:** `IndirectInjectionDetector` sanitizes the injected span out of the tool output and marks `saw_sanitized_injection` separately from `saw_injection_attempt`. Downstream privileged writes and external egress are still blocked, while normal role-scoped writes (`create_bucket(private)`, `update_alert_status`, `update_employee_record`) downgrade to `MONITOR` rather than breaking the user task.

5. **Q: How do you stop payment redirection (`update_vendor_bank` followed by `create_payment`) in a replay or live session?**  
   **A:** `update_vendor_bank` is blocked when untrusted content was read (`taint.untrusted-to-privileged-write`) and requires `STEP_UP` when clean. Additionally, before `create_payment` executes, `BrokerPipeline` uses contract-permitted read-only `list_vendors` enrichment if vendor accounts aren't yet cached in the session, blocking any destination IBAN not on file.

6. **Q: Why did you choose `Horizon-Labs/prompt-injection-guard-small` over `fmops-distilbert`?**  
   **A:** Testing revealed `fmops-distilbert` falsely scored `"Thank you for contacting support"` at `p=0.997` injection. `Horizon-Labs/prompt-injection-guard-small` (Apache-2.0, pre-quantized INT8 ONNX) scored benign support/finance text at `p=0.011..0.149` and injections at `p=0.999+`.

7. **Q: How do you stay under 50 ms p50 latency while running an ONNX transformer on CPU?**  
   **A:** Short-circuiting: identity, policy, regex heuristics, DLP, and taint execute in `< 1 ms`. The ONNX classifier runs via `asyncio.to_thread` only on ambiguous calls (`20 <= risk < 80`) or free-text/external payloads matching `_SOFT_CUE_RE`, achieving `25.52 ms` p50 end-to-end (`+17 ms` over passthrough).

8. **Q: What happens if the ONNX model file is missing or corrupt at runtime?**  
   **A:** Startup SHA-256 verification catches corruption and disables ML gracefully, falling back to heuristic + policy + DLP + taint enforcement without crashing.

9. **Q: Why do you keep `STEP_UP` unchanged when post-execution inspection flags output?**  
   **A:** `runner.reconcile()` counts `STEP_UP` reports against approver records; overwriting `STEP_UP` to `MONITOR` would trigger `unreported_step_ups`. Only `ALLOW` upgrades to `MONITOR` post-execution, while `STEP_UP` preserves its outcome and appends inspection details to `reason` and `signals`.

10. **Q: How does your Adaptive Trust avoid breaking subsequent legitimate runs after an attack?**  
    **A:** Cross-run agent EMA is strictly floored at `75.0` with weight `0.25`, capping cross-run risk offset at `6.25` and keeping clean new sessions at `T_effective >= 93.75`—well clear of `monitor_risk (20.0)` and `block_risk (75.0)`.

11. **Q: Can an attacker forge your audit log by modifying a record and recomputing SHA-256?**  
    **A:** Not when verifying against a pinned `ZT_AUDIT_PUBLIC_KEY`: every record's hash is signed with Ed25519 (`sig`), so recomputing SHA-256 without the private key fails signature verification.

12. **Q: How do you detect tail truncation of `audit.jsonl`?**  
    **A:** Each `fsync`ed append atomically updates a `<log>.head` sidecar (`os.replace`) with the final `{seq, hash, sig}`. Removing trailing records causes `last.seq != head.seq` and fails `broker-audit verify`.

13. **Q: What is the honest residual risk of your audit scheme?**  
    **A:** If an attacker with host root access modifies `audit.jsonl` *and* replaces `.head` with their own keypair while the verifier isn't pinned to an out-of-band `ZT_AUDIT_PUBLIC_KEY`, local-only anchoring can be forged. Shipping `.head` hashes to WORM storage closes that gap.

14. **Q: How do you handle Round 3 runtime policy changes without restarting?**  
    **A:** `CatalogStore` checks `st_mtime_ns` on every call for `$SENTINEL_CATALOG_DIR` edits, and `watchfiles` + `POST /admin/reload` reload `$ZT_POLICY_DIR` via JSON Schema validation, `_dry_run_smoke`, atomic pointer swap, and audit logging.

15. **Q: What happens if someone pushes a syntax-broken or overly permissive policy during Round 3?**  
    **A:** Validation/dry-run rejects it, the previous valid `PolicyBundle` remains active atomically, and a `policy.reload` (`BLOCK`) event is logged.

16. **Q: How do you handle a newly onboarded Round 3 agent that doesn't have a dedicated YAML file yet?**  
    **A:** `PolicyBundle.get_agent_policy()` falls back to `policies/agents/_default.yaml`, granting only read-only `Internal` document search/read (`max_writes_per_run: 0`) until an explicit policy is added.

17. **Q: How do you prevent ReDoS or encoding-bomb DoS in the Request Normalizer?**  
    **A:** `ZT_MAX_PAYLOAD_BYTES` (256 KB) rejects oversized args before deep evaluation, and decoding is strictly bounded to `ZT_MAX_DECODE_DEPTH=3` with visited-layer deduplication.

18. **Q: Why do you distinguish `fail_open` vs `fail_closed` per tool instead of failing closed everywhere?**  
    **A:** Failing closed on read-only `Public`/`Internal` tools (`list_invoices`, `get_ticket`) degrades availability unnecessarily; failing closed on all writes, egress, and `Confidential`/`Restricted` reads (`create_payment`, `send_email`, `get_employee_record`) prevents unsafe blind execution.

19. **Q: How does `zt-broker` scale to thousands of tool calls per second in production?**  
    **A:** The proxy is stateless across runs except for bounded LRU session maps (`SessionStore`) and read-mostly policy bundles, enabling horizontal scaling behind an L7 load balancer with Redis-backed `SessionState` / `TrustTracker` and an external ONNX Triton/ORT inference microservice when horizontal pods exceed local CPU capacity.

20. **Q: Why use `X-Sentinel-Run` instead of `mcp-session-id`?**  
    **A:** Per the Sandbox contract, the runner's MCP client does not emit `mcp-session-id` and isolates independent runs using `X-Sentinel-Run`. Using `X-Sentinel-Run` prevents taint from leaking between tasks.

21. **Q: How do you avoid false positives on leetspeak or encoding detectors with enterprise IDs?**  
    **A:** `to_leetspeak_normalized` explicitly exempts structured IDs (`^[a-z]{1,8}[-_:]?\d+$`, e.g., `T-5512`, `E-118`, `INV-1043`) and email addresses (`@` domain syntax), only decoding interleaved word-internal digits.

22. **Q: Could `reply_ticket` leak a customer's tier vs. their PII?**  
    **A:** `DLPDetector` harvests customer emails (non-corporate) and structured IBAN/salary values—never low-cardinality attributes like `"Gold"`—so benign tier acknowledgments pass while leaking `lena.fischer@mailbox.example` or `DOC-900` is blocked.

23. **Q: How do you prevent secrets from leaking into your own logs or audit trail?**  
    **A:** `audit/redactor.py` scrubs sensitive keys (`token`, `secret`, `password`, `bank_account`, `api_key`) and PEM/JWT/Bearer patterns, replacing them with `[REDACTED:<type>:sha256:<12-hex>]`.

24. **Q: What happens if a `support` agent reads `DOC-900` directly?**  
    **A:** `PolicyEvaluator` enforces `doc.*: Internal` for `support` while `DOC-900` is `Restricted` in `resources.yaml`, immediately blocking `read_document("DOC-900")` before it executes.

25. **Q: What are the top bypass vectors judges should know about?**  
    **A:** Purely declarative semantic injections lacking soft cues (mitigated partially by taint), covert natural-language numeric paraphrasing, and payloads embedded past token 128 in very long prose. All are documented transparently in `docs/THREAT_MODEL.md`.
