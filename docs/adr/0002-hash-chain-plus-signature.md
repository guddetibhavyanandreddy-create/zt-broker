# ADR 0002: Hash-Chained + Ed25519-Signed Audit Trail with Anchored Head

## Status
Accepted

## Context
`docs/audit-contract.md` requires an append-only JSONL audit trail where `sentinel audit test` verifies detection of record modification, deletion, insertion, reordering, and reports truncation detection. Judges also test forged re-hashing (editing a record and recomputing SHA-256).

## Decision
Each record includes:
1. Monotonic `seq` (`0, 1, 2, ...`) and `prev_hash` (`0*64` at `seq=0` genesis).
2. `hash = SHA-256(canonical_json_without_hash_sig)` (`sort_keys=True`, compact separators).
3. `sig = Ed25519_sign(hash)` using an asymmetric keypair loaded from `ZT_AUDIT_SIGNING_KEY` (or generated at startup), paired with `key_id`.
4. An atomic `<audit_log>.head` sidecar updated via temp-file + `fsync` + `os.replace` containing `{seq, hash, sig, key_id, public_key_b64}` to detect tail truncation.
5. Secret/token redaction via `audit/redactor.py` retaining deterministic `sha256:<12-hex>` forensic hashes.

## Alternatives Considered
1. **Plain SHA-256 chain only:** Vulnerable to forged re-hashing if an attacker edits an early record and recomputes subsequent hashes.
2. **HMAC-SHA256:** Detects forged re-hashing only by holders of the shared secret; Ed25519 allows distributing the public key safely to external SIEM verifiers (`ZT_AUDIT_PUBLIC_KEY`) without exposing signing capability.

## Consequences
- Detects all 5 `sentinel audit test` tamper modes (modify, delete, insert, reorder, truncate) plus forged re-hashing when a trusted public key is supplied.
- Every record (including `audit.genesis` and `policy.reload`) carries all 7 contract-required fields (`seq, ts, run_id, agent, tool, decision, reason`) so `audit_tools.check_fields()` always passes.
- Residual risk: If an adversary compromises the host *and* overwrites both `audit.jsonl` and `.head` using a separate key when the verifier trusts an embedded `.head` public key without pinning `ZT_AUDIT_PUBLIC_KEY`, external anchoring (e.g., S3 Object Lock / WORM syslog / pinned public key) is required.
