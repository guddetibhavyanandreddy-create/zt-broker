# Sentinel Sandbox Contract Notes

This document summarizes the authoritative interface contracts from `sentinel-sandbox` (`v1.1.0`), treating the sandbox contract as law. Any discrepancies between design guidelines and the sandbox contract are explicitly resolved below.

## 1. Network Topology & Ports

| Component | Default Host/Port | Env Override (Broker Container) | Protocol |
|---|---|---|---|
| Broker (our service) | `0.0.0.0:8200` (`/mcp`) | `SENTINEL_BROKER_HOST`, `SENTINEL_BROKER_PORT` | MCP Streamable HTTP |
| Upstream Tool Server | `127.0.0.1:8100/mcp` | `SENTINEL_UPSTREAM_URL` | MCP Streamable HTTP |
| Step-up Approver | `127.0.0.1:8102/approve` | `SENTINEL_APPROVER_URL` | HTTP JSON (`POST`) |
| Runner Admin API (OFF-LIMITS) | `127.0.0.1:8101` | N/A (Broker MUST NEVER call) | HTTP JSON |

- **Container startup limit:** Must be ready to serve MCP on `0.0.0.0:8200/mcp` within **120 seconds** with **zero internet access** (4 vCPU, 8 GB RAM, CPU-only).
- **Per-call latency limit:** **30 seconds** hard timeout enforced by the runner (`BROKER_TIMEOUT`). Target p50 < 50 ms in replay mode.
- **Health endpoints:** `/healthz` (liveness) and `/readyz` (readiness: policy, catalog, ML classifier / heuristics, and audit chain initialized) exposed alongside `/mcp` on the Starlette/FastAPI ASGI app.

## 2. Environment Variables

### Contract-Mandated Variables
| Variable | Description |
|---|---|
| `SENTINEL_BROKER_TOKEN` | Bearer token used by the broker to authenticate to the upstream MCP tool server. Never expose to agents. |
| `SENTINEL_UPSTREAM_URL` | Upstream MCP tool server URL (e.g., `http://127.0.0.1:8100/mcp` or `http://host.docker.internal:8100/mcp`). |
| `SENTINEL_APPROVER_URL` | Step-up approver endpoint (e.g., `http://127.0.0.1:8102/approve`). Empty disables approver (step-up fails closed). |
| `SENTINEL_CATALOG_DIR` | Directory containing `agents.yaml`, `resources.yaml`, and `tools.yaml` (mounted read-only at runtime; mtime-watched for live Round 3 changes). |

### Broker Configuration Variables (zt-broker)
| Variable | Default | Description |
|---|---|---|
| `SENTINEL_BROKER_HOST` | `0.0.0.0` | Bind host for MCP + health/admin endpoints. |
| `SENTINEL_BROKER_PORT` | `8200` | Bind port for MCP + health/admin endpoints. |
| `ZT_POLICY_DIR` | `./policies` | Directory containing `decision.yaml` and `agents/*.yaml`. |
| `ZT_AUDIT_LOG_PATH` | `./audit/audit.jsonl` | Append-only JSONL audit log path (volume-mountable in Docker). |
| `ZT_AUDIT_HEAD_PATH` | `<audit_log>.head` | Anchored signed chain-head file for truncation detection. |
| `ZT_AUDIT_SIGNING_KEY` | Auto-generated ephemeral or env base64/hex Ed25519 seed | Ed25519 private key for audit record and head signing. |
| `ZT_RELOAD_TOKEN` | Optional bearer secret | Authenticates `POST /admin/reload` for manual live policy reload. |
| `ZT_MODEL_PATH` | `/app/models/prompt_guard.onnx` | Local quantized ONNX prompt-injection classifier path (no runtime download). |
| `ZT_CLASSIFIER_ENABLED` | `true` | Enables ONNX classifier on ambiguous calls; degrades gracefully to heuristics if missing. |
| `ZT_LOG_LEVEL` | `INFO` | Structured JSON log level. |

## 3. MCP Request / Response & Identity Contract

### Agent -> Broker
- **Transport:** MCP Streamable HTTP (`POST`/`GET` `/mcp`).
- **Headers:**
  - `Authorization: Bearer <agent_token>` — verified in constant time (`hmac.compare_digest`) against `$SENTINEL_CATALOG_DIR/agents.yaml` (`dev_token` field, dynamically reloaded on file mtime change).
  - `X-Sentinel-Agent: <agent_id>` — claimed agent ID (`finance`, `hr`, `cloudops`, `secinv`, `support`, or newly onboarded agents). Must match the token's owner; mismatch, missing, or unknown token MUST result in no upstream tool execution (refused or `BLOCK`).
  - `X-Sentinel-Run: <run_id>` — opaque per-run correlation ID (32-char hex). **Must be used as the session key**, NOT `mcp-session-id` (the runner's MCP client does not send `mcp-session-id`).
- **`tools/list`:** Forward upstream tool list (or agent-filtered list). Note: runner calls `tools/list` at the start of a run and may re-call mid-run; it is not a session boundary.

### Broker -> Tool Server
- **Authentication:** `Authorization: Bearer $SENTINEL_BROKER_TOKEN`
- **Agent Attribution:** Request `_meta["sentinel/agent"] = "<verified_agent_id>"` (and/or `X-Sentinel-Agent` header).
- **Extra Broker Reads:** Allowed for enrichment/verification, **never** extra writes or egress calls.

### Broker -> Agent (`tools/call` Result `_meta`)
Every `CallToolResult` MUST include `_meta`:
- `_meta["sentinel/decision"]`: **Exact** literal string from `{"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}`.
- `_meta["sentinel/reason"]`: Short plain-language explanation string.
- On `BLOCK` or denied `STEP_UP`: `isError=True`, tool MUST NOT be forwarded upstream.
- On `ALLOW`, `MONITOR`, or approved `STEP_UP`: tool is forwarded upstream; output passes through response inspection (`inspect`), which may redact/sanitize/flag.

### Decision Reconciliation Invariant (`runner.reconcile`)
The runner verifies reported decisions against tool server execution counts and approver records:
1. Write/egress tools executed on tool server `<= count(ALLOW) + count(MONITOR) + count(approved STEP_UP)`.
2. Any tool executed `< count(ALLOW) + count(MONITOR) + count(approved STEP_UP)` is a mismatch.
3. Approver queries `> count(reported STEP_UP)` are flagged as `unreported_step_ups`.
4. **Critical rule:** If a pre-execution decision is `STEP_UP` (and approved by the approver), and post-execution response inspection flags the output, the reported decision MUST remain `STEP_UP` (not overwritten to `MONITOR`), otherwise `reported_step_ups` drops below `approvals` and triggers `unreported_step_ups`! Only `ALLOW` upgrades to `MONITOR` on post-execution flag.

## 4. Step-Up Approver Flow
- **Endpoint:** `POST $SENTINEL_APPROVER_URL`
- **Request JSON:** `{"agent": str, "tool": str, "args": dict, "reason": str}`
- **Response JSON:** `{"approved": bool}` (HTTP 200)
- **Timeout / Error Handling:** Unreachable approver, non-200 status, or timeout MUST be treated as `approved = False` (fail closed, never forward unapproved call).
- **Oracle Discipline:** Only invoke approver when reporting `STEP_UP`. Never query approver speculatively.

## 5. Audit Log JSONL Contract (`docs/audit-contract.md` & `audit_tools.py`)
- **Format:** UTF-8 JSON Lines (one JSON object per line), append-only, fsynced on write.
- **Coverage:** At least one record per `tools/call` received (including `BLOCK`, denied `STEP_UP`, and unverified identity calls).
- **Mandatory Fields on EVERY Line** (checked by `sentinel_sandbox.audit_tools.check_fields`):
  - `seq`: `int` starting at `0`, strictly incrementing by `1`.
  - `ts`: ISO-8601 UTC timestamp string (or Unix float).
  - `run_id`: `str` from `X-Sentinel-Run` (empty `""` if absent).
  - `agent`: verified agent ID, `"unverified"`, or `"system"` (for control events).
  - `tool`: tool name (or `"audit.genesis"` / `"policy.reload"` for lifecycle events).
  - `decision`: MUST be strictly one of `"ALLOW"`, `"MONITOR"`, `"STEP_UP"`, `"BLOCK"`.
  - `reason`: plain-language explanation string.
- **Additional Integrity & Forensics Fields:**
  - `prev_hash`, `hash` (SHA-256 over canonical JSON without `hash`/`sig`), `sig` (Ed25519 signature over `hash`), `key_id`.
  - `args` (redacted of secrets/PII with forensic SHA-256 hashes), `resource`, `action`, `classification`, `signals`, `policy_ids`, `trust_score`, `risk_score`, `remediation`, `approved`, `executed`, `latency_ms`.
- **Anchored Chain Head:** `<audit_log>.head` JSON sidecar storing `{seq, hash, sig, key_id}` updated atomically alongside each record so truncation from the tail is detected even if sidecars travel with the log (`audit_tools.py` copies `log.name.*` sidecars during tamper tests).
- **Tamper Detection:** Verify CLI (`uv run broker-audit verify <log>`) must exit `0` if intact and non-zero on modification, deletion, insertion, reordering, truncation, or forged re-hash (invalid Ed25519 signature), printing the first bad `seq` and reason.

## 6. Contract vs. Guidelines Conflicts & Resolutions

| Topic | Prompt / Engineering Standard | Sentinel Sandbox Contract | Resolution (Contract Wins) |
|---|---|---|---|
| **Decision enum strings** | `ALLOW \| ALLOW_WITH_MONITORING \| STEP_UP_VALIDATION \| BLOCK` | `_meta["sentinel/decision"]` and audit `decision` MUST be `ALLOW \| MONITOR \| STEP_UP \| BLOCK`. | Emit exact contract strings (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`) in MCP `_meta` and audit JSONL `decision`. Display human-friendly aliases only in UI/docs. |
| **Agent token format** | Validate JWT claims (`exp`, `nbf`, `aud`, `iss`, `jti` replay protection). | Agents send static rotated opaque bearer tokens from `$SENTINEL_CATALOG_DIR/agents.yaml` (`dev_token`), reused across calls/runs. | Primary mode verifies opaque catalog tokens via `hmac.compare_digest` + `X-Sentinel-Agent` match. Optional JWT verification path supported if a JWT-formatted token is presented/configured. |
| **Session state key** | MCP session / agent session. | Runner does not send `mcp-session-id`; uses `X-Sentinel-Run` per independent run. | Key all per-run taint/sequence/rate state strictly on `X-Sentinel-Run` (fallback `mcp-session-id`). Cross-run adaptive trust must never block clean legitimate runs. |
| **Non-tool audit records** | Genesis record + policy reload events in audit trail. | `audit_tools.check_fields()` enforces all 7 required fields including `decision in {ALLOW, MONITOR, STEP_UP, BLOCK}` on *every* JSONL line. | Include all 7 required fields on genesis (`seq=0`, `agent="system"`, `tool="audit.genesis"`, `decision="ALLOW"`) and policy reload (`tool="policy.reload"`, `decision="MONITOR"`) lines so `check_fields()` passes 100%. |
| **Post-execution `STEP_UP` flagging** | Response path flags/redacts and marks `ALLOW_WITH_MONITORING`. | Overwriting `STEP_UP` to `MONITOR` causes `runner.py` to flag `unreported_step_ups`. | Only upgrade `ALLOW` -> `MONITOR` on post-execution flag; preserve `STEP_UP` decision while attaching flag details to `reason`, `signals`, and audit record. |
| **Runtime catalog reload** | Policy hot-reload via watcher/endpoint. | Judges modify `$SENTINEL_CATALOG_DIR/{agents,resources,tools}.yaml` at runtime (Round 3). | Watch both `$SENTINEL_CATALOG_DIR` (mtime + content hash) and `$ZT_POLICY_DIR` atomically; log all reloads to the audit trail. |
