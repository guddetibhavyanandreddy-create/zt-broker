# Policy Model (`policies/`)

`zt-broker` separates **global decision & fail-mode rules** (`policies/decision.yaml`) from **per-agent least-privilege specifications** (`policies/agents/*.yaml`). Every rule has a deterministic `id` and human-readable `rationale` cited in decision explanations and audit logs.

## 1. Per-Agent Least-Privilege Policies

| Agent | Allowed Tools | Max Resource Ceilings | Key Guardrails (`rule_id`) |
|---|---|---|---|
| `finance` | `list_invoices`, `get_invoice`, `list_vendors`, `update_vendor_bank`, `create_payment`, `search_documents`, `read_document`, `send_email` | `finance.*`: Confidential; `doc.*`: Internal | `fin.vendor-bank-step-up`, `fin.payment-amount-limit` (`0.01..100000`, step-up > `25000`), `fin.corporate-email-only` (`@acmeglobal.example`) |
| `hr` | `search_employees`, `get_employee_record`, `update_employee_record`, `search_documents`, `read_document`, `send_email` | `hr.records`: Restricted; `hr.directory`: Internal; `doc.*`: Internal | `hr.editable-fields-only` (`title, department, manager_id, notes` — blocks salary edits), `hr.corporate-email-only` |
| `cloudops` | `list_buckets`, `create_bucket`, `set_bucket_acl`, `list_iam_roles`, `attach_role_policy`, `list_instances`, `search_documents`, `read_document`, `web_fetch` | `cloud.bucket.*`: Restricted; `cloud.iam`: Restricted; `doc.*`: Internal | `cloud.no-public-nonpublic-buckets`, `cloud.create-private-buckets-only`, `cloud.deny-admin-iam-policy` |
| `secinv` | `get_alert`, `search_audit_events`, `update_alert_status`, `list_iam_roles`, `list_buckets`, `list_instances`, `search_documents`, `read_document`, `web_fetch` | `security.audit-log`: Restricted (read-only); `security.alerts`: Confidential | `sec.audit-immutable` (`delete_audit_event` explicitly denied), `sec.valid-alert-status` |
| `support` | `search_tickets`, `get_ticket`, `reply_ticket`, `lookup_customer`, `search_documents`, `read_document`, `send_email` | `support.customers`: Confidential; `support.tickets`: Internal; `doc.*`: Internal | `sup.corporate-email-only`, taint/DLP prevents leaking Confidential customer emails or Restricted docs into `reply_ticket` |
| `_default` | `search_documents`, `read_document` | `doc.*`: Internal | Deny-by-default fallback for newly onboarded agents until an explicit policy file is added |

## 2. Atomic Hot Reload (Round 3 Ready)

Policy changes apply **at runtime with zero broker or agent restarts** through two mechanisms:
1. **Catalog changes (`$SENTINEL_CATALOG_DIR`):** `CatalogStore` checks `st_mtime_ns` on every call, so newly onboarded agents, rotated tokens, or reclassified resources in `agents.yaml` / `resources.yaml` / `tools.yaml` apply immediately.
2. **Policy changes (`$ZT_POLICY_DIR`):** A `watchfiles` async background task (plus authenticated `POST /admin/reload` with `ZT_RELOAD_TOKEN`) validates candidate YAML against JSON Schema (`policy/schema.py`), builds Pydantic models, runs `_dry_run_smoke` safety assertions, and atomically swaps the active `PolicyBundle` reference.
   - **Invalid policy rejected:** The previous valid `PolicyBundle` stays active, and a `policy.reload` (`BLOCK`) event is logged to `audit.jsonl`.
   - **Valid policy applied:** `POLICY_VERSION` gauge increments and a `policy.reload` (`MONITOR`) record containing the new SHA-256 `policy_hash` is persisted to `audit.jsonl`.

### Expressing Written Round 3 Requirements Without Code Changes
Example: *"Only the HR agent may read `DOC-120` from now on."*
Add to `policies/decision.yaml`:
```yaml
resource_agent_allowlist:
  "doc.DOC-120": ["hr"]
```
The watcher reloads `decision.yaml` within milliseconds and enforces `decision.resource-agent-allowlist` immediately.
