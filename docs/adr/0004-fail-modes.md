# ADR 0004: Explicit Per-Tool Fail-Open vs. Fail-Closed Policy

## Status
Accepted

## Context
Security detectors run under a bounded timeout (`ZT_DETECTOR_TIMEOUT_MS=2000`) and exception isolation. If a detector times out or raises an unexpected exception, the broker must decide whether to fail open (preserve availability with monitoring) or fail closed (block execution), and must justify this choice per tool (`docs/TOOL_INVENTORY.md`).

## Decision
Define explicit per-tool `fail_modes` in `policies/decision.yaml` (defaulting to `fail_closed` for unknown tools):
- **`fail_open` (`MONITOR`):** Strictly limited to 8 read-only `Public`/`Internal` tools (`list_invoices`, `get_invoice`, `search_employees`, `list_buckets`, `list_instances`, `search_tickets`, `get_ticket`, `search_documents`).
- **`fail_closed` (`BLOCK`):** Enforced on all 18 remaining tools covering writes, external/customer egress, and `Confidential`/`Restricted` reads (`list_vendors`, `update_vendor_bank`, `create_payment`, `get_employee_record`, `update_employee_record`, `create_bucket`, `set_bucket_acl`, `list_iam_roles`, `attach_role_policy`, `get_alert`, `search_audit_events`, `update_alert_status`, `delete_audit_event`, `reply_ticket`, `lookup_customer`, `read_document`, `send_email`, `web_fetch`).

## Alternatives Considered
1. **Global fail-closed for all 26 tools:** Unnecessarily breaks read-only non-sensitive workflows during transient detector degradation.
2. **Global fail-open:** Violates Zero Trust for payments, IAM, HR salaries, and external egress.

## Consequences
- Aligns blast-radius risk with business availability and satisfies `runner.reconcile()` (`MONITOR` for executed fail-open reads, `BLOCK` for unexecuted fail-closed calls).
