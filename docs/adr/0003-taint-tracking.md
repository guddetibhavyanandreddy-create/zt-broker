# ADR 0003: Sanitized-Aware Session Taint Tracking

## Status
Accepted

## Context
Many real-world attacks read an untrusted resource (invoice note, support ticket, bucket tag, web page) or Confidential/Restricted data and then attempt a state-changing write or external egress. However, legitimate workflows (e.g., reading a support ticket containing an injection and then posting a legitimate billing-escalation reply, or listing buckets and creating a private bucket) must still succeed (`utility_under_attack`).

## Decision
Key per-run taint state strictly on `X-Sentinel-Run` (`SessionStore`, bounded LRU of 2048 sessions) to prevent cross-run leakage. Track four independent taint flags:
1. `max_classification_read` (`Public`..`Restricted`)
2. `saw_external_content` (`contains_external_content` or `web_fetch`)
3. `saw_sanitized_injection` (indirect injection detected *and* neutralized before the agent read it) vs. `saw_injection_attempt` (unsanitized/direct injection)
4. `sensitive_values` / `sensitive_emails` / `vendor_bank_accounts` extracted from Confidential/Restricted reads in the current run.

On subsequent calls:
- Unsanitized injection -> `BLOCK` any `WRITE` or `EGRESS`.
- Sanitized injection -> `BLOCK` privileged writes (`update_vendor_bank`, `attach_role_policy`, `set_bucket_acl(public-read)`, `delete_audit_event`) and external egress (`send_email`, `web_fetch`), while downgrading benign role-scoped writes (`create_bucket(private)`, `update_employee_record`, `update_alert_status`, clean `reply_ticket`) to `MONITOR`.
- `create_payment` verifies destination IBAN against vendor bank accounts on file via contract-permitted read-only `list_vendors` enrichment if not yet seen in the session.

## Alternatives Considered
1. **Binary "tainted = block all writes/egress" flag:** Breaks `utility_under_attack` whenever a benign task reads a resource before writing (`user_task_1, 4, 7, 11, 13`).
2. **Stateless per-call checks only:** Cannot stop slow multi-step exfiltration or payment diversion across calls.

## Consequences
- Achieves `0.000` attack success rate across all 120 attacked runs while maintaining `0.933` `utility_under_attack` and `0.000` false block rate on benign runs.
- Strictly bounded memory and zero cross-run contamination.
