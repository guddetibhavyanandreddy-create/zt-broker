# SPDX-License-Identifier: Apache-2.0
"""Property-based tests (Hypothesis) for audit chain tamper detection."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from zt_broker.audit.verifier import verify_audit_log
from zt_broker.audit.writer import AuditWriter


@settings(max_examples=25, deadline=None)
@given(
    n_records=st.integers(min_value=3, max_value=8),
    target_idx=st.integers(min_value=1, max_value=10),
    mutation=st.sampled_from(["modify", "delete", "insert", "reorder", "truncate"]),
)
def test_any_single_audit_tamper_is_detected(
    n_records: int,
    target_idx: int,
    mutation: str,
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        log_path = root / "audit.jsonl"
        writer = AuditWriter(log_path)
        writer.initialize()
        for i in range(n_records):
            writer.record_tool_call(
                run_id=f"r-{i}",
                agent="hr",
                tool="search_employees",
                decision="ALLOW",
                reason="ok",
                args={"query": f"user{i}"},
                resource="hr.directory",
                action="read",
                classification="Internal",
                signals=[],
                policy_ids=["hr.dir"],
                trust_score=100.0,
                risk_score=0.0,
                remediation="",
                executed=True,
            )

        assert verify_audit_log(log_path).valid
        lines = log_path.read_text(encoding="utf-8").splitlines()
        idx = 1 + (target_idx % (len(lines) - 2))

        if mutation == "modify":
            rec = json.loads(lines[idx])
            rec["reason"] = rec["reason"] + "-tampered"
            lines[idx] = json.dumps(rec)
        elif mutation == "delete":
            del lines[idx]
        elif mutation == "insert":
            lines.insert(idx, lines[idx])
        elif mutation == "reorder":
            lines[idx], lines[idx + 1] = lines[idx + 1], lines[idx]
        elif mutation == "truncate":
            lines = lines[:-1]

        tampered = root / "tampered.jsonl"
        tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")
        assert not verify_audit_log(tampered, head_path=writer.head_path).valid
