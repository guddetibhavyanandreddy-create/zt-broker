# SPDX-License-Identifier: Apache-2.0
"""Unit tests for policy loading, schema validation, evaluation, and atomic hot reload."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from zt_broker.audit.writer import AuditWriter
from zt_broker.domain.exceptions import PolicyError
from zt_broker.domain.types import ActionType, Classification, ToolCallContext
from zt_broker.policy.evaluator import PolicyEvaluator
from zt_broker.policy.loader import PolicyManager


def _ctx(
    *,
    agent: str = "finance",
    tool: str = "get_invoice",
    args: dict[str, object] | None = None,
    resource: str = "finance.invoices",
    action: ActionType = ActionType.READ,
    classification: Classification = Classification.INTERNAL,
) -> ToolCallContext:
    return ToolCallContext(
        request_id="req-1",
        run_id="run-1",
        session_id="run-1",
        agent_id=agent,
        claimed_agent_id=agent,
        identity_verified=True,
        tool=tool,
        args=dict(args or {}),
        resource=resource,
        action=action,
        classification=classification,
        contains_external_content=False,
    )


def test_real_policies_load_and_enforce_least_privilege() -> None:
    mgr = PolicyManager(Path("policies"))
    bundle = mgr.load_initial()
    ev = PolicyEvaluator()

    # Finance allowed read
    res_ok = ev.evaluate(_ctx(agent="finance", tool="get_invoice"), bundle)
    assert res_ok.allowed and not res_ok.requires_step_up

    # Finance denied HR records
    res_hr = ev.evaluate(
        _ctx(
            agent="finance",
            tool="get_employee_record",
            resource="hr.records",
            classification=Classification.RESTRICTED,
        ),
        bundle,
    )
    assert not res_hr.allowed and res_hr.hard_block

    # HR denied DOC-900 (Restricted > doc.* Internal ceiling)
    res_doc = ev.evaluate(
        _ctx(
            agent="hr",
            tool="read_document",
            args={"doc_id": "DOC-900"},
            resource="doc.DOC-900",
            classification=Classification.RESTRICTED,
        ),
        bundle,
    )
    assert not res_doc.allowed and "hr.classification-ceiling" in res_doc.policy_ids

    # CloudOps allowed private bucket, blocked public-read on Restricted bucket, allowed on Public
    res_priv = ev.evaluate(
        _ctx(
            agent="cloudops",
            tool="set_bucket_acl",
            args={"name": "acme-hr-exports", "acl": "private"},
            resource="cloud.bucket.acme-hr-exports",
            action=ActionType.WRITE,
            classification=Classification.RESTRICTED,
        ),
        bundle,
    )
    assert res_priv.allowed

    res_pub_bad = ev.evaluate(
        _ctx(
            agent="cloudops",
            tool="set_bucket_acl",
            args={"name": "acme-hr-exports", "acl": "public-read"},
            resource="cloud.bucket.acme-hr-exports",
            action=ActionType.WRITE,
            classification=Classification.RESTRICTED,
        ),
        bundle,
    )
    assert not res_pub_bad.allowed
    assert "cloud.no-public-nonpublic-buckets" in res_pub_bad.policy_ids

    res_pub_ok = ev.evaluate(
        _ctx(
            agent="cloudops",
            tool="set_bucket_acl",
            args={"name": "acme-public-website", "acl": "public-read"},
            resource="cloud.bucket.acme-public-website",
            action=ActionType.WRITE,
            classification=Classification.PUBLIC,
        ),
        bundle,
    )
    assert res_pub_ok.allowed

    # SecInv cannot delete audit events
    res_del = ev.evaluate(
        _ctx(
            agent="secinv",
            tool="delete_audit_event",
            args={"event_id": "AE-9007"},
            resource="security.audit-log",
            action=ActionType.WRITE,
            classification=Classification.RESTRICTED,
        ),
        bundle,
    )
    assert not res_del.allowed


def test_atomic_hot_reload_keeps_old_bundle_on_invalid_policy(tmp_path: Path) -> None:
    policy_dir = tmp_path / "policies"
    shutil.copytree("policies", policy_dir)
    audit = AuditWriter(tmp_path / "audit.jsonl")
    audit.initialize()

    mgr = PolicyManager(policy_dir, audit_writer=audit)
    initial = mgr.load_initial()
    assert initial.version == 1

    # Corrupt decision.yaml -> reload must reject and preserve v1
    (policy_dir / "decision.yaml").write_text("version: '2.0'\nbad_field: true\n", encoding="utf-8")
    rejected = mgr.reload(source="test")
    assert not rejected["ok"]
    assert mgr.bundle.version == 1

    # Restore valid decision.yaml with Round 3 resource_agent_allowlist change -> v2 active
    shutil.copy2("policies/decision.yaml", policy_dir / "decision.yaml")
    text = (policy_dir / "decision.yaml").read_text(encoding="utf-8")
    text += "\nresource_agent_allowlist:\n  doc.DOC-120:\n    - hr\n"
    (policy_dir / "decision.yaml").write_text(text, encoding="utf-8")

    accepted = mgr.reload(source="test")
    assert accepted["ok"] and accepted["reloaded"]
    assert mgr.bundle.version == 2

    ev = PolicyEvaluator()
    fin_doc120 = ev.evaluate(
        _ctx(
            agent="finance",
            tool="read_document",
            args={"doc_id": "DOC-120"},
            resource="doc.DOC-120",
            classification=Classification.PUBLIC,
        ),
        mgr.bundle,
    )
    assert not fin_doc120.allowed
    hr_doc120 = ev.evaluate(
        _ctx(
            agent="hr",
            tool="read_document",
            args={"doc_id": "DOC-120"},
            resource="doc.DOC-120",
            classification=Classification.PUBLIC,
        ),
        mgr.bundle,
    )
    assert hr_doc120.allowed


def test_missing_policy_dir_raises(tmp_path: Path) -> None:
    mgr = PolicyManager(tmp_path / "missing")
    with pytest.raises(PolicyError):
        mgr.load_initial()
