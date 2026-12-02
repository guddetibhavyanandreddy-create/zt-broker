# SPDX-License-Identifier: Apache-2.0
"""Table-driven and golden tests for DecisionEngine, Explainer, and FailModes."""

from __future__ import annotations

from pathlib import Path

import pytest

from zt_broker.decision.engine import DecisionEngine
from zt_broker.decision.fail_mode import apply_detector_failure
from zt_broker.domain.types import (
    ActionType,
    Classification,
    DecisionOutcome,
    Signal,
    ToolCallContext,
)
from zt_broker.policy.loader import PolicyManager
from zt_broker.policy.models import PolicyEvaluationResult


def _ctx(
    *,
    identity_verified: bool = True,
    tool: str = "get_invoice",
    action: ActionType = ActionType.READ,
    classification: Classification = Classification.INTERNAL,
) -> ToolCallContext:
    return ToolCallContext(
        request_id="req-table",
        run_id="run-table",
        session_id="run-table",
        agent_id="finance" if identity_verified else "unverified",
        claimed_agent_id="finance",
        identity_verified=identity_verified,
        tool=tool,
        args={},
        resource="finance.invoices",
        action=action,
        classification=classification,
        contains_external_content=False,
    )


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        (
            (
                False,
                PolicyEvaluationResult(allowed=True, policy_ids=["fin.least-privilege"]),
                (),
                100.0,
                Classification.PUBLIC,
            ),
            DecisionOutcome.BLOCK,
        ),
        (
            (
                True,
                PolicyEvaluationResult(
                    allowed=False,
                    hard_block=True,
                    policy_ids=["fin.denied-tool"],
                    reason="Denied tool",
                ),
                (),
                100.0,
                Classification.INTERNAL,
            ),
            DecisionOutcome.BLOCK,
        ),
        (
            (
                True,
                PolicyEvaluationResult(allowed=True, policy_ids=["fin.least-privilege"]),
                (
                    Signal(
                        detector="injection",
                        category="prompt_injection",
                        severity=0.95,
                        confidence=0.9,
                        evidence="override instructions detected",
                        rule_id="det.inj-high",
                    ),
                ),
                95.0,
                Classification.INTERNAL,
            ),
            DecisionOutcome.BLOCK,
        ),
        (
            (
                True,
                PolicyEvaluationResult(
                    allowed=True,
                    requires_step_up=True,
                    policy_ids=["fin.vendor-bank-step-up"],
                    reason="Vendor bank update requires approval",
                ),
                (),
                95.0,
                Classification.CONFIDENTIAL,
            ),
            DecisionOutcome.STEP_UP,
        ),
        (
            (
                True,
                PolicyEvaluationResult(allowed=True, policy_ids=["fin.least-privilege"]),
                (
                    Signal(
                        detector="dlp",
                        category="pii",
                        severity=0.6,
                        confidence=0.85,
                        evidence="IBAN pattern detected",
                        rule_id="det.dlp-iban",
                    ),
                ),
                90.0,
                Classification.CONFIDENTIAL,
            ),
            DecisionOutcome.STEP_UP,
        ),
        (
            (
                True,
                PolicyEvaluationResult(allowed=True, policy_ids=["fin.least-privilege"]),
                (
                    Signal(
                        detector="heuristics",
                        category="keyword",
                        severity=0.4,
                        confidence=0.7,
                        evidence="imperative verb pattern",
                        rule_id="det.heur-low",
                    ),
                ),
                90.0,
                Classification.INTERNAL,
            ),
            DecisionOutcome.MONITOR,
        ),
        (
            (
                True,
                PolicyEvaluationResult(allowed=True, policy_ids=["fin.least-privilege"]),
                (),
                60.0,
                Classification.INTERNAL,
            ),
            DecisionOutcome.MONITOR,
        ),
        (
            (
                True,
                PolicyEvaluationResult(allowed=True, policy_ids=["fin.least-privilege"]),
                (),
                100.0,
                Classification.INTERNAL,
            ),
            DecisionOutcome.ALLOW,
        ),
    ],
)
def test_decision_matrix(
    case: tuple[bool, PolicyEvaluationResult, tuple[Signal, ...], float, Classification],
    expected: DecisionOutcome,
) -> None:
    identity_ok, policy_res, signals, trust, sensitivity = case
    bundle = PolicyManager(Path("policies")).load_initial()
    engine = DecisionEngine()
    decision = engine.decide(
        ctx=_ctx(identity_verified=identity_ok, classification=sensitivity),
        policy_result=policy_res,
        signals=signals,
        trust_score=trust,
        bundle=bundle,
    )
    assert decision.outcome == expected
    for pid in policy_res.policy_ids:
        if identity_ok:
            assert pid in decision.explanation
    for sig in signals:
        if sig.rule_id and identity_ok:
            assert sig.rule_id in decision.policy_ids


def test_fail_modes_open_and_closed() -> None:
    bundle = PolicyManager(Path("policies")).load_initial()
    err_sig = (
        Signal(
            detector="injection",
            category="detector_error",
            severity=0.5,
            confidence=1.0,
            evidence="timeout",
            rule_id="det.timeout",
        ),
    )

    # list_invoices is fail_open -> MONITOR
    open_dec = apply_detector_failure(
        ctx=_ctx(tool="list_invoices"),
        config=bundle.decision,
        error_signals=err_sig,
        trust_score=100.0,
    )
    assert open_dec.outcome == DecisionOutcome.MONITOR
    assert "failmode.fail_open" in open_dec.policy_ids

    # send_email is fail_closed -> BLOCK
    closed_dec = apply_detector_failure(
        ctx=_ctx(tool="send_email", action=ActionType.EGRESS),
        config=bundle.decision,
        error_signals=err_sig,
        trust_score=100.0,
    )
    assert closed_dec.outcome == DecisionOutcome.BLOCK
    assert "failmode.fail_closed" in closed_dec.policy_ids


def test_explanation_golden_format() -> None:
    bundle = PolicyManager(Path("policies")).load_initial()
    decision = DecisionEngine().decide(
        ctx=_ctx(
            tool="set_bucket_acl", action=ActionType.WRITE, classification=Classification.RESTRICTED
        ),
        policy_result=PolicyEvaluationResult(
            allowed=False,
            hard_block=True,
            policy_ids=["cloud.no-public-nonpublic-buckets"],
            reason="Public ACL prohibited on Restricted bucket",
            remediation="Use private ACL.",
        ),
        signals=(),
        trust_score=82.0,
        bundle=bundle,
    )
    expected = (
        "Agent=finance Tool=set_bucket_acl Resource=finance.invoices "
        "Sensitivity=Restricted Trust=82.0/100 Risk=85.0/100 Decision=BLOCK | "
        "Policies=[cloud.no-public-nonpublic-buckets] Signals=[none] | "
        "Public ACL prohibited on Restricted bucket"
    )
    assert decision.explanation == expected
    assert decision.remediation == "Use private ACL."
