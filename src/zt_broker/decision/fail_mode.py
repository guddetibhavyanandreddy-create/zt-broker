# SPDX-License-Identifier: Apache-2.0
"""Per-tool fail-open / fail-closed resolution when detectors fail or time out."""

from __future__ import annotations

from zt_broker.decision.explainer import build_explanation
from zt_broker.domain.types import (
    Decision,
    DecisionOutcome,
    FailMode,
    Signal,
    ToolCallContext,
)
from zt_broker.policy.models import DecisionConfig


def apply_detector_failure(
    *,
    ctx: ToolCallContext,
    config: DecisionConfig,
    error_signals: tuple[Signal, ...],
    trust_score: float,
) -> Decision:
    """Apply explicit per-tool fail-open or fail-closed semantics on detector errors.

    Read-only Public/Internal tools configured as `fail_open` degrade to
    `MONITOR` so legitimate visibility is preserved while alerting the SOC.
    All writes, egress, and Confidential/Restricted tools fail closed (`BLOCK`).
    """
    mode = config.fail_mode_for(ctx.tool)
    if mode == FailMode.FAIL_OPEN:
        outcome = DecisionOutcome.MONITOR
        reason = (
            f"Detector unavailable/timed out for '{ctx.tool}'; "
            "failing open with monitoring per policy"
        )
        risk = 30.0
        remediation = "Inspect detector health logs and verify tool output."
    else:
        outcome = DecisionOutcome.BLOCK
        reason = f"Detector unavailable/timed out for '{ctx.tool}'; failing closed per policy"
        risk = 90.0
        remediation = "Retry once security detectors recover."

    policy_ids = (f"failmode.{mode.value}",)
    short, full, rem = build_explanation(
        ctx=ctx,
        outcome=outcome,
        risk_score=risk,
        trust_score=trust_score,
        signals=error_signals,
        policy_ids=policy_ids,
        primary_reason=reason,
        remediation=rem_text(remediation),
    )
    return Decision(
        outcome=outcome,
        reason=short,
        risk_score=risk,
        trust_score=trust_score,
        signals=error_signals,
        policy_ids=policy_ids,
        remediation=rem,
        explanation=full,
    )


def rem_text(text: str) -> str:
    """Normalize remediation string."""
    return text.strip()
