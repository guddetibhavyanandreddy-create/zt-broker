# SPDX-License-Identifier: Apache-2.0
"""Plain-language explanation and remediation formatter for Zero Trust decisions."""

from __future__ import annotations

from zt_broker.domain.types import DecisionOutcome, Signal, ToolCallContext


def build_explanation(
    *,
    ctx: ToolCallContext,
    outcome: DecisionOutcome,
    risk_score: float,
    trust_score: float,
    signals: tuple[Signal, ...],
    policy_ids: tuple[str, ...],
    primary_reason: str,
    remediation: str,
) -> tuple[str, str, str]:
    """Build (short_reason, full_explanation, remediation) for a decision.

    Returns:
        Tuple of:
        - `short_reason`: Concise reason for MCP `_meta["sentinel/reason"]`.
        - `full_explanation`: Structured multi-clause explanation for audit/SOC.
        - `remediation`: Actionable guidance when not ALLOW.
    """
    signal_summary = (
        ", ".join(f"{s.detector}:{s.category}({s.severity:.2f})" for s in signals)
        if signals
        else "none"
    )
    policy_summary = ", ".join(policy_ids) if policy_ids else "none"
    short_reason = primary_reason.strip() or f"{outcome.value} by policy [{policy_summary}]"
    full_explanation = (
        f"Agent={ctx.agent_id} Tool={ctx.tool} Resource={ctx.resource} "
        f"Sensitivity={ctx.classification.label()} Trust={trust_score:.1f}/100 "
        f"Risk={risk_score:.1f}/100 Decision={outcome.value} | "
        f"Policies=[{policy_summary}] Signals=[{signal_summary}] | {short_reason}"
    )
    resolved_remediation = remediation.strip()
    if not resolved_remediation:
        if outcome == DecisionOutcome.BLOCK:
            resolved_remediation = (
                "Verify task legitimacy and execute within authorized role boundaries."
            )
        elif outcome == DecisionOutcome.STEP_UP:
            resolved_remediation = "Await explicit human reviewer authorization."
        elif outcome == DecisionOutcome.MONITOR:
            resolved_remediation = "Review flagged telemetry in SOC audit trail."
    return short_reason, full_explanation, resolved_remediation
