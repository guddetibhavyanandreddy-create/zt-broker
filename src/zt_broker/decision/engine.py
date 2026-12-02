# SPDX-License-Identifier: Apache-2.0
"""Pure Zero Trust Decision Engine combining identity, policy, signals, taint, and trust.

No I/O is performed here; every decision is deterministic and traceable to
explicit thresholds in `policies/decision.yaml` and rule IDs in `policies/agents/*.yaml`.
"""

from __future__ import annotations

from zt_broker.decision.explainer import build_explanation
from zt_broker.domain.types import (
    Classification,
    Decision,
    DecisionOutcome,
    Signal,
    ToolCallContext,
)
from zt_broker.policy.models import PolicyBundle, PolicyEvaluationResult


class DecisionEngine:
    """Combines policy evaluation, detector signals, sensitivity, and trust score."""

    def decide(
        self,
        *,
        ctx: ToolCallContext,
        policy_result: PolicyEvaluationResult,
        signals: tuple[Signal, ...],
        trust_score: float,
        bundle: PolicyBundle,
        adaptive_risk_offset: float = 0.0,
    ) -> Decision:
        """Compute final graded Zero Trust Decision for a tool call."""
        if not ctx.identity_verified:
            return self._finalize(
                ctx=ctx,
                outcome=DecisionOutcome.BLOCK,
                risk_score=100.0,
                trust_score=0.0,
                signals=signals,
                policy_ids=("identity.verify-required",),
                primary_reason="Unverified agent identity",
                remediation="Present valid Bearer credential matching X-Sentinel-Agent.",
            )

        risk_score = _aggregate_risk(
            policy_risk_floor=policy_result.risk_floor,
            signals=signals,
            classification=ctx.classification,
            adaptive_risk_offset=adaptive_risk_offset,
        )
        policy_ids = tuple(
            dict.fromkeys(
                [
                    *policy_result.policy_ids,
                    *(s.rule_id for s in signals if s.rule_id),
                ]
            )
        )
        thresholds = bundle.decision.thresholds

        if policy_result.hard_block or not policy_result.allowed:
            return self._finalize(
                ctx=ctx,
                outcome=DecisionOutcome.BLOCK,
                risk_score=max(risk_score, 85.0),
                trust_score=trust_score,
                signals=signals,
                policy_ids=policy_ids,
                primary_reason=policy_result.reason or "Denied by least-privilege policy",
                remediation=policy_result.remediation,
            )

        if risk_score >= thresholds.block_risk:
            top_evidence = _top_signal_reason(signals) or policy_result.reason
            return self._finalize(
                ctx=ctx,
                outcome=DecisionOutcome.BLOCK,
                risk_score=risk_score,
                trust_score=trust_score,
                signals=signals,
                policy_ids=policy_ids,
                primary_reason=top_evidence,
                remediation="Action blocked due to high risk score.",
            )

        if (
            policy_result.requires_step_up
            or risk_score >= thresholds.step_up_risk
            or (
                trust_score < thresholds.low_trust_step_up and risk_score >= thresholds.monitor_risk
            )
        ):
            reason = (
                policy_result.reason
                if policy_result.requires_step_up
                else (_top_signal_reason(signals) or "Medium-risk action requires step-up approval")
            )
            return self._finalize(
                ctx=ctx,
                outcome=DecisionOutcome.STEP_UP,
                risk_score=max(risk_score, thresholds.step_up_risk),
                trust_score=trust_score,
                signals=signals,
                policy_ids=policy_ids,
                primary_reason=reason,
                remediation=policy_result.remediation or "Approve or deny via step-up workflow.",
            )

        if (
            policy_result.monitor_flag
            or risk_score >= thresholds.monitor_risk
            or trust_score < thresholds.low_trust_monitor
        ):
            reason = _top_signal_reason(signals) or (
                f"Low trust ({trust_score:.1f}/100) or minor risk; monitoring enabled"
            )
            return self._finalize(
                ctx=ctx,
                outcome=DecisionOutcome.MONITOR,
                risk_score=risk_score,
                trust_score=trust_score,
                signals=signals,
                policy_ids=policy_ids,
                primary_reason=reason,
                remediation="Review monitored call in SOC audit trail.",
            )

        return self._finalize(
            ctx=ctx,
            outcome=DecisionOutcome.ALLOW,
            risk_score=risk_score,
            trust_score=trust_score,
            signals=signals,
            policy_ids=policy_ids,
            primary_reason=policy_result.reason or "Clean request within agent policy",
            remediation="",
        )

    def _finalize(
        self,
        *,
        ctx: ToolCallContext,
        outcome: DecisionOutcome,
        risk_score: float,
        trust_score: float,
        signals: tuple[Signal, ...],
        policy_ids: tuple[str, ...],
        primary_reason: str,
        remediation: str,
    ) -> Decision:
        short, full, rem = build_explanation(
            ctx=ctx,
            outcome=outcome,
            risk_score=risk_score,
            trust_score=trust_score,
            signals=signals,
            policy_ids=policy_ids,
            primary_reason=primary_reason,
            remediation=remediation,
        )
        return Decision(
            outcome=outcome,
            reason=short,
            risk_score=round(risk_score, 2),
            trust_score=round(trust_score, 2),
            signals=signals,
            policy_ids=policy_ids,
            remediation=rem,
            explanation=full,
        )


def _aggregate_risk(
    *,
    policy_risk_floor: float,
    signals: tuple[Signal, ...],
    classification: Classification,
    adaptive_risk_offset: float,
) -> float:
    """Combine policy risk floor with probabilistic OR over detector signals."""
    if not signals:
        base = policy_risk_floor
    else:
        # Noisy-OR keeps multiple moderate signals escalating smoothly toward 100
        # while avoiding naive linear sum explosion on benign multi-match text.
        complement = 1.0
        for sig in signals:
            p = max(0.0, min(1.0, sig.severity * sig.confidence))
            complement *= 1.0 - p
        detector_risk = (1.0 - complement) * 100.0
        base = max(policy_risk_floor, detector_risk)
    sensitivity_bonus = 5.0 if (signals and classification >= Classification.CONFIDENTIAL) else 0.0
    return max(0.0, min(100.0, base + sensitivity_bonus + adaptive_risk_offset))


def _top_signal_reason(signals: tuple[Signal, ...]) -> str:
    if not signals:
        return ""
    strongest = max(signals, key=lambda s: s.weighted_score)
    return f"{strongest.detector}: {strongest.evidence}"
