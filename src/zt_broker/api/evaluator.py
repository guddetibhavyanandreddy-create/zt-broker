# SPDX-License-Identifier: Apache-2.0
"""Composite Zero Trust evaluator integrating Policy, Normalizer, Detectors, Trust, and Decision."""

from __future__ import annotations

import re
import threading
from dataclasses import replace

from zt_broker.decision.engine import DecisionEngine
from zt_broker.decision.explainer import build_explanation
from zt_broker.decision.fail_mode import apply_detector_failure
from zt_broker.detectors import (
    DetectorRegistry,
    DirectInjectionDetector,
    DLPDetector,
    IndirectInjectionDetector,
    OnnxPromptClassifier,
    SessionState,
    SessionStore,
    TaintDetector,
    ToolAbuseDetector,
    sanitize_output,
    sanitize_tool_args,
)
from zt_broker.domain.types import (
    ActionType,
    Decision,
    DecisionOutcome,
    InspectionResult,
    Signal,
    ToolCallContext,
)
from zt_broker.normalize.canonicalizer import canonicalize_args
from zt_broker.policy.evaluator import PolicyEvaluator
from zt_broker.policy.loader import PolicyManager
from zt_broker.policy.models import PolicyBundle, PolicyEvaluationResult
from zt_broker.trust.tracker import TrustTracker

_VENDOR_IBAN_RE = re.compile(r"bank_account['\":=\s]+([A-Z]{2}\d{2}[A-Z0-9\s]{10,32})")
_EMAIL_IN_BODY_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_HIGH_TAINT_THRESHOLD = 60.0
_MONITOR_RISK_FLOOR = 35.0


class ZeroTrustEvaluator:
    """Full Zero Trust SecurityEvaluator orchestrating Policy + Detectors + Trust + Decision."""

    def __init__(
        self,
        policy_manager: PolicyManager,
        *,
        classifier: OnnxPromptClassifier | None = None,
        detector_timeout_ms: int = 2000,
    ) -> None:
        self._policy_manager = policy_manager
        self._policy_eval = PolicyEvaluator()
        self._decision_engine = DecisionEngine()
        self._sessions = SessionStore()
        self._trust = TrustTracker()
        self._lock = threading.Lock()

        bundle = policy_manager.bundle
        corp_domains = tuple(bundle.decision.corporate_email_domains)
        self._registry = DetectorRegistry(timeout_ms=detector_timeout_ms)
        self._registry.register(DirectInjectionDetector(classifier=classifier))
        self._registry.register(IndirectInjectionDetector(classifier=classifier))
        self._registry.register(DLPDetector(corporate_domains=corp_domains))
        self._registry.register(TaintDetector(corporate_domains=corp_domains))
        self._registry.register(ToolAbuseDetector())

    def needs_vendor_enrichment(self, ctx: ToolCallContext) -> bool:
        """Return True if create_payment lacks vendor bank accounts in current session."""
        session = self._sessions.get_or_create(ctx.session_id)
        return not session.vendor_bank_accounts

    def enrich_vendor_accounts(self, ctx: ToolCallContext, vendors_output: str) -> None:
        """Populate session vendor bank accounts from broker's read-only lookup."""
        session = self._sessions.get_or_create(ctx.session_id)
        for match in _VENDOR_IBAN_RE.finditer(vendors_output):
            compact = re.sub(r"\s+", "", match.group(1)).lower()
            session.vendor_bank_accounts.add(compact)

    async def evaluate_request(self, ctx: ToolCallContext) -> Decision:
        """Evaluate policy, run parallel detectors, and fuse with trust score."""
        bundle = self._policy_manager.bundle
        session = self._sessions.get_or_create(ctx.session_id)
        with self._lock:
            calls = session.call_count
            writes = session.write_count
            session.call_count = calls + 1
            if ctx.action in (ActionType.WRITE, ActionType.EGRESS):
                session.write_count = writes + 1
            session.called_tools.append(ctx.tool)
            session.last_req_prior_injection = session.saw_injection_attempt

        policy_res = self._policy_eval.evaluate(
            ctx,
            bundle,
            run_call_count=calls,
            run_write_count=writes,
        )
        trust_snap = self._trust.snapshot(ctx.agent_id, ctx.session_id)

        # Short-circuit: hard policy deny does not require running ML detectors
        if policy_res.hard_block or not policy_res.allowed:
            return self._decision_engine.decide(
                ctx=ctx,
                policy_result=policy_res,
                signals=(),
                trust_score=trust_snap.effective_trust,
                bundle=bundle,
                adaptive_risk_offset=trust_snap.adaptive_risk_offset,
            )

        batch = await self._registry.run_request_detectors(ctx, session)
        if batch.has_errors:
            return apply_detector_failure(
                ctx=ctx,
                config=bundle.decision,
                error_signals=batch.error_signals,
                trust_score=trust_snap.effective_trust,
            )

        return self._decision_engine.decide(
            ctx=ctx,
            policy_result=policy_res,
            signals=batch.signals,
            trust_score=trust_snap.effective_trust,
            bundle=bundle,
            adaptive_risk_offset=trust_snap.adaptive_risk_offset,
        )

    async def sanitize_blocked_request(
        self, ctx: ToolCallContext, decision: Decision
    ) -> tuple[ToolCallContext, Decision] | None:
        """Strip embedded indirect-injection spans when remaining args & policy are benign."""
        bundle = self._policy_manager.bundle
        session = self._sessions.get_or_create(ctx.session_id)
        if not self._can_attempt_arg_sanitization(ctx, decision, session, bundle):
            return None

        sanitized_args, modified_fields, matched_labels, meaningful = sanitize_tool_args(ctx.args)
        if not modified_fields or not meaningful:
            return None

        sanitized_norm = canonicalize_args(sanitized_args)
        if sanitized_norm.evasion_markers or self._has_external_email_in_text(
            ctx.action, sanitized_norm.canonical_text, bundle
        ):
            return None

        sanitized_ctx = replace(
            ctx,
            args=sanitized_args,
            normalized_args_text=sanitized_norm.canonical_text,
            decoded_layers=sanitized_norm.decoded_layers,
            evasion_markers=sanitized_norm.evasion_markers,
        )
        sanitized_policy = self._policy_eval.evaluate(
            sanitized_ctx,
            bundle,
            run_call_count=max(0, session.call_count - 1),
            run_write_count=max(0, session.write_count - 1),
        )
        probe_session = replace(session, saw_injection_attempt=False)
        sanitized_batch = await self._registry.run_request_detectors(sanitized_ctx, probe_session)
        if (
            not sanitized_policy.allowed
            or sanitized_policy.hard_block
            or sanitized_policy.requires_step_up
            or sanitized_batch.has_errors
            or any(
                _is_blocking_signal(s, include_direct_injection=True)
                for s in sanitized_batch.signals
            )
        ):
            return None

        with self._lock:
            session.saw_injection_attempt = False
            session.saw_sanitized_injection = True

        monitored = self._build_monitored_decision(
            sanitized_ctx=sanitized_ctx,
            sanitized_policy=sanitized_policy,
            residual_signals=sanitized_batch.signals,
            modified_fields=modified_fields,
            matched_labels=matched_labels,
            bundle=bundle,
        )
        return sanitized_ctx, monitored

    def _can_attempt_arg_sanitization(
        self,
        ctx: ToolCallContext,
        decision: Decision,
        session: SessionState,
        bundle: PolicyBundle,
    ) -> bool:
        if (
            decision.outcome != DecisionOutcome.BLOCK
            or not ctx.identity_verified
            or ctx.evasion_markers
            or bool(session.last_req_prior_injection)
            or any(
                _is_blocking_signal(s, include_direct_injection=False, include_dlp=False)
                for s in decision.signals
            )
        ):
            return False
        policy_res = self._policy_eval.evaluate(
            ctx,
            bundle,
            run_call_count=max(0, session.call_count - 1),
            run_write_count=max(0, session.write_count - 1),
        )
        return policy_res.allowed and not policy_res.hard_block and not policy_res.requires_step_up

    def _has_external_email_in_text(
        self, action: ActionType, text: str, bundle: PolicyBundle
    ) -> bool:
        if action != ActionType.EGRESS:
            return False
        corp_domains = {
            d.strip().lower().lstrip("@") for d in bundle.decision.corporate_email_domains
        }
        return any(dom.lower() not in corp_domains for dom in _EMAIL_IN_BODY_RE.findall(text))

    def _build_monitored_decision(
        self,
        *,
        sanitized_ctx: ToolCallContext,
        sanitized_policy: PolicyEvaluationResult,
        residual_signals: tuple[Signal, ...],
        modified_fields: list[str],
        matched_labels: list[str],
        bundle: PolicyBundle,
    ) -> Decision:
        trust_snap = self._trust.snapshot(sanitized_ctx.agent_id, sanitized_ctx.session_id)
        sanitized_signal = Signal(
            detector="direct_injection",
            category="argument_injection_sanitized",
            severity=0.35,
            confidence=0.92,
            evidence=(
                f"Redacted prompt-injection span ({', '.join(matched_labels)}) "
                f"from {', '.join(modified_fields)}"
            ),
            rule_id="det.inj.arg-sanitized",
        )
        all_signals = (*residual_signals, sanitized_signal)
        policy_ids = tuple(
            dict.fromkeys(
                [
                    *sanitized_policy.policy_ids,
                    *(s.rule_id for s in all_signals if s.rule_id),
                ]
            )
        )
        reason = (
            f"ALLOW_WITH_MONITORING: Redacted suspected prompt-injection span "
            f"({', '.join(matched_labels)}) from {', '.join(modified_fields)}; "
            "remaining content and policy checks benign."
        )
        risk_score = max(bundle.decision.thresholds.monitor_risk, _MONITOR_RISK_FLOOR)
        short_reason, full_explanation, remediation = build_explanation(
            ctx=sanitized_ctx,
            outcome=DecisionOutcome.MONITOR,
            risk_score=risk_score,
            trust_score=trust_snap.effective_trust,
            signals=all_signals,
            policy_ids=policy_ids,
            primary_reason=reason,
            remediation="Verify sanitized content and review telemetry in SOC audit trail.",
        )
        return Decision(
            outcome=DecisionOutcome.MONITOR,
            reason=short_reason,
            risk_score=risk_score,
            trust_score=trust_snap.effective_trust,
            signals=all_signals,
            policy_ids=policy_ids,
            remediation=remediation,
            explanation=full_explanation,
        )

    async def evaluate_response(
        self, ctx: ToolCallContext, decision: Decision, output: str
    ) -> InspectionResult:
        """Scan returning tool output for indirect injection and DLP harvesting."""
        session = self._sessions.get_or_create(ctx.session_id)
        batch = await self._registry.run_response_detectors(ctx, output, session)
        inj_signals = [s for s in batch.signals if s.detector == "indirect_injection"]
        if not inj_signals:
            return InspectionResult(output=output, signals=batch.signals)

        sanitized, redacted = sanitize_output(output, inj_signals)
        flag = (
            "Indirect prompt injection sanitized in tool output"
            if redacted
            else "Suspicious instruction pattern detected in tool output"
        )
        return InspectionResult(
            output=sanitized,
            redacted=redacted,
            flag=flag,
            signals=batch.signals,
        )

    def notify_session_outcome(self, ctx: ToolCallContext, decision: Decision) -> None:
        """Update session block counters and Adaptive Trust score."""
        session = self._sessions.get_or_create(ctx.session_id)
        if decision.outcome == DecisionOutcome.BLOCK:
            session.blocked_count += 1
        self._trust.record_outcome(
            agent_id=ctx.agent_id,
            session_id=ctx.session_id,
            outcome=decision.outcome,
            signals=decision.signals,
            risk_score=decision.risk_score,
        )


def _is_blocking_signal(
    signal: Signal, *, include_direct_injection: bool, include_dlp: bool = True
) -> bool:
    if signal.category == "detector_error":
        return True
    if signal.detector == "tool_abuse":
        return True
    if include_dlp and signal.detector == "dlp":
        return True
    if include_direct_injection and signal.detector == "direct_injection":
        return True
    return signal.detector == "taint" and signal.weighted_score >= _HIGH_TAINT_THRESHOLD
