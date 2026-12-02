# SPDX-License-Identifier: Apache-2.0
"""Composite Zero Trust evaluator integrating Policy, Normalizer, Detectors, Trust, and Decision."""

from __future__ import annotations

import re
import threading

from zt_broker.decision.engine import DecisionEngine
from zt_broker.decision.fail_mode import apply_detector_failure
from zt_broker.detectors import (
    DetectorRegistry,
    DirectInjectionDetector,
    DLPDetector,
    IndirectInjectionDetector,
    OnnxPromptClassifier,
    SessionStore,
    TaintDetector,
    ToolAbuseDetector,
    sanitize_output,
)
from zt_broker.domain.types import (
    ActionType,
    Decision,
    DecisionOutcome,
    InspectionResult,
    ToolCallContext,
)
from zt_broker.policy.evaluator import PolicyEvaluator
from zt_broker.policy.loader import PolicyManager
from zt_broker.trust.tracker import TrustTracker

_VENDOR_IBAN_RE = re.compile(r"bank_account['\":=\s]+([A-Z]{2}\d{2}[A-Z0-9\s]{10,32})")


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
