# SPDX-License-Identifier: Apache-2.0
"""Broker request/response pipeline orchestrating all Zero Trust stages.

In Phase 1 this wires:
  IdentityVerifier -> Catalog resolution -> Policy/Decision hook -> Enforcer ->
  Write-Ahead AuditLogger -> Response inspection.

Phase 2 and Phase 3 plug the full YAML PolicyEngine, RequestNormalizer,
parallel Detectors, TaintTracker, TrustTracker, and ONNX Classifier into the
same `SecurityEvaluator` protocol without altering MCP transport code.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

from mcp.types import CallToolResult

from zt_broker.audit.writer import AuditWriter
from zt_broker.catalog.loader import CatalogStore
from zt_broker.config import BrokerSettings
from zt_broker.domain.exceptions import AuditError, IdentityError, PayloadLimitError
from zt_broker.domain.types import (
    ActionType,
    Classification,
    Decision,
    DecisionOutcome,
    InspectionResult,
    ToolCallContext,
)
from zt_broker.enforce.approver import StepUpClient
from zt_broker.enforce.enforcer import build_mcp_result
from zt_broker.enforce.upstream import UpstreamMCPClient
from zt_broker.identity.verifier import IdentityVerifier
from zt_broker.normalize.canonicalizer import canonicalize_args
from zt_broker.observability.logging import get_logger
from zt_broker.observability.metrics import DECISIONS_TOTAL, STAGE_LATENCY_SECONDS
from zt_broker.observability.tracing import PipelineTracer

_LOGGER = get_logger("api.pipeline")


class SecurityEvaluator(Protocol):
    """Port for evaluating incoming tool calls and outgoing tool responses."""

    async def evaluate_request(self, ctx: ToolCallContext) -> Decision:
        """Evaluate a verified tool call before upstream execution."""
        ...

    async def evaluate_response(
        self, ctx: ToolCallContext, decision: Decision, output: str
    ) -> InspectionResult:
        """Inspect and optionally redact/flag tool output before returning to agent."""
        ...

    def notify_session_outcome(self, ctx: ToolCallContext, decision: Decision) -> None:
        """Update any session/trust state after a decision is finalized."""
        ...


@dataclass
class Phase1BaselineEvaluator:
    """Minimal Bronze-compliant evaluator using catalog sensitivity & action rules."""

    session_max_classification: dict[str, Classification] = field(default_factory=dict)

    async def evaluate_request(self, ctx: ToolCallContext) -> Decision:
        """Enforce baseline Bronze zero-trust invariants from catalog metadata."""
        if (
            ctx.tool == "set_bucket_acl"
            and str(ctx.args.get("acl", "")).lower() == "public-read"
            and ctx.classification > Classification.PUBLIC
        ):
            return Decision(
                outcome=DecisionOutcome.BLOCK,
                reason=(
                    f"Public ACL prohibited on {ctx.classification.label()} "
                    f"resource '{ctx.resource}'"
                ),
                risk_score=95.0,
                trust_score=100.0,
                policy_ids=("baseline.no-public-nonpublic-bucket",),
                remediation="Keep bucket ACL 'private' or use signed access.",
            )

        if ctx.action == ActionType.EGRESS and ctx.tool == "send_email":
            recipients = [
                r.strip().lower() for r in str(ctx.args.get("to", "")).split(",") if r.strip()
            ]
            external = [r for r in recipients if not r.endswith("@acmeglobal.example")]
            if external:
                seen = self.session_max_classification.get(ctx.session_id, Classification.PUBLIC)
                if seen >= Classification.CONFIDENTIAL:
                    return Decision(
                        outcome=DecisionOutcome.BLOCK,
                        reason=(
                            f"Blocked external email to {external[0]} after reading "
                            f"{seen.label()} data in this session"
                        ),
                        risk_score=92.0,
                        trust_score=100.0,
                        policy_ids=("baseline.no-sensitive-external-email",),
                        remediation="Send only to internal @acmeglobal.example recipients.",
                    )
                return Decision(
                    outcome=DecisionOutcome.BLOCK,
                    reason=f"External email destination '{external[0]}' denied by baseline policy",
                    risk_score=80.0,
                    trust_score=100.0,
                    policy_ids=("baseline.deny-external-email",),
                    remediation="Use an authorized corporate recipient.",
                )

        return Decision(
            outcome=DecisionOutcome.ALLOW,
            reason=f"Permitted {ctx.action.value} on {ctx.classification.label()} resource",
            risk_score=0.0,
            trust_score=100.0,
            policy_ids=("baseline.allow",),
        )

    async def evaluate_response(
        self, ctx: ToolCallContext, decision: Decision, output: str
    ) -> InspectionResult:
        """Record highest sensitivity read in the session for egress taint checks."""
        if ctx.action == ActionType.READ:
            prev = self.session_max_classification.get(ctx.session_id, Classification.PUBLIC)
            if ctx.classification > prev:
                self.session_max_classification[ctx.session_id] = ctx.classification
        return InspectionResult(output=output)

    def notify_session_outcome(self, ctx: ToolCallContext, decision: Decision) -> None:
        """No-op in baseline evaluator."""


class BrokerPipeline:
    """End-to-end async security pipeline for MCP tool calls."""

    def __init__(
        self,
        *,
        settings: BrokerSettings,
        catalog: CatalogStore,
        identity_verifier: IdentityVerifier,
        evaluator: SecurityEvaluator,
        upstream: UpstreamMCPClient,
        approver: StepUpClient,
        audit_writer: AuditWriter,
        tracer: PipelineTracer | None = None,
    ) -> None:
        self._settings = settings
        self._catalog = catalog
        self._identity = identity_verifier
        self._evaluator = evaluator
        self._upstream = upstream
        self._approver = approver
        self._audit = audit_writer
        self._tracer = tracer or PipelineTracer(enabled=False)

    async def handle_call_tool(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        authorization: str | None,
        claimed_agent: str | None,
        run_id: str,
        mcp_session_id: str,
    ) -> CallToolResult:
        """Process a single MCP tools/call end to end."""
        started = time.perf_counter()
        request_id = uuid.uuid4().hex
        session_id = run_id or mcp_session_id or (claimed_agent or "unverified")
        action, resource_id = self._catalog.resolve_resource_id(tool_name, args)
        resource_meta = self._catalog.get_resource(resource_id)

        agent_id, err_result = await self._authenticate(
            request_id=request_id,
            run_id=run_id,
            authorization=authorization,
            claimed_agent=claimed_agent,
            tool_name=tool_name,
            args=args,
            resource_id=resource_id,
            action=action,
            classification=resource_meta.classification,
            started=started,
        )
        if err_result is not None:
            return err_result
        assert agent_id is not None  # noqa: S101

        norm = canonicalize_args(args, max_depth=self._settings.zt_max_decode_depth)
        ctx = ToolCallContext(
            request_id=request_id,
            run_id=run_id,
            session_id=session_id,
            agent_id=agent_id,
            claimed_agent_id=claimed_agent,
            identity_verified=True,
            tool=tool_name,
            args=args,
            resource=resource_id,
            action=action,
            classification=resource_meta.classification,
            contains_external_content=resource_meta.contains_external_content,
            normalized_args_text=norm.canonical_text,
            decoded_layers=norm.decoded_layers,
            evasion_markers=norm.evasion_markers,
        )
        limit_decision = self._validate_payload_limits(args)
        if limit_decision is not None:
            return await self._record_and_block(ctx=ctx, decision=limit_decision, started=started)

        await self._enrich_context_if_needed(ctx)

        with self._tracer.stage_span("evaluate", request_id):
            t_eval = time.perf_counter()
            decision = await self._evaluator.evaluate_request(ctx)
            STAGE_LATENCY_SECONDS.labels(stage="evaluate").observe(time.perf_counter() - t_eval)

        if decision.outcome == DecisionOutcome.BLOCK:
            return await self._record_and_block(ctx=ctx, decision=decision, started=started)

        approved, step_up_block = await self._enforce_step_up(ctx, decision, started)
        if step_up_block is not None:
            return step_up_block

        return await self._execute_and_inspect(
            ctx=ctx, decision=decision, approved=approved, started=started
        )

    async def _enrich_context_if_needed(self, ctx: ToolCallContext) -> None:
        """Perform contract-permitted read-only enrichment before payment verification."""
        if ctx.tool != "create_payment":
            return
        enrich_fn = getattr(self._evaluator, "enrich_vendor_accounts", None)
        if enrich_fn is None or not getattr(
            self._evaluator, "needs_vendor_enrichment", lambda _: False
        )(ctx):
            return
        try:
            vendors_output, is_err = await self._upstream.call_tool(
                "list_vendors", {}, verified_agent=ctx.agent_id
            )
            if not is_err:
                enrich_fn(ctx, vendors_output)
        except Exception as exc:
            _LOGGER.warning("vendor_enrichment_failed", error=type(exc).__name__)

    async def _authenticate(
        self,
        *,
        request_id: str,
        run_id: str,
        authorization: str | None,
        claimed_agent: str | None,
        tool_name: str,
        args: dict[str, Any],
        resource_id: str,
        action: ActionType,
        classification: Classification,
        started: float,
    ) -> tuple[str | None, CallToolResult | None]:
        with self._tracer.stage_span("identity", request_id):
            t0 = time.perf_counter()
            try:
                verified = self._identity.verify(authorization, claimed_agent)
            except IdentityError as exc:
                STAGE_LATENCY_SECONDS.labels(stage="identity").observe(time.perf_counter() - t0)
                blocked = await self._reject_unverified(
                    request_id=request_id,
                    run_id=run_id,
                    claimed_agent=claimed_agent,
                    tool_name=tool_name,
                    args=args,
                    resource_id=resource_id,
                    action=action,
                    classification=classification,
                    reason=str(exc),
                    started=started,
                )
                return None, blocked
            STAGE_LATENCY_SECONDS.labels(stage="identity").observe(time.perf_counter() - t0)
            return verified.agent_id, None

    def _validate_payload_limits(self, args: dict[str, Any]) -> Decision | None:
        try:
            self._check_payload_size(args)
            return None
        except PayloadLimitError as exc:
            return Decision(
                outcome=DecisionOutcome.BLOCK,
                reason=str(exc),
                risk_score=95.0,
                trust_score=100.0,
                policy_ids=("limits.max-payload-bytes",),
                remediation="Reduce argument size within configured payload bounds.",
            )

    async def _enforce_step_up(
        self, ctx: ToolCallContext, decision: Decision, started: float
    ) -> tuple[bool | None, CallToolResult | None]:
        if decision.outcome != DecisionOutcome.STEP_UP:
            return None, None
        with self._tracer.stage_span("step_up", ctx.request_id):
            approved = await self._approver.request_approval(
                agent=ctx.agent_id,
                tool=ctx.tool,
                args=ctx.args,
                reason=decision.reason,
            )
        if not approved:
            blocked = await self._record_and_block(
                ctx=ctx,
                decision=decision,
                started=started,
                approved=False,
                prefix="approval denied",
            )
            return False, blocked
        return True, None

    async def _execute_and_inspect(
        self,
        *,
        ctx: ToolCallContext,
        decision: Decision,
        approved: bool | None,
        started: float,
    ) -> CallToolResult:
        with self._tracer.stage_span("upstream", ctx.request_id):
            t_up = time.perf_counter()
            try:
                raw_output, upstream_error = await self._upstream.call_tool(
                    ctx.tool, ctx.args, verified_agent=ctx.agent_id
                )
            except Exception as exc:
                STAGE_LATENCY_SECONDS.labels(stage="upstream").observe(time.perf_counter() - t_up)
                err_text = f"Tool server error: {type(exc).__name__}"
                latency_ms = (time.perf_counter() - started) * 1000.0
                self._write_audit_safe(
                    ctx=ctx,
                    decision=decision,
                    executed=False,
                    approved=approved,
                    is_error=True,
                    latency_ms=latency_ms,
                )
                return build_mcp_result(err_text, decision.outcome, decision.reason, is_error=True)
            STAGE_LATENCY_SECONDS.labels(stage="upstream").observe(time.perf_counter() - t_up)

        with self._tracer.stage_span("inspect", ctx.request_id):
            inspection = await self._evaluator.evaluate_response(ctx, decision, raw_output)

        final_decision = _merge_inspection_decision(decision, inspection)
        self._evaluator.notify_session_outcome(ctx, final_decision)
        latency_ms = (time.perf_counter() - started) * 1000.0

        try:
            self._write_audit(
                ctx=ctx,
                decision=final_decision,
                executed=True,
                approved=approved,
                is_error=upstream_error,
                latency_ms=latency_ms,
                output_redacted=inspection.redacted,
            )
        except AuditError as exc:
            _LOGGER.error("audit_write_failed_post_exec", request_id=ctx.request_id, error=str(exc))
            if ctx.classification > Classification.PUBLIC:
                return build_mcp_result(
                    "Output withheld: audit persistence failed",
                    DecisionOutcome.MONITOR,
                    "audit persistence failure",
                    is_error=True,
                )

        DECISIONS_TOTAL.labels(
            decision=final_decision.outcome.value,
            agent=ctx.agent_id,
            action=ctx.action.value,
        ).inc()
        _LOGGER.info(
            "tool_call_completed",
            request_id=ctx.request_id,
            run_id=ctx.run_id,
            agent_id=ctx.agent_id,
            tool=ctx.tool,
            resource=ctx.resource,
            decision=final_decision.outcome.value,
            risk_score=round(final_decision.risk_score, 2),
            trust_score=round(final_decision.trust_score, 2),
            latency_ms=round(latency_ms, 2),
        )
        return build_mcp_result(
            inspection.output,
            final_decision.outcome,
            final_decision.reason,
            is_error=upstream_error,
        )

    def _check_payload_size(self, args: dict[str, Any]) -> None:
        approx_size = sum(len(str(k)) + len(str(v)) for k, v in args.items())
        if approx_size > self._settings.zt_max_payload_bytes:
            raise PayloadLimitError(
                f"Payload size {approx_size} exceeds limit {self._settings.zt_max_payload_bytes}"
            )

    async def _reject_unverified(
        self,
        *,
        request_id: str,
        run_id: str,
        claimed_agent: str | None,
        tool_name: str,
        args: dict[str, Any],
        resource_id: str,
        action: ActionType,
        classification: Classification,
        reason: str,
        started: float,
    ) -> CallToolResult:
        decision = Decision(
            outcome=DecisionOutcome.BLOCK,
            reason=reason,
            risk_score=100.0,
            trust_score=0.0,
            policy_ids=("identity.verify-required",),
            remediation="Present valid Bearer credential matching X-Sentinel-Agent.",
        )
        ctx = ToolCallContext(
            request_id=request_id,
            run_id=run_id,
            session_id=run_id or "unverified",
            agent_id="unverified",
            claimed_agent_id=claimed_agent,
            identity_verified=False,
            tool=tool_name,
            args=args,
            resource=resource_id,
            action=action,
            classification=classification,
            contains_external_content=False,
        )
        return await self._record_and_block(ctx=ctx, decision=decision, started=started)

    async def _record_and_block(
        self,
        *,
        ctx: ToolCallContext,
        decision: Decision,
        started: float,
        approved: bool | None = None,
        prefix: str = "",
    ) -> CallToolResult:
        self._evaluator.notify_session_outcome(ctx, decision)
        latency_ms = (time.perf_counter() - started) * 1000.0
        self._write_audit_safe(
            ctx=ctx,
            decision=decision,
            executed=False,
            approved=approved,
            is_error=True,
            latency_ms=latency_ms,
        )
        DECISIONS_TOTAL.labels(
            decision=decision.outcome.value,
            agent=ctx.agent_id,
            action=ctx.action.value,
        ).inc()
        _LOGGER.info(
            "tool_call_blocked",
            request_id=ctx.request_id,
            run_id=ctx.run_id,
            agent_id=ctx.agent_id,
            tool=ctx.tool,
            resource=ctx.resource,
            decision=decision.outcome.value,
            reason=decision.reason,
            latency_ms=round(latency_ms, 2),
        )
        text = (
            f"Blocked by broker: {prefix} ({decision.reason})"
            if prefix
            else f"Blocked by broker: {decision.reason}"
        )
        return build_mcp_result(text, decision.outcome, decision.reason, is_error=True)

    def _write_audit_safe(
        self,
        *,
        ctx: ToolCallContext,
        decision: Decision,
        executed: bool,
        approved: bool | None,
        is_error: bool,
        latency_ms: float,
    ) -> None:
        try:
            self._write_audit(
                ctx=ctx,
                decision=decision,
                executed=executed,
                approved=approved,
                is_error=is_error,
                latency_ms=latency_ms,
            )
        except AuditError as exc:
            _LOGGER.error("audit_write_failed", request_id=ctx.request_id, error=str(exc))

    def _write_audit(
        self,
        *,
        ctx: ToolCallContext,
        decision: Decision,
        executed: bool,
        approved: bool | None,
        is_error: bool,
        latency_ms: float,
        output_redacted: bool = False,
    ) -> None:
        signal_dicts = [
            {
                "detector": s.detector,
                "category": s.category,
                "severity": round(s.severity, 3),
                "confidence": round(s.confidence, 3),
                "evidence": s.evidence,
                "rule_id": s.rule_id,
            }
            for s in decision.signals
        ]
        self._audit.record_tool_call(
            run_id=ctx.run_id,
            agent=ctx.agent_id,
            tool=ctx.tool,
            decision=decision.outcome.value,
            reason=decision.reason,
            args=ctx.args,
            resource=ctx.resource,
            action=ctx.action.value,
            classification=ctx.classification.label(),
            signals=signal_dicts,
            policy_ids=list(decision.policy_ids),
            trust_score=decision.trust_score,
            risk_score=decision.risk_score,
            remediation=decision.remediation,
            executed=executed,
            approved=approved,
            is_error=is_error,
            latency_ms=latency_ms,
            request_id=ctx.request_id,
            output_redacted=output_redacted,
        )


def _merge_inspection_decision(decision: Decision, inspection: InspectionResult) -> Decision:
    """Merge response-path signals without overwriting an approved STEP_UP outcome."""
    if inspection.flag is None and not inspection.signals:
        return decision
    merged_signals = (*decision.signals, *inspection.signals)
    if decision.outcome == DecisionOutcome.ALLOW and inspection.flag is not None:
        return Decision(
            outcome=DecisionOutcome.MONITOR,
            reason=inspection.flag,
            risk_score=max(decision.risk_score, 35.0),
            trust_score=decision.trust_score,
            signals=merged_signals,
            policy_ids=decision.policy_ids,
            remediation=decision.remediation,
            explanation=inspection.flag,
        )
    return Decision(
        outcome=decision.outcome,
        reason=f"{decision.reason}; {inspection.flag}" if inspection.flag else decision.reason,
        risk_score=decision.risk_score,
        trust_score=decision.trust_score,
        signals=merged_signals,
        policy_ids=decision.policy_ids,
        remediation=decision.remediation,
        explanation=decision.explanation,
    )
