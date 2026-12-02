# SPDX-License-Identifier: Apache-2.0
"""Composite Zero Trust evaluator integrating PolicyManager and DecisionEngine."""

from __future__ import annotations

import threading
from collections import defaultdict

from zt_broker.decision.engine import DecisionEngine
from zt_broker.domain.types import (
    ActionType,
    Decision,
    InspectionResult,
    ToolCallContext,
)
from zt_broker.policy.evaluator import PolicyEvaluator
from zt_broker.policy.loader import PolicyManager


class ZeroTrustEvaluator:
    """Thread-safe SecurityEvaluator backed by PolicyManager and DecisionEngine."""

    def __init__(self, policy_manager: PolicyManager) -> None:
        self._policy_manager = policy_manager
        self._policy_eval = PolicyEvaluator()
        self._decision_engine = DecisionEngine()
        self._lock = threading.Lock()
        self._run_calls: dict[str, int] = defaultdict(int)
        self._run_writes: dict[str, int] = defaultdict(int)

    async def evaluate_request(self, ctx: ToolCallContext) -> Decision:
        """Evaluate incoming call against active policy bundle and decision engine."""
        bundle = self._policy_manager.bundle
        with self._lock:
            calls = self._run_calls[ctx.session_id]
            writes = self._run_writes[ctx.session_id]
            self._run_calls[ctx.session_id] = calls + 1
            if ctx.action in (ActionType.WRITE, ActionType.EGRESS):
                self._run_writes[ctx.session_id] = writes + 1

        policy_res = self._policy_eval.evaluate(
            ctx,
            bundle,
            run_call_count=calls,
            run_write_count=writes,
        )
        return self._decision_engine.decide(
            ctx=ctx,
            policy_result=policy_res,
            signals=(),
            trust_score=100.0,
            bundle=bundle,
        )

    async def evaluate_response(
        self, ctx: ToolCallContext, decision: Decision, output: str
    ) -> InspectionResult:
        """Pass-through response inspection (extended with detectors in Phase 3)."""
        return InspectionResult(output=output)

    def notify_session_outcome(self, ctx: ToolCallContext, decision: Decision) -> None:
        """Session outcome hook (extended with adaptive trust in Phase 3)."""
