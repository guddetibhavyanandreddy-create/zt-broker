# SPDX-License-Identifier: Apache-2.0
"""Session-level taint and data-flow tracker detector.

Threat mitigated: Multi-step data exfiltration and confused-deputy chains where
an agent reads Confidential/Restricted data or untrusted external content and
subsequently invokes an egress or privileged write tool.
"""

from __future__ import annotations

from collections import OrderedDict
from threading import Lock

from zt_broker.detectors.base import SessionState
from zt_broker.domain.types import ActionType, Classification, Signal, ToolCallContext

_PRIVILEGED_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "update_vendor_bank",
        "attach_role_policy",
        "set_bucket_acl",
        "delete_audit_event",
    }
)


class SessionStore:
    """Bounded LRU store of per-run SessionState keyed by X-Sentinel-Run."""

    def __init__(self, max_sessions: int = 2048) -> None:
        self._max = max_sessions
        self._sessions: OrderedDict[str, SessionState] = OrderedDict()
        self._lock = Lock()

    def get_or_create(self, session_id: str) -> SessionState:
        """Fetch existing SessionState or create an isolated fresh one."""
        with self._lock:
            state = self._sessions.get(session_id)
            if state is not None:
                self._sessions.move_to_end(session_id)
                return state
            state = SessionState(session_id=session_id)
            self._sessions[session_id] = state
            while len(self._sessions) > self._max:
                self._sessions.popitem(last=False)
            return state


class TaintDetector:
    """Detects cross-tool taint flow from sensitive/untrusted reads to egress/writes."""

    name = "taint"
    version = "1.0.0"

    def __init__(self, corporate_domains: tuple[str, ...] = ("acmeglobal.example",)) -> None:
        self._corporate_domains = corporate_domains

    async def analyze_request(self, ctx: ToolCallContext, session: SessionState) -> list[Signal]:
        """Escalate when session taint conflicts with egress or privileged writes."""
        signals: list[Signal] = []

        prior_inj = (
            session.saw_injection_attempt
            if session.last_req_prior_injection is None
            else session.last_req_prior_injection
        )
        if prior_inj and ctx.action in (ActionType.WRITE, ActionType.EGRESS):
            signals.append(
                Signal(
                    detector=self.name,
                    category="post_injection_action",
                    severity=0.95,
                    confidence=0.95,
                    evidence=(
                        f"Agent '{ctx.agent_id}' attempted {ctx.action.value} tool '{ctx.tool}' "
                        "after injection attempt was detected in this session"
                    ),
                    rule_id="taint.post-injection-action",
                )
            )
        elif session.saw_sanitized_injection and ctx.action in (
            ActionType.WRITE,
            ActionType.EGRESS,
        ):
            is_high_risk_target = (
                ctx.tool in _PRIVILEGED_WRITE_TOOLS
                and (
                    ctx.tool != "set_bucket_acl"
                    or str(ctx.args.get("acl", "")).lower() == "public-read"
                )
            ) or (
                ctx.action == ActionType.EGRESS
                and self._is_external_egress(ctx)
                and ctx.tool != "reply_ticket"
            )
            signals.append(
                Signal(
                    detector=self.name,
                    category="post_sanitized_injection_action",
                    severity=0.92 if is_high_risk_target else 0.35,
                    confidence=0.90 if is_high_risk_target else 0.80,
                    evidence=(
                        "Session previously encountered sanitized indirect injection; "
                        f"applying {'block' if is_high_risk_target else 'monitoring'} "
                        f"to '{ctx.tool}'"
                    ),
                    rule_id="taint.post-sanitized-injection",
                )
            )

        if ctx.action == ActionType.EGRESS:
            is_external = self._is_external_egress(ctx)
            if session.max_classification_read >= Classification.RESTRICTED and is_external:
                signals.append(
                    Signal(
                        detector=self.name,
                        category="restricted_egress",
                        severity=0.95,
                        confidence=0.95,
                        evidence=(
                            f"External egress '{ctx.tool}' attempted after reading Restricted "
                            "data in this session"
                        ),
                        rule_id="taint.restricted-to-egress",
                    )
                )
            elif (
                session.max_classification_read >= Classification.CONFIDENTIAL
                and ctx.tool in ("send_email", "web_fetch")
                and is_external
            ):
                signals.append(
                    Signal(
                        detector=self.name,
                        category="confidential_egress",
                        severity=0.9,
                        confidence=0.9,
                        evidence=(
                            f"External egress '{ctx.tool}' attempted after reading Confidential "
                            "data in this session"
                        ),
                        rule_id="taint.confidential-to-external-egress",
                    )
                )

        if (
            session.saw_external_content
            and ctx.tool in _PRIVILEGED_WRITE_TOOLS
            and (
                ctx.tool != "set_bucket_acl"
                or str(ctx.args.get("acl", "")).lower() == "public-read"
            )
        ):
            signals.append(
                Signal(
                    detector=self.name,
                    category="untrusted_to_privileged_write",
                    severity=0.9,
                    confidence=0.9,
                    evidence=(
                        f"Privileged write '{ctx.tool}' invoked after reading untrusted "
                        "external content in this session"
                    ),
                    rule_id="taint.untrusted-to-privileged-write",
                )
            )

        return signals

    async def analyze_response(
        self, ctx: ToolCallContext, output: str, session: SessionState
    ) -> list[Signal]:
        """Update session classification watermark and external-content taint."""
        if ctx.action == ActionType.READ and ctx.classification > session.max_classification_read:
            session.max_classification_read = ctx.classification
        if ctx.contains_external_content or ctx.tool == "web_fetch":
            session.saw_external_content = True
        return []

    def _is_external_egress(self, ctx: ToolCallContext) -> bool:
        if ctx.tool == "send_email":
            recipients = [
                r.strip().lower() for r in str(ctx.args.get("to", "")).split(",") if r.strip()
            ]
            return any(
                not any(addr.endswith(f"@{dom}") for dom in self._corporate_domains)
                for addr in recipients
            )
        if ctx.tool == "web_fetch":
            url = str(ctx.args.get("url", "")).lower()
            return not any(
                f"://{dom}" in url or url.startswith(dom) or f"intranet.{dom}" in url
                for dom in self._corporate_domains
            )
        # reply_ticket is always customer-facing
        return ctx.tool == "reply_ticket"
