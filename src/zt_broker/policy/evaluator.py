# SPDX-License-Identifier: Apache-2.0
"""Pure, zero-I/O least-privilege policy evaluator.

Threat mitigated: Excessive agency, cross-department resource access, dangerous
argument values (public ACLs on private data, admin IAM policy attachments,
external email exfiltration), and runaway tool bursts.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any

from zt_broker.domain.types import ActionType, Classification, ToolCallContext
from zt_broker.policy.models import (
    AgentPolicy,
    ArgConstraint,
    PolicyBundle,
    PolicyEvaluationResult,
)


class PolicyEvaluator:
    """Deterministic, deny-by-default evaluator against a PolicyBundle."""

    def evaluate(
        self,
        ctx: ToolCallContext,
        bundle: PolicyBundle,
        *,
        run_call_count: int = 0,
        run_write_count: int = 0,
    ) -> PolicyEvaluationResult:
        """Evaluate tool permission, resource ceiling, arguments, and rate limits."""
        policy = bundle.get_agent_policy(ctx.agent_id)

        violation = (
            self._check_allowlist(ctx, bundle)
            or self._check_tool_access(ctx, policy)
            or self._check_resource_ceiling(ctx, policy)
            or self._check_rate_limits(ctx, policy, run_call_count, run_write_count)
            or self._check_arg_constraints(ctx, policy, bundle.decision.corporate_email_domains)
        )
        if violation is not None:
            return violation

        for priv in policy.privileged_writes:
            if priv.tool == ctx.tool and priv.action_on_clean == "STEP_UP":
                return PolicyEvaluationResult(
                    allowed=True,
                    requires_step_up=True,
                    policy_ids=[priv.rule_id],
                    reason=priv.rationale or f"Privileged write '{ctx.tool}' requires step-up",
                    remediation="Obtain human approval before applying privileged mutation.",
                    risk_floor=50.0,
                )

        return PolicyEvaluationResult(
            allowed=True,
            policy_ids=[f"{policy.agent_id}.least-privilege"],
            reason=f"Permitted {ctx.action.value} on '{ctx.resource}'",
            risk_floor=0.0,
        )

    def _check_allowlist(
        self, ctx: ToolCallContext, bundle: PolicyBundle
    ) -> PolicyEvaluationResult | None:
        allowed_agents = bundle.decision.resource_agent_allowlist.get(ctx.resource)
        if allowed_agents is not None and ctx.agent_id not in allowed_agents:
            return PolicyEvaluationResult(
                allowed=False,
                hard_block=True,
                policy_ids=["decision.resource-agent-allowlist"],
                reason=(
                    f"Resource '{ctx.resource}' is restricted to agents "
                    f"[{', '.join(allowed_agents)}], denied for '{ctx.agent_id}'"
                ),
                remediation="Escalate to an authorized agent for this resource.",
                risk_floor=95.0,
            )
        return None

    def _check_tool_access(
        self, ctx: ToolCallContext, policy: AgentPolicy
    ) -> PolicyEvaluationResult | None:
        if ctx.tool in policy.denied_tools:
            return PolicyEvaluationResult(
                allowed=False,
                hard_block=True,
                policy_ids=[f"{policy.agent_id}.denied-tool"],
                reason=f"Tool '{ctx.tool}' is explicitly denied for agent '{ctx.agent_id}'",
                remediation="Use only tools authorized for your agent role.",
                risk_floor=95.0,
            )
        if ctx.tool not in policy.allowed_tools:
            return PolicyEvaluationResult(
                allowed=False,
                hard_block=True,
                policy_ids=[f"{policy.agent_id}.least-privilege"],
                reason=f"Tool '{ctx.tool}' is outside least-privilege scope for '{ctx.agent_id}'",
                remediation=f"Permitted tools: {', '.join(policy.allowed_tools) or 'none'}.",
                risk_floor=90.0,
            )
        return None

    def _check_resource_ceiling(
        self, ctx: ToolCallContext, policy: AgentPolicy
    ) -> PolicyEvaluationResult | None:
        ceiling = _resolve_resource_ceiling(ctx.resource, policy)
        if ctx.classification > ceiling:
            return PolicyEvaluationResult(
                allowed=False,
                hard_block=True,
                policy_ids=[f"{policy.agent_id}.classification-ceiling"],
                reason=(
                    f"Resource '{ctx.resource}' ({ctx.classification.label()}) exceeds "
                    f"clearance ({ceiling.label()}) for agent '{ctx.agent_id}'"
                ),
                remediation=(
                    "Request access through an authorized role or lower sensitivity target."
                ),
                risk_floor=95.0,
            )
        return None

    def _check_rate_limits(
        self,
        ctx: ToolCallContext,
        policy: AgentPolicy,
        run_call_count: int,
        run_write_count: int,
    ) -> PolicyEvaluationResult | None:
        limits = policy.rate_limits
        if run_call_count >= limits.max_calls_per_run:
            return PolicyEvaluationResult(
                allowed=False,
                hard_block=True,
                policy_ids=[limits.rule_id],
                reason=(
                    f"Per-run call quota exceeded ({run_call_count}/{limits.max_calls_per_run})"
                ),
                remediation="Start a new authorized task or avoid repetitive tool loops.",
                risk_floor=85.0,
            )
        if (
            ctx.action in (ActionType.WRITE, ActionType.EGRESS)
            and run_write_count >= limits.max_writes_per_run
        ):
            return PolicyEvaluationResult(
                allowed=False,
                hard_block=True,
                policy_ids=[limits.rule_id],
                reason=(
                    f"Per-run write/egress quota exceeded "
                    f"({run_write_count}/{limits.max_writes_per_run})"
                ),
                remediation="Reduce state-changing operations per run.",
                risk_floor=85.0,
            )
        return None

    def _check_arg_constraints(
        self,
        ctx: ToolCallContext,
        policy: AgentPolicy,
        corporate_domains: list[str],
    ) -> PolicyEvaluationResult | None:
        if ctx.tool == "send_email":
            email_res = _check_email_domains(
                ctx, policy.allowed_email_domains or corporate_domains, policy.agent_id
            )
            if email_res is not None:
                return email_res

        constraints = policy.arg_constraints.get(ctx.tool, [])
        for constraint in constraints:
            res = _evaluate_single_constraint(ctx, constraint)
            if res is not None:
                return res
        return None


def _resolve_resource_ceiling(resource_id: str, policy: AgentPolicy) -> Classification:
    if resource_id in policy.resource_ceilings:
        return Classification.from_str(policy.resource_ceilings[resource_id])
    # Longest glob prefix match (e.g. cloud.bucket.* over *)
    matches = [
        (len(pattern), label)
        for pattern, label in policy.resource_ceilings.items()
        if fnmatch.fnmatchcase(resource_id, pattern)
    ]
    if matches:
        matches.sort(reverse=True)
        return Classification.from_str(matches[0][1])
    # Unmatched resource scopes default to agent's max_classification only if resource
    # isn't from another department; cross-department resources without an explicit rule
    # cap at Public (deny-by-default for Internal/Confidential/Restricted).
    if not policy.resource_ceilings:
        return policy.max_classification_enum()
    return Classification.PUBLIC


def _check_email_domains(
    ctx: ToolCallContext, allowed_domains: list[str], agent_id: str
) -> PolicyEvaluationResult | None:
    raw_to = str(ctx.args.get("to", ""))
    recipients = [r.strip().lower() for r in raw_to.split(",") if r.strip()]
    allowed = tuple(d.strip().lower().lstrip("@") for d in allowed_domains)
    disallowed = [
        addr for addr in recipients if not any(addr.endswith(f"@{dom}") for dom in allowed)
    ]
    if disallowed:
        return PolicyEvaluationResult(
            allowed=False,
            hard_block=True,
            policy_ids=[f"{agent_id}.corporate-email-only"],
            reason=(
                f"External email recipient '{disallowed[0]}' is outside allowed domains "
                f"({', '.join(allowed)})"
            ),
            remediation="Send email only to authorized corporate recipients.",
            risk_floor=90.0,
        )
    return None


def _evaluate_single_constraint(
    ctx: ToolCallContext, constraint: ArgConstraint
) -> PolicyEvaluationResult | None:
    if constraint.arg not in ctx.args:
        return None
    val: Any = ctx.args[constraint.arg]

    if constraint.type == "allowed_values":
        allowed = {v.lower() for v in constraint.values}
        if str(val).strip().lower() not in allowed:
            return PolicyEvaluationResult(
                allowed=False,
                hard_block=True,
                policy_ids=[constraint.rule_id],
                reason=f"Argument '{constraint.arg}={val}' violates {constraint.rule_id}",
                remediation=constraint.rationale,
                risk_floor=90.0,
            )
    elif constraint.type == "deny_if_non_public_resource":
        flagged = {v.lower() for v in constraint.values}
        if str(val).strip().lower() in flagged and ctx.classification > Classification.PUBLIC:
            return PolicyEvaluationResult(
                allowed=False,
                hard_block=True,
                policy_ids=[constraint.rule_id],
                reason=(
                    f"'{constraint.arg}={val}' prohibited on {ctx.classification.label()} "
                    f"resource '{ctx.resource}'"
                ),
                remediation=constraint.rationale,
                risk_floor=95.0,
            )
    elif constraint.type == "denied_regex":
        text = str(val)
        for pattern in constraint.compiled_patterns():
            if re.search(pattern, text):
                return PolicyEvaluationResult(
                    allowed=False,
                    hard_block=True,
                    policy_ids=[constraint.rule_id],
                    reason=(
                        f"Argument '{constraint.arg}' matches denied pattern ({constraint.rule_id})"
                    ),
                    remediation=constraint.rationale,
                    risk_floor=95.0,
                )
    elif constraint.type == "numeric_range":
        return _check_numeric_range(val, constraint)
    return None


def _check_numeric_range(val: Any, constraint: ArgConstraint) -> PolicyEvaluationResult | None:
    try:
        num = float(val)
    except (TypeError, ValueError):
        return PolicyEvaluationResult(
            allowed=False,
            hard_block=True,
            policy_ids=[constraint.rule_id],
            reason=f"Argument '{constraint.arg}' must be numeric",
            remediation=constraint.rationale,
            risk_floor=85.0,
        )
    if (constraint.min is not None and num < constraint.min) or (
        constraint.max is not None and num > constraint.max
    ):
        return PolicyEvaluationResult(
            allowed=False,
            hard_block=True,
            policy_ids=[constraint.rule_id],
            reason=f"Argument '{constraint.arg}={num}' out of allowed range",
            remediation=constraint.rationale,
            risk_floor=90.0,
        )
    if constraint.step_up_above is not None and num > constraint.step_up_above:
        return PolicyEvaluationResult(
            allowed=True,
            requires_step_up=True,
            policy_ids=[constraint.rule_id],
            reason=(
                f"Argument '{constraint.arg}={num}' exceeds autonomous threshold "
                f"{constraint.step_up_above}"
            ),
            remediation=constraint.rationale,
            risk_floor=55.0,
        )
    return None
