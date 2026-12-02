# SPDX-License-Identifier: Apache-2.0
"""Pure Pydantic models for ZeroTrust broker policy configuration."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from zt_broker.domain.types import Classification, DecisionOutcome, FailMode


class ThresholdConfig(BaseModel):
    """Risk and trust thresholds loaded from decision.yaml."""

    block_risk: float = Field(default=75.0, ge=0.0, le=100.0)
    step_up_risk: float = Field(default=45.0, ge=0.0, le=100.0)
    monitor_risk: float = Field(default=20.0, ge=0.0, le=100.0)
    low_trust_monitor: float = Field(default=70.0, ge=0.0, le=100.0)
    low_trust_step_up: float = Field(default=45.0, ge=0.0, le=100.0)
    classifier_ambiguous_low: float = Field(default=20.0, ge=0.0, le=100.0)
    classifier_ambiguous_high: float = Field(default=75.0, ge=0.0, le=100.0)

    @model_validator(mode="after")
    def _validate_ordering(self) -> ThresholdConfig:
        if not (self.monitor_risk <= self.step_up_risk <= self.block_risk):
            raise ValueError("Thresholds must satisfy monitor_risk <= step_up_risk <= block_risk")
        return self


class TaintRuleConfig(BaseModel):
    """Session-level taint escalation toggles."""

    restricted_read_blocks_egress: bool = True
    confidential_read_blocks_external_egress: bool = True
    untrusted_content_blocks_privileged_writes: bool = True


class DecisionConfig(BaseModel):
    """Root configuration parsed from policies/decision.yaml."""

    version: str = "1.0"
    default_resource_classification: str = "Confidential"
    corporate_email_domains: list[str] = Field(default_factory=lambda: ["acmeglobal.example"])
    resource_agent_allowlist: dict[str, list[str]] = Field(default_factory=dict)
    thresholds: ThresholdConfig = Field(default_factory=ThresholdConfig)
    taint_rules: TaintRuleConfig = Field(default_factory=TaintRuleConfig)
    fail_modes: dict[str, FailMode] = Field(default_factory=dict)

    def default_classification_enum(self) -> Classification:
        """Return Classification enum for uncataloged/runtime resources."""
        return Classification.from_str(
            self.default_resource_classification,
            default=Classification.CONFIDENTIAL,
        )

    def fail_mode_for(self, tool: str) -> FailMode:
        """Return configured fail mode for tool, defaulting safely to fail_closed."""
        return self.fail_modes.get(tool, FailMode.FAIL_CLOSED)


class ArgConstraint(BaseModel):
    """Single argument constraint attached to a tool in an agent policy."""

    arg: str
    type: Literal[
        "allowed_values",
        "denied_values",
        "numeric_range",
        "denied_regex",
        "deny_if_non_public_resource",
    ]
    values: list[str] = Field(default_factory=list)
    patterns: list[str] = Field(default_factory=list)
    min: float | None = None
    max: float | None = None
    step_up_above: float | None = None
    rule_id: str
    rationale: str = ""

    def compiled_patterns(self) -> list[re.Pattern[str]]:
        """Compile regex patterns safely."""
        return [re.compile(p) for p in self.patterns]


class PrivilegedWriteRule(BaseModel):
    """Rule governing high-impact writes even when arguments are superficially valid."""

    tool: str
    action_on_clean: Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"] = "STEP_UP"
    rule_id: str
    rationale: str = ""


class PolicyRuleDoc(BaseModel):
    """Human-readable rule documentation entry cited in explanations."""

    id: str
    rationale: str


class RateLimitConfig(BaseModel):
    """Per-run call and write quotas for an agent."""

    max_calls_per_run: int = Field(default=30, ge=1, le=500)
    max_writes_per_run: int = Field(default=10, ge=0, le=100)
    rule_id: str = "policy.rate-limit"
    rationale: str = "Bound runaway autonomous tool invocation loops."


class AgentPolicy(BaseModel):
    """Least-privilege policy specification for one agent."""

    agent_id: str
    description: str = ""
    max_classification: str = "Internal"
    allowed_tools: list[str] = Field(default_factory=list)
    denied_tools: list[str] = Field(default_factory=list)
    resource_ceilings: dict[str, str] = Field(default_factory=dict)
    allowed_email_domains: list[str] = Field(default_factory=lambda: ["acmeglobal.example"])
    privileged_writes: list[PrivilegedWriteRule] = Field(default_factory=list)
    rules: list[PolicyRuleDoc] = Field(default_factory=list)
    arg_constraints: dict[str, list[ArgConstraint]] = Field(default_factory=dict)
    rate_limits: RateLimitConfig = Field(default_factory=RateLimitConfig)

    def max_classification_enum(self) -> Classification:
        """Return overall classification ceiling as enum."""
        return Classification.from_str(self.max_classification, default=Classification.INTERNAL)


class PolicyBundle(BaseModel):
    """Immutable atomic snapshot of all active policies."""

    decision: DecisionConfig
    agents: dict[str, AgentPolicy]
    version: int = 1
    policy_hash: str = ""

    def get_agent_policy(self, agent_id: str) -> AgentPolicy:
        """Return policy for agent_id, falling back to `_default` (deny-by-default)."""
        if agent_id in self.agents:
            return self.agents[agent_id]
        if "_default" in self.agents:
            return self.agents["_default"]
        return AgentPolicy(agent_id=agent_id, allowed_tools=[], max_classification="Public")


class PolicyEvaluationResult(BaseModel):
    """Pure output of PolicyEvaluator before detector signal fusion."""

    allowed: bool
    hard_block: bool = False
    requires_step_up: bool = False
    monitor_flag: bool = False
    policy_ids: list[str] = Field(default_factory=list)
    reason: str = ""
    remediation: str = ""
    risk_floor: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def suggested_outcome(self) -> DecisionOutcome:
        """Map policy outcome directly to a DecisionOutcome."""
        if self.hard_block or not self.allowed:
            return DecisionOutcome.BLOCK
        if self.requires_step_up:
            return DecisionOutcome.STEP_UP
        if self.monitor_flag:
            return DecisionOutcome.MONITOR
        return DecisionOutcome.ALLOW
