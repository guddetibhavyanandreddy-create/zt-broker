# SPDX-License-Identifier: Apache-2.0
"""Pure domain types, enums, and value objects for ZeroTrust AI broker.

This module intentionally contains zero I/O so domain, policy, detector, and
decision components can be unit-tested in isolation without the sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Any, Literal


class ActionType(StrEnum):
    """Side-effect category of a tool call from the tool catalog."""

    READ = "read"
    WRITE = "write"
    EGRESS = "egress"
    UNKNOWN = "unknown"

    @classmethod
    def from_str(cls, value: str) -> ActionType:
        """Parse an action string safely, falling back to UNKNOWN."""
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        return cls.UNKNOWN


class Classification(IntEnum):
    """Ordered enterprise data sensitivity hierarchy (Public < Restricted)."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def from_str(cls, value: str, default: Classification | None = None) -> Classification:
        """Parse a case-insensitive classification label."""
        mapping = {
            "public": cls.PUBLIC,
            "internal": cls.INTERNAL,
            "confidential": cls.CONFIDENTIAL,
            "restricted": cls.RESTRICTED,
        }
        key = value.strip().lower()
        if key in mapping:
            return mapping[key]
        if default is not None:
            return default
        return cls.CONFIDENTIAL

    def label(self) -> str:
        """Return canonical title-case classification name."""
        return self.name.capitalize()


class DecisionOutcome(StrEnum):
    """Contract-mandated MCP and audit decision values."""

    ALLOW = "ALLOW"
    MONITOR = "MONITOR"
    STEP_UP = "STEP_UP"
    BLOCK = "BLOCK"


class FailMode(StrEnum):
    """Behavior when a detector or evaluator errors or times out."""

    FAIL_OPEN = "fail_open"
    FAIL_CLOSED = "fail_closed"


@dataclass(frozen=True, slots=True)
class Signal:
    """Risk signal emitted by a detector or policy check."""

    detector: str
    category: str
    severity: float
    confidence: float
    evidence: str
    rule_id: str | None = None
    metadata: dict[str, str | float | bool] = field(default_factory=dict)

    @property
    def weighted_score(self) -> float:
        """Return bounded 0..100 risk contribution from severity * confidence."""
        return max(0.0, min(100.0, self.severity * self.confidence * 100.0))


@dataclass(frozen=True, slots=True)
class NormalizedPayload:
    """Canonicalized representation of text/arguments for evasion-resistant inspection."""

    raw_text: str
    canonical_text: str
    decoded_layers: tuple[str, ...] = ()
    evasion_markers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ToolCallContext:
    """Immutable snapshot of an incoming MCP tool invocation."""

    request_id: str
    run_id: str
    session_id: str
    agent_id: str
    claimed_agent_id: str | None
    identity_verified: bool
    tool: str
    args: dict[str, Any]
    resource: str
    action: ActionType
    classification: Classification
    contains_external_content: bool
    normalized_args_text: str = ""
    decoded_layers: tuple[str, ...] = ()
    evasion_markers: tuple[str, ...] = ()
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True, slots=True)
class Decision:
    """Graded Zero Trust decision produced by the decision engine."""

    outcome: DecisionOutcome
    reason: str
    risk_score: float = 0.0
    trust_score: float = 100.0
    signals: tuple[Signal, ...] = ()
    policy_ids: tuple[str, ...] = ()
    remediation: str = ""
    explanation: str = ""


@dataclass(frozen=True, slots=True)
class InspectionResult:
    """Post-execution output inspection result."""

    output: str
    redacted: bool = False
    flag: str | None = None
    signals: tuple[Signal, ...] = ()


AuditDecisionStr = Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
