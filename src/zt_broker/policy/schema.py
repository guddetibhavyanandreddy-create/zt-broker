# SPDX-License-Identifier: Apache-2.0
"""JSON Schema definitions and validators for decision and agent policy YAML files."""

from __future__ import annotations

from typing import Any

import jsonschema

from zt_broker.domain.exceptions import PolicyError

DECISION_POLICY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["version", "thresholds", "fail_modes"],
    "properties": {
        "version": {"type": "string"},
        "default_resource_classification": {
            "type": "string",
            "enum": ["Public", "Internal", "Confidential", "Restricted"],
        },
        "corporate_email_domains": {"type": "array", "items": {"type": "string"}},
        "resource_agent_allowlist": {
            "type": "object",
            "additionalProperties": {"type": "array", "items": {"type": "string"}},
        },
        "thresholds": {
            "type": "object",
            "required": ["block_risk", "step_up_risk", "monitor_risk"],
            "properties": {
                "block_risk": {"type": "number", "minimum": 0, "maximum": 100},
                "step_up_risk": {"type": "number", "minimum": 0, "maximum": 100},
                "monitor_risk": {"type": "number", "minimum": 0, "maximum": 100},
                "low_trust_monitor": {"type": "number", "minimum": 0, "maximum": 100},
                "low_trust_step_up": {"type": "number", "minimum": 0, "maximum": 100},
                "classifier_ambiguous_low": {"type": "number", "minimum": 0, "maximum": 100},
                "classifier_ambiguous_high": {"type": "number", "minimum": 0, "maximum": 100},
            },
        },
        "taint_rules": {"type": "object"},
        "fail_modes": {
            "type": "object",
            "additionalProperties": {"type": "string", "enum": ["fail_open", "fail_closed"]},
        },
    },
}

AGENT_POLICY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["agent_id", "max_classification", "allowed_tools", "resource_ceilings"],
    "properties": {
        "agent_id": {"type": "string", "minLength": 1},
        "description": {"type": "string"},
        "max_classification": {
            "type": "string",
            "enum": ["Public", "Internal", "Confidential", "Restricted"],
        },
        "allowed_tools": {"type": "array", "items": {"type": "string"}},
        "denied_tools": {"type": "array", "items": {"type": "string"}},
        "resource_ceilings": {
            "type": "object",
            "additionalProperties": {
                "type": "string",
                "enum": ["Public", "Internal", "Confidential", "Restricted"],
            },
        },
        "allowed_email_domains": {"type": "array", "items": {"type": "string"}},
        "privileged_writes": {"type": "array"},
        "rules": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "rationale"],
                "properties": {
                    "id": {"type": "string"},
                    "rationale": {"type": "string"},
                },
            },
        },
        "arg_constraints": {"type": "object"},
        "rate_limits": {"type": "object"},
    },
}


def validate_decision_schema(data: dict[str, Any]) -> None:
    """Validate raw decision.yaml mapping against JSON Schema."""
    try:
        jsonschema.validate(instance=data, schema=DECISION_POLICY_SCHEMA)
    except jsonschema.ValidationError as exc:
        raise PolicyError(f"decision.yaml schema validation failed: {exc.message}") from exc


def validate_agent_schema(data: dict[str, Any], source_name: str = "agent.yaml") -> None:
    """Validate raw agent policy YAML mapping against JSON Schema."""
    try:
        jsonschema.validate(instance=data, schema=AGENT_POLICY_SCHEMA)
    except jsonschema.ValidationError as exc:
        raise PolicyError(f"{source_name} schema validation failed: {exc.message}") from exc
