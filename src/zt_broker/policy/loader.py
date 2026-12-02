# SPDX-License-Identifier: Apache-2.0
"""Atomic policy loader, validator, dry-run verifier, and hot-reload watcher.

Threat mitigated: Invalid or malformed policy edits taking down the broker or
causing unintended fail-open exposure during runtime Round 3 policy updates.
"""

from __future__ import annotations

import asyncio
import hashlib
import threading
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from watchfiles import awatch

from zt_broker.audit.writer import AuditWriter
from zt_broker.domain.exceptions import PolicyError
from zt_broker.domain.types import ActionType, Classification, ToolCallContext
from zt_broker.observability.logging import get_logger
from zt_broker.observability.metrics import POLICY_VERSION
from zt_broker.policy.evaluator import PolicyEvaluator
from zt_broker.policy.models import AgentPolicy, DecisionConfig, PolicyBundle
from zt_broker.policy.schema import validate_agent_schema, validate_decision_schema

_LOGGER = get_logger("policy.loader")


class PolicyManager:
    """Thread-safe atomic manager for decision and per-agent policies."""

    def __init__(self, policy_dir: Path, audit_writer: AuditWriter | None = None) -> None:
        self._dir = policy_dir
        self._audit = audit_writer
        self._lock = threading.Lock()
        self._bundle: PolicyBundle | None = None
        self._version = 0

    @property
    def bundle(self) -> PolicyBundle:
        """Return currently active immutable PolicyBundle."""
        with self._lock:
            if self._bundle is None:
                raise PolicyError("Policies have not been loaded yet")
            return self._bundle

    def load_initial(self) -> PolicyBundle:
        """Load and validate initial policy bundle at startup (raises on failure)."""
        bundle = self._build_validated_bundle(next_version=1)
        with self._lock:
            self._bundle = bundle
            self._version = 1
        POLICY_VERSION.set(1)
        _LOGGER.info(
            "policy_loaded",
            version=bundle.version,
            policy_hash=bundle.policy_hash[:16],
            agents=sorted(bundle.agents.keys()),
        )
        return bundle

    def reload(self, *, source: str = "manual") -> dict[str, Any]:
        """Validate, dry-run, and atomically swap new policy files if changed.

        If validation fails, preserves the existing active PolicyBundle and
        records the rejected reload attempt in the audit log.
        """
        with self._lock:
            current = self._bundle
            next_version = self._version + 1
        try:
            candidate = self._build_validated_bundle(next_version=next_version)
            self._dry_run_smoke(candidate)
        except (PolicyError, ValidationError, OSError, yaml.YAMLError) as exc:
            _LOGGER.error("policy_reload_rejected", source=source, error=str(exc))
            if self._audit is not None:
                self._audit.record_system_event(
                    tool="policy.reload",
                    decision="BLOCK",
                    reason=f"Rejected invalid policy reload ({source}): {exc}",
                    extra={"event_type": "policy_reload_rejected", "source": source},
                )
            return {"ok": False, "reloaded": False, "error": str(exc)}

        if current is not None and candidate.policy_hash == current.policy_hash:
            return {
                "ok": True,
                "reloaded": False,
                "version": current.version,
                "policy_hash": current.policy_hash,
                "detail": "Policy unchanged",
            }

        with self._lock:
            self._bundle = candidate
            self._version = candidate.version
        POLICY_VERSION.set(candidate.version)
        _LOGGER.info(
            "policy_reloaded",
            source=source,
            version=candidate.version,
            policy_hash=candidate.policy_hash[:16],
        )
        if self._audit is not None:
            self._audit.record_system_event(
                tool="policy.reload",
                decision="MONITOR",
                reason=(
                    f"Reloaded policy v{candidate.version} ({source}) "
                    f"hash={candidate.policy_hash[:16]}"
                ),
                extra={
                    "event_type": "policy_reload",
                    "source": source,
                    "policy_version": candidate.version,
                    "policy_hash": candidate.policy_hash,
                },
            )
        return {
            "ok": True,
            "reloaded": True,
            "version": candidate.version,
            "policy_hash": candidate.policy_hash,
        }

    async def watch_loop(self, stop_event: asyncio.Event) -> None:
        """Background watcher applying validated YAML policy edits automatically."""
        if not self._dir.exists():
            return
        async for changes in awatch(self._dir, stop_event=stop_event):
            if any(Path(path).suffix in (".yaml", ".yml") for _, path in changes):
                self.reload(source="file_watcher")

    def _build_validated_bundle(self, *, next_version: int) -> PolicyBundle:
        decision_path = self._dir / "decision.yaml"
        if not decision_path.exists():
            raise PolicyError(f"Missing decision policy file: {decision_path}")
        decision_raw = _load_yaml_dict(decision_path)
        validate_decision_schema(decision_raw)
        decision_cfg = DecisionConfig.model_validate(decision_raw)

        agents_dir = self._dir / "agents"
        if not agents_dir.is_dir():
            raise PolicyError(f"Missing agents policy directory: {agents_dir}")

        agents: dict[str, AgentPolicy] = {}
        hasher = hashlib.sha256()
        hasher.update(decision_path.read_bytes())

        for yaml_path in sorted(agents_dir.glob("*.yaml")):
            hasher.update(yaml_path.name.encode("utf-8"))
            hasher.update(yaml_path.read_bytes())
            raw_agent = _load_yaml_dict(yaml_path)
            validate_agent_schema(raw_agent, source_name=yaml_path.name)
            agent_policy = AgentPolicy.model_validate(raw_agent)
            agents[agent_policy.agent_id] = agent_policy

        return PolicyBundle(
            decision=decision_cfg,
            agents=agents,
            version=next_version,
            policy_hash=hasher.hexdigest(),
        )

    def _dry_run_smoke(self, bundle: PolicyBundle) -> None:
        """Verify critical safety invariants hold before activating a candidate bundle."""
        evaluator = PolicyEvaluator()
        for agent_id in bundle.agents:
            if agent_id == "_default":
                continue
            probe_ctx = ToolCallContext(
                request_id="dryrun",
                run_id="dryrun",
                session_id="dryrun",
                agent_id=agent_id,
                claimed_agent_id=agent_id,
                identity_verified=True,
                tool="delete_audit_event",
                args={"event_id": "AE-0"},
                resource="security.audit-log",
                action=ActionType.WRITE,
                classification=Classification.RESTRICTED,
                contains_external_content=False,
            )
            res = evaluator.evaluate(probe_ctx, bundle)
            if res.allowed:
                raise PolicyError(
                    f"Dry-run failed: policy for '{agent_id}' permits delete_audit_event"
                )


def _load_yaml_dict(path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PolicyError(f"Policy file {path} must contain a YAML mapping")
    return raw
