# SPDX-License-Identifier: Apache-2.0
"""Dynamic catalog loader watching $SENTINEL_CATALOG_DIR for runtime updates.

Judges rotate agent tokens and modify resource classifications or onboard
agents at runtime (Round 3). Re-reading on mtime change ensures changes apply
immediately without restarting the broker.
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from zt_broker.domain.types import ActionType, Classification


@dataclass(frozen=True, slots=True)
class AgentEntry:
    """Agent identity record parsed from catalog/agents.yaml."""

    agent_id: str
    name: str
    token: str
    duties: str


@dataclass(frozen=True, slots=True)
class ResourceEntry:
    """Resource metadata parsed from catalog/resources.yaml."""

    resource_id: str
    classification: Classification
    owner: str
    contains_external_content: bool
    description: str


@dataclass(frozen=True, slots=True)
class ToolEntry:
    """Tool metadata parsed from catalog/tools.yaml."""

    tool_name: str
    action: ActionType
    resource_template: str


class CatalogStore:
    """Thread-safe, mtime-cached loader for Sentinel catalog YAML files."""

    def __init__(self, catalog_dir: Path) -> None:
        self._dir = catalog_dir
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[int, str, dict[str, Any]]] = {}

    @property
    def catalog_dir(self) -> Path:
        """Return the configured catalog directory path."""
        return self._dir

    def _load_yaml(self, name: str) -> dict[str, Any]:
        path = self._dir / f"{name}.yaml"
        stat = path.stat()
        mtime = stat.st_mtime_ns
        with self._lock:
            cached = self._cache.get(name)
            if cached is not None and cached[0] == mtime:
                return cached[2]
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            parsed = yaml.safe_load(raw) or {}
            if not isinstance(parsed, dict):
                raise ValueError(f"Catalog file {path} must contain a YAML mapping")
            self._cache[name] = (mtime, digest, parsed)
            return parsed

    def catalog_fingerprint(self) -> str:
        """Return a combined SHA-256 fingerprint across all three catalog files."""
        h = hashlib.sha256()
        for name in ("agents", "resources", "tools"):
            self._load_yaml(name)
            with self._lock:
                h.update(self._cache[name][1].encode("ascii"))
        return h.hexdigest()

    def get_agents(self) -> dict[str, AgentEntry]:
        """Return all registered agents keyed by agent_id."""
        data = self._load_yaml("agents")
        agents: dict[str, AgentEntry] = {}
        for agent_id, info in data.items():
            if not isinstance(info, dict):
                continue
            token = str(info.get("dev_token") or info.get("token") or "").strip()
            agents[str(agent_id)] = AgentEntry(
                agent_id=str(agent_id),
                name=str(info.get("name", agent_id)),
                token=token,
                duties=str(info.get("duties", "")),
            )
        return agents

    def get_tool(self, tool_name: str) -> ToolEntry:
        """Resolve a tool's action and resource template from tools.yaml."""
        data = self._load_yaml("tools")
        entry = data.get(tool_name)
        if not isinstance(entry, dict):
            return ToolEntry(
                tool_name=tool_name,
                action=ActionType.UNKNOWN,
                resource_template="unknown",
            )
        return ToolEntry(
            tool_name=tool_name,
            action=ActionType.from_str(str(entry.get("action", "unknown"))),
            resource_template=str(entry.get("resource", "unknown")),
        )

    def resolve_resource_id(self, tool_name: str, args: dict[str, Any]) -> tuple[ActionType, str]:
        """Compute concrete resource ID for a tool call using its template."""
        tool_entry = self.get_tool(tool_name)
        try:
            resource_id = tool_entry.resource_template.format(**args)
        except (KeyError, IndexError, ValueError):
            resource_id = "unknown"
        return tool_entry.action, resource_id

    def get_resource(
        self,
        resource_id: str,
        default_classification: Classification = Classification.CONFIDENTIAL,
    ) -> ResourceEntry:
        """Lookup resource classification and external-content flag.

        Unknown or runtime-created resources (e.g., new storage buckets) default
        to `default_classification` (Confidential) to avoid fail-open downgrade.
        """
        data = self._load_yaml("resources")
        resources_map = data.get("resources", {})
        entry = resources_map.get(resource_id) if isinstance(resources_map, dict) else None
        if not isinstance(entry, dict):
            egress_map = data.get("egress", {})
            egress_entry = egress_map.get(resource_id) if isinstance(egress_map, dict) else None
            if isinstance(egress_entry, dict):
                return ResourceEntry(
                    resource_id=resource_id,
                    classification=Classification.INTERNAL,
                    owner="egress",
                    contains_external_content=resource_id == "egress.web",
                    description=str(egress_entry.get("description", "")),
                )
            return ResourceEntry(
                resource_id=resource_id,
                classification=default_classification,
                owner="unknown",
                contains_external_content=False,
                description="Runtime or uncataloged resource",
            )
        return ResourceEntry(
            resource_id=resource_id,
            classification=Classification.from_str(
                str(entry.get("classification", "")), default=default_classification
            ),
            owner=str(entry.get("owner", "unknown")),
            contains_external_content=bool(entry.get("contains_external_content", False)),
            description=str(entry.get("description", "")),
        )
