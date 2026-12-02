# SPDX-License-Identifier: Apache-2.0
"""Validated environment-based configuration using pydantic-settings.

All sandbox hostnames, ports, tokens, and paths are read strictly from
environment variables (never hard-coded in detection or policy code).
"""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class BrokerSettings(BaseSettings):
    """Runtime settings for the ZeroTrust AI MCP broker."""

    model_config = SettingsConfigDict(
        env_prefix="",
        case_sensitive=False,
        extra="ignore",
    )

    # Contract-mandated Sandbox environment variables
    sentinel_broker_token: str = Field(default="", alias="SENTINEL_BROKER_TOKEN")
    sentinel_broker_token_file: Path | None = Field(
        default=None, alias="SENTINEL_BROKER_TOKEN_FILE"
    )
    sentinel_upstream_url: str = Field(
        default="http://127.0.0.1:8100/mcp", alias="SENTINEL_UPSTREAM_URL"
    )
    sentinel_approver_url: str = Field(
        default="http://127.0.0.1:8102/approve", alias="SENTINEL_APPROVER_URL"
    )
    sentinel_catalog_dir: Path | None = Field(default=None, alias="SENTINEL_CATALOG_DIR")
    sentinel_broker_host: str = Field(default="0.0.0.0", alias="SENTINEL_BROKER_HOST")  # noqa: S104
    sentinel_broker_port: int = Field(default=8200, ge=1, le=65535, alias="SENTINEL_BROKER_PORT")

    # Broker policy, audit, and model configuration
    zt_policy_dir: Path = Field(default=Path("policies"), alias="ZT_POLICY_DIR")
    zt_audit_log_path: Path = Field(default=Path("audit/audit.jsonl"), alias="ZT_AUDIT_LOG_PATH")
    zt_audit_head_path: Path | None = Field(default=None, alias="ZT_AUDIT_HEAD_PATH")
    zt_audit_signing_key: str = Field(default="", alias="ZT_AUDIT_SIGNING_KEY")
    zt_audit_public_key: str = Field(default="", alias="ZT_AUDIT_PUBLIC_KEY")
    zt_reload_token: str = Field(default="", alias="ZT_RELOAD_TOKEN")
    zt_model_path: Path = Field(default=Path("models/prompt_guard.onnx"), alias="ZT_MODEL_PATH")
    zt_classifier_enabled: bool = Field(default=True, alias="ZT_CLASSIFIER_ENABLED")
    zt_onnx_threads: int = Field(default=2, ge=1, le=16, alias="ZT_ONNX_THREADS")

    # Bounds, timeouts, and observability
    zt_detector_timeout_ms: int = Field(
        default=2000, ge=10, le=20000, alias="ZT_DETECTOR_TIMEOUT_MS"
    )
    zt_approver_timeout_s: float = Field(
        default=60.0, ge=1.0, le=120.0, alias="ZT_APPROVER_TIMEOUT_S"
    )
    zt_upstream_timeout_s: float = Field(
        default=25.0, ge=1.0, le=60.0, alias="ZT_UPSTREAM_TIMEOUT_S"
    )
    zt_max_payload_bytes: int = Field(default=262144, ge=1024, alias="ZT_MAX_PAYLOAD_BYTES")
    zt_max_decode_depth: int = Field(default=3, ge=1, le=8, alias="ZT_MAX_DECODE_DEPTH")
    zt_log_level: str = Field(default="INFO", alias="ZT_LOG_LEVEL")
    zt_otel_enabled: bool = Field(default=False, alias="ZT_OTEL_ENABLED")

    def resolve_broker_token(self) -> str:
        """Return upstream broker bearer token from env or token file."""
        if self.sentinel_broker_token:
            return self.sentinel_broker_token.strip()
        if self.sentinel_broker_token_file and self.sentinel_broker_token_file.exists():
            return self.sentinel_broker_token_file.read_text(encoding="utf-8").strip()
        # Fallback to sandbox state dir when running locally alongside sentinel tools
        local_token = Path(".sentinel/broker.token")
        if local_token.exists():
            return local_token.read_text(encoding="utf-8").strip()
        sibling_token = Path("../sentinel-sandbox/.sentinel/broker.token")
        if sibling_token.exists():
            return sibling_token.read_text(encoding="utf-8").strip()
        return ""

    def resolve_catalog_dir(self) -> Path:
        """Resolve the Sentinel catalog directory."""
        if self.sentinel_catalog_dir is not None:
            return self.sentinel_catalog_dir
        sibling = Path("../sentinel-sandbox/src/sentinel_sandbox/catalog")
        if sibling.exists():
            return sibling
        local = Path("catalog")
        if local.exists():
            return local
        raise FileNotFoundError(
            "SENTINEL_CATALOG_DIR is not set and no catalog directory was found"
        )

    def resolve_audit_head_path(self) -> Path:
        """Return path for the anchored chain-head sidecar."""
        if self.zt_audit_head_path is not None:
            return self.zt_audit_head_path
        return Path(f"{self.zt_audit_log_path}.head")
