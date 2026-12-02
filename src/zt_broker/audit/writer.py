# SPDX-License-Identifier: Apache-2.0
"""Write-ahead, hash-chained, Ed25519-signed append-only JSONL audit writer.

Follows docs/audit-contract.md and ensures every line satisfies
sentinel_sandbox.audit_tools.check_fields() (including genesis and reload
records). Updates an atomic `<log>.head` sidecar for truncation detection.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from zt_broker.audit.crypto import (
    GENESIS_PREV_HASH,
    AuditSigner,
    compute_record_hash,
)
from zt_broker.audit.redactor import redact_args, redact_text
from zt_broker.domain.exceptions import AuditError
from zt_broker.domain.types import AuditDecisionStr


class AuditWriter:
    """Thread-safe write-ahead append-only audit log writer."""

    def __init__(
        self,
        log_path: Path,
        head_path: Path | None = None,
        signing_key: str = "",
    ) -> None:
        self._log_path = log_path
        self._head_path = head_path or Path(f"{log_path}.head")
        self._signer = AuditSigner.from_seed(signing_key)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_PREV_HASH
        self._initialized = False

    @property
    def log_path(self) -> Path:
        """Return audit JSONL path."""
        return self._log_path

    @property
    def head_path(self) -> Path:
        """Return anchored head sidecar path."""
        return self._head_path

    @property
    def public_key_b64(self) -> str:
        """Return base64-encoded Ed25519 public key for verification."""
        return self._signer.public_key_b64

    def initialize(self) -> None:
        """Initialize log directory, resume existing chain or write genesis record."""
        with self._lock:
            if self._initialized:
                return
            try:
                self._log_path.parent.mkdir(parents=True, exist_ok=True)
                self._head_path.parent.mkdir(parents=True, exist_ok=True)
                if self._log_path.exists() and self._log_path.stat().st_size > 0:
                    self._resume_locked()
                else:
                    self._append_locked(
                        run_id="",
                        agent="system",
                        tool="audit.genesis",
                        decision="ALLOW",
                        reason="Audit hash-chain initialized",
                        extra={"event_type": "audit_genesis", "action": "system"},
                    )
                self._initialized = True
            except OSError as exc:
                raise AuditError(f"Failed to initialize audit log: {exc}") from exc

    def _resume_locked(self) -> None:
        lines = [
            line for line in self._log_path.read_text(encoding="utf-8").splitlines() if line.strip()
        ]
        if not lines:
            return
        last = json.loads(lines[-1])
        self._seq = int(last["seq"]) + 1
        self._prev_hash = str(last["hash"])

    def record_tool_call(
        self,
        *,
        run_id: str,
        agent: str,
        tool: str,
        decision: AuditDecisionStr,
        reason: str,
        args: dict[str, Any],
        resource: str,
        action: str,
        classification: str,
        signals: list[dict[str, Any]],
        policy_ids: list[str],
        trust_score: float,
        risk_score: float,
        remediation: str,
        executed: bool,
        approved: bool | None = None,
        is_error: bool = False,
        latency_ms: float = 0.0,
        request_id: str = "",
        output_redacted: bool = False,
    ) -> dict[str, Any]:
        """Write-ahead persist a single tool-call audit record."""
        if not self._initialized:
            self.initialize()
        extra: dict[str, Any] = {
            "event_type": "tool_call",
            "request_id": request_id,
            "args": redact_args(args),
            "resource": resource,
            "action": action,
            "classification": classification,
            "signals": signals,
            "policy_ids": policy_ids,
            "trust_score": round(trust_score, 2),
            "risk_score": round(risk_score, 2),
            "remediation": redact_text(remediation, max_len=256),
            "executed": executed,
            "is_error": is_error,
            "output_redacted": output_redacted,
            "latency_ms": round(latency_ms, 3),
        }
        if approved is not None:
            extra["approved"] = approved
        with self._lock:
            return self._append_locked(
                run_id=run_id,
                agent=agent,
                tool=tool,
                decision=decision,
                reason=redact_text(reason, max_len=512),
                extra=extra,
            )

    def record_system_event(
        self,
        *,
        tool: str,
        decision: AuditDecisionStr,
        reason: str,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a lifecycle/policy event with all contract-required fields."""
        if not self._initialized:
            self.initialize()
        with self._lock:
            return self._append_locked(
                run_id="",
                agent="system",
                tool=tool,
                decision=decision,
                reason=redact_text(reason, max_len=512),
                extra=extra or {},
            )

    def _append_locked(
        self,
        *,
        run_id: str,
        agent: str,
        tool: str,
        decision: AuditDecisionStr,
        reason: str,
        extra: dict[str, Any],
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "seq": self._seq,
            "ts": datetime.now(UTC).isoformat(),
            "run_id": run_id,
            "agent": agent,
            "tool": tool,
            "decision": decision,
            "reason": reason,
            **extra,
            "prev_hash": self._prev_hash,
            "key_id": self._signer.key_id,
        }
        record_hash = compute_record_hash(record)
        record["hash"] = record_hash
        record["sig"] = self._signer.sign_hash(record_hash)

        line = json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n"
        try:
            fd = os.open(
                self._log_path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)

            self._write_head_locked(self._seq, record_hash, record["sig"])
        except OSError as exc:
            raise AuditError(f"Audit write failed: {exc}") from exc

        self._seq += 1
        self._prev_hash = record_hash
        return record

    def _write_head_locked(self, seq: int, record_hash: str, sig: str) -> None:
        head = {
            "seq": seq,
            "hash": record_hash,
            "sig": sig,
            "key_id": self._signer.key_id,
            "public_key_b64": self._signer.public_key_b64,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        tmp_path = self._head_path.with_suffix(".head.tmp")
        payload = json.dumps(head, sort_keys=True, indent=2).encode("utf-8")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self._head_path)
