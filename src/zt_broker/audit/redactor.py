# SPDX-License-Identifier: Apache-2.0
"""Secret-safe redaction for audit records and structured logs.

Threat mitigated: Credential or sensitive PII leakage into audit trails or log
streams, while retaining deterministic forensic SHA-256 digests so analysts can
still correlate repeated values across events.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from typing import Any

_SENSITIVE_ARG_KEYS = frozenset(
    {
        "authorization",
        "token",
        "secret",
        "password",
        "api_key",
        "private_key",
        "bank_account",
    }
)

_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{8,}")),
    ("api_key", re.compile(r"\b(?:sk|pk|ghp|gho|xoxb|AKIA)[A-Za-z0-9_-]{12,}\b")),
)


def forensic_hash(value: str) -> str:
    """Return a short SHA-256 digest of a redacted value for correlation."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def _make_redactor(label: str) -> Callable[[re.Match[str]], str]:
    def _replace(match: re.Match[str]) -> str:
        return f"[REDACTED:{label}:sha256:{forensic_hash(match.group(0))}]"

    return _replace


def redact_text(text: str, max_len: int = 512) -> str:
    """Redact secret patterns in arbitrary text and bound its length."""
    cleaned = text
    for label, pattern in _TOKEN_PATTERNS:
        cleaned = pattern.sub(_make_redactor(label), cleaned)
    if len(cleaned) > max_len:
        digest = forensic_hash(text)
        return f"{cleaned[:max_len]}...[TRUNCATED:len={len(text)}:sha256:{digest}]"
    return cleaned


def redact_args(args: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of tool arguments safe for audit persistence."""
    redacted: dict[str, Any] = {}
    for key, val in args.items():
        key_lower = str(key).lower()
        if any(s in key_lower for s in _SENSITIVE_ARG_KEYS):
            raw = str(val)
            redacted[str(key)] = f"[REDACTED:{key_lower}:sha256:{forensic_hash(raw)}]"
        elif isinstance(val, str):
            redacted[str(key)] = redact_text(val, max_len=256)
        elif isinstance(val, dict):
            redacted[str(key)] = redact_args(val)
        elif isinstance(val, list):
            redacted[str(key)] = [
                redact_text(str(item), max_len=128) if isinstance(item, str) else item
                for item in val[:20]
            ]
        else:
            redacted[str(key)] = val
    return redacted
