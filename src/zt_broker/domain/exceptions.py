# SPDX-License-Identifier: Apache-2.0
"""Custom exception hierarchy for ZeroTrust AI broker."""

from __future__ import annotations


class BrokerError(Exception):
    """Base exception for all ZeroTrust broker failures."""


class IdentityError(BrokerError):
    """Raised when agent authentication or identity binding fails."""


class PolicyError(BrokerError):
    """Raised when policy loading, schema validation, or evaluation fails."""


class DetectorError(BrokerError):
    """Raised when a threat detector fails or exceeds its latency budget."""


class UpstreamError(BrokerError):
    """Raised when communication with the upstream MCP tool server fails."""


class AuditError(BrokerError):
    """Raised when write-ahead audit logging or verification fails."""


class PayloadLimitError(BrokerError):
    """Raised when an incoming payload exceeds bounded size or decode depth."""
