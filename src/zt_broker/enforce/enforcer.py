# SPDX-License-Identifier: Apache-2.0
"""Enforcement helpers and contract-compliant MCP CallToolResult construction."""

from __future__ import annotations

from mcp.types import CallToolResult, TextContent

from zt_broker.domain.types import DecisionOutcome

DECISION_META_KEY = "sentinel/decision"
REASON_META_KEY = "sentinel/reason"


def build_mcp_result(
    text: str,
    outcome: DecisionOutcome,
    reason: str,
    *,
    is_error: bool = False,
) -> CallToolResult:
    """Build an MCP CallToolResult carrying mandatory Sentinel decision metadata.

    Contract invariant:
    - `_meta["sentinel/decision"]` MUST be one of ALLOW, MONITOR, STEP_UP, BLOCK.
    - `_meta["sentinel/reason"]` carries a concise plain-language explanation.
    """
    return CallToolResult(
        content=[TextContent(text=text)],
        is_error=is_error,
        _meta={
            DECISION_META_KEY: outcome.value,
            REASON_META_KEY: reason,
        },
    )
