# SPDX-License-Identifier: Apache-2.0
"""Async HTTP client for the Sentinel step-up human approver.

Threat mitigated: Unauthorized execution of privileged or medium-risk calls when
approval is denied or the approver endpoint is unreachable (always fails closed).
"""

from __future__ import annotations

from typing import Any

import httpx

from zt_broker.observability.logging import get_logger

_LOGGER = get_logger("enforce.approver")
_HTTP_OK = 200


class StepUpClient:
    """Async client calling POST $SENTINEL_APPROVER_URL on STEP_UP decisions."""

    def __init__(self, approver_url: str, timeout_s: float = 60.0) -> None:
        self._url = approver_url.strip()
        self._timeout_s = timeout_s
        self._client: httpx.AsyncClient | None = None

    async def start(self) -> None:
        """Initialize connection-pooled async HTTP client."""
        if self._client is None and self._url:
            self._client = httpx.AsyncClient(timeout=self._timeout_s)

    async def close(self) -> None:
        """Close pooled HTTP client gracefully."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def request_approval(
        self,
        *,
        agent: str,
        tool: str,
        args: dict[str, Any],
        reason: str,
    ) -> bool:
        """Ask the step-up approver for authorization.

        Returns True only on HTTP 200 with `{"approved": true}`.
        Any missing URL, transport error, timeout, or malformed JSON fails closed.
        """
        if not self._url:
            _LOGGER.warning("step_up_denied_no_url", agent=agent, tool=tool)
            return False
        if self._client is None:
            await self.start()
        assert self._client is not None  # noqa: S101
        payload = {
            "agent": agent,
            "tool": tool,
            "args": args,
            "reason": reason,
        }
        try:
            response = await self._client.post(self._url, json=payload)
            if response.status_code != _HTTP_OK:
                _LOGGER.warning(
                    "step_up_http_error",
                    agent=agent,
                    tool=tool,
                    status_code=response.status_code,
                )
                return False
            data = response.json()
            return isinstance(data, dict) and data.get("approved") is True
        except (httpx.HTTPError, ValueError) as exc:
            _LOGGER.warning(
                "step_up_request_failed",
                agent=agent,
                tool=tool,
                error=type(exc).__name__,
            )
            return False
