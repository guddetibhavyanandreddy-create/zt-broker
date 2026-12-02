# SPDX-License-Identifier: Apache-2.0
"""Optional OpenTelemetry tracing per pipeline stage (offline-safe)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider


class PipelineTracer:
    """Wrapper around OpenTelemetry tracer with zero-network default."""

    def __init__(self, enabled: bool = False) -> None:
        self._enabled = enabled
        if enabled:
            provider = TracerProvider()
            trace.set_tracer_provider(provider)
        self._tracer = trace.get_tracer("zt_broker")

    @contextmanager
    def stage_span(self, stage: str, request_id: str = "") -> Iterator[None]:
        """Context manager recording a span for a pipeline stage when enabled."""
        if not self._enabled:
            yield
            return
        with self._tracer.start_as_current_span(f"zt_broker.{stage}") as span:
            if request_id:
                span.set_attribute("request.id", request_id)
            yield
