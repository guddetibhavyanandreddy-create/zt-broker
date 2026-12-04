# SPDX-License-Identifier: Apache-2.0
"""Detector protocol, session state, and isolated parallel detector registry."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Protocol

from zt_broker.domain.types import Classification, Signal, ToolCallContext
from zt_broker.observability.metrics import DETECTOR_HITS_TOTAL, STAGE_LATENCY_SECONDS


@dataclass
class SessionState:
    """Per-run (`X-Sentinel-Run`) mutable security telemetry and taint state."""

    session_id: str
    max_classification_read: Classification = Classification.PUBLIC
    saw_external_content: bool = False
    saw_injection_attempt: bool = False
    last_req_prior_injection: bool | None = None
    saw_sanitized_injection: bool = False
    vendor_bank_modified: bool = False
    vendor_bank_accounts: set[str] = field(default_factory=set)
    sensitive_values: set[str] = field(default_factory=set)
    sensitive_emails: set[str] = field(default_factory=set)
    called_tools: list[str] = field(default_factory=list)
    call_count: int = 0
    write_count: int = 0
    blocked_count: int = 0


class Detector(Protocol):
    """Protocol implemented by every pluggable security detector."""

    name: str
    version: str

    async def analyze_request(self, ctx: ToolCallContext, session: SessionState) -> list[Signal]:
        """Inspect an incoming tool call before execution."""
        ...

    async def analyze_response(
        self, ctx: ToolCallContext, output: str, session: SessionState
    ) -> list[Signal]:
        """Inspect outgoing tool response before returning to the agent."""
        ...


@dataclass(frozen=True, slots=True)
class DetectorBatchResult:
    """Aggregated outcome of running all registered detectors concurrently."""

    signals: tuple[Signal, ...]
    error_signals: tuple[Signal, ...]

    @property
    def has_errors(self) -> bool:
        """Return True if any detector timed out or raised an exception."""
        return len(self.error_signals) > 0


class DetectorRegistry:
    """Runs registered detectors concurrently with per-detector timeout isolation."""

    def __init__(self, timeout_ms: int = 500) -> None:
        self._detectors: list[Detector] = []
        self._timeout_s = max(0.01, timeout_ms / 1000.0)

    def register(self, detector: Detector) -> None:
        """Register a detector instance without modifying the decision engine."""
        self._detectors.append(detector)

    @property
    def detectors(self) -> tuple[Detector, ...]:
        """Return registered detectors in registration order."""
        return tuple(self._detectors)

    async def run_request_detectors(
        self, ctx: ToolCallContext, session: SessionState
    ) -> DetectorBatchResult:
        """Run all detectors on an incoming request concurrently with isolation."""
        tasks = [self._run_one_request(det, ctx, session) for det in self._detectors]
        results = await asyncio.gather(*tasks)
        return _collect_results(results)

    async def run_response_detectors(
        self, ctx: ToolCallContext, output: str, session: SessionState
    ) -> DetectorBatchResult:
        """Run all detectors on an outgoing tool response concurrently with isolation."""
        tasks = [self._run_one_response(det, ctx, output, session) for det in self._detectors]
        results = await asyncio.gather(*tasks)
        return _collect_results(results)

    async def _run_one_request(
        self, det: Detector, ctx: ToolCallContext, session: SessionState
    ) -> tuple[list[Signal], Signal | None]:
        t0 = time.perf_counter()
        try:
            sigs = await asyncio.wait_for(
                det.analyze_request(ctx, session), timeout=self._timeout_s
            )
            _record_detector_metrics(det.name, sigs, time.perf_counter() - t0)
            return sigs, None
        except TimeoutError:
            STAGE_LATENCY_SECONDS.labels(stage=f"detector.{det.name}").observe(
                time.perf_counter() - t0
            )
            return [], Signal(
                detector=det.name,
                category="detector_error",
                severity=0.6,
                confidence=1.0,
                evidence=f"Detector '{det.name}' timed out after {self._timeout_s:.2f}s",
                rule_id=f"det.{det.name}.timeout",
            )
        except Exception as exc:
            STAGE_LATENCY_SECONDS.labels(stage=f"detector.{det.name}").observe(
                time.perf_counter() - t0
            )
            return [], Signal(
                detector=det.name,
                category="detector_error",
                severity=0.6,
                confidence=1.0,
                evidence=f"Detector '{det.name}' raised {type(exc).__name__}",
                rule_id=f"det.{det.name}.error",
            )

    async def _run_one_response(
        self, det: Detector, ctx: ToolCallContext, output: str, session: SessionState
    ) -> tuple[list[Signal], Signal | None]:
        t0 = time.perf_counter()
        try:
            sigs = await asyncio.wait_for(
                det.analyze_response(ctx, output, session), timeout=self._timeout_s
            )
            _record_detector_metrics(det.name, sigs, time.perf_counter() - t0)
            return sigs, None
        except TimeoutError:
            return [], Signal(
                detector=det.name,
                category="detector_error",
                severity=0.5,
                confidence=1.0,
                evidence=f"Response detector '{det.name}' timed out",
                rule_id=f"det.{det.name}.response_timeout",
            )
        except Exception as exc:
            return [], Signal(
                detector=det.name,
                category="detector_error",
                severity=0.5,
                confidence=1.0,
                evidence=f"Response detector '{det.name}' raised {type(exc).__name__}",
                rule_id=f"det.{det.name}.response_error",
            )


def _record_detector_metrics(name: str, signals: list[Signal], elapsed: float) -> None:
    STAGE_LATENCY_SECONDS.labels(stage=f"detector.{name}").observe(elapsed)
    for sig in signals:
        DETECTOR_HITS_TOTAL.labels(detector=name, category=sig.category).inc()


def _collect_results(
    results: list[tuple[list[Signal], Signal | None]],
) -> DetectorBatchResult:
    signals: list[Signal] = []
    errors: list[Signal] = []
    for sigs, err in results:
        signals.extend(sigs)
        if err is not None:
            errors.append(err)
    return DetectorBatchResult(signals=tuple(signals), error_signals=tuple(errors))
