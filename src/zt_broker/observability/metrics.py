# SPDX-License-Identifier: Apache-2.0
"""Prometheus metrics aligned with ECS/SIEM naming conventions."""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram, generate_latest

DECISIONS_TOTAL = Counter(
    "zt_broker_decisions_total",
    "Total broker tool-call decisions by outcome and agent.",
    labelnames=("decision", "agent", "action"),
)

DETECTOR_HITS_TOTAL = Counter(
    "zt_broker_detector_hits_total",
    "Total detector signal hits by detector and category.",
    labelnames=("detector", "category"),
)

STAGE_LATENCY_SECONDS = Histogram(
    "zt_broker_stage_latency_seconds",
    "Latency distribution per pipeline stage in seconds.",
    labelnames=("stage",),
    buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
)

AGENT_TRUST_SCORE = Gauge(
    "zt_broker_agent_trust_score",
    "Current trust score (0-100) per agent.",
    labelnames=("agent",),
)

POLICY_VERSION = Gauge(
    "zt_broker_policy_version",
    "Monotonic counter incremented on every validated policy reload.",
)


def render_prometheus_metrics() -> bytes:
    """Serialize Prometheus metrics in text exposition format."""
    return generate_latest()
