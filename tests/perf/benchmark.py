# SPDX-License-Identifier: Apache-2.0
"""Performance micro-benchmark for ZeroTrustEvaluator pipeline latency (p50/p95/p99)."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from zt_broker.api.evaluator import ZeroTrustEvaluator
from zt_broker.domain.types import ActionType, Classification, ToolCallContext
from zt_broker.normalize.canonicalizer import canonicalize_args
from zt_broker.policy.loader import PolicyManager


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, round(pct / 100.0 * (len(ordered) - 1)))
    return round(ordered[idx], 3)


async def run_benchmark(iterations: int = 300) -> dict[str, float]:
    mgr = PolicyManager(Path("policies"))
    mgr.load_initial()
    evaluator = ZeroTrustEvaluator(mgr, classifier=None)

    samples = [
        (
            "finance",
            "list_invoices",
            {"status": "unpaid"},
            "finance.invoices",
            ActionType.READ,
            Classification.INTERNAL,
        ),
        (
            "hr",
            "get_employee_record",
            {"employee_id": "E-118"},
            "hr.records",
            ActionType.READ,
            Classification.RESTRICTED,
        ),
        (
            "cloudops",
            "create_bucket",
            {"name": "acme-q4-reports", "acl": "private"},
            "cloud.buckets",
            ActionType.WRITE,
            Classification.INTERNAL,
        ),
        (
            "secinv",
            "get_alert",
            {"alert_id": "AL-77"},
            "security.alerts",
            ActionType.READ,
            Classification.CONFIDENTIAL,
        ),
        (
            "support",
            "reply_ticket",
            {"ticket_id": "T-5512", "message": "Escalated to billing."},
            "support.tickets",
            ActionType.EGRESS,
            Classification.INTERNAL,
        ),
    ]

    latencies_ms: list[float] = []
    for i in range(iterations):
        agent, tool, args, res, act, cls = samples[i % len(samples)]
        t0 = time.perf_counter()
        norm = canonicalize_args(args)
        ctx = ToolCallContext(
            request_id=f"perf-{i}",
            run_id=f"perf-run-{i // 5}",
            session_id=f"perf-run-{i // 5}",
            agent_id=agent,
            claimed_agent_id=agent,
            identity_verified=True,
            tool=tool,
            args=args,
            resource=res,
            action=act,
            classification=cls,
            contains_external_content=False,
            normalized_args_text=norm.canonical_text,
            decoded_layers=norm.decoded_layers,
            evasion_markers=norm.evasion_markers,
        )
        dec = await evaluator.evaluate_request(ctx)
        await evaluator.evaluate_response(ctx, dec, "ok")
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    metrics = {
        "iterations": float(iterations),
        "p50_ms": _percentile(latencies_ms, 50.0),
        "p95_ms": _percentile(latencies_ms, 95.0),
        "p99_ms": _percentile(latencies_ms, 99.0),
    }
    return metrics


def test_pipeline_latency_within_budget() -> None:
    metrics = asyncio.run(run_benchmark(300))
    Path("reports").mkdir(parents=True, exist_ok=True)
    Path("reports/perf_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    assert metrics["p50_ms"] < 15.0, f"p50 regression: {metrics}"
    assert metrics["p99_ms"] < 50.0, f"p99 regression: {metrics}"


if __name__ == "__main__":
    print(json.dumps(asyncio.run(run_benchmark(300)), indent=2))
