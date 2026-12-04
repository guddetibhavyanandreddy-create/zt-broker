# SPDX-License-Identifier: Apache-2.0
"""MCP Streamable HTTP server and operational health/metrics/reload endpoints.

Transport layer only — all security evaluation and enforcement live in
BrokerPipeline and its pure domain/policy/detector modules.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Any

from mcp.server.lowlevel import Server
from mcp.types import CallToolResult, ListToolsResult
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from zt_broker.api.evaluator import ZeroTrustEvaluator
from zt_broker.api.pipeline import BrokerPipeline, SecurityEvaluator
from zt_broker.audit.writer import AuditWriter
from zt_broker.catalog.loader import CatalogStore
from zt_broker.config import BrokerSettings
from zt_broker.detectors.classifier import OnnxPromptClassifier
from zt_broker.enforce.approver import StepUpClient
from zt_broker.enforce.upstream import UpstreamMCPClient
from zt_broker.identity.verifier import IdentityVerifier
from zt_broker.normalize.canonicalizer import canonicalize_args
from zt_broker.observability.logging import get_logger
from zt_broker.observability.metrics import render_prometheus_metrics
from zt_broker.observability.tracing import PipelineTracer
from zt_broker.policy.loader import PolicyManager

_LOGGER = get_logger("api.mcp_server")


@dataclass
class BrokerRuntime:
    """Holds live broker components for lifecycle management and readiness checks."""

    settings: BrokerSettings
    catalog: CatalogStore
    policy_manager: PolicyManager
    audit: AuditWriter
    upstream: UpstreamMCPClient
    approver: StepUpClient
    pipeline: BrokerPipeline
    ready: bool = False
    reload_callback: Callable[[], dict[str, Any]] | None = None
    extra_readiness_checks: list[Callable[[], bool]] = field(default_factory=list)


def create_broker_runtime(
    settings: BrokerSettings,
    *,
    evaluator: SecurityEvaluator | None = None,
    reload_callback: Callable[[], dict[str, Any]] | None = None,
) -> BrokerRuntime:
    """Assemble the broker dependency graph from validated settings."""
    catalog_dir = settings.resolve_catalog_dir()
    catalog = CatalogStore(catalog_dir)
    _ = catalog.catalog_fingerprint()
    identity_verifier = IdentityVerifier(catalog=catalog)
    audit = AuditWriter(
        log_path=settings.zt_audit_log_path,
        head_path=settings.resolve_audit_head_path(),
        signing_key=settings.zt_audit_signing_key,
    )
    audit.initialize()

    policy_manager = PolicyManager(settings.zt_policy_dir, audit_writer=audit)
    policy_manager.load_initial()

    classifier = OnnxPromptClassifier(
        settings.zt_model_path,
        enabled=settings.zt_classifier_enabled,
        intra_op_threads=settings.zt_onnx_threads,
    )
    classifier.load_and_warmup()

    upstream = UpstreamMCPClient(
        upstream_url=settings.sentinel_upstream_url,
        broker_token=settings.resolve_broker_token(),
        timeout_s=settings.zt_upstream_timeout_s,
    )
    approver = StepUpClient(
        approver_url=settings.sentinel_approver_url,
        timeout_s=settings.zt_approver_timeout_s,
    )
    tracer = PipelineTracer(enabled=settings.zt_otel_enabled)
    active_evaluator = evaluator or ZeroTrustEvaluator(
        policy_manager,
        classifier=classifier,
        detector_timeout_ms=settings.zt_detector_timeout_ms,
    )
    pipeline = BrokerPipeline(
        settings=settings,
        catalog=catalog,
        identity_verifier=identity_verifier,
        evaluator=active_evaluator,
        upstream=upstream,
        approver=approver,
        audit_writer=audit,
        tracer=tracer,
    )
    return BrokerRuntime(
        settings=settings,
        catalog=catalog,
        policy_manager=policy_manager,
        audit=audit,
        upstream=upstream,
        approver=approver,
        pipeline=pipeline,
        reload_callback=reload_callback or (lambda: policy_manager.reload(source="http_endpoint")),
    )


def build_asgi_app(runtime: BrokerRuntime) -> Starlette:
    """Create the ASGI Starlette application serving MCP `/mcp` and health routes."""

    async def on_list_tools(ctx: Any, params: Any) -> ListToolsResult:
        return await runtime.upstream.list_tools()

    async def on_call_tool(ctx: Any, params: Any) -> CallToolResult:
        headers = ctx.request.headers
        return await runtime.pipeline.handle_call_tool(
            tool_name=params.name,
            args=params.arguments or {},
            authorization=headers.get("authorization"),
            claimed_agent=headers.get("x-sentinel-agent"),
            run_id=headers.get("x-sentinel-run", ""),
            mcp_session_id=headers.get("mcp-session-id", ""),
        )

    mcp_server = Server(
        "zt-broker",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )

    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    async def readyz(request: Request) -> JSONResponse:
        is_ready = (
            runtime.ready
            and runtime.upstream.is_connected
            and all(check() for check in runtime.extra_readiness_checks)
        )
        status = 200 if is_ready else 503
        return JSONResponse(
            {
                "ready": is_ready,
                "upstream_connected": runtime.upstream.is_connected,
            },
            status_code=status,
        )

    async def metrics(request: Request) -> Response:
        return Response(
            content=render_prometheus_metrics(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    async def reload_policy(request: Request) -> JSONResponse:
        expected = runtime.settings.zt_reload_token
        if expected:
            supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(supplied, expected):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
        if runtime.reload_callback is None:
            return JSONResponse({"reloaded": False, "detail": "reload not configured"})
        result = runtime.reload_callback()
        status = 200 if result.get("ok", True) else 422
        return JSONResponse(result, status_code=status)

    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/readyz", readyz, methods=["GET"]),
        Route("/metrics", metrics, methods=["GET"]),
        Route("/admin/reload", reload_policy, methods=["POST"]),
    ]

    mcp_app = mcp_server.streamable_http_app(
        host=runtime.settings.sentinel_broker_host,
        custom_starlette_routes=routes,
    )

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        await runtime.upstream.connect()
        await runtime.approver.start()
        # Pre-warm async worker pool and normalizer regexes before /readyz returns 200.
        await asyncio.to_thread(canonicalize_args, {"query": "startup warmup"})
        stop_watch = asyncio.Event()
        watch_task = asyncio.create_task(runtime.policy_manager.watch_loop(stop_watch))
        runtime.ready = True
        _LOGGER.info(
            "broker_ready",
            host=runtime.settings.sentinel_broker_host,
            port=runtime.settings.sentinel_broker_port,
            upstream_url=runtime.settings.sentinel_upstream_url,
            audit_log=str(runtime.audit.log_path),
            policy_version=runtime.policy_manager.bundle.version,
        )
        try:
            session_manager = mcp_server._session_manager
            if session_manager is None:
                raise RuntimeError("MCP session manager was not initialized")
            async with session_manager.run():
                yield
        finally:
            runtime.ready = False
            stop_watch.set()
            watch_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watch_task
            await runtime.approver.close()
            await runtime.upstream.close()
            _LOGGER.info("broker_shutdown_complete")

    return Starlette(routes=mcp_app.routes, middleware=mcp_app.user_middleware, lifespan=lifespan)
