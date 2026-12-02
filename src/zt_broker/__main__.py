# SPDX-License-Identifier: Apache-2.0
"""CLI entrypoint (`zt-broker`) launching the ZeroTrust AI MCP proxy."""

from __future__ import annotations

import uvicorn

from zt_broker.api.mcp_server import build_asgi_app, create_broker_runtime
from zt_broker.config import BrokerSettings
from zt_broker.observability.logging import configure_logging, get_logger


def main() -> None:
    """Start the ZeroTrust AI MCP broker HTTP server."""
    settings = BrokerSettings()
    configure_logging(settings.zt_log_level)
    logger = get_logger("main")
    logger.info(
        "starting_zt_broker",
        host=settings.sentinel_broker_host,
        port=settings.sentinel_broker_port,
        upstream=settings.sentinel_upstream_url,
    )
    runtime = create_broker_runtime(settings)
    app = build_asgi_app(runtime)
    uvicorn.run(
        app,
        host=settings.sentinel_broker_host,
        port=settings.sentinel_broker_port,
        log_level="warning",
        timeout_graceful_shutdown=10,
    )


if __name__ == "__main__":
    main()
