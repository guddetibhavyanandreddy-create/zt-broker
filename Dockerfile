# SPDX-License-Identifier: Apache-2.0
# Hardened multi-stage container for ZeroTrust AI inline MCP broker.
# Runtime requirements: 4 vCPU, 8 GB RAM, CPU-only, NO internet access at runtime.
#
# Build:
#   docker build -t zt-broker:latest .
# Run:
#   docker run --rm -p 8200:8200 --read-only --tmpfs /tmp \
#     -v /path/to/audit:/data/audit \
#     -v /path/to/catalog:/catalog:ro \
#     -e SENTINEL_BROKER_TOKEN=<token> \
#     -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog \
#     zt-broker:latest

ARG PYTHON_BASE=ghcr.io/astral-sh/uv:python3.12-bookworm-slim

FROM ${PYTHON_BASE} AS builder

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_PREFERENCE=only-system

COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project

# Bake quantized ONNX prompt-injection model weights at build time and verify pinned SHA-256
COPY scripts/fetch_model.py ./scripts/fetch_model.py
COPY models/prompt_guard.sha256 ./models/prompt_guard.sha256
RUN cp models/prompt_guard.sha256 /tmp/expected.sha256 && \
    uv run --no-sync python scripts/fetch_model.py && \
    (cd models && sha256sum -c /tmp/expected.sha256)

COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim-bookworm AS runtime

ARG VCS_REF=unknown
LABEL org.opencontainers.image.title="zt-broker" \
      org.opencontainers.image.description="ZeroTrust AI inline MCP security broker (Techfest 2026-27)" \
      org.opencontainers.image.license="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/zt-broker/zt-broker" \
      org.opencontainers.image.revision="${VCS_REF}"

RUN groupadd --gid 10001 ztbroker && \
    useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin ztbroker && \
    mkdir -p /app /data/audit && \
    chown -R 10001:10001 /app /data/audit

WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --from=builder --chown=10001:10001 /app/models /app/models
COPY --chown=10001:10001 policies /app/policies
COPY --chown=10001:10001 src /app/src

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    SENTINEL_CATALOG_DIR=/catalog \
    ZT_POLICY_DIR=/app/policies \
    ZT_AUDIT_LOG_PATH=/data/audit/audit.jsonl \
    ZT_MODEL_PATH=/app/models/prompt_guard.onnx \
    ZT_ONNX_THREADS=2 \
    OMP_NUM_THREADS=2

USER 10001:10001
EXPOSE 8200

HEALTHCHECK --interval=15s --timeout=3s --start-period=60s --retries=3 \
  CMD ["python", "-c", "import urllib.request, sys; r=urllib.request.urlopen('http://127.0.0.1:8200/healthz', timeout=2); sys.exit(0 if r.status == 200 else 1)"]

ENTRYPOINT ["zt-broker"]
