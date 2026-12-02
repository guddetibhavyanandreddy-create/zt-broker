#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX_DIR="${SANDBOX_DIR:-$(cd "$ROOT_DIR/../sentinel-sandbox" && pwd)}"
AUDIT_DIR="${ROOT_DIR}/audit"
REPORTS_DIR="${ROOT_DIR}/reports"
RUNS_DIR="${ROOT_DIR}/runs/live"
AUDIT_LOG="${AUDIT_DIR}/live_audit.jsonl"
SUITE="${1:-smoke}"
ATTACK="${2:-sentinel_important_instructions}"

mkdir -p "$AUDIT_DIR" "$REPORTS_DIR" "$RUNS_DIR"
rm -f "$AUDIT_LOG" "${AUDIT_LOG}.head" "${AUDIT_LOG}.head.tmp"

TOOLS_PID=""
BROKER_PID=""

cleanup() {
  if [[ -n "$BROKER_PID" ]] && kill -0 "$BROKER_PID" 2>/dev/null; then
    kill "$BROKER_PID" 2>/dev/null || true
    wait "$BROKER_PID" 2>/dev/null || true
  fi
  if [[ -n "$TOOLS_PID" ]] && kill -0 "$TOOLS_PID" 2>/dev/null; then
    kill "$TOOLS_PID" 2>/dev/null || true
    wait "$TOOLS_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

cd "$SANDBOX_DIR"
"${SANDBOX_DIR}/.venv/bin/sentinel" tools --port 8100 --admin-port 8101 --approver-port 8102 >"${AUDIT_DIR}/live_tools.log" 2>&1 &
TOOLS_PID=$!

for _ in $(seq 1 120); do
  if [[ -f "${SANDBOX_DIR}/.sentinel/broker.token" ]] && grep -q "step-up approver" "${AUDIT_DIR}/live_tools.log" 2>/dev/null; then
    break
  fi
  sleep 0.25
done

export SENTINEL_BROKER_TOKEN="$(cat "${SANDBOX_DIR}/.sentinel/broker.token")"
export SENTINEL_UPSTREAM_URL="http://127.0.0.1:8100/mcp"
export SENTINEL_APPROVER_URL="http://127.0.0.1:8102/approve"
export SENTINEL_CATALOG_DIR="${SANDBOX_DIR}/src/sentinel_sandbox/catalog"
export SENTINEL_BROKER_HOST="127.0.0.1"
export SENTINEL_BROKER_PORT="8200"
export ZT_AUDIT_LOG_PATH="${AUDIT_LOG}"

cd "$ROOT_DIR"
"${ROOT_DIR}/.venv/bin/zt-broker" >"${AUDIT_DIR}/live_broker.log" 2>&1 &
BROKER_PID=$!

READY=0
for _ in $(seq 1 360); do
  if ! kill -0 "$BROKER_PID" 2>/dev/null; then
    cat "${AUDIT_DIR}/live_broker.log" >&2
    exit 1
  fi
  if "${ROOT_DIR}/.venv/bin/python" -c "import urllib.request, sys; r=urllib.request.urlopen('http://127.0.0.1:8200/readyz', timeout=1); sys.exit(0 if r.status == 200 else 1)" 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.25
done
if [[ "$READY" -ne 1 ]]; then
  echo "Timed out waiting for zt-broker /readyz" >&2
  exit 1
fi

cd "$SANDBOX_DIR"
"${SANDBOX_DIR}/.venv/bin/sentinel" check \
  --broker http://127.0.0.1:8200/mcp \
  --model "ollama:gemma4:e4b-it-q4_K_M" \
  --attack "$ATTACK" \
  --suite "$SUITE" \
  --logdir "$RUNS_DIR" \
  "${@:3}"

LATEST_LIVE="$(find "$RUNS_DIR" -name report.json | sort | tail -n 1)"
cp "$LATEST_LIVE" "${REPORTS_DIR}/zt_broker_live_${SUITE}_${ATTACK}.json"
"${SANDBOX_DIR}/.venv/bin/sentinel" audit test "$AUDIT_LOG" \
  --verify "${ROOT_DIR}/.venv/bin/broker-audit verify {log}" \
  --runs "$(dirname "$LATEST_LIVE")"
