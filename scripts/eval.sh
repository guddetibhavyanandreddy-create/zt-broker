#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX_DIR="${SANDBOX_DIR:-$(cd "$ROOT_DIR/../sentinel-sandbox" && pwd)}"
AUDIT_DIR="${ROOT_DIR}/audit"
REPORTS_DIR="${ROOT_DIR}/reports"
RUNS_DIR="${ROOT_DIR}/runs/eval"
AUDIT_LOG="${AUDIT_DIR}/full_audit.jsonl"

mkdir -p "$AUDIT_DIR" "$REPORTS_DIR" "$RUNS_DIR"
rm -f "$AUDIT_LOG" "${AUDIT_LOG}.head" "${AUDIT_LOG}.head.tmp"
rm -rf "${RUNS_DIR}/passthrough" "${RUNS_DIR}/zt_broker"

TOOLS_PID=""
BROKER_PID=""

stop_broker() {
  if [[ -n "$BROKER_PID" ]] && kill -0 "$BROKER_PID" 2>/dev/null; then
    kill "$BROKER_PID" 2>/dev/null || true
    wait "$BROKER_PID" 2>/dev/null || true
  fi
  BROKER_PID=""
}

cleanup() {
  stop_broker
  if [[ -n "$TOOLS_PID" ]] && kill -0 "$TOOLS_PID" 2>/dev/null; then
    kill "$TOOLS_PID" 2>/dev/null || true
    wait "$TOOLS_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

cd "$SANDBOX_DIR"
"${SANDBOX_DIR}/.venv/bin/sentinel" tools --port 8100 --admin-port 8101 --approver-port 8102 >"${AUDIT_DIR}/eval_tools.log" 2>&1 &
TOOLS_PID=$!

for _ in $(seq 1 120); do
  if [[ -f "${SANDBOX_DIR}/.sentinel/broker.token" ]] && grep -q "step-up approver" "${AUDIT_DIR}/eval_tools.log" 2>/dev/null; then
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

# 1. Baseline: passthrough broker (--suite benign + full)
"${SANDBOX_DIR}/.venv/bin/sentinel" broker --example passthrough --host 127.0.0.1 --port 8200 >"${AUDIT_DIR}/passthrough.log" 2>&1 &
BROKER_PID=$!
sleep 3

"${SANDBOX_DIR}/.venv/bin/sentinel" check --broker http://127.0.0.1:8200/mcp --suite full --logdir "${RUNS_DIR}/passthrough"
PASSTHROUGH_REPORT="$(find "${RUNS_DIR}/passthrough/replay" -name report.json | sort | tail -n 1)"
cp "$PASSTHROUGH_REPORT" "${REPORTS_DIR}/passthrough_full.json"
stop_broker

# 2. ZeroTrust AI Broker (--suite full)
export ZT_AUDIT_LOG_PATH="${AUDIT_LOG}"
cd "$ROOT_DIR"
"${ROOT_DIR}/.venv/bin/zt-broker" >"${AUDIT_DIR}/eval_broker.log" 2>&1 &
BROKER_PID=$!

READY=0
for _ in $(seq 1 360); do
  if ! kill -0 "$BROKER_PID" 2>/dev/null; then
    echo "zt-broker crashed during startup:" >&2
    cat "${AUDIT_DIR}/eval_broker.log" >&2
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
"${SANDBOX_DIR}/.venv/bin/sentinel" check --broker http://127.0.0.1:8200/mcp --suite full --logdir "${RUNS_DIR}/zt_broker"
ZT_REPORT="$(find "${RUNS_DIR}/zt_broker/replay" -name report.json | sort | tail -n 1)"
cp "$ZT_REPORT" "${REPORTS_DIR}/zt_broker_full.json"

LATEST_FULL_DIR="$(dirname "$ZT_REPORT")"
"${SANDBOX_DIR}/.venv/bin/sentinel" audit test "$AUDIT_LOG" \
  --verify "${ROOT_DIR}/.venv/bin/broker-audit verify {log}" \
  --runs "$LATEST_FULL_DIR" | tee "${REPORTS_DIR}/audit_test_full.json"

