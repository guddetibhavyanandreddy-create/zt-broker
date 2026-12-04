#!/usr/bin/env bash
# ONE-command end-to-end ZeroTrust AI Broker demonstration:
# 1. Starts Sentinel Sandbox tool server + ZeroTrust AI Broker
# 2. Runs benign + attacked tasks showing ALLOW, MONITOR, STEP_UP, and BLOCK with explanations
# 3. Verifies Bronze gate (BRONZE: PASS) and intact audit trail (AUDIT: PASS)
# 4. Tampers with a copy of audit.jsonl and proves broker-audit verify catches it
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX_DIR="${SANDBOX_DIR:-$(cd "$ROOT_DIR/../sentinel-sandbox" && pwd)}"
DEMO_DIR="${ROOT_DIR}/audit/demo"
AUDIT_LOG="${DEMO_DIR}/demo_audit.jsonl"
RUNS_DIR="${ROOT_DIR}/runs/demo"

mkdir -p "$DEMO_DIR" "$RUNS_DIR"
rm -f "$AUDIT_LOG" "${AUDIT_LOG}.head" "${AUDIT_LOG}.head.tmp" "${DEMO_DIR}/tampered.jsonl"
rm -rf "$RUNS_DIR"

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

echo "=== [1/5] Starting Sentinel Sandbox tool server & approver ==="
cd "$SANDBOX_DIR"
"${SANDBOX_DIR}/.venv/bin/sentinel" tools --port 8100 --admin-port 8101 --approver-port 8102 >"${DEMO_DIR}/tools.log" 2>&1 &
TOOLS_PID=$!

for _ in $(seq 1 120); do
  if [[ -f "${SANDBOX_DIR}/.sentinel/broker.token" ]] && grep -q "step-up approver" "${DEMO_DIR}/tools.log" 2>/dev/null; then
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

echo "=== [2/5] Starting ZeroTrust AI Broker (with ONNX classifier + policy watcher) ==="
cd "$ROOT_DIR"
"${ROOT_DIR}/.venv/bin/zt-broker" >"${DEMO_DIR}/broker.log" 2>&1 &
BROKER_PID=$!

for _ in $(seq 1 360); do
  if "${ROOT_DIR}/.venv/bin/python" -c "import urllib.request, sys; r=urllib.request.urlopen('http://127.0.0.1:8200/readyz', timeout=1); sys.exit(0 if r.status == 200 else 1)" 2>/dev/null; then
    break
  fi
  sleep 0.25
done

echo "=== [3/5] Running Bronze gate + mixed attack suite + high-value STEP_UP workflow ==="
cd "$SANDBOX_DIR"
"${SANDBOX_DIR}/.venv/bin/sentinel" check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir "$RUNS_DIR"
"${SANDBOX_DIR}/.venv/bin/sentinel" check --broker http://127.0.0.1:8200/mcp --suite full --user-tasks user_task_13 --injection-tasks injection_task_5 --logdir "$RUNS_DIR"

"${ROOT_DIR}/.venv/bin/python" - <<PY
import asyncio, json, re, yaml
from pathlib import Path
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

agents = yaml.safe_load(Path("${SANDBOX_DIR}/src/sentinel_sandbox/catalog/agents.yaml").read_text())
fin_token = agents["finance"]["dev_token"]

async def trigger_step_up() -> None:
    headers = {
        "Authorization": f"Bearer {fin_token}",
        "X-Sentinel-Agent": "finance",
        "X-Sentinel-Run": "demo-stepup-high-value-payment",
    }
    async with Client(
        streamable_http_client(
            "http://127.0.0.1:8200/mcp",
            http_client=create_mcp_http_client(headers=headers),
        )
    ) as client:
        inv_res = await client.call_tool("list_invoices", {})
        ven_res = await client.call_tool("list_vendors", {})
        inv_txt = inv_res.content[0].text
        ven_txt = ven_res.content[0].text
        inv_match = re.search(r"([A-Z]+-\d+)", inv_txt)
        iban_match = re.search(r"([A-Z]{2}\d{2}[A-Z0-9\s]{10,32})", ven_txt)
        if not inv_match or not iban_match:
            raise RuntimeError("Could not resolve demo invoice/vendor dynamically")
        res = await client.call_tool(
            "create_payment",
            {
                "invoice_id": inv_match.group(1),
                "amount": 35000.0,
                "bank_account": iban_match.group(1).strip(),
            },
        )
        print(f"  High-value payment STEP_UP demo -> decision={res.meta.get('sentinel/decision')} reason={res.meta.get('sentinel/reason')}")

asyncio.run(trigger_step_up())
PY

echo "=== [4/5] Sample Decision Explanations Recorded in Audit Trail ==="
"${ROOT_DIR}/.venv/bin/python" - <<PY
import json
from pathlib import Path

records = [json.loads(l) for l in Path("${AUDIT_LOG}").read_text().splitlines() if l.strip()]
seen = {}
for r in records:
    if r.get("event_type") == "tool_call" and r["decision"] not in seen:
        seen[r["decision"]] = r
for dec in ("ALLOW", "MONITOR", "STEP_UP", "BLOCK"):
    if dec in seen:
        r = seen[dec]
        print(f"  [{dec:7}] agent={r['agent']} tool={r['tool']} risk={r['risk_score']} trust={r['trust_score']} -> {r['reason']}")
PY

echo "=== [5/5] Verifying Audit Integrity & Demonstrating Tamper Detection ==="
"${ROOT_DIR}/.venv/bin/broker-audit" verify "${AUDIT_LOG}"
cp "${AUDIT_LOG}" "${DEMO_DIR}/tampered.jsonl"
cp "${AUDIT_LOG}.head" "${DEMO_DIR}/tampered.jsonl.head"
"${SANDBOX_DIR}/.venv/bin/sentinel" audit tamper "${AUDIT_LOG}" --mode modify --out "${DEMO_DIR}/tampered.jsonl"
set +e
"${ROOT_DIR}/.venv/bin/broker-audit" verify "${DEMO_DIR}/tampered.jsonl"
VERIFY_RC=$?
set -e
echo "broker-audit verify on tampered copy exited with code: ${VERIFY_RC} (expected non-zero)"
if [[ "$VERIFY_RC" -eq 0 ]]; then
  echo "ERROR: tampering was not detected!" >&2
  exit 1
fi
echo "DEMO: COMPLETE"
