# ADR 0001: Hexagonal Inline Pipeline Architecture

## Status
Accepted

## Context
The broker sits inline between autonomous AI agents and 26 MCP enterprise tools with a strict 30-second per-call timeout and zero-internet container runtime. We need strict testability without running the sandbox, zero coupling between transport and security logic, and pluggable detectors.

## Decision
We structure `src/zt_broker/` using hexagonal (ports-and-adapters) boundaries:
- **Pure core (`domain/`, `normalize/`, `policy/`, `detectors/`, `decision/`, `trust/`):** Zero network or filesystem I/O inside decision/detector evaluation so all core logic runs deterministically under unit, property, and red-team tests.
- **Ports (`SecurityEvaluator`, `Detector` protocol):** `DetectorRegistry` executes all registered detectors concurrently with per-detector `asyncio.wait_for` timeout isolation. Adding a new detector requires zero changes to `DecisionEngine`.
- **Adapters (`api/`, `enforce/`, `audit/`, `catalog/`):** MCP Streamable HTTP transport (`mcp.server.lowlevel.Server` + Starlette), pooled upstream MCP client, fail-closed step-up HTTP client, and write-ahead audit writer.

## Alternatives Considered
1. **Using `sentinel_sandbox.broker_kit` hooks directly:** Simpler initially, but couples business logic to synchronous `decide()`/`inspect()` hooks, omits fine-grained async per-detector timeouts, and makes standalone unit testing harder.
2. **Sidecar / out-of-band proxy:** Cannot enforce pre-execution `BLOCK` or `STEP_UP` or sanitize tool responses inline before the agent reads them.

## Consequences
- Every pipeline stage is independently benchmarked, traced, and tested.
- Core security modules achieve ~90%+ test coverage offline without starting the sandbox.
- Slightly more boilerplate at the adapter boundary (`api/evaluator.py`), offset by clean separation of concerns.
