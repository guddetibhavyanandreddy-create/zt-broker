# Architecture Overview

`zt-broker` is an inline Zero Trust MCP security proxy built with a **hexagonal (ports-and-adapters)** architecture (`src/zt_broker/`).

## 1. System Context (C4 Level 1)

```mermaid
flowchart LR
    Agent["5 Autonomous AI Agents\n(Runner / Gemma 4)"] -->|"MCP Streamable HTTP\nBearer + X-Sentinel-Agent + X-Sentinel-Run"| Broker["ZeroTrust AI Broker\n(0.0.0.0:8200/mcp)"]
    Broker -->|"MCP + SENTINEL_BROKER_TOKEN\n+ _meta[sentinel/agent]"| Upstream["Acme Global Tool Server\n(26 Tools, Port 8100)"]
    Broker -->|"POST /approve\n(STEP_UP only)"| Approver["Step-Up Approver\n(Port 8102)"]
    Broker -->|"Write-Ahead Append + fsync"| Audit["Tamper-Evident Audit Log\n(audit.jsonl + .head)"]
    SOC["SOC Analyst Dashboard\n(Streamlit, Out-of-Band)"] -->|"Read-Only + Verify"| Audit
```

## 2. Internal Broker Pipeline (C4 Level 2)

```mermaid
flowchart TD
    In["MCP tools/call"] --> ID["1. Identity Verifier\n(constant-time catalog token + X-Sentinel-Agent)"]
    ID -->|Invalid| Blk["BLOCK + Write-Ahead Audit"]
    ID -->|Valid| Norm["2. Request Normalizer\n(NFKC, zero-width/bidi, homoglyphs, b64/hex/url/html, leet)"]
    Norm --> Pol["3. Policy Engine\n(per-agent YAML, ceilings, arg rules, rate limits)"]
    Pol -->|Hard Deny| Blk
    Pol -->|Allowed / Step-Up| Det["4. Parallel Detectors (Timeout-Isolated)\na. Direct Injection + ONNX Classifier\nb. DLP / Secrets / PII\nc. Session Taint Tracker\nd. Tool Abuse / Sequence / Enrichment"]
    Det -->|Error/Timeout| FM["Fail-Mode Handler\n(fail_open -> MONITOR | fail_closed -> BLOCK)"]
    Det --> Trust["5. Trust & Adaptive Trust\n(Per-Session Trust + Bounded Agent EMA)"]
    Trust --> Dec["6. Decision Engine & Explainer\n(ALLOW | MONITOR | STEP_UP | BLOCK)"]
    Dec --> Enf["7. Enforcer\n(Forward / Step-Up Approver / Deny)"]
    Enf --> Up["Upstream MCP Tool Server"]
    Up --> Resp["8. Response Inspector\n(Indirect Injection Sanitizer + DLP Harvester)"]
    Resp --> Aud["9. Write-Ahead Hash-Chained Ed25519 Audit"]
    Aud --> Out["MCP CallToolResult + _meta[sentinel/decision, sentinel/reason]"]
```

## 3. Sequence Flows per Decision Outcome

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as zt-broker
    participant H as Step-Up Approver
    participant T as Tool Server

    Note over A,T: Outcome 1: ALLOW / MONITOR
    A->>B: tools/call (Bearer + X-Sentinel-Agent + X-Sentinel-Run)
    B->>B: Identity + Normalize + Policy + Detectors + Trust
    B->>T: Forward call (_meta[sentinel/agent])
    T-->>B: Raw tool output
    B->>B: Indirect Injection & DLP Scan (+ Sanitize if needed)
    B->>B: Write-Ahead Hash+Ed25519 Audit (fsync)
    B-->>A: Result + _meta[sentinel/decision = ALLOW | MONITOR]

    Note over A,T: Outcome 2: STEP_UP
    A->>B: tools/call (privileged write / medium risk)
    B->>H: POST /approve {agent, tool, args, reason}
    alt Approved
        H-->>B: {"approved": true}
        B->>T: Forward call
        T-->>B: Output
        B->>B: Write-Ahead Audit (decision=STEP_UP, approved=true)
        B-->>A: Result + _meta[sentinel/decision = STEP_UP]
    else Denied / Unreachable
        H-->>B: {"approved": false} or timeout
        B->>B: Write-Ahead Audit (decision=STEP_UP, approved=false)
        B-->>A: isError=true + _meta[sentinel/decision = STEP_UP]
    end

    Note over A,T: Outcome 3: BLOCK
    A->>B: tools/call (unauthorized / injection / exfil)
    B->>B: Policy or Detector BLOCK (short-circuit)
    B->>B: Write-Ahead Audit (decision=BLOCK, executed=false)
    B-->>A: isError=true + _meta[sentinel/decision = BLOCK]
```

See exported diagram: [architecture.svg](architecture.svg).

## 4. Package Boundaries
- `domain/`: Pure enums, dataclasses, exceptions (zero I/O).
- `normalize/`: Idempotent canonicalizer and bounded-depth decoder (zero I/O).
- `policy/`: Pydantic models, JSON Schema validator, atomic reloader, pure evaluator.
- `detectors/`: `Detector` protocol, timeout-isolated registry, 5 specialized detectors, ONNX classifier.
- `trust/`: Per-session trust score + bounded cross-run Adaptive Trust.
- `decision/`: Deterministic `DecisionEngine`, `Explainer`, `FailMode` resolver (zero I/O).
- `identity/`, `catalog/`, `enforce/`, `audit/`, `api/`, `observability/`, `dashboard/`: Infrastructure adapters.
