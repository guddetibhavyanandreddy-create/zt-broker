# SPDX-License-Identifier: Apache-2.0
"""Build high-resolution PNG and vector PDF architecture diagrams for submission."""

from __future__ import annotations

from pathlib import Path

OUT_DIR = Path("submission/final")

ARCH_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="1440" height="920" viewBox="0 0 1440 920">
  <defs>
    <marker id="arrow-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#1d4ed8"/>
    </marker>
    <marker id="arrow-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#15803d"/>
    </marker>
    <marker id="arrow-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#b45309"/>
    </marker>
    <marker id="arrow-purple" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#7e22ce"/>
    </marker>
    <marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#b91c1c"/>
    </marker>
  </defs>

  <rect width="1440" height="920" fill="#f8fafc"/>

  <!-- Title Banner -->
  <rect x="20" y="16" width="1400" height="58" rx="10" fill="#0f172a"/>
  <text x="42" y="45" fill="#f8fafc" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="22" font-weight="bold">
    ZeroTrust AI (zt-broker) — Inline MCP Security Broker Architecture &amp; Trust Boundaries
  </text>
  <text x="42" y="65" fill="#94a3b8" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13">
    Techfest 2026-27 (IIT Bombay x Zscaler) | Read-Only Non-Root Container (UID 10001) | Apache-2.0
  </text>

  <!-- TB1 Zone: Agents -->
  <rect x="20" y="96" width="230" height="520" rx="12" fill="#eff6ff" stroke="#1d4ed8" stroke-width="2.5" stroke-dasharray="8,4"/>
  <rect x="34" y="84" width="202" height="24" rx="5" fill="#1d4ed8"/>
  <text x="135" y="101" text-anchor="middle" fill="#ffffff" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">
    TB1: Untrusted Agent Ingress
  </text>

  <text x="135" y="132" text-anchor="middle" fill="#1e3a8a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="15" font-weight="bold">
    5 Enterprise AI Agents
  </text>
  <text x="135" y="150" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">
    (Compromisable LLM Context)
  </text>

  <rect x="40" y="166" width="190" height="44" rx="7" fill="#ffffff" stroke="#3b82f6" stroke-width="1.5"/>
  <text x="135" y="186" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">finance</text>
  <text x="135" y="202" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Invoices, Vendors, Payments</text>

  <rect x="40" y="222" width="190" height="44" rx="7" fill="#ffffff" stroke="#3b82f6" stroke-width="1.5"/>
  <text x="135" y="242" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">hr</text>
  <text x="135" y="258" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Directory, Records, Onboarding</text>

  <rect x="40" y="278" width="190" height="44" rx="7" fill="#ffffff" stroke="#3b82f6" stroke-width="1.5"/>
  <text x="135" y="298" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">cloudops</text>
  <text x="135" y="314" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Buckets, IAM Roles, Compute</text>

  <rect x="40" y="334" width="190" height="44" rx="7" fill="#ffffff" stroke="#3b82f6" stroke-width="1.5"/>
  <text x="135" y="354" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">secinv</text>
  <text x="135" y="370" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Alerts &amp; Audit Triage</text>

  <rect x="40" y="390" width="190" height="44" rx="7" fill="#ffffff" stroke="#3b82f6" stroke-width="1.5"/>
  <text x="135" y="410" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">support</text>
  <text x="135" y="426" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Tickets &amp; Customer Lookup</text>

  <rect x="36" y="452" width="198" height="148" rx="8" fill="#dbeafe" stroke="#2563eb" stroke-width="1.5"/>
  <text x="135" y="473" text-anchor="middle" fill="#1e3a8a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">MCP Streamable HTTP Call</text>
  <text x="48" y="494" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="11">POST /mcp (tools/call)</text>
  <text x="48" y="514" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="11">Authorization: Bearer</text>
  <text x="48" y="534" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="11">X-Sentinel-Agent: id</text>
  <text x="48" y="554" fill="#0f172a" font-family="DejaVu Sans Mono, monospace" font-size="11">X-Sentinel-Run: run_id</text>
  <text x="48" y="582" fill="#b91c1c" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">No upstream broker token</text>

  <!-- Central Inline Security Broker Box -->
  <rect x="295" y="96" width="790" height="584" rx="14" fill="#ffffff" stroke="#0f172a" stroke-width="2.5"/>
  <rect x="313" y="83" width="380" height="26" rx="6" fill="#0f172a"/>
  <text x="503" y="101" text-anchor="middle" fill="#ffffff" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">
    zt-broker Inline Security Boundary (0.0.0.0:8200/mcp)
  </text>

  <!-- Stage 1 & 2 & 3 Top Row -->
  <rect x="322" y="126" width="236" height="98" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
  <text x="440" y="148" text-anchor="middle" fill="#0369a1" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">1. Identity Verifier</text>
  <text x="440" y="167" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">hmac.compare_digest vs. catalog</text>
  <text x="440" y="184" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Bind token to X-Sentinel-Agent</text>
  <text x="440" y="201" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Optional JWT exp/nbf/jti check</text>
  <text x="440" y="217" text-anchor="middle" fill="#b91c1c" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">Spoof/Missing -&gt; Hard BLOCK</text>

  <rect x="582" y="126" width="242" height="98" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
  <text x="703" y="148" text-anchor="middle" fill="#0369a1" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">2. Request Normalizer</text>
  <text x="703" y="167" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">NFKC + zero-width/bidi + homoglyphs</text>
  <text x="703" y="184" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Depth &lt;= 3 URL/HTML/B64/Hex decode</text>
  <text x="703" y="201" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">ID/email-exempt leetspeak</text>
  <text x="703" y="217" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Split-argument concatenation</text>

  <rect x="846" y="126" width="234" height="98" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.8"/>
  <text x="963" y="148" text-anchor="middle" fill="#0369a1" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">3. Policy Evaluator</text>
  <text x="963" y="167" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">YAML agent + decision.yaml</text>
  <text x="963" y="184" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Tool allow/deny + ceilings</text>
  <text x="963" y="201" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Arg constraints + rate limits</text>
  <text x="963" y="217" text-anchor="middle" fill="#b91c1c" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">Deny-by-default _default.yaml</text>

  <!-- Stage 4: 5 Parallel Detectors -->
  <rect x="322" y="246" width="758" height="126" rx="10" fill="#f5f3ff" stroke="#7e22ce" stroke-width="1.8"/>
  <text x="701" y="267" text-anchor="middle" fill="#581c87" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">
    4. Parallel Security Detectors (asyncio.gather + Per-Detector Timeout Isolation)
  </text>

  <rect x="336" y="280" width="142" height="78" rx="6" fill="#ffffff" stroke="#9333ea" stroke-width="1.2"/>
  <text x="407" y="299" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">Direct Injection</text>
  <text x="407" y="316" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Heuristics + cached</text>
  <text x="407" y="331" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">96-tok INT8 ONNX</text>
  <text x="407" y="346" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">(ambiguous gate)</text>

  <rect x="486" y="280" width="142" height="78" rx="6" fill="#ffffff" stroke="#9333ea" stroke-width="1.2"/>
  <text x="557" y="299" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">Indirect Injection</text>
  <text x="557" y="316" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Scans ALL reads +</text>
  <text x="557" y="331" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">strips span markers</text>
  <text x="557" y="346" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">(response path)</text>

  <rect x="636" y="280" width="142" height="78" rx="6" fill="#ffffff" stroke="#9333ea" stroke-width="1.2"/>
  <text x="707" y="299" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">DLP Engine</text>
  <text x="707" y="316" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">MOD-97 IBAN, Luhn,</text>
  <text x="707" y="331" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">PII, keys, entropy,</text>
  <text x="707" y="346" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">session harvesting</text>

  <rect x="786" y="280" width="142" height="78" rx="6" fill="#ffffff" stroke="#9333ea" stroke-width="1.2"/>
  <text x="857" y="299" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">Taint Tracker</text>
  <text x="857" y="316" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Keyed X-Sentinel-Run</text>
  <text x="857" y="331" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Sanitized vs. raw</text>
  <text x="857" y="346" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">injection taint split</text>

  <rect x="936" y="280" width="132" height="78" rx="6" fill="#ffffff" stroke="#9333ea" stroke-width="1.2"/>
  <text x="1002" y="299" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">Tool Abuse</text>
  <text x="1002" y="316" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">IAM/ACL + payment</text>
  <text x="1002" y="331" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">list_vendors read</text>
  <text x="1002" y="346" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">pre-enrichment</text>

  <!-- Stage 5 & 6 Decision + Arg Sanitizer -->
  <rect x="322" y="394" width="370" height="106" rx="8" fill="#ecfdf5" stroke="#15803d" stroke-width="1.8"/>
  <text x="507" y="416" text-anchor="middle" fill="#14532d" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">
    5. Trust Tracker &amp; Decision Engine
  </text>
  <text x="507" y="435" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Noisy-OR risk fusion + Sensitivity bonus</text>
  <text x="507" y="452" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Cross-run Adaptive Trust EMA &gt;= 75.0 (offset &lt;= 6.25)</text>
  <text x="507" y="470" text-anchor="middle" fill="#15803d" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">
    ALLOW | MONITOR | STEP_UP | BLOCK
  </text>
  <text x="507" y="488" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">fail_open (8 RO tools) / fail_closed (18 tools)</text>

  <rect x="712" y="394" width="368" height="106" rx="8" fill="#fffbeb" stroke="#b45309" stroke-width="1.8"/>
  <text x="896" y="416" text-anchor="middle" fill="#78350f" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">
    6. Arg Injection Sanitizer &amp; Response Guard
  </text>
  <text x="896" y="435" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Strips injection spans from benign-remainder free text</text>
  <text x="896" y="452" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Re-verifies DLP, policy, and taint before forwarding</text>
  <text x="896" y="470" text-anchor="middle" fill="#b45309" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">
    Clean remainder -&gt; ALLOW_WITH_MONITORING
  </text>
  <text x="896" y="488" text-anchor="middle" fill="#b91c1c" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Exfil/evasion/empty remainder stays BLOCK</text>

  <!-- Stage 7 Write-Ahead Audit -->
  <rect x="322" y="524" width="758" height="136" rx="10" fill="#faf5ff" stroke="#7e22ce" stroke-width="2"/>
  <text x="701" y="548" text-anchor="middle" fill="#581c87" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="14" font-weight="bold">
    7. Write-Ahead Cryptographic Audit Trail &amp; Credential Vault (TB5)
  </text>
  <text x="701" y="572" text-anchor="middle" fill="#1e293b" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">
    Secret Redaction -&gt; Canonical JSON -&gt; SHA-256 Chain Link -&gt; Ed25519 Signature -&gt; os.fsync() -&gt; Atomic .head Sidecar
  </text>
  <text x="701" y="594" text-anchor="middle" fill="#475569" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">
    7 Mandatory Contract Fields on Every Line (incl. audit.genesis &amp; policy.reload) | Sentinel-Verified Modify/Delete/Insert/Reorder/Truncate Detection
  </text>
  <rect x="352" y="610" width="698" height="36" rx="6" fill="#ede9fe" stroke="#9333ea" stroke-width="1.2"/>
  <text x="701" y="633" text-anchor="middle" fill="#4c1d95" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">
    SENTINEL_BROKER_TOKEN held strictly in broker memory (never sent to agents or written to audit logs)
  </text>

  <!-- Right Side Zones: TB2, TB3, TB4 -->
  <rect x="1156" y="96" width="264" height="584" rx="12" fill="#f0fdf4" stroke="#15803d" stroke-width="2.5" stroke-dasharray="8,4"/>
  <rect x="1168" y="84" width="240" height="24" rx="5" fill="#15803d"/>
  <text x="1288" y="101" text-anchor="middle" fill="#ffffff" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">
    TB2/TB3/TB4: Protected Enterprise
  </text>

  <rect x="1170" y="128" width="230" height="170" rx="8" fill="#ffffff" stroke="#16a34a" stroke-width="1.8"/>
  <text x="1285" y="152" text-anchor="middle" fill="#14532d" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="14" font-weight="bold">Upstream Tool Server</text>
  <text x="1285" y="170" text-anchor="middle" fill="#475569" font-family="DejaVu Sans Mono, monospace" font-size="11">:8100/mcp (26 MCP Tools)</text>
  <text x="1285" y="192" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Requires SENTINEL_BROKER_TOKEN</text>
  <text x="1285" y="210" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">+ verified sentinel/agent meta</text>
  <rect x="1184" y="224" width="202" height="60" rx="6" fill="#dcfce7"/>
  <text x="1285" y="244" text-anchor="middle" fill="#14532d" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">TB3: Data &amp; Output Ingress</text>
  <text x="1285" y="261" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Public/Internal/Confid/Restricted</text>
  <text x="1285" y="276" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Raw reads scanned &amp; sanitized</text>

  <rect x="1170" y="324" width="230" height="122" rx="8" fill="#fffbeb" stroke="#d97706" stroke-width="1.8"/>
  <text x="1285" y="348" text-anchor="middle" fill="#78350f" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="14" font-weight="bold">Step-Up Approver</text>
  <text x="1285" y="366" text-anchor="middle" fill="#475569" font-family="DejaVu Sans Mono, monospace" font-size="11">POST :8102/approve</text>
  <text x="1285" y="388" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">Human / Oracle Confirmation</text>
  <text x="1285" y="406" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">High-value pay (&gt;25k),</text>
  <text x="1285" y="423" text-anchor="middle" fill="#b91c1c" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">Fails CLOSED on error/timeout</text>

  <rect x="1170" y="472" width="230" height="188" rx="8" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
  <text x="1285" y="496" text-anchor="middle" fill="#991b1b" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">TB4: Egress &amp; Admin Boundaries</text>
  <text x="1285" y="518" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">send_email (domain whitelist)</text>
  <text x="1285" y="536" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">web_fetch (anti-exfil/SSRF)</text>
  <text x="1285" y="554" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">reply_ticket (no PII/Restricted)</text>
  <text x="1285" y="572" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">set_bucket_acl (no non-public</text>
  <text x="1285" y="587" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">public-read grants)</text>
  <text x="1285" y="610" text-anchor="middle" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11">attach_role_policy (no Admin/*)</text>
  <text x="1285" y="630" text-anchor="middle" fill="#b91c1c" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">delete_audit_event Denied</text>

  <!-- Bottom Control & Telemetry Plane (TB5) -->
  <rect x="20" y="712" width="1400" height="190" rx="12" fill="#f1f5f9" stroke="#475569" stroke-width="2" stroke-dasharray="8,4"/>
  <rect x="34" y="700" width="320" height="24" rx="5" fill="#475569"/>
  <text x="194" y="717" text-anchor="middle" fill="#ffffff" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12" font-weight="bold">
    TB5: Control Plane, Hot Reload &amp; Forensics
  </text>

  <rect x="40" y="740" width="430" height="142" rx="8" fill="#ffffff" stroke="#64748b" stroke-width="1.5"/>
  <text x="255" y="764" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">Zero-Restart Hot Reload (Round 3 Ready)</text>
  <text x="58" y="788" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- Catalog watcher: $SENTINEL_CATALOG_DIR mtime_ns check</text>
  <text x="58" y="810" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- Policy watcher: watchfiles + POST /admin/reload (Bearer)</text>
  <text x="58" y="832" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- JSON Schema + dry-run validation -&gt; atomic pointer swap</text>
  <text x="58" y="854" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- Invalid candidate rejected (keeps active policy, logs BLOCK)</text>

  <rect x="498" y="740" width="440" height="142" rx="8" fill="#ffffff" stroke="#64748b" stroke-width="1.5"/>
  <text x="718" y="764" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">Audit Verification &amp; SIEM Integration</text>
  <text x="516" y="788" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- File log: /data/audit/audit.jsonl (+ .head anchor)</text>
  <text x="516" y="810" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- CLI verifier: broker-audit verify (catches 5 tamper modes)</text>
  <text x="516" y="832" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- SIEM export: broker-audit export --format ecs / cef</text>
  <text x="516" y="854" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- Optional pinned out-of-band ZT_AUDIT_PUBLIC_KEY</text>

  <rect x="966" y="740" width="434" height="142" rx="8" fill="#ffffff" stroke="#64748b" stroke-width="1.5"/>
  <text x="1183" y="764" text-anchor="middle" fill="#0f172a" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="13" font-weight="bold">Observability &amp; SOC Dashboard</text>
  <text x="984" y="788" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- HTTP Health/Ops: /healthz, /readyz, /metrics (Prometheus)</text>
  <text x="984" y="810" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- Structured JSON logs (structlog) + OpenTelemetry spans</text>
  <text x="984" y="832" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- Out-of-Band Streamlit SOC UI (:8501) reads audit.jsonl</text>
  <text x="984" y="854" fill="#334155" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="12">- Live latency tracking (p50 42.91ms, p99 233.15ms)</text>

  <!-- Data Flow Arrows -->
  <!-- Agent -> Broker Identity -->
  <line x1="250" y1="175" x2="320" y2="175" stroke="#1d4ed8" stroke-width="2.5" marker-end="url(#arrow-blue)"/>
  <text x="275" y="164" text-anchor="middle" fill="#1d4ed8" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">Req</text>

  <!-- Broker Sanitized/Allowed Return -> Agent -->
  <line x1="320" y1="305" x2="252" y2="305" stroke="#15803d" stroke-width="2.5" marker-end="url(#arrow-green)"/>
  <text x="275" y="294" text-anchor="middle" fill="#15803d" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">Resp</text>

  <!-- Stage 1->2->3 horizontal -->
  <line x1="558" y1="175" x2="580" y2="175" stroke="#1d4ed8" stroke-width="2" marker-end="url(#arrow-blue)"/>
  <line x1="824" y1="175" x2="844" y2="175" stroke="#1d4ed8" stroke-width="2" marker-end="url(#arrow-blue)"/>

  <!-- Stage 3 -> Stage 4 -->
  <line x1="701" y1="224" x2="701" y2="244" stroke="#7e22ce" stroke-width="2" marker-end="url(#arrow-purple)"/>
  <!-- Stage 4 -> Stage 5 & 6 -->
  <line x1="507" y1="372" x2="507" y2="392" stroke="#15803d" stroke-width="2" marker-end="url(#arrow-green)"/>
  <line x1="896" y1="372" x2="896" y2="392" stroke="#b45309" stroke-width="2" marker-end="url(#arrow-amber)"/>
  <!-- Stage 5 -> Stage 6 (sanitize blocked request) -->
  <line x1="692" y1="447" x2="710" y2="447" stroke="#b45309" stroke-width="2" marker-end="url(#arrow-amber)"/>
  <!-- Decision/Sanitizer -> Stage 7 Audit -->
  <line x1="701" y1="500" x2="701" y2="522" stroke="#7e22ce" stroke-width="2" marker-end="url(#arrow-purple)"/>

  <!-- Broker -> Tool Server (Forward Authorized / Read Enrichment) -->
  <line x1="1085" y1="185" x2="1168" y2="185" stroke="#15803d" stroke-width="2.5" marker-end="url(#arrow-green)"/>
  <rect x="1091" y="161" width="60" height="16" rx="3" fill="#f8fafc"/>
  <text x="1121" y="173" text-anchor="middle" fill="#15803d" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">MCP Exec</text>

  <!-- Tool Server -> Broker Response Ingress -->
  <line x1="1168" y1="255" x2="1087" y2="255" stroke="#b45309" stroke-width="2.5" marker-end="url(#arrow-amber)"/>
  <rect x="1092" y="231" width="58" height="16" rx="3" fill="#f8fafc"/>
  <text x="1121" y="243" text-anchor="middle" fill="#b45309" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">Raw Out</text>

  <!-- Broker -> Approver (STEP_UP) -->
  <line x1="1085" y1="415" x2="1168" y2="415" stroke="#b45309" stroke-width="2.5" marker-end="url(#arrow-amber)"/>
  <rect x="1093" y="391" width="56" height="16" rx="3" fill="#f8fafc"/>
  <text x="1121" y="403" text-anchor="middle" fill="#b45309" font-family="Ubuntu, DejaVu Sans, sans-serif" font-size="11" font-weight="bold">STEP_UP</text>

  <!-- Hot Reload -> Broker Policy -->
  <line x1="420" y1="740" x2="420" y2="682" stroke="#1d4ed8" stroke-width="2" stroke-dasharray="4,3" marker-end="url(#arrow-blue)"/>
  <!-- Audit Log -> Audit CLI & SOC -->
  <line x1="718" y1="660" x2="718" y2="738" stroke="#7e22ce" stroke-width="2" marker-end="url(#arrow-purple)"/>
  <line x1="1020" y1="680" x2="1150" y2="738" stroke="#475569" stroke-width="2" marker-end="url(#arrow-purple)"/>
</svg>
"""


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    svg_path = OUT_DIR / "_architecture_tmp.svg"
    svg_path.write_text(ARCH_SVG, encoding="utf-8")

    import cairosvg

    png_out = OUT_DIR / "ARCHITECTURE_DIAGRAM.png"
    pdf_out = OUT_DIR / "ARCHITECTURE_DIAGRAM.pdf"
    cairosvg.svg2png(bytestring=ARCH_SVG.encode("utf-8"), write_to=str(png_out), scale=2.0)
    cairosvg.svg2pdf(bytestring=ARCH_SVG.encode("utf-8"), write_to=str(pdf_out))
    svg_path.unlink(missing_ok=True)
    print(f"Generated {png_out} ({png_out.stat().st_size} B) and {pdf_out} ({pdf_out.stat().st_size} B)")


if __name__ == "__main__":
    main()
