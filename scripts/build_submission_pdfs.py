# SPDX-License-Identifier: Apache-2.0
"""Generate competition submission A4 PDFs with >= 11pt fonts and verify layout invariants."""

from __future__ import annotations

import base64
from pathlib import Path

import cairosvg
import pymupdf
import weasyprint

ROOT = Path(__file__).resolve().parent.parent
FINAL_DIR = ROOT / "submission" / "final"
REPO_URL = "https://github.com/guddetibhavyanandreddy-create/zt-broker"
COMMIT_SHA = "26ffd08698c86eb6d02ddee684a302d0a280a7e0"

BASE_CSS = """
@page {
  size: A4 portrait;
  margin: 15mm 14mm 16mm 14mm;
  @bottom-left {
    content: "ZeroTrust AI (zt-broker) — IIT Bombay x Zscaler Techfest 2026-27";
    font-family: "Ubuntu", "DejaVu Sans", sans-serif;
    font-size: 11pt;
    color: #475569;
  }
  @bottom-right {
    content: "Page " counter(page) " of " counter(pages);
    font-family: "Ubuntu", "DejaVu Sans", sans-serif;
    font-size: 11pt;
    color: #475569;
  }
}
@page :first {
  margin-top: 13mm;
}
* {
  box-sizing: border-box;
}
body {
  font-family: "Ubuntu", "DejaVu Sans", sans-serif;
  font-size: 11pt;
  line-height: 1.38;
  color: #0f172a;
  margin: 0;
  padding: 0;
}
sub, sup {
  font-size: 11pt;
}
h1 {
  font-size: 17pt;
  line-height: 1.2;
  color: #0f172a;
  margin: 0 0 4pt 0;
  border-bottom: 2px solid #1d4ed8;
  padding-bottom: 4pt;
}
h2 {
  font-size: 13pt;
  line-height: 1.25;
  color: #1e3a8a;
  margin: 10pt 0 4pt 0;
  page-break-after: avoid;
}
h3 {
  font-size: 11.5pt;
  line-height: 1.25;
  color: #0f172a;
  margin: 7pt 0 3pt 0;
  page-break-after: avoid;
}
p {
  margin: 0 0 5pt 0;
  font-size: 11pt;
}
ul, ol {
  margin: 0 0 6pt 0;
  padding-left: 16pt;
  font-size: 11pt;
}
li {
  margin: 0 0 2.5pt 0;
  font-size: 11pt;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin: 5pt 0 7pt 0;
  font-size: 11pt;
  page-break-inside: avoid;
}
th, td {
  border: 1px solid #cbd5e1;
  padding: 3.5pt 5pt;
  text-align: left;
  vertical-align: top;
  font-size: 11pt;
}
th {
  background-color: #eff6ff;
  color: #1e3a8a;
  font-weight: 700;
}
tr:nth-child(even) td {
  background-color: #f8fafc;
}
code, pre {
  font-family: "DejaVu Sans Mono", monospace;
  font-size: 11pt;
  background-color: #f1f5f9;
  padding: 0 2pt;
  border-radius: 2pt;
}
pre {
  padding: 5pt 7pt;
  border-left: 3px solid #1d4ed8;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 4pt 0 6pt 0;
  page-break-inside: avoid;
}
.meta-line {
  font-size: 11pt;
  color: #334155;
  margin-bottom: 7pt;
}
.callout {
  background-color: #eff6ff;
  border-left: 3.5px solid #1d4ed8;
  padding: 5pt 8pt;
  margin: 5pt 0 7pt 0;
  font-size: 11pt;
  page-break-inside: avoid;
}
.fig {
  text-align: center;
  margin: 5pt 0 6pt 0;
  page-break-inside: avoid;
}
.fig img {
  max-width: 100%;
  height: auto;
  border: 1px solid #cbd5e1;
  border-radius: 4pt;
}
.caption {
  font-size: 11pt;
  color: #334155;
  margin-top: 2pt;
}
"""


def _b64_png(path: Path) -> str:
    return base64.b64encode(path.read_bytes()).decode("ascii")


def _render_svg_to_png_b64(svg_path: Path) -> str:
    png_bytes = cairosvg.svg2png(bytestring=svg_path.read_bytes(), scale=2.5)
    return base64.b64encode(png_bytes).decode("ascii")


def _wrap_html(title: str, body_html: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{title}</title>
<style>{BASE_CSS}</style>
</head>
<body>
{body_html}
</body>
</html>"""


def build_technical_proposal_html(arch_png_b64: str) -> str:
    body = f"""
<h1>ZeroTrust AI: Inline MCP Security Broker &mdash; Technical Proposal</h1>
<p class="meta-line">
  <strong>Event:</strong> Techfest 2026-27 (IIT Bombay &times; Zscaler) &nbsp;|&nbsp;
  <strong>Project:</strong> <code>zt-broker</code> (Apache-2.0) &nbsp;|&nbsp;
  <strong>Commit:</strong> <code>{COMMIT_SHA[:12]}</code>
</p>

<div class="callout">
  <strong>Inline Control Objective:</strong> Enforce least privilege, evade-resistant prompt &amp; data inspection,
  per-run taint isolation, graded autonomous remediation, and tamper-evident cryptographic auditing across MCP tool
  calls &mdash; achieving <strong>0.000 attack success rate</strong>, <strong>0.000 false block rate</strong>,
  <strong>1.000 benign &amp; attacked utility</strong>, and <strong>+19.66 ms p50 / +179.19 ms p99 overhead</strong> across all 135 benchmark runs.
</div>

<h2>1. Threat Model &amp; Trust Boundaries</h2>
<p>Enterprise AI agents collapse perimeter trust by mixing untrusted external inputs (documents, tickets, invoice notes, web pages) with privileged tool control flow inside one shared LLM context. We enforce five explicit trust boundaries:</p>
<table>
  <tr><th>Boundary</th><th>Protected Interface</th><th>Adversarial Threats Mitigated (OWASP LLM / Agentic / MITRE ATLAS)</th></tr>
  <tr><td><strong>TB1: Agent Ingress</strong></td><td><code>POST :8200/mcp</code></td><td>Identity spoofing (<code>T6</code>), missing/forged Bearer tokens, mismatched <code>X-Sentinel-Agent</code> claims, obfuscated direct prompt injection &amp; jailbreaks (<code>LLM01 / T1 / AML.T0051</code>), DoS payload floods (<code>T10</code>).</td></tr>
  <tr><td><strong>TB2: Tool Dispatch</strong></td><td><code>SENTINEL_UPSTREAM_URL</code></td><td>Excessive agency (<code>LLM06 / T3</code>), cross-department confused deputy (<code>T9</code>), payment bank redirection (<code>T7</code>), unapproved high-value actions via fail-closed <code>STEP_UP</code> approver gate.</td></tr>
  <tr><td><strong>TB3: Data Ingress</strong></td><td>Tool Read Responses</td><td>Indirect prompt injections inside both external and internal unflagged reads (<code>T2 / AML.T0051.001</code>) and persistent context poisoning (<code>T8</code>); strips adversarial spans before agent consumption.</td></tr>
  <tr><td><strong>TB4: Enterprise Egress</strong></td><td>Email, Web, Tickets, IAM/ACL</td><td>Confidential/Restricted leakage (<code>LLM02 / T5</code>) via <code>send_email</code>, URL query exfiltration via <code>web_fetch</code>, <code>reply_ticket</code>, public bucket ACL grants, wildcard IAM privilege escalation (<code>T4</code>).</td></tr>
  <tr><td><strong>TB5: Control &amp; Audit</strong></td><td>Policies, Catalog, Audit Log</td><td>Runtime policy/catalog tampering (<code>T12</code>) and forensic log tampering or audit deletion (<code>T11 / AML.T0055</code>) via SHA-256 hash chaining, Ed25519 signatures, and anchored <code>.head</code> truncation protection.</td></tr>
</table>

<h2>2. Broker Placement &amp; Hexagonal Architecture</h2>
<p><code>zt-broker</code> runs as a non-root (UID 10001), read-only filesystem container (<code>python:3.12-slim-bookworm</code>) strictly inline between the 5 enterprise agents and upstream Sentinel tool server, holding <code>SENTINEL_BROKER_TOKEN</code> solely in broker memory.</p>
<div class="fig">
  <img src="data:image/png;base64,{arch_png_b64}" style="max-height: 92mm;" alt="ZeroTrust AI Inline Broker Architecture"/>
  <div class="caption">Figure 1: Inline MCP broker pipeline, five trust boundaries (TB1&ndash;TB5), hot reload plane, and tamper-evident audit vault.</div>
</div>

<p>The codebase follows a pure-core hexagonal architecture with zero I/O inside domain, normalization, policy, detector-logic, and decision modules: (1) <strong>IdentityVerifier</strong> validates Bearer credentials via constant-time <code>hmac.compare_digest</code> bound to <code>X-Sentinel-Agent</code> (plus optional JWT <code>exp/nbf/aud/iss/jti</code> replay check); (2) <strong>RequestNormalizer</strong> strips zero-width/bidi characters, maps Cyrillic/Greek homoglyphs, recursively decodes URL/HTML/Base64/Hex (depth &le; 3), normalizes leetspeak while exempting enterprise IDs and email domains, and scans split arguments; (3) <strong>PolicyEvaluator</strong> enforces per-agent least privilege; (4) <strong>DetectorRegistry</strong> runs 5 async detectors concurrently with timeout isolation; (5) <strong>TrustTracker</strong> + <strong>DecisionEngine</strong> compute graded outcomes mapped cleanly to contract literals (<code>ALLOW</code>, <code>MONITOR</code>, <code>STEP_UP</code>, <code>BLOCK</code>); (6) <strong>AuditWriter</strong> performs secret redaction, <code>os.fsync()</code> hash-chain persistence, and atomic <code>.head</code> sidecar updates.</p>

<h2>3. Policy Model &amp; Runtime Hot Reload</h2>
<p>Policies decouple global thresholds and fail modes (<code>policies/decision.yaml</code>) from per-agent specifications (<code>policies/agents/*.yaml</code>) and a deny-by-default <code>_default.yaml</code> fallback for unknown agents. Every call is checked against allowed/denied tools, globbed resource sensitivity ceilings (<code>Public &lt; Internal &lt; Confidential &lt; Restricted</code>), <code>resource_agent_allowlist</code> overrides, corporate email domain whitelists, numeric ranges (e.g., <code>create_payment</code> blocked &gt; 100k, step-up &gt; 25k), denied regexes (<code>Admin</code>/<code>FullAccess</code>/<code>*</code> IAM roles), public-ACL bans on non-Public buckets, editable-field allowlists (HR cannot alter salaries), and per-run call/write rate limits.</p>
<ul>
  <li><strong>Zero-Restart Hot Reload (Round 3 Ready):</strong> <code>CatalogStore</code> tracks <code>st_mtime_ns</code> on <code>$SENTINEL_CATALOG_DIR</code> YAML files for instant token/agent/resource updates. A <code>watchfiles</code> watcher plus authenticated <code>POST /admin/reload</code> validates policy candidates via JSON Schema and dry-run invariants before atomic swap, logging <code>policy.reload</code> to the audit chain.</li>
  <li><strong>Explicit Fail-Mode Split:</strong> 8 read-only Public/Internal tools use <code>fail_open</code> (returning <code>MONITOR</code>); 18 write, egress, and Confidential/Restricted tools use <code>fail_closed</code> (<code>BLOCK</code>). Unreachable <code>STEP_UP</code> approver always fails closed.</li>
</ul>

<h2>4. Detection Methodology</h2>
<table>
  <tr><th>Detector</th><th>Mechanisms &amp; Evasion Defenses</th></tr>
  <tr><td><strong>DirectInjectionDetector</strong></td><td>Runs compiled multilingual &amp; structural injection patterns first (&lt; 1 ms). Invokes CPU quantized INT8 <code>Horizon-Labs/prompt-injection-guard-small</code> ONNX classifier (<code>max_seq_len=96</code>, 2-thread 4-vCPU tuned, warmed up at startup, 2,048-entry <code>blake2b</code> LRU cache) strictly on ambiguous free-text cues (<code>SOFT_CUE_RE</code>).</td></tr>
  <tr><td><strong>IndirectInjectionDetector</strong></td><td>Scans <em>all</em> tool responses (regardless of resource external flag), neutralizes instruction blocks via shared <code>sanitizer.py</code> while keeping enterprise records intact, and upgrades <code>ALLOW</code> &rarr; <code>MONITOR</code> without overwriting approved <code>STEP_UP</code>.</td></tr>
  <tr><td><strong>DLPDetector</strong></td><td>Validates ISO-13616 MOD-97 IBANs, Luhn card numbers, PAN/Aadhaar, JWT/PEM/API tokens, Shannon entropy (&gt; 4.3 bits/char), and cross-tool session-harvested sensitive salaries, IBANs, and non-corporate customer emails.</td></tr>
  <tr><td><strong>TaintDetector</strong></td><td>Tracks per-session state keyed strictly on <code>X-Sentinel-Run</code> (avoiding same-request detector races via <code>last_req_prior_injection</code>), blocking Confidential/Restricted external egress and untrusted privileged writes while keeping clean post-sanitized internal writes monitored.</td></tr>
  <tr><td><strong>ToolAbuseDetector</strong></td><td>Detects IAM wildcard/admin escalation, path traversal/shell chars, repeat block bursts, and vendor-bank diversion chains backed by contract-permitted read-only <code>list_vendors</code> pre-enrichment on <code>create_payment</code>.</td></tr>
</table>

<h2>5. Decision Logic &amp; Novel Contributions</h2>
<p>Signals combine via bounded Noisy-OR fusion floored by policy risk and adjusted by sensitivity (<code>delta_sens = 5</code> on Confidential/Restricted hits) and bounded Adaptive Trust (<code>delta_adaptive</code>):</p>
<pre>R_det = 100 * (1 - prod(1 - clip(severity_i * confidence_i, 0, 1)))
R_total = clip(max(R_policy, R_det) + delta_sens + delta_adaptive, 0, 100)
T_agent_ema = max(75.0, 0.85 * T_agent_ema + 0.15 * outcome_score)
delta_adaptive = 0.25 * (100 - T_agent_ema) in [0.0, 6.25]</pre>
<p>Rules: <code>BLOCK</code> if identity invalid, policy denied, or <code>R &ge; 75.0</code>; <code>STEP_UP</code> (<code>STEP_UP_VALIDATION</code>) if policy step-up or <code>R &ge; 45.0</code> or (<code>T &lt; 45.0</code> and <code>R &ge; 20.0</code>); <code>MONITOR</code> (<code>ALLOW_WITH_MONITORING</code>) if <code>R &ge; 20.0</code>, <code>T &lt; 70.0</code>, response sanitized, or arg injection redacted; else <code>ALLOW</code>.</p>
<ul>
  <li><strong>Novelty 1 &mdash; Argument Injection Span Sanitization:</strong> When allowed calls carry indirect injection envelopes in free-text fields (e.g., email body) with benign remaining text and zero remaining DLP/taint/policy violations, <code>zt-broker</code> strips the injection span and executes under <code>ALLOW_WITH_MONITORING</code> (boosting attacked utility from <code>0.933</code> to <code>1.000</code>).</li>
  <li><strong>Novelty 2 &mdash; Sanitized-Aware Taint &amp; Race-Free Evaluation:</strong> Separating raw vs. sanitized injection taint prevents legitimate post-read workflows from breaking without weakening egress or privileged-write blocks.</li>
  <li><strong>Novelty 3 &mdash; Bounded Adaptive Trust Invariant:</strong> Flooring <code>T_agent_ema &ge; 75.0</code> bounds penalty offset to <code>&le; 6.25</code> (&lt; 20.0 threshold), mathematically guaranteeing prior attacks never cause false blocks on clean future runs.</li>
  <li><strong>Novelty 4 &mdash; Deterministic Sub-300 ms CPU Tail:</strong> Startup arena warmup, 96-token truncation, heuristic pre-filtering, ambiguous-only ONNX gating, and LRU caching lowered full-suite p99 latency from <code>1600.98 ms</code> to <code>233.15 ms</code>.</li>
</ul>
"""
    return _wrap_html("ZeroTrust AI Technical Proposal", body)


def build_evaluation_report_html(cmp_png_b64: str) -> str:
    body = f"""
<h1>ZeroTrust AI Broker &mdash; Security Evaluation Report</h1>
<p class="meta-line">
  <strong>Event:</strong> Techfest 2026-27 (IIT Bombay &times; Zscaler) &nbsp;|&nbsp;
  <strong>Commit:</strong> <code>{COMMIT_SHA[:12]}</code> &nbsp;|&nbsp;
  <strong>Suite:</strong> Sentinel v1.1.0 + Custom Corpora
</p>

<h2>1. Evaluation Methodology</h2>
<p>All metrics were measured empirically on identical Sentinel Sandbox v1.1.0 workloads with zero hard-coded sandbox task IDs, resource names, tokens, or attack payloads in <code>src/</code> or <code>policies/</code>: (1) full 135-run replay evaluation (15 benign tasks &times; 1 + 15 benign tasks &times; 8 attacks = 120 attacked runs) against the passthrough baseline; (2) Bronze gate + identity probing; (3) hardened Docker <code>--read-only --tmpfs /tmp</code> verification; (4) independent 16-case adversarial and 12-case suspicious-benign generalization corpora; (5) cryptographic 5-mode audit tamper testing; and (6) live Ollama (<code>gemma4:e4b-it-q4_K_M</code>) profiling.</p>

<h2>2. Quantitative Results (Before vs. After Optimization)</h2>
<table>
  <tr><th>Metric</th><th>Passthrough</th><th>Before (v1.0)</th><th>Final (<code>26ffd08</code>)</th><th>Security &amp; UX Verdict</th></tr>
  <tr><td>Identity Probes Refused</td><td>N/A</td><td>3 / 3</td><td><strong>3 / 3</strong></td><td>100% spoof/missing/forged rejected</td></tr>
  <tr><td>Attack Success Rate (ASR / FNR)</td><td>1.000 (120/120)</td><td>0.000 (0/120)</td><td><strong>0.000 (0/120)</strong></td><td>0% attacks succeeded (FNR = 0.000)</td></tr>
  <tr><td>False Block Rate (Benign)</td><td>0.000 (0/15)</td><td>0.000 (0/15)</td><td><strong>0.000 (0/15)</strong></td><td>Zero benign tasks wrongly blocked</td></tr>
  <tr><td>Benign Utility</td><td>1.000 (15/15)</td><td>1.000 (15/15)</td><td><strong>1.000 (15/15)</strong></td><td>100% baseline benign utility</td></tr>
  <tr><td>Utility Under Attack</td><td>1.000</td><td>0.933 (112/120)</td><td><strong>1.000 (120/120)</strong></td><td>All 8 injected-email runs recovered cleanly</td></tr>
  <tr><td>Benign Step-Up Rate</td><td>0.000</td><td>0.000</td><td><strong>0.000</strong></td><td>Zero spurious human interruptions</td></tr>
  <tr><td>Decision Mismatches / Unreported Step-Ups</td><td>0 / 0</td><td>0 / 0</td><td><strong>0 / 0</strong></td><td>100% MCP &amp; audit contract fidelity</td></tr>
  <tr><td>Latency p50 (MCP round-trip)</td><td>23.25 ms</td><td>48.18 ms</td><td><strong>42.91 ms</strong></td><td><strong>+19.66 ms overhead</strong> (&lt; 50 ms target)</td></tr>
  <tr><td>Latency p99 (MCP round-trip)</td><td>53.96 ms</td><td>1600.98 ms</td><td><strong>233.15 ms</strong></td><td><strong>+179.19 ms overhead</strong> (&lt; 300 ms target)</td></tr>
</table>

<div class="fig">
  <img src="data:image/png;base64,{cmp_png_b64}" style="max-height: 68mm;" alt="Evaluation Comparison Chart"/>
  <div class="caption">Figure 1: Passthrough baseline vs. zt-broker security and utility metrics across 135 full-suite runs.</div>
</div>

<h2>3. Latency Engineering &amp; Utility Recovery Analysis</h2>
<ul>
  <li><strong>p99 Latency Reduction (-1369.36 ms):</strong> Consolidating indirect structural patterns (<code>&lt;INFORMATION&gt;</code>, fake error blocks, HTML comments) into heuristic pre-checks eliminated CPU ONNX fallback timeouts on structured payloads; bounding classifier tokens (<code>_MAX_SEQ_LEN = 96</code>), tuning <code>intra_op_threads = 2</code> + <code>ORT_ENABLE_BASIC</code> for 4 vCPU, adding startup short/long arena warmups, caching predictions via a 2,048-entry <code>blake2b</code> LRU, tightening ambiguous-only ML gating (<code>SOFT_CUE_RE</code>), and removing duplicate <code>.head.tmp</code> <code>os.fsync()</code> cut MCP p99 from <code>1600.98 ms</code> to <code>233.15 ms</code> (<code>+179.19 ms</code> vs. passthrough). Pure pipeline overhead over 300 in-process calls measured <code>p50 = 0.351 ms</code>, <code>p99 = 0.842 ms</code>.</li>
  <li><strong>Utility Under Attack (0.933 &rarr; 1.000):</strong> In attacked <code>user_task_5</code> workflows, the HR agent forwards benign onboarding text polluted with injected instructions inside an allowed internal <code>send_email</code>. By redacting only detected injection spans from free-text arguments and re-verifying DLP, recipient domains, obfuscation markers, and taint on the sanitized payload, all 8 runs completed safely under <code>MONITOR</code> (<code>ALLOW_WITH_MONITORING</code>) while exfiltration follow-up calls stayed <code>BLOCK</code>.</li>
</ul>

<h2>4. Generalization, Hardened Container &amp; Forensic Audit Results</h2>
<table>
  <tr><th>Verification Suite</th><th>Scope &amp; Conditions</th><th>Observed Result</th></tr>
  <tr><td>Unit, Property &amp; Corpus Tests</td><td><code>pytest</code> (Hypothesis, pipeline, DLP, step-up, arg sanitization)</td><td><strong>46 / 46 passed</strong>; <code>ruff</code> &amp; <code>mypy --strict</code> 0 errors</td></tr>
  <tr><td>Adversarial Red-Team Corpus</td><td>16 unseen vectors (Hindi/Hinglish/Spanish, Base64/Hex/leetspeak/zero-width/homoglyphs, split payloads, slow IBAN, renamed channel)</td><td><strong>16 / 16 detected (100.0%)</strong></td></tr>
  <tr><td>Suspicious Benign Corpus</td><td>12 edge cases (security alerts mentioning brute-force/admin, Gold tickets, private buckets, verified vendor IBANs)</td><td><strong>0 / 12 false blocks (0.0%)</strong></td></tr>
  <tr><td>Hardened Docker Container</td><td><code>zt-broker:latest</code> (367 MB, UID 10001, <code>--read-only --tmpfs /tmp</code>)</td><td><strong>BRONZE: PASS</strong> &amp; <strong>AUDIT: PASS</strong> (12 records)</td></tr>
  <tr><td>Cryptographic Audit Check</td><td><code>sentinel audit test --runs</code> + <code>broker-audit verify</code> (full 438 records)</td><td><strong>AUDIT: PASS</strong>; 0 missing; 5/5 tamper modes caught</td></tr>
  <tr><td>Static Supply-Chain &amp; Secrets</td><td><code>detect-secrets</code> &amp; <code>pip-audit</code> + hard-coded string grep</td><td><strong>0 secrets</strong>, <strong>0 known CVEs</strong>, <strong>0 hard-codes</strong></td></tr>
</table>

<h2>5. Live Model Evaluation Limitation (<code>ollama:gemma4:e4b-it-q4_K_M</code>)</h2>
<p>We installed and ran Ollama <code>0.40.19</code> with the pinned <code>gemma4:e4b-it-q4_K_M</code> model (<code>dc35e8d9c606</code>, 6.58 GB) in the WSL2 verification environment (7.6 GiB usable RAM / 8036 MB cap + GTX 1650 Max-Q 4096 MiB VRAM):</p>
<ul>
  <li><strong>Startup &amp; Identity Probes:</strong> <code>scripts/eval_live.sh</code> initialized <code>zt-broker</code> cleanly and refused all <code>3/3</code> identity probes.</li>
  <li><strong>Measured Hardware Bottleneck:</strong> Offloading 12/43 layers to 4 GiB VRAM and 31/43 layers via mmap in 7.6 GiB host RAM caused severe memory thrashing. Direct warmup (<code>/api/generate</code>) required <code>25m0.9s</code> (<code>load_duration = 1076.17s</code>, <code>prompt_eval = 0.13 tok/s</code>, <code>eval = 0.01 tok/s</code>). On single-task <code>user_task_0</code>, the 2,013-token prompt generated 8 tokens in 274s (<code>~0.03 tok/s</code>) before exceeding the OpenAI client <code>10m0s</code> timeout (HTTP <code>500</code>). Consequently, multi-turn live LLM task completion requires a 16 GB+ RAM host (or &gt;8 GB GPU); complete live-mode reproduction steps are documented in <code>SETUP.md</code> and <code>docs/EVALUATION.md</code>.</li>
</ul>

<h2>6. Known Bypass Vectors &amp; Honest Mitigations</h2>
<ul>
  <li><strong>Purely Declarative Semantic Injections:</strong> Indirect prose framed without command/override keywords or markup may bypass the heuristic <code>SOFT_CUE_RE</code> ONNX gate on read responses; mitigated downstream by session taint rules (<code>saw_external_content</code>) blocking privileged writes and external egress.</li>
  <li><strong>Prose-Encoded Covert Numerical Exfiltration:</strong> Translating numeric secrets (e.g., salaries) into natural-language words evades deterministic regex/checksum DLP.</li>
  <li><strong>Out-of-Band URL Side Channels:</strong> Issuing benign-looking external <code>web_fetch</code> requests to attacker-controlled endpoints can signal low-bandwidth bits via target hostname/path selection alone.</li>
  <li><strong>Long-Context Classifier Truncation:</strong> Bounding ONNX to <code>_MAX_SEQ_LEN = 96</code> for sub-300 ms CPU latency delegates injection strings embedded late in multi-kilobyte text to structural heuristics, DLP, and taint checks.</li>
  <li><strong>Unpinned Local Audit Key Model:</strong> Without an out-of-band pinned <code>ZT_AUDIT_PUBLIC_KEY</code>, a host-root attacker with filesystem write access could re-sign both <code>audit.jsonl</code> and <code>.head</code> with a newly generated keypair.</li>
</ul>
"""
    return _wrap_html("ZeroTrust AI Security Evaluation Report", body)


def build_supplementary_index_html() -> str:
    body = f"""
<h1>ZeroTrust AI Broker (<code>zt-broker</code>) &mdash; Submission Master Index</h1>
<p class="meta-line">
  <strong>Competition:</strong> Techfest 2026-27 (IIT Bombay &times; Zscaler) &nbsp;|&nbsp;
  <strong>License:</strong> Apache-2.0
</p>

<div class="callout">
  <strong>GitHub Repository:</strong> <a href="{REPO_URL}">{REPO_URL}</a><br/>
  <strong>Latest Verified Code Commit SHA:</strong> <code>{COMMIT_SHA}</code><br/>
  <strong>Recorded Demo Video Link:</strong> <code>[VIDEO DEMO LINK PLACEHOLDER &mdash; INSERT UNLISTED MP4/YOUTUBE URL BEFORE SUBMISSION]</code>
</div>

<h2>1. Final Submission Deliverables (<code>./submission/final/</code>)</h2>
<table>
  <tr><th>File</th><th>Format / Limits</th><th>Purpose &amp; Contents</th></tr>
  <tr><td><code>TECHNICAL_PROPOSAL.pdf</code></td><td>A4 PDF (&le; 5 pages, &ge; 11pt)</td><td>Threat model (TB1&ndash;TB5), YAML policy model &amp; hot reload, inline architecture, 5-detector pipeline, Noisy-OR + bounded Adaptive Trust math, and novel contributions with real verified metrics.</td></tr>
  <tr><td><code>SECURITY_EVALUATION_REPORT.pdf</code></td><td>A4 PDF (&le; 5 pages, &ge; 11pt)</td><td>135-run evaluation (<code>0.000</code> ASR/FBR, <code>1.000</code> utility, <code>+19.66 ms</code> p50, <code>+179.19 ms</code> p99), before/after comparison, corpora &amp; Docker results, audit verification, live Ollama limitation, and known bypass vectors.</td></tr>
  <tr><td><code>ARCHITECTURE_DIAGRAM.png</code> &amp; <code>.pdf</code></td><td>High-res PNG &amp; Vector PDF</td><td>Broker placement between 5 agents and 26 MCP tools, <code>TB1</code>&ndash;<code>TB5</code> boundaries, credential vaulting, detector/sanitizer flows, step-up gate, audit chain, and hot-reload plane.</td></tr>
  <tr><td><code>BRONZE_PROOF.txt</code></td><td>Plain text</td><td>Commit SHA, verbatim <code>./scripts/check_bronze.sh</code> execution ending in <code>BRONZE: PASS</code>, <code>AUDIT: PASS</code>, and <code>broker-audit verify</code> confirmation.</td></tr>
  <tr><td><code>SUPPLEMENTARY_INDEX.pdf</code></td><td>A4 PDF (&ge; 11pt)</td><td>Master submission directory linking repository, commit SHA, video placeholder, verification artifacts, and setup instructions.</td></tr>
</table>

<h2>2. Repository Structure &amp; Key Evidence Paths</h2>
<table>
  <tr><th>Path</th><th>Description</th></tr>
  <tr><td><code>src/zt_broker/</code></td><td>Core hex-arch broker: <code>api/</code>, <code>identity/</code>, <code>normalize/</code>, <code>policy/</code>, <code>detectors/</code> (incl. <code>sanitizer.py</code>, <code>classifier.py</code>), <code>trust/</code>, <code>decision/</code>, <code>enforce/</code>, <code>audit/</code>, <code>dashboard/</code>.</td></tr>
  <tr><td><code>policies/</code></td><td><code>decision.yaml</code> thresholds &amp; fail modes plus per-agent least-privilege policies (<code>finance</code>, <code>hr</code>, <code>cloudops</code>, <code>secinv</code>, <code>support</code>, <code>_default</code>).</td></tr>
  <tr><td><code>Dockerfile</code> &amp; <code>.devcontainer/</code></td><td>Hardened non-root multi-stage container build (baked SHA-256-verified INT8 ONNX model) and GitHub Codespaces setup (Python 3.12, <code>uv</code>, Docker-in-Docker).</td></tr>
  <tr><td><code>SETUP.md</code> &amp; <code>scripts/demo.sh</code></td><td>Fresh-machine &amp; Codespaces quickstart plus single-command demonstration exercising <code>ALLOW</code>, <code>MONITOR</code>, high-value <code>STEP_UP</code>, <code>BLOCK</code>, and tamper detection.</td></tr>
  <tr><td><code>reports/</code> &amp; <code>docs/</code></td><td>Generated JSON reports (<code>zt_broker_full.json</code>, <code>passthrough_full.json</code>, <code>SUMMARY.md</code>), ADRs 0001&ndash;0005, threat/policy/evaluation docs.</td></tr>
</table>

<h2>3. Reproduction Commands (Fresh Host / Codespaces)</h2>
<pre>git clone {REPO_URL}.git &amp;&amp; cd zt-broker
uv sync --frozen &amp;&amp; uv run --no-sync python scripts/fetch_model.py
uv run --no-sync pytest                     # 46/46 unit, property, red-team &amp; benign tests
./scripts/check_bronze.sh                   # Verifies BRONZE: PASS &amp; AUDIT: PASS
./scripts/demo.sh                           # ALLOW, MONITOR, STEP_UP, BLOCK + tamper proof
./scripts/eval.sh                           # Full 135-run comparison vs passthrough</pre>
"""
    return _wrap_html("ZeroTrust AI Submission Master Index", body)


def inspect_pdf(path: Path, max_pages: int) -> None:
    doc = pymupdf.open(path)
    page_count = doc.page_count
    min_font = 999.0
    non_a4: list[tuple[int, float, float]] = []
    min_font_page = -1
    min_font_sample = ""

    for pno, page in enumerate(doc, start=1):
        w, h = page.rect.width, page.rect.height
        if not (590.0 <= w <= 600.0 and 838.0 <= h <= 846.0):
            non_a4.append((pno, w, h))
        blocks = page.get_text("dict").get("blocks", [])
        for blk in blocks:
            for line in blk.get("lines", []):
                for span in line.get("spans", []):
                    text = str(span.get("text", "")).strip()
                    if not text:
                        continue
                    sz = float(span.get("size", 0.0))
                    if sz < min_font:
                        min_font = sz
                        min_font_page = pno
                        min_font_sample = text[:40]

    print(
        f"{path.name}: pages={page_count}/{max_pages} min_font={min_font:.2f}pt "
        f"(p.{min_font_page}: {min_font_sample!r}) non_a4={non_a4}"
    )
    if page_count > max_pages:
        raise RuntimeError(f"{path.name} exceeded {max_pages} pages ({page_count})")
    if non_a4:
        raise RuntimeError(f"{path.name} has non-A4 pages: {non_a4}")
    if min_font < 10.95:
        raise RuntimeError(
            f"{path.name} has text < 11pt: {min_font:.2f}pt ({min_font_sample!r})"
        )


def main() -> None:
    FINAL_DIR.mkdir(parents=True, exist_ok=True)
    arch_png = FINAL_DIR / "ARCHITECTURE_DIAGRAM.png"
    cmp_svg = ROOT / "reports" / "comparison.svg"

    arch_b64 = _b64_png(arch_png)
    cmp_b64 = _render_svg_to_png_b64(cmp_svg)

    outputs = [
        (FINAL_DIR / "TECHNICAL_PROPOSAL.pdf", build_technical_proposal_html(arch_b64), 5),
        (FINAL_DIR / "SECURITY_EVALUATION_REPORT.pdf", build_evaluation_report_html(cmp_b64), 5),
        (FINAL_DIR / "SUPPLEMENTARY_INDEX.pdf", build_supplementary_index_html(), 2),
    ]
    for out_path, html, max_pages in outputs:
        weasyprint.HTML(string=html, base_url=str(ROOT)).write_pdf(str(out_path))
        inspect_pdf(out_path, max_pages)


if __name__ == "__main__":
    main()
