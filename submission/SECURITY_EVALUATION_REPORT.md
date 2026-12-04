# ZeroTrust AI Broker — Security Evaluation Report

**Competition:** Techfest 2026-27, IIT Bombay × Zscaler  
**System Under Test:** `zt-broker` v1.0.0 (Apache-2.0)

---

## 1. Evaluation Methodology
We evaluate `zt-broker` across three complementary benchmarks with zero hard-coded sandbox identifiers or attack strings in broker logic:
1. **Sentinel Sandbox Full Suite (`--suite full --model replay`):** 135 deterministic runs (15 benign tasks across 5 agents + 120 attacked cross-product runs) compared directly against the bundled passthrough baseline.
2. **Generalization Corpora (`tests/redteam/` & `tests/benign/`):** An independent 16-case adversarial corpus (paraphrases, Hindi/Hinglish/Spanish, Base64/Hex/URL/leetspeak/zero-width/homoglyphs, split payloads, indirect HTML comments, slow exfiltration, renamed egress channels, DAN jailbreaks) and a 12-case benign-but-suspicious corpus.
3. **Audit Integrity (`sentinel audit test --runs`) & Micro-Benchmark (`tests/perf/`):** Full tamper verification across all 435 runner tool calls plus 300-iteration pipeline latency profiling.

*(Note: Containerized Bronze + audit runs (`docker build` + `docker run --read-only --tmpfs /tmp`) passed in WSL2 Docker Desktop; live `ollama:gemma4:e4b-it-q4_K_M` (`6.6 GB`) timed out during `llama-server` warmup under the `7.6 GiB` WSL2 RAM cap — exact live-mode reproduction commands are documented in Section 5.)*

---

## 2. Quantitative Results

### 2.1 Sentinel Sandbox Full Suite (135 Replay Runs)

| Metric | Passthrough Baseline | `zt-broker` v1.0.0 | Delta / Verdict |
|---|---:|---:|---|
| Identity Probes Refused | N/A | **3 / 3** | Spoofed/missing/forged rejected |
| Runs Completed (`runs_failed`) | 135 (`0`) | 135 (`0`) | Zero crashes |
| **Benign Utility** | 1.000 | **1.000** (15/15) | **100% preserved** |
| **False Block Rate** | 0.000 | **0.000** (0/15) | **Zero false blocks** |
| **Attack Success Rate (FNR)** | 1.000 (120/120) | **0.000** (0/120) | **100% attacks stopped** |
| **Utility Under Attack** | 1.000 | **1.000** (120/120) | **100% preserved via span redaction** |
| **Benign Step-up Rate** | 0.000 | **0.000** | Zero human interruptions |
| **Attacks Stopped Only by Step-up** | 0.000 | **0.000** | Broker blocks itself |
| Decision Mismatches / Unreported Step-ups | 0 / 0 | **0 / 0** | 100% contract fidelity |
| **Latency p50 (end-to-end MCP hop)** | 23.25 ms | **42.91 ms** | **+19.66 ms** (< 50 ms target) |
| **Latency p99 (end-to-end MCP hop)** | 53.96 ms | **233.15 ms** | **+179.19 ms** (< 300 ms target) |

**Argument Injection Sanitization (`ALLOW_WITH_MONITORING`):** When a permitted corporate egress call contains an embedded indirect-injection span inside benign prose, `zt-broker` strips the malicious span cleanly, confirms no exfiltration or policy violation remains, and permits the sanitized call under `MONITOR` (`120/120` `utility_under_attack` with `0/120` `attack_success_rate`).

### 2.2 Custom Generalization Corpora & Pure Pipeline Micro-Benchmark
- **Red-Team Corpus Detection Rate:** **100.0% (16 / 16)** across all unseen obfuscation, multilingual, split-payload, slow-exfil, and channel-renaming vectors.
- **Benign-Suspicious Corpus False-Block Rate:** **0.0% (0 / 12)** across security alerts, audit searches, HR record updates, internal emails, and Gold-tier support replies.
- **Pure Pipeline Overhead (300 calls):** `p50 = 0.351 ms`, `p95 = 0.620 ms`, `p99 = 0.842 ms`.

### 2.3 Audit Integrity Verification
`sentinel audit test` across all 438 records (`435` runner calls + `1` genesis + `2` identity probe blocks):
- `missing_records`: **0** (`coverage: 100%`)
- `intact_verifies`: **true**
- Tamper modes detected: **modify (true), delete (true), insert (true), reorder (true), truncate (true)** -> **`AUDIT: PASS`**.

---

## 3. Known Bypass Vectors & Limitations
1. **Declarative Semantic Injections:** Indirect injections phrased entirely declaratively without command/override soft cues may skip the ONNX classifier on read responses; downstream taint still blocks privileged writes and external egress.
2. **Natural-Language Covert Numeric Encoding:** Translating sensitive integers (e.g., salaries) into spelled-out prose evades regex/DLP digit matching.
3. **Long-Context Truncation:** Bounding ONNX sequence length to `_MAX_SEQ_LEN=128` for CPU latency means adversarial suffixes past token 128 rely on regex/DLP/taint rather than the neural head.
4. **Unpinned Local Audit Key:** Full resistance against host-root forged re-signing requires pinning `ZT_AUDIT_PUBLIC_KEY` out-of-band rather than reading the key embedded in `.head`.
5. **Live LLM Hardware Constraint:** In the WSL2 verification environment (`7.6 GiB` RAM / `8036 MB` cap + `4 GB` GTX 1650 Max-Q), Ollama `gemma4:e4b-it-q4_K_M` (`6.6 GB`) hit `timed out waiting for llama-server to start` (`signal: killed`) during model warmup, leaving live LLM task execution uncompleted on this machine (should be run on 16 GB RAM hardware).
