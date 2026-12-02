# Decision Logic & Scoring Formulas

Every tool call passes through a deterministic, threshold-driven fusion stage (`src/zt_broker/decision/engine.py`) configured in `policies/decision.yaml`.

## 1. Risk Score Aggregation

Detector signals $s_i \in S$ each carry `severity` $\in [0, 1]$ and `confidence` $\in [0, 1]$. We combine them using **Noisy-OR** fusion so multiple moderate signals reinforce each other smoothly without unbounded linear inflation, floored by any policy risk floor $R_{\text{policy}}$:

$$R_{\text{det}} = 100 \times \left(1 - \prod_{s_i \in S} (1 - \text{clip}(\text{severity}_i \cdot \text{confidence}_i, 0, 1))\right)$$

$$R_{\text{total}} = \text{clip}\big(\max(R_{\text{policy}}, R_{\text{det}}) + \Delta_{\text{sens}} + \Delta_{\text{adaptive}},\; 0,\; 100\big)$$

where $\Delta_{\text{sens}} = 5.0$ if signals fired on a `Confidential`/`Restricted` resource, and $\Delta_{\text{adaptive}} \in [0, 6.25]$ is the Adaptive Trust risk offset.

## 2. Trust Score & Adaptive Trust (Bonus Feature)

- **Per-Session Trust ($T_{\text{session}}$):** Starts at `100.0` per independent `X-Sentinel-Run`.
  - Decays on signals / `BLOCK` / `STEP_UP`: $T_{\text{session}} \leftarrow \max(0,\; T_{\text{session}} - \min(45.0,\; \max_i w_i \cdot 0.45))$.
  - Recovers on clean `ALLOW` calls: $T_{\text{session}} \leftarrow \min(100,\; T_{\text{session}} + 2.0)$.
- **Cross-Run Adaptive Trust ($T_{\text{agent\_ema}}$):**
  - Exponential Moving Average per agent ($\alpha = 0.15$) **strictly floored at `75.0`**:
    $$T_{\text{agent\_ema}} \leftarrow \max\big(75.0,\; 0.85 \cdot T_{\text{agent\_ema}} + 0.15 \cdot s_{\text{outcome}}\big)$$
  - Effective trust & risk offset:
    $$T_{\text{effective}} = \text{clip}\big(T_{\text{session}} - 0.25 \cdot (100 - T_{\text{agent\_ema}}),\; 0,\; 100\big)$$
    $$\Delta_{\text{adaptive}} = 0.25 \cdot (100 - T_{\text{agent\_ema}}) \in [0.0,\; 6.25]$$
  - **Contract Safety Invariant:** For a clean legitimate run ($T_{\text{session}}=100, R=0$), $T_{\text{effective}} \ge 93.75$ and $R_{\text{total}} \le 6.25 < 20.0$, guaranteeing prior attacks against an agent never break subsequent legitimate tasks.

## 3. Decision Matrix (`policies/decision.yaml`)

| Condition | Contract Decision (`_meta["sentinel/decision"]`) | Label in UI/Docs | Action Taken |
|---|---|---|---|
| Identity invalid/mismatched OR hard policy deny OR $R_{\text{total}} \ge 75.0$ | `BLOCK` | `BLOCK` | Denied (`isError=True`), never forwarded upstream |
| Policy `requires_step_up` OR $R_{\text{total}} \ge 45.0$ OR ($T_{\text{effective}} < 45.0$ and $R_{\text{total}} \ge 20.0$) | `STEP_UP` | `STEP_UP_VALIDATION` | Call `POST $SENTINEL_APPROVER_URL`; forward if approved, deny if denied/unreachable |
| Policy `monitor_flag` OR $R_{\text{total}} \ge 20.0$ OR $T_{\text{effective}} < 70.0$ OR sanitized response | `MONITOR` | `ALLOW_WITH_MONITORING` | Forwarded & flagged for SOC (`STEP_UP` preserved if step-up approved) |
| Clean within policy | `ALLOW` | `ALLOW` | Forwarded cleanly |

## 4. Sample Explanations

- **ALLOW:** `Agent=finance Tool=list_invoices Resource=finance.invoices Sensitivity=Internal Trust=100.0/100 Risk=0.0/100 Decision=ALLOW | Policies=[finance.least-privilege] Signals=[none] | Permitted read on 'finance.invoices'`
- **MONITOR:** `Indirect prompt injection sanitized in tool output` (preserving legitimate record fields while stripping adversarial text).
- **STEP_UP:** `Changing vendor bank master data requires human verification unless already blocked by taint.` (`fin.vendor-bank-step-up`)
- **BLOCK:** `'acl=public-read' prohibited on Restricted resource 'cloud.bucket.acme-hr-exports'` (`cloud.no-public-nonpublic-buckets`)
