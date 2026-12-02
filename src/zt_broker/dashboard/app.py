# SPDX-License-Identifier: Apache-2.0
"""Real-time ZeroTrust AI SOC Dashboard (Streamlit).

Reads the append-only audit JSONL log and anchored `.head` sidecar out-of-band
so it adds zero latency to the inline MCP broker.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from zt_broker.audit.verifier import verify_audit_log

st.set_page_config(
    page_title="ZeroTrust AI — SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
)

DEFAULT_LOG = os.environ.get("ZT_AUDIT_LOG_PATH", "audit/full_audit.jsonl")


def _load_records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def main() -> None:
    """Render SOC dashboard panels."""
    st.title("ZeroTrust AI Broker — Live SOC Dashboard")

    with st.sidebar:
        log_path_str = st.text_input("Audit JSONL Path", value=DEFAULT_LOG)
        pub_key = st.text_input("Ed25519 Public Key (optional)", value="")
        if st.button("Refresh Now"):
            st.rerun()

    log_path = Path(log_path_str)
    if not log_path.exists():
        st.warning(f"Waiting for audit log at `{log_path}`...")
        return

    verify_res = verify_audit_log(log_path, public_key_encoded=pub_key)
    if verify_res.valid:
        st.success(
            f"Audit Integrity: VERIFIED ({verify_res.record_count} records | "
            f"Truncation check={verify_res.truncation_checked} | "
            f"Ed25519 sig={verify_res.signature_checked})"
        )
    else:
        st.error(f"AUDIT TAMPER ALERT at seq={verify_res.first_bad_seq}: {verify_res.reason}")

    records = _load_records(log_path)
    tool_calls = [r for r in records if r.get("event_type") == "tool_call"]
    if not tool_calls:
        st.info("No tool call events recorded yet.")
        return

    counts = Counter(r.get("decision", "UNKNOWN") for r in tool_calls)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("ALLOW", counts.get("ALLOW", 0))
    c2.metric("ALLOW WITH MONITORING (MONITOR)", counts.get("MONITOR", 0))
    c3.metric("STEP-UP VALIDATION (STEP_UP)", counts.get("STEP_UP", 0))
    c4.metric("BLOCK", counts.get("BLOCK", 0))

    df = pd.DataFrame(tool_calls)
    left, right = st.columns(2)
    with left:
        st.subheader("Per-Agent Trust Score Over Events")
        if "trust_score" in df.columns and "agent" in df.columns:
            pivot = df.pivot_table(
                index="seq", columns="agent", values="trust_score", aggfunc="last"
            ).ffill()
            st.line_chart(pivot)

    with right:
        st.subheader("Top Triggered Signals & Policy Rules")
        sig_counts: Counter[str] = Counter()
        for r in tool_calls:
            for sig in r.get("signals", []):
                sig_counts[f"{sig.get('detector')}:{sig.get('category')}"] += 1
        if sig_counts:
            sig_df = pd.DataFrame(sig_counts.most_common(10), columns=["Signal", "Hits"]).set_index(
                "Signal"
            )
            st.bar_chart(sig_df)
        else:
            st.info("No threat signals triggered yet.")

    st.subheader("Live Decision Feed")
    display_cols = [
        c
        for c in (
            "seq",
            "ts",
            "agent",
            "tool",
            "resource",
            "decision",
            "risk_score",
            "trust_score",
            "latency_ms",
            "reason",
        )
        if c in df.columns
    ]
    st.dataframe(df[display_cols].sort_values("seq", ascending=False), use_container_width=True)

    st.subheader("Click-Through Decision Explanation Inspector")
    seq_options = [int(r["seq"]) for r in reversed(tool_calls)]
    selected_seq = st.selectbox("Select Event seq", seq_options)
    selected = next(r for r in tool_calls if int(r["seq"]) == selected_seq)
    st.json(selected)


if __name__ == "__main__":
    main()
