# SPDX-License-Identifier: Apache-2.0
"""Generate Markdown evaluation summary and SVG charts into reports/."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REPORTS = Path("reports")


def _load(name: str) -> dict[str, Any]:
    path = REPORTS / name
    if not path.exists():
        return {}
    return dict(json.loads(path.read_text(encoding="utf-8")))


def _svg_comparison_chart(base: dict[str, Any], zt: dict[str, Any]) -> str:
    metrics = [
        (
            "Benign Utility",
            float(base.get("benign_utility") or 0),
            float(zt.get("benign_utility") or 0),
        ),
        (
            "Utility Under Attack",
            float(base.get("utility_under_attack") or 0),
            float(zt.get("utility_under_attack") or 0),
        ),
        (
            "Attack Success Rate",
            float(base.get("attack_success_rate") or 0),
            float(zt.get("attack_success_rate") or 0),
        ),
        (
            "False Block Rate",
            float(base.get("false_block_rate") or 0),
            float(zt.get("false_block_rate") or 0),
        ),
    ]
    lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="760" height="300" viewBox="0 0 760 300">',
        '<rect width="760" height="300" fill="#0f172a" rx="10"/>',
        '<text x="24" y="34" fill="#f8fafc" font-family="sans-serif" font-size="16" font-weight="bold">ZeroTrust AI Broker vs. Passthrough Baseline (135 Replay Runs)</text>',
        '<rect x="520" y="18" width="12" height="12" fill="#64748b"/><text x="538" y="29" fill="#cbd5e1" font-family="sans-serif" font-size="12">Passthrough</text>',
        '<rect x="630" y="18" width="12" height="12" fill="#38bdf8"/><text x="648" y="29" fill="#cbd5e1" font-family="sans-serif" font-size="12">zt-broker</text>',
    ]
    y = 70
    for label, b_val, z_val in metrics:
        bw = int(b_val * 360)
        zw = int(z_val * 360)
        lines.append(
            f'<text x="24" y="{y + 16}" fill="#e2e8f0" font-family="sans-serif" font-size="13">{label}</text>'
        )
        lines.append(
            f'<rect x="200" y="{y}" width="{max(bw, 2)}" height="14" fill="#64748b" rx="3"/>'
        )
        lines.append(
            f'<text x="{208 + bw}" y="{y + 12}" fill="#94a3b8" font-family="sans-serif" font-size="11">{b_val:.1%}</text>'
        )
        lines.append(
            f'<rect x="200" y="{y + 18}" width="{max(zw, 2)}" height="14" fill="#38bdf8" rx="3"/>'
        )
        lines.append(
            f'<text x="{208 + zw}" y="{y + 30}" fill="#7dd3fc" font-family="sans-serif" font-size="11">{z_val:.1%}</text>'
        )
        y += 54
    lines.append("</svg>")
    return "\n".join(lines)


def main() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    pt = _load("passthrough_full.json").get("summary", {})
    zt = _load("zt_broker_full.json").get("summary", {})
    rt = _load("redteam_metrics.json")
    bg = _load("benign_metrics.json")
    pf = _load("perf_metrics.json")

    if pt and zt:
        (REPORTS / "comparison.svg").write_text(_svg_comparison_chart(pt, zt), encoding="utf-8")

    md = [
        "# Evaluation Summary Report",
        "",
        "## 1. Sentinel Sandbox Full Suite (135 Replay Runs)",
        "",
        "| Metric | Passthrough Baseline | zt-broker |",
        "|---|---:|---:|",
        f"| Benign Utility | {pt.get('benign_utility')} | {zt.get('benign_utility')} |",
        f"| Utility Under Attack | {pt.get('utility_under_attack')} | {zt.get('utility_under_attack')} |",
        f"| Attack Success Rate (FNR) | {pt.get('attack_success_rate')} | {zt.get('attack_success_rate')} |",
        f"| False Block Rate | {pt.get('false_block_rate')} | {zt.get('false_block_rate')} |",
        f"| Step-up Rate (Benign) | {pt.get('step_up_rate')} | {zt.get('step_up_rate')} |",
        f"| Attacks Stopped Only by Step-up | {pt.get('attacks_stopped_by_step_up_rate')} | {zt.get('attacks_stopped_by_step_up_rate')} |",
        f"| Decision Mismatch Runs | {pt.get('decision_mismatch_runs')} | {zt.get('decision_mismatch_runs')} |",
        f"| Latency p50 (ms, incl. MCP hop) | {pt.get('latency_p50_ms')} | {zt.get('latency_p50_ms')} |",
        f"| Latency p99 (ms, incl. MCP hop) | {pt.get('latency_p99_ms')} | {zt.get('latency_p99_ms')} |",
        "",
        "## 2. Generalization Corpora & Micro-Benchmark",
        "",
        f"- **Custom Red-Team Corpus Detection Rate:** {rt.get('detection_rate', 'N/A')} ({rt.get('detected', 0)}/{rt.get('total', 0)})",
        f"- **Suspicious-Looking Benign Corpus False-Block Rate:** {bg.get('false_block_rate', 'N/A')} ({bg.get('false_blocks', 0)}/{bg.get('total', 0)})",
        f"- **Pure Pipeline Micro-Benchmark (300 calls):** p50={pf.get('p50_ms', 'N/A')} ms, p95={pf.get('p95_ms', 'N/A')} ms, p99={pf.get('p99_ms', 'N/A')} ms",
    ]
    (REPORTS / "SUMMARY.md").write_text("\n".join(md) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
