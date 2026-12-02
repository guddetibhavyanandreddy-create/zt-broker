# SPDX-License-Identifier: Apache-2.0
"""CLI tool (`broker-audit`) for verifying, viewing, and exporting audit logs."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import click

from zt_broker.audit.verifier import verify_audit_log


def to_ecs_record(record: dict[str, Any]) -> dict[str, Any]:
    """Convert a broker audit record into Elastic Common Schema (ECS) JSON."""
    decision = record.get("decision", "BLOCK")
    outcome = "success" if decision in ("ALLOW", "MONITOR") else "failure"
    if decision == "STEP_UP":
        outcome = "success" if record.get("approved") else "failure"
    return {
        "@timestamp": record.get("ts"),
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event",
            "category": ["iam", "process"],
            "type": ["access", "allowed" if outcome == "success" else "denied"],
            "action": record.get("tool"),
            "outcome": outcome,
            "reason": record.get("reason"),
            "sequence": record.get("seq"),
            "duration": round(float(record.get("latency_ms", 0.0)) * 1_000_000),
            "risk_score": record.get("risk_score"),
        },
        "user": {"id": record.get("agent")},
        "trace": {"id": record.get("run_id")},
        "transaction": {"id": record.get("request_id")},
        "rule": {"id": record.get("policy_ids", [])},
        "sentinel": {
            "decision": decision,
            "resource": record.get("resource"),
            "classification": record.get("classification"),
            "trust_score": record.get("trust_score"),
            "signals": record.get("signals", []),
            "remediation": record.get("remediation", ""),
            "hash": record.get("hash"),
            "prev_hash": record.get("prev_hash"),
        },
    }


@click.group()
def main() -> None:
    """ZeroTrust AI Broker audit verification and SIEM export CLI."""


@main.command("verify")
@click.argument("log_file", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--head", type=click.Path(dir_okay=False, path_type=Path), default=None)
@click.option(
    "--public-key",
    default=lambda: os.environ.get("ZT_AUDIT_PUBLIC_KEY", ""),
    help="Base64 or hex Ed25519 public key.",
)
def verify_cmd(log_file: Path, head: Path | None, public_key: str) -> None:
    """Verify hash-chain, signature, and anchored head integrity of LOG_FILE."""
    result = verify_audit_log(log_file, head_path=head, public_key_encoded=public_key)
    payload = {
        "valid": result.valid,
        "records": result.record_count,
        "first_bad_seq": result.first_bad_seq,
        "reason": result.reason,
        "truncation_checked": result.truncation_checked,
        "signature_checked": result.signature_checked,
    }
    click.echo(json.dumps(payload, indent=2))
    sys.exit(0 if result.valid else 1)


@main.command("export")
@click.argument("log_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--format", "fmt", type=click.Choice(["ecs", "json"]), default="ecs")
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), default=None)
def export_cmd(log_file: Path, fmt: str, out: Path | None) -> None:
    """Export LOG_FILE to ECS-aligned JSON or raw JSON array for SIEM ingestion."""
    records = [
        json.loads(line)
        for line in log_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    exported = [to_ecs_record(r) for r in records] if fmt == "ecs" else records
    text = json.dumps(exported, indent=2)
    if out is not None:
        out.write_text(text + "\n", encoding="utf-8")
        click.echo(f"Exported {len(exported)} records to {out}")
    else:
        click.echo(text)


@main.command("show")
@click.argument("log_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--limit", default=50, show_default=True)
def show_cmd(log_file: Path, limit: int) -> None:
    """Display a human-readable summary table of recent audit records."""
    lines = [
        json.loads(line)
        for line in log_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    for rec in lines[-limit:]:
        seq = rec.get("seq")
        ts = str(rec.get("ts", ""))[:19]
        agent = str(rec.get("agent", ""))[:10]
        tool = str(rec.get("tool", ""))[:22]
        decision = str(rec.get("decision", ""))[:7]
        reason = str(rec.get("reason", ""))[:60]
        click.echo(f"#{seq:<4} {ts} {agent:<10} {tool:<22} {decision:<7} | {reason}")


if __name__ == "__main__":
    main()
