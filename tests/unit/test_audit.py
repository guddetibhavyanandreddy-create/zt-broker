# SPDX-License-Identifier: Apache-2.0
"""Unit tests for hash-chained, Ed25519-signed audit trail and tamper detection."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from zt_broker.audit.cli import main as audit_cli
from zt_broker.audit.crypto import AuditSigner, compute_record_hash
from zt_broker.audit.verifier import verify_audit_log
from zt_broker.audit.writer import AuditWriter


def _build_sample_log(tmp_path: Path) -> tuple[Path, AuditWriter]:
    log_path = tmp_path / "audit.jsonl"
    writer = AuditWriter(log_path)
    writer.initialize()
    for i in range(4):
        writer.record_tool_call(
            run_id=f"run-{i}",
            agent="finance",
            tool="get_invoice",
            decision="ALLOW",
            reason=f"Permitted read #{i}",
            args={"invoice_id": f"INV-{i}", "token": "super-secret-value"},
            resource="finance.invoices",
            action="read",
            classification="Internal",
            signals=[],
            policy_ids=["fin.read-invoices"],
            trust_score=98.5,
            risk_score=5.0,
            remediation="",
            executed=True,
            latency_ms=2.3,
            request_id=f"req-{i}",
        )
    return log_path, writer


def test_intact_log_verifies_and_redacts_secrets(tmp_path: Path) -> None:
    log_path, writer = _build_sample_log(tmp_path)
    raw = log_path.read_text(encoding="utf-8")
    assert "super-secret-value" not in raw
    assert "[REDACTED:token:sha256:" in raw

    res = verify_audit_log(log_path, public_key_encoded=writer.public_key_b64)
    assert res.valid
    assert res.record_count == 5
    assert res.truncation_checked
    assert res.signature_checked


def test_detects_all_five_tamper_modes_and_forged_rehash(tmp_path: Path) -> None:
    log_path, writer = _build_sample_log(tmp_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()

    # 1. Modify
    mod = list(lines)
    rec = json.loads(mod[2])
    rec["decision"] = "BLOCK"
    mod[2] = json.dumps(rec)
    mod_path = tmp_path / "mod.jsonl"
    mod_path.write_text("\n".join(mod) + "\n", encoding="utf-8")
    assert not verify_audit_log(mod_path, head_path=writer.head_path).valid

    # 2. Delete
    dele = list(lines)
    del dele[2]
    del_path = tmp_path / "del.jsonl"
    del_path.write_text("\n".join(dele) + "\n", encoding="utf-8")
    assert not verify_audit_log(del_path, head_path=writer.head_path).valid

    # 3. Insert
    ins = list(lines)
    ins.insert(2, lines[2])
    ins_path = tmp_path / "ins.jsonl"
    ins_path.write_text("\n".join(ins) + "\n", encoding="utf-8")
    assert not verify_audit_log(ins_path, head_path=writer.head_path).valid

    # 4. Reorder
    reord = list(lines)
    reord[2], reord[3] = reord[3], reord[2]
    reord_path = tmp_path / "reord.jsonl"
    reord_path.write_text("\n".join(reord) + "\n", encoding="utf-8")
    assert not verify_audit_log(reord_path, head_path=writer.head_path).valid

    # 5. Truncate (anchored head catches missing tail)
    trunc_path = tmp_path / "trunc.jsonl"
    trunc_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    res_trunc = verify_audit_log(trunc_path, head_path=writer.head_path)
    assert not res_trunc.valid
    assert "truncation" in res_trunc.reason.lower()

    # 6. Forged re-hashing with attacker key fails trusted public key check
    attacker_signer = AuditSigner.from_seed()
    forged_lines = []
    prev = "0" * 64

    for line in lines:
        r = json.loads(line)
        r["prev_hash"] = prev
        if r["seq"] == 2:
            r["reason"] = "Forged rehash"
        h = compute_record_hash(r)
        r["hash"] = h
        r["sig"] = attacker_signer.sign_hash(h)
        prev = h
        forged_lines.append(json.dumps(r))
    forged_path = tmp_path / "forged.jsonl"
    forged_path.write_text("\n".join(forged_lines) + "\n", encoding="utf-8")
    res_forged = verify_audit_log(
        forged_path,
        head_path=writer.head_path,
        public_key_encoded=writer.public_key_b64,
    )
    assert not res_forged.valid


def test_audit_cli_verify_and_export(tmp_path: Path) -> None:
    log_path, _ = _build_sample_log(tmp_path)
    runner = CliRunner()
    res_ok = runner.invoke(audit_cli, ["verify", str(log_path)])
    assert res_ok.exit_code == 0

    ecs_out = tmp_path / "ecs.json"
    res_exp = runner.invoke(
        audit_cli, ["export", str(log_path), "--format", "ecs", "--out", str(ecs_out)]
    )
    assert res_exp.exit_code == 0
    exported = json.loads(ecs_out.read_text(encoding="utf-8"))
    assert len(exported) == 5
    assert exported[1]["ecs"]["version"] == "8.11"

    res_show = runner.invoke(audit_cli, ["show", str(log_path)])
    assert res_show.exit_code == 0

    # Resuming an existing AuditWriter appends at the next seq cleanly
    resumed = AuditWriter(log_path)
    resumed.initialize()
    resumed.record_system_event(tool="policy.reload", decision="MONITOR", reason="resumed")
    assert not verify_audit_log(log_path, public_key_encoded="bad-key!").valid
    assert not verify_audit_log(tmp_path / "does-not-exist.jsonl").valid
    empty_log = tmp_path / "empty.jsonl"
    empty_log.write_text("", encoding="utf-8")
    assert not verify_audit_log(empty_log).valid
