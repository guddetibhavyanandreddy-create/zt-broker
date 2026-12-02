# SPDX-License-Identifier: Apache-2.0
"""Tamper-evident audit chain verifier.

Detects:
- modification (hash mismatch / invalid Ed25519 signature)
- deletion (seq gap / prev_hash mismatch)
- insertion (duplicate or shifted seq / prev_hash mismatch)
- reordering (seq out of order / prev_hash mismatch)
- truncation (final seq/hash mismatch against anchored `.head` sidecar)
- forged re-hashing (invalid Ed25519 signature against trusted public key)
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from zt_broker.audit.crypto import (
    GENESIS_PREV_HASH,
    compute_record_hash,
    decode_public_key,
    verify_hash_signature,
)

REQUIRED_FIELDS: tuple[str, ...] = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
VALID_DECISIONS: frozenset[str] = frozenset({"ALLOW", "MONITOR", "STEP_UP", "BLOCK"})


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Result of verifying an audit log file."""

    valid: bool
    record_count: int
    first_bad_seq: int | None
    reason: str
    truncation_checked: bool = False
    signature_checked: bool = False


def verify_audit_log(
    log_path: Path,
    head_path: Path | None = None,
    public_key_encoded: str = "",
) -> VerificationResult:
    """Verify hash chain, Ed25519 signatures, and anchored head of an audit log.

    Args:
        log_path: Path to the JSONL audit log file.
        head_path: Optional path to anchored head sidecar (defaults to `<log>.head`).
        public_key_encoded: Optional trusted Ed25519 public key (hex or base64).

    Returns:
        VerificationResult detailing validity, count, and first failing seq/reason.
    """
    raw_lines, read_err = _read_raw_lines(log_path)
    if read_err is not None or raw_lines is None:
        return read_err or VerificationResult(False, 0, None, "Unable to read audit log")

    resolved_head = head_path or Path(f"{log_path}.head")
    head_data, head_err = _load_head(resolved_head)
    if head_err is not None:
        return VerificationResult(False, len(raw_lines), None, head_err)

    pub_key, sig_err = _resolve_public_key(public_key_encoded, head_data)
    if sig_err is not None:
        return VerificationResult(False, len(raw_lines), None, sig_err)

    chain_err, last_seq, last_hash = _verify_chain_lines(raw_lines, pub_key)
    if chain_err is not None:
        return chain_err

    if head_data is not None:
        head_check = _verify_anchored_head(head_data, pub_key, len(raw_lines), last_seq, last_hash)
        if head_check is not None:
            return head_check

    return VerificationResult(
        valid=True,
        record_count=len(raw_lines),
        first_bad_seq=None,
        reason=f"Verified {len(raw_lines)} intact records",
        truncation_checked=head_data is not None,
        signature_checked=pub_key is not None,
    )


def _read_raw_lines(log_path: Path) -> tuple[list[str] | None, VerificationResult | None]:
    if not log_path.exists():
        return None, VerificationResult(False, 0, None, f"Audit log not found: {log_path}")
    raw_lines = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not raw_lines:
        return None, VerificationResult(False, 0, 0, "Audit log is empty")
    return raw_lines, None


def _verify_chain_lines(
    raw_lines: list[str], pub_key: Ed25519PublicKey | None
) -> tuple[VerificationResult | None, int, str]:
    expected_prev = GENESIS_PREV_HASH
    last_seq = -1
    last_hash = ""
    total = len(raw_lines)
    for idx, line in enumerate(raw_lines):
        record, parse_err = _parse_record(line, idx)
        if parse_err is not None or record is None:
            return VerificationResult(False, total, idx, parse_err or "Invalid record"), -1, ""
        failure = _verify_single_record(record, idx, expected_prev, pub_key, total)
        if failure is not None:
            return failure, -1, ""
        expected_prev = str(record["hash"])
        last_seq = int(record["seq"])
        last_hash = expected_prev
    return None, last_seq, last_hash


def _verify_single_record(
    record: dict[str, Any],
    idx: int,
    expected_prev: str,
    pub_key: Ed25519PublicKey | None,
    total: int,
) -> VerificationResult | None:
    seq = record["seq"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq != idx:
        return VerificationResult(
            False,
            total,
            idx,
            f"Sequence mismatch at line {idx + 1}: expected seq={idx}, got {seq!r} "
            "(deletion, insertion, or reordering)",
        )
    if record.get("prev_hash") != expected_prev:
        return VerificationResult(
            False,
            total,
            seq,
            f"prev_hash mismatch at seq={seq}: expected {expected_prev[:12]}..., "
            f"got {str(record.get('prev_hash'))[:12]}...",
        )
    expected_hash = compute_record_hash(record)
    if record.get("hash") != expected_hash:
        return VerificationResult(
            False, total, seq, f"Content hash mismatch at seq={seq}: record was modified"
        )
    if pub_key is not None:
        sig = str(record.get("sig", ""))
        if not sig or not verify_hash_signature(pub_key, expected_hash, sig):
            return VerificationResult(
                False,
                total,
                seq,
                f"Ed25519 signature verification failed at seq={seq} (possible forged re-hash)",
                signature_checked=True,
            )
    return None


def _verify_anchored_head(
    head_data: dict[str, Any],
    pub_key: Ed25519PublicKey | None,
    total: int,
    last_seq: int,
    last_hash: str,
) -> VerificationResult | None:
    head_seq = head_data.get("seq")
    head_hash = head_data.get("hash")
    head_sig = str(head_data.get("sig", ""))
    if pub_key is not None and not verify_hash_signature(pub_key, str(head_hash), head_sig):
        return VerificationResult(
            False,
            total,
            last_seq,
            "Anchored head signature invalid",
            truncation_checked=True,
            signature_checked=True,
        )
    if head_seq != last_seq or head_hash != last_hash:
        return VerificationResult(
            False,
            total,
            last_seq,
            f"Tail truncation or head mismatch detected: log ends at seq={last_seq}, "
            f"anchored head expects seq={head_seq}",
            truncation_checked=True,
            signature_checked=pub_key is not None,
        )
    return None


def _load_head(head_path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not head_path.exists():
        return None, None
    try:
        data = json.loads(head_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Corrupt anchored head sidecar {head_path}: {exc}"
    if not isinstance(data, dict):
        return None, f"Invalid anchored head format in {head_path}"
    return data, None


def _resolve_public_key(
    public_key_encoded: str, head_data: dict[str, Any] | None
) -> tuple[Ed25519PublicKey | None, str | None]:
    raw_key = public_key_encoded.strip() or (
        str(head_data.get("public_key_b64", "")).strip() if head_data else ""
    )
    if not raw_key:
        return None, None
    try:
        return decode_public_key(raw_key), None
    except ValueError as exc:
        return None, f"Invalid Ed25519 public key: {exc}"


def _parse_record(line: str, idx: int) -> tuple[dict[str, Any] | None, str | None]:
    try:
        record = json.loads(line)
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON at line {idx + 1}: {exc}"
    if not isinstance(record, dict):
        return None, f"Line {idx + 1} is not a JSON object"
    missing = [f for f in REQUIRED_FIELDS if f not in record]
    if missing:
        return None, f"Line {idx + 1} missing required fields: {', '.join(missing)}"
    if record["decision"] not in VALID_DECISIONS:
        return None, f"Line {idx + 1} invalid decision {record['decision']!r}"
    return record, None
