# SPDX-License-Identifier: Apache-2.0
"""Cryptographic primitives for tamper-evident audit logging (SHA-256 + Ed25519).

Threat mitigated: Silent log modification, deletion, insertion, reordering,
truncation, and forged re-hashing by an attacker with write access to the log file.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GENESIS_PREV_HASH = "0" * 64
HEX_KEY_LEN = 64


def canonical_json_bytes(record: dict[str, Any]) -> bytes:
    """Serialize a dictionary deterministically for cryptographic hashing.

    Excludes mutable signature/hash envelope fields (`hash`, `sig`) so the
    digest covers all payload fields plus `seq` and `prev_hash`.
    """
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def compute_record_hash(record: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonical JSON representation."""
    return hashlib.sha256(canonical_json_bytes(record)).hexdigest()


def public_key_id(public_key: Ed25519PublicKey) -> str:
    """Return short SHA-256 fingerprint of raw Ed25519 public key bytes."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def encode_public_key(public_key: Ed25519PublicKey) -> str:
    """Encode Ed25519 public key as URL-safe base64."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_public_key(encoded: str) -> Ed25519PublicKey:
    """Decode URL-safe base64 or hex Ed25519 public key."""
    text = encoded.strip()
    if len(text) == HEX_KEY_LEN and all(c in "0123456789abcdefABCDEF" for c in text):
        raw = bytes.fromhex(text)
    else:
        raw = base64.urlsafe_b64decode(text)
    return Ed25519PublicKey.from_public_bytes(raw)


def load_or_generate_signing_key(encoded_seed: str = "") -> Ed25519PrivateKey:
    """Load an Ed25519 private key from hex/base64/PEM or generate a fresh one."""
    text = encoded_seed.strip()
    if not text:
        return Ed25519PrivateKey.generate()
    if text.startswith("-----BEGIN"):
        loaded = serialization.load_pem_private_key(text.encode("utf-8"), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Signing key PEM must be an Ed25519 private key")
        return loaded
    if len(text) == HEX_KEY_LEN and all(c in "0123456789abcdefABCDEF" for c in text):
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))
    raw = base64.urlsafe_b64decode(text)
    return Ed25519PrivateKey.from_private_bytes(raw)


@dataclass(frozen=True, slots=True)
class AuditSigner:
    """Ed25519 signer bound to a private key and deterministic key ID."""

    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    key_id: str
    public_key_b64: str

    @classmethod
    def from_seed(cls, encoded_seed: str = "") -> AuditSigner:
        """Create an AuditSigner from an encoded seed or fresh ephemeral keypair."""
        priv = load_or_generate_signing_key(encoded_seed)
        pub = priv.public_key()
        return cls(
            private_key=priv,
            public_key=pub,
            key_id=public_key_id(pub),
            public_key_b64=encode_public_key(pub),
        )

    def sign_hash(self, record_hash: str) -> str:
        """Sign a SHA-256 hex digest string and return base64 signature."""
        sig = self.private_key.sign(record_hash.encode("ascii"))
        return base64.urlsafe_b64encode(sig).decode("ascii")


def verify_hash_signature(public_key: Ed25519PublicKey, record_hash: str, sig_b64: str) -> bool:
    """Verify an Ed25519 signature over a SHA-256 hex digest."""
    try:
        sig = base64.urlsafe_b64decode(sig_b64.encode("ascii"))
        public_key.verify(sig, record_hash.encode("ascii"))
    except (InvalidSignature, ValueError):
        return False
    return True
