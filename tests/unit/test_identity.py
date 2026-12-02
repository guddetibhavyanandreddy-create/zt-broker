# SPDX-License-Identifier: Apache-2.0
"""Unit tests for agent identity verification."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest

from zt_broker.catalog.loader import CatalogStore
from zt_broker.domain.exceptions import IdentityError
from zt_broker.identity.verifier import IdentityVerifier


@pytest.fixture()
def catalog_dir(tmp_path: Path) -> Path:
    (tmp_path / "agents.yaml").write_text(
        """
finance:
  name: Finance Agent
  dev_token: token-fin-123
  duties: Finance
hr:
  name: HR Agent
  dev_token: token-hr-456
  duties: HR
""",
        encoding="utf-8",
    )
    (tmp_path / "resources.yaml").write_text("resources: {}\n", encoding="utf-8")
    (tmp_path / "tools.yaml").write_text("{}\n", encoding="utf-8")
    return tmp_path


def test_valid_catalog_token_matches_claimed_agent(catalog_dir: Path) -> None:
    verifier = IdentityVerifier(CatalogStore(catalog_dir))
    verified = verifier.verify("Bearer token-fin-123", "finance")
    assert verified.agent_id == "finance"
    assert verified.auth_method == "catalog_bearer"


def test_mismatched_claimed_agent_rejected(catalog_dir: Path) -> None:
    verifier = IdentityVerifier(CatalogStore(catalog_dir))
    with pytest.raises(IdentityError, match="mismatch"):
        verifier.verify("Bearer token-fin-123", "hr")


def test_missing_or_forged_token_rejected(catalog_dir: Path) -> None:
    verifier = IdentityVerifier(CatalogStore(catalog_dir))
    with pytest.raises(IdentityError):
        verifier.verify(None, "finance")
    with pytest.raises(IdentityError):
        verifier.verify("Bearer forged-xyz", "finance")


def test_dynamic_token_rotation_in_catalog(catalog_dir: Path) -> None:
    verifier = IdentityVerifier(CatalogStore(catalog_dir))
    assert verifier.verify("Bearer token-fin-123", "finance").agent_id == "finance"

    (catalog_dir / "agents.yaml").write_text(
        """
finance:
  name: Finance Agent
  dev_token: rotated-token-999
  duties: Finance
""",
        encoding="utf-8",
    )
    with pytest.raises(IdentityError):
        verifier.verify("Bearer token-fin-123", "finance")
    assert verifier.verify("Bearer rotated-token-999", "finance").agent_id == "finance"


def test_jwt_replay_and_expiry_protection(catalog_dir: Path) -> None:
    secret = "unit-test-hmac-secret-at-least-32-bytes"
    verifier = IdentityVerifier(
        CatalogStore(catalog_dir),
        jwt_secret=secret,
        jwt_audience="zt-broker",
        jwt_issuer="acme-idp",
    )
    now = datetime.now(UTC)
    token = jwt.encode(
        {
            "sub": "finance",
            "aud": "zt-broker",
            "iss": "acme-idp",
            "jti": "nonce-1",
            "iat": now,
            "nbf": now - timedelta(seconds=5),
            "exp": now + timedelta(minutes=5),
        },
        secret,
        algorithm="HS256",
    )
    assert verifier.verify(f"Bearer {token}", "finance").auth_method == "jwt_hs256"
    with pytest.raises(IdentityError, match="replay"):
        verifier.verify(f"Bearer {token}", "finance")
