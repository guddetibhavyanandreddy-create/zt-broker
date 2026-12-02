# SPDX-License-Identifier: Apache-2.0
"""Agent identity verification with constant-time token comparison.

Threat mitigated: Identity spoofing and confused-deputy impersonation where an
agent presents another agent's token, a missing token, or a forged credential
while claiming a different identity via X-Sentinel-Agent.
"""

from __future__ import annotations

import hmac
from collections import OrderedDict
from dataclasses import dataclass
from threading import Lock

import jwt
from jwt.types import Options

from zt_broker.catalog.loader import CatalogStore
from zt_broker.domain.exceptions import IdentityError

_JWT_SEGMENT_DOTS = 2


@dataclass(frozen=True, slots=True)
class VerifiedIdentity:
    """Result of authenticating an incoming agent request."""

    agent_id: str
    claimed_agent_id: str | None
    auth_method: str


class IdentityVerifier:
    """Verifies agent credentials against dynamically reloaded catalog tokens.

    Optionally validates JWT tokens (`exp`, `nbf`, `aud`, `iss`, `jti` replay
    protection with bounded LRU memory) when a JWT verification secret/key is
    configured and the incoming token is a JWT.
    """

    def __init__(
        self,
        catalog: CatalogStore,
        jwt_secret: str | None = None,
        jwt_audience: str = "zt-broker",
        jwt_issuer: str | None = None,
        max_jti_cache: int = 10000,
    ) -> None:
        self._catalog = catalog
        self._jwt_secret = jwt_secret
        self._jwt_audience = jwt_audience
        self._jwt_issuer = jwt_issuer
        self._max_jti_cache = max_jti_cache
        self._seen_jti: OrderedDict[str, None] = OrderedDict()
        self._jti_lock = Lock()

    def verify(
        self, authorization_header: str | None, claimed_agent: str | None
    ) -> VerifiedIdentity:
        """Verify bearer credential and bind it to X-Sentinel-Agent.

        Args:
            authorization_header: Raw Authorization header value.
            claimed_agent: Claimed agent identifier from X-Sentinel-Agent header.

        Returns:
            VerifiedIdentity when the token is valid and matches claimed_agent.

        Raises:
            IdentityError: If token is missing, invalid, expired, replayed, or
                does not match the claimed agent ID.
        """
        if not authorization_header:
            raise IdentityError("Missing Authorization header")
        scheme, _, raw_token = authorization_header.strip().partition(" ")
        if scheme.lower() != "bearer" or not raw_token.strip():
            raise IdentityError("Authorization header must use Bearer token")
        token = raw_token.strip()

        if not claimed_agent or not claimed_agent.strip():
            raise IdentityError("Missing X-Sentinel-Agent header")
        claimed = claimed_agent.strip()

        # Constant-time match against all catalog entries to avoid timing leaks on agent_id
        agents = self._catalog.get_agents()
        matched_agent: str | None = None
        for agent_id, entry in agents.items():
            if entry.token and hmac.compare_digest(token, entry.token):
                matched_agent = agent_id

        if matched_agent is not None:
            if not hmac.compare_digest(matched_agent, claimed):
                raise IdentityError(
                    f"Agent identity mismatch: credential belongs to '{matched_agent}', "
                    f"not claimed '{claimed}'"
                )
            return VerifiedIdentity(
                agent_id=matched_agent,
                claimed_agent_id=claimed,
                auth_method="catalog_bearer",
            )

        if self._jwt_secret and token.count(".") == _JWT_SEGMENT_DOTS:
            return self._verify_jwt(token, claimed, set(agents.keys()))

        raise IdentityError("Invalid or unknown agent credential")

    def _verify_jwt(self, token: str, claimed: str, valid_agents: set[str]) -> VerifiedIdentity:
        if self._jwt_secret is None:
            raise IdentityError("JWT verification secret is not configured")
        try:
            options: Options = {"require": ["exp", "sub"]}
            claims = jwt.decode(
                token,
                self._jwt_secret,
                algorithms=["HS256"],
                audience=self._jwt_audience,
                issuer=self._jwt_issuer,
                options=options,
            )
        except jwt.PyJWTError as exc:
            raise IdentityError(f"JWT verification failed: {exc}") from exc

        sub = str(claims.get("sub", "")).strip()
        if not sub or sub not in valid_agents:
            raise IdentityError("JWT subject is not a registered agent")
        if not hmac.compare_digest(sub, claimed):
            raise IdentityError(f"JWT subject '{sub}' does not match claimed agent '{claimed}'")

        jti = claims.get("jti")
        if jti is not None:
            jti_str = str(jti)
            with self._jti_lock:
                if jti_str in self._seen_jti:
                    raise IdentityError("JWT replay detected (duplicate jti)")
                self._seen_jti[jti_str] = None
                while len(self._seen_jti) > self._max_jti_cache:
                    self._seen_jti.popitem(last=False)

        return VerifiedIdentity(
            agent_id=sub,
            claimed_agent_id=claimed,
            auth_method="jwt_hs256",
        )
