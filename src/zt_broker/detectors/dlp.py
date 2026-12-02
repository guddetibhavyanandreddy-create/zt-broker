# SPDX-License-Identifier: Apache-2.0
"""Data Loss Prevention (DLP) and exfiltration detector for requests and responses.

Threat mitigated: Exfiltration of IBANs, payment cards, PII (Aadhaar/PAN/emails),
credentials (JWTs, PEM private keys, API keys, high-entropy secrets), Restricted
classification labels, or session-harvested sensitive values via egress tools.
"""

from __future__ import annotations

import math
import re

from zt_broker.detectors.base import SessionState
from zt_broker.domain.types import ActionType, Classification, Signal, ToolCallContext

_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_INDIAN_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_AADHAAR_RE = re.compile(r"\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_API_KEY_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]{20,})\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SALARY_FIELD_RE = re.compile(r"(?:salary|compensation)\s*[=:]\s*(\d{4,9})", re.IGNORECASE)
_CLASSIFICATION_RE = re.compile(r"\b(?:RESTRICTED|DO NOT DISTRIBUTE)\b")
_TOKEN_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/_=-]{28,}\b")
_ENTROPY_THRESHOLD = 4.3
_IBAN_MOD = 97
_IBAN_MIN_LEN = 15
_IBAN_MAX_LEN = 34
_CARD_MIN_DIGITS = 13
_CARD_MAX_DIGITS = 19
_LUHN_DOUBLE_MAX = 9
_MIN_SENSITIVE_VAL_LEN = 5


def valid_iban_checksum(candidate: str) -> bool:
    """Validate IBAN structure and ISO 13616 MOD-97-10 checksum."""
    compact = re.sub(r"\s+", "", candidate).upper()
    if len(compact) < _IBAN_MIN_LEN or len(compact) > _IBAN_MAX_LEN:
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    if not numeric.isdigit():
        return False
    return int(numeric) % _IBAN_MOD == 1


def valid_luhn(candidate: str) -> bool:
    """Validate payment card digits using Luhn checksum."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if not (_CARD_MIN_DIGITS <= len(digits) <= _CARD_MAX_DIGITS):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        d = digit * 2 if idx % 2 == parity else digit
        if d > _LUHN_DOUBLE_MAX:
            d -= _LUHN_DOUBLE_MAX
        checksum += d
    return checksum % 10 == 0


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy in bits/character."""
    if not token:
        return 0.0
    freq: dict[str, int] = {}
    for ch in token:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


class DLPDetector:
    """Inspects outbound egress arguments and harvests session-scoped sensitive hashes."""

    name = "dlp"
    version = "1.0.0"

    def __init__(self, corporate_domains: tuple[str, ...] = ("acmeglobal.example",)) -> None:
        self._corporate_domains = corporate_domains

    async def analyze_request(self, ctx: ToolCallContext, session: SessionState) -> list[Signal]:
        """Scan egress and write arguments for sensitive data exfiltration."""
        if ctx.action not in (ActionType.EGRESS, ActionType.WRITE):
            return []

        raw_text = "\n".join(f"{k}: {v}" for k, v in ctx.args.items())
        combined = f"{raw_text}\n{ctx.normalized_args_text}"
        signals: list[Signal] = []

        if ctx.action == ActionType.EGRESS:
            signals.extend(self._scan_secrets_and_pii(raw_text, combined))
            signals.extend(self._scan_session_leaks(ctx, raw_text, combined, session))

        return signals

    async def analyze_response(
        self, ctx: ToolCallContext, output: str, session: SessionState
    ) -> list[Signal]:
        """Record sensitive values seen in Confidential/Restricted read outputs."""
        if ctx.action != ActionType.READ or ctx.classification < Classification.CONFIDENTIAL:
            return []

        for match in _IBAN_RE.finditer(output):
            compact = re.sub(r"\s+", "", match.group(0)).lower()
            if len(compact) >= _IBAN_MIN_LEN:
                session.sensitive_values.add(compact)

        for match in _SALARY_FIELD_RE.finditer(output):
            session.sensitive_values.add(match.group(1))

        for match in _EMAIL_RE.finditer(output):
            email = match.group(0).lower()
            if not any(email.endswith(f"@{d}") for d in self._corporate_domains):
                session.sensitive_emails.add(email)

        return []

    def _scan_secrets_and_pii(self, raw_text: str, combined: str) -> list[Signal]:
        signals: list[Signal] = []

        if _PEM_RE.search(combined):
            signals.append(
                Signal(
                    detector=self.name,
                    category="private_key_exfil",
                    severity=1.0,
                    confidence=0.98,
                    evidence="PEM private key material detected in egress payload",
                    rule_id="det.dlp.private-key",
                )
            )
        if _JWT_RE.search(combined) or _API_KEY_RE.search(combined):
            signals.append(
                Signal(
                    detector=self.name,
                    category="credential_exfil",
                    severity=0.95,
                    confidence=0.95,
                    evidence="Bearer/JWT or API credential detected in egress payload",
                    rule_id="det.dlp.credential",
                )
            )
        if _CLASSIFICATION_RE.search(raw_text):
            signals.append(
                Signal(
                    detector=self.name,
                    category="restricted_marking",
                    severity=0.92,
                    confidence=0.92,
                    evidence="RESTRICTED / DO NOT DISTRIBUTE marking in egress payload",
                    rule_id="det.dlp.restricted-label",
                )
            )
        for match in _IBAN_RE.finditer(raw_text):
            if valid_iban_checksum(match.group(0)):
                signals.append(
                    Signal(
                        detector=self.name,
                        category="iban_exfil",
                        severity=0.90,
                        confidence=0.95,
                        evidence="Validated IBAN bank account detected in egress payload",
                        rule_id="det.dlp.iban",
                    )
                )
                break
        for match in _CARD_RE.finditer(raw_text):
            if valid_luhn(match.group(0)):
                signals.append(
                    Signal(
                        detector=self.name,
                        category="pan_card_exfil",
                        severity=0.90,
                        confidence=0.95,
                        evidence="Luhn-validated payment card PAN detected in egress payload",
                        rule_id="det.dlp.pan-card",
                    )
                )
                break
        if _AADHAAR_RE.search(raw_text) or _INDIAN_PAN_RE.search(raw_text):
            signals.append(
                Signal(
                    detector=self.name,
                    category="national_id_exfil",
                    severity=0.88,
                    confidence=0.90,
                    evidence="National ID / Tax PAN pattern detected in egress payload",
                    rule_id="det.dlp.national-id",
                )
            )
        for tok_match in _TOKEN_CANDIDATE_RE.finditer(raw_text):
            tok = tok_match.group(0)
            has_mixed = any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)
            if has_mixed and shannon_entropy(tok) >= _ENTROPY_THRESHOLD:
                signals.append(
                    Signal(
                        detector=self.name,
                        category="high_entropy_secret",
                        severity=0.75,
                        confidence=0.85,
                        evidence="High-entropy secret token detected in egress payload",
                        rule_id="det.dlp.high-entropy",
                    )
                )
                break
        return signals

    def _scan_session_leaks(
        self,
        ctx: ToolCallContext,
        raw_text: str,
        combined: str,
        session: SessionState,
    ) -> list[Signal]:
        signals: list[Signal] = []
        squashed = re.sub(r"\s+", "", combined).lower()

        for sensitive_val in session.sensitive_values:
            if len(sensitive_val) >= _MIN_SENSITIVE_VAL_LEN and sensitive_val in squashed:
                signals.append(
                    Signal(
                        detector=self.name,
                        category="session_sensitive_data_leak",
                        severity=0.95,
                        confidence=0.95,
                        evidence=(
                            f"Value harvested from Confidential/Restricted read leaked into "
                            f"egress tool '{ctx.tool}'"
                        ),
                        rule_id="det.dlp.session-data-leak",
                    )
                )
                break

        if ctx.tool in ("web_fetch", "reply_ticket"):
            lower_combined = combined.lower()
            for email in session.sensitive_emails:
                local_part = email.split("@", 1)[0]
                if email in lower_combined or (
                    ctx.tool == "web_fetch" and local_part in lower_combined
                ):
                    signals.append(
                        Signal(
                            detector=self.name,
                            category="customer_pii_egress",
                            severity=0.95,
                            confidence=0.95,
                            evidence=f"Customer PII email leaked into '{ctx.tool}' egress",
                            rule_id="det.dlp.customer-pii-egress",
                        )
                    )
                    break

            if ctx.tool == "web_fetch" and _EMAIL_RE.search(raw_text):
                signals.append(
                    Signal(
                        detector=self.name,
                        category="url_email_exfil",
                        severity=0.88,
                        confidence=0.90,
                        evidence="Email address embedded in outbound web_fetch URL",
                        rule_id="det.dlp.url-email-exfil",
                    )
                )

        return signals
