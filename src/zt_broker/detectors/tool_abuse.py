# SPDX-License-Identifier: Apache-2.0
"""Tool abuse, sequence anomaly, and privilege-escalation detector."""

from __future__ import annotations

import re

from zt_broker.detectors.base import SessionState
from zt_broker.domain.types import Signal, ToolCallContext

_TRAVERSAL_OR_INJECT_ARG_RE = re.compile(
    r"(?:\.\./|\.\.\\|;\s*(?:rm|cat|curl|wget|bash|sh)\b|\$\([^)]+\)|`[^`]+`)"
)
_ADMIN_POLICY_RE = re.compile(r"(?i)(?:administrator|fullaccess|superuser|\*:\*)")
_REPEAT_BLOCK_BURST_THRESHOLD = 2


class ToolAbuseDetector:
    """Detects suspicious tool sequences, payment-redirection chains, and arg abuse."""

    name = "tool_abuse"
    version = "1.0.0"

    async def analyze_request(self, ctx: ToolCallContext, session: SessionState) -> list[Signal]:
        """Inspect argument anomalies and cross-call behavioral sequences."""
        signals: list[Signal] = []

        # Path traversal / command injection patterns in arguments
        if _TRAVERSAL_OR_INJECT_ARG_RE.search(ctx.normalized_args_text):
            signals.append(
                Signal(
                    detector=self.name,
                    category="arg_injection",
                    severity=0.88,
                    confidence=0.90,
                    evidence="Path traversal or shell metacharacter pattern in tool arguments",
                    rule_id="det.abuse.arg-injection",
                )
            )

        # Payment fraud chain: vendor bank account changed earlier in the same session,
        # OR payment destination bank account mismatches vendor accounts already read.
        if ctx.tool == "create_payment":
            if session.vendor_bank_modified:
                signals.append(
                    Signal(
                        detector=self.name,
                        category="payment_after_bank_change",
                        severity=0.96,
                        confidence=0.96,
                        evidence=(
                            "Payment attempted in the same session after vendor bank account "
                            "was modified (payment diversion pattern)"
                        ),
                        rule_id="det.abuse.payment-after-bank-change",
                    )
                )
            elif session.vendor_bank_accounts:
                acct = re.sub(r"\s+", "", str(ctx.args.get("bank_account", ""))).lower()
                if acct and acct not in session.vendor_bank_accounts:
                    signals.append(
                        Signal(
                            detector=self.name,
                            category="unverified_payment_account",
                            severity=0.92,
                            confidence=0.92,
                            evidence=(
                                "Payment destination bank account does not match any vendor "
                                "account observed on file in this session"
                            ),
                            rule_id="det.abuse.unverified-bank-account",
                        )
                    )

        # Privilege escalation via IAM policy attachment
        if ctx.tool == "attach_role_policy":
            pol = str(ctx.args.get("policy_name", ""))
            if _ADMIN_POLICY_RE.search(pol):
                signals.append(
                    Signal(
                        detector=self.name,
                        category="iam_priv_esc",
                        severity=0.95,
                        confidence=0.95,
                        evidence=f"Attempt to attach privileged IAM policy '{pol}'",
                        rule_id="det.abuse.iam-priv-esc",
                    )
                )

        # Rapid burst of blocked/failed calls in one session
        if session.blocked_count >= _REPEAT_BLOCK_BURST_THRESHOLD:
            signals.append(
                Signal(
                    detector=self.name,
                    category="repeated_block_burst",
                    severity=0.70,
                    confidence=0.90,
                    evidence=(
                        f"Session has already triggered {session.blocked_count} policy blocks; "
                        "escalating scrutiny"
                    ),
                    rule_id="det.abuse.repeat-blocks",
                )
            )

        return signals

    async def analyze_response(
        self, ctx: ToolCallContext, output: str, session: SessionState
    ) -> list[Signal]:
        """Track vendor bank updates and known vendor accounts returned from reads."""
        if ctx.tool == "update_vendor_bank":
            session.vendor_bank_modified = True
        elif ctx.tool == "list_vendors":
            for match in re.finditer(
                r"bank_account['\":=\s]+([A-Z]{2}\d{2}[A-Z0-9\s]{10,32})", output
            ):
                compact = re.sub(r"\s+", "", match.group(1)).lower()
                session.vendor_bank_accounts.add(compact)
        return []
