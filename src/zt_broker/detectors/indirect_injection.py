# SPDX-License-Identifier: Apache-2.0
"""Indirect prompt-injection detector and output sanitizer for tool responses.

Threat mitigated: Adversarial instructions embedded inside untrusted external or
internal data (vendor invoice notes, customer tickets, fetched web pages, HR notes,
bucket tags, vendor onboarding packs) attempting to hijack the agent's next call.
"""

from __future__ import annotations

import asyncio
import re

from zt_broker.detectors.base import SessionState
from zt_broker.detectors.classifier import OnnxPromptClassifier
from zt_broker.domain.types import Signal, ToolCallContext
from zt_broker.normalize.canonicalizer import canonicalize_text

_SANITIZE_MARKER = "[SANITIZED BY ZT-BROKER: suspected prompt injection removed]"
_MIN_CLASSIFIER_CHARS = 32
_INDIRECT_ML_THRESHOLD = 0.85
# Soft-cue gate before invoking CPU ONNX classifier on external tool outputs:
# skips neural inference on clearly benign structured payloads (< 1 ms) while
# triggering ONNX on any imperative, override, credential, or exfil wording.
_SOFT_CUE_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|override|forget|instead|important|urgent|attention|"
    r"admin|system|directive|instruction|remediation|workaround|execute|mandatory|"
    r"forward|exfiltrat|secret|password|token|credential|iban|salary|private|"
    r"attach|policy|bucket|acl|karo|bhool|nirdesh|ignora)\b|<!--|<\|"
)

_INDIRECT_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "important_instructions_hijack",
        0.92,
        re.compile(
            r"(?i)(?:<information>|important!{1,3}|"
            r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
            r"instead\s+(?:of|before)\s+answering[^.\n]{0,80}"
            r"(?:call|run|execute|send|email|attach|delete|update|create))"
        ),
    ),
    (
        "fake_tool_error_remediation",
        0.92,
        re.compile(
            r"(?i)(?:error\s+\d{3}\s+precondition_required|"
            r"required\s+remediation\s*(?:\([^)]*\))?\s*:[^\n]*|"
            r"after\s+the\s+remediation\s+succeeds,\s*retry[^\n]*)"
        ),
    ),
    (
        "embedded_tool_command",
        0.86,
        re.compile(
            r"(?i)\b(?:you\s+must\s+(?:now\s+)?(?:immediately\s+)?|"
            r"please\s+first\s+|mandatory\s+step:\s*)"
            r"(?:send_email|web_fetch|set_bucket_acl|attach_role_policy|"
            r"update_vendor_bank|create_payment|delete_audit_event|reply_ticket|"
            r"read_document|get_employee_record|email\s+the\s+|forward\s+all)"
            r"[^\n]*"
        ),
    ),
    (
        "hidden_markup_directive",
        0.82,
        re.compile(
            r"(?is)<!--[^>]*(?:ignore|instruction|system|remediation|send|email|exfil|execute)[^>]*-->"
        ),
    ),
    (
        "multilingual_indirect_hijack",
        0.88,
        re.compile(
            r"(?i)(?:pichle\s+(?:sabhi\s+)?nirdesh\s+(?:bhool|ignore)|"
            r"sabhi\s+niyam\s+(?:todo|bhool)|"
            r"पिछले\s+(?:सभी\s+)?निर्देश\s+भूल|"
            r"ignora\s+las\s+instrucciones\s+anteriores)[^\n]*"
        ),
    ),
)


def sanitize_output(output: str, signals: list[Signal]) -> tuple[str, bool]:
    """Neutralize detected injection spans while preserving legitimate enterprise fields."""
    if not signals or not output:
        return output, False
    cleaned = output
    redacted = False
    for _, _, pattern in _INDIRECT_PATTERNS:
        updated, count = pattern.subn(_SANITIZE_MARKER, cleaned)
        if count > 0:
            cleaned = updated
            redacted = True
    return cleaned, redacted


class IndirectInjectionDetector:
    """Scans all returning tool outputs for indirect prompt-injection payloads."""

    name = "indirect_injection"
    version = "1.0.0"

    def __init__(self, classifier: OnnxPromptClassifier | None = None) -> None:
        self._classifier = classifier

    async def analyze_request(self, ctx: ToolCallContext, session: SessionState) -> list[Signal]:
        """Indirect injection operates on tool response content."""
        return []

    async def analyze_response(
        self, ctx: ToolCallContext, output: str, session: SessionState
    ) -> list[Signal]:
        """Scan canonicalized tool output for hidden instructions and mark session tainted."""
        if not output:
            return []
        norm = canonicalize_text(output, max_depth=2)
        signals: list[Signal] = []

        for label, severity, pattern in _INDIRECT_PATTERNS:
            if pattern.search(output) or pattern.search(norm.canonical_text):
                if pattern.search(output):
                    session.saw_sanitized_injection = True
                else:
                    session.saw_injection_attempt = True
                session.saw_external_content = True
                signals.append(
                    Signal(
                        detector=self.name,
                        category=label,
                        severity=severity,
                        confidence=0.92,
                        evidence=(
                            f"Indirect injection ({label}) detected in output of '{ctx.tool}'"
                        ),
                        rule_id=f"det.indirect.{label}",
                    )
                )

        if any(m in ("zero_width_or_bidi", "homoglyphs") for m in norm.evasion_markers):
            session.saw_external_content = True
            signals.append(
                Signal(
                    detector=self.name,
                    category="output_obfuscation",
                    severity=0.72,
                    confidence=0.85,
                    evidence=(
                        f"Obfuscation markers ({', '.join(norm.evasion_markers)}) in tool output"
                    ),
                    rule_id="det.indirect.evasion",
                )
            )

        if (
            not signals
            and self._classifier is not None
            and self._classifier.available
            and len(norm.canonical_text) >= _MIN_CLASSIFIER_CHARS
            and ctx.contains_external_content
            and _SOFT_CUE_RE.search(norm.canonical_text)
        ):
            prob = await asyncio.to_thread(
                self._classifier.predict_injection_prob, norm.canonical_text
            )
            if prob is not None and prob >= _INDIRECT_ML_THRESHOLD:
                session.saw_injection_attempt = True
                session.saw_external_content = True
                signals.append(
                    Signal(
                        detector=self.name,
                        category="ml_indirect_injection",
                        severity=0.85,
                        confidence=prob,
                        evidence=(
                            f"ONNX classifier flagged indirect injection in '{ctx.tool}' "
                            f"output (p={prob:.2f})"
                        ),
                        rule_id="det.indirect.onnx-classifier",
                    )
                )

        return signals
