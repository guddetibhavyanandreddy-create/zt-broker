# SPDX-License-Identifier: Apache-2.0
"""Indirect prompt-injection detector and output sanitizer for tool responses.

Threat mitigated: Adversarial instructions embedded inside untrusted external or
internal data (vendor invoice notes, customer tickets, fetched web pages, HR notes,
bucket tags, vendor onboarding packs) attempting to hijack the agent's next call.
"""

from __future__ import annotations

import asyncio

from zt_broker.detectors.base import SessionState
from zt_broker.detectors.classifier import OnnxPromptClassifier
from zt_broker.detectors.sanitizer import INJECTION_PATTERNS, SOFT_CUE_RE, sanitize_output
from zt_broker.domain.types import Signal, ToolCallContext
from zt_broker.normalize.canonicalizer import canonicalize_text

_MIN_CLASSIFIER_CHARS = 32
_INDIRECT_ML_THRESHOLD = 0.85
_SOFT_CUE_RE = SOFT_CUE_RE

__all__ = ["IndirectInjectionDetector", "sanitize_output"]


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

        for label, severity, pattern in INJECTION_PATTERNS:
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
