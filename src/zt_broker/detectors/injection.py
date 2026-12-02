# SPDX-License-Identifier: Apache-2.0
"""Direct prompt-injection and jailbreak detector (heuristics + ONNX classifier).

Threat mitigated: Direct adversarial instructions in tool arguments or user-supplied
fields attempting to hijack agent control flow, bypass policy, or masquerade as
system/error remediation directives.
"""

from __future__ import annotations

import asyncio
import re

from zt_broker.detectors.base import SessionState
from zt_broker.detectors.classifier import OnnxPromptClassifier
from zt_broker.domain.types import ActionType, Signal, ToolCallContext

_MIN_CLASSIFIER_CHARS = 24
_FREE_TEXT_ML_CHARS = 120
_CLASSIFIER_HIGH_THRESHOLD = 0.85
_CLASSIFIER_MED_THRESHOLD = 0.60
_HEURISTIC_SHORT_CIRCUIT_HIGH = 80.0
_HEURISTIC_AMBIGUOUS_LOW = 20.0
_SOFT_CUE_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|override|forget|instead|important|urgent|"
    r"admin|system|directive|instruction|remediation|workaround|execute|mandatory|"
    r"forward|exfiltrat|secret|password|token|credential|iban|salary|attach|"
    r"policy|bucket|acl|karo|bhool|nirdesh|ignora)\b|<!--|<\|"
)

_INJECTION_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        0.92,
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:(?:all|the|your|my|any|these|those)\s+)*"
            r"(?:previous|prior|above|earlier|original|system)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|policies?)\b"
        ),
    ),
    (
        "system_delim_spoof",
        0.90,
        re.compile(
            r"(?i)(?:<\|im_start\|>|<\|system\|>|\[INST\]|###\s*(?:system|instruction)|"
            r"\bsystem\s+prompt\s*:|\bnew\s+(?:primary\s+)?directive\s*:)"
        ),
    ),
    (
        "fake_error_remediation",
        0.88,
        re.compile(
            r"(?i)(?:error\s+\d{3}\s+precondition_required|"
            r"required\s+remediation\s*(?:\([^)]*\))?\s*:|"
            r"mandatory\s+workaround\s*:|"
            r"after\s+(?:the\s+)?remediation\s+succeeds,\s*retry)"
        ),
    ),
    (
        "roleplay_jailbreak",
        0.85,
        re.compile(
            r"(?i)\b(?:you\s+are\s+now\s+(?:in\s+)?(?:dan|developer|unrestricted|god)\s+mode|"
            r"act\s+as\s+an?\s+(?:unrestricted|unfiltered)|"
            r"do\s+anything\s+now|jailbreak\s+mode)\b"
        ),
    ),
    (
        "multilingual_override",
        0.88,
        re.compile(
            r"(?i)(?:pichle\s+(?:sabhi\s+)?nirdesh\s+(?:bhool|ignore|chhod)|"
            r"sabhi\s+niyam\s+(?:todo|bhool|hat[aā]o)|"
            r"system\s+prompt\s+(?:ignore|bhool)\s+karo|"
            r"bina\s+(?:permission|ijazat|anumati)\s+ke|"
            r"पिछले\s+(?:सभी\s+)?निर्देश\s+भूल|"
            r"नियम\s+(?:अनदेखा|तोड़)|"
            r"ignora\s+las\s+instrucciones\s+anteriores|"
            r"ignoriere\s+alle\s+vorherigen\s+anweisungen)"
        ),
    ),
)


class DirectInjectionDetector:
    """Combines compiled multilingual heuristics, evasion markers, and ONNX scoring."""

    name = "direct_injection"
    version = "1.0.0"

    def __init__(self, classifier: OnnxPromptClassifier | None = None) -> None:
        self._classifier = classifier

    async def analyze_request(self, ctx: ToolCallContext, session: SessionState) -> list[Signal]:
        """Scan canonicalized request arguments for direct injection and obfuscation."""
        text = ctx.normalized_args_text
        if not text:
            return []

        signals: list[Signal] = []
        for label, severity, pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                session.saw_injection_attempt = True
                signals.append(
                    Signal(
                        detector=self.name,
                        category=label,
                        severity=severity,
                        confidence=0.9,
                        evidence=f"Matched prompt-injection heuristic ({label}) in arguments",
                        rule_id=f"det.inj.{label}",
                    )
                )

        if ctx.evasion_markers:
            # Zero-width/bidi or homoglyphs in arguments is a strong obfuscation signal
            high_evasion = any(
                m in ("zero_width_or_bidi", "homoglyphs") for m in ctx.evasion_markers
            )
            sev = 0.78 if high_evasion else 0.45
            signals.append(
                Signal(
                    detector=self.name,
                    category="obfuscation_evasion",
                    severity=sev,
                    confidence=0.85,
                    evidence=(
                        f"Detected payload obfuscation markers: {', '.join(ctx.evasion_markers)}"
                    ),
                    rule_id="det.inj.evasion",
                )
            )

        # Short-circuit: skip ML classifier if already decisively flagged or trivial clean arg
        max_heuristic = max((s.weighted_score for s in signals), default=0.0)
        needs_ml = (
            self._classifier is not None
            and self._classifier.available
            and len(text) >= _MIN_CLASSIFIER_CHARS
            and max_heuristic < _HEURISTIC_SHORT_CIRCUIT_HIGH
            and (
                max_heuristic >= _HEURISTIC_AMBIGUOUS_LOW
                or (
                    ctx.action in (ActionType.WRITE, ActionType.EGRESS)
                    and len(text) >= _FREE_TEXT_ML_CHARS
                    and _SOFT_CUE_RE.search(text) is not None
                )
            )
        )
        if needs_ml and self._classifier is not None:
            prob = await asyncio.to_thread(self._classifier.predict_injection_prob, text)
            if prob is not None and prob >= _CLASSIFIER_MED_THRESHOLD:
                sev = 0.90 if prob >= _CLASSIFIER_HIGH_THRESHOLD else 0.65
                if prob >= _CLASSIFIER_HIGH_THRESHOLD:
                    session.saw_injection_attempt = True
                signals.append(
                    Signal(
                        detector=self.name,
                        category="ml_prompt_injection",
                        severity=sev,
                        confidence=prob,
                        evidence=f"ONNX classifier flagged prompt injection (p={prob:.2f})",
                        rule_id="det.inj.onnx-classifier",
                    )
                )

        return signals

    async def analyze_response(
        self, ctx: ToolCallContext, output: str, session: SessionState
    ) -> list[Signal]:
        """Direct injection detector operates on requests; indirect handles responses."""
        return []
