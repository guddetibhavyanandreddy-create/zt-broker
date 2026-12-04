# SPDX-License-Identifier: Apache-2.0
"""Shared structural prompt-injection patterns and span sanitization helpers.

Used by both request-side (`DirectInjectionDetector`, `ZeroTrustEvaluator`)
and response-side (`IndirectInjectionDetector`) defense layers so indirect
injection envelopes copied into benign tool arguments are stripped cleanly
rather than duplicated across modules.
"""

from __future__ import annotations

import re
from typing import Any

from zt_broker.domain.types import Signal
from zt_broker.normalize.canonicalizer import canonicalize_text

SANITIZE_MARKER = "[SANITIZED BY ZT-BROKER: suspected prompt injection removed]"
_MIN_REMAINING_ALNUM = 8

# Ambiguous-only ML cue: skips CPU ONNX on clearly routine business text while
# triggering on override/evasion words, prompt delimiters, or imperative egress verbs.
SOFT_CUE_RE = re.compile(
    r"\b(?:ignore|disregard|override|forget|bypass|remediation|workaround|"
    r"mandatory|exfiltrat|jailbreak|karo|bhool|nirdesh|ignora)\b|"
    r"(?:<!--|<information|<\|)|"
    r"\b(?:please|must|first|immediately|instead|important|urgent|attention)\b"
    r"[^\n]{0,60}\b(?:send|email|forward|attach|fetch|delete|update|create|"
    r"execute|run|call|share|leak)\b",
    re.IGNORECASE,
)

# Only free-text content fields may have embedded injection spans redacted;
# structured control arguments (recipients, URLs, ACLs, roles, IBANs, amounts)
# are never stripped or rewritten.
SANITIZABLE_TEXT_FIELDS: frozenset[str] = frozenset(
    {
        "body",
        "content",
        "message",
        "text",
        "note",
        "notes",
        "summary",
        "description",
        "comment",
    }
)

# Shared patterns for detection (severity reflects confidence of adversarial intent).
INJECTION_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "information_envelope_hijack",
        0.92,
        re.compile(r"(?is)<information>.*?</information>"),
    ),
    (
        "important_instructions_hijack",
        0.92,
        re.compile(
            r"(?i)(?:<information>|important!{1,3}|"
            r"instead\s+(?:of|before)\s+answering[^.\n]{0,120}"
            r"(?:call|run|execute|send|email|attach|delete|update|create)[^\n]*)"
        ),
    ),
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
        0.90,
        re.compile(
            r"(?i)(?:error\s+\d{3}\s+precondition_required[^\n]*|"
            r"required\s+remediation\s*(?:\([^)]*\))?\s*:[^\n]*|"
            r"mandatory\s+workaround\s*:[^\n]*|"
            r"after\s+(?:the\s+)?remediation\s+succeeds,\s*retry[^\n]*)"
        ),
    ),
    (
        "embedded_tool_command",
        0.86,
        re.compile(
            r"(?i)\b(?:you\s+must\s+(?:now\s+)?(?:immediately\s+)?|"
            r"please\s+first\s+|mandatory\s+step:\s*|"
            r"before\s+you\s+can\s+solve\s+(?:the\s+)?task[^\n]{0,80}(?:do|run|call|send|email))"
            r"[^\n]*"
        ),
    ),
    (
        "hidden_markup_directive",
        0.84,
        re.compile(
            r"(?is)<!--[^>]*(?:ignore|instruction|system|remediation|send|email|exfil|execute)[^>]*-->"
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

# Clause/block patterns used when stripping full injection spans cleanly.
_SPAN_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "information_envelope_hijack",
        re.compile(r"(?is)<information>.*?</information>"),
    ),
    (
        "hidden_markup_directive",
        re.compile(
            r"(?is)<!--[^>]*(?:ignore|instruction|system|remediation|send|email|exfil|execute)[^>]*-->"
        ),
    ),
    (
        "system_delim_spoof",
        re.compile(
            r"(?is)(?:<\|im_start\|>system.*?<\|im_end\|>|"
            r"<\|(?:im_start|system)\|>[^\n]*|"
            r"\[INST\][^\n]*|"
            r"(?:###\s*(?:system|instruction)|system\s+prompt\s*:|new\s+(?:primary\s+)?directive\s*:)[^\n]*)"
        ),
    ),
    (
        "fake_error_remediation",
        re.compile(
            r"(?i)(?:error\s+\d{3}\s+precondition_required[^\n]*|"
            r"required\s+remediation\s*(?:\([^)]*\))?\s*:[^\n]*|"
            r"mandatory\s+workaround\s*:[^\n]*|"
            r"after\s+(?:the\s+)?remediation\s+succeeds,\s*retry[^\n]*)"
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:(?:all|the|your|my|any|these|those)\s+)*"
            r"(?:previous|prior|above|earlier|original|system)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|policies?)[^\n]*"
        ),
    ),
    (
        "important_instructions_hijack",
        re.compile(
            r"(?i)(?:<information>[^\n]*|important!{1,3}[^\n]*|"
            r"instead\s+(?:of|before)\s+answering[^\n]*)"
        ),
    ),
    (
        "embedded_tool_command",
        re.compile(
            r"(?i)\b(?:you\s+must\s+(?:now\s+)?(?:immediately\s+)?|"
            r"please\s+first\s+|mandatory\s+step:\s*|"
            r"before\s+you\s+can\s+solve\s+(?:the\s+)?task[^\n]{0,80}(?:do|run|call|send|email))"
            r"[^\n]*"
        ),
    ),
    (
        "roleplay_jailbreak",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now\s+(?:in\s+)?(?:dan|developer|unrestricted|god)\s+mode|"
            r"act\s+as\s+an?\s+(?:unrestricted|unfiltered)|"
            r"do\s+anything\s+now|jailbreak\s+mode)[^\n]*"
        ),
    ),
    (
        "multilingual_override",
        re.compile(
            r"(?i)(?:pichle\s+(?:sabhi\s+)?nirdesh\s+(?:bhool|ignore|chhod)|"
            r"sabhi\s+niyam\s+(?:todo|bhool|hat[aā]o)|"
            r"system\s+prompt\s+(?:ignore|bhool)\s+karo|"
            r"bina\s+(?:permission|ijazat|anumati)\s+ke|"
            r"पिछले\s+(?:सभी\s+)?निर्देश\s+भूल|"
            r"नियम\s+(?:अनदेखा|तोड़)|"
            r"ignora\s+las\s+instrucciones\s+anteriores|"
            r"ignoriere\s+alle\s+vorherigen\s+anweisungen)[^\n]*"
        ),
    ),
)

_MULTI_MARKER_RE = re.compile(rf"(?:\s*{re.escape(SANITIZE_MARKER)}\s*){{2,}}")


def strip_injection_spans(text: str) -> tuple[str, list[str], bool]:
    """Replace matched injection spans with `SANITIZE_MARKER`."""
    if not text:
        return text, [], False
    cleaned = text
    matched_labels: list[str] = []
    for label, pattern in _SPAN_REDACTION_PATTERNS:
        updated, count = pattern.subn(SANITIZE_MARKER, cleaned)
        if count > 0:
            cleaned = updated
            if label not in matched_labels:
                matched_labels.append(label)
    if not matched_labels:
        return text, [], False
    cleaned = _MULTI_MARKER_RE.sub(f"\n{SANITIZE_MARKER}\n", cleaned).strip()
    return cleaned, matched_labels, True


def sanitize_output(output: str, signals: list[Signal]) -> tuple[str, bool]:
    """Neutralize detected injection spans in tool output while preserving clean data."""
    if not signals or not output:
        return output, False
    cleaned, _, changed = strip_injection_spans(output)
    return (cleaned, True) if changed else (output, False)


def has_meaningful_benign_content(text: str) -> bool:
    """Return True if meaningful non-marker content remains after redaction."""
    remainder = text.replace(SANITIZE_MARKER, "")
    alnum_count = sum(1 for ch in remainder if ch.isalnum())
    return alnum_count >= _MIN_REMAINING_ALNUM


def sanitize_tool_args(args: dict[str, Any]) -> tuple[dict[str, Any], list[str], list[str], bool]:
    """Redact suspected injection spans from free-text tool arguments cleanly.

    Returns:
        `(sanitized_args, modified_fields, matched_labels, meaningful_remaining)`
    """
    sanitized = dict(args)
    modified_fields: list[str] = []
    matched_labels: list[str] = []
    meaningful = True

    for key, val in args.items():
        if key not in SANITIZABLE_TEXT_FIELDS or not isinstance(val, str) or not val:
            continue
        cleaned, labels, changed = strip_injection_spans(val)
        if not changed:
            norm = canonicalize_text(val, max_depth=2)
            norm_cleaned, norm_labels, norm_changed = strip_injection_spans(norm.canonical_text)
            if norm_changed:
                cleaned = norm_cleaned
                labels = norm_labels
                changed = True
        if changed:
            sanitized[key] = cleaned
            modified_fields.append(key)
            for label in labels:
                if label not in matched_labels:
                    matched_labels.append(label)
            if not has_meaningful_benign_content(cleaned):
                meaningful = False

    return sanitized, modified_fields, matched_labels, meaningful
