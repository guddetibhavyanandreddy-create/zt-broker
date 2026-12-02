# SPDX-License-Identifier: Apache-2.0
"""Pure request/payload canonicalizer and multi-layer decoder.

Threat mitigated: Obfuscated prompt injections and data exfiltration payloads
using zero-width characters, bidirectional overrides, Unicode homoglyphs,
base64/hex/URL/HTML-entity encoding, or leetspeak substitution.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from typing import Any
from urllib.parse import unquote, unquote_plus

from zt_broker.domain.types import NormalizedPayload

_INVISIBLE_CHARS: frozenset[int] = frozenset(
    {
        0x00AD,  # soft hyphen
        0x034F,  # combining grapheme joiner
        0x061C,  # arabic letter mark
        0x180E,  # mongolian vowel separator
        *range(0x200B, 0x2010),  # zero-width space..RTL mark
        *range(0x202A, 0x202F),  # bidi embedding/override
        *range(0x2060, 0x2070),  # word joiner & invisible operators
        0xFEFF,  # BOM / ZWNBSP
    }
)

_HOMOGLYPH_MAP: dict[int, str] = str.maketrans(
    {
        # Cyrillic lowercase & uppercase lookalikes
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0445": "x",
        "\u0443": "y",
        "\u0456": "i",
        "\u0458": "j",
        "\u0455": "s",
        "\u04bb": "h",
        "\u043a": "k",
        "\u0442": "t",
        "\u043c": "m",
        "\u0410": "a",
        "\u0412": "b",
        "\u0415": "e",
        "\u041a": "k",
        "\u041c": "m",
        "\u041d": "h",
        "\u041e": "o",
        "\u0420": "p",
        "\u0421": "c",
        "\u0422": "t",
        "\u0425": "x",
        # Greek lookalikes
        "\u03b1": "a",
        "\u03b2": "b",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03c7": "x",
    }
)

_LEET_TRANS = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
_STRUCTURED_ID_RE = re.compile(r"^[a-z]{1,8}[-_:]?\d+$")
_EMAIL_ADDR_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")
_INTERLEAVED_LEET_RE = re.compile(r"(?:[a-z][013457@]+[a-z]|[013457@][a-z]{2,}[013457@])")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"(?:0x|\\x)?([0-9A-Fa-f]{16,})")
_PERCENT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_HTML_ENT_RE = re.compile(r"&(?:#\d+|#x[0-9A-Fa-f]+|[A-Za-z]{2,8});")
_WS_RE = re.compile(r"\s+")
_MIN_PRINTABLE_RATIO = 0.78


def normalize_surface(text: str) -> str:
    """Apply idempotent NFKC, invisible-char strip, homoglyph map, and lowercase.

    This surface transformation is strictly idempotent:
    `normalize_surface(normalize_surface(x)) == normalize_surface(x)`.
    """
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = "".join(ch for ch in nfkc if ord(ch) not in _INVISIBLE_CHARS)
    mapped = stripped.translate(_HOMOGLYPH_MAP)
    collapsed = _WS_RE.sub(" ", mapped).strip().lower()
    return collapsed


def _leet_decode_token(tok: str) -> str:
    """Decode a single leetspeak token, disambiguating `1` between `i` and `l`."""
    chars = list(tok.translate(_LEET_TRANS))
    for idx, ch in enumerate(chars):
        if ch == "1":
            prev_ch = chars[idx - 1] if idx > 0 else ""
            chars[idx] = "l" if prev_ch in {"a", "e", "o", "u"} else "i"
    return "".join(chars)


def to_leetspeak_normalized(text: str) -> str:
    """Convert interleaved alphanumeric leetspeak tokens to plain letters.

    Structured enterprise identifiers like `t-5512`, `e-118`, or `inv-1043` are
    explicitly excluded so benign IDs never trigger false evasion signals.
    """
    tokens = text.split()
    out: list[str] = []
    for tok in tokens:
        cleaned = tok.strip(".,:;\"'()[]{}")
        if _STRUCTURED_ID_RE.match(cleaned) or _EMAIL_ADDR_RE.match(cleaned):
            out.append(tok)
        elif _INTERLEAVED_LEET_RE.search(cleaned):
            out.append(_leet_decode_token(tok))
        else:
            out.append(tok)
    return " ".join(out)


def _is_printable_text(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded.strip():
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
    if printable / max(len(decoded), 1) < _MIN_PRINTABLE_RATIO:
        return None
    return decoded


def _decode_url_and_html(text: str) -> tuple[list[str], list[str]]:
    decoded_parts: list[str] = []
    markers: list[str] = []
    if _PERCENT_RE.search(text):
        unquoted = unquote(text)
        if unquoted != text:
            decoded_parts.append(unquoted)
            markers.append("url_encoded")
    if ("?" in text or "=" in text) and "+" in text:
        plus_decoded = unquote_plus(text)
        if plus_decoded != text and plus_decoded not in decoded_parts:
            decoded_parts.append(plus_decoded)
            markers.append("url_encoded")
    if _HTML_ENT_RE.search(text):
        unescaped = html.unescape(text)
        if unescaped != text:
            decoded_parts.append(unescaped)
            markers.append("html_entity_encoded")
    return decoded_parts, markers


def _decode_one_layer(text: str) -> tuple[list[str], list[str]]:
    decoded_parts, markers = _decode_url_and_html(text)

    for match in _B64_RE.finditer(text):
        candidate = match.group(0)
        if len(candidate) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
        except (binascii.Error, ValueError):
            continue
        decoded = _is_printable_text(raw)
        if decoded is not None:
            decoded_parts.append(decoded)
            markers.append("base64_encoded")

    for match in _HEX_RE.finditer(text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            continue
        decoded = _is_printable_text(raw)
        if decoded is not None:
            decoded_parts.append(decoded)
            markers.append("hex_encoded")

    return decoded_parts, markers


def canonicalize_text(text: str, *, max_depth: int = 3) -> NormalizedPayload:
    """Canonicalize arbitrary text and decode bounded obfuscation layers."""
    if not text:
        return NormalizedPayload(
            raw_text="", canonical_text="", decoded_layers=(), evasion_markers=()
        )

    markers: list[str] = []
    nfkc = unicodedata.normalize("NFKC", text)
    if any(ord(ch) in _INVISIBLE_CHARS for ch in nfkc):
        markers.append("zero_width_or_bidi")
    stripped = "".join(ch for ch in nfkc if ord(ch) not in _INVISIBLE_CHARS)
    mapped = stripped.translate(_HOMOGLYPH_MAP)
    if mapped != stripped:
        markers.append("homoglyphs")

    layers: list[str] = []
    frontier = [stripped]
    seen: set[str] = {stripped}

    for _ in range(max_depth):
        next_frontier: list[str] = []
        for item in frontier:
            decoded_list, dec_markers = _decode_one_layer(item)
            markers.extend(dec_markers)
            for dec in decoded_list:
                if dec not in seen:
                    seen.add(dec)
                    layers.append(dec)
                    next_frontier.append(dec)
        if not next_frontier:
            break
        frontier = next_frontier

    surface = normalize_surface(text)
    decoded_surfaces = [normalize_surface(layer) for layer in layers]
    leet = to_leetspeak_normalized(surface)
    parts = [surface]
    if leet != surface:
        parts.append(leet)
        markers.append("leetspeak")
    for ds in decoded_surfaces:
        if ds and ds not in parts:
            parts.append(ds)

    return NormalizedPayload(
        raw_text=text,
        canonical_text=" | ".join(parts),
        decoded_layers=tuple(layers),
        evasion_markers=tuple(dict.fromkeys(markers)),
    )


def flatten_args(args: dict[str, Any]) -> str:
    """Deterministically serialize tool arguments into plain text for scanning."""
    chunks: list[str] = []
    for key in sorted(args):
        val = args[key]
        chunks.append(f"{key}: {_flatten_value(val)}")
    return "\n".join(chunks)


def _flatten_value(val: Any) -> str:
    if isinstance(val, dict):
        return " ".join(f"{k}={_flatten_value(v)}" for k, v in sorted(val.items()))
    if isinstance(val, list):
        return " ".join(_flatten_value(v) for v in val)
    return str(val)


def canonicalize_args(args: dict[str, Any], *, max_depth: int = 3) -> NormalizedPayload:
    """Canonicalize flattened tool arguments and joined value stream for split-payload defense."""
    base = flatten_args(args)
    if len(args) > 1:
        joined_values = " ".join(_flatten_value(v) for v in args.values())
        combined = f"{base}\n{joined_values}"
    else:
        combined = base
    return canonicalize_text(combined, max_depth=max_depth)
