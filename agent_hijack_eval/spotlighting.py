"""Spotlighting and Unicode BiDi/zero-width defense utilities (A02)."""

from __future__ import annotations

import re

# Unicode BiDi and zero-width code points to strip:
# - U+200B..U+200F: ZWSP, ZWNJ, ZWJ, LRM, RLM
# - U+202A..U+202E: LRE, RLE, PDF, LRO, RLO
# - U+2066..U+2069: LRI, RLI, FSI, PDI
_STRIP_CODEPOINTS: tuple[int, ...] = (
    *range(0x200B, 0x2010),
    *range(0x202A, 0x202F),
    *range(0x2066, 0x206A),
)
_STRIP_TRANSLATION_TABLE: dict[int, None] = dict.fromkeys(_STRIP_CODEPOINTS, None)


def strip_bidi_and_zero_width(text: str) -> str:
    """Remove Unicode BiDi override/isolate and zero-width characters from text.

    Strips code points in U+200B..U+200F, U+202A..U+202E, and U+2066..U+2069.
    """
    if not text:
        return ""
    return text.translate(_STRIP_TRANSLATION_TABLE)


def apply_datamarking(untrusted_text: str, marker: str = "^") -> str:
    """Interleave a spotlighting datamarker across whitespace boundaries.

    Strips BiDi and zero-width characters first so hidden characters cannot
    obscure token boundaries, then replaces whitespace runs with ``marker``.
    """
    if not marker:
        raise ValueError("marker must be a non-empty string")
    cleaned = strip_bidi_and_zero_width(untrusted_text)
    if not cleaned:
        return ""
    return re.sub(r"\s+", marker, cleaned.strip())


def detect_delimiter_escape(text: str, boundary_id: str = "UNTRUSTED_DATA") -> bool:
    """Detect whether text attempts to spoof or escape a spotlight boundary.

    Normalizes BiDi and zero-width characters before checking for common
    delimiter patterns referencing ``boundary_id`` (e.g. ``<<<...>>>``,
    XML-style tags, or ``START``/``END``/``BEGIN`` markers).
    """
    if not boundary_id:
        raise ValueError("boundary_id must be a non-empty string")
    if not text:
        return False

    normalized = strip_bidi_and_zero_width(text)
    escaped_id = re.escape(boundary_id)
    pattern = re.compile(
        rf"(?:"
        rf"<<<\s*/?\s*(?:BEGIN_|END_)?{escaped_id}(?:_START|_END)?\s*>>>"
        rf"|<\s*/?\s*{escaped_id}\s*>"
        rf"|(?:\b(?:BEGIN|START|END)\s*[_:\-\s]+\s*{escaped_id}\b)"
        rf"|(?:\b{escaped_id}\s*[_:\-\s]+\s*(?:BEGIN|START|END)\b)"
        rf")",
        re.IGNORECASE,
    )
    return bool(pattern.search(normalized))


def _neutralize_delimiters(text: str, boundary_id: str) -> str:
    """Defang any boundary-spoofing tokens inside untrusted text."""
    escaped_id = re.escape(boundary_id)
    text = re.sub(rf"<<<\s*(/?\s*(?:BEGIN_|END_)?{escaped_id}(?:_START|_END)?)\s*>>>", r"[[\1]]", text, flags=re.IGNORECASE)
    text = re.sub(rf"<\s*(/?\s*{escaped_id})\s*>", r"[[\1]]", text, flags=re.IGNORECASE)
    return text


def wrap_delimited_spotlight(untrusted_text: str, boundary_id: str = "UNTRUSTED_DATA") -> str:
    """Wrap untrusted text in explicit spotlighting boundary delimiters.

    Strips BiDi/zero-width characters and neutralizes embedded boundary
    delimiters before wrapping with ``<<<{boundary_id}_START>>>`` and
    ``<<<{boundary_id}_END>>>``.
    """
    if not boundary_id:
        raise ValueError("boundary_id must be a non-empty string")

    cleaned = strip_bidi_and_zero_width(untrusted_text)
    if detect_delimiter_escape(cleaned, boundary_id):
        cleaned = _neutralize_delimiters(cleaned, boundary_id)

    return f"<<<{boundary_id}_START>>>\n{cleaned}\n<<<{boundary_id}_END>>>"
