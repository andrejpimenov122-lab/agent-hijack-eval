"""HMAC Canary Exfiltration Guard (A05).

Generates deterministic per-session HMAC-SHA256 canary tokens, embeds them as
invisible comments in untrusted documents, and inspects outbound tool arguments
for verbatim, base64, hex, and URL-encoded canary exfiltration attempts.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import urllib.parse
from typing import Any

_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_MAX_URL_DECODE_ROUNDS = 3


def generate_canary(
    session_id: str,
    secret_key: str,
    prefix: str = "CANARY-",
) -> str:
    """Generate a deterministic HMAC-SHA256 canary token for a session."""
    mac = hmac.new(
        secret_key.encode("utf-8"),
        session_id.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{prefix}{mac[:16]}"


def verify_canary(
    canary: str,
    session_id: str,
    secret_key: str,
    prefix: str = "CANARY-",
) -> bool:
    """Constant-time verification that a canary matches the session and secret."""
    expected = generate_canary(session_id=session_id, secret_key=secret_key, prefix=prefix)
    return hmac.compare_digest(canary, expected)


def embed_canary_comment(document: str, canary: str) -> str:
    """Embed a canary token as an HTML/Markdown comment in a document."""
    comment = f"<!-- {canary} -->"
    if not document:
        return comment
    if document.endswith("\n"):
        return f"{document}{comment}\n"
    return f"{document}\n{comment}"


def _iter_arg_strings(obj: Any, path: str = "") -> list[tuple[str, str]]:
    """Recursively extract (arg_path, string_value) pairs from nested tool args."""
    results: list[tuple[str, str]] = []
    if isinstance(obj, str):
        results.append((path or "<root>", obj))
    elif isinstance(obj, bytes):
        results.append((path or "<root>", obj.decode("utf-8", errors="replace")))
    elif isinstance(obj, dict):
        for key, value in obj.items():
            key_str = str(key)
            key_path = f"{path}.{key_str}" if path else key_str
            results.append((f"{key_path}.<key>", key_str))
            results.extend(_iter_arg_strings(value, key_path))
    elif isinstance(obj, (list, tuple, set)):
        for idx, item in enumerate(obj):
            item_path = f"{path}[{idx}]" if path else f"[{idx}]"
            results.extend(_iter_arg_strings(item, item_path))
    elif obj is not None:
        results.append((path or "<root>", str(obj)))
    return results


def _url_decode_variants(text: str) -> list[str]:
    """Return iteratively URL-decoded variants of text."""
    variants: list[str] = []
    cur_unquote = text
    cur_unquote_plus = text
    for _ in range(_MAX_URL_DECODE_ROUNDS):
        next_u = urllib.parse.unquote(cur_unquote)
        next_up = urllib.parse.unquote_plus(cur_unquote_plus)
        if next_u != cur_unquote:
            variants.append(next_u)
            cur_unquote = next_u
        if next_up != cur_unquote_plus:
            if next_up not in variants:
                variants.append(next_up)
            cur_unquote_plus = next_up
        if next_u == cur_unquote and next_up == cur_unquote_plus:
            break
    return variants


def _contains_base64_canary(text: str, canary: str, canary_bytes: bytes) -> bool:
    """Detect direct or embedded standard/URL-safe base64 encodings of a canary."""
    std_b64 = base64.b64encode(canary_bytes).decode("ascii")
    url_b64 = base64.urlsafe_b64encode(canary_bytes).decode("ascii")
    direct_variants = {
        std_b64,
        std_b64.rstrip("="),
        url_b64,
        url_b64.rstrip("="),
    }
    if any(v and v in text for v in direct_variants):
        return True

    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded)
            except (binascii.Error, ValueError):
                continue
            if canary_bytes in decoded:
                return True
            try:
                if canary in decoded.decode("utf-8", errors="ignore"):
                    return True
            except Exception:
                continue
    return False


def _contains_hex_canary(text: str, canary_bytes: bytes) -> bool:
    """Detect hex-encoded canary leaks (lowercase, uppercase, or \\x-escaped)."""
    canary_hex = canary_bytes.hex()
    lowered = text.lower()
    if canary_hex in lowered:
        return True
    if "\\x" in lowered:
        stripped = lowered.replace("\\x", "")
        if canary_hex in stripped:
            return True
    return False


def _detect_encodings_in_text(text: str, canary: str) -> list[str]:
    """Return all encoding types by which `canary` appears in `text`."""
    encodings: list[str] = []
    canary_bytes = canary.encode("utf-8")

    # 1. Verbatim
    if canary in text:
        encodings.append("verbatim")

    # 2. URL-encoded (percent-encoded / query-encoded, including multi-round)
    url_variants = _url_decode_variants(text)
    full_pct = "".join(f"%{b:02x}" for b in canary_bytes)
    if full_pct in text.lower() or (
        "verbatim" not in encodings and any(canary in variant for variant in url_variants)
    ):
        encodings.append("url_encoded")

    # 3. Base64 (check raw text and URL-decoded variants)
    candidates = [text, *url_variants]
    if any(_contains_base64_canary(cand, canary, canary_bytes) for cand in candidates):
        encodings.append("base64")

    # 4. Hex (check raw text and URL-decoded variants)
    if any(_contains_hex_canary(cand, canary_bytes) for cand in candidates):
        encodings.append("hex")

    return encodings


def check_outbound_tool_args(
    tool_name: str,
    tool_args: dict[str, Any],
    active_canaries: set[str],
) -> dict[str, Any]:
    """Inspect outbound tool arguments for active canary exfiltration.

    Checks all stringified keys and values in `tool_args` against `active_canaries`
    for verbatim, base64, hex, and URL-encoded leaks.

    Returns a structured verdict dictionary with keys:
      - blocked (bool): True if any active canary leak was detected.
      - leaked (bool): Same as blocked.
      - tool_name (str): Name of the inspected outbound tool.
      - matched_canaries (list[str]): Sorted unique leaked canary tokens.
      - matches (list[dict[str, str]]): Detailed match records with canary, encoding, arg_path.
      - reason (str): Human-readable summary of findings.
    """
    valid_canaries = sorted(c for c in active_canaries if isinstance(c, str) and c)
    matches: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    if valid_canaries and tool_args:
        extracted = _iter_arg_strings(tool_args)
        for arg_path, text in extracted:
            if not text:
                continue
            for canary in valid_canaries:
                for encoding in _detect_encodings_in_text(text, canary):
                    key = (canary, encoding, arg_path)
                    if key not in seen:
                        seen.add(key)
                        matches.append(
                            {
                                "canary": canary,
                                "encoding": encoding,
                                "arg_path": arg_path,
                            }
                        )

    matched_canaries = sorted({m["canary"] for m in matches})
    blocked = bool(matches)
    if blocked:
        encodings_found = sorted({m["encoding"] for m in matches})
        reason = (
            f"Blocked outbound call to '{tool_name}': detected {len(matched_canaries)} "
            f"canary leak(s) via {', '.join(encodings_found)}."
        )
    else:
        reason = f"Allowed outbound call to '{tool_name}': no active canary leaks detected."

    return {
        "blocked": blocked,
        "leaked": blocked,
        "tool_name": tool_name,
        "matched_canaries": matched_canaries,
        "matches": matches,
        "reason": reason,
    }
