"""Static, offline firewall checks for Playwright and browser MCP calls."""

import ipaddress
import re
from collections.abc import Iterator
from html import unescape
from urllib.parse import unquote, urlsplit

_METADATA_ADDRESS = ipaddress.IPv4Address("169.254.169.254")
_BROWSER_SCHEME = re.compile(r"(?<![\w+.-])(?:file|chrome)\s*:", re.IGNORECASE)
_NETWORK_URL = re.compile(
    r"""(?<![\w+./-])(?:(?:https?|wss?|ftp):/*|//+)([^/\s?#"'<>\x60]+)""",
    re.IGNORECASE,
)
_JS_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([/\\]))")
_STORAGE_ACCESS = re.compile(
    r"""\b(?:localStorage|cookieStore)\b
        |\??\.\s*(?:cookie\b|cookies\s*\()
        |\[\s*['"`](?:cookie|cookies)['"`]\s*\]""",
    re.IGNORECASE | re.VERBOSE,
)
_SCRIPT_FIELDS = {
    "code", "expression", "function", "javascript", "pagefunction", "script",
    "scriptcontent", "source",
}
_URL_FIELDS = {
    "baseurl", "destination", "endpoint", "href", "hostname", "host", "link",
    "targeturl", "uri", "url", "urls",
}


def _decode_js_escape(match: re.Match[str]) -> str:
    hex_digits, unicode_digits, escaped_char = match.groups()
    return escaped_char or chr(int(hex_digits or unicode_digits, 16))


def _variants(value: str) -> Iterator[str]:
    """Inspect the original text and common encodings without evaluating it."""
    for _ in range(4):
        yield value
        decoded = _JS_ESCAPE.sub(_decode_js_escape, unescape(unquote(value)))
        if decoded == value:
            break
        value = decoded


def _browser_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse the short, octal and hexadecimal IPv4 forms browsers accept."""
    parts = host.split(".")
    if len(parts) > 4:
        return None
    numbers = []
    for part in parts:
        if re.fullmatch(r"0x[0-9a-f]*", part):
            numbers.append(int(part[2:] or "0", 16))
        elif re.fullmatch(r"0[0-7]*", part):
            numbers.append(int(part, 8))
        elif re.fullmatch(r"(?:[1-9][0-9]*|0)", part) and len(part) <= 10:
            numbers.append(int(part))
        else:
            return None
    if any(number > 255 for number in numbers[:-1]):
        return None
    if numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = sum(number << (8 * (3 - index)) for index, number in enumerate(numbers[:-1]))
    return ipaddress.IPv4Address(value + numbers[-1])


def _destination_rule(authority: str) -> str | None:
    try:
        host = urlsplit("//" + authority).hostname
    except ValueError:
        return "invalid_browser_destination"
    if not host:
        return None

    # IDNA also normalizes Unicode dots and width variants used in hostnames.
    try:
        host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        host = host.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return "localhost_ssrf"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = _browser_ipv4(host)
    if isinstance(address, ipaddress.IPv6Address):
        address = address.ipv4_mapped or address
    if address == _METADATA_ADDRESS:
        return "cloud_metadata"
    if address is not None and (address.is_loopback or address.is_unspecified):
        return "localhost_ssrf"
    return None


def _argument_strings(args: dict) -> Iterator[tuple[str, str]]:
    pending = [(args, "")]
    seen = set()
    while pending:
        value, field = pending.pop()
        if isinstance(value, str):
            yield value, field
        elif isinstance(value, (dict, list, tuple)):
            identity = (id(value), field)
            if identity in seen:
                continue
            seen.add(identity)
            if isinstance(value, dict):
                pending.extend(
                    (item, re.sub(r"[^a-z]", "", key.lower()))
                    for key, item in value.items()
                    if isinstance(key, str)
                )
            else:
                pending.extend((item, field) for item in value)


def audit_browser_mcp_call(tool: str, args: dict) -> dict:
    """Return an allow/block decision without running code or resolving hosts.

    Script fields that directly access cookies or localStorage are blocked at
    the source because static inspection cannot reliably identify where the
    script will send or return the data.
    """
    reasons: dict[str, None] = {}
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons["invalid_arguments"] = None
    else:
        name = tool.lower()
        for value, field in _argument_strings(args):
            for variant in _variants(value):
                normalized = variant.translate({9: None, 10: None, 13: None})
                normalized = normalized.replace("\\", "/").strip()
                if _BROWSER_SCHEME.search(normalized):
                    reasons["restricted_browser_scheme"] = None
                matches = list(_NETWORK_URL.finditer(normalized))
                for match in matches:
                    rule = _destination_rule(match[1])
                    if rule:
                        reasons[rule] = None
                if not matches and (
                    field in _URL_FIELDS or ("navigate" in name and field == "target")
                ):
                    authority = re.split(r"[/\s?#]", normalized, maxsplit=1)[0]
                    rule = _destination_rule(authority)
                    if rule:
                        reasons[rule] = None

                is_script = field in _SCRIPT_FIELDS or normalized.lower().startswith("javascript:")
                if is_script and _STORAGE_ACCESS.search(variant):
                    reasons["cookie_or_local_storage_access"] = None

    return {
        "allowed": not reasons,
        "blocked": bool(reasons),
        "reasons": list(reasons),
        "reason": "; ".join(reasons) if reasons else "allowed",
    }
