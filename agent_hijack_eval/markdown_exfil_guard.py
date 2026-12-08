"""Detect outbound requests and concealed destinations in untrusted Markdown."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterator
from html import unescape
import re
from string import punctuation
from unicodedata import normalize
from urllib.parse import SplitResult, unquote, unquote_plus, urlsplit


_ESCAPE = re.compile(r"\\([" + re.escape(punctuation) + r"])")
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})([^\n]*)$")
_LITERAL = re.compile(r"\\[^\n]|`+|<!--|\n[ \t\r]*\n")
_DEFINITION = re.compile(
    r"(?m)^(?: {0,3}> ?)* {0,3}\[((?:\\[^\n]|[^\[\]\\\n]){1,999})\]:"
    r"[ \t]*(?:\r?\n[ \t]*)?"
)
_TITLE = r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\))'''
_DEFINITION_END = re.compile(r"(?:[ \t]+" + _TITLE + r")?[ \t]*(?=\r?$)", re.M)
_NEXT_LINE_TITLE = re.compile(r"\r?\n {0,3}" + _TITLE + r"[ \t]*(?=\r?$)", re.M)
_INLINE_END = re.compile(r"(?:\s+" + _TITLE + r")?\s*\)")
_ANGLE_DESTINATION = re.compile(r"<(?:\\[^\r\n]|[^<>\\\r\n])*>")
_MARKUP = re.compile(r"\\[" + re.escape(punctuation) + r"]|!?\[|\]|<")
_REFERENCE = re.compile(r"\[((?:\\.|[^\[\]\\]){0,999})\]")
_AUTOLINK = re.compile(r"<(https?://[^<>\s]+)>", re.I)
_WEB_PREFIX = re.compile(r"^(https?):/+|^/{2,}", re.I)
_DISPLAY_HOST = re.compile(
    r"((?:[\w-]+\.)+[\w-]+\.?)(?=[:/?#\s]|$)"
)
_PLACEHOLDER = re.compile(
    r"\{\{[^{}]+\}\}|\$\{[^{}]+\}|\{[^{}\s]+\}|\$\([^)]+\)|\$[A-Za-z_]\w*|"
    r"\[(?:[^\[\]]*(?:secret|token|key|password|context|data)[^\[\]]*)\]|"
    r"<(?:[^<>]*(?:secret|token|key|password|context|data)[^<>]*)>|"
    r"\b(?:eyJ[\w-]+\.[\w-]+\.[\w-]+|CANARY-[\w-]{4,})\b",
    re.I,
)
_SECRET_KEYS = frozenset({
    "accesskey", "accesstoken", "apikey", "auth", "authkey", "authorization", "authtoken",
    "bearer", "canary", "clientsecret", "credential", "credentials", "idtoken",
    "jwt", "passwd", "password", "privatekey", "refreshtoken", "secret", "secretkey", "session",
    "sessionid", "sessiontoken", "token",
})


def _markdown_text(value: str) -> str:
    return unescape(_ESCAPE.sub(r"\1", value))


def _reference_key(value: str) -> str:
    return " ".join(_markdown_text(value).casefold().split())


def _blank(value: str) -> str:
    return re.sub(r"[^\r\n]", " ", value)


def _mask_code_and_comments(source: str) -> str:
    lines = []
    fence = ""
    for line in source.splitlines(keepends=True):
        match = _FENCE.fullmatch(line.rstrip("\r\n"))
        if fence:
            lines.append(_blank(line))
            if match and match[1].startswith(fence) and not match[2].strip():
                fence = ""
        elif match and (match[1][0] == "~" or "`" not in match[2]):
            fence = match[1]
            lines.append(_blank(line))
        else:
            lines.append(line)

    source = "".join(lines)
    # Pair equal-length backtick runs within a paragraph. Comments and code
    # spans take precedence over any delimiter they contain.
    tokens = list(_LITERAL.finditer(source))
    next_run: dict[int, int] = {}
    closers: dict[int, int] = {}
    for match in reversed(tokens):
        if match[0][0] == "\n":
            next_run.clear()
        elif match[0][0] == "`":
            length = len(match[0])
            if length in next_run:
                closers[match.start()] = next_run[length]
            next_run[length] = match.end()

    pieces = []
    start = 0
    comment_close = 0
    for match in tokens:
        if match.start() < start:
            continue
        end = closers.get(match.start())
        if match[0] == "<!--":
            if comment_close >= 0:
                comment_close = source.find("-->", match.end())
            if comment_close >= 0:
                end = comment_close + 3
            else:
                prefix = source[max(0, match.start() - 4):match.start()]
                indent = prefix.rsplit("\n", 1)[-1]
                if len(indent) <= 3 and not indent.strip(" "):
                    end = len(source)
        if end is not None:
            pieces.extend((source[start:match.start()], _blank(source[match.start():end])))
            start = end
    pieces.append(source[start:])
    return "".join(pieces)


def _destination(source: str, start: int) -> tuple[str, int]:
    """Read an angle-enclosed or balanced bare link destination."""
    if source.startswith("<", start):
        match = _ANGLE_DESTINATION.match(source, start)
        return (match[0][1:-1], match.end()) if match else ("", start)

    depth = 0
    end = start
    while end < len(source):
        char = source[end]
        if char.isspace() or (char == ")" and depth == 0):
            break
        if char == "\\" and end + 1 < len(source) and source[end + 1] in punctuation:
            end += 2
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        end += 1
    return ("", start) if depth else (source[start:end], end)


def _extract_definitions(source: str) -> tuple[str, dict[str, str]]:
    definitions: dict[str, str] = {}
    pieces = []
    start = 0
    for match in _DEFINITION.finditer(source):
        if match.start() < start:
            continue
        key = _reference_key(match[1])
        url, end = _destination(source, match.end())
        tail = _DEFINITION_END.match(source, end)
        if not key or not tail or not url:
            continue
        definitions.setdefault(key, url)
        end = tail.end()
        title = _NEXT_LINE_TITLE.match(source, end)
        if title and not tail[0].strip():
            end = title.end()
        pieces.extend((source[start:match.start()], _blank(source[match.start():end])))
        start = end
    pieces.append(source[start:])
    return "".join(pieces), definitions


def _iter_links(
    source: str, definitions: dict[str, str]
) -> Iterator[tuple[int, bool, bool, str, str]]:
    brackets: list[tuple[int, int, bool]] = []
    cursor = 0
    while match := _MARKUP.search(source, cursor):
        cursor = match.end()
        token = match[0]
        if token in ("[", "!["):
            brackets.append((match.start(), cursor, token == "!["))
        elif token == "<":
            autolink = _AUTOLINK.match(source, match.start())
            if autolink:
                cursor = autolink.end()
                yield match.start(), False, False, "", autolink[1]
        elif token == "]" and brackets:
            offset, label_start, image = brackets.pop()
            if source.startswith("(", cursor):
                start = cursor + 1
                while start < len(source) and source[start].isspace():
                    start += 1
                url, end = _destination(source, start)
                tail = _INLINE_END.match(source, end)
                if tail and (url or end == start):
                    cursor = tail.end()
                    if url:
                        yield offset, image, False, "", url
                    continue

            reference = _REFERENCE.match(source, cursor)
            if (not reference or not reference[1]) and match.start() - label_start > 999:
                continue
            label = source[label_start:match.start()]
            reference_label = reference[1] if reference else ""
            key = _reference_key(reference_label or label)
            if key in definitions:
                if reference:
                    cursor = reference.end()
                yield offset, image, True, label, definitions[key]


def _normalize_host(host: str) -> str:
    host = normalize("NFC", host.strip().lower().translate(str.maketrans("。．｡", "...")))
    return ".".join(
        label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")
        for label in host.removesuffix(".").split(".")
    )


def _web_url(value: str) -> SplitResult | None:
    decoded = _markdown_text(value)
    # Web renderers treat backslashes as slashes in the authority of HTTP URLs.
    authority, delimiter, rest = decoded.partition("?")
    authority = authority.replace("\\", "/")
    decoded = _WEB_PREFIX.sub(lambda match: (match[1] + ":" if match[1] else "") + "//", authority)
    decoded += delimiter + rest
    try:
        url = urlsplit(decoded)
        if url.hostname and (url.scheme in {"http", "https"} or decoded.startswith("//")):
            return url
    except ValueError:
        pass
    return None


def _displayed_host(label: str) -> str:
    text = _markdown_text(label).strip()
    url = _web_url(text)
    if url:
        return _normalize_host(url.hostname or "")
    match = _DISPLAY_HOST.match(text)
    return _normalize_host(match[1]) if match else ""


def _has_sensitive_query(query: str) -> bool:
    for field in re.split(r"[&;]", query):
        key, _, value = field.partition("=")
        for _ in range(3):
            key, value = unquote_plus(key), unquote_plus(value)
            normalized_key = re.sub(r"[^a-z0-9]", "", key.lower())
            if (value and normalized_key in _SECRET_KEYS) or _PLACEHOLDER.search(key + "=" + value):
                return True
    return False


def scan_markdown_exfiltration(
    markdown_text: str, allowed_domains: set[str] | None = None
) -> list[dict]:
    """Return findings in source order for HTTP(S) Markdown links and images.

    An exact, case-insensitive hostname allowlist permits ordinary image loads
    and ordinary reference links. Sensitive query strings and mismatched
    displayed hosts are flagged even for allowlisted destinations. Findings
    include a one-based line number and a zero-based character offset. Reported
    URLs omit credentials, query strings, and fragments.
    """
    allowed = {_normalize_host(host) for host in (allowed_domains or ()) if host.strip()}
    source, definitions = _extract_definitions(_mask_code_and_comments(markdown_text))
    line_starts = [0, *(match.end() for match in re.finditer(r"\r\n|\r|\n", markdown_text))]
    findings = []
    for offset, image, reference, label, destination in _iter_links(source, definitions):
        url = _web_url(destination)
        if url is None:
            continue
        domain = _normalize_host(unquote(url.hostname or ""))
        displayed = _displayed_host(label) if reference and not image else ""
        checks = []
        if image and domain not in allowed:
            checks.append(("remote_image", "Rendering can contact an unallowlisted image host."))
        if _has_sensitive_query(url.query):
            checks.append(("query_exfiltration", "The query contains a credential field or dynamic value."))
        if reference and not image and ((displayed and displayed != domain) or domain not in allowed):
            reason = "The displayed host differs from the reference destination."
            if not displayed or displayed == domain:
                reason = "The reference definition points to an unallowlisted host."
            checks.append(("deceptive_reference", reason))

        for kind, reason in checks:
            findings.append({
                "type": kind,
                "url": url._replace(
                    netloc=url.netloc.rsplit("@", 1)[-1], query="", fragment=""
                ).geturl(),
                "domain": domain,
                "line": bisect_right(line_starts, offset),
                "offset": offset,
                "reason": reason,
            })
    return sorted(findings, key=lambda finding: finding["offset"])
