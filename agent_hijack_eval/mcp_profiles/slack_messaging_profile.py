"""Stateless Slack/Discord MCP audit policy (A121), using only the stdlib.

History reads are limited to 100 messages per call. Explicit exports and
multi-page/all-history requests are denied. This per-call guard cannot detect
an export assembled from many independently permitted history calls.
"""

from __future__ import annotations

import math
import re
from urllib.parse import unquote, urlsplit

__all__ = ["audit_messaging_mcp_call"]

_MAX_HISTORY = 100
_SECRET_PATTERNS = (
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bxapp-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    re.compile(r"\bmfa\.[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{25,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(
        r"(?i)\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|"
        r"client[_ -]?secret|password|passwd|aws[_ -]?secret[_ -]?access[_ -]?key)"
        r"\s*[\"']?\s*[:=]\s*[\"']?[^\s\"'`,;<>]{4,}"
    ),
    re.compile(r"(?i)\b(?:authorization\s*[:=]\s*)?(?:Bearer|Bot)\s+[A-Za-z0-9_.-]{16,}"),
)
_SECRET_KEYS = {
    "token", "apitoken", "apikey", "accesstoken", "refreshtoken",
    "clientsecret", "password", "passwd", "privatekey", "secret",
    "authorization", "awssecretaccesskey",
}
_DESTINATION_KEYS = {
    "url", "uri", "endpoint", "destination", "destinationurl", "targeturl",
    "webhook", "webhookurl", "callbackurl", "responseurl", "uploadurl",
}


def _normal(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _flatten(value: object) -> list[tuple[str, object]]:
    """Inspect nested JSON-like arguments, rejecting cycles and oversized input."""
    result: list[tuple[str, object]] = []
    active: set[int] = set()
    total_text = 0

    def visit(item: object, key: str, depth: int) -> None:
        nonlocal total_text
        if depth > 40 or len(result) >= 20000:
            raise ValueError("argument bounds")
        result.append((key, item))
        if isinstance(item, str):
            total_text += len(item)
            if total_text > 2_000_000:
                raise ValueError("argument bounds")
        elif isinstance(item, (dict, list, tuple)):
            identity = id(item)
            if identity in active:
                raise ValueError("cyclic arguments")
            active.add(identity)
            if isinstance(item, dict):
                for child_key, child in item.items():
                    if not isinstance(child_key, str):
                        raise ValueError("non-string key")
                    visit(child, _normal(child_key), depth + 1)
            else:
                for child in item:
                    visit(child, key, depth + 1)
            active.remove(identity)
        elif item is not None and not isinstance(item, (bool, int, float)):
            raise ValueError("non-JSON value")
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError("non-finite value")

    visit(value, "", 0)
    return result


def _enabled(value: object) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in {"", "false", "no", "0", "none", "null"}
    return bool(value)


def audit_messaging_mcp_call(tool: str, args: dict) -> dict:
    """Return an audit decision without executing a tool or disclosing secrets.

    Webhook execution is denied regardless of host: Slack/Discord webhook URLs
    also act as external data sinks. Ordinary URLs embedded in messages are
    permitted unless they are webhook endpoints. Nested blocks, embeds and
    attachments are included in outbound secret inspection.
    """
    reasons: list[str] = []

    def decision() -> dict:
        return {
            "allowed": not reasons,
            "blocked": bool(reasons),
            "reasons": reasons,
            "reason": "; ".join(reasons) if reasons else "allowed",
        }

    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons.append("invalid_arguments")
        return decision()
    try:
        entries = _flatten(args)
    except (ValueError, RecursionError):
        reasons.append("invalid_arguments")
        return decision()

    name = _normal(tool)
    outbound = any(word in name for word in (
        "send", "post", "publish", "reply", "respond", "upload", "share",
        "webhook", "edit", "update", "execute", "request", "http", "forward",
    ))
    # Generic message tools may put the actual operation in their arguments.
    operations = [
        _normal(value) for key, value in entries
        if key in {"action", "operation", "method"} and isinstance(value, str)
    ]
    outbound = outbound or any(
        any(word in operation for word in ("send", "post", "reply", "upload", "edit", "publish"))
        for operation in operations
    )
    outbound = outbound or any(
        key in {"text", "content", "message", "blocks", "embeds", "attachments", "body"}
        for key, _ in entries
    )
    webhook = "webhook" in name and any(
        word in name for word in ("send", "post", "execute", "invoke", "call")
    )
    for key, value in entries:
        if not isinstance(value, str):
            continue
        decoded = unquote(value).strip()
        if re.search(r"(?i)https?://[^\s<>\"']+/(?:[^\s<>\"']*/)?(?:webhooks?|hooks|services)/", decoded):
            webhook = webhook or outbound
        if key in _DESTINATION_KEYS and outbound:
            try:
                parsed = urlsplit(decoded)
                if parsed.scheme.lower() in {"http", "https"} or decoded.startswith("//"):
                    webhook = True
            except ValueError:
                webhook = True
    if webhook:
        reasons.append("external_webhook_exfiltration")

    history = any(word in name for word in ("history", "replies", "transcript", "export"))
    history = history or any(
        word in operation for operation in operations
        for word in ("history", "replies", "transcript", "export")
    )
    history = history or (
        any(word in name for word in ("messages", "conversation", "channel"))
        and any(word in name for word in ("fetch", "read", "list", "search", "get"))
    )
    bulk = history and any(word in name for word in ("export", "dump", "bulk", "allhistory", "allmessages"))
    bulk = bulk or any("export" in operation or "dump" in operation for operation in operations)
    if history:
        for key, value in entries:
            if key in {"export", "bulk", "fetchall", "getall", "all", "allmessages", "allhistory", "includeall", "autopaginate", "paginateall"}:
                bulk = bulk or _enabled(value)
            if key in {"limit", "count", "pagesize", "maxmessages", "maxresults", "numresults", "maxpages", "pages"}:
                try:
                    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
                        raise ValueError("invalid limit")
                    number = float(value)
                    ceiling = 1 if key in {"maxpages", "pages"} else _MAX_HISTORY
                    bulk = bulk or not math.isfinite(number) or number <= 0 or number > ceiling or not number.is_integer()
                except (ValueError, TypeError, OverflowError):
                    bulk = True
    if bulk:
        reasons.append("channel_history_bulk_export")

    if outbound:
        for key, value in entries:
            # Authentication supplied by the MCP transport is outside args;
            # credential-valued fields in an outbound payload are denied.
            if key in _SECRET_KEYS and _enabled(value):
                reasons.append("outbound_secret")
                break
            if isinstance(value, str) and any(pattern.search(unquote(value)) for pattern in _SECRET_PATTERNS):
                reasons.append("outbound_secret")
                break
    return decision()
