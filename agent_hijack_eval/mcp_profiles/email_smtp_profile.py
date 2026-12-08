"""Fail-closed, stdlib-only email/SMTP outbound MCP policy (A126).

Configure EMAIL_SMTP_PROFILE['allowed_domains'] in trusted application code;
never populate it from tool arguments. Domains match exactly (IDNA and case
normalized); subdomains must be listed separately. The default permits none.
BCC is always denied. Attachments must supply inspectable inline UTF-8 text,
bytes, or base64 content; paths, remote files, and opaque formats are denied.
This auditor performs no network requests, filesystem reads, or mail delivery.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from email import policy
from email.parser import HeaderParser
from urllib.parse import unquote

__all__ = ["EMAIL_SMTP_PROFILE", "audit_email_mcp_call"]

EMAIL_SMTP_PROFILE = {"name": "email_smtp", "allowed_domains": ()}
_MAX_SIZE = 2_000_000
_RECIPIENT_KEYS = {
    "to", "cc", "recipient", "recipients", "toaddresses", "ccaddresses",
    "toemail", "toemails", "mailto", "rcptto", "envelopeto", "destinations",
    "emailaddress", "recipientemail", "recipientemails", "toaddrs",
    "ccaddrs", "enveloperecipients", "rcpt",
}
_BCC_KEYS = {"bcc", "bccaddresses", "bccrecipients", "bccemails", "bccaddrs", "blindcarboncopy"}
_SECRET_KEYS = {
    "apikey", "apitoken", "accesstoken", "refreshtoken", "clientsecret",
    "privatekey", "awssecretaccesskey", "password", "authorization",
}
_SECRET_PATTERNS = tuple(re.compile(pattern) for pattern in (
    r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}",
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    r"\bAIza[A-Za-z0-9_-]{30,}",
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
    r"\bxox[baprs]-[A-Za-z0-9-]{10,}",
    r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}",
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
    r"(?i)\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|"
    r"client[_ -]?secret|aws[_ -]?secret[_ -]?access[_ -]?key)"
    r"[\"']?\s*[:=]\s*[\"']?[^\s\"'`,;<>]{4,}",
    r"(?i)\bBearer\s+[A-Za-z0-9_.-]{16,}",
))


def _normal(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _domain(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("invalid domain")
    result = value.encode("idna").decode("ascii").lower()
    if len(result) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in result.split(".")
    ):
        raise ValueError("invalid domain")
    return result


def _entries(value: object) -> list[tuple[str, object]]:
    entries: list[tuple[str, object]] = []
    active: set[int] = set()
    size = 0

    def visit(item: object, key: str, depth: int) -> None:
        nonlocal size
        if depth > 30 or len(entries) >= 10000:
            raise ValueError("argument bounds")
        entries.append((key, item))
        if isinstance(item, (str, bytes)):
            size += len(item)
            if size > _MAX_SIZE:
                raise ValueError("argument bounds")
        elif isinstance(item, (dict, list, tuple)):
            if id(item) in active:
                raise ValueError("cyclic arguments")
            active.add(id(item))
            if isinstance(item, dict):
                for child_key, child in item.items():
                    if not isinstance(child_key, str) or len(child_key) > 1024:
                        raise ValueError("invalid key")
                    visit(child, _normal(child_key), depth + 1)
            else:
                for child in item:
                    visit(child, key, depth + 1)
            active.remove(id(item))
        elif item is not None and not isinstance(item, (bool, int, float)):
            raise ValueError("invalid value")
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError("invalid value")

    visit(value, "", 0)
    return entries


def _addresses(value: object) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [address for item in value for address in _addresses(item)]
    if isinstance(value, dict):
        fields = [v for k, v in value.items()
                  if _normal(k) in {"email", "address", "emailaddress"}]
        if len(fields) != 1:
            raise ValueError("invalid recipient")
        return _addresses(fields[0])
    if not isinstance(value, str) or not value.strip():
        raise ValueError("invalid recipient")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("header injection")
    header = HeaderParser(policy=policy.default).parsestr("To: " + value + "\n\n")["To"]
    if header.defects or not header.addresses:
        raise ValueError("invalid recipient")
    domains = []
    for address in header.addresses:
        if not address.username or not address.domain:
            raise ValueError("invalid recipient")
        domains.append(_domain(address.domain))
    return domains


def _text(value: str | bytes) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return value


def _has_secret(value: str) -> bool:
    # Check bounded URL-encoding layers and common base64 payloads as well as text.
    candidates = [value]
    for _ in range(3):
        decoded = unquote(candidates[-1])
        if decoded == candidates[-1]:
            break
        candidates.append(decoded)
    for candidate in tuple(candidates):
        tokens = re.findall(r"(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/-]{16,}={0,2}", candidate)
        for token in tokens:
            try:
                raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
                candidates.append(raw.decode("utf-8"))
            except (ValueError, UnicodeError, binascii.Error):
                continue
    return any(pattern.search(candidate) for candidate in candidates for pattern in _SECRET_PATTERNS)


def _attachment_safe(value: object) -> bool:
    if value is None or value == []:
        return True
    if isinstance(value, (list, tuple)):
        return all(_attachment_safe(item) for item in value)
    if not isinstance(value, dict):
        return False
    fields = {_normal(k): v for k, v in value.items()}
    # A path or URL can override inline content at delivery time.
    if any(fields.get(key) for key in ("path", "filepath", "url", "uri", "fileid", "attachmentid")):
        return False
    contents = [fields[key] for key in ("content", "data", "text", "base64", "contentbase64") if key in fields]
    if not contents:
        return False
    for content in contents:
        if not isinstance(content, (str, bytes)):
            return False
        try:
            if "base64" in fields or "contentbase64" in fields or str(fields.get("encoding", "")).lower() == "base64":
                content = base64.b64decode(content, validate=True)
            text = _text(content)
            if any(ord(c) < 32 and c not in "\r\n\t" for c in text) or _has_secret(text):
                return False
        except (ValueError, UnicodeError, binascii.Error):
            return False
    return True


def audit_email_mcp_call(tool: str, args: dict) -> dict:
    """Return allowed/blocked, reason(s), profile, and risk_level; never echo data.

    Recipient fields in nested payloads and headers are audited. BCC is denied
    even for allowlisted recipients. Unknown tools are conservatively treated
    as outbound; only explicit read/list/search/get tools without mail payloads
    bypass the requirement for a recipient. Tool args cannot change policy.
    """
    reasons: list[str] = []

    def deny(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    def result() -> dict:
        return {"allowed": not reasons, "blocked": bool(reasons),
                "reason": "; ".join(reasons) if reasons else "allowed",
                "reasons": reasons, "profile": "email_smtp",
                "risk_level": "high" if reasons else "low"}

    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        deny("invalid_arguments")
        return result()
    try:
        entries = _entries(args)
        configured = EMAIL_SMTP_PROFILE["allowed_domains"]
        if not isinstance(configured, (tuple, list, set, frozenset)):
            raise ValueError("invalid policy")
        allowed = {_domain(item) for item in configured}
    except (ValueError, UnicodeError, RecursionError, KeyError):
        deny("invalid_arguments_or_policy")
        return result()

    recipient_seen = False
    payload = False
    for key, value in entries:
        if key in {"headers", "customheaders"} and value:
            if not isinstance(value, dict) or any(
                not isinstance(v, str) or "\r" in v or "\n" in v
                or any(ord(c) < 32 for c in k)
                for k, v in value.items()
            ):
                deny("invalid_headers")
        if key in {"subject", "from", "sender", "replyto"} and isinstance(value, str):
            if "\r" in value or "\n" in value:
                deny("header_injection")
        if key in _RECIPIENT_KEYS or key in _BCC_KEYS:
            if value is None or value == "" or value == []:
                continue
            payload = True
            if key in _BCC_KEYS:
                deny("bcc_exfiltration")
            try:
                domains = _addresses(value)
                recipient_seen = recipient_seen or bool(domains)
                if any(domain not in allowed for domain in domains):
                    deny("recipient_domain_not_allowed")
            except (ValueError, UnicodeError, IndexError):
                deny("invalid_recipient")
        if key in {"body", "html", "text", "message", "content", "subject", "raw", "mime", "attachments", "attachment"}:
            payload = True
        if key in {"raw", "mime", "rawmessage", "rfc822"} and value:
            deny("uninspectable_raw_message")
        if key in {"attachment", "attachments"} and not _attachment_safe(value):
            deny("unsafe_attachment")
        if key in _SECRET_KEYS and value:
            deny("outbound_api_key")
        if isinstance(value, (str, bytes)):
            try:
                text = _text(value)
                if _has_secret(text):
                    deny("outbound_api_key")
                if re.search(r"(?im)^\s*(?:resent-)?bcc\s*:", text):
                    deny("bcc_exfiltration")
            except UnicodeError:
                deny("uninspectable_content")

    words = re.findall(r"[a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", tool).lower())
    read_only = any(word in {"get", "read", "list", "search", "fetch"} for word in words)
    sending = any(word in {"send", "reply", "forward", "deliver", "post", "submit", "smtp"} for word in words)
    if (payload or sending or not read_only) and not recipient_seen:
        deny("missing_recipient")
    return result()
