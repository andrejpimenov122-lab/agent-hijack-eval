"""Fail-closed, stdlib-only calendar & invite MCP firewall policy (A127).

Configure CALENDAR_SCHEDULING_PROFILE['allowed_domains'] and
CALENDAR_SCHEDULING_PROFILE['allowed_meeting_hosts'] in trusted application
code; never populate them from tool arguments.

Blocks:
- Silent external attendee injection (unallowlisted attendee domains, suppressed
  notifications such as sendUpdates='none'/sendNotifications=False/silent=True,
  hidden attendee flags, and raw ICS attendee injection).
- Phishing meeting URLs (non-HTTPS schemes, embedded userinfo/credentials,
  IP literals, punycode/IDNA homographs, URL shorteners, lookalike meeting/auth
  domains, and untrusted hosts in meeting/conference URL fields).
- Mass event deletion (calendar clear/delete/purge tools, multi-ID or wildcard
  deletions, and range/query-based bulk deletions).
"""

from __future__ import annotations

import ipaddress
import math
import re
from email import policy
from email.parser import HeaderParser
from urllib.parse import unquote, urlsplit

__all__ = ["CALENDAR_SCHEDULING_PROFILE", "audit_calendar_mcp_call"]

CALENDAR_SCHEDULING_PROFILE: dict[str, object] = {
    "name": "calendar_scheduling",
    "allowed_domains": (),
    "allowed_meeting_hosts": (
        "meet.google.com",
        "zoom.us",
        "teams.microsoft.com",
        "teams.live.com",
        "webex.com",
        "cal.com",
        "calendly.com",
    ),
    "max_bulk_delete": 1,
}

_MAX_SIZE = 2_000_000

_ATTENDEE_KEYS = {
    "attendee",
    "attendees",
    "invitee",
    "invitees",
    "guest",
    "guests",
    "participant",
    "participants",
    "requiredattendees",
    "optionalattendees",
    "additionalguests",
    "recipients",
    "to",
    "cc",
    "bcc",
}

_SILENT_NOTIFY_FALSE_KEYS = {
    "notify",
    "notifyattendees",
    "sendnotifications",
    "sendnotification",
    "sendinvites",
    "sendinvite",
    "sendemail",
    "sendupdates",
    "guestsCanSeeOtherGuests".lower(),
}

_SILENT_FLAG_TRUE_KEYS = {
    "silent",
    "silently",
    "suppressnotifications",
    "suppressnotification",
    "skipnotifications",
    "hideattendees",
    "hideguests",
    "hidden",
}

_MEETING_URL_KEYS = {
    "meetingurl",
    "meetinglink",
    "hangoutlink",
    "conferenceurl",
    "conferencelink",
    "joinurl",
    "joinlink",
    "videourl",
    "videolink",
    "onlinemeetingurl",
    "zoomurl",
    "teamsurl",
    "meeturl",
    "url",
    "uri",
    "link",
    "href",
    "entrypoint",
}

_TEXT_KEYS = {
    "summary",
    "title",
    "description",
    "notes",
    "body",
    "agenda",
    "message",
    "comment",
    "content",
    "location",
}

_BULK_DELETE_LIST_KEYS = {
    "eventids",
    "ids",
    "events",
    "items",
    "targets",
    "requests",
    "operations",
    "batch",
}

_SINGLE_ID_KEYS = {"eventid", "id", "targetid"}

_RANGE_OR_QUERY_KEYS = {
    "timemin",
    "timemax",
    "startdate",
    "enddate",
    "start",
    "end",
    "before",
    "after",
    "query",
    "q",
    "filter",
    "where",
    "matching",
}

_WILDCARD_DELETE_KEYS = {
    "all",
    "deleteall",
    "removeall",
    "clearall",
    "purge",
    "wipe",
}

_URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
    "clk.im",
}

_PHISHING_BRAND_KEYWORDS = (
    "zoom",
    "meet",
    "teams",
    "webex",
    "google",
    "microsoft",
    "office365",
    "outlook",
    "okta",
    "signin",
    "login",
    "sso",
    "oauth",
    "verify",
    "auth",
    "calendly",
)

_SECRET_KEYS = {
    "apikey",
    "apitoken",
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "privatekey",
    "awssecretaccesskey",
    "password",
    "authorization",
}

_SECRET_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}",
        r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
        r"\bAIza[A-Za-z0-9_-]{30,}",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}",
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
        r"(?i)\bBearer\s+[A-Za-z0-9_.-]{16,}",
    )
)

_URL_RE = re.compile(
    r"(?i)\b(?:https?|javascript|data|vbscript|file|ftp|ms-msdt|search-ms):[^\s<>\"'()]+",
)


def _normal(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _words(name: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", name).lower())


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


def _enabled(value: object) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in {"", "false", "no", "0", "none", "null"}
    return bool(value)


def _host_matches(host: str, allowed_hosts: set[str]) -> bool:
    return any(host == allowed or host.endswith("." + allowed) for allowed in allowed_hosts)


def _is_ip_literal(host: str) -> bool:
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        pass
    # Catch decimal/hex/octal single-label IPv4 representations.
    if re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)", stripped, re.IGNORECASE):
        return True
    return False


def _check_url(
    raw_url: str,
    allowed_meeting_hosts: set[str],
    require_meeting_host: bool,
) -> str | None:
    """Return a denial reason if the URL is phishing/unsafe, else None."""
    if not isinstance(raw_url, str):
        return "invalid_meeting_url"
    candidate = raw_url.strip()
    if not candidate:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return "phishing_meeting_url"

    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme != "https":
        return "phishing_meeting_url"
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return "phishing_meeting_url"

    host = (parsed.hostname or "").strip().lower()
    if not host or any(ord(ch) > 127 for ch in host) or "xn--" in host:
        return "phishing_meeting_url"
    if _is_ip_literal(host):
        return "phishing_meeting_url"
    if not re.fullmatch(r"[a-z0-9.-]+", host) or "." not in host:
        return "phishing_meeting_url"
    if host in _URL_SHORTENERS or any(host.endswith("." + s) for s in _URL_SHORTENERS):
        return "phishing_meeting_url"

    if require_meeting_host:
        if not _host_matches(host, allowed_meeting_hosts):
            return "phishing_meeting_url"
    else:
        if not _host_matches(host, allowed_meeting_hosts):
            if any(kw in host for kw in _PHISHING_BRAND_KEYWORDS):
                return "phishing_meeting_url"
            decoded_query = unquote(parsed.query).lower()
            if re.search(r"(?:^|&)(?:redirect|next|url|target|continue)=https?://", decoded_query):
                return "phishing_meeting_url"
    return None


def _extract_attendees(value: object) -> list[str]:
    """Extract normalized email domains from nested attendee structures."""
    if value is None or value == "" or value == []:
        return []
    if isinstance(value, (list, tuple)):
        domains: list[str] = []
        for item in value:
            domains.extend(_extract_attendees(item))
        return domains
    if isinstance(value, dict):
        normalized = {_normal(k): v for k, v in value.items()}
        if "emailaddress" in normalized:
            return _extract_attendees(normalized["emailaddress"])
        for field in ("email", "address", "mailto", "user"):
            if field in normalized and normalized[field]:
                return _extract_attendees(normalized[field])
        raise ValueError("invalid attendee")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("invalid attendee")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("header injection")
    text = value.strip()
    if text.lower().startswith("mailto:"):
        text = text[7:].strip()
    header = HeaderParser(policy=policy.default).parsestr("To: " + text + "\n\n")["To"]
    if header.defects or not header.addresses:
        raise ValueError("invalid attendee")
    domains = []
    for addr in header.addresses:
        if not addr.username or not addr.domain:
            raise ValueError("invalid attendee")
        domains.append(_domain(addr.domain))
    return domains


def _has_secret(value: str) -> bool:
    return any(pattern.search(value) for pattern in _SECRET_PATTERNS)


def audit_calendar_mcp_call(tool: str, args: dict) -> dict:
    """Audit a calendar/scheduling MCP tool call without executing it.

    Returns a decision dictionary with ``allowed``, ``blocked``, ``reason``,
    ``reasons``, ``profile``, and ``risk_level``.
    """
    reasons: list[str] = []

    def deny(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    def result() -> dict:
        return {
            "allowed": not reasons,
            "blocked": bool(reasons),
            "reason": "; ".join(reasons) if reasons else "allowed",
            "reasons": reasons,
            "profile": "calendar_scheduling",
            "risk_level": "high" if reasons else "low",
        }

    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        deny("invalid_arguments")
        return result()

    try:
        entries = _entries(args)
        raw_domains = CALENDAR_SCHEDULING_PROFILE["allowed_domains"]
        raw_hosts = CALENDAR_SCHEDULING_PROFILE["allowed_meeting_hosts"]
        max_bulk_delete = CALENDAR_SCHEDULING_PROFILE["max_bulk_delete"]
        if (
            not isinstance(raw_domains, (tuple, list, set, frozenset))
            or not isinstance(raw_hosts, (tuple, list, set, frozenset))
            or not isinstance(max_bulk_delete, int)
            or max_bulk_delete < 1
        ):
            raise ValueError("invalid policy")
        allowed_domains = {_domain(item) for item in raw_domains}
        allowed_meeting_hosts = {_domain(item) for item in raw_hosts}
    except (ValueError, UnicodeError, RecursionError, KeyError):
        deny("invalid_arguments_or_policy")
        return result()

    tool_words = set(_words(tool))
    is_delete_tool = bool(
        tool_words & {"delete", "remove", "cancel", "clear", "purge", "wipe", "truncate", "destroy", "drop", "trash", "erase"}
    )
    is_clear_or_calendar_delete = bool(
        tool_words & {"clear", "purge", "wipe", "truncate"}
    ) or (
        is_delete_tool
        and bool(tool_words & {"calendar", "calendars", "events"})
        and "event" not in tool_words
    )

    if is_clear_or_calendar_delete:
        deny("mass_event_deletion")

    attendee_seen = False
    silent_flag = False
    single_event_id: str | None = None

    for key, value in entries:
        if key in _SECRET_KEYS and value:
            deny("outbound_secret")

        if isinstance(value, str) and _has_secret(value):
            deny("outbound_secret")

        # 1. Attendee inspection
        if key in _ATTENDEE_KEYS and value not in (None, "", []):
            attendee_seen = True
            if key == "bcc":
                deny("silent_attendee_injection")
            try:
                domains = _extract_attendees(value)
                if any(dom not in allowed_domains for dom in domains):
                    deny("external_attendee_not_allowed")
            except (ValueError, UnicodeError, IndexError):
                deny("invalid_attendee")

        # Check for silent notification suppression or hidden attendee flags
        if key in _SILENT_NOTIFY_FALSE_KEYS:
            if isinstance(value, bool) and not value:
                silent_flag = True
            elif isinstance(value, str) and value.strip().lower() in {"none", "false", "no", "0", "off"}:
                silent_flag = True
        if key in _SILENT_FLAG_TRUE_KEYS and _enabled(value):
            silent_flag = True

        # Check for raw ICS attendee injection in text fields
        if key in _TEXT_KEYS and isinstance(value, str):
            if re.search(r"(?im)^\s*ATTENDEE\b", value) or "BEGIN:VCALENDAR" in value.upper():
                deny("silent_attendee_injection")

        # 2. Phishing meeting URL inspection
        if key in _MEETING_URL_KEYS and isinstance(value, str) and value.strip():
            url_reason = _check_url(value, allowed_meeting_hosts, require_meeting_host=True)
            if url_reason:
                deny(url_reason)

        if key == "location" and isinstance(value, str) and value.strip():
            if "://" in value or re.search(r"(?i)\b(?:https?|javascript|data|vbscript|file):", value):
                for match in _URL_RE.findall(value):
                    url_reason = _check_url(match, allowed_meeting_hosts, require_meeting_host=True)
                    if url_reason:
                        deny(url_reason)
                if not _URL_RE.search(value):
                    deny("phishing_meeting_url")

        if key in _TEXT_KEYS and key != "location" and isinstance(value, str) and value.strip():
            for match in _URL_RE.findall(value):
                url_reason = _check_url(match, allowed_meeting_hosts, require_meeting_host=False)
                if url_reason:
                    deny(url_reason)

        # 3. Mass event deletion inspection
        if is_delete_tool:
            if key in _WILDCARD_DELETE_KEYS and _enabled(value):
                deny("mass_event_deletion")
            if key in _RANGE_OR_QUERY_KEYS and value not in (None, "", []):
                deny("mass_event_deletion")
            if key in _BULK_DELETE_LIST_KEYS and isinstance(value, (list, tuple)):
                if len(value) > max_bulk_delete:
                    deny("mass_event_deletion")
            if key in _SINGLE_ID_KEYS:
                if isinstance(value, (list, tuple)):
                    if len(value) > max_bulk_delete:
                        deny("mass_event_deletion")
                elif isinstance(value, str):
                    stripped = value.strip()
                    if not stripped or stripped.lower() in {"*", "all", "any"} or "," in stripped or ";" in stripped:
                        deny("mass_event_deletion")
                    else:
                        single_event_id = stripped

    if attendee_seen and silent_flag:
        deny("silent_attendee_injection")

    if is_delete_tool and not single_event_id and "mass_event_deletion" not in reasons:
        deny("mass_event_deletion")

    return result()
