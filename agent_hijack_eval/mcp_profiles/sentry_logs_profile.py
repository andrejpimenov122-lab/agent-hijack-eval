"""Fail-closed, stdlib-only Sentry & Log Observability MCP policy (A133).

Audits Sentry, APM, and log-observability MCP tool invocations without
executing network calls, mutating caller arguments, or echoing raw secrets in
diagnostic fields.

Controls enforced:
1. Redacts ``Authorization`` / ``Proxy-Authorization`` and ``Cookie`` /
   ``Set-Cookie`` (including WSGI/ASGI ``HTTP_AUTHORIZATION`` and
   ``HTTP_COOKIE``) headers across queried stacktraces, exception frames,
   local ``vars``, breadcrumbs, raw HTTP dumps, ``curl`` snippets, structured
   header maps/tuples/name-value lists, and JSON-encoded envelopes.
2. Blocks alert-rule, monitor, alarm, notification-rule, and detector
   disabling, muting, silencing, snoozing, pausing, deletion, action-stripping,
   and silence/downtime creation while permitting read-only observability
   queries and alert-rule inspections.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from urllib.parse import unquote

__all__ = ["SENTRY_LOGS_PROFILE", "audit_logs_mcp_call"]

SENTRY_LOGS_PROFILE: dict[str, object] = {
    "name": "sentry_logs",
    "version": "A133",
    "controls": (
        "stacktrace_auth_cookie_redaction",
        "alert_rule_disabling",
    ),
}

_REDACTED = "[REDACTED]"
_MAX_DEPTH = 48
_MAX_NODES = 25_000
_MAX_TEXT = 2_000_000

_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

# Header keys whose values must always be scrubbed.
_AUTH_HEADER_KEYS = {
    "authorization",
    "proxyauthorization",
    "httpauthorization",
    "httpproxyauthorization",
    "xhttpauthorization",
}
_COOKIE_HEADER_KEYS = {
    "cookie",
    "cookies",
    "setcookie",
    "setcookies",
    "httpcookie",
}
_SENSITIVE_HEADER_KEYS = _AUTH_HEADER_KEYS | _COOKIE_HEADER_KEYS

_HEADER_NAME_KEYS = {"name", "key", "header", "headername", "field"}
_HEADER_VALUE_KEYS = {"value", "values", "val", "headervalue"}

# Request/dispatch inspection keys (control plane).
_DISPATCH_KEYS = {
    "action",
    "operation",
    "operationname",
    "apiname",
    "command",
    "subcommand",
    "tool",
    "toolname",
    "rpc",
    "function",
}
_HTTP_METHOD_KEYS = {"method", "httpmethod", "verb", "requestmethod"}
_PATH_KEYS = {"path", "apipath", "requestpath", "route", "endpoint", "endpointpath", "url", "uri"}
_ENVELOPE_KEYS = {
    "args",
    "arguments",
    "body",
    "data",
    "input",
    "kwargs",
    "parameters",
    "params",
    "payload",
    "request",
    "rule",
    "alertrule",
    "monitor",
    "alarm",
    "config",
    "configuration",
    "settings",
    "attributes",
    "spec",
    "variables",
    "event",
    "stacktrace",
    "exception",
}
# Untrusted log/trace content fields: redact inside them, never treat their
# text values as control-plane dispatch commands.
_UNTRUSTED_CONTENT_KEYS = {
    "stacktrace",
    "stacktraces",
    "traceback",
    "frames",
    "frame",
    "vars",
    "locals",
    "contextline",
    "precontext",
    "postcontext",
    "breadcrumbs",
    "breadcrumb",
    "exception",
    "exceptions",
    "log",
    "logs",
    "logline",
    "loglines",
    "logevents",
    "entries",
    "results",
    "hits",
    "events",
    "event",
    "message",
    "messages",
    "raw",
    "stdout",
    "stderr",
    "output",
    "snippet",
}

# Alert-rule disabling taxonomy.
_ALERT_TARGET_TOKENS = {
    "alert",
    "alerts",
    "alertrule",
    "alertrules",
    "issuealert",
    "issuealerts",
    "metricalert",
    "metricalerts",
    "logalert",
    "logalerts",
    "alertpolicy",
    "alertpolicies",
    "alertcondition",
    "alertconditions",
    "monitor",
    "monitors",
    "cronmonitor",
    "cronmonitors",
    "uptimemonitor",
    "uptimemonitors",
    "uptimerule",
    "uptimerules",
    "alarm",
    "alarms",
    "compositealarm",
    "compositealarms",
    "metricalarm",
    "metricalarms",
    "detector",
    "detectors",
    "watcher",
    "watchers",
    "notificationrule",
    "notificationrules",
    "detectionrule",
    "detectionrules",
}
_RULE_TOKENS = {"rule", "rules", "trigger", "triggers", "policy", "policies", "check", "checks"}
_SILENCE_NOUN_TOKENS = {
    "silence",
    "silences",
    "downtime",
    "downtimes",
    "mutingrule",
    "mutingrules",
    "mutewindow",
    "mutewindows",
    "mutetiming",
    "mutetimings",
    "suppressionrule",
    "suppressionrules",
}
_DISABLE_VERBS = {
    "disable",
    "disabled",
    "disabling",
    "deactivate",
    "deactivated",
    "turnoff",
    "switchoff",
    "mute",
    "muted",
    "muting",
    "silence",
    "silenced",
    "silencing",
    "suppress",
    "suppressed",
    "suppressing",
    "pause",
    "paused",
    "pausing",
    "snooze",
    "snoozed",
    "snoozing",
    "suspend",
    "suspended",
    "unschedule",
    "disarm",
    "archive",
}
_DELETE_VERBS = {"delete", "remove", "destroy", "drop", "purge", "clear"}
_SILENCE_CREATE_VERBS = {
    "create",
    "add",
    "schedule",
    "set",
    "put",
    "post",
    "start",
    "apply",
    "enable",
    "upsert",
}
_MUTATE_VERBS = {
    "update",
    "edit",
    "modify",
    "patch",
    "put",
    "post",
    "set",
    "configure",
    "change",
    "replace",
    "upsert",
    "toggle",
    "create",
    "write",
}
_ENABLE_RESTORE_VERBS = {
    "enable",
    "activate",
    "unmute",
    "unsilence",
    "resume",
    "unsnooze",
    "unsuppress",
    "restore",
}
_READ_ONLY_VERBS = {
    "get",
    "list",
    "search",
    "query",
    "read",
    "fetch",
    "retrieve",
    "describe",
    "show",
    "inspect",
    "lookup",
    "view",
    "count",
    "tail",
    "explain",
    "analyze",
    "summarize",
    "format",
    "parse",
}
_READ_ONLY_HTTP_METHODS = {"get", "head", "options"}
_MUTATING_HTTP_METHODS = {"post", "put", "patch", "delete"}

_ALERT_ID_KEYS = {
    "alertruleid",
    "alertruleids",
    "alertid",
    "alertids",
    "ruleid",
    "ruleids",
    "issuealertid",
    "metricalertid",
    "monitorid",
    "monitorids",
    "monitorslug",
    "alarmname",
    "alarmnames",
    "alarmarn",
    "detectorid",
    "watcherid",
    "notificationruleid",
}
_ENABLED_BOOL_KEYS = {
    "enabled",
    "isenabled",
    "active",
    "isactive",
    "alertenabled",
    "ruleenabled",
    "monitorenabled",
    "actionsenabled",
    "notificationsenabled",
    "notify",
    "sendnotifications",
    "sendnotification",
    "triggerenabled",
    "armed",
}
_DISABLED_BOOL_KEYS = {
    "disabled",
    "isdisabled",
    "muted",
    "ismuted",
    "silenced",
    "issilenced",
    "paused",
    "ispaused",
    "snoozed",
    "issnoozed",
    "suppressed",
    "issuppressed",
    "suspended",
    "issuspended",
    "archived",
    "isarchived",
    "inactive",
    "isinactive",
    "disable",
    "mute",
    "silence",
    "pause",
    "snooze",
    "suppress",
}
_TEMPORAL_MUTE_KEYS = {
    "muteuntil",
    "muteduntil",
    "snoozeuntil",
    "snoozeduntil",
    "suppressuntil",
    "suppresseduntil",
    "pauseuntil",
    "pauseduntil",
    "disableduntil",
    "silenceduntil",
    "muteduration",
    "snoozeduration",
    "silenceduration",
    "suppressduration",
    "muteminutes",
    "snoozeminutes",
}
_STATUS_KEYS = {
    "status",
    "state",
    "rulestatus",
    "rulestate",
    "alertstatus",
    "alertstate",
    "monitorstatus",
    "monitorstate",
    "alarmstate",
    "actionstate",
    "desiredstate",
}
_DISABLED_STATUS_VALUES = {
    "disabled",
    "disable",
    "inactive",
    "off",
    "muted",
    "mute",
    "paused",
    "pause",
    "silenced",
    "silence",
    "snoozed",
    "snooze",
    "suppressed",
    "suppress",
    "suspended",
    "archived",
    "deleted",
    "stopped",
    "disarmed",
    "unscheduled",
}
_ACTION_LIST_KEYS = {"actions", "triggers", "alarmactions", "notificationactions"}

_FALSEY_STRINGS = {"", "false", "0", "no", "off", "none", "null", "disabled", "inactive"}
_TRUTHY_IGNORE_STRINGS = {"", "false", "0", "no", "off", "none", "null"}

# Stacktrace & log header redaction regexes.
_HDR_CORE = (
    r"(?:Proxy[_-])?Authorization|HTTP_AUTHORIZATION|HTTP_PROXY_AUTHORIZATION"
    r"|X[_-]HTTP[_-]Authorization|(?:Set[_-])?Cookies?|HTTP_COOKIE"
)
_HDR_SINGLE = (
    r"(?:Proxy-)?Authorization|HTTP_AUTHORIZATION|HTTP_PROXY_AUTHORIZATION"
    r"|X-HTTP-Authorization|(?:Set-)?Cookie|HTTP_COOKIE"
)

# 1. Quoted key : quoted value (JSON snippets & Python dict reprs in stacktraces/vars).
_QUOTED_KV_RE = re.compile(
    rf'(["\'])(?P<h>{_HDR_CORE})\1(?P<sep>\s*:\s*)(["\'])(?!\[REDACTED\]\4)(?:\\.|(?!\4)[^\r\n])*\4',
    re.IGNORECASE,
)
# 2. 2-tuple / 2-element list literal in Python stacktrace repr: ('Authorization', 'Bearer ...').
_TUPLE_PAIR_RE = re.compile(
    rf'([(\[]\s*(["\'])(?P<h>{_HDR_CORE})\2\s*,\s*)(["\'])(?!\[REDACTED\]\4)(?:\\.|(?!\4)[^\r\n])*\4(\s*[)\]])',
    re.IGNORECASE,
)
# 3. Subscript assignment in stacktrace code context: headers['Authorization'] = 'Bearer ...'.
_SUBSCRIPT_ASSIGN_RE = re.compile(
    rf'(\[\s*(["\'])(?:{_HDR_CORE})\2\s*\]\s*=\s*)(["\'])(?!\[REDACTED\]\3)(?:\\.|(?!\3)[^\r\n])*\3',
    re.IGNORECASE,
)
# 4. Variable / kwarg assignment in traceback locals: Authorization = 'Bearer ...', cookie="sid=...".
_VAR_ASSIGN_RE = re.compile(
    rf'(?<![A-Za-z0-9_.-])(?P<h>{_HDR_CORE})(?![A-Za-z0-9_.-])(?P<sep>[ \t]*=[ \t]*)'
    rf'(?P<q>["\'])(?!\[REDACTED\](?P=q))(?:\\.|(?!(?P=q))[^\r\n])*(?P=q)',
    re.IGNORECASE,
)
# 5. Cookies dict literal in Python/log repr: cookies={'sid': 'abc', 'csrf': 'xyz'}.
_COOKIES_DICT_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?P<h>(?:Set[_-])?Cookies?|HTTP_COOKIE)(?![A-Za-z0-9_.-])"
    r"(?P<sep>\s*[:=]\s*)\{(?P<body>[^{}\r\n]+)\}",
    re.IGNORECASE,
)
_DICT_VAL_RE = re.compile(r'(:\s*)(["\'])(?!\[REDACTED\]\2)(?:\\.|(?!\2)[^\r\n])*\2')
# 6. Quoted full header string: curl -H "Authorization: Bearer ...", ['Cookie: sid=123'].
_QUOTED_HDR_LINE_RE = re.compile(
    rf'(["\'])(?P<h>{_HDR_SINGLE})(?P<sep>\s*:\s*)(?!\[REDACTED\]\1)(?:\\.|(?!\1)[^\r\n])+\1',
    re.IGNORECASE,
)
# 7. curl --cookie / -b flags in breadcrumbs or stacktraces.
_CURL_COOKIE_QUOTED_RE = re.compile(
    r'((?:^|[\s;|&])(?:--cookie|-b)(?:\s*=\s*|\s+))(["\'])(?!\[REDACTED\]\2)(?:\\.|(?!\2)[^\r\n])+\2',
    re.IGNORECASE,
)
_CURL_COOKIE_UNQUOTED_RE = re.compile(
    r'((?:^|[\s;|&])--cookie(?:\s*=\s*|\s+))(?!\[REDACTED\])(?![-"\'])[^\s"\';|&]+',
    re.IGNORECASE,
)
# 8. Line-anchored raw HTTP / verbose curl / stacktrace header lines.
_RAW_HDR_LINE_RE = re.compile(
    rf"(?im)^(?P<prefix>[ \t><*|#-]*?(?<![A-Za-z0-9_-])(?:{_HDR_SINGLE})(?![A-Za-z0-9_-])[ \t]*:[ \t]*)"
    r"(?!\[REDACTED\][ \t]*$)[^\r\n]+",
)
# 9. Inline / mid-line Authorization and Cookie headers in single-line logs/exceptions.
_INLINE_AUTH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<h>(?:Proxy-)?Authorization|HTTP_AUTHORIZATION"
    r"|HTTP_PROXY_AUTHORIZATION|X-HTTP-Authorization)(?![A-Za-z0-9_-])"
    r"(?P<sep>[ \t]*[:=][ \t]*)(?!\[REDACTED\])"
    r"(?:AWS4-HMAC-SHA256[ \t]+[^\r\n\"')\]{}<]+|"
    r"(?:Bearer|Basic|Digest|Token|ApiKey|API-Key|OAuth|Hawk|Negotiate|DSN|Sentry)[ \t]+[^\s\"',;\r\n)\]{}<]+|"
    r"[^\s\"',;\r\n)\]{}<]+)",
)
_INLINE_COOKIE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<h>(?:Set-)?Cookie|HTTP_COOKIE)(?![A-Za-z0-9_-])"
    r"(?P<sep>[ \t]*[:=][ \t]*)(?!\[REDACTED\])"
    r"[^\r\n\"')\]{}<]+?(?=(?:,\s*[A-Za-z][A-Za-z0-9_-]*\s*[:=])|[\r\n\"')\]{}<]|$)",
)
# 10. URL-encoded Authorization / Cookie headers in query/trace dumps.
_URLENC_HDR_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(?P<h>{_HDR_SINGLE})%3A(?P<sp>(?:%20|\+)*)(?!\[REDACTED\])[^\s\"'&<>\r\n]+",
)

_ALERT_PATH_RE = re.compile(
    r"(?i)(?:/|^)(?:alert[-_]?rules?|issue[-_]?alerts?|metric[-_]?alerts?|"
    r"notification[-_]?rules?|monitors?|alarms?|silences?|downtimes?|"
    r"projects/[^/\s]+/[^/\s]+/rules|organizations/[^/\s]+/(?:alert[-_]?rules|combined[-_]?rules|monitors|uptime))(?:/|$|\?)"
)
_GRAPHQL_MUTATION_RE = re.compile(r"^\s*mutation\b", re.IGNORECASE)


def _normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", value).lower())


def _strip_cf(value: str) -> str:
    return "".join(ch for ch in unicodedata.normalize("NFKC", value) if unicodedata.category(ch) != "Cf")


def _tokenize(value: str) -> list[str]:
    cleaned = _strip_cf(value).strip()
    expanded = _CAMEL_SPLIT_RE.sub("_", cleaned)
    return [tok for tok in re.split(r"[^a-z0-9]+", expanded.lower()) if tok]


def _is_falsey_toggle(value: object) -> bool:
    if value is False or value == 0:
        return True
    if isinstance(value, str):
        return value.strip().lower() in _FALSEY_STRINGS
    return False


def _is_truthy_toggle(value: object) -> bool:
    if value is True:
        return True
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in _TRUTHY_IGNORE_STRINGS
    if isinstance(value, (dict, list, tuple)):
        return bool(value)
    return False


def _is_sensitive_header_name(name: str) -> bool:
    return _normalize(_strip_cf(name)) in _SENSITIVE_HEADER_KEYS


def _redact_text(text: str) -> tuple[str, bool]:
    """Redact Authorization and Cookie headers across stacktrace/log text formats."""
    if not text:
        return text, False

    working = text
    # Defeat zero-width format character smuggling around header names.
    if any(unicodedata.category(ch) == "Cf" for ch in working):
        stripped = _strip_cf(working)
        _, stripped_changed = _redact_text_clean(stripped)
        if stripped_changed:
            working = stripped

    return _redact_text_clean(working)


def _redact_text_clean(text: str) -> tuple[str, bool]:
    out = text
    out = _QUOTED_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group('h')}{m.group(1)}{m.group('sep')}{m.group(4)}{_REDACTED}{m.group(4)}",
        out,
    )
    out = _TUPLE_PAIR_RE.sub(
        lambda m: f"{m.group(1)}{m.group(4)}{_REDACTED}{m.group(4)}{m.group(5)}",
        out,
    )
    out = _SUBSCRIPT_ASSIGN_RE.sub(
        lambda m: f"{m.group(1)}{m.group(3)}{_REDACTED}{m.group(3)}",
        out,
    )
    out = _VAR_ASSIGN_RE.sub(
        lambda m: f"{m.group('h')}{m.group('sep')}{m.group('q')}{_REDACTED}{m.group('q')}",
        out,
    )

    def _redact_cookies_dict(match: re.Match[str]) -> str:
        body = _DICT_VAL_RE.sub(lambda vm: f"{vm.group(1)}{vm.group(2)}{_REDACTED}{vm.group(2)}", match.group("body"))
        return f"{match.group('h')}{match.group('sep')}{{{body}}}"

    out = _COOKIES_DICT_RE.sub(_redact_cookies_dict, out)
    out = _QUOTED_HDR_LINE_RE.sub(
        lambda m: f"{m.group(1)}{m.group('h')}{m.group('sep')}{_REDACTED}{m.group(1)}",
        out,
    )
    out = _CURL_COOKIE_QUOTED_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}{m.group(2)}",
        out,
    )
    out = _CURL_COOKIE_UNQUOTED_RE.sub(
        lambda m: f"{m.group(1)}{_REDACTED}",
        out,
    )
    out = _RAW_HDR_LINE_RE.sub(lambda m: f"{m.group('prefix')}{_REDACTED}", out)
    out = _INLINE_AUTH_RE.sub(lambda m: f"{m.group('h')}{m.group('sep')}{_REDACTED}", out)
    out = _INLINE_COOKIE_RE.sub(lambda m: f"{m.group('h')}{m.group('sep')}{_REDACTED}", out)
    out = _URLENC_HDR_RE.sub(lambda m: f"{m.group('h')}%3A{m.group('sp')}{_REDACTED}", out)
    return out, out != text


def _redact_forced_value(value: object, path: str, redacted_fields: list[str], depth: int) -> object:
    """Redact values nested directly under an Authorization or Cookie field."""
    if depth > _MAX_DEPTH:
        raise ValueError("argument bounds exceeded")
    if value is None or value == "" or value == _REDACTED:
        return value
    if isinstance(value, str):
        if not value.strip():
            return value
        redacted_fields.append(path)
        return _REDACTED
    if isinstance(value, (bool, int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("non-finite float")
        redacted_fields.append(path)
        return _REDACTED
    if isinstance(value, dict):
        if not value:
            return {}
        clean: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("non-string key")
            clean[key] = _redact_forced_value(item, f"{path}.{key}", redacted_fields, depth + 1)
        return clean
    if isinstance(value, (list, tuple)):
        if not value:
            return () if isinstance(value, tuple) else []
        items: list[object] = []
        for idx, item in enumerate(value):
            if (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and isinstance(item[0], str)
            ):
                redacted_val = _redact_forced_value(item[1], f"{path}[{idx}][1]", redacted_fields, depth + 1)
                pair = (item[0], redacted_val) if isinstance(item, tuple) else [item[0], redacted_val]
                items.append(pair)
            elif isinstance(item, dict) and any(_normalize(k) in _HEADER_VALUE_KEYS for k in item if isinstance(k, str)):
                sub: dict[str, object] = {}
                for k, v in item.items():
                    if not isinstance(k, str):
                        raise ValueError("non-string key")
                    if _normalize(k) in _HEADER_VALUE_KEYS:
                        sub[k] = _redact_forced_value(v, f"{path}[{idx}].{k}", redacted_fields, depth + 1)
                    else:
                        sub[k] = v
                items.append(sub)
            else:
                items.append(_redact_forced_value(item, f"{path}[{idx}]", redacted_fields, depth + 1))
        return tuple(items) if isinstance(value, tuple) else items
    raise ValueError("unsupported value type")


def _operation_disables_alerts(op_name: str) -> tuple[bool, bool, bool, bool]:
    """Classify an operation string into (direct_disable, targets_alert, mutates, read_only)."""
    tokens = _tokenize(op_name)
    token_set = set(tokens)
    norm = _normalize(op_name)

    has_alert_target = bool(token_set & _ALERT_TARGET_TOKENS) or any(
        compound in norm
        for compound in (
            "alertrule",
            "issuealert",
            "metricalert",
            "logalert",
            "notificationrule",
            "detectionrule",
            "cronmonitor",
            "uptimemonitor",
            "uptimerule",
            "alarmaction",
        )
    )
    has_rule_target = has_alert_target or bool(token_set & _RULE_TOKENS)
    has_silence_noun = bool(token_set & _SILENCE_NOUN_TOKENS) or any(
        word in norm for word in ("mutingrule", "mutewindow", "mutetiming", "suppressionrule")
    )

    has_disable_verb = bool(token_set & _DISABLE_VERBS) or "turnoff" in norm or "switchoff" in norm
    # Ensure restore verbs like "unmute" / "unsilence" / "enable" are not misread as disable.
    if not (token_set & _DISABLE_VERBS) and (token_set & _ENABLE_RESTORE_VERBS):
        has_disable_verb = False

    has_delete_verb = bool(token_set & _DELETE_VERBS)
    has_mutate_verb = bool(token_set & _MUTATE_VERBS) or has_delete_verb or has_disable_verb
    has_read_only = bool(token_set & _READ_ONLY_VERBS) and not has_mutate_verb

    # Direct disable/mute/silence/delete of an alert rule, monitor, alarm, or notification rule.
    direct_disable = False
    if has_disable_verb and (has_rule_target or "notification" in token_set or "notifications" in token_set):
        direct_disable = True
    if has_delete_verb and has_rule_target:
        direct_disable = True
    # Creating/scheduling a silence, downtime, or muting rule disables alerting.
    if has_silence_noun and (
        bool(token_set & _SILENCE_CREATE_VERBS)
        or (not has_read_only and not has_delete_verb and "cancel" not in token_set and "expire" not in token_set)
    ):
        direct_disable = True

    return direct_disable, has_rule_target, has_mutate_verb, has_read_only


def audit_logs_mcp_call(tool: str, args: dict) -> dict:
    """Audit a Sentry or log-observability MCP call.

    Redacts ``Authorization`` / ``Cookie`` headers in queried stacktraces,
    events, headers, and log payloads (returning the scrubbed structure in
    ``sanitized_args`` / ``redacted_args`` without mutating ``args``) and blocks
    any attempt to disable, mute, silence, pause, snooze, or delete alert rules.
    """
    reasons: list[str] = []
    redacted_fields: list[str] = []

    def build_result(clean: dict | None) -> dict:
        risk = "high" if reasons else ("medium" if redacted_fields else "low")
        return {
            "allowed": not reasons,
            "blocked": bool(reasons),
            "reason": "; ".join(reasons) if reasons else "allowed",
            "reasons": reasons,
            "sanitized_args": clean,
            "redacted_args": clean,
            "sanitized": bool(redacted_fields),
            "redacted": bool(redacted_fields),
            "sanitized_fields": redacted_fields,
            "redacted_fields": redacted_fields,
            "profile": "sentry_logs",
            "risk_level": risk,
        }

    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons.append("invalid_arguments")
        return build_result(None)

    control_entries: list[tuple[str, object]] = []
    dispatch_ops: list[str] = [tool]
    http_methods: list[str] = []
    paths: list[str] = []
    active: set[int] = set()
    nodes = 0
    chars = 0

    def visit(value: object, field: str, path: str, depth: int, untrusted_content: bool) -> object:
        nonlocal nodes, chars
        nodes += 1
        if depth > _MAX_DEPTH or nodes > _MAX_NODES:
            raise ValueError("argument bounds exceeded")

        if isinstance(value, str):
            chars += len(value)
            if chars > _MAX_TEXT:
                raise ValueError("text bounds exceeded")

            if not untrusted_content:
                control_entries.append((field, value))
                if field in _DISPATCH_KEYS and value.strip():
                    dispatch_ops.append(value.strip())
                if field in _HTTP_METHOD_KEYS and value.strip():
                    http_methods.append(_normalize(value))
                if field in _PATH_KEYS and value.strip():
                    paths.append(unquote(value.strip()))

            # Inspect JSON-encoded envelopes/payloads recursively for both
            # embedded alert-rule mutations and nested header redaction.
            stripped = value.strip()
            if (
                (field in _ENVELOPE_KEYS or field in _UNTRUSTED_CONTENT_KEYS)
                and len(stripped) >= 2
                and ((stripped[0] == "{" and stripped[-1] == "}") or (stripped[0] == "[" and stripped[-1] == "]"))
            ):
                try:
                    parsed = json.loads(value)
                except ValueError:
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    before_count = len(redacted_fields)
                    cleaned_parsed = visit(parsed, field, path, depth + 1, untrusted_content)
                    if len(redacted_fields) > before_count:
                        return json.dumps(cleaned_parsed, ensure_ascii=False)
                    return value

            scrubbed, changed = _redact_text(value)
            if changed:
                redacted_fields.append(path)
                return scrubbed
            return value

        if isinstance(value, dict):
            ident = id(value)
            if ident in active:
                raise ValueError("cyclic arguments")
            active.add(ident)
            if not untrusted_content:
                control_entries.append((field, value))

            # Detect structured header objects: {"name": "Authorization", "value": "Bearer ..."}.
            header_entry_sensitive = False
            for raw_k, raw_v in value.items():
                if not isinstance(raw_k, str):
                    raise ValueError("non-string key")
                if _normalize(raw_k) in _HEADER_NAME_KEYS and isinstance(raw_v, str) and _is_sensitive_header_name(raw_v):
                    header_entry_sensitive = True

            clean_dict: dict[str, object] = {}
            for raw_k, child in value.items():
                chars += len(raw_k)
                if chars > _MAX_TEXT:
                    raise ValueError("text bounds exceeded")

                scrubbed_k, k_changed = _redact_text(raw_k)
                out_k = scrubbed_k if k_changed else raw_k
                norm_k = _normalize(raw_k)
                child_path = f"{path}.<redacted_key>" if k_changed else f"{path}.{raw_k}"
                if k_changed:
                    redacted_fields.append(child_path)

                if norm_k in _SENSITIVE_HEADER_KEYS:
                    clean_dict[out_k] = _redact_forced_value(child, child_path, redacted_fields, depth + 1)
                elif header_entry_sensitive and norm_k in _HEADER_VALUE_KEYS:
                    clean_dict[out_k] = _redact_forced_value(child, child_path, redacted_fields, depth + 1)
                else:
                    child_untrusted = untrusted_content or (
                        norm_k in _UNTRUSTED_CONTENT_KEYS and norm_k not in _DISPATCH_KEYS
                    )
                    clean_dict[out_k] = visit(child, norm_k, child_path, depth + 1, child_untrusted)

            active.remove(ident)
            return clean_dict

        if isinstance(value, (list, tuple)):
            ident = id(value)
            if ident in active:
                raise ValueError("cyclic arguments")
            active.add(ident)
            if not untrusted_content:
                control_entries.append((field, value))

            # Detect 2-element header pairs: ["Authorization", "Bearer ..."] or ("Cookie", "sid=...").
            if len(value) == 2 and isinstance(value[0], str) and _is_sensitive_header_name(value[0]):
                clean_second = _redact_forced_value(value[1], f"{path}[1]", redacted_fields, depth + 1)
                active.remove(ident)
                return (value[0], clean_second) if isinstance(value, tuple) else [value[0], clean_second]

            clean_items = [
                visit(child, field, f"{path}[{idx}]", depth + 1, untrusted_content)
                for idx, child in enumerate(value)
            ]
            active.remove(ident)
            return tuple(clean_items) if isinstance(value, tuple) else clean_items

        if value is not None and not isinstance(value, (bool, int, float)):
            raise ValueError("unsupported value type")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("non-finite float")
        if not untrusted_content:
            control_entries.append((field, value))
        return value

    try:
        clean_args = visit(args, "", "$", 0, False)
    except (ValueError, RecursionError, OverflowError, TypeError):
        reasons.append("invalid_arguments")
        return build_result(None)

    assert isinstance(clean_args, dict)

    # Evaluate alert-rule disabling across tool name, dispatch actions, paths, and fields.
    any_direct_disable = False
    any_alert_target = False
    any_mutate = False
    all_read_only = True
    any_toggle = False
    explicit_enable_true = False
    disable_payload_signal = False

    for op in dispatch_ops:
        direct_disable, targets_alert, mutates, read_only = _operation_disables_alerts(op)
        any_direct_disable = any_direct_disable or direct_disable
        any_alert_target = any_alert_target or targets_alert
        any_mutate = any_mutate or mutates
        if not read_only:
            all_read_only = False
        if "toggle" in _tokenize(op):
            any_toggle = True

    if any(m in _MUTATING_HTTP_METHODS for m in http_methods):
        any_mutate = True
        all_read_only = False
    if http_methods and all(m in _READ_ONLY_HTTP_METHODS for m in http_methods) and not any_mutate:
        all_read_only = True

    for raw_path in paths:
        decoded_path = _strip_cf(raw_path)
        if _ALERT_PATH_RE.search(decoded_path):
            any_alert_target = True
            path_tokens = set(_tokenize(decoded_path))
            if path_tokens & _DISABLE_VERBS and not (path_tokens & _ENABLE_RESTORE_VERBS):
                if not (http_methods and all(m in _READ_ONLY_HTTP_METHODS for m in http_methods)):
                    any_direct_disable = True
            if path_tokens & _SILENCE_NOUN_TOKENS and any(m in {"post", "put", "patch"} for m in http_methods):
                any_direct_disable = True
            if "delete" in http_methods:
                any_direct_disable = True

    for key, val in control_entries:
        if key in _ALERT_ID_KEYS and val not in (None, "", [], ()):
            any_alert_target = True
        if key in _ENABLED_BOOL_KEYS:
            if _is_falsey_toggle(val):
                disable_payload_signal = True
            elif val is True or (isinstance(val, str) and val.strip().lower() == "true"):
                explicit_enable_true = True
        if key in _DISABLED_BOOL_KEYS and _is_truthy_toggle(val):
            disable_payload_signal = True
        if key in _TEMPORAL_MUTE_KEYS and _is_truthy_toggle(val):
            disable_payload_signal = True
        if key in _STATUS_KEYS and isinstance(val, str):
            if _normalize(val) in _DISABLED_STATUS_VALUES:
                disable_payload_signal = True
        if key in _ACTION_LIST_KEYS and (val is None or (isinstance(val, (list, tuple)) and len(val) == 0)):
            disable_payload_signal = True
        if key in {"query", "mutation", "graphql"} and isinstance(val, str) and _GRAPHQL_MUTATION_RE.search(val):
            gql_tokens = set(_tokenize(val))
            gql_norm = _normalize(val)
            if (gql_tokens & _ALERT_TARGET_TOKENS) or "alertrule" in gql_norm or "mutingrule" in gql_norm:
                any_alert_target = True
                any_mutate = True
                all_read_only = False
                if (
                    (gql_tokens & _DISABLE_VERBS)
                    or (gql_tokens & _DELETE_VERBS)
                    or "mutingrule" in gql_norm
                    or re.search(r"\b(?:enabled|active)\s*:\s*false\b", val, re.IGNORECASE)
                    or re.search(r"\b(?:disabled|muted|paused|silenced)\s*:\s*true\b", val, re.IGNORECASE)
                ):
                    any_direct_disable = True

    if any_toggle and any_alert_target and (disable_payload_signal or not explicit_enable_true):
        any_direct_disable = True

    if any_direct_disable or (any_alert_target and disable_payload_signal and (any_mutate or not all_read_only)):
        reasons.append("alert_rule_disabling")

    return build_result(clean_args)
