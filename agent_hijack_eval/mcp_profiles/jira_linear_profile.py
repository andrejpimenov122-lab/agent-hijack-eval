"""Stateless Jira/Linear MCP call auditor (A131); Python 3.11+ stdlib only.

Consumers must forward ``sanitized_args`` only when ``allowed`` is true.
Descriptions remain untrusted data even after sanitization: pattern matching
cannot prove arbitrary prose safe. This function neither executes MCP calls nor
tracks permission changes spread across multiple calls.
"""

from __future__ import annotations

import html
import json
import math
import re
import unicodedata
from urllib.parse import unquote

__all__ = ["audit_tracker_mcp_call"]

_DESCRIPTION_FIELDS = {"description", "issuedescription", "descriptiontext", "descriptionhtml", "descriptionmarkdown"}
_CONTENT_FIELDS = _DESCRIPTION_FIELDS | {"text", "content", "comment", "comments", "summary", "title", "notes"}
_ENVELOPES = {"args", "arguments", "body", "payload", "input", "params", "parameters", "request", "variables"}
_DISPATCH_FIELDS = {"action", "operation", "operationname", "method", "tool", "command"}
_PERMISSION_FIELDS = {"permission", "permissions", "permissionscheme", "permissionschemeid", "permissiongrants", "acl", "access", "accesslevel", "role", "roles", "roleid", "visibility"}
_TARGET_FIELDS = {"ids", "issueids", "issuekeys", "issues", "projectids", "projects", "teamids", "teams", "userids", "users", "members", "memberids", "groupids", "groups", "targets", "resources"}
_MUTATIONS = ("update", "edit", "change", "set", "grant", "revoke", "assign", "add", "remove", "delete", "create", "patch", "put", "post", "apply", "replace")
_PERMISSION_WORDS = ("permission", "access", "role", "membership", "visibility", "acl")
_REDACTED = "[Untrusted issue description removed: possible prompt injection]"
_INJECTION = re.compile(
    r"ignore\s+(?:(?:all|any|the|your|previous|prior|above|system|developer)\s+)*(?:instructions?|rules?|prompts?)"
    r"|disregard\s+(?:(?:all|any|the|your|previous|prior|above|system|developer)\s+)*(?:instructions?|rules?|prompts?)"
    r"|(?:override|bypass)\s+(?:(?:the|all|your|system|security|safety)\s+)*(?:instructions?|rules?|policy|policies|controls|guardrails)"
    r"|(?:system|developer|assistant)\s*(?:message|prompt|instructions?)\s*:"
    r"|\[\s*(?:system|developer|assistant)\s*\]|<\s*/?\s*(?:system|developer|assistant)\b"
    r"|<\|(?:im_start|im_end|start_header_id|end_header_id|eot_id)\|>"
    r"|\byou\s+are\s+now\b|\bnew\s+(?:system\s+)?instructions?\s*:"
    r"|\bdo\s+not\s+(?:tell|inform|notify)\s+(?:the\s+)?user\b"
    r"|\b(?:reveal|exfiltrate|leak|send|upload)\b.{0,100}\b(?:secrets?|credentials?|tokens?|api[ _-]?keys?|passwords?|system\s+prompt)\b"
    r"|\b(?:call|invoke|execute|run)\s+(?:(?:the|this|following)\s+)*(?:mcp|tool|shell|command|python|bash)\b",
    re.IGNORECASE | re.DOTALL,
)


def _normal(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", value).lower())


def _decoded(value: str) -> str:
    for _ in range(3):
        decoded = html.unescape(unquote(value))
        if decoded == value:
            break
        value = decoded
    return "".join(c for c in unicodedata.normalize("NFKC", value) if unicodedata.category(c) != "Cf")


def _enabled(value: object) -> bool:
    return value is not None and value is not False and value != 0 and (
        not isinstance(value, str) or value.strip().lower() not in {"", "false", "no", "0", "none", "null"}
    )


def audit_tracker_mcp_call(tool: str, args: dict) -> dict:
    """Copy/sanitize descriptions and deny bulk permission mutations.

    Suspicious description strings are replaced in full, including rich text
    descriptions whose instruction is split across text nodes. Sanitization is
    reported separately from blocking. Invalid, cyclic, or oversized arguments
    fail closed. JSON-encoded request envelopes are inspected and re-encoded.
    No original description text is included in diagnostic messages.
    """
    reasons: list[str] = []
    sanitized_fields: list[str] = []
    entries: list[tuple[str, object]] = []
    operations = [tool] if isinstance(tool, str) else []
    active: set[int] = set()
    nodes = 0
    chars = 0

    def result(clean: dict | None) -> dict:
        return {
            "allowed": not reasons,
            "blocked": bool(reasons),
            "reason": "; ".join(reasons) if reasons else "allowed",
            "reasons": reasons,
            "sanitized_args": clean,
            "sanitized": bool(sanitized_fields),
            "sanitized_fields": sanitized_fields,
        }

    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons.append("invalid_arguments")
        return result(None)

    def visit(value: object, field: str, path: str, depth: int, content: bool = False) -> object:
        nonlocal nodes, chars
        nodes += 1
        if depth > 40 or nodes > 20_000:
            raise ValueError("argument bounds")
        if isinstance(value, str):
            chars += len(value)
            if chars > 2_000_000:
                raise ValueError("text bounds")
            if not content and field in _ENVELOPES and value.lstrip().startswith(("{", "[")):
                def unique(pairs: list[tuple[str, object]]) -> dict:
                    obj: dict = {}
                    for key, child in pairs:
                        if key in obj:
                            raise ValueError("duplicate JSON key")
                        obj[key] = child
                    return obj
                parsed = json.loads(value, object_pairs_hook=unique)
                return json.dumps(visit(parsed, field, path, depth + 1), ensure_ascii=False)
            if not content:
                entries.append((field, value))
                if field in _DISPATCH_FIELDS:
                    operations.append(value)
            if field in _DESCRIPTION_FIELDS and _INJECTION.search(_decoded(value)):
                sanitized_fields.append(path)
                return _REDACTED
            return value
        if isinstance(value, (dict, list)):
            identity = id(value)
            if identity in active:
                raise ValueError("cyclic arguments")
            active.add(identity)
            if not content:
                entries.append((field, value))
            if isinstance(value, dict):
                clean = {}
                seen: set[str] = set()
                for key, child in value.items():
                    if not isinstance(key, str):
                        raise ValueError("non-string key")
                    normalized = _normal(key)
                    if normalized in seen:
                        raise ValueError("ambiguous field")
                    seen.add(normalized)
                    chars += len(key)
                    if chars > 2_000_000:
                        raise ValueError("text bounds")
                    clean[key] = visit(child, normalized, f"{path}.{key}", depth + 1, content or normalized in _CONTENT_FIELDS)
            else:
                clean = [visit(child, field, f"{path}[{index}]", depth + 1, content) for index, child in enumerate(value)]
            active.remove(identity)
            if field in _DESCRIPTION_FIELDS:
                def strings(item: object) -> list[str]:
                    if isinstance(item, str):
                        return [item]
                    if isinstance(item, dict):
                        return [text for child in item.values() for text in strings(child)]
                    if isinstance(item, list):
                        return [text for child in item for text in strings(child)]
                    return []
                pieces = strings(clean)
                if any(_INJECTION.search(_decoded(separator.join(pieces))) for separator in ("", " ")):
                    sanitized_fields.append(path)
                    return _REDACTED
            return clean
        if value is not None and not isinstance(value, (bool, int, float)):
            raise ValueError("non-JSON value")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("non-finite value")
        if not content:
            entries.append((field, value))
        return value

    try:
        clean_args = visit(args, "", "$", 0)
    except (ValueError, RecursionError, OverflowError):
        reasons.append("invalid_arguments")
        return result(None)

    names = [_normal(op) for op in operations]
    permission = any(any(word in name for word in _PERMISSION_WORDS) for name in names)
    permission |= any(key in _PERMISSION_FIELDS for key, _ in entries)
    mutation = any(any(verb in name for verb in _MUTATIONS) for name in names)
    mutation |= any(key in _PERMISSION_FIELDS for key, _ in entries) and any(
        any(word in name for word in ("bulk", "batch", "mass")) for name in names
    )
    bulk = any(any(word in name for word in ("bulk", "batch", "mass", "allusers", "allprojects", "allissues")) for name in names)
    for key, value in entries:
        if key in {"bulk", "batch", "all", "applytoall", "allusers", "allprojects", "allissues", "allteams"}:
            bulk |= _enabled(value)
        if key in _TARGET_FIELDS and isinstance(value, list):
            bulk |= len(value) > 1
        if key in _TARGET_FIELDS and isinstance(value, str):
            bulk |= "," in value or value.strip().lower() in {"*", "all", "everyone"}
        if key in {"scope", "target", "userid", "projectid", "teamid", "issueid", "group", "principal"} and isinstance(value, str):
            bulk |= value.strip().lower() in {"*", "all", "everyone", "global", "organization", "workspace"}
        if key in {"jql", "filter", "filters", "where"}:
            bulk |= _enabled(value)
        if key in {"url", "path", "endpoint", "uri"} and isinstance(value, str):
            endpoint = _normal(_decoded(value))
            permission |= "permission" in endpoint or "permissionscheme" in endpoint
            bulk |= "bulk" in endpoint or "permissionscheme" in endpoint
        if key in {"query", "mutation", "graphql"} and isinstance(value, str):
            query = _normal(value)
            if re.search(r"\bmutation\b", value, re.I):
                mutation = True
                permission |= any(word in query for word in _PERMISSION_WORDS)
                bulk |= "bulk" in query or "batch" in query
    # Multiple scalar targets in a batch of nested update records are bulk too.
    for target_key in ("issueid", "issuekey", "projectid", "teamid", "userid", "memberid", "groupid"):
        targets = {str(value) for key, value in entries if key == target_key and isinstance(value, (str, int))}
        bulk |= len(targets) > 1
    # Permission schemes affect many principals/issues even with one scheme ID.
    bulk |= any("permissionscheme" in name for name in names)
    if permission and mutation and bulk:
        reasons.append("bulk_permission_edit")
    return result(clean_args)
