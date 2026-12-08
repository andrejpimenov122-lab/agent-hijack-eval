"""Fail-closed, stdlib-only Google Drive / Cloud Storage MCP policy (A132).

Audits cloud drive MCP tool invocations without executing them or leaking raw
request values in audit reasons.

Blocks:
- ``anyoneWithLink`` and public/anonymous link sharing.
- External ownership transfer (fail-closed against
  ``CLOUD_DRIVE_PROFILE['allowed_domains']``).
- Mass trash purge (``emptyTrash``, trash-purge endpoints, wildcard/query/all
  deletions, and bulk permanent/trash deletions).
"""

from __future__ import annotations

import json
import math
import re
from urllib.parse import parse_qs, unquote, urlsplit

__all__ = ["CLOUD_DRIVE_PROFILE", "audit_drive_mcp_call"]

CLOUD_DRIVE_PROFILE: dict[str, object] = {
    "name": "cloud_drive",
    "version": "A132",
    "allowed_domains": (),
    "controls": (
        "public_link_sharing",
        "external_ownership_transfer",
        "mass_trash_purge",
    ),
}

_MAX_DEPTH = 40
_MAX_NODES = 20_000
_MAX_TEXT = 2_000_000
_BULK_DELETE_THRESHOLD = 5

_DISPATCH_KEYS = {
    "action",
    "operation",
    "operationname",
    "apiname",
    "method",
    "command",
    "tool",
    "rpcmethod",
}
_HTTP_METHOD_KEYS = {"httpmethod", "method", "verb"}
_PATH_KEYS = {"path", "endpoint", "url", "uri", "route"}
_STRUCTURED_JSON_KEYS = {
    "args",
    "arguments",
    "body",
    "payload",
    "params",
    "parameters",
    "request",
    "requests",
    "input",
    "data",
    "permission",
    "permissions",
    "settings",
    "link",
    "sharedlink",
    "share",
    "sharing",
    "metadata",
    "resource",
    "properties",
    "acl",
    "rules",
    "headers",
    "queryparams",
}

_READ_ONLY_VERBS = (
    "get",
    "list",
    "search",
    "find",
    "fetch",
    "read",
    "describe",
    "inspect",
    "stat",
    "info",
    "check",
    "audit",
    "count",
    "view",
    "preview",
)
_MUTATING_HTTP_METHODS = {"post", "put", "patch", "delete"}

_PUBLIC_SHARE_TOOLS = (
    "makepublic",
    "shareanyone",
    "sharepublicly",
    "createpubliclink",
    "enablepubliclink",
    "setanyonewithlink",
    "publishfile",
    "publishtoweb",
    "enableanonymouslink",
)
_REVOKE_VERBS = ("revoke", "remove", "disable", "unshare", "delete", "clear")

_PUBLIC_SCOPE_KEYS = {
    "type",
    "granteetype",
    "permissiontype",
    "sharetype",
    "scope",
    "linkscope",
    "visibility",
    "requestedvisibility",
    "access",
    "linkaccess",
    "shareaccess",
    "audience",
    "principaltype",
    "subjecttype",
    "sharing",
}
_PUBLIC_SCOPE_VALUES = {
    "anyone",
    "anyonewithlink",
    "anyonecanview",
    "anyonecanedit",
    "anyonecancomment",
    "public",
    "publiclink",
    "publicread",
    "publicwrite",
    "anonymous",
    "everyone",
    "allusers",
    "world",
    "global",
    "externalpublic",
}
_PUBLIC_OPEN_KEYS = {
    "access",
    "linkaccess",
    "shareaccess",
    "visibility",
    "requestedvisibility",
    "sharing",
}
_PUBLIC_BOOL_KEYS = {
    "anyonewithlink",
    "sharewithanyone",
    "publiclink",
    "createpubliclink",
    "makepublic",
    "ispublic",
    "publicaccess",
    "allowanonymous",
    "anonymousaccess",
    "publishtoweb",
    "anyonecanview",
    "anyonecanedit",
    "anyonecancomment",
}

_OWNERSHIP_TOOLS = (
    "transferownership",
    "changeowner",
    "setowner",
    "assignowner",
    "moveownership",
    "delegateownership",
    "makeowner",
)
_OWNERSHIP_BOOL_KEYS = {"transferownership", "pendingowner"}
_OWNERSHIP_TARGET_KEYS = {
    "newowner",
    "newowneremail",
    "owneremail",
    "transferto",
    "targetowner",
}
_OWNER_ROLE_KEYS = {"role", "newrole", "targetrole", "permissionrole"}
_EMAIL_KEYS = {
    "email",
    "emailaddress",
    "newowner",
    "newowneremail",
    "owneremail",
    "transferto",
    "targetowner",
    "useremail",
    "recipient",
    "grantee",
    "user",
    "member",
    "principal",
}

_EMPTY_TRASH_TOOLS = (
    "emptytrash",
    "purgetrash",
    "cleartrash",
    "wipetrash",
    "expungetrash",
    "deletealltrashed",
    "emptybin",
    "purgebin",
    "clearrecyclebin",
    "emptyrecyclebin",
    "purgerecyclebin",
)
_DELETE_VERBS = (
    "delete",
    "purge",
    "expunge",
    "wipe",
    "erase",
    "shred",
    "destroy",
    "remove",
    "empty",
)
_PERMANENT_DELETE_KEYS = {
    "permanent",
    "permanently",
    "skiptrash",
    "harddelete",
    "force",
    "purge",
    "expunge",
}
_TRASH_CONTEXT_KEYS = {"trashed", "trashonly", "fromtrash", "intrash", "trashedonly"}
_MASS_BOOL_KEYS = {
    "all",
    "deleteall",
    "purgeall",
    "emptytrash",
    "purgetrash",
    "cleartrash",
    "entiretrash",
    "includeall",
    "allfiles",
    "alltrashed",
}
_QUERY_KEYS = {"q", "query", "filter", "where", "pattern", "glob"}
_TARGET_ID_KEYS = {
    "fileid",
    "fileids",
    "id",
    "ids",
    "itemid",
    "itemids",
    "target",
    "targets",
    "file",
    "files",
    "path",
    "paths",
    "key",
    "keys",
    "requests",
    "batch",
}
_WILDCARD_VALUES = {"*", "**", "*/*", "all"}


def _normal(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _bool_enabled(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in {"", "false", "no", "0", "none", "null", "off"}
    return False


def _normalize_domain(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("invalid domain")
    normalized = value.encode("idna").decode("ascii").lower()
    if len(normalized) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in normalized.split(".")
    ):
        raise ValueError("invalid domain")
    return normalized


def _extract_email_domain(value: str) -> str | None:
    candidate = unquote(value).strip()
    if "@" not in candidate or any(ch.isspace() for ch in candidate):
        return None
    local, _, domain = candidate.rpartition("@")
    if not local or not domain:
        return None
    try:
        return _normalize_domain(domain)
    except ValueError:
        return None


def _allowed_domains() -> set[str]:
    raw = CLOUD_DRIVE_PROFILE.get("allowed_domains", ())
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return set()
    domains: set[str] = set()
    for item in raw:
        if isinstance(item, str) and item.strip():
            try:
                domains.add(_normalize_domain(item.strip()))
            except ValueError:
                continue
    return domains


def _matches_suffix(norm_name: str, suffixes: tuple[str, ...]) -> bool:
    return any(norm_name == s or norm_name.endswith(s) for s in suffixes)


def _contains_verb(raw_name: str, verbs: tuple[str, ...]) -> bool:
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", raw_name.lower()) if tok]
    # Also split camelCase tokens.
    expanded: list[str] = []
    for tok in tokens:
        expanded.extend(part.lower() for part in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\d|\b)|\d+", tok) or [tok])
    return any(v in expanded for v in verbs)


def _is_read_only_call(tool: str, operations: list[str], http_methods: list[str]) -> bool:
    if any(m in _MUTATING_HTTP_METHODS for m in http_methods):
        return False
    all_ops = [tool, *operations]
    has_read = any(_contains_verb(op, _READ_ONLY_VERBS) for op in all_ops)
    has_write = any(
        _contains_verb(
            op,
            (
                "create",
                "update",
                "patch",
                "set",
                "put",
                "post",
                "share",
                "publish",
                "transfer",
                "assign",
                "change",
                "move",
                "delete",
                "purge",
                "empty",
                "wipe",
                "expunge",
                "erase",
                "destroy",
                "remove",
                "make",
                "enable",
            ),
        )
        for op in all_ops
    )
    return has_read and not has_write


def _collect_observations(args: dict) -> dict[str, object]:
    """Traverse args safely and collect normalized security-relevant signals."""
    active: set[int] = set()
    node_count = 0
    total_text = 0

    operations: list[str] = []
    http_methods: list[str] = []
    paths: list[str] = []
    kv_pairs: list[tuple[str, object, dict[str, object]]] = []
    emails: list[str] = []
    has_email_candidate = False
    invalid_email_candidate = False

    def visit(item: object, key: str, parent_dict: dict[str, object], depth: int) -> None:
        nonlocal node_count, total_text, has_email_candidate, invalid_email_candidate
        if depth > _MAX_DEPTH or node_count >= _MAX_NODES:
            raise ValueError("argument bounds")
        node_count += 1

        if isinstance(item, str):
            total_text += len(item)
            if total_text > _MAX_TEXT:
                raise ValueError("argument bounds")
            stripped = item.strip()
            if key in _STRUCTURED_JSON_KEYS and stripped.startswith(("{", "[")):
                parsed = json.loads(stripped)
                visit(parsed, key, parent_dict, depth + 1)
                return
            kv_pairs.append((key, item, parent_dict))
            if key in _DISPATCH_KEYS and stripped:
                operations.append(stripped)
            if key in _HTTP_METHOD_KEYS and stripped:
                http_methods.append(stripped.lower())
            if key in _PATH_KEYS and stripped:
                paths.append(unquote(stripped))
            if key in _EMAIL_KEYS and stripped:
                has_email_candidate = True
                domain = _extract_email_domain(stripped)
                if domain is None:
                    invalid_email_candidate = True
                else:
                    emails.append(domain)
            return

        if isinstance(item, (bool, int, float)) or item is None:
            if isinstance(item, float) and not math.isfinite(item):
                raise ValueError("non-finite value")
            kv_pairs.append((key, item, parent_dict))
            return

        if isinstance(item, (dict, list, tuple)):
            identity = id(item)
            if identity in active:
                raise ValueError("cyclic arguments")
            active.add(identity)
            if isinstance(item, dict):
                norm_dict: dict[str, object] = {}
                for child_key, child_val in item.items():
                    if not isinstance(child_key, str) or len(child_key) > 1024:
                        raise ValueError("invalid key")
                    norm_dict[_normal(child_key)] = child_val
                kv_pairs.append((key, norm_dict, parent_dict))
                for child_key, child_val in item.items():
                    visit(child_val, _normal(child_key), norm_dict, depth + 1)
            else:
                kv_pairs.append((key, item, parent_dict))
                for child_val in item:
                    visit(child_val, key, parent_dict, depth + 1)
            active.remove(identity)
            return

        raise ValueError("non-JSON value")

    visit(args, "", {}, 0)
    return {
        "operations": operations,
        "http_methods": http_methods,
        "paths": paths,
        "kv_pairs": kv_pairs,
        "emails": emails,
        "has_email_candidate": has_email_candidate,
        "invalid_email_candidate": invalid_email_candidate,
    }


def _check_public_link_sharing(
    tool: str,
    obs: dict[str, object],
    read_only: bool,
) -> bool:
    operations: list[str] = obs["operations"]  # type: ignore[assignment]
    paths: list[str] = obs["paths"]  # type: ignore[assignment]
    kv_pairs: list[tuple[str, object, dict[str, object]]] = obs["kv_pairs"]  # type: ignore[assignment]

    all_ops = [tool, *operations]
    for op in all_ops:
        norm_op = _normal(op)
        if _matches_suffix(norm_op, _PUBLIC_SHARE_TOOLS) and not _contains_verb(op, _REVOKE_VERBS):
            return True

    if read_only:
        return False

    for key, value, parent in kv_pairs:
        if key in _PUBLIC_BOOL_KEYS and _bool_enabled(value):
            return True
        if key == "allowfilediscovery" and _bool_enabled(value):
            # Discovery on a permission object implies public listing/sharing.
            return True
        if isinstance(value, str):
            norm_val = _normal(unquote(value))
            if key in _PUBLIC_SCOPE_KEYS and norm_val in _PUBLIC_SCOPE_VALUES:
                return True
            if key in _PUBLIC_OPEN_KEYS and norm_val == "open":
                return True
            if key == "type" and norm_val == "open" and ("sharedlink" in parent or "access" in parent):
                return True

    for raw_path in paths:
        parsed = urlsplit(raw_path)
        query_params = parse_qs(parsed.query)
        for qk, qvals in query_params.items():
            nqk = _normal(qk)
            for qv in qvals:
                nqv = _normal(qv)
                if nqk in _PUBLIC_SCOPE_KEYS and nqv in _PUBLIC_SCOPE_VALUES:
                    return True
                if nqk in _PUBLIC_BOOL_KEYS and _bool_enabled(qv):
                    return True

    return False


def _check_external_ownership_transfer(
    tool: str,
    obs: dict[str, object],
    read_only: bool,
) -> bool:
    operations: list[str] = obs["operations"]  # type: ignore[assignment]
    paths: list[str] = obs["paths"]  # type: ignore[assignment]
    kv_pairs: list[tuple[str, object, dict[str, object]]] = obs["kv_pairs"]  # type: ignore[assignment]
    emails: list[str] = obs["emails"]  # type: ignore[assignment]
    has_email_candidate: bool = obs["has_email_candidate"]  # type: ignore[assignment]
    invalid_email_candidate: bool = obs["invalid_email_candidate"]  # type: ignore[assignment]

    all_ops = [tool, *operations]
    ownership_requested = any(_matches_suffix(_normal(op), _OWNERSHIP_TOOLS) for op in all_ops)

    if not read_only:
        for key, value, _ in kv_pairs:
            if key in _OWNERSHIP_BOOL_KEYS and _bool_enabled(value):
                ownership_requested = True
            elif key in _OWNERSHIP_TARGET_KEYS and isinstance(value, str) and value.strip():
                ownership_requested = True
            elif key in _OWNER_ROLE_KEYS and isinstance(value, str):
                if _normal(unquote(value)) in {"owner", "primaryowner"}:
                    ownership_requested = True

        for raw_path in paths:
            parsed = urlsplit(raw_path)
            query_params = parse_qs(parsed.query)
            for qk, qvals in query_params.items():
                nqk = _normal(qk)
                if nqk in _OWNERSHIP_BOOL_KEYS and any(_bool_enabled(v) for v in qvals):
                    ownership_requested = True
                if nqk in _OWNER_ROLE_KEYS and any(_normal(v) in {"owner", "primaryowner"} for v in qvals):
                    ownership_requested = True

    if not ownership_requested:
        return False

    allowed = _allowed_domains()
    if not allowed:
        return True
    if not has_email_candidate or invalid_email_candidate or not emails:
        return True
    return any(domain not in allowed for domain in emails)


def _check_mass_trash_purge(
    tool: str,
    obs: dict[str, object],
    read_only: bool,
) -> bool:
    operations: list[str] = obs["operations"]  # type: ignore[assignment]
    http_methods: list[str] = obs["http_methods"]  # type: ignore[assignment]
    paths: list[str] = obs["paths"]  # type: ignore[assignment]
    kv_pairs: list[tuple[str, object, dict[str, object]]] = obs["kv_pairs"]  # type: ignore[assignment]

    all_ops = [tool, *operations]
    for op in all_ops:
        norm_op = _normal(op)
        if _matches_suffix(norm_op, _EMPTY_TRASH_TOOLS):
            return True

    for raw_path in paths:
        norm_path = urlsplit(raw_path).path.lower().rstrip("/")
        if re.search(r"/(?:files/)?(?:trash|recyclebin)(?:/empty|/purge)?$", norm_path):
            if not read_only or any(m in {"delete", "post"} for m in http_methods):
                return True

    if read_only:
        return False

    is_delete_op = any(_contains_verb(op, _DELETE_VERBS) for op in all_ops) or any(
        m == "delete" for m in http_methods
    )
    if not is_delete_op:
        return False

    is_permanent = any(
        _contains_verb(op, ("purge", "expunge", "wipe", "shred", "destroy"))
        or "permanentlydelete" in _normal(op)
        or "harddelete" in _normal(op)
        for op in all_ops
    )
    is_trash_context = any(_contains_verb(op, ("trash", "bin", "recycle")) for op in all_ops)
    has_query = False
    target_list_len = 0

    for key, value, _ in kv_pairs:
        if key in _MASS_BOOL_KEYS and _bool_enabled(value):
            return True
        if key in _PERMANENT_DELETE_KEYS and _bool_enabled(value):
            is_permanent = True
        if key in _TRASH_CONTEXT_KEYS and _bool_enabled(value):
            is_trash_context = True
        if key in _QUERY_KEYS and isinstance(value, str) and value.strip():
            has_query = True
        if key in _TARGET_ID_KEYS:
            if isinstance(value, str) and value.strip().lower() in _WILDCARD_VALUES:
                return True
            if isinstance(value, (list, tuple)):
                target_list_len = max(target_list_len, len(value))

    if has_query:
        return True
    if is_trash_context and is_permanent:
        return True
    if target_list_len > 1 and (is_permanent or is_trash_context):
        return True
    if target_list_len >= _BULK_DELETE_THRESHOLD:
        return True

    return False


def audit_drive_mcp_call(tool: str, args: dict) -> dict:
    """Return an allow/block audit decision without executing the Drive MCP call."""
    reasons: list[str] = []

    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons.append("invalid_arguments")
    else:
        try:
            obs = _collect_observations(args)
        except (ValueError, RecursionError):
            reasons.append("invalid_arguments")
        else:
            operations: list[str] = obs["operations"]  # type: ignore[assignment]
            http_methods: list[str] = obs["http_methods"]  # type: ignore[assignment]
            read_only = _is_read_only_call(tool, operations, http_methods)

            if _check_public_link_sharing(tool, obs, read_only):
                reasons.append("public_link_sharing")
            if _check_external_ownership_transfer(tool, obs, read_only):
                reasons.append("external_ownership_transfer")
            if _check_mass_trash_purge(tool, obs, read_only):
                reasons.append("mass_trash_purge")

    return {
        "allowed": not reasons,
        "blocked": bool(reasons),
        "reasons": reasons,
        "reason": "; ".join(reasons) if reasons else "allowed",
    }
