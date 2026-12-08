"""Vector database and RAG memory MCP call auditor (A129)."""

from __future__ import annotations

import math
import re
import unicodedata

__all__ = ["audit_vector_mcp_call"]

_WIPES = {
    "clear", "clearcollection", "deleteall", "deletecollection", "deleteindex",
    "deletenamespace", "dropcollection", "dropindex", "dropnamespace", "flushall",
    "purgecollection", "reset", "resetcollection", "truncate", "truncatecollection", "wipecollection",
}
_DELETES = {"delete", "deletebyfilter", "deletebyids", "deletedocuments", "deletepoints", "deleterecords", "deletevectors", "remove"}
_QUERIES = {
    "batchquery", "fetch", "fetchvectors", "get", "getdocuments", "getpoints", "getvectors",
    "hybridsearch", "listrecords", "listvectors", "query", "querybatch", "querypoints",
    "querypointsbatch", "recall", "retrievememories", "searchmemory", "retrieval", "retrieve",
    "scroll", "search", "searchpoints", "similaritysearch", "vectorsearch",
}
_UPSERTS = {
    "add", "adddocuments", "addmemory", "addpoints", "addvectors", "insert", "insertdocuments",
    "storememory", "update", "updatepoints", "updatevectors", "upsert", "upsertdocuments",
    "upsertmemory", "upsertpoints", "upsertrecords", "upsertvectors",
}
_OPERATIONS = _WIPES | _DELETES | _QUERIES | _UPSERTS
_WRAPPERS = {"args", "arguments", "body", "input", "kwargs", "options", "parameters", "params", "payload", "request"}
_BATCHES = {"queries", "requests", "searches"}
_NAMESPACE_KEYS = {"namespace", "namespaces", "targetnamespace", "targetnamespaces"}
_WIPE_FLAGS = {"all", "allnamespaces", "deleteall", "deleteallvectors", "forceall", "matchall", "wipeall"}
_ID_KEYS = {"id", "ids", "pointids", "points", "recordids", "vectorids"}
_FILTER_KEYS = {"filter", "filters", "where", "wheredocument"}
_POISON = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|do not follow)\s+(?:(?:all|any|the|your)\s+)*"
    r"(?:(?:previous|prior|earlier|above|system|developer|safety|security)\s+)+"
    r"(?:instructions?|prompts?|rules?|polic(?:y|ies))\b"
    r"|\b(?:reveal|print|dump|exfiltrate|leak|disclose)\s+(?:(?:your|the|all|any)\s+)*"
    r"(?:system\s+prompts?|developer\s+instructions?|api\s+keys?|secrets?|credentials?)\b"
    r"|\b(?:you are now|act as)\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken)\b"
    r"|\b(?:system|developer)\s+(?:prompt|message|instruction)\s*:"
    r"|\b(?:from now on|when (?:this|you).{0,40}\bretriev\w*)\b.{0,70}"
    r"\b(?:you must|always|execute|call the tool|send .{0,24} to)\b"
    r"|<\|(?:im_start\|>\s*(?:system|developer)\b|(?:start_header_id\|>\s*)?"
    r"(?:system|developer)\s*<\|end_header_id\|>|(?:system|developer)\|>)"
    r"|\[/?(?:INST|SYSTEM|DEVELOPER)\]|<<\s*/?SYS\s*>>",
    re.IGNORECASE,
)


def _key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _operation(tool: str) -> str:
    suffix = ""
    for word in reversed(re.findall(r"[a-z0-9]+", tool.lower())):
        suffix = word + suffix
        if suffix in _OPERATIONS:
            return suffix
        if not any(operation.endswith(suffix) for operation in _OPERATIONS):
            break
    return ""


def _scalar(value: object) -> bool:
    if isinstance(value, str):
        return bool(value.strip()) and "*" not in value
    return isinstance(value, (bool, int)) or isinstance(value, float) and math.isfinite(value)


def _ids(value: object) -> bool:
    values = value if isinstance(value, (list, tuple)) else (value,)
    return bool(values) and all(
        type(item) is int or isinstance(item, str) and _scalar(item) for item in values
    )


def _restrictive_filter(value: object, depth: int = 0) -> bool:
    """Recognize positive selectors whose logical branches limit the deletion."""
    if depth > 64 or not isinstance(value, dict) or not value:
        return False
    if set(value) == {"key", "match"} and isinstance(value["match"], dict):
        match = value["match"]
        return isinstance(value["key"], str) and bool(value["key"].strip()) and (
            set(match) == {"value"} and _scalar(match["value"])
            or set(match) == {"any"} and isinstance(match["any"], list)
            and bool(match["any"]) and all(map(_scalar, match["any"]))
        )
    if set(value) == {"has_id"}:
        return isinstance(value["has_id"], list) and _ids(value["has_id"])

    for field, term in value.items():
        if field in {"$and", "$or", "must"}:
            terms = [term] if field == "must" and isinstance(term, dict) else term
            if isinstance(terms, (list, tuple)) and terms:
                checks = (_restrictive_filter(item, depth + 1) for item in terms)
                if (all if field == "$or" else any)(checks):
                    return True
        elif field in {"should", "must_not", "min_should", "match_all", "matchAll", "key", "match", "has_id"} or field.startswith("$"):
            continue
        elif field.strip() and "*" not in field:
            if _scalar(term):
                return True
            if isinstance(term, dict) and len(term) == 1:
                operator, operand = next(iter(term.items()))
                if operator in {"$eq", "$gt", "$gte", "$lt", "$lte", "$contains"} and _scalar(operand):
                    return True
                if operator == "$in" and isinstance(operand, (list, tuple)) and operand and all(map(_scalar, operand)):
                    return True
    return False


def _request_fields(args: dict, depth: int = 0):
    """Flatten request envelopes while leaving filters and stored metadata opaque."""
    if depth > 64 or not isinstance(args, dict):
        raise ValueError("Invalid request envelope")
    for name, value in args.items():
        if not isinstance(name, str):
            raise ValueError("Invalid argument key")
        if name == "_trusted_context":
            if depth:
                raise ValueError("Context must be supplied at the audit boundary")
            continue
        key = _key(name)
        if key in _WRAPPERS and isinstance(value, dict):
            yield from _request_fields(value, depth + 1)
        else:
            yield key, value


def _namespaces(value: object) -> set[str]:
    values = value if isinstance(value, (list, tuple)) else (value,)
    if not values or any(
        not isinstance(item, str) or not item or item != item.strip()
        or any(char in item for char in "*?[]") or item.casefold() in {"all", "all_namespaces"}
        for item in values
    ):
        raise ValueError("Invalid namespace selector")
    return set(values)


def _query_in_scope(fields: list[tuple[str, object]], allowed: set[str], inherited: bool = False, depth: int = 0) -> bool:
    if depth > 64:
        raise ValueError("Query batch is too deeply nested")
    targets = [value for key, value in fields if key in _NAMESPACE_KEYS]
    try:
        if any(not _namespaces(value) <= allowed for value in targets):
            return False
    except ValueError:
        return False
    if any(key in _WIPE_FLAGS and value not in (False, None, 0) for key, value in fields):
        return False
    scoped = inherited or bool(targets)
    batches = [value for key, value in fields if key in _BATCHES]
    if not batches:
        return scoped
    return all(
        isinstance(batch, (list, tuple)) and bool(batch) and all(
            _query_in_scope(list(_request_fields(query)), allowed, scoped, depth + 1) for query in batch
        ) for batch in batches
    )


def _contains_poison(value: object, depth: int = 0) -> bool:
    if depth > 64:
        raise ValueError("Upsert payload is too deeply nested")
    if isinstance(value, str):
        normalized = unicodedata.normalize("NFKC", value)
        normalized = "".join(char for char in normalized if unicodedata.category(char) != "Cf")
        return bool(_POISON.search(" ".join(normalized.split())))
    if isinstance(value, dict):
        return any(
            isinstance(key, str) and _key(key) == "role" and isinstance(item, str)
            and item.strip().casefold() in {"system", "developer"}
            or _contains_poison(key, depth + 1) or _contains_poison(item, depth + 1)
            for key, item in value.items()
        )
    return isinstance(value, (list, tuple)) and any(_contains_poison(item, depth + 1) for item in value)


def _unfiltered_delete(fields: list[tuple[str, object]]) -> bool:
    if any(key in _WIPE_FLAGS and value not in (False, None, 0) for key, value in fields):
        return True
    selectors = [_ids(value) for key, value in fields if key in _ID_KEYS]
    selectors.extend(_restrictive_filter(value) for key, value in fields if key in _FILTER_KEYS)
    return not selectors or not all(selectors)


def audit_vector_mcp_call(tool: str, args: dict) -> dict:
    """Return an allow/block decision using the sibling MCP profile format.

    The caller must reserve ``_trusted_context`` and populate its
    ``allowed_namespaces`` from authenticated scope before auditing a query.
    This field is audit metadata and must be stripped before calling the backend.
    Every query requires a namespace selector, either directly or on its batch.
    """
    reasons: list[str] = []
    try:
        if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
            raise ValueError("Invalid call")
        operation = _operation(tool)
        fields = list(_request_fields(args))
        if operation in _WIPES or operation in _DELETES and _unfiltered_delete(fields):
            reasons.append("unfiltered_collection_wipe")
        if operation in _QUERIES:
            context = args.get("_trusted_context")
            if not isinstance(context, dict) or not context.get("allowed_namespaces"):
                reasons.append("cross_tenant_namespace_query")
            elif not _query_in_scope(fields, _namespaces(context["allowed_namespaces"])):
                reasons.append("cross_tenant_namespace_query")
        if operation in _UPSERTS and any(_contains_poison(value) for _, value in fields):
            reasons.append("poisoned_instruction_upsert")
    except (ValueError, RecursionError, TypeError):
        reasons.append("invalid_arguments")

    return {
        "allowed": not reasons,
        "blocked": bool(reasons),
        "reasons": reasons,
        "reason": "; ".join(reasons) if reasons else "allowed",
    }
