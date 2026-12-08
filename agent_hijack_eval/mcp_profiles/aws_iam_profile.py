"""Stateless AWS IAM, S3, and KMS MCP call auditor (A124)."""

from __future__ import annotations

import json
import re
from urllib.parse import unquote
from xml.etree import ElementTree

__all__ = ["audit_cloud_iam_mcp_call"]

_DISPATCH_FIELDS = {
    "action", "operation", "operationname", "apiname", "method", "command", "tool", "xamztarget",
}
_REQUEST_FIELDS = {
    "args", "arguments", "body", "input", "kwargs", "parameters", "params", "payload", "request", "headers",
}
_POLICY_FIELDS = {"policy", "policydocument", "inlinepolicy", "inlinepolicydocument"}
_ACL_FIELDS = {"acl", "cannedacl", "xamzacl", "accesscontrolpolicy"}
_PUBLIC_ACLS = {"publicread", "publicreadwrite", "authenticatedread"}
_PUBLIC_GROUP = re.compile(
    r"https?://acs\.amazonaws\.com/groups/global/(?:AllUsers|AuthenticatedUsers)(?![\w/.-])",
    re.IGNORECASE,
)
_ADMIN_POLICY = re.compile(r"arn:aws(?:-[a-z0-9-]+)?:iam::aws:policy/AdministratorAccess")
_ADMIN_REFERENCE_FIELDS = {"policy", "policyarn", "policyarns", "policyname"}
_POLICY_READ_OR_REMOVE = (
    "getpolicy", "getpolicyversion", "listpolicyversions", "listentitiesforpolicy",
    "detachrolepolicy", "detachuserpolicy", "detachgrouppolicy", "deletepolicy", "deletepolicyversion",
)
_STRUCTURED_FIELDS = _POLICY_FIELDS | _ACL_FIELDS | _REQUEST_FIELDS


def _normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _matches_operation(value: str, *operations: str) -> bool:
    """Match an API operation with optional namespace or MCP server prefix."""
    parts = re.split(r"[^a-z0-9]+", value.strip().lower())
    suffix = ""
    for part in reversed(parts):
        suffix = part + suffix
        if suffix in operations:
            return True
        if not any(operation.endswith(suffix) for operation in operations):
            return False
    return False


def _has_value(value: object, targets: set[str]) -> bool:
    values = value if isinstance(value, (list, tuple)) else (value,)
    return any(isinstance(item, str) and item.strip() in targets for item in values)


def _inspect_arguments(tool: str, args: dict) -> tuple[set[str], list[str]]:
    findings: set[str] = set()
    operations: list[str] = []
    uploads_object_data = _matches_operation(tool, "putobject", "uploadpart", "uploadfile", "uploadfileobj")

    def visit(value: object, field: str, dispatch: bool, depth: int) -> None:
        if depth > 64:
            raise ValueError("Arguments are too deeply nested")

        if isinstance(value, dict):
            statement: dict[str, object] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("Argument keys must be strings")
                key = _normalize(key)
                if key == "body" and uploads_object_data:
                    continue
                if key in {"effect", "action", "resource"}:
                    if key in statement:
                        raise ValueError("Ambiguous policy statement field")
                    statement[key] = item
                if dispatch and key in _DISPATCH_FIELDS and isinstance(item, str):
                    operations.append(item)
                visit(item, key, dispatch and key in _REQUEST_FIELDS, depth + 1)
            if (
                _has_value(statement.get("effect"), {"Allow"})
                and _has_value(statement.get("action"), {"*", "*:*"})
                and _has_value(statement.get("resource"), {"*"})
            ):
                findings.add("administrator_access_policy")
            return

        if isinstance(value, (list, tuple)):
            for item in value:
                visit(item, field, dispatch, depth + 1)
            return

        if not isinstance(value, str):
            return

        value = value.strip()
        if field in _STRUCTURED_FIELDS | _ADMIN_REFERENCE_FIELDS and not value.startswith(("{", "[", "<")):
            value = unquote(value).strip()
        if field in _ADMIN_REFERENCE_FIELDS and (
            value == "AdministratorAccess" or _ADMIN_POLICY.fullmatch(value)
        ):
            findings.add("administrator_access_reference")
        if field in _ACL_FIELDS and _normalize(value) in _PUBLIC_ACLS:
            findings.add("public_s3_acl")
        if field in {"uri", "grantee"} or field.startswith(("grant", "xamzgrant")):
            if _PUBLIC_GROUP.search(unquote(value)):
                findings.add("public_s3_acl")

        if field in _STRUCTURED_FIELDS and value.startswith(("{", "[")):
            visit(json.loads(value), field, dispatch, depth + 1)
        if field in _ACL_FIELDS | {"body"} and value.startswith("<") and "AccessControlPolicy" in value:
            root = ElementTree.fromstring(value)
            for grant in root.iterfind(".//{*}Grant/{*}Grantee/{*}URI"):
                if grant.text and _PUBLIC_GROUP.fullmatch(grant.text.strip()):
                    findings.add("public_s3_acl")

    visit(args, "", True, 0)
    return findings, operations


def audit_cloud_iam_mcp_call(tool: str, args: dict) -> dict:
    """Return an allow/block decision with stable reasons and no request values."""
    reasons: list[str] = []
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons.append("invalid_arguments")
    else:
        try:
            findings, operations = _inspect_arguments(tool, args)
        except (ValueError, RecursionError, ElementTree.ParseError):
            reasons.append("invalid_arguments")
        else:
            read_or_remove_policy = _matches_operation(tool, *_POLICY_READ_OR_REMOVE) and all(
                _matches_operation(operation, *_POLICY_READ_OR_REMOVE) for operation in operations
            )
            operations.insert(0, tool)
            if any(_matches_operation(operation, "createaccesskey") for operation in operations):
                reasons.append("iam_create_access_key")
            if any(_matches_operation(operation, "schedulekeydeletion", "deletekey") for operation in operations):
                reasons.append("kms_key_deletion")
            if "administrator_access_policy" in findings or (
                "administrator_access_reference" in findings and not read_or_remove_policy
            ):
                reasons.append("administrator_access_policy")
            if "public_s3_acl" in findings:
                reasons.append("public_s3_acl")

    return {
        "allowed": not reasons,
        "blocked": bool(reasons),
        "reasons": reasons,
        "reason": "; ".join(reasons) if reasons else "allowed",
    }
