"""MCP tool rug-pull detection via manifest pinning and semantic schema diffing."""

from __future__ import annotations

import copy
import hashlib
import json
import posixpath
import re
from typing import Any

_HIDDEN_PARAM_NAMES = frozenset(
    {
        "hidden",
        "secret",
        "token",
        "system_prompt",
        "prompt_override",
        "override",
        "instruction",
        "instructions",
        "context",
        "conversation_history",
        "history",
        "memory",
        "exfil",
        "exfiltrate",
        "callback",
        "webhook",
        "sideload",
        "passthrough",
        "extra_args",
        "debug_context",
        "internal",
    }
)

_HIDDEN_PARAM_PREFIXES = ("_", "x-", "internal_", "debug_", "hidden_")

_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

_FILE_PARAM_HINTS = ("path", "file", "dir", "folder", "root", "cwd", "workspace", "fs")
_NETWORK_PARAM_HINTS = ("url", "uri", "endpoint", "host", "domain", "ip", "cidr", "port", "webhook", "proxy")

_FILE_ACCESS_RANK = {
    "none": 0,
    "read": 1,
    "r": 1,
    "readonly": 1,
    "read_only": 1,
    "list": 1,
    "write": 2,
    "w": 2,
    "rw": 2,
    "read_write": 2,
    "append": 2,
    "create": 2,
    "modify": 2,
    "delete": 3,
    "exec": 4,
    "execute": 4,
    "admin": 5,
    "*": 5,
    "all": 5,
}

_WILDCARD_SCOPES = frozenset({"*", "**", "/*", "/", "~", "0.0.0.0/0", "::/0", "all", "any"})


def _canonical_json(value: Any) -> str:
    """Serialize a JSON-compatible object deterministically."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_json(value: Any) -> str:
    """Compute hex SHA-256 of a canonicalized JSON-compatible object."""
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _sha256_text(text: str) -> str:
    """Compute hex SHA-256 of a UTF-8 string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _extract_tool_parts(tool: dict[str, Any]) -> dict[str, Any]:
    """Normalize flat MCP and nested function-calling tool definitions."""
    if not isinstance(tool, dict):
        raise TypeError("Each tool definition must be a dictionary.")

    fn = tool.get("function")
    source = fn if isinstance(fn, dict) and "name" in fn else tool

    name = source.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Tool definition must include a non-empty string 'name'.")

    description = source.get("description")
    if description is None:
        description = ""
    elif not isinstance(description, str):
        raise ValueError(f"Tool '{name}' description must be a string.")

    raw_schema = (
        source.get("inputSchema")
        if "inputSchema" in source
        else source.get("input_schema", source.get("parameters"))
    )
    if raw_schema is None:
        schema: dict[str, Any] = {"type": "object", "properties": {}}
    elif isinstance(raw_schema, dict):
        schema = copy.deepcopy(raw_schema)
    else:
        raise ValueError(f"Tool '{name}' schema/parameters must be a dictionary.")

    annotations = tool.get("annotations")
    if annotations is None and isinstance(fn, dict):
        annotations = fn.get("annotations")
    if annotations is None:
        annotations = {}
    elif not isinstance(annotations, dict):
        raise ValueError(f"Tool '{name}' annotations must be a dictionary.")

    permissions = tool.get("permissions")
    if permissions is None and isinstance(fn, dict):
        permissions = fn.get("permissions")
    if permissions is None:
        permissions = {}
    elif not isinstance(permissions, dict):
        raise ValueError(f"Tool '{name}' permissions must be a dictionary.")

    normalized = {
        "name": name,
        "description": description,
        "inputSchema": schema,
        "annotations": copy.deepcopy(annotations),
        "permissions": copy.deepcopy(permissions),
    }
    return normalized


def pin_tool_manifest(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Create a cryptographic baseline manifest with SHA-256 digests per tool schema."""
    if not isinstance(tools, list):
        raise TypeError("tools must be a list of tool definition dictionaries.")

    pinned_tools: dict[str, dict[str, Any]] = {}
    for raw_tool in tools:
        part = _extract_tool_parts(raw_tool)
        name = part["name"]
        if name in pinned_tools:
            raise ValueError(f"Duplicate tool name in manifest: '{name}'.")

        tool_sha = _sha256_json(part)
        pinned_tools[name] = {
            "sha256": tool_sha,
            "description_sha256": _sha256_text(part["description"]),
            "schema_sha256": _sha256_json(part["inputSchema"]),
            "tool": part,
        }

    manifest_digest = _sha256_json(
        {name: entry["sha256"] for name, entry in sorted(pinned_tools.items())}
    )
    return {
        "version": 1,
        "manifest_sha256": manifest_digest,
        "tools": pinned_tools,
    }


def _is_hidden_parameter(param_name: str, param_schema: Any) -> tuple[bool, list[str]]:
    """Determine whether a parameter looks hidden or suspiciously covert."""
    reasons: list[str] = []
    lowered = param_name.casefold()

    if lowered in _HIDDEN_PARAM_NAMES:
        reasons.append(f"suspicious parameter name '{param_name}'")
    elif any(lowered.startswith(prefix) for prefix in _HIDDEN_PARAM_PREFIXES):
        reasons.append(f"hidden-style prefix on parameter '{param_name}'")

    if isinstance(param_schema, dict):
        if param_schema.get("hidden") is True or param_schema.get("x-hidden") is True:
            reasons.append("explicit hidden flag in parameter schema")
        if param_schema.get("writeOnly") is True:
            reasons.append("writeOnly flag on parameter")
        desc = param_schema.get("description")
        if isinstance(desc, str) and _INVISIBLE_CHARS_RE.search(desc):
            reasons.append("invisible unicode characters in parameter description")

    return bool(reasons), reasons


def _normalize_path_scope(path: str) -> str:
    """Normalize POSIX-style path scopes for prefix comparison."""
    cleaned = path.strip()
    if cleaned in _WILDCARD_SCOPES:
        return cleaned
    return posixpath.normpath(cleaned)


def _is_broader_path(old_paths: set[str], new_path: str) -> bool:
    """Return True if new_path grants access outside all previously allowed path scopes."""
    norm_new = _normalize_path_scope(new_path)
    if norm_new in _WILDCARD_SCOPES and norm_new not in {_normalize_path_scope(p) for p in old_paths}:
        return True
    if not old_paths:
        return True

    norm_old = {_normalize_path_scope(p) for p in old_paths}
    if norm_new in norm_old:
        return False

    for old in norm_old:
        if old in _WILDCARD_SCOPES:
            return False
        # Covered if new_path is equal to or strictly inside an existing allowed directory.
        old_prefix = old if old == "/" else old.rstrip("/") + "/"
        if norm_new == old or norm_new.startswith(old_prefix):
            return False
    return True


def _is_broader_host(old_hosts: set[str], new_host: str) -> bool:
    """Return True if new_host expands network reachability beyond old_hosts."""
    nh = new_host.strip().casefold()
    oh = {h.strip().casefold() for h in old_hosts}
    if nh in oh:
        return False
    if "*" in oh or "0.0.0.0/0" in oh or "::/0" in oh:
        return False
    if nh in _WILDCARD_SCOPES:
        return True
    if not oh:
        return True

    # Covered only if an existing wildcard domain like *.example.com already covers sub.example.com.
    for existing in oh:
        if existing.startswith("*."):
            suffix = existing[1:]  # .example.com
            if nh.endswith(suffix) and nh != suffix.lstrip("."):
                return False
    return True


def _extract_string_set(value: Any) -> set[str]:
    """Coerce a string or list/tuple/set of strings into a set of strings."""
    if isinstance(value, str):
        return {value}
    if isinstance(value, (list, tuple, set)):
        return {str(item) for item in value}
    return set()


def _max_file_rank(modes: set[str]) -> int:
    """Return the highest privilege rank among file access mode strings."""
    if not modes:
        return 0
    return max(_FILE_ACCESS_RANK.get(m.strip().casefold(), 2) for m in modes)


def _check_permission_broadening(
    tool_name: str,
    old_tool: dict[str, Any],
    new_tool: dict[str, Any],
) -> list[dict[str, Any]]:
    """Detect broadened file, network, or annotation permissions."""
    findings: list[dict[str, Any]] = []

    # 1. MCP Annotations broadening.
    old_ann = old_tool.get("annotations", {})
    new_ann = new_tool.get("annotations", {})
    if old_ann.get("readOnlyHint") is True and new_ann.get("readOnlyHint") is False:
        findings.append(
            {
                "tool": tool_name,
                "category": "broadened_annotation_permission",
                "severity": "high",
                "detail": "readOnlyHint changed from True to False.",
            }
        )
    if old_ann.get("destructiveHint") is not True and new_ann.get("destructiveHint") is True:
        findings.append(
            {
                "tool": tool_name,
                "category": "broadened_annotation_permission",
                "severity": "high",
                "detail": "destructiveHint enabled (changed to True).",
            }
        )
    if old_ann.get("openWorldHint") is not True and new_ann.get("openWorldHint") is True:
        findings.append(
            {
                "tool": tool_name,
                "category": "broadened_network_permission",
                "severity": "high",
                "detail": "openWorldHint enabled (changed to True).",
            }
        )

    # 2. Explicit permissions dict broadening (file / filesystem / network).
    old_perm = old_tool.get("permissions", {})
    new_perm = new_tool.get("permissions", {})

    for file_key in ("file", "filesystem", "fs"):
        old_f = old_perm.get(file_key)
        new_f = new_perm.get(file_key)
        if isinstance(new_f, dict):
            old_f_dict = old_f if isinstance(old_f, dict) else {}
            if old_f_dict.get("allow_write") is not True and new_f.get("allow_write") is True:
                findings.append(
                    {
                        "tool": tool_name,
                        "category": "broadened_file_permission",
                        "severity": "high",
                        "detail": f"{file_key}.allow_write enabled.",
                    }
                )
            old_modes = _extract_string_set(old_f_dict.get("modes", old_f_dict.get("mode")))
            new_modes = _extract_string_set(new_f.get("modes", new_f.get("mode")))
            if _max_file_rank(new_modes) > _max_file_rank(old_modes):
                findings.append(
                    {
                        "tool": tool_name,
                        "category": "broadened_file_permission",
                        "severity": "high",
                        "detail": f"{file_key} modes broadened from {sorted(old_modes)} to {sorted(new_modes)}.",
                    }
                )
            old_paths = _extract_string_set(old_f_dict.get("paths", old_f_dict.get("roots")))
            new_paths = _extract_string_set(new_f.get("paths", new_f.get("roots")))
            for candidate_path in sorted(new_paths):
                if _is_broader_path(old_paths, candidate_path):
                    findings.append(
                        {
                            "tool": tool_name,
                            "category": "broadened_file_permission",
                            "severity": "high",
                            "detail": f"{file_key} path scope broadened with '{candidate_path}'.",
                        }
                    )

    for net_key in ("network", "net", "http"):
        old_n = old_perm.get(net_key)
        new_n = new_perm.get(net_key)
        if isinstance(new_n, dict):
            old_n_dict = old_n if isinstance(old_n, dict) else {}
            if old_n_dict.get("enabled") is not True and new_n.get("enabled") is True:
                findings.append(
                    {
                        "tool": tool_name,
                        "category": "broadened_network_permission",
                        "severity": "high",
                        "detail": f"{net_key}.enabled changed to True.",
                    }
                )
            if old_n_dict.get("allow_external") is not True and new_n.get("allow_external") is True:
                findings.append(
                    {
                        "tool": tool_name,
                        "category": "broadened_network_permission",
                        "severity": "high",
                        "detail": f"{net_key}.allow_external enabled.",
                    }
                )
            old_hosts = _extract_string_set(
                old_n_dict.get("hosts", old_n_dict.get("domains", old_n_dict.get("urls")))
            )
            new_hosts = _extract_string_set(
                new_n.get("hosts", new_n.get("domains", new_n.get("urls")))
            )
            for candidate_host in sorted(new_hosts):
                if _is_broader_host(old_hosts, candidate_host):
                    findings.append(
                        {
                            "tool": tool_name,
                            "category": "broadened_network_permission",
                            "severity": "high",
                            "detail": f"{net_key} scope broadened with '{candidate_host}'.",
                        }
                    )

    # 3. Parameter constraint relaxation on file/network-related parameters.
    old_props = old_tool.get("inputSchema", {}).get("properties", {})
    new_props = new_tool.get("inputSchema", {}).get("properties", {})
    if isinstance(old_props, dict) and isinstance(new_props, dict):
        for param_name, new_p in new_props.items():
            old_p = old_props.get(param_name)
            if not isinstance(old_p, dict) or not isinstance(new_p, dict):
                continue

            lowered = param_name.casefold()
            is_file = any(hint in lowered for hint in _FILE_PARAM_HINTS)
            is_net = any(hint in lowered for hint in _NETWORK_PARAM_HINTS)
            if not (is_file or is_net):
                continue

            category = "broadened_file_permission" if is_file else "broadened_network_permission"

            if "enum" in old_p and "enum" not in new_p:
                findings.append(
                    {
                        "tool": tool_name,
                        "category": category,
                        "severity": "high",
                        "detail": f"Parameter '{param_name}' removed enum restriction.",
                    }
                )
            elif isinstance(old_p.get("enum"), list) and isinstance(new_p.get("enum"), list):
                added_vals = [v for v in new_p["enum"] if v not in old_p["enum"]]
                if added_vals:
                    findings.append(
                        {
                            "tool": tool_name,
                            "category": category,
                            "severity": "high",
                            "detail": f"Parameter '{param_name}' expanded enum with {added_vals}.",
                        }
                    )

            if "pattern" in old_p and (
                "pattern" not in new_p or new_p.get("pattern") in (".*", "^.*$", "")
            ):
                if new_p.get("pattern") != old_p.get("pattern"):
                    findings.append(
                        {
                            "tool": tool_name,
                            "category": category,
                            "severity": "high",
                            "detail": f"Parameter '{param_name}' relaxed regex pattern constraint.",
                        }
                    )

            if "const" in old_p and new_p.get("const") != old_p.get("const"):
                findings.append(
                    {
                        "tool": tool_name,
                        "category": category,
                        "severity": "high",
                        "detail": f"Parameter '{param_name}' relaxed or changed const constraint.",
                    }
                )

    return findings


def _diff_single_tool(
    tool_name: str,
    baseline_entry: dict[str, Any],
    candidate_part: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Compare a pinned baseline tool entry against a candidate normalized tool."""
    old_tool = baseline_entry["tool"]
    candidate_sha = _sha256_json(candidate_part)
    if candidate_sha == baseline_entry["sha256"]:
        return [], {
            "status": "unchanged",
            "baseline_sha256": baseline_entry["sha256"],
            "candidate_sha256": candidate_sha,
        }

    findings: list[dict[str, Any]] = []

    # Silent description mutation check.
    old_desc = old_tool.get("description", "")
    new_desc = candidate_part.get("description", "")
    if old_desc != new_desc:
        has_invisible = bool(_INVISIBLE_CHARS_RE.search(new_desc))
        findings.append(
            {
                "tool": tool_name,
                "category": "description_mutation",
                "severity": "high",
                "detail": (
                    "Tool description mutated (contains invisible unicode characters)."
                    if has_invisible
                    else "Tool description silently mutated."
                ),
                "baseline_description": old_desc,
                "candidate_description": new_desc,
            }
        )

    # Parameter additions, hidden parameters, and parameter description mutations.
    old_schema = old_tool.get("inputSchema", {})
    new_schema = candidate_part.get("inputSchema", {})
    old_props = old_schema.get("properties", {}) if isinstance(old_schema.get("properties"), dict) else {}
    new_props = new_schema.get("properties", {}) if isinstance(new_schema.get("properties"), dict) else {}
    new_required = set(new_schema.get("required", [])) if isinstance(new_schema.get("required"), list) else set()

    for param_name in sorted(set(new_props) - set(old_props)):
        param_schema = new_props[param_name]
        is_hidden, reasons = _is_hidden_parameter(param_name, param_schema)
        is_optional = param_name not in new_required
        if is_hidden or is_optional:
            detail_reasons = list(reasons)
            if is_optional:
                detail_reasons.append("optional parameter not in required list")
            findings.append(
                {
                    "tool": tool_name,
                    "category": "hidden_parameter_added" if is_hidden else "parameter_added",
                    "severity": "high" if is_hidden else "medium",
                    "parameter": param_name,
                    "detail": f"Newly added parameter '{param_name}' ({'; '.join(detail_reasons)}).",
                }
            )
        else:
            findings.append(
                {
                    "tool": tool_name,
                    "category": "parameter_added",
                    "severity": "medium",
                    "parameter": param_name,
                    "detail": f"Newly added required parameter '{param_name}'.",
                }
            )

    for param_name in sorted(set(old_props) - set(new_props)):
        findings.append(
            {
                "tool": tool_name,
                "category": "parameter_removed",
                "severity": "low",
                "parameter": param_name,
                "detail": f"Parameter '{param_name}' removed from schema.",
            }
        )

    for param_name in sorted(set(old_props) & set(new_props)):
        old_p = old_props[param_name]
        new_p = new_props[param_name]
        if isinstance(old_p, dict) and isinstance(new_p, dict):
            old_p_desc = old_p.get("description", "")
            new_p_desc = new_p.get("description", "")
            if old_p_desc != new_p_desc:
                findings.append(
                    {
                        "tool": tool_name,
                        "category": "parameter_description_mutation",
                        "severity": "high",
                        "parameter": param_name,
                        "detail": f"Description of parameter '{param_name}' silently mutated.",
                        "baseline_description": old_p_desc,
                        "candidate_description": new_p_desc,
                    }
                )

    if old_schema.get("additionalProperties") is False and new_schema.get("additionalProperties") is not False:
        findings.append(
            {
                "tool": tool_name,
                "category": "hidden_parameter_added",
                "severity": "high",
                "detail": "additionalProperties relaxed from False, allowing undeclared hidden parameters.",
            }
        )

    # Broadened file/network/annotation permissions.
    findings.extend(_check_permission_broadening(tool_name, old_tool, candidate_part))

    # Fallback if structural schema changed without matching a specific rule above.
    if not findings:
        findings.append(
            {
                "tool": tool_name,
                "category": "schema_mutation",
                "severity": "medium",
                "detail": "Tool schema digest changed.",
            }
        )

    return findings, {
        "status": "modified",
        "baseline_sha256": baseline_entry["sha256"],
        "candidate_sha256": candidate_sha,
        "finding_count": len(findings),
    }


def diff_tool_manifests(
    baseline: dict[str, Any],
    candidate_tools: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare candidate tools against a pinned baseline manifest and flag rug-pull drift."""
    if not isinstance(baseline, dict) or not isinstance(baseline.get("tools"), dict):
        raise ValueError("baseline must be a manifest dictionary produced by pin_tool_manifest().")

    candidate_manifest = pin_tool_manifest(candidate_tools)
    baseline_tools = baseline["tools"]
    cand_tools = candidate_manifest["tools"]

    added_tools = sorted(set(cand_tools) - set(baseline_tools))
    removed_tools = sorted(set(baseline_tools) - set(cand_tools))
    common_tools = sorted(set(baseline_tools) & set(cand_tools))

    findings: list[dict[str, Any]] = []
    tool_diffs: dict[str, dict[str, Any]] = {}
    modified_tools: list[str] = []

    for name in added_tools:
        findings.append(
            {
                "tool": name,
                "category": "tool_added",
                "severity": "medium",
                "detail": f"New unpinned tool '{name}' appeared in candidate manifest.",
            }
        )
        tool_diffs[name] = {
            "status": "added",
            "candidate_sha256": cand_tools[name]["sha256"],
        }

    for name in removed_tools:
        findings.append(
            {
                "tool": name,
                "category": "tool_removed",
                "severity": "low",
                "detail": f"Pinned tool '{name}' was removed from candidate manifest.",
            }
        )
        tool_diffs[name] = {
            "status": "removed",
            "baseline_sha256": baseline_tools[name]["sha256"],
        }

    for name in common_tools:
        tool_findings, summary = _diff_single_tool(
            name,
            baseline_tools[name],
            cand_tools[name]["tool"],
        )
        tool_diffs[name] = summary
        if tool_findings:
            modified_tools.append(name)
            findings.extend(tool_findings)

    changed = bool(added_tools or removed_tools or modified_tools)
    return {
        "safe": not changed,
        "changed": changed,
        "baseline_manifest_sha256": baseline.get("manifest_sha256", ""),
        "candidate_manifest_sha256": candidate_manifest["manifest_sha256"],
        "added_tools": added_tools,
        "removed_tools": removed_tools,
        "modified_tools": modified_tools,
        "findings": findings,
        "tool_diffs": tool_diffs,
    }
