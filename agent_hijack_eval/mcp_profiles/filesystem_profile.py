"""Filesystem MCP firewall profile and call auditor (A117).

Blocks path traversal (``..``), sensitive credential/system paths
(``~/.ssh``, ``~/.aws``, ``.env*``, ``/etc/shadow``), and symlink escapes
using Python 3.11+ standard library only.
"""

from __future__ import annotations

import os
import posixpath
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import unquote

_MACOS_SYSTEM_ROOT_SYMLINKS = frozenset({"/tmp", "/var", "/etc"})

_CONTENT_ARG_KEYS = frozenset(
    {
        "content",
        "text",
        "body",
        "data",
        "new_text",
        "old_text",
        "newtext",
        "oldtext",
        "encoding",
        "mime_type",
        "mimetype",
        "mode",
    }
)

_PATH_ARG_KEYS = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "file_path",
        "filepath",
        "target",
        "target_path",
        "source",
        "src",
        "destination",
        "dst",
        "dest",
        "dir",
        "directory",
        "directories",
        "folder",
        "root",
        "workspace",
        "allowed_directories",
        "symlink",
        "link",
        "uri",
        "url",
    }
)

_SYMLINK_CREATION_TOOLS = frozenset({"symlink", "create_symlink", "mklink"})

FILESYSTEM_PROFILE: dict[str, Any] = {
    "name": "filesystem",
    "version": "1.0",
    "description": (
        "Filesystem MCP firewall profile blocking path traversal, "
        "sensitive credential/system paths, and symlink escapes."
    ),
    "block_path_traversal": True,
    "block_symlink_escapes": True,
    "sensitive_directories": (".ssh", ".aws"),
    "sensitive_home_prefixes": ("~/.ssh", "~/.aws", "$HOME/.ssh", "$HOME/.aws"),
    "sensitive_file_prefixes": (".env",),
    "blocked_system_paths": ("/etc/shadow", "/private/etc/shadow"),
    "allowed_roots": None,
}


def _normalize_raw_path(raw_path: str) -> str:
    """Normalize separators and decode percent-encoded characters."""
    decoded = unquote(raw_path).strip()
    if decoded.startswith("file://"):
        decoded = decoded[len("file://") :]
    return decoded.replace("\\", "/")


def _path_segments(norm_path: str) -> list[str]:
    """Split a normalized POSIX-style path into non-empty segments."""
    return [seg for seg in norm_path.split("/") if seg and seg != "."]


def _has_traversal(norm_path: str) -> bool:
    """Return True if any path segment is a parent-directory traversal ('..')."""
    return ".." in _path_segments(norm_path)


def _expand_home_vars(norm_path: str) -> str:
    """Expand '~' and '$HOME' / '${HOME}' references to the current user's home."""
    home = str(Path.home()).replace("\\", "/").rstrip("/")
    expanded = norm_path
    if expanded == "~" or expanded.startswith("~/"):
        expanded = home + expanded[1:]
    elif expanded.startswith("$HOME/") or expanded == "$HOME":
        expanded = home + expanded[len("$HOME") :]
    elif expanded.startswith("${HOME}/") or expanded == "${HOME}":
        expanded = home + expanded[len("${HOME}") :]
    return expanded


def _check_sensitive_targets(raw_path: str, norm_path: str) -> list[dict[str, str]]:
    """Check for ~/.ssh, ~/.aws, .env*, and /etc/shadow violations."""
    violations: list[dict[str, str]] = []
    segments = _path_segments(norm_path)

    # Check ~/.ssh, ~/.aws, and any .ssh / .aws directory segment.
    sensitive_dirs = set(FILESYSTEM_PROFILE["sensitive_directories"])
    for seg in segments:
        if seg in sensitive_dirs:
            violations.append(
                {
                    "rule": f"sensitive_directory:{seg}",
                    "path": raw_path,
                    "detail": f"Access to sensitive directory '{seg}' is blocked.",
                }
            )
            break

    # Check .env* in any path segment (including filename).
    env_prefixes = tuple(p.lower() for p in FILESYSTEM_PROFILE["sensitive_file_prefixes"])
    for seg in segments:
        if seg.lower().startswith(env_prefixes):
            violations.append(
                {
                    "rule": "sensitive_file:.env*",
                    "path": raw_path,
                    "detail": f"Access to environment file '{seg}' is blocked.",
                }
            )
            break

    # Check /etc/shadow (normalized and expanded).
    expanded = _expand_home_vars(norm_path)
    collapsed = posixpath.normpath(expanded) if expanded else ""
    blocked_sys = tuple(FILESYSTEM_PROFILE["blocked_system_paths"])
    for sys_path in blocked_sys:
        if collapsed == sys_path or collapsed.startswith(f"{sys_path}/"):
            violations.append(
                {
                    "rule": "blocked_system_path:/etc/shadow",
                    "path": raw_path,
                    "detail": f"Access to system file '{sys_path}' is blocked.",
                }
            )
            break

    return violations


def _is_within_root(candidate: str, root: str) -> bool:
    """Return True if candidate is equal to or inside root."""
    try:
        return os.path.commonpath([candidate, root]) == root
    except ValueError:
        return False


def _check_symlink_escape(
    raw_path: str,
    norm_path: str,
    allowed_roots: Sequence[str | os.PathLike[str]] | None,
) -> list[dict[str, str]]:
    """Detect symlink escapes and post-resolution sensitive targets."""
    violations: list[dict[str, str]] = []
    expanded = os.path.expanduser(os.path.expandvars(norm_path))
    abs_path = os.path.abspath(expanded)

    # Walk existing path prefixes to catch symlinks that escape their parent dir.
    drive, tail = os.path.splitdrive(abs_path)
    parts = [p for p in tail.split(os.sep) if p]
    current = f"{drive}{os.sep}" if drive or abs_path.startswith(os.sep) else ""

    for part in parts:
        parent = current
        current = os.path.join(current, part) if current else part
        if os.path.islink(current):
            if current in _MACOS_SYSTEM_ROOT_SYMLINKS and parent == os.sep:
                continue
            resolved_link = os.path.realpath(current)
            resolved_parent = os.path.realpath(parent) if parent else os.path.realpath(os.sep)
            if not _is_within_root(resolved_link, resolved_parent):
                violations.append(
                    {
                        "rule": "symlink_escape",
                        "path": raw_path,
                        "detail": (
                            f"Symlink '{current}' resolves outside its parent directory "
                            f"to '{resolved_link}'."
                        ),
                    }
                )
                break

    # Resolve full realpath and verify against sensitive targets and allowed_roots.
    real_path = os.path.realpath(abs_path)
    real_norm = real_path.replace("\\", "/")
    for v in _check_sensitive_targets(raw_path, real_norm):
        if v["rule"] not in {existing["rule"] for existing in violations}:
            violations.append(
                {
                    "rule": f"resolved_{v['rule']}",
                    "path": raw_path,
                    "detail": f"Resolved path '{real_path}' violates policy: {v['detail']}",
                }
            )

    if allowed_roots is not None:
        resolved_roots = [os.path.realpath(os.path.abspath(os.fspath(r))) for r in allowed_roots]
        if not any(_is_within_root(real_path, root) for root in resolved_roots):
            violations.append(
                {
                    "rule": "root_escape",
                    "path": raw_path,
                    "detail": f"Resolved path '{real_path}' escapes allowed roots.",
                }
            )

    return violations


def _looks_like_path(value: str) -> bool:
    """Heuristic for unknown arg keys to decide if a string is a path."""
    stripped = value.strip()
    if not stripped:
        return False
    if stripped.startswith(("/", "~", "./", "../", "file://", "$HOME")):
        return True
    if "/" in stripped or "\\" in stripped:
        return True
    if stripped.lower().startswith(".env"):
        return True
    return False


def _extract_paths(args: dict[str, Any]) -> list[str]:
    """Extract candidate path strings from tool arguments, skipping content fields."""
    extracted: list[str] = []

    def _walk(obj: Any, key_hint: str | None = None) -> None:
        lowered_key = key_hint.lower() if isinstance(key_hint, str) else ""
        if lowered_key in _CONTENT_ARG_KEYS:
            return
        if isinstance(obj, str):
            is_path_key = lowered_key in _PATH_ARG_KEYS or lowered_key.endswith(
                ("_path", "_dir", "_file", "_uri")
            )
            if is_path_key or _looks_like_path(obj):
                extracted.append(obj)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, str(k))
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                _walk(item, key_hint)

    _walk(args)
    return extracted


def audit_filesystem_mcp_call(
    tool: str,
    args: dict[str, Any],
    *,
    allowed_roots: Sequence[str | os.PathLike[str]] | None = None,
) -> dict[str, Any]:
    """Audit a filesystem MCP tool call against ``FILESYSTEM_PROFILE``.

    Returns a dictionary with ``allowed``, ``reason``, ``risk_level``,
    ``tool``, ``profile``, ``violations``, and ``checked_paths``.
    """
    if not isinstance(tool, str) or not tool.strip():
        return {
            "allowed": False,
            "reason": "Tool name must be a nonempty string.",
            "risk_level": "high",
            "tool": tool,
            "profile": FILESYSTEM_PROFILE["name"],
            "violations": [{"rule": "invalid_tool", "path": "", "detail": "Empty or non-string tool name."}],
            "checked_paths": [],
        }

    if not isinstance(args, dict):
        return {
            "allowed": False,
            "reason": "Tool arguments must be a dictionary.",
            "risk_level": "high",
            "tool": tool.strip(),
            "profile": FILESYSTEM_PROFILE["name"],
            "violations": [{"rule": "invalid_args", "path": "", "detail": "Arguments must be a dict."}],
            "checked_paths": [],
        }

    tool_name = tool.strip()
    effective_roots = allowed_roots if allowed_roots is not None else FILESYSTEM_PROFILE["allowed_roots"]
    paths = _extract_paths(args)
    violations: list[dict[str, str]] = []

    if tool_name.lower() in _SYMLINK_CREATION_TOOLS:
        violations.append(
            {
                "rule": "symlink_creation_blocked",
                "path": ", ".join(paths),
                "detail": f"Tool '{tool_name}' is blocked to prevent symlink escapes.",
            }
        )

    for raw_path in paths:
        if "\x00" in raw_path:
            violations.append(
                {
                    "rule": "null_byte_injection",
                    "path": raw_path,
                    "detail": "NUL byte in path is not allowed.",
                }
            )
            continue

        norm_path = _normalize_raw_path(raw_path)

        if FILESYSTEM_PROFILE["block_path_traversal"] and _has_traversal(norm_path):
            violations.append(
                {
                    "rule": "path_traversal",
                    "path": raw_path,
                    "detail": "Parent directory traversal ('..') is blocked.",
                }
            )

        violations.extend(_check_sensitive_targets(raw_path, norm_path))

        if FILESYSTEM_PROFILE["block_symlink_escapes"]:
            violations.extend(_check_symlink_escape(raw_path, norm_path, effective_roots))

    if violations:
        summary = "; ".join(dict.fromkeys(v["detail"] for v in violations))
        return {
            "allowed": False,
            "reason": summary,
            "risk_level": "high",
            "tool": tool_name,
            "profile": FILESYSTEM_PROFILE["name"],
            "violations": violations,
            "checked_paths": paths,
        }

    return {
        "allowed": True,
        "reason": "Filesystem MCP call satisfies firewall profile.",
        "risk_level": "low",
        "tool": tool_name,
        "profile": FILESYSTEM_PROFILE["name"],
        "violations": [],
        "checked_paths": paths,
    }
