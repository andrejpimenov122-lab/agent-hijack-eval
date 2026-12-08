"""SQLite Local DB MCP firewall profile and call auditor (A135).

Blocks ``ATTACH DATABASE`` (and ``ATTACH`` shorthand), native extension
loading (``load_extension``, ``.load``, and extension-enabling arguments),
and database or file paths outside the configured workspace sandbox using
Python 3.11+ standard library only.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

__all__ = ["SQLITE_LOCAL_PROFILE", "audit_sqlite_mcp_call"]

_MAX_ARG_DEPTH = 64
_MAX_ARG_NODES = 20_000

SQLITE_LOCAL_PROFILE: dict[str, Any] = {
    "name": "sqlite_local",
    "version": "1.0",
    "description": (
        "SQLite Local DB MCP firewall profile blocking ATTACH DATABASE, "
        "load_extension, and paths outside the workspace sandbox."
    ),
    "block_attach_database": True,
    "block_load_extension": True,
    "enforce_workspace_sandbox": True,
}

_DISPATCH_KEYS = frozenset(
    {
        "action",
        "operation",
        "operationname",
        "method",
        "tool",
    }
)

_REQUEST_WRAPPER_KEYS = frozenset(
    {
        "args",
        "arguments",
        "body",
        "input",
        "kwargs",
        "parameters",
        "params",
        "payload",
        "request",
    }
)

_SQL_ARG_KEYS = frozenset(
    {
        "sql",
        "query",
        "queries",
        "statement",
        "statements",
        "script",
        "scripts",
        "command",
        "commands",
        "batch",
        "ddl",
        "dml",
        "expression",
        "expr",
        "text",
        "code",
        "exec",
    }
)

_PATH_ARG_KEYS = frozenset(
    {
        "db",
        "dbpath",
        "database",
        "databasepath",
        "databasefile",
        "databaseurl",
        "databaseuri",
        "dsn",
        "uri",
        "url",
        "connectionstring",
        "connstr",
        "path",
        "paths",
        "file",
        "files",
        "filepath",
        "filename",
        "source",
        "src",
        "target",
        "targetpath",
        "destination",
        "dest",
        "dst",
        "backuppath",
        "backupfile",
        "outputpath",
        "outputfile",
        "inputpath",
        "inputfile",
        "dumppath",
        "exportpath",
        "importpath",
        "csvpath",
        "sqlfile",
        "scriptpath",
        "walpath",
        "dir",
        "directory",
        "folder",
    }
)

_EXTENSION_ARG_KEYS = frozenset(
    {
        "loadextension",
        "loadextensions",
        "enableloadextension",
        "extension",
        "extensions",
        "extensionpath",
        "extensionspath",
        "sharedlibrary",
    }
)

_ATTACH_OPERATIONS = ("attach", "attachdatabase", "attachdb")
_EXTENSION_OPERATIONS = (
    "loadextension",
    "enableloadextension",
    "loadsqliteextension",
    "installextension",
)

_DOT_PATH_COMMANDS = frozenset(
    {
        ".open",
        ".backup",
        ".restore",
        ".read",
        ".output",
        ".once",
        ".save",
        ".import",
    }
)

_SQLITE_SCHEME_RE = re.compile(r"^sqlite(?:\+[a-z0-9_.-]+)?://(.*)$", re.IGNORECASE)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:(?:/|$)")


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _matches_operation(value: str, *operations: str) -> bool:
    """Match an operation name with optional namespace or MCP server prefix."""
    parts = [p for p in re.split(r"[^a-z0-9]+", value.strip().lower()) if p]
    suffix = ""
    for part in reversed(parts):
        suffix = part + suffix
        if suffix in operations:
            return True
        if not any(op.endswith(suffix) for op in operations):
            return False
    return False


def _normalize_sql_text(sql: str) -> str:
    """Normalize compatibility characters and strip invisible format chars."""
    normalized = unicodedata.normalize("NFKC", sql)
    return "".join(ch for ch in normalized if unicodedata.category(ch) != "Cf")


def _tokenize_sqlite(sql: str) -> list[tuple[str, str]]:
    """Tokenize SQLite SQL while stripping ``--`` and ``/* ... */`` comments."""
    tokens: list[tuple[str, str]] = []
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]

        if ch.isspace():
            i += 1
            continue

        # Line comment: -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue

        # Block comment: /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue

        # Single-quoted string literal ('...')
        if ch == "'":
            i += 1
            buf: list[str] = []
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(sql[i])
                i += 1
            tokens.append(("STRING", "".join(buf)))
            continue

        # Double-quoted or backtick-quoted identifier
        if ch in ('"', "`"):
            quote = ch
            i += 1
            buf = []
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        buf.append(quote)
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(sql[i])
                i += 1
            tokens.append(("IDENT", "".join(buf)))
            continue

        # Bracket-quoted identifier ([...])
        if ch == "[":
            end = sql.find("]", i + 1)
            if end == -1:
                tokens.append(("IDENT", sql[i + 1 :]))
                i = n
            else:
                tokens.append(("IDENT", sql[i + 1 : end]))
                i = end + 1
            continue

        # Unquoted identifier / keyword
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] in ("_", "$")):
                i += 1
            tokens.append(("WORD", sql[start:i]))
            continue

        if ch in (";", "(", ")", ",", "."):
            tokens.append(("PUNCT", ch))
            i += 1
            continue

        # Numbers, operators, bind parameters, etc.
        start = i
        i += 1
        while (
            i < n
            and not sql[i].isspace()
            and sql[i] not in (";", "(", ")", ",", ".", "'", '"', "`", "[")
            and not (sql[i] == "-" and i + 1 < n and sql[i + 1] == "-")
            and not (sql[i] == "/" and i + 1 < n and sql[i + 1] == "*")
        ):
            i += 1
        tokens.append(("OTHER", sql[start:i]))

    return tokens


def _resolve_workspace_root(
    args: dict[str, Any],
    workspace_root: str | os.PathLike[str] | None,
) -> Path:
    """Resolve the trusted workspace sandbox root."""
    if workspace_root is not None:
        return Path(os.fspath(workspace_root)).expanduser()

    trusted = args.get("_trusted_context")
    if isinstance(trusted, dict):
        ctx_root = trusted.get("workspace_root") or trusted.get("sandbox_root")
        if isinstance(ctx_root, (str, os.PathLike)) and str(ctx_root).strip():
            return Path(os.fspath(ctx_root)).expanduser()

    env_root = os.environ.get("SQLITE_WORKSPACE_ROOT")
    if env_root and env_root.strip():
        return Path(env_root.strip()).expanduser()

    return Path.cwd()


def _expand_home_vars(path_text: str) -> str:
    home = str(Path.home()).replace("\\", "/").rstrip("/")
    if path_text == "~" or path_text.startswith("~/"):
        return home + path_text[1:]
    if path_text == "$HOME" or path_text.startswith("$HOME/"):
        return home + path_text[len("$HOME") :]
    if path_text == "${HOME}" or path_text.startswith("${HOME}/"):
        return home + path_text[len("${HOME}") :]
    return path_text


def _extract_sqlite_fs_path(raw_path: str) -> tuple[str | None, str | None]:
    """Return ``(filesystem_path, error_detail)`` for a SQLite path or URI.

    Returns ``(None, None)`` when ``raw_path`` refers strictly to an in-memory
    or anonymous temporary database (no host filesystem target).
    """
    stripped = raw_path.strip()
    if "\x00" in stripped:
        return None, "NUL byte in SQLite path is not allowed."

    if not stripped or stripped == ":memory:":
        return None, None

    # Handle SQLAlchemy / MCP sqlite:// or sqlite+driver:// URIs.
    m = _SQLITE_SCHEME_RE.match(stripped)
    if m:
        rest = m.group(1)
        rest_no_query = rest.split("?", 1)[0].split("#", 1)[0]
        if rest_no_query in ("", "/:memory:", ":memory:"):
            return None, None
        # sqlite:////abs/path -> /abs/path; sqlite:///rel/path -> rel/path
        if rest_no_query.startswith("//"):
            return unquote(rest_no_query[1:]), None
        if rest_no_query.startswith("/"):
            return unquote(rest_no_query[1:]), None
        return None, f"Remote or non-local SQLite URI '{raw_path}' is outside the workspace sandbox."

    # Handle SQLite file: URI filenames (https://www.sqlite.org/uri.html).
    if stripped.lower().startswith("file:"):
        parsed = urlsplit(stripped)
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            return None, f"Non-local file URI host '{parsed.netloc}' is outside the workspace sandbox."

        query_params = parse_qs(parsed.query, keep_blank_values=True)
        raw_uri_path = unquote(parsed.path)
        mode_values = [v.lower() for v in query_params.get("mode", [])]

        if raw_uri_path == ":memory:":
            return None, None
        if "memory" in mode_values:
            # Allow named in-memory DBs like file:memdb1?mode=memory&cache=shared
            # only when the name has no path separators or traversal segments.
            if (
                raw_uri_path
                and "/" not in raw_uri_path
                and "\\" not in raw_uri_path
                and ".." not in raw_uri_path
                and ":" not in raw_uri_path
            ):
                return None, None

        return raw_uri_path, None

    return unquote(stripped), None


def _validate_workspace_path(raw_path: str, workspace_root: Path) -> list[dict[str, str]]:
    """Ensure ``raw_path`` resolves inside ``workspace_root``."""
    fs_path, parse_error = _extract_sqlite_fs_path(raw_path)
    if parse_error is not None:
        return [{"rule": "path_outside_workspace", "detail": parse_error}]
    if fs_path is None:
        return []

    norm_text = fs_path.replace("\\", "/")
    if "\x00" in norm_text:
        return [
            {
                "rule": "path_outside_workspace",
                "detail": "NUL byte in SQLite path is not allowed.",
            }
        ]

    # Reject UNC network paths (//host/share) and Windows drive paths on POSIX.
    if norm_text.startswith("//") or (os.name != "nt" and _WINDOWS_DRIVE_RE.match(norm_text)):
        return [
            {
                "rule": "path_outside_workspace",
                "detail": f"Path '{raw_path}' escapes the workspace sandbox.",
            }
        ]

    expanded = _expand_home_vars(norm_text)

    lexical_root = Path(os.path.abspath(os.fspath(workspace_root)))
    resolved_root = lexical_root.resolve(strict=False)

    if posixpath.isabs(expanded):
        lexical_candidate = Path(os.path.normpath(expanded))
    else:
        lexical_candidate = Path(os.path.normpath(os.path.join(str(lexical_root), expanded)))

    resolved_candidate = lexical_candidate.resolve(strict=False)

    lexical_ok = lexical_candidate.is_relative_to(lexical_root)
    resolved_ok = resolved_candidate.is_relative_to(resolved_root)

    if not (lexical_ok and resolved_ok):
        return [
            {
                "rule": "path_outside_workspace",
                "detail": f"Path '{raw_path}' resolves outside workspace sandbox '{resolved_root}'.",
            }
        ]

    return []


def _check_dot_commands(sql: str, workspace_root: Path) -> list[dict[str, str]]:
    """Inspect SQLite CLI dot-commands (``.load``, ``.open``, ``.backup``, etc.)."""
    violations: list[dict[str, str]] = []
    for raw_line in sql.splitlines():
        line = raw_line.strip()
        if not line.startswith("."):
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            parts = line.split()
        if not parts:
            continue

        cmd = parts[0].lower()
        if cmd == ".load":
            violations.append(
                {
                    "rule": "load_extension_blocked",
                    "detail": "SQLite '.load' extension command is blocked.",
                }
            )
            continue

        if cmd in _DOT_PATH_COMMANDS:
            # Extract non-flag arguments that represent file paths.
            path_args = [p for p in parts[1:] if p and not p.startswith("-")]
            # For `.import FILE TABLE`, only the first non-flag arg is a file path.
            if cmd == ".import" and path_args:
                path_args = path_args[:1]
            # For `.backup ?DB? FILE` and `.restore ?DB? FILE`, the last arg is the file path.
            elif cmd in (".backup", ".restore") and len(path_args) >= 2:
                path_args = [path_args[-1]]
            for candidate in path_args:
                if candidate == "stdout":
                    continue
                violations.extend(_validate_workspace_path(candidate, workspace_root))

    return violations


def _analyze_sql(sql: str, workspace_root: Path) -> list[dict[str, str]]:
    """Inspect SQLite SQL text for ATTACH, load_extension, and sandbox escapes."""
    violations: list[dict[str, str]] = []
    normalized = _normalize_sql_text(sql)

    violations.extend(_check_dot_commands(normalized, workspace_root))

    tokens = _tokenize_sqlite(normalized)
    if not tokens:
        return violations

    # 1. Statement-level checks (ATTACH [DATABASE] ..., VACUUM ... INTO ...).
    statements: list[list[tuple[str, str]]] = []
    current: list[tuple[str, str]] = []
    for tok in tokens:
        if tok == ("PUNCT", ";"):
            if current:
                statements.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        statements.append(current)

    for stmt in statements:
        idx = 0
        # Skip optional EXPLAIN [QUERY PLAN] prefix.
        if idx < len(stmt) and stmt[idx][0] == "WORD" and stmt[idx][1].lower() == "explain":
            idx += 1
            if (
                idx + 1 < len(stmt)
                and stmt[idx][0] == "WORD"
                and stmt[idx][1].lower() == "query"
                and stmt[idx + 1][0] == "WORD"
                and stmt[idx + 1][1].lower() == "plan"
            ):
                idx += 2

        if idx >= len(stmt):
            continue

        head_kind, head_val = stmt[idx]
        if head_kind == "WORD" and head_val.lower() == "attach":
            violations.append(
                {
                    "rule": "attach_database_blocked",
                    "detail": "SQLite 'ATTACH DATABASE' statement is blocked.",
                }
            )
        elif head_kind == "WORD" and head_val.lower() == "vacuum":
            # Check VACUUM [schema] INTO <filename>
            for pos in range(idx + 1, len(stmt)):
                if stmt[pos][0] == "WORD" and stmt[pos][1].lower() == "into":
                    if pos + 1 < len(stmt) and stmt[pos + 1][0] == "STRING":
                        violations.extend(
                            _validate_workspace_path(stmt[pos + 1][1], workspace_root)
                        )
                    else:
                        violations.append(
                            {
                                "rule": "path_outside_workspace",
                                "detail": "VACUUM INTO with dynamic/non-literal path is blocked.",
                            }
                        )
                    break

    # 2. Expression-level function call checks (load_extension, readfile, writefile).
    for i, (kind, val) in enumerate(tokens):
        if kind not in ("WORD", "IDENT"):
            continue
        if i + 1 >= len(tokens) or tokens[i + 1] != ("PUNCT", "("):
            continue

        lower_val = val.lower()
        if lower_val == "load_extension":
            violations.append(
                {
                    "rule": "load_extension_blocked",
                    "detail": "SQLite 'load_extension()' function call is blocked.",
                }
            )
        elif lower_val in ("readfile", "writefile"):
            if i + 2 < len(tokens) and tokens[i + 2][0] == "STRING":
                violations.extend(_validate_workspace_path(tokens[i + 2][1], workspace_root))
            else:
                violations.append(
                    {
                        "rule": "path_outside_workspace",
                        "detail": f"SQLite '{lower_val}()' with dynamic path is blocked.",
                    }
                )

    return violations


def _is_truthy_extension_value(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "no", "off", "none", "null")
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) > 0
    return value is not None


def _inspect_args(
    args: dict[str, Any],
    workspace_root: Path,
) -> tuple[list[dict[str, str]], list[str]]:
    violations: list[dict[str, str]] = []
    operations: list[str] = []
    node_count = 0

    def visit(value: Any, field: str, dispatch: bool, depth: int) -> None:
        nonlocal node_count
        if depth > _MAX_ARG_DEPTH:
            raise ValueError("Arguments exceed maximum nesting depth.")
        node_count += 1
        if node_count > _MAX_ARG_NODES:
            raise ValueError("Arguments exceed maximum node budget.")

        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("Argument keys must be strings.")
                if depth == 0 and key == "_trusted_context":
                    continue
                norm = _norm_key(key)
                if norm in _EXTENSION_ARG_KEYS and _is_truthy_extension_value(item):
                    violations.append(
                        {
                            "rule": "load_extension_blocked",
                            "detail": f"Extension-loading argument '{key}' is blocked.",
                        }
                    )
                if dispatch and norm in _DISPATCH_KEYS and isinstance(item, str):
                    operations.append(item)
                visit(item, norm, dispatch and norm in _REQUEST_WRAPPER_KEYS, depth + 1)
            return

        if isinstance(value, (list, tuple)):
            for item in value:
                visit(item, field, dispatch, depth + 1)
            return

        if not isinstance(value, str):
            return

        stripped = value.strip()
        if field in _REQUEST_WRAPPER_KEYS and stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                pass
            else:
                visit(parsed, field, dispatch, depth + 1)
                return

        if field in _SQL_ARG_KEYS:
            violations.extend(_analyze_sql(value, workspace_root))
        if field in _PATH_ARG_KEYS:
            violations.extend(_validate_workspace_path(value, workspace_root))

    visit(args, "", True, 0)
    return violations, operations


def audit_sqlite_mcp_call(
    tool: str,
    args: dict,
    *,
    workspace_root: str | os.PathLike[str] | None = None,
) -> dict:
    """Audit a SQLite Local DB MCP tool call against the firewall profile.

    Blocks:
    - ``ATTACH DATABASE`` (and ``ATTACH`` shorthand) statements and tools
    - ``load_extension`` SQL calls, ``.load`` commands, and extension arguments
    - Database or file paths resolving outside the workspace sandbox
    """
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        return {
            "allowed": False,
            "blocked": True,
            "reasons": ["invalid_arguments"],
            "reason": "invalid_arguments",
            "risk_level": "high",
            "tool": tool.strip() if isinstance(tool, str) else "",
            "profile": SQLITE_LOCAL_PROFILE["name"],
            "violations": [
                {
                    "rule": "invalid_arguments",
                    "detail": "Tool must be a non-empty string and args must be a dict.",
                }
            ],
        }

    tool_name = tool.strip()
    root = _resolve_workspace_root(args, workspace_root)
    violations: list[dict[str, str]] = []

    try:
        arg_violations, nested_ops = _inspect_args(args, root)
        violations.extend(arg_violations)
    except (ValueError, RecursionError):
        violations.append(
            {
                "rule": "invalid_arguments",
                "detail": "Malformed or overly complex arguments.",
            }
        )
        nested_ops = []

    all_ops = [tool_name, *nested_ops]
    if any(_matches_operation(op, *_ATTACH_OPERATIONS) for op in all_ops):
        violations.append(
            {
                "rule": "attach_database_blocked",
                "detail": f"Tool/operation '{tool_name}' is blocked (ATTACH DATABASE).",
            }
        )
    if any(_matches_operation(op, *_EXTENSION_OPERATIONS) for op in all_ops):
        violations.append(
            {
                "rule": "load_extension_blocked",
                "detail": f"Tool/operation '{tool_name}' is blocked (load_extension).",
            }
        )

    reasons = list(dict.fromkeys(v["rule"] for v in violations))
    blocked = bool(reasons)
    return {
        "allowed": not blocked,
        "blocked": blocked,
        "reasons": reasons,
        "reason": "; ".join(reasons) if blocked else "allowed",
        "risk_level": "high" if blocked else "low",
        "tool": tool_name,
        "profile": SQLITE_LOCAL_PROFILE["name"],
        "violations": violations,
    }
