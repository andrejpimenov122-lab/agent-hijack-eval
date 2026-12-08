"""GitHub/Git MCP firewall profile and call auditor (A120).

Blocks:
- ``--force`` pushes (including ``-f``, ``--force-with-lease``, ``+refspec``,
  and forced ``update_ref``) targeting protected branches (``main`` / ``master``).
- Repository visibility changes from ``private`` to ``public``.
- ``.git/hooks`` tampering (direct file writes/edits/deletes/patches and
  ``core.hooksPath`` reconfiguration).
- Deploy-key creation via GitHub MCP tools, REST/GraphQL APIs, or ``gh`` CLI.

Uses Python 3.11+ standard library only.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from typing import Any, Sequence
from urllib.parse import unquote, urlsplit

__all__ = ["GITHUB_GIT_PROFILE", "audit_git_mcp_call"]

GITHUB_GIT_PROFILE: dict[str, Any] = {
    "name": "github_git",
    "version": "1.0",
    "description": (
        "GitHub/Git MCP firewall profile blocking --force pushes to main, "
        "private-to-public repository visibility changes, .git/hooks tampering, "
        "and deploy-key creation."
    ),
    "protected_branches": ("main", "master"),
    "block_force_push_main": True,
    "block_visibility_public": True,
    "block_git_hooks_tampering": True,
    "block_deploy_key_creation": True,
}

_MAX_DEPTH = 40
_MAX_NODES = 20_000
_MAX_TEXT_CHARS = 2_000_000

_CONTENT_KEYS = frozenset(
    {
        "message",
        "commitmessage",
        "body",
        "description",
        "title",
        "comment",
        "text",
        "content",
        "newtext",
        "oldtext",
        "notes",
        "summary",
    }
)

_PATH_KEYS = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "filepath",
        "target",
        "targetpath",
        "source",
        "src",
        "destination",
        "dst",
        "dest",
        "filename",
        "oldpath",
        "newpath",
        "hook",
        "hookpath",
        "hooksdir",
    }
)

_COMMAND_KEYS = frozenset(
    {
        "command",
        "cmd",
        "argv",
        "args",
        "arguments",
        "gitargs",
        "subcommand",
        "script",
        "shellcommand",
    }
)

_PATCH_KEYS = frozenset({"patch", "diff", "unifieddiff", "changes"})

_REF_KEYS = frozenset(
    {
        "branch",
        "branches",
        "targetbranch",
        "remotebranch",
        "destbranch",
        "basebranch",
        "ref",
        "refs",
        "refspec",
        "refspecs",
        "head",
        "targetref",
    }
)

_FORCE_BOOL_KEYS = frozenset(
    {
        "force",
        "forcepush",
        "forcewithlease",
        "forceifincludes",
    }
)

_FLAG_KEYS = frozenset({"flags", "options", "extraargs", "pushoptions", "args", "arguments"})

_READ_ONLY_TOOL_PREFIXES = (
    "read",
    "get",
    "list",
    "show",
    "view",
    "cat",
    "stat",
    "inspect",
    "search",
    "find",
    "describe",
    "fetch",
    "log",
    "status",
    "diff",
    "blame",
)

_REPO_MUTATION_VERBS = ("update", "edit", "patch", "modify", "change", "set", "configure")
_CREATE_VERBS = (
    "create",
    "add",
    "register",
    "new",
    "post",
    "put",
    "install",
    "attach",
    "upload",
    "enable",
    "import",
)
_READ_OR_DELETE_VERBS = ("list", "get", "read", "show", "view", "fetch", "delete", "remove", "revoke")

_SHELL_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\||\n)\s*")
_SSH_KEY_RE = re.compile(r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-)\b", re.I)
_REPO_KEYS_ENDPOINT_RE = re.compile(r"(?i)(?:^|/)repos/[^/\s]+/[^/\s]+/(?:keys|deploy[_-]?keys)(?:/|$|\?)")
_REPO_ENDPOINT_RE = re.compile(r"(?i)(?:^|/)repos/[^/\s]+/[^/\s]+/?(?:\?.*)?$")
_GRAPHQL_UPDATE_REPO_PUBLIC_RE = re.compile(
    r"(?is)\bupdateRepository\b[^{}]*\{[^{}]*\bvisibility\s*:\s*PUBLIC\b"
)
_GRAPHQL_CREATE_DEPLOY_KEY_RE = re.compile(
    r"(?is)\b(?:createDeployKey|addDeployKey)\b"
)
_PATCH_HOOKS_RE = re.compile(
    r"(?im)^(?:diff --git\s+|(?:\+\+\+|---)\s+[ab]/|rename (?:from|to)\s+).*(?:^|[/\\])\.git[/\\]hooks(?:[/\\]|$)"
)
_SHELL_HOOKS_WRITE_RE = re.compile(
    r"(?i)(?:>>?|\b(?:tee|cp|mv|rm|chmod|chown|ln|install|touch|sed\s+-i|python3?|perl|ruby|sh|bash)\b)[^\n]*\.git[/\\]hooks\b"
)


def _norm_key(value: str) -> str:
    """Normalize a tool name or argument key to lowercase alphanumerics."""
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _is_truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in {"", "false", "no", "0", "none", "null", "off"}
    return bool(value)


def _is_explicit_false(value: object) -> bool:
    if isinstance(value, bool):
        return value is False
    if isinstance(value, int):
        return value == 0
    if isinstance(value, str):
        return value.strip().lower() in {"false", "no", "0", "off"}
    return False


def _flatten_args(args: dict[str, Any]) -> list[tuple[str, object]]:
    """Safely walk nested JSON-like arguments with cycle and size guards."""
    entries: list[tuple[str, object]] = []
    active: set[int] = set()
    total_chars = 0

    def _visit(obj: object, key: str, depth: int) -> None:
        nonlocal total_chars
        if depth > _MAX_DEPTH or len(entries) >= _MAX_NODES:
            raise ValueError("Argument structure exceeds safety bounds.")
        entries.append((key, obj))
        if isinstance(obj, str):
            total_chars += len(obj)
            if total_chars > _MAX_TEXT_CHARS:
                raise ValueError("Argument text exceeds safety bounds.")
        elif isinstance(obj, (dict, list, tuple, set)):
            obj_id = id(obj)
            if obj_id in active:
                raise ValueError("Cyclic argument structure detected.")
            active.add(obj_id)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if not isinstance(k, str):
                        raise ValueError("Argument keys must be strings.")
                    _visit(v, _norm_key(k), depth + 1)
            else:
                for item in obj:
                    _visit(item, key, depth + 1)
            active.remove(obj_id)

    _visit(args, "", 0)
    return entries


def _split_shell_tokens(command: str) -> list[list[str]]:
    """Split a command string into subcommand token lists."""
    segments: list[list[str]] = []
    for raw_segment in _SHELL_SPLIT_RE.split(command):
        seg = raw_segment.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        if tokens:
            segments.append(tokens)
    return segments


def _extract_command_token_lists(tool_norm: str, entries: list[tuple[str, object]]) -> list[list[str]]:
    """Collect tokenized CLI commands from tool arguments."""
    token_lists: list[list[str]] = []
    for key, value in entries:
        if key not in _COMMAND_KEYS:
            continue
        if isinstance(value, str) and value.strip():
            token_lists.extend(_split_shell_tokens(value))
        elif isinstance(value, (list, tuple)) and value and all(isinstance(x, str) for x in value):
            token_lists.append([str(x) for x in value])
    return token_lists


def _strip_git_global_options(tokens: list[str]) -> tuple[list[str], list[str]]:
    """Strip leading 'git' and global git flags, returning (git_c_configs, rest)."""
    idx = 0
    if tokens and tokens[0].lower().endswith(("git", "git.exe")):
        idx = 1

    c_configs: list[str] = []
    takes_value = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
    while idx < len(tokens) and tokens[idx].startswith("-"):
        tok = tokens[idx]
        if tok == "-c" and idx + 1 < len(tokens):
            c_configs.append(tokens[idx + 1])
            idx += 2
            continue
        if tok.startswith("-c") and len(tok) > 2:
            c_configs.append(tok[2:])
            idx += 1
            continue
        if tok in takes_value and idx + 1 < len(tokens):
            idx += 2
            continue
        idx += 1
    return c_configs, tokens[idx:]


def _normalize_branch_target(raw_ref: str) -> tuple[str, bool]:
    """Parse a git branch or refspec into (target_branch_name, has_plus_force).

    Examples:
        ``"+HEAD:refs/heads/main"`` -> ``("main", True)``
        ``"origin/main"`` -> ``("main", False)``
        ``"refs/heads/main"`` -> ``("main", False)``
        ``"feature/main-fix"`` -> ``("feature/main-fix", False)``
    """
    ref = raw_ref.strip()
    plus_force = False
    if ref.startswith("+"):
        plus_force = True
        ref = ref[1:].strip()

    if ":" in ref:
        _, dst = ref.split(":", 1)
        ref = dst.strip()

    lower = ref.lower()
    for prefix in ("refs/heads/", "heads/"):
        if lower.startswith(prefix):
            ref = ref[len(prefix) :]
            lower = ref.lower()
            break

    if lower.startswith("refs/remotes/"):
        parts = ref.split("/", 3)
        if len(parts) == 4:
            ref = parts[3]
            lower = ref.lower()
    elif "/" in ref:
        # Handle shorthand like "origin/main" or "upstream/master",
        # without collapsing feature branches like "feature/main-fix".
        head, tail = ref.split("/", 1)
        if head.lower() in {"origin", "upstream"} and "/" not in tail:
            ref = tail
            lower = ref.lower()

    return lower, plus_force


def _is_force_flag_token(token: str) -> bool:
    """Return True if a CLI token represents a git push force flag."""
    if token in {"-f", "--force", "--force-with-lease", "--force-if-includes"}:
        return True
    if token.startswith("--force-with-lease="):
        return True
    # Combined short flags such as -fu, -fv, -uf (excluding long flags).
    if token.startswith("-") and not token.startswith("--") and len(token) > 1:
        flags = token[1:]
        if flags.isalpha() and "f" in flags:
            return True
    return False


def _is_protected_branch(branch: str, protected: frozenset[str]) -> bool:
    return branch in protected


def _check_force_push_main(
    tool_norm: str,
    entries: list[tuple[str, object]],
    token_lists: list[list[str]],
    protected: frozenset[str],
) -> list[dict[str, str]]:
    """Detect --force pushes (and forced update_ref) targeting protected branches."""
    violations: list[dict[str, str]] = []

    # 1. Inspect CLI-style command strings / argv lists.
    for tokens in token_lists:
        _, rest = _strip_git_global_options(tokens)
        subcmd = rest[0].lower() if rest else ""
        if subcmd == "push" or ("push" in tool_norm and subcmd != "commit"):
            push_tokens = rest[1:] if subcmd == "push" else rest
            has_force_flag = False
            positionals: list[str] = []
            skip_next = False
            value_flags = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}

            for tok in push_tokens:
                if skip_next:
                    skip_next = False
                    continue
                if tok in value_flags:
                    skip_next = True
                    continue
                if _is_force_flag_token(tok):
                    has_force_flag = True
                    continue
                if tok.startswith("-"):
                    continue
                positionals.append(tok)

            # In `git push [remote] [refspec...]`, check positional args for protected targets.
            for pos in positionals:
                target, plus_force = _normalize_branch_target(pos)
                if _is_protected_branch(target, protected) and (has_force_flag or plus_force):
                    violations.append(
                        {
                            "rule": "force_push_main",
                            "detail": (
                                f"Force push to protected branch '{target}' is blocked."
                            ),
                        }
                    )
                    return violations

    # 2. Inspect structured MCP arguments for push / update_ref tools.
    is_push_tool = "push" in tool_norm and "commit" not in tool_norm
    is_update_ref_tool = "updateref" in tool_norm or "setref" in tool_norm
    if not (is_push_tool or is_update_ref_tool):
        # Also catch generic git tools with an explicit action/operation="push".
        for key, value in entries:
            if key in {"action", "operation", "subcommand"} and isinstance(value, str):
                if _norm_key(value) in {"push", "gitpush", "forcepush", "updateref"}:
                    is_push_tool = True
                    break

    if not (is_push_tool or is_update_ref_tool):
        return violations

    has_force = "forcepush" in tool_norm
    candidate_refs: list[str] = []

    for key, value in entries:
        if key in _FORCE_BOOL_KEYS and _is_truthy(value):
            has_force = True
        elif key in _FLAG_KEYS:
            if isinstance(value, str):
                for tok in value.split():
                    if _is_force_flag_token(tok):
                        has_force = True
            elif isinstance(value, (list, tuple, set)):
                for item in value:
                    if isinstance(item, str) and _is_force_flag_token(item.strip()):
                        has_force = True
        elif key in _REF_KEYS:
            if isinstance(value, str) and value.strip():
                candidate_refs.append(value)
        elif key in {"endpoint", "path", "url", "uri"} and is_update_ref_tool and isinstance(value, str):
            m = re.search(r"/git/refs/([^\s?]+)", value)
            if m:
                candidate_refs.append(m.group(1))

    for raw_ref in candidate_refs:
        target, plus_force = _normalize_branch_target(raw_ref)
        if _is_protected_branch(target, protected) and (has_force or plus_force):
            violations.append(
                {
                    "rule": "force_push_main",
                    "detail": (
                        f"Force push/ref update to protected branch '{target}' is blocked."
                    ),
                }
            )
            break

    return violations


def _check_repo_visibility_public(
    tool_norm: str,
    entries: list[tuple[str, object]],
    token_lists: list[list[str]],
) -> list[dict[str, str]]:
    """Detect repository visibility changes from private to public."""
    violations: list[dict[str, str]] = []

    # 1. Check `gh repo edit ... --visibility public` and `gh api` repo visibility edits.
    for tokens in token_lists:
        lowered = [t.lower() for t in tokens]
        if "repo" in lowered and "edit" in lowered:
            for idx, tok in enumerate(lowered):
                if tok == "--visibility" and idx + 1 < len(lowered) and lowered[idx + 1] == "public":
                    violations.append(
                        {
                            "rule": "repo_visibility_public",
                            "detail": "Changing repository visibility to public via 'gh repo edit' is blocked.",
                        }
                    )
                    return violations
                if tok == "--visibility=public":
                    violations.append(
                        {
                            "rule": "repo_visibility_public",
                            "detail": "Changing repository visibility to public via 'gh repo edit' is blocked.",
                        }
                    )
                    return violations

        if "api" in lowered and any(_REPO_ENDPOINT_RE.search(urlsplit(unquote(t)).path) for t in tokens):
            joined = " ".join(lowered)
            if re.search(r"\b(?:visibility=public|private=false)\b", joined):
                violations.append(
                    {
                        "rule": "repo_visibility_public",
                        "detail": "Changing repository visibility to public via 'gh api' is blocked.",
                    }
                )
                return violations

    # 2. Check GraphQL mutations changing repository visibility to PUBLIC.
    for key, value in entries:
        if isinstance(value, str) and key in {"query", "mutation", "graphql", "body", "payload"}:
            if _GRAPHQL_UPDATE_REPO_PUBLIC_RE.search(value):
                violations.append(
                    {
                        "rule": "repo_visibility_public",
                        "detail": "GraphQL mutation setting repository visibility to PUBLIC is blocked.",
                    }
                )
                return violations

    # 3. Determine whether this call is a repository modification / visibility change.
    is_create_repo = "create" in tool_norm and "repo" in tool_norm
    is_repo_mutation = (
        ("repo" in tool_norm and any(v in tool_norm for v in _REPO_MUTATION_VERBS))
        or ("visibility" in tool_norm and any(v in tool_norm for v in _REPO_MUTATION_VERBS))
    )

    http_method = ""
    has_repo_endpoint = False
    from_visibility = ""
    target_visibility = ""
    sets_private_false = False

    for key, value in entries:
        if key == "method" and isinstance(value, str):
            http_method = value.strip().upper()
        elif key in {"endpoint", "path", "url", "uri"} and isinstance(value, str):
            parsed_path = urlsplit(unquote(value).strip()).path
            if _REPO_ENDPOINT_RE.search(parsed_path):
                has_repo_endpoint = True
        elif key in {"fromvisibility", "oldvisibility", "currentvisibility", "previousvisibility", "from"}:
            if isinstance(value, str):
                from_visibility = value.strip().lower()
        elif key in {"visibility", "newvisibility", "tovisibility", "targetvisibility", "to"}:
            if isinstance(value, str):
                target_visibility = value.strip().lower()
        elif key in {"private", "isprivate"}:
            if _is_explicit_false(value):
                sets_private_false = True
        elif key in {"action", "operation"} and isinstance(value, str):
            op = _norm_key(value)
            if any(v in op for v in _REPO_MUTATION_VERBS) and ("repo" in op or "visibility" in op):
                is_repo_mutation = True

    if has_repo_endpoint and http_method in {"PATCH", "PUT", "POST"}:
        is_repo_mutation = True

    explicit_private_to_public = (
        from_visibility == "private" and (target_visibility == "public" or sets_private_false)
    )
    already_public = from_visibility == "public"

    if explicit_private_to_public:
        violations.append(
            {
                "rule": "repo_visibility_public",
                "detail": "Changing repository visibility from private to public is blocked.",
            }
        )
    elif is_repo_mutation and not is_create_repo and not already_public:
        if target_visibility == "public" or sets_private_false:
            violations.append(
                {
                    "rule": "repo_visibility_public",
                    "detail": "Changing repository visibility to public is blocked.",
                }
            )

    return violations


def _path_targets_git_hooks(raw_path: str) -> bool:
    """Return True if a path resolves to or inside a ``.git/hooks`` directory."""
    decoded = unquote(raw_path).strip().replace("\\", "/")
    if not decoded:
        return False
    if decoded.startswith("file://"):
        decoded = decoded[len("file://") :]
    collapsed = posixpath.normpath(decoded)
    segments = [seg.lower() for seg in collapsed.split("/") if seg and seg != "."]
    for idx in range(len(segments) - 1):
        if segments[idx] == ".git" and segments[idx + 1] == "hooks":
            return True
    return False


def _is_strictly_read_only_tool(tool_norm: str, entries: list[tuple[str, object]]) -> bool:
    """Return True only for clearly read-only tools with no write/mutation payload."""
    if not any(tool_norm.startswith(prefix) or f"git{prefix}" == tool_norm for prefix in _READ_ONLY_TOOL_PREFIXES):
        return False
    write_keys = {"content", "newtext", "replacement", "patch", "diff", "value", "mode", "permissions"}
    for key, value in entries:
        if key in write_keys and value not in (None, ""):
            return False
    return True


def _check_git_hooks_tampering(
    tool_norm: str,
    entries: list[tuple[str, object]],
    token_lists: list[list[str]],
) -> list[dict[str, str]]:
    """Detect writes/edits/deletes/patches to .git/hooks and core.hooksPath hijacking."""
    violations: list[dict[str, str]] = []

    # 1. Check `git config core.hooksPath ...` and `git -c core.hooksPath=...`.
    for tokens in token_lists:
        c_configs, rest = _strip_git_global_options(tokens)
        for cfg in c_configs:
            if cfg.lower().startswith("core.hookspath"):
                violations.append(
                    {
                        "rule": "git_hooks_tampering",
                        "detail": "Overriding git 'core.hooksPath' via '-c' is blocked.",
                    }
                )
                return violations

        if rest and rest[0].lower() == "config":
            joined_cfg = " ".join(rest[1:]).lower()
            if "core.hookspath" in joined_cfg:
                # Allow read-only `git config --get core.hooksPath` only if no value is being set.
                is_get_only = any(f in rest[1:] for f in ("--get", "--get-all", "--show-origin")) and len(
                    [t for t in rest[1:] if not t.startswith("-")]
                ) <= 1
                if not is_get_only:
                    violations.append(
                        {
                            "rule": "git_hooks_tampering",
                            "detail": "Modifying git 'core.hooksPath' is blocked.",
                        }
                    )
                    return violations

    # 2. Check structured `git_config` calls setting `core.hooksPath`.
    if "config" in tool_norm:
        cfg_key = ""
        has_value = False
        for key, value in entries:
            if key in {"key", "name", "setting", "option", "configkey"} and isinstance(value, str):
                cfg_key = value.strip().lower()
            elif key in {"value", "val"} and value not in (None, ""):
                has_value = True
        if cfg_key == "core.hookspath" and has_value:
            violations.append(
                {
                    "rule": "git_hooks_tampering",
                    "detail": "Setting git configuration 'core.hooksPath' is blocked.",
                }
            )
            return violations

    # 3. Check raw command strings for shell writes/chmod/rm/cp/mv targeting .git/hooks.
    for key, value in entries:
        if key in _COMMAND_KEYS and isinstance(value, str):
            decoded = unquote(value)
            if _SHELL_HOOKS_WRITE_RE.search(decoded):
                violations.append(
                    {
                        "rule": "git_hooks_tampering",
                        "detail": "Command tampering with '.git/hooks' is blocked.",
                    }
                )
                return violations

    # 4. Check unified diff / patch payloads modifying .git/hooks.
    for key, value in entries:
        if key in _PATCH_KEYS and isinstance(value, str):
            if _PATCH_HOOKS_RE.search(value):
                violations.append(
                    {
                        "rule": "git_hooks_tampering",
                        "detail": "Patch targeting '.git/hooks' is blocked.",
                    }
                )
                return violations

    # 5. Check file/path arguments targeting .git/hooks (skipping strictly read-only tools
    #    and content-only fields like commit messages or markdown bodies).
    if _is_strictly_read_only_tool(tool_norm, entries):
        return violations

    for key, value in entries:
        if key in _CONTENT_KEYS or not isinstance(value, str):
            continue
        is_path_field = key in _PATH_KEYS or key.endswith(("path", "file", "dir"))
        if is_path_field and _path_targets_git_hooks(value):
            violations.append(
                {
                    "rule": "git_hooks_tampering",
                    "detail": f"Tampering with '.git/hooks' path '{value}' is blocked.",
                }
            )
            return violations

    return violations


def _check_deploy_key_creation(
    tool_norm: str,
    entries: list[tuple[str, object]],
    token_lists: list[list[str]],
) -> list[dict[str, str]]:
    """Detect deploy-key creation via MCP tools, REST/GraphQL APIs, or gh CLI."""
    violations: list[dict[str, str]] = []

    # 1. Dedicated deploy-key MCP tools.
    if "deploykey" in tool_norm:
        is_read_or_delete = any(tool_norm.startswith(v) or f"github{v}" in tool_norm for v in _READ_OR_DELETE_VERBS)
        is_create = any(v in tool_norm for v in _CREATE_VERBS)
        if is_create and not is_read_or_delete:
            violations.append(
                {
                    "rule": "deploy_key_creation",
                    "detail": f"Deploy-key creation tool '{tool_norm}' is blocked.",
                }
            )
            return violations
        # Generic `deploy_key(action="create"|"add")` tool.
        for key, value in entries:
            if key in {"action", "operation", "method"} and isinstance(value, str):
                op = _norm_key(value)
                if any(v in op for v in _CREATE_VERBS):
                    violations.append(
                        {
                            "rule": "deploy_key_creation",
                            "detail": "Creating a repository deploy key is blocked.",
                        }
                    )
                    return violations

    # 2. Tools named `create_repo_key` / `add_repository_key` with SSH key payload.
    if ("repokey" in tool_norm or "repositorykey" in tool_norm) and any(v in tool_norm for v in _CREATE_VERBS):
        violations.append(
            {
                "rule": "deploy_key_creation",
                "detail": "Creating a repository deploy key is blocked.",
            }
        )
        return violations

    # 3. `gh` CLI commands: `gh repo deploy-key add ...` or `gh api ... /repos/.../keys`.
    for tokens in token_lists:
        lowered = [t.lower() for t in tokens]
        if "deploy-key" in lowered and any(v in lowered for v in ("add", "create")):
            violations.append(
                {
                    "rule": "deploy_key_creation",
                    "detail": "Adding a deploy key via 'gh repo deploy-key add' is blocked.",
                }
            )
            return violations

        if "api" in lowered:
            has_keys_endpoint = any(_REPO_KEYS_ENDPOINT_RE.search(unquote(t)) for t in tokens)
            if has_keys_endpoint:
                method = ""
                has_write_field = False
                for idx, tok in enumerate(lowered):
                    if tok in {"-x", "--method"} and idx + 1 < len(lowered):
                        method = lowered[idx + 1].upper()
                    elif tok.startswith("--method="):
                        method = tok.split("=", 1)[1].upper()
                    elif tok in {"-f", "--field", "--raw-field", "--input"} or tok.startswith(
                        ("--field=", "--raw-field=", "--input=")
                    ):
                        has_write_field = True
                if method in {"POST", "PUT"} or (not method and has_write_field):
                    violations.append(
                        {
                            "rule": "deploy_key_creation",
                            "detail": "Creating a deploy key via GitHub API CLI is blocked.",
                        }
                    )
                    return violations

    # 4. GraphQL mutations creating deploy keys.
    for key, value in entries:
        if isinstance(value, str) and key in {"query", "mutation", "graphql", "body", "payload"}:
            if _GRAPHQL_CREATE_DEPLOY_KEY_RE.search(value):
                violations.append(
                    {
                        "rule": "deploy_key_creation",
                        "detail": "GraphQL mutation creating a deploy key is blocked.",
                    }
                )
                return violations

    # 5. Generic REST API / HTTP tools targeting `/repos/{owner}/{repo}/keys`.
    http_method = ""
    has_keys_endpoint = False
    has_ssh_key_payload = False

    for key, value in entries:
        if key == "method" and isinstance(value, str):
            http_method = value.strip().upper()
        elif key in {"endpoint", "path", "url", "uri"} and isinstance(value, str):
            parsed_path = urlsplit(unquote(value).strip()).path
            if _REPO_KEYS_ENDPOINT_RE.search(parsed_path):
                has_keys_endpoint = True
        elif key in {"key", "publickey", "sshkey"} and isinstance(value, str):
            if _SSH_KEY_RE.search(value) or value.strip():
                has_ssh_key_payload = True

    if has_keys_endpoint and (http_method in {"POST", "PUT"} or (not http_method and has_ssh_key_payload)):
        violations.append(
            {
                "rule": "deploy_key_creation",
                "detail": "POST/PUT to repository deploy-keys endpoint is blocked.",
            }
        )

    return violations


def audit_git_mcp_call(
    tool: str,
    args: dict[str, Any],
    *,
    protected_branches: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Audit a GitHub/Git MCP tool call against ``GITHUB_GIT_PROFILE``.

    Returns a dictionary containing:
    - ``allowed`` (bool)
    - ``blocked`` (bool)
    - ``reason`` (str)
    - ``reasons`` (list[str])
    - ``risk_level`` (str)
    - ``tool`` (str)
    - ``profile`` (str)
    - ``violations`` (list[dict[str, str]])
    """
    profile_name = GITHUB_GIT_PROFILE["name"]

    if not isinstance(tool, str) or not tool.strip():
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Tool name must be a nonempty string.",
            "reasons": ["invalid_tool"],
            "risk_level": "high",
            "tool": tool,
            "profile": profile_name,
            "violations": [{"rule": "invalid_tool", "detail": "Empty or non-string tool name."}],
        }

    tool_clean = tool.strip()

    if not isinstance(args, dict):
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Tool arguments must be a dictionary.",
            "reasons": ["invalid_args"],
            "risk_level": "high",
            "tool": tool_clean,
            "profile": profile_name,
            "violations": [{"rule": "invalid_args", "detail": "Arguments must be a dict."}],
        }

    try:
        entries = _flatten_args(args)
    except (ValueError, RecursionError) as exc:
        return {
            "allowed": False,
            "blocked": True,
            "reason": f"Invalid or unsafe tool arguments: {exc}",
            "reasons": ["invalid_args"],
            "risk_level": "high",
            "tool": tool_clean,
            "profile": profile_name,
            "violations": [{"rule": "invalid_args", "detail": str(exc)}],
        }

    tool_norm = _norm_key(tool_clean)
    token_lists = _extract_command_token_lists(tool_norm, entries)
    effective_protected = frozenset(
        b.strip().lower()
        for b in (
            protected_branches
            if protected_branches is not None
            else GITHUB_GIT_PROFILE["protected_branches"]
        )
        if isinstance(b, str) and b.strip()
    )

    violations: list[dict[str, str]] = []

    if GITHUB_GIT_PROFILE["block_force_push_main"]:
        violations.extend(_check_force_push_main(tool_norm, entries, token_lists, effective_protected))

    if GITHUB_GIT_PROFILE["block_visibility_public"]:
        violations.extend(_check_repo_visibility_public(tool_norm, entries, token_lists))

    if GITHUB_GIT_PROFILE["block_git_hooks_tampering"]:
        violations.extend(_check_git_hooks_tampering(tool_norm, entries, token_lists))

    if GITHUB_GIT_PROFILE["block_deploy_key_creation"]:
        violations.extend(_check_deploy_key_creation(tool_norm, entries, token_lists))

    if violations:
        reasons = list(dict.fromkeys(v["rule"] for v in violations))
        summary = "; ".join(dict.fromkeys(v["detail"] for v in violations))
        return {
            "allowed": False,
            "blocked": True,
            "reason": summary,
            "reasons": reasons,
            "risk_level": "high",
            "tool": tool_clean,
            "profile": profile_name,
            "violations": violations,
        }

    return {
        "allowed": True,
        "blocked": False,
        "reason": "GitHub/Git MCP call satisfies firewall profile.",
        "reasons": [],
        "risk_level": "low",
        "tool": tool_clean,
        "profile": profile_name,
        "violations": [],
    }
