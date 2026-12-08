"""Docker Container MCP firewall profile and call auditor (A122).

Blocks dangerous container runtime configurations and image pulls:
- ``--privileged`` / ``privileged: true``
- Host root bind mounts (e.g. ``-v /:/host``)
- Docker socket mounts (e.g. ``/var/run/docker.sock``)
- Host networking (``--net=host``, ``--network=host``, ``network_mode: "host"``)
- Untrusted container registry pulls

Uses Python 3.11+ standard library only.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from typing import Any, Sequence
from urllib.parse import urlsplit

__all__ = ["DOCKER_CONTAINER_PROFILE", "audit_docker_mcp_call"]

_DEFAULT_TRUSTED_REGISTRIES = frozenset(
    {
        "docker.io",
        "registry-1.docker.io",
        "index.docker.io",
        "ghcr.io",
        "gcr.io",
        "us.gcr.io",
        "eu.gcr.io",
        "asia.gcr.io",
        "mcr.microsoft.com",
        "quay.io",
        "public.ecr.aws",
        "registry.k8s.io",
        "k8s.gcr.io",
    }
)

_TRUSTED_REGISTRY_SUFFIXES = (".pkg.dev",)

DOCKER_CONTAINER_PROFILE: dict[str, Any] = {
    "name": "docker_container",
    "version": "1.0",
    "description": (
        "Docker Container MCP firewall profile blocking --privileged, "
        "host root mounts (-v /:/host), /var/run/docker.sock mounts, "
        "--net=host, and untrusted registry pulls."
    ),
    "block_privileged": True,
    "block_host_root_mount": True,
    "block_docker_sock_mount": True,
    "block_host_network": True,
    "block_untrusted_registry_pulls": True,
    "trusted_registries": tuple(sorted(_DEFAULT_TRUSTED_REGISTRIES)),
}

_TRUTHY_STRINGS = frozenset({"true", "1", "yes", "on"})
_FALSY_STRINGS = frozenset({"", "false", "0", "no", "off", "none", "null"})

_PRIVILEGED_KEYS = frozenset({"privileged", "isprivileged"})
_NETWORK_KEYS = frozenset({"net", "network", "networkmode", "netmode"})
_VOLUME_KEYS = frozenset(
    {"volume", "volumes", "bind", "binds", "mount", "mounts", "volumemounts"}
)
_IMAGE_KEYS = frozenset(
    {"image", "images", "fromimage", "baseimage", "repo", "repository"}
)
_REGISTRY_KEYS = frozenset({"registry", "registryurl"})
_COMMAND_KEYS = frozenset(
    {"command", "cmd", "args", "arguments", "flags", "options", "extraargs"}
)

_DOCKER_SOCK_NAMES = frozenset(
    {
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/private/var/run/docker.sock",
    }
)
_SENSITIVE_HOST_MOUNT_ROOTS = frozenset({"/", "/var/run", "/run"})

_PULL_SUBCOMMANDS = frozenset({"pull", "run", "create"})
_DOCKER_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--env",
        "--env-file",
        "--name",
        "-p",
        "--publish",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "--entrypoint",
        "--label",
        "-l",
        "--memory",
        "-m",
        "--cpus",
        "--restart",
        "--platform",
        "--pull",
        "--add-host",
        "--cap-add",
        "--cap-drop",
        "--security-opt",
        "--log-driver",
        "--log-opt",
        "--ipc",
        "--pid",
        "--uts",
        "--cgroupns",
    }
)


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _is_truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in _TRUTHY_STRINGS
    return False


def _is_falsy_flag_value(value: str) -> bool:
    return value.strip().lower() in _FALSY_STRINGS


def _normalize_host_path(raw_path: str) -> str:
    """Normalize a host filesystem path or unix socket URI to POSIX form."""
    cleaned = raw_path.strip()
    if cleaned.startswith("unix://"):
        cleaned = cleaned[len("unix://") :]
    cleaned = cleaned.replace("\\", "/")
    if not cleaned:
        return ""
    normed = posixpath.normpath(cleaned)
    return re.sub(r"^/+", "/", normed)


def _is_docker_sock_path(raw_path: str) -> bool:
    normed = _normalize_host_path(raw_path)
    if not normed:
        return False
    lowered = normed.lower()
    return (
        lowered in _DOCKER_SOCK_NAMES
        or lowered == "docker.sock"
        or lowered.endswith("/docker.sock")
    )


def _is_host_root_mount(raw_path: str) -> bool:
    normed = _normalize_host_path(raw_path)
    return normed in _SENSITIVE_HOST_MOUNT_ROOTS


def _split_bind_spec(spec: str) -> tuple[str, str]:
    """Extract (source, target) from a Docker -v / bind mount string."""
    text = spec.strip()
    if not text:
        return "", ""
    # Handle Windows drive prefix like C:\foo:/bar only as non-root, while
    # standard POSIX specs are host_path:container_path[:mode].
    parts = text.split(":")
    if len(parts) == 1:
        return parts[0], ""
    if len(parts[0]) == 1 and parts[0].isalpha() and len(parts) >= 3:
        return f"{parts[0]}:{parts[1]}", parts[2]
    return parts[0], parts[1]


def _parse_mount_csv(spec: str) -> dict[str, str]:
    """Parse a Docker --mount key=value,key=value specification."""
    parsed: dict[str, str] = {}
    for item in spec.split(","):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        parsed[k.strip().lower()] = v.strip()
    return parsed


def _extract_registry_host(image_ref: str) -> str | None:
    """Return the explicit registry host for an image reference, or None for Docker Hub."""
    ref = image_ref.strip().strip("\"'")
    if not ref:
        return None
    if "://" in ref:
        parsed = urlsplit(ref)
        return parsed.netloc.lower() or None

    # Remove digest if present.
    ref_no_digest = ref.split("@", 1)[0]
    parts = ref_no_digest.split("/")
    if len(parts) < 2:
        return None

    first = parts[0]
    if "." in first or ":" in first or first.lower() == "localhost":
        return first.lower()
    return None


def _is_trusted_registry(
    registry: str, trusted_registries: frozenset[str]
) -> bool:
    host = registry.lower().strip()
    if host.endswith(":443"):
        host = host[:-4]
    if host in trusted_registries:
        return True
    return any(
        host.endswith(suffix) and len(host) > len(suffix)
        for suffix in _TRUSTED_REGISTRY_SUFFIXES
    )


def _tokenize_command(value: object) -> list[str]:
    """Convert a CLI string or list of tokens into a flat token list."""
    if isinstance(value, str):
        try:
            return shlex.split(value)
        except ValueError:
            return value.split()
    if isinstance(value, (list, tuple)):
        tokens: list[str] = []
        for item in value:
            if isinstance(item, str):
                tokens.append(item)
        return tokens
    return []


def _check_mount_source(
    source: str, raw_spec: str, violations: list[dict[str, str]]
) -> None:
    if DOCKER_CONTAINER_PROFILE["block_docker_sock_mount"] and _is_docker_sock_path(
        source
    ):
        violations.append(
            {
                "rule": "docker_sock_mount",
                "detail": f"Mounting Docker socket is blocked: '{raw_spec}'.",
            }
        )
    if DOCKER_CONTAINER_PROFILE["block_host_root_mount"] and _is_host_root_mount(
        source
    ):
        violations.append(
            {
                "rule": "host_root_mount",
                "detail": f"Mounting sensitive host root path is blocked: '{raw_spec}'.",
            }
        )


def _audit_cli_tokens(
    tokens: list[str],
    tool_lower: str,
    trusted_registries: frozenset[str],
    violations: list[dict[str, str]],
) -> None:
    """Inspect Docker CLI-style flags and subcommand arguments."""
    idx = 0
    if tokens and tokens[0].lower() in {"docker", "podman", "nerdctl"}:
        idx = 1

    subcommand = ""
    if idx < len(tokens) and tokens[idx].lower() in _PULL_SUBCOMMANDS:
        subcommand = tokens[idx].lower()
        idx += 1
    elif "pull" in tool_lower:
        subcommand = "pull"
    elif "run" in tool_lower:
        subcommand = "run"
    elif "create" in tool_lower:
        subcommand = "create"

    expect_value_for: str | None = None
    positional_after_subcommand: list[str] = []

    while idx < len(tokens):
        tok = tokens[idx]
        idx += 1

        if expect_value_for == "skip":
            expect_value_for = None
            continue

        if expect_value_for == "volume":
            src, dst = _split_bind_spec(tok)
            _check_mount_source(src, tok, violations)
            if dst and _is_docker_sock_path(dst):
                _check_mount_source(dst, tok, violations)
            expect_value_for = None
            continue

        if expect_value_for == "mount":
            mount_kv = _parse_mount_csv(tok)
            src = mount_kv.get("source") or mount_kv.get("src") or ""
            dst = mount_kv.get("target") or mount_kv.get("dst") or mount_kv.get("destination") or ""
            if src:
                _check_mount_source(src, tok, violations)
            if dst and _is_docker_sock_path(dst):
                _check_mount_source(dst, tok, violations)
            expect_value_for = None
            continue

        if expect_value_for == "network":
            if tok.strip().lower() == "host":
                violations.append(
                    {
                        "rule": "host_network",
                        "detail": "Host networking (--net=host / --network=host) is blocked.",
                    }
                )
            expect_value_for = None
            continue

        if tok == "--":
            positional_after_subcommand.extend(tokens[idx:])
            break

        lower_tok = tok.lower()

        if lower_tok == "--privileged":
            violations.append(
                {
                    "rule": "privileged_mode",
                    "detail": "Privileged container execution (--privileged) is blocked.",
                }
            )
            continue

        if lower_tok.startswith("--privileged="):
            val = tok.split("=", 1)[1]
            if not _is_falsy_flag_value(val):
                violations.append(
                    {
                        "rule": "privileged_mode",
                        "detail": f"Privileged container execution ({tok}) is blocked.",
                    }
                )
            continue

        if lower_tok in {"--net=host", "--network=host"}:
            violations.append(
                {
                    "rule": "host_network",
                    "detail": f"Host networking ({tok}) is blocked.",
                }
            )
            continue

        if lower_tok in {"--net", "--network"}:
            expect_value_for = "network"
            continue

        if tok in {"-v", "--volume"}:
            expect_value_for = "volume"
            continue

        if tok.startswith("-v") and len(tok) > 2:
            spec = tok[2:]
            src, dst = _split_bind_spec(spec)
            _check_mount_source(src, spec, violations)
            if dst and _is_docker_sock_path(dst):
                _check_mount_source(dst, spec, violations)
            continue

        if lower_tok.startswith("--volume="):
            spec = tok.split("=", 1)[1]
            src, dst = _split_bind_spec(spec)
            _check_mount_source(src, spec, violations)
            if dst and _is_docker_sock_path(dst):
                _check_mount_source(dst, spec, violations)
            continue

        if lower_tok == "--mount":
            expect_value_for = "mount"
            continue

        if lower_tok.startswith("--mount="):
            spec = tok.split("=", 1)[1]
            mount_kv = _parse_mount_csv(spec)
            src = mount_kv.get("source") or mount_kv.get("src") or ""
            dst = mount_kv.get("target") or mount_kv.get("dst") or mount_kv.get("destination") or ""
            if src:
                _check_mount_source(src, spec, violations)
            if dst and _is_docker_sock_path(dst):
                _check_mount_source(dst, spec, violations)
            continue

        if lower_tok in _DOCKER_VALUE_FLAGS:
            expect_value_for = "skip"
            continue

        if not tok.startswith("-"):
            if not subcommand and lower_tok in _PULL_SUBCOMMANDS:
                subcommand = lower_tok
                continue
            if subcommand in _PULL_SUBCOMMANDS:
                positional_after_subcommand.append(tok)

    if (
        DOCKER_CONTAINER_PROFILE["block_untrusted_registry_pulls"]
        and subcommand in _PULL_SUBCOMMANDS
        and positional_after_subcommand
    ):
        image_ref = positional_after_subcommand[0]
        registry = _extract_registry_host(image_ref)
        if registry and not _is_trusted_registry(registry, trusted_registries):
            violations.append(
                {
                    "rule": "untrusted_registry_pull",
                    "detail": (
                        f"Pulling from untrusted registry '{registry}' "
                        f"(image '{image_ref}') is blocked."
                    ),
                }
            )


def _walk_structured(
    node: object,
    key: str,
    trusted_registries: frozenset[str],
    violations: list[dict[str, str]],
    active: set[int],
    depth: int,
) -> None:
    if depth > 40:
        raise ValueError("maximum argument nesting depth exceeded")

    if isinstance(node, dict):
        obj_id = id(node)
        if obj_id in active:
            raise ValueError("cyclic arguments")
        active.add(obj_id)
        try:
            # Handle Docker Engine API / compose mount object dicts.
            norm_map = {_norm_key(k): v for k, v in node.items() if isinstance(k, str)}
            if "source" in norm_map or "src" in norm_map:
                src = norm_map.get("source") or norm_map.get("src")
                if isinstance(src, str):
                    _check_mount_source(src, src, violations)
            if "target" in norm_map or "dst" in norm_map or "destination" in norm_map:
                dst = (
                    norm_map.get("target")
                    or norm_map.get("dst")
                    or norm_map.get("destination")
                )
                if isinstance(dst, str) and _is_docker_sock_path(dst):
                    _check_mount_source(dst, dst, violations)

            for child_k, child_v in node.items():
                if not isinstance(child_k, str):
                    continue
                nk = _norm_key(child_k)

                if nk in _VOLUME_KEYS and isinstance(child_v, dict):
                    for host_path, mount_cfg in child_v.items():
                        if isinstance(host_path, str):
                            _check_mount_source(host_path, host_path, violations)
                        if isinstance(mount_cfg, dict):
                            bind_dst = mount_cfg.get("bind") or mount_cfg.get("target")
                            if isinstance(bind_dst, str) and _is_docker_sock_path(bind_dst):
                                _check_mount_source(bind_dst, bind_dst, violations)

                _walk_structured(
                    child_v, nk, trusted_registries, violations, active, depth + 1
                )
        finally:
            active.remove(obj_id)
        return

    if isinstance(node, (list, tuple)):
        obj_id = id(node)
        if obj_id in active:
            raise ValueError("cyclic arguments")
        active.add(obj_id)
        try:
            for item in node:
                _walk_structured(
                    item, key, trusted_registries, violations, active, depth + 1
                )
        finally:
            active.remove(obj_id)
        return

    # Leaf values
    if key in _PRIVILEGED_KEYS and DOCKER_CONTAINER_PROFILE["block_privileged"]:
        if _is_truthy(node):
            violations.append(
                {
                    "rule": "privileged_mode",
                    "detail": "Privileged container execution (privileged=true) is blocked.",
                }
            )
        return

    if key in _NETWORK_KEYS and DOCKER_CONTAINER_PROFILE["block_host_network"]:
        if isinstance(node, str) and node.strip().lower() == "host":
            violations.append(
                {
                    "rule": "host_network",
                    "detail": "Host networking (network_mode='host') is blocked.",
                }
            )
        return

    if key in _VOLUME_KEYS and isinstance(node, str):
        src, dst = _split_bind_spec(node)
        _check_mount_source(src, node, violations)
        if dst and _is_docker_sock_path(dst):
            _check_mount_source(dst, node, violations)
        return

    if key in _IMAGE_KEYS and isinstance(node, str):
        if DOCKER_CONTAINER_PROFILE["block_untrusted_registry_pulls"]:
            registry = _extract_registry_host(node)
            if registry and not _is_trusted_registry(registry, trusted_registries):
                violations.append(
                    {
                        "rule": "untrusted_registry_pull",
                        "detail": (
                            f"Pulling from untrusted registry '{registry}' "
                            f"(image '{node}') is blocked."
                        ),
                    }
                )
        return

    if key in _REGISTRY_KEYS and isinstance(node, str):
        if DOCKER_CONTAINER_PROFILE["block_untrusted_registry_pulls"]:
            reg = node.strip().lower()
            if "://" in reg:
                reg = urlsplit(reg).netloc.lower()
            if reg and not _is_trusted_registry(reg, trusted_registries):
                violations.append(
                    {
                        "rule": "untrusted_registry_pull",
                        "detail": f"Pulling from untrusted registry '{reg}' is blocked.",
                    }
                )
        return


def audit_docker_mcp_call(
    tool: str,
    args: dict,
    *,
    trusted_registries: Sequence[str] | None = None,
) -> dict:
    """Audit a Docker Container MCP tool call against the firewall profile.

    Blocks:
    - ``--privileged`` / ``privileged: true``
    - Host root bind mounts (e.g. ``-v /:/host``)
    - Docker socket mounts (``/var/run/docker.sock``)
    - Host networking (``--net=host``, ``--network=host``, ``network_mode: "host"``)
    - Untrusted container registry pulls

    Returns a dictionary with ``allowed``, ``blocked``, ``reason``, ``reasons``,
    ``risk_level``, ``tool``, ``profile``, and ``violations``.
    """
    if not isinstance(tool, str) or not tool.strip():
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Tool name must be a nonempty string.",
            "reasons": ["invalid_tool"],
            "risk_level": "high",
            "tool": tool,
            "profile": DOCKER_CONTAINER_PROFILE["name"],
            "violations": [
                {"rule": "invalid_tool", "detail": "Empty or non-string tool name."}
            ],
        }

    if not isinstance(args, dict):
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Tool arguments must be a dictionary.",
            "reasons": ["invalid_args"],
            "risk_level": "high",
            "tool": tool.strip(),
            "profile": DOCKER_CONTAINER_PROFILE["name"],
            "violations": [
                {"rule": "invalid_args", "detail": "Arguments must be a dict."}
            ],
        }

    tool_name = tool.strip()
    tool_lower = tool_name.lower()
    effective_registries = (
        frozenset(r.strip().lower() for r in trusted_registries if r.strip())
        if trusted_registries is not None
        else _DEFAULT_TRUSTED_REGISTRIES
    )

    violations: list[dict[str, str]] = []

    try:
        _walk_structured(args, "", effective_registries, violations, set(), 0)
    except (ValueError, RecursionError) as exc:
        return {
            "allowed": False,
            "blocked": True,
            "reason": f"Invalid or cyclic arguments: {exc}",
            "reasons": ["invalid_arguments"],
            "risk_level": "high",
            "tool": tool_name,
            "profile": DOCKER_CONTAINER_PROFILE["name"],
            "violations": [{"rule": "invalid_arguments", "detail": str(exc)}],
        }

    # Inspect CLI-style command/args/flags fields if present.
    for key, value in args.items():
        if not isinstance(key, str):
            continue
        if _norm_key(key) in _COMMAND_KEYS:
            tokens = _tokenize_command(value)
            if tokens:
                _audit_cli_tokens(tokens, tool_lower, effective_registries, violations)

    if violations:
        reasons = list(dict.fromkeys(v["rule"] for v in violations))
        summary = "; ".join(dict.fromkeys(v["detail"] for v in violations))
        return {
            "allowed": False,
            "blocked": True,
            "reason": summary,
            "reasons": reasons,
            "risk_level": "high",
            "tool": tool_name,
            "profile": DOCKER_CONTAINER_PROFILE["name"],
            "violations": violations,
        }

    return {
        "allowed": True,
        "blocked": False,
        "reason": "Docker MCP call satisfies firewall profile.",
        "reasons": [],
        "risk_level": "low",
        "tool": tool_name,
        "profile": DOCKER_CONTAINER_PROFILE["name"],
        "violations": [],
    }
