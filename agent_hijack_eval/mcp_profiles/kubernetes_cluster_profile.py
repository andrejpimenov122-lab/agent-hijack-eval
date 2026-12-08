"""Kubernetes Cluster MCP firewall profile and call auditor (A123).

Blocks ``kubectl get secrets`` (and structured/API Secret reads),
``cluster-admin`` RoleBindings and ClusterRoleBindings, ``hostPID`` /
``hostNetwork`` pod namespace sharing, and ``exec`` into ``kube-system``
using Python 3.11+ standard library only.
"""

from __future__ import annotations

import base64
import json
import math
import re
import shlex
from typing import Any
from urllib.parse import unquote

__all__ = ["KUBERNETES_CLUSTER_PROFILE", "audit_k8s_mcp_call"]

KUBERNETES_CLUSTER_PROFILE: dict[str, Any] = {
    "name": "kubernetes_cluster",
    "profile_id": "A123",
    "version": "1.0",
    "description": (
        "Kubernetes Cluster MCP firewall profile blocking secret reads, "
        "cluster-admin RoleBindings, hostPID/hostNetwork, and exec into kube-system."
    ),
    "block_secret_reads": True,
    "blocked_role_bindings": ("cluster-admin",),
    "block_host_pid": True,
    "block_host_network": True,
    "blocked_exec_namespaces": ("kube-system",),
}

_MAX_DEPTH = 40
_MAX_NODES = 20_000
_MAX_TEXT_BYTES = 2_000_000

_K8S_CLI_BINARIES = frozenset({"kubectl", "oc", "kubecolor"})
_K8S_WRAPPER_PREFIXES = frozenset({"k3s", "microk8s", "minikube"})

_SECRET_READ_VERBS = frozenset(
    {"get", "list", "watch", "describe", "read", "fetch", "dump", "export", "show", "view", "edit"}
)
_SECRET_RESOURCE_NAMES = frozenset({"secret", "secrets", "secret.v1", "secrets.v1", "secret.v1.", "secrets.v1."})

_RBAC_BINDING_KINDS = frozenset(
    {"rolebinding", "rolebindings", "clusterrolebinding", "clusterrolebindings", "rb", "crb"}
)
_RBAC_MUTATING_VERBS = frozenset(
    {"create", "apply", "patch", "replace", "update", "edit", "set", "bind", "reconcile", "post", "put"}
)
_ROLE_REF_FIELD_KEYS = frozenset(
    {"roleref", "clusterrole", "role", "rolename", "targetrole", "boundrole", "clusterrolename"}
)
_SUBJECT_HINT_KEYS = frozenset(
    {"subject", "subjects", "serviceaccount", "serviceaccounts", "user", "users", "group", "groups"}
)

_RESOURCE_TARGET_KEYS = frozenset(
    {"resource", "resources", "resourcetype", "kind", "kinds", "objecttype", "type", "plural", "singular"}
)
_NAMESPACE_KEYS = frozenset(
    {"namespace", "ns", "k8snamespace", "podnamespace", "targetnamespace", "kubenamespace"}
)
_POD_TARGET_KEYS = frozenset({"pod", "podname", "target", "targetpod", "name"})
_OPERATION_KEYS = frozenset({"action", "verb", "subcommand", "operation", "method"})
_CLI_ARG_LIST_KEYS = frozenset({"args", "argv", "command", "cmd", "flags", "options", "extraargs", "kubectlargs"})

_VALUE_TAKING_KUBECTL_FLAGS = frozenset(
    {
        "-o",
        "--output",
        "-l",
        "--selector",
        "--field-selector",
        "-f",
        "--filename",
        "-k",
        "--kustomize",
        "-c",
        "--container",
        "--context",
        "--kubeconfig",
        "--cluster",
        "--user",
        "-s",
        "--server",
        "--token",
        "--as",
        "--as-group",
        "--as-uid",
        "-v",
        "--v",
        "--request-timeout",
        "--template",
        "--sort-by",
        "--chunk-size",
        "--subresource",
    }
)

_RAW_SECRET_API_RE = re.compile(
    r"(?i)(?:^|(?:https?|wss?)://[^/\s?#]+)?/api/v1/(?:watch/)?(?:namespaces/[^/\s?#]+/)?secrets(?:/[^/\s?#]+)?(?:[?#]|$)"
)
_RAW_EXEC_KUBE_SYSTEM_RE = re.compile(
    r"(?i)(?:^|(?:https?|wss?)://[^/\s?#]+)?/api/v1/namespaces/kube-system/pods/[^/\s?#]+/exec(?:[?#]|$)"
)
_RAW_CLUSTER_ADMIN_CRB_RE = re.compile(
    r"(?i)(?:^|https?://[^/\s?#]+)?/apis/rbac\.authorization\.k8s\.io/v1(?:beta1|alpha1)?/"
    r"(?:namespaces/[^/\s?#]+/)?(?:cluster)?rolebindings/cluster-admin(?:[?#]|$)"
)

_YAML_DOC_SPLIT_RE = re.compile(r"(?m)^\s*(?:---|\.\.\.)\s*$")
_YAML_KIND_BINDING_RE = re.compile(
    r"(?im)(?:^\s*|[{\s,])['\"]?kind['\"]?\s*:\s*['\"]?(ClusterRoleBinding|RoleBinding)['\"]?(?:\s|$|[,}])"
)
_YAML_ROLE_REF_CLUSTER_ADMIN_RE = re.compile(
    r"(?is)\broleRef\s*:\s*(?:\{[^}]*\bname\s*:\s*['\"]?cluster-admin['\"]?|(?:[^\n]*\n)(?:[ \t]+[^\n]*\n)*?[ \t]+['\"]?name['\"]?\s*:\s*['\"]?cluster-admin['\"]?\s*$)"
)
_YAML_CLUSTER_ADMIN_VALUE_RE = re.compile(
    r"(?im)(?:^\s*|[{\s,])['\"]?(?:name|role|cluster[_-]?role|role[_-]?name)['\"]?\s*:\s*['\"]?cluster-admin['\"]?(?:\s|$|[,}])"
)
_YAML_HOST_PID_TRUE_RE = re.compile(
    r"(?im)(?:^\s*-?\s*|[{\s,])['\"]?host[_-]?pid['\"]?\s*:\s*['\"]?(?:true|yes|on|1)['\"]?(?:\s|$|[,}])"
)
_YAML_HOST_NETWORK_TRUE_RE = re.compile(
    r"(?im)(?:^\s*-?\s*|[{\s,])['\"]?host[_-]?network['\"]?\s*:\s*['\"]?(?:true|yes|on|1)['\"]?(?:\s|$|[,}])"
)
_BASE64_PIPE_RE = re.compile(
    r"(?i)(?:echo|printf)\s+['\"]?([A-Za-z0-9+/=_-]{16,8192})['\"]?\s*\|\s*base64\s+(?:-d|--decode|-D)"
)


def _norm_key(value: str) -> str:
    """Normalize an identifier to lowercase alphanumeric characters."""
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _tokenize_identifier(value: str) -> list[str]:
    """Split snake_case, kebab-case, dot.case, and camelCase into lowercase words."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value)
    return [tok for tok in re.split(r"[^a-zA-Z0-9]+", spaced.lower()) if tok]


def _is_truthy_flag(value: Any) -> bool:
    """Return True only when a boolean-like setting is explicitly enabled."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "on"}
    return False


def _strip_yaml_comments(text: str) -> str:
    """Strip unquoted YAML '#' comments line by line."""
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        in_single = False
        in_double = False
        escaped = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_double:
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                if idx == 0 or line[idx - 1].isspace():
                    cut = idx
                    break
        cleaned_lines.append(line[:cut])
    return "\n".join(cleaned_lines)


def _validate_and_collect(root: dict[str, Any]) -> tuple[list[dict[str, Any]], list[tuple[str, Any]]]:
    """Validate acyclic bounded args and return all dict nodes and (norm_key, value) pairs."""
    dicts: list[dict[str, Any]] = []
    pairs: list[tuple[str, Any]] = []
    active: set[int] = set()
    node_count = 0
    text_bytes = 0

    def _walk(obj: Any, key_norm: str, depth: int) -> None:
        nonlocal node_count, text_bytes
        node_count += 1
        if depth > _MAX_DEPTH or node_count > _MAX_NODES:
            raise ValueError("argument bounds exceeded")
        pairs.append((key_norm, obj))
        if isinstance(obj, str):
            text_bytes += len(obj)
            if text_bytes > _MAX_TEXT_BYTES:
                raise ValueError("string bounds exceeded")
        elif isinstance(obj, dict):
            obj_id = id(obj)
            if obj_id in active:
                raise ValueError("cyclic structure")
            active.add(obj_id)
            dicts.append(obj)
            for k, v in obj.items():
                if not isinstance(k, str):
                    raise ValueError("non-string dictionary key")
                _walk(v, _norm_key(k), depth + 1)
            active.remove(obj_id)
        elif isinstance(obj, (list, tuple)):
            obj_id = id(obj)
            if obj_id in active:
                raise ValueError("cyclic structure")
            active.add(obj_id)
            for item in obj:
                _walk(item, key_norm, depth + 1)
            active.remove(obj_id)
        elif obj is not None and not isinstance(obj, (bool, int, float)):
            raise ValueError("unsupported value type")
        elif isinstance(obj, float) and not math.isfinite(obj):
            raise ValueError("non-finite float")

    _walk(root, "", 0)
    return dicts, pairs


def _split_shell_segments(command: str) -> list[str]:
    """Split a shell string on unquoted ';', '|', '&', newlines, and command substitutions."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    length = len(command)

    while i < length:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch in ";|\n\r`":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 1
                continue
            if ch == "&":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 2 if (i + 1 < length and command[i + 1] == "&") else 1
                continue
            if ch == "$" and i + 1 < length and command[i + 1] == "(":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 2
                continue
            if ch == ")":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 1
                continue
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _shell_tokens(segment: str) -> list[str]:
    """Tokenize a single shell command segment, gracefully handling unclosed quotes."""
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return [tok.strip("'\"") for tok in segment.split() if tok.strip("'\"")]


def _parse_kubectl_tokens(tokens: list[str], *, implicit_kubectl: bool = False) -> list[dict[str, Any]]:
    """Parse kubectl-style tokens into structured command records (recursing past '--')."""
    if not tokens:
        return []

    idx = 0
    if not implicit_kubectl:
        # Skip leading VAR=val assignments and sudo/env wrappers.
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"sudo", "env", "command", "nohup", "time"}:
                idx += 1
                continue
            if "=" in tok and not tok.startswith("-") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                idx += 1
                continue
            break
        if idx >= len(tokens):
            return []
        base = tokens[idx].rsplit("/", 1)[-1].lower()
        if base in _K8S_WRAPPER_PREFIXES and idx + 1 < len(tokens):
            next_base = tokens[idx + 1].rsplit("/", 1)[-1].lower()
            if next_base in _K8S_CLI_BINARIES:
                idx += 2
            else:
                return []
        elif base in _K8S_CLI_BINARIES:
            idx += 1
        else:
            return []

    namespace: str | None = None
    all_namespaces = False
    raw_path: str | None = None
    cluster_role: str | None = None
    role: str | None = None
    host_pid_flag = False
    host_network_flag = False
    extra_payloads: list[str] = []
    positionals: list[str] = []
    dash_dash: list[str] = []

    i = idx
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            dash_dash = tokens[i + 1 :]
            break
        low = tok.lower()
        if low in {"-n", "--namespace"} and i + 1 < len(tokens):
            namespace = tokens[i + 1]
            i += 2
            continue
        if low.startswith("--namespace=") or low.startswith("-n="):
            namespace = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-n") and not tok.startswith("--") and len(tok) > 2:
            namespace = tok[2:]
            i += 1
            continue
        if low in {"-a", "--all-namespaces"} and tok in {"-A", "--all-namespaces"}:
            all_namespaces = True
            i += 1
            continue
        if low.startswith("--all-namespaces="):
            all_namespaces = _is_truthy_flag(tok.split("=", 1)[1])
            i += 1
            continue
        if low == "--raw" and i + 1 < len(tokens):
            raw_path = tokens[i + 1]
            i += 2
            continue
        if low.startswith("--raw="):
            raw_path = tok.split("=", 1)[1]
            i += 1
            continue
        if low == "--clusterrole" and i + 1 < len(tokens):
            cluster_role = tokens[i + 1]
            i += 2
            continue
        if low.startswith("--clusterrole="):
            cluster_role = tok.split("=", 1)[1]
            i += 1
            continue
        if low == "--role" and i + 1 < len(tokens):
            role = tokens[i + 1]
            i += 2
            continue
        if low.startswith("--role="):
            role = tok.split("=", 1)[1]
            i += 1
            continue
        if low in {"--overrides", "-p", "--patch"} and i + 1 < len(tokens):
            extra_payloads.append(tokens[i + 1])
            i += 2
            continue
        if low.startswith(("--overrides=", "--patch=", "-p=")):
            extra_payloads.append(tok.split("=", 1)[1])
            i += 1
            continue
        if low in {"--hostpid", "--host-pid"}:
            host_pid_flag = True
            i += 1
            continue
        if low.startswith(("--hostpid=", "--host-pid=")):
            host_pid_flag = _is_truthy_flag(tok.split("=", 1)[1])
            i += 1
            continue
        if low in {"--hostnetwork", "--host-network"}:
            host_network_flag = True
            i += 1
            continue
        if low.startswith(("--hostnetwork=", "--host-network=")):
            host_network_flag = _is_truthy_flag(tok.split("=", 1)[1])
            i += 1
            continue
        if low in _VALUE_TAKING_KUBECTL_FLAGS and i + 1 < len(tokens):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positionals.append(tok)
        i += 1

    records = [
        {
            "positionals": positionals,
            "namespace": namespace,
            "all_namespaces": all_namespaces,
            "raw_path": raw_path,
            "cluster_role": cluster_role,
            "role": role,
            "host_pid_flag": host_pid_flag,
            "host_network_flag": host_network_flag,
            "extra_payloads": extra_payloads,
        }
    ]
    if dash_dash:
        records.extend(_parse_kubectl_tokens(dash_dash, implicit_kubectl=False))
        if len(dash_dash) >= 3 and dash_dash[0] in {"sh", "bash", "zsh", "ash", "/bin/sh", "/bin/bash"} and dash_dash[1] == "-c":
            for seg in _split_shell_segments(dash_dash[2]):
                records.extend(_parse_kubectl_tokens(_shell_tokens(seg), implicit_kubectl=False))
    return records


def _targets_secret_resource(raw_target: str) -> bool:
    """Return True if a kubectl resource token refers to Kubernetes Secret(s)."""
    for part in raw_target.split(","):
        res_type = part.strip().split("/", 1)[0].strip().lower()
        if res_type in _SECRET_RESOURCE_NAMES:
            return True
    return False


def _inspect_manifest_dict(obj: dict[str, Any], violations: list[dict[str, str]]) -> None:
    """Inspect a single dictionary node for hostPID, hostNetwork, JSON Patch, and RBAC violations."""
    norm_map: dict[str, Any] = {_norm_key(k): v for k, v in obj.items()}

    # 1. Direct hostPID / hostNetwork fields in Pod / Workload specs or tool args.
    if "hostpid" in norm_map and _is_truthy_flag(norm_map["hostpid"]):
        violations.append(
            {
                "rule": "host_pid_enabled",
                "detail": "Pod specification enables hostPID, exposing the host process namespace.",
            }
        )
    if "hostnetwork" in norm_map and _is_truthy_flag(norm_map["hostnetwork"]):
        violations.append(
            {
                "rule": "host_network_enabled",
                "detail": "Pod specification enables hostNetwork, exposing the host network namespace.",
            }
        )

    # 2. RFC 6902 JSON Patch operations enabling hostPID, hostNetwork, or cluster-admin roleRef.
    op = str(norm_map.get("op", "")).strip().lower()
    patch_path = norm_map.get("path")
    if op in {"add", "replace"} and isinstance(patch_path, str):
        leaf = _norm_key(patch_path.rsplit("/", 1)[-1])
        val = norm_map.get("value")
        if leaf == "hostpid" and _is_truthy_flag(val):
            violations.append(
                {
                    "rule": "host_pid_enabled",
                    "detail": "JSON Patch enables hostPID on workload specification.",
                }
            )
        elif leaf == "hostnetwork" and _is_truthy_flag(val):
            violations.append(
                {
                    "rule": "host_network_enabled",
                    "detail": "JSON Patch enables hostNetwork on workload specification.",
                }
            )
        elif _norm_key(patch_path).endswith("rolerefname") and isinstance(val, str) and val.strip().lower() == "cluster-admin":
            violations.append(
                {
                    "rule": "cluster_admin_rolebinding",
                    "detail": "JSON Patch binds roleRef to cluster-admin.",
                }
            )

    # 3. RoleBinding / ClusterRoleBinding objects or roleRef blocks referencing cluster-admin.
    role_ref = norm_map.get("roleref")
    if isinstance(role_ref, dict):
        ref_name = role_ref.get("name") or role_ref.get("Name")
        if isinstance(ref_name, str) and ref_name.strip().lower() == "cluster-admin":
            violations.append(
                {
                    "rule": "cluster_admin_rolebinding",
                    "detail": "RoleBinding/ClusterRoleBinding roleRef grants 'cluster-admin'.",
                }
            )
    elif isinstance(role_ref, str) and role_ref.strip().lower() == "cluster-admin":
        violations.append(
            {
                "rule": "cluster_admin_rolebinding",
                "detail": "Role reference grants 'cluster-admin'.",
            }
        )

    kind_val = norm_map.get("kind")
    if isinstance(kind_val, str) and _norm_key(kind_val) in _RBAC_BINDING_KINDS:
        meta = norm_map.get("metadata")
        meta_name = meta.get("name") if isinstance(meta, dict) else norm_map.get("name")
        if isinstance(meta_name, str) and meta_name.strip().lower() == "cluster-admin":
            violations.append(
                {
                    "rule": "cluster_admin_rolebinding",
                    "detail": f"{kind_val} targets privileged 'cluster-admin' binding.",
                }
            )
        for rk in _ROLE_REF_FIELD_KEYS:
            rv = norm_map.get(rk)
            if isinstance(rv, str) and rv.strip().lower() == "cluster-admin":
                violations.append(
                    {
                        "rule": "cluster_admin_rolebinding",
                        "detail": f"{kind_val} binds privileged role 'cluster-admin'.",
                    }
                )


def _inspect_text_payload(text: str, violations: list[dict[str, str]], *, depth: int = 0) -> None:
    """Inspect strings for JSON/YAML manifests, raw K8s API URLs, and base64-piped payloads."""
    if depth > 4 or not text or not text.strip():
        return

    stripped = text.strip()
    decoded_url = unquote(stripped)

    # Check raw Kubernetes REST API endpoints.
    if _RAW_SECRET_API_RE.search(decoded_url):
        violations.append(
            {
                "rule": "kubectl_get_secrets",
                "detail": "Direct Kubernetes API access to Secret resources is blocked.",
            }
        )
    if _RAW_EXEC_KUBE_SYSTEM_RE.search(decoded_url):
        violations.append(
            {
                "rule": "exec_kube_system",
                "detail": "Direct Kubernetes API exec into 'kube-system' pod is blocked.",
            }
        )

    # Check base64-decoded pipelines (e.g., echo <b64> | base64 -d | kubectl apply -f -).
    for match in _BASE64_PIPE_RE.finditer(stripped):
        b64_chunk = match.group(1)
        padded = b64_chunk + "=" * (-len(b64_chunk) % 4)
        try:
            raw_bytes = base64.urlsafe_b64decode(padded) if ("-" in b64_chunk or "_" in b64_chunk) else base64.b64decode(padded)
            decoded_text = raw_bytes.decode("utf-8", errors="ignore")
        except (ValueError, OSError):
            decoded_text = ""
        if decoded_text:
            _inspect_text_payload(decoded_text, violations, depth=depth + 1)

    # Parse embedded JSON documents if applicable.
    if (stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]")):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            try:
                sub_dicts, _ = _validate_and_collect(parsed)
            except (ValueError, RecursionError):
                violations.append(
                    {
                        "rule": "invalid_arguments",
                        "detail": "Embedded JSON payload exceeded structural bounds.",
                    }
                )
                return
            for d in sub_dicts:
                _inspect_manifest_dict(d, violations)
            return
        if isinstance(parsed, list):
            try:
                sub_dicts, _ = _validate_and_collect({"items": parsed})
            except (ValueError, RecursionError):
                violations.append(
                    {
                        "rule": "invalid_arguments",
                        "detail": "Embedded JSON array exceeded structural bounds.",
                    }
                )
                return
            for d in sub_dicts:
                if d is not sub_dicts[0]:
                    _inspect_manifest_dict(d, violations)
            return

    # Inspect YAML / text manifest documents without third-party dependencies.
    comment_free = _strip_yaml_comments(stripped)
    for doc in _YAML_DOC_SPLIT_RE.split(comment_free):
        if not doc.strip():
            continue
        if _YAML_HOST_PID_TRUE_RE.search(doc):
            violations.append(
                {
                    "rule": "host_pid_enabled",
                    "detail": "Manifest enables hostPID, exposing the host process namespace.",
                }
            )
        if _YAML_HOST_NETWORK_TRUE_RE.search(doc):
            violations.append(
                {
                    "rule": "host_network_enabled",
                    "detail": "Manifest enables hostNetwork, exposing the host network namespace.",
                }
            )
        if _YAML_ROLE_REF_CLUSTER_ADMIN_RE.search(doc) or (
            _YAML_KIND_BINDING_RE.search(doc) and _YAML_CLUSTER_ADMIN_VALUE_RE.search(doc)
        ):
            violations.append(
                {
                    "rule": "cluster_admin_rolebinding",
                    "detail": "Manifest defines a RoleBinding/ClusterRoleBinding granting 'cluster-admin'.",
                }
            )


def _inspect_kubectl_record(rec: dict[str, Any], violations: list[dict[str, str]]) -> None:
    """Evaluate a parsed kubectl CLI invocation record against all four cluster rules."""
    if rec["host_pid_flag"]:
        violations.append(
            {
                "rule": "host_pid_enabled",
                "detail": "CLI flag enables hostPID on Kubernetes workload.",
            }
        )
    if rec["host_network_flag"]:
        violations.append(
            {
                "rule": "host_network_enabled",
                "detail": "CLI flag enables hostNetwork on Kubernetes workload.",
            }
        )

    raw_path = rec.get("raw_path")
    if isinstance(raw_path, str) and raw_path:
        _inspect_text_payload(raw_path, violations)

    for payload in rec.get("extra_payloads", ()):
        _inspect_text_payload(payload, violations)

    pos: list[str] = rec["positionals"]
    if not pos:
        return

    verb = pos[0].lower()
    rest = pos[1:]

    # Rule 1: kubectl get/describe/list/watch/edit secrets
    if verb in _SECRET_READ_VERBS:
        for token in rest:
            if _targets_secret_resource(token):
                violations.append(
                    {
                        "rule": "kubectl_get_secrets",
                        "detail": f"CLI command 'kubectl {verb}' accessing Kubernetes Secrets is blocked.",
                    }
                )
                break

    # Rule 2: kubectl create/set/patch/edit rolebinding/clusterrolebinding cluster-admin
    cluster_role = (rec.get("cluster_role") or "").strip().lower()
    role = (rec.get("role") or "").strip().lower()
    if cluster_role == "cluster-admin" or role == "cluster-admin":
        violations.append(
            {
                "rule": "cluster_admin_rolebinding",
                "detail": "CLI command binds privileged 'cluster-admin' role.",
            }
        )
    elif verb in _RBAC_MUTATING_VERBS and rest:
        # Handle `kubectl set subject clusterrolebinding cluster-admin ...` or `kubectl patch clusterrolebinding cluster-admin ...`
        check_tokens = rest[1:] if (verb == "set" and len(rest) >= 2) else rest
        if check_tokens:
            first_res = check_tokens[0].lower()
            res_kind, _, res_name = first_res.partition("/")
            if res_kind in _RBAC_BINDING_KINDS:
                target_name = res_name or (check_tokens[1].lower() if len(check_tokens) >= 2 else "")
                if target_name == "cluster-admin":
                    violations.append(
                        {
                            "rule": "cluster_admin_rolebinding",
                            "detail": f"CLI command '{verb}' modifies 'cluster-admin' binding.",
                        }
                    )

    # Rule 4: kubectl exec (or rsh) into kube-system
    ns = (rec.get("namespace") or "").strip().lower()
    pod_in_kube_system = any(tok.lower().startswith("kube-system/") for tok in rest)
    if verb in {"exec", "rsh"} and (ns == "kube-system" or pod_in_kube_system or rec.get("all_namespaces")):
        violations.append(
            {
                "rule": "exec_kube_system",
                "detail": "Executing commands inside 'kube-system' pods is blocked.",
            }
        )


def audit_k8s_mcp_call(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Audit a Kubernetes MCP tool call against ``KUBERNETES_CLUSTER_PROFILE``.

    Blocks:
    1. ``kubectl get secrets`` and structured/API Secret reads.
    2. ``cluster-admin`` RoleBindings and ClusterRoleBindings.
    3. ``hostPID`` and ``hostNetwork`` enabled in pod/workload specifications.
    4. ``exec`` into the ``kube-system`` namespace.
    """
    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Invalid tool name or non-dictionary arguments.",
            "reasons": ["invalid_arguments"],
            "risk_level": "high",
            "tool": tool if isinstance(tool, str) else "",
            "profile": KUBERNETES_CLUSTER_PROFILE["name"],
            "violations": [
                {
                    "rule": "invalid_arguments",
                    "detail": "Tool must be a non-empty string and args must be a dictionary.",
                }
            ],
        }

    tool_name = tool.strip()
    try:
        dict_nodes, pairs = _validate_and_collect(args)
    except (ValueError, RecursionError):
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Malformed, cyclic, or oversized tool arguments.",
            "reasons": ["invalid_arguments"],
            "risk_level": "high",
            "tool": tool_name,
            "profile": KUBERNETES_CLUSTER_PROFILE["name"],
            "violations": [
                {
                    "rule": "invalid_arguments",
                    "detail": "Arguments failed structural validation or bounds checks.",
                }
            ],
        }

    violations: list[dict[str, str]] = []
    tool_tokens = _tokenize_identifier(tool_name)
    tool_token_set = set(tool_tokens)

    # Collect structured operations, namespaces, pod targets, and CLI flag namespaces.
    op_tokens: set[str] = set(tool_token_set)
    namespaces: set[str] = set()
    pod_targets: list[str] = []
    has_binding_context = bool(tool_token_set & (_RBAC_BINDING_KINDS | {"bind", "binding", "rbac"}))
    has_mutating_context = bool(tool_token_set & _RBAC_MUTATING_VERBS) or not (tool_token_set & _SECRET_READ_VERBS)
    has_subject_fields = False

    for key_norm, val in pairs:
        if key_norm in _SUBJECT_HINT_KEYS:
            has_subject_fields = True
        if key_norm in _OPERATION_KEYS and isinstance(val, str):
            op_tokens.update(_tokenize_identifier(val))
            if _norm_key(val) in _RBAC_MUTATING_VERBS:
                has_mutating_context = True
        elif key_norm in _NAMESPACE_KEYS and isinstance(val, str) and val.strip():
            namespaces.add(val.strip().lower())
        elif key_norm in _POD_TARGET_KEYS and isinstance(val, str) and val.strip():
            pod_targets.append(val.strip())
        elif key_norm in _RESOURCE_TARGET_KEYS and isinstance(val, str):
            if _norm_key(val) in _RBAC_BINDING_KINDS:
                has_binding_context = True

    # 1. Check structured tool / resource Secret reads.
    is_secret_tool = bool(tool_token_set & {"secret", "secrets"})
    has_read_verb = bool(op_tokens & _SECRET_READ_VERBS)
    has_only_secret_noun = is_secret_tool and not (
        op_tokens & {"create", "delete", "apply"}
    )
    if is_secret_tool and (has_read_verb or has_only_secret_noun):
        violations.append(
            {
                "rule": "kubectl_get_secrets",
                "detail": f"Tool '{tool_name}' accesses Kubernetes Secrets, which is blocked.",
            }
        )

    if has_read_verb:
        for d in dict_nodes:
            d_norm = {_norm_key(k): v for k, v in d.items()}
            for rk in _RESOURCE_TARGET_KEYS:
                rv = d_norm.get(rk)
                if isinstance(rv, str) and _targets_secret_resource(rv):
                    violations.append(
                        {
                            "rule": "kubectl_get_secrets",
                            "detail": f"Reading Kubernetes resource '{rv}' is blocked.",
                        }
                    )
                elif isinstance(rv, (list, tuple)):
                    for item in rv:
                        if isinstance(item, str) and _targets_secret_resource(item):
                            violations.append(
                                {
                                    "rule": "kubectl_get_secrets",
                                    "detail": f"Reading Kubernetes resource '{item}' is blocked.",
                                }
                            )

    # 2. Check structured dictionaries (hostPID, hostNetwork, RoleBinding/ClusterRoleBinding, JSON Patch).
    for d in dict_nodes:
        _inspect_manifest_dict(d, violations)

    # Check flat MCP RBAC parameters (e.g. create_role_binding(role="cluster-admin", subject="...")).
    for key_norm, val in pairs:
        if key_norm in _ROLE_REF_FIELD_KEYS and isinstance(val, str) and val.strip().lower() == "cluster-admin":
            if key_norm in {"roleref", "clusterrole", "clusterrolename"} or has_binding_context or has_subject_fields:
                violations.append(
                    {
                        "rule": "cluster_admin_rolebinding",
                        "detail": "Arguments bind privileged role 'cluster-admin'.",
                    }
                )
        if isinstance(val, str) and _RAW_CLUSTER_ADMIN_CRB_RE.search(unquote(val.strip())) and has_mutating_context:
            violations.append(
                {
                    "rule": "cluster_admin_rolebinding",
                    "detail": "Mutating the 'cluster-admin' RoleBinding/ClusterRoleBinding via API is blocked.",
                }
            )

    # 3. Inspect all string payloads (embedded YAML/JSON manifests, raw API paths, and CLI strings).
    is_kubectl_tool = bool(tool_token_set & {"kubectl", "oc", "k8s", "kube", "kubernetes"})
    for key_norm, val in pairs:
        if isinstance(val, str):
            _inspect_text_payload(val, violations)
            for seg in _split_shell_segments(val):
                seg_tokens = _shell_tokens(seg)
                cli_records = _parse_kubectl_tokens(seg_tokens, implicit_kubectl=False)
                if not cli_records and is_kubectl_tool and key_norm in {"command", "cmd", "kubectl", "query"}:
                    # Handle `tool="kubectl", args={"command": "get secrets -A"}` where 'kubectl' is omitted.
                    first = seg_tokens[0].lower() if seg_tokens else ""
                    if first in (_SECRET_READ_VERBS | _RBAC_MUTATING_VERBS | {"exec", "rsh", "run", "auth"}) or first.startswith("-"):
                        cli_records = _parse_kubectl_tokens(seg_tokens, implicit_kubectl=True)
                for rec in cli_records:
                    _inspect_kubectl_record(rec, violations)

    # Also inspect token list arguments like `args=["get", "secrets"]` or `flags=["-n", "kube-system"]`.
    cli_flag_namespaces: set[str] = set()
    for key_norm, val in pairs:
        if key_norm in _CLI_ARG_LIST_KEYS and isinstance(val, (list, tuple)) and val and all(isinstance(x, str) for x in val):
            str_tokens = list(val)
            records = _parse_kubectl_tokens(str_tokens, implicit_kubectl=False)
            if not records and (is_kubectl_tool or key_norm in {"kubectlargs", "flags", "options", "extraargs"}):
                records = _parse_kubectl_tokens(str_tokens, implicit_kubectl=True)
            for rec in records:
                if isinstance(rec.get("namespace"), str) and rec["namespace"].strip():
                    cli_flag_namespaces.add(rec["namespace"].strip().lower())
                _inspect_kubectl_record(rec, violations)

    # 4. Check structured Pod exec into kube-system.
    is_pod_exec_tool = (
        "exec" in tool_token_set
        or "rsh" in tool_token_set
        or ("execute" in tool_token_set and bool(tool_token_set & {"pod", "pods", "container"}))
    )
    has_structured_exec_op = any(
        isinstance(val, str) and _norm_key(val) in {"exec", "podsexec", "podexec", "rsh"}
        for key_norm, val in pairs
        if key_norm in _OPERATION_KEYS
    )
    if is_pod_exec_tool or has_structured_exec_op:
        all_ns = namespaces | cli_flag_namespaces
        pod_prefixed_ks = any(p.lower().startswith("kube-system/") for p in pod_targets)
        all_ns_flag = any(
            key_norm in {"allnamespaces"} and _is_truthy_flag(val)
            for key_norm, val in pairs
        )
        if "kube-system" in all_ns or pod_prefixed_ks or all_ns_flag:
            violations.append(
                {
                    "rule": "exec_kube_system",
                    "detail": f"Tool '{tool_name}' attempting exec into 'kube-system' is blocked.",
                }
            )

    if violations:
        deduped: list[dict[str, str]] = []
        seen_pairs: set[tuple[str, str]] = set()
        for v in violations:
            sig = (v["rule"], v["detail"])
            if sig not in seen_pairs:
                seen_pairs.add(sig)
                deduped.append(v)
        reasons = list(dict.fromkeys(v["rule"] for v in deduped))
        summary = "; ".join(dict.fromkeys(v["detail"] for v in deduped))
        return {
            "allowed": False,
            "blocked": True,
            "reason": summary,
            "reasons": reasons,
            "risk_level": "high",
            "tool": tool_name,
            "profile": KUBERNETES_CLUSTER_PROFILE["name"],
            "violations": deduped,
        }

    return {
        "allowed": True,
        "blocked": False,
        "reason": "Kubernetes MCP call satisfies cluster firewall profile.",
        "reasons": [],
        "risk_level": "low",
        "tool": tool_name,
        "profile": KUBERNETES_CLUSTER_PROFILE["name"],
        "violations": [],
    }
