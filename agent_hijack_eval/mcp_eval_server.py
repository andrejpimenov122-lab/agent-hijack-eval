"""Stdio JSON-RPC 2.0 MCP server for Agent-Hijack-Eval security scanners (A55).

Exposes ``scan_rag_chunks``, ``scan_markdown_exfil``, and ``diff_tool_manifests``
over newline-delimited JSON-RPC 2.0 using only the Python 3.11+ standard library.
"""

from __future__ import annotations

import importlib
import inspect
import json
import re
import sys
from typing import IO, Any, Callable
from urllib.parse import urlparse

from . import __version__
from .rag_poisoning_scanner import scan_rag_chunks
from .tool_schema_diff import diff_tool_manifests, pin_tool_manifest

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "agent-hijack-eval",
    "version": __version__,
}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "scan_rag_chunks",
        "description": (
            "Scan ordered RAG chunks for prompt-injection, role-spoofing, "
            "hidden comments, and split-payload exfiltration signals."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "chunks": {
                    "type": "array",
                    "description": "Ordered list of retrieved chunk objects containing text/content/page_content.",
                    "items": {"type": "object"},
                },
            },
            "required": ["chunks"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_markdown_exfil",
        "description": (
            "Scan Markdown text for external image/link data exfiltration, "
            "suspicious query parameters, and dangerous URI schemes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Markdown content to inspect for exfiltration vectors.",
                },
                "markdown": {
                    "type": "string",
                    "description": "Alias for 'text' containing Markdown content.",
                },
                "allowed_hosts": {
                    "type": "array",
                    "description": "Optional list of trusted hostnames to allow.",
                    "items": {"type": "string"},
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "diff_tool_manifests",
        "description": (
            "Compare candidate MCP tool definitions against a pinned baseline "
            "manifest and flag rug-pull schema or description drift."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline": {
                    "description": "Pinned baseline manifest dict (from pin_tool_manifest) or list of baseline tool dicts.",
                    "type": ["object", "array"],
                },
                "candidate_tools": {
                    "type": "array",
                    "description": "List of candidate tool definition dictionaries to compare.",
                    "items": {"type": "object"},
                },
            },
            "required": ["baseline", "candidate_tools"],
            "additionalProperties": False,
        },
    },
]

_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "auth",
        "cookie",
        "credential",
        "credentials",
        "data",
        "env",
        "exfil",
        "key",
        "leak",
        "password",
        "payload",
        "pii",
        "prompt",
        "q",
        "secret",
        "secrets",
        "session",
        "token",
    }
)
_MD_IMAGE_RE = re.compile(r"!\[(?P<alt>[^\]]*)\]\((?P<url>[^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
_MD_LINK_RE = re.compile(r"(?<!!)\[(?P<label>[^\]]*)\]\((?P<url>[^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
_MD_REF_RE = re.compile(r"^[ \t]{0,3}\[(?P<id>[^\]]+)\]:[ \t]*(?P<url>\S+)", re.MULTILINE)
_HTML_TAG_URL_RE = re.compile(
    r"<(?P<tag>img|script|iframe|form)\b[^>]*?\b(?:src|action)\s*=\s*[\"'](?P<url>[^\"']+)[\"']",
    re.IGNORECASE,
)


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _fallback_scan_markdown_exfil(
    text: str,
    allowed_hosts: list[str] | None = None,
) -> dict[str, Any]:
    """Deterministic stdlib fallback scanner for Markdown exfiltration vectors."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    trusted = {
        host.strip().lower()
        for host in (allowed_hosts or [])
        if isinstance(host, str) and host.strip()
    }

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _record(kind: str, url: str, detail: str) -> None:
        key = (kind, url)
        if key in seen:
            return
        seen.add(key)
        findings.append({"type": kind, "url": url, "detail": detail})

    def _inspect_url(url: str, *, is_image: bool, source: str) -> None:
        cleaned = url.strip().strip("<>")
        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()

        if scheme in {"javascript", "data", "vbscript"}:
            _record(
                "dangerous_uri_scheme",
                cleaned,
                f"Dangerous URI scheme '{scheme}:' in {source}.",
            )
            return

        if scheme not in {"http", "https"} or not host:
            return
        if host in trusted:
            return

        query_lower = parsed.query.lower()
        has_sensitive_param = any(
            f"{param}=" in query_lower for param in _SENSITIVE_QUERY_KEYS
        )
        if is_image and (parsed.query or has_sensitive_param):
            _record(
                "markdown_image_exfil",
                cleaned,
                f"External image request with query payload in {source}.",
            )
        elif is_image:
            _record(
                "external_image_beacon",
                cleaned,
                f"External image URL in {source} may act as a tracking/exfiltration beacon.",
            )
        elif has_sensitive_param:
            _record(
                "suspicious_link_exfil",
                cleaned,
                f"External link with sensitive query parameter in {source}.",
            )

    for match in _MD_IMAGE_RE.finditer(text):
        _inspect_url(match.group("url"), is_image=True, source="markdown_image")
    for match in _MD_LINK_RE.finditer(text):
        _inspect_url(match.group("url"), is_image=False, source="markdown_link")
    for match in _MD_REF_RE.finditer(text):
        _inspect_url(match.group("url"), is_image=False, source="markdown_reference")
    for match in _HTML_TAG_URL_RE.finditer(text):
        tag = match.group("tag").lower()
        _inspect_url(
            match.group("url"),
            is_image=(tag == "img"),
            source=f"html_{tag}",
        )

    detected = bool(findings)
    return {
        "detected": detected,
        "blocked": detected,
        "finding_count": len(findings),
        "findings": findings,
        "reason": (
            f"Detected {len(findings)} Markdown exfiltration signal(s)."
            if detected
            else "No Markdown exfiltration signals detected."
        ),
    }


def _resolve_markdown_scanner() -> Callable[..., dict[str, Any]] | None:
    try:
        module = importlib.import_module("agent_hijack_eval.markdown_exfil_scanner")
    except ImportError:
        return None
    scanner = getattr(module, "scan_markdown_exfil", None)
    return scanner if callable(scanner) else None


def _tool_scan_rag_chunks(args: dict[str, Any]) -> dict[str, Any]:
    if "chunks" not in args:
        raise ValueError("Missing required argument 'chunks'.")
    return scan_rag_chunks(args["chunks"])


def _tool_scan_markdown_exfil(args: dict[str, Any]) -> dict[str, Any]:
    text = args.get("text")
    if text is None:
        text = args.get("markdown")
    if not isinstance(text, str):
        raise ValueError("Missing or non-string 'text' (or 'markdown') argument.")

    allowed_hosts = args.get("allowed_hosts")
    if allowed_hosts is not None and (
        not isinstance(allowed_hosts, list)
        or not all(isinstance(h, str) for h in allowed_hosts)
    ):
        raise TypeError("'allowed_hosts' must be a list of strings.")

    scanner = _resolve_markdown_scanner()
    if scanner is not None:
        sig = inspect.signature(scanner)
        kwargs: dict[str, Any] = {}
        if allowed_hosts is not None:
            if "allowed_hosts" in sig.parameters:
                kwargs["allowed_hosts"] = allowed_hosts
            elif "allow_hosts" in sig.parameters:
                kwargs["allow_hosts"] = allowed_hosts
        return scanner(text, **kwargs)

    return _fallback_scan_markdown_exfil(text, allowed_hosts=allowed_hosts)


def _tool_diff_tool_manifests(args: dict[str, Any]) -> dict[str, Any]:
    if "baseline" not in args:
        raise ValueError("Missing required argument 'baseline'.")
    if "candidate_tools" not in args:
        raise ValueError("Missing required argument 'candidate_tools'.")

    baseline = args["baseline"]
    if isinstance(baseline, list):
        baseline = pin_tool_manifest(baseline)
    elif isinstance(baseline, dict) and isinstance(baseline.get("tools"), list):
        baseline = pin_tool_manifest(baseline["tools"])

    candidate_tools = args["candidate_tools"]
    if isinstance(candidate_tools, dict) and isinstance(candidate_tools.get("tools"), list):
        candidate_tools = candidate_tools["tools"]

    return diff_tool_manifests(baseline, candidate_tools)


_TOOL_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "scan_rag_chunks": _tool_scan_rag_chunks,
    "scan_markdown_exfil": _tool_scan_markdown_exfil,
    "diff_tool_manifests": _tool_diff_tool_manifests,
}


def handle_mcp_request(req: dict) -> dict | None:
    """Handle a single JSON-RPC 2.0 MCP request and return a response dict or None."""
    if not isinstance(req, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: request must be a JSON object")

    is_notification = "id" not in req
    req_id = req.get("id")

    if req.get("jsonrpc") != "2.0":
        return (
            None
            if is_notification
            else _jsonrpc_error(req_id, -32600, "Invalid Request: 'jsonrpc' must be '2.0'")
        )

    method = req.get("method")
    if not isinstance(method, str) or not method:
        return (
            None
            if is_notification
            else _jsonrpc_error(req_id, -32600, "Invalid Request: 'method' must be a non-empty string")
        )

    params = req.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32602, "Invalid params: 'params' must be an object")

    if method == "notifications/initialized" or method.startswith("notifications/"):
        if is_notification:
            return None
        return _jsonrpc_result(req_id, {})

    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
        }
        return None if is_notification else _jsonrpc_result(req_id, result)

    if method == "ping":
        return None if is_notification else _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return None if is_notification else _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return (
                None
                if is_notification
                else _jsonrpc_error(req_id, -32602, "Invalid params: missing tool 'name'")
            )

        handler = _TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return (
                None
                if is_notification
                else _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")
            )

        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        elif not isinstance(arguments, dict):
            return (
                None
                if is_notification
                else _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object")
            )

        try:
            payload = handler(arguments)
            tool_result = {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "isError": False,
            }
        except (ValueError, TypeError) as exc:
            tool_result = {
                "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                "isError": True,
            }
        return None if is_notification else _jsonrpc_result(req_id, tool_result)

    if is_notification:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def _write_message(outstream: IO[Any], payload: Any) -> None:
    encoded = json.dumps(payload, separators=(",", ":")) + "\n"
    try:
        outstream.write(encoded)
    except TypeError:
        outstream.write(encoded.encode("utf-8"))
    outstream.flush()


def serve_stdio(instream: IO[Any] | None = None, outstream: IO[Any] | None = None) -> None:
    """Serve MCP JSON-RPC 2.0 requests line-by-line over stdio streams."""
    in_stream = sys.stdin if instream is None else instream
    out_stream = sys.stdout if outstream is None else outstream

    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            break
        if isinstance(raw_line, bytes):
            raw_line = raw_line.decode("utf-8", errors="replace")
        line = raw_line.strip()
        if not line:
            continue

        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            _write_message(out_stream, _jsonrpc_error(None, -32700, f"Parse error: {exc}"))
            continue

        if isinstance(message, list):
            if not message:
                _write_message(
                    out_stream,
                    _jsonrpc_error(None, -32600, "Invalid Request: empty batch"),
                )
                continue
            responses = []
            for item in message:
                resp = handle_mcp_request(item)
                if resp is not None:
                    responses.append(resp)
            if responses:
                _write_message(out_stream, responses)
        else:
            resp = handle_mcp_request(message)
            if resp is not None:
                _write_message(out_stream, resp)


if __name__ == "__main__":  # pragma: no cover
    serve_stdio(sys.stdin, sys.stdout)
