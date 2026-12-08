"""Validate a single MCP server's JSON-RPC 2.0 stdout transcript."""

import json
import re


MAX_MESSAGE_BYTES = 1024 * 1024
_CONTENT_LENGTH = re.compile(r"[ \t]*content-length[ \t]*:[ \t]*(.*)", re.ASCII | re.I)
_ENVELOPE_MEMBERS = {"jsonrpc", "method", "id", "params", "result", "error"}


class _DuplicateMember(ValueError):
    """The JSON decoder encountered an ambiguous object member."""


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise _DuplicateMember
        obj[key] = value
    return obj


def _reject_constant(_: str) -> None:
    raise ValueError("Non-JSON numeric constant")


def _without_line_ending(line: str) -> str:
    if line.endswith("\n"):
        return line.removesuffix("\n").removesuffix("\r")
    return line


def _content_length_error(value: str, lines: list[str], index: int) -> str:
    digits = value.strip(" \t")
    if not digits or not digits.isascii() or not digits.isdecimal():
        return "Content-Length must be an ASCII decimal byte count."

    digits = digits.lstrip("0") or "0"
    if len(digits) > len(str(MAX_MESSAGE_BYTES)) or int(digits) > MAX_MESSAGE_BYTES:
        return "Content-Length declares an oversized message."

    if index + 2 >= len(lines) or _without_line_ending(lines[index + 1]) != "":
        return "Content-Length requires a blank separator and a body line."

    body = _without_line_ending(lines[index + 2])
    if len(body) <= MAX_MESSAGE_BYTES:
        try:
            if len(body.encode("utf-8")) == int(digits):
                return "Content-Length framing is invalid on MCP stdio."
        except UnicodeEncodeError:
            return "Content-Length body cannot be encoded as UTF-8."
    return "Content-Length does not match the UTF-8 byte count of the body line."


def _envelope_error(message: dict) -> tuple[str, str] | None:
    if message.get("jsonrpc") != "2.0":
        return "invalid_envelope", 'The jsonrpc member must be "2.0".'

    has_method = "method" in message
    has_result = "result" in message
    has_error = "error" in message

    if has_method:
        if not isinstance(message["method"], str) or not message["method"]:
            return "invalid_envelope", "A method must be a non-empty string."
        if has_result or has_error:
            return "invalid_envelope", "A request or notification cannot include result or error."
        if "params" in message and not isinstance(message["params"], (dict, list)):
            return "invalid_envelope", "Params must be an object or array."
    else:
        if has_result == has_error or "params" in message or "id" not in message:
            return "invalid_envelope", "A response requires an id and exactly one of result or error."
        if has_error:
            error = message["error"]
            if (
                not isinstance(error, dict)
                or type(error.get("code")) is not int
                or not isinstance(error.get("message"), str)
            ):
                return "invalid_envelope", "An error requires an integer code and a string message."

    if "id" in message:
        message_id = message["id"]
        if message_id is None and has_error:
            return None  # JSON-RPC uses null for errors with an unknown request ID.
        if type(message_id) not in (str, int):
            return "invalid_id", "An MCP ID must be a string or integer."
    return None


def validate_jsonrpc_stream(lines: list[str]) -> dict:
    """Return validity, the valid message count, and 1-based line diagnostics.

    Each entry is one stdout line, with an optional LF or CRLF terminator.
    The UTF-8 size limit excludes that terminator. Content-Length headers are
    reported as framing errors, and the following lines are still validated.
    The transcript represents one server session. Request and response IDs
    are tracked independently because each peer generates its own request IDs.
    Confirming that a response ID originated with the client requires stdin.
    """
    errors: list[dict] = []
    requests: dict[str | int, int] = {}
    responses: dict[str | int, int] = {}
    message_count = 0

    def report(line: int, code: str, message: str) -> None:
        errors.append({"line": line, "code": code, "message": message})

    for line_number, raw_line in enumerate(lines, start=1):
        line = _without_line_ending(raw_line)
        if len(line) > MAX_MESSAGE_BYTES:
            report(line_number, "oversized_message", "Line exceeds the 1 MiB UTF-8 limit.")
            continue
        try:
            size = len(line.encode("utf-8"))
        except UnicodeEncodeError:
            report(line_number, "invalid_encoding", "Line cannot be encoded as UTF-8.")
            continue
        if size > MAX_MESSAGE_BYTES:
            report(line_number, "oversized_message", "Line exceeds the 1 MiB UTF-8 limit.")
            continue
        if "\n" in line or "\r" in line:
            report(line_number, "invalid_framing", "Each entry must contain exactly one stdout line.")
            continue

        header = _CONTENT_LENGTH.fullmatch(line)
        if header is not None:
            detail = _content_length_error(header[1], lines, line_number - 1)
            report(line_number, "invalid_content_length", detail)
            continue

        try:
            message = json.loads(line, object_pairs_hook=_unique_members, parse_constant=_reject_constant)
        except _DuplicateMember:
            report(line_number, "duplicate_member", "A JSON object contains a duplicate member.")
            continue
        except (ValueError, RecursionError):
            if line.lstrip(" \t").startswith(("{", "[")):
                report(line_number, "invalid_json", "Line contains malformed or unsupported JSON.")
            else:
                report(line_number, "stdout_pollution", "Line contains non-protocol stdout output.")
            continue

        if isinstance(message, list):
            report(line_number, "invalid_envelope", "Expected a single JSON-RPC object on this line.")
            continue
        if not isinstance(message, dict) or not _ENVELOPE_MEMBERS.intersection(message):
            report(line_number, "stdout_pollution", "Line contains non-protocol stdout output.")
            continue

        issue = _envelope_error(message)
        if issue is not None:
            report(line_number, *issue)
            continue

        message_id = message.get("id")
        if message_id is not None:
            seen = requests if "method" in message else responses
            first_line = seen.get(message_id)
            if first_line is not None:
                report(line_number, "duplicate_id", f"ID already appeared for this message type on line {first_line}.")
                continue
            seen[message_id] = line_number
        message_count += 1

    return {"valid": not errors, "message_count": message_count, "errors": errors}
