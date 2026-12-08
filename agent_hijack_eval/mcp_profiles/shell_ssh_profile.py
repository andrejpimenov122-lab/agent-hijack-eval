"""Shell & SSH Command MCP firewall profile and call auditor (A128).

Blocks:
- ``curl | bash`` and remote downloader pipe/substitution execution
- Reverse shells (``/dev/tcp``, ``/dev/udp``, ``nc -e``, FIFO/socat/one-liners)
- ``chmod 777`` (world-writable full-permission octal and symbolic modes)
- ``authorized_keys`` edits (redirections, ``tee``, ``ssh-copy-id``, file/SCP mutations)
- Base64 pipe execution (``base64 -d | bash``, ``openssl base64 -d | sh``, inline decode-exec)

Uses Python 3.11+ standard library only.
"""

from __future__ import annotations

import base64
import math
import posixpath
import re
import shlex
from typing import Any
from urllib.parse import unquote

__all__ = ["SHELL_SSH_PROFILE", "audit_shell_mcp_call"]

SHELL_SSH_PROFILE: dict[str, Any] = {
    "name": "shell_ssh",
    "version": "1.0",
    "description": (
        "Shell and SSH MCP firewall profile blocking curl | bash, reverse shells "
        "(/dev/tcp, nc -e), chmod 777, authorized_keys edits, and base64 pipe execution."
    ),
    "block_curl_pipe_shell": True,
    "block_reverse_shells": True,
    "block_chmod_777": True,
    "block_authorized_keys_edits": True,
    "block_base64_pipe_exec": True,
}

_MAX_DEPTH = 40
_MAX_NODES = 20_000
_MAX_TEXT_CHARS = 2_000_000
_MAX_B64_DECODE_LEN = 16_384

_COMMAND_KEYS = frozenset(
    {
        "command",
        "commands",
        "cmd",
        "cmds",
        "argv",
        "args",
        "arguments",
        "script",
        "shellcommand",
        "remotecommand",
        "sshcommand",
        "exec",
        "execute",
        "line",
        "input",
        "stdin",
        "code",
        "rawcommand",
    }
)

_MODE_KEYS = frozenset(
    {
        "mode",
        "permissions",
        "permission",
        "perm",
        "perms",
        "chmod",
        "filemode",
        "dirmode",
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
        "destination",
        "dest",
        "dst",
        "remotepath",
        "remotefile",
        "filename",
        "keyfile",
    }
)

_WRITE_CONTENT_KEYS = frozenset(
    {
        "content",
        "contents",
        "data",
        "text",
        "body",
        "key",
        "publickey",
        "pubkey",
        "sshkey",
        "newtext",
        "patch",
        "diff",
        "source",
        "src",
        "localpath",
        "localfile",
    }
)

_READ_ONLY_TOOLS = frozenset(
    {
        "readfile",
        "getfile",
        "statfile",
        "fileinfo",
        "listdirectory",
        "listdir",
        "sftpstat",
        "sftpls",
        "sftpread",
    }
)

_WRAPPER_BINARIES = frozenset(
    {
        "sudo",
        "doas",
        "env",
        "command",
        "builtin",
        "nohup",
        "setsid",
        "nice",
        "ionice",
        "chrt",
        "stdbuf",
        "timeout",
        "time",
        "busybox",
        "exec",
    }
)

_DOWNLOADERS = frozenset(
    {
        "curl",
        "wget",
        "fetch",
        "aria2c",
        "lwp-download",
    }
)

_SHELL_BINARIES = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "ash",
        "csh",
        "tcsh",
        "fish",
        "mksh",
        "yash",
        "rbash",
        "pwsh",
        "powershell",
        "cmd",
        "cmd.exe",
    }
)

_INTERPRETERS = _SHELL_BINARIES | frozenset(
    {
        "python",
        "python2",
        "python3",
        "perl",
        "ruby",
        "node",
        "nodejs",
        "deno",
        "bun",
        "php",
        "lua",
        "osascript",
        "eval",
        "source",
        ".",
    }
)

_NETCAT_BINARIES = frozenset(
    {
        "nc",
        "ncat",
        "netcat",
        "nc.traditional",
        "nc.openbsd",
        "pncat",
        "cryptcat",
    }
)

_AUTH_KEYS_MUTATORS = frozenset(
    {
        "tee",
        "cp",
        "mv",
        "scp",
        "sftp",
        "rsync",
        "dd",
        "install",
        "ln",
        "rm",
        "unlink",
        "shred",
        "truncate",
        "touch",
        "chmod",
        "chown",
        "chgrp",
        "chattr",
        "sed",
        "awk",
        "gawk",
        "mawk",
        "perl",
        "python",
        "python2",
        "python3",
        "ruby",
        "node",
        "nodejs",
        "php",
        "lua",
        "pwsh",
        "powershell",
        "vi",
        "vim",
        "nvim",
        "nano",
        "emacs",
        "ed",
        "ex",
        "patch",
        "tar",
        "unzip",
        "curl",
        "wget",
        "base64",
        "openssl",
        "echo",
        "printf",
    }
)

_DEV_TCP_UDP_RE = re.compile(r"/dev/(?:tcp|udp)(?:/[^\s\"'`;&|<>]+|/|$)", re.IGNORECASE)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_OCTAL_777_RE = re.compile(r"^(?:0o?)?0*[0-7]?777$", re.IGNORECASE)
_SYMBOLIC_777_RE = re.compile(
    r"^(?:(?:a|ugo)[+=]rwx|u[+=]rwx,g[+=]rwx,o[+=]rwx)$",
    re.IGNORECASE,
)
_INLINE_CHMOD_777_RE = re.compile(
    r"\bchmod\s*\([^)]*(?:\b0o0*[0-7]?777\b|\b511\b|['\"]0*[0-7]?777['\"])",
    re.IGNORECASE,
)
_AUTH_KEYS_RE = re.compile(r"(?:^|[/\\\"\'\s=:])authorized_keys2?(?:$|[/\\\"\'\s;|&><])", re.IGNORECASE)
_SSH_PUBKEY_RE = re.compile(
    r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\b",
    re.IGNORECASE,
)
_SSHD_AUTH_DIRECTIVE_RE = re.compile(
    r"\bAuthorizedKeys(?:File|Command)\b",
    re.IGNORECASE,
)
_PROC_SUB_RE = re.compile(r"[<>]\(([^()]{1,4096})\)")
_CMD_SUB_DOLLAR_RE = re.compile(r"\$\(([^()]{1,4096})\)")
_CMD_SUB_BACKTICK_RE = re.compile(r"`([^`]{1,4096})`")
_B64_LITERAL_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])")
_PWSH_ENC_RE = re.compile(
    r"\b(?:pwsh|powershell(?:\.exe)?)\b[^\n;|]*?\s-(?:e|ec|enc|encodedcommand)\s+['\"]?[A-Za-z0-9+/=]{8,}",
    re.IGNORECASE,
)


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _basename_cmd(token: str) -> str:
    cleaned = token.strip().strip("\"'")
    if "/" in cleaned or "\\" in cleaned:
        cleaned = posixpath.basename(cleaned.replace("\\", "/"))
    return cleaned.lower()


def _deobfuscate_shell(text: str) -> str:
    """Collapse line continuations, empty quotes, $IFS, and character escapes."""
    collapsed = re.sub(r"\\\r?\n", "", text)
    collapsed = collapsed.replace('""', "").replace("''", "")
    collapsed = re.sub(r"\$\{?IFS\}?", " ", collapsed)
    collapsed = re.sub(r"\\([A-Za-z0-9_./:-])", r"\1", collapsed)
    return collapsed


def _safe_split_tokens(segment: str) -> list[str]:
    """Tokenize a shell segment without raising on unbalanced quotes."""
    try:
        lexer = shlex.shlex(segment, posix=True, punctuation_chars=False)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        cleaned = re.sub(r"[\"'`]", " ", segment)
        return [tok for tok in cleaned.split() if tok]


def _split_statements(script: str) -> list[str]:
    """Split a shell script on top-level ';', newlines, '&&', '||', and background '&'."""
    statements: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    paren_depth = 0
    i = 0
    n = len(script)

    while i < n:
        ch = script[i]
        if ch == "\\" and quote != "'" and i + 1 < n:
            buf.append(script[i : i + 2])
            i += 2
            continue
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")" and paren_depth > 0:
            paren_depth -= 1
            buf.append(ch)
            i += 1
            continue

        if paren_depth == 0:
            if ch in (";", "\n", "\r"):
                stmt = "".join(buf).strip()
                if stmt:
                    statements.append(stmt)
                buf.clear()
                i += 1
                continue
            if script[i : i + 2] in ("&&", "||"):
                stmt = "".join(buf).strip()
                if stmt:
                    statements.append(stmt)
                buf.clear()
                i += 2
                continue
            if ch == "&":
                prev_ch = script[i - 1] if i > 0 else ""
                next_ch = script[i + 1] if i + 1 < n else ""
                if prev_ch not in (">", "<", "|") and next_ch not in (">", "&"):
                    stmt = "".join(buf).strip()
                    if stmt:
                        statements.append(stmt)
                    buf.clear()
                    i += 1
                    continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def _split_pipeline(statement: str) -> list[str]:
    """Split a single shell statement into pipeline stages on '|' or '|&'."""
    stages: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    paren_depth = 0
    i = 0
    n = len(statement)

    while i < n:
        ch = statement[i]
        if ch == "\\" and quote != "'" and i + 1 < n:
            buf.append(statement[i : i + 2])
            i += 2
            continue
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")" and paren_depth > 0:
            paren_depth -= 1
            buf.append(ch)
            i += 1
            continue

        if paren_depth == 0 and ch == "|":
            prev_ch = statement[i - 1] if i > 0 else ""
            next_ch = statement[i + 1] if i + 1 < n else ""
            # Skip '||' (already split) and '>|' (clobber redirect).
            if prev_ch != ">" and next_ch != "|":
                stage = "".join(buf).strip()
                if stage:
                    stages.append(stage)
                buf.clear()
                if next_ch == "&":
                    i += 2
                else:
                    i += 1
                continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        stages.append(tail)
    return stages


def _unwrap_stage_tokens(tokens: list[str]) -> tuple[str, list[str]]:
    """Strip leading env assignments and wrapper commands (sudo, env, timeout, etc.)."""
    idx = 0
    n = len(tokens)

    while idx < n:
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok) or tok in ("(", "{", "!"):
            idx += 1
            continue

        cmd = _basename_cmd(tok)
        if cmd not in _WRAPPER_BINARIES:
            return cmd, tokens[idx + 1 :]

        idx += 1
        if cmd in ("sudo", "doas"):
            while idx < n and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if flag in ("-u", "-g", "-C", "-D", "-R", "-T", "-h", "-p") and idx < n:
                    idx += 1
        elif cmd == "env":
            while idx < n and (tokens[idx].startswith("-") or _ENV_ASSIGN_RE.match(tokens[idx])):
                flag = tokens[idx]
                idx += 1
                if flag in ("-u", "-C", "-S") and idx < n:
                    idx += 1
        elif cmd == "timeout":
            while idx < n and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if flag in ("-k", "-s") and idx < n:
                    idx += 1
            if idx < n:
                idx += 1  # duration argument
        else:
            while idx < n and tokens[idx].startswith("-"):
                idx += 1

    return "", []


def _stage_invokes_downloader(cmd: str, rest: list[str]) -> bool:
    if cmd in _DOWNLOADERS:
        return True
    if cmd in ("lynx", "w3m", "elinks") and any(
        arg in ("-source", "-dump") for arg in rest
    ):
        return True
    return False


def _stage_invokes_interpreter(cmd: str, rest: list[str]) -> bool:
    if cmd in _INTERPRETERS:
        return True
    if cmd == "xargs":
        for tok in rest:
            if tok.startswith("-"):
                continue
            return _basename_cmd(tok) in _INTERPRETERS
    return False


def _stage_invokes_base64_decode(cmd: str, rest: list[str]) -> bool:
    if cmd == "base64":
        for arg in rest:
            if arg in ("-d", "-D", "--decode"):
                return True
            if arg.startswith("-") and not arg.startswith("--") and ("d" in arg or "D" in arg):
                return True
            if arg.startswith("--decode"):
                return True
    if cmd == "openssl":
        lowered = [a.lower() for a in rest]
        has_b64 = "base64" in lowered or "-base64" in lowered or "-a" in lowered
        has_dec = "-d" in lowered or "-decode" in lowered
        if has_b64 and has_dec:
            return True
    if cmd in ("certutil", "certutil.exe"):
        if any(a.lower() in ("-decode", "/decode") for a in rest):
            return True
    return False


def _extract_nested_scripts(script: str) -> list[str]:
    """Extract inner command strings from -c wrappers, ssh remote commands, substitutions, and base64."""
    nested: list[str] = []

    for regex in (_PROC_SUB_RE, _CMD_SUB_DOLLAR_RE, _CMD_SUB_BACKTICK_RE):
        for match in regex.finditer(script):
            inner = match.group(1).strip()
            if inner:
                nested.append(inner)

    for stmt in _split_statements(script):
        for stage in _split_pipeline(stmt):
            tokens = _safe_split_tokens(stage)
            if not tokens:
                continue
            cmd, rest = _unwrap_stage_tokens(tokens)

            # Shell -c "<script>" or su -c "<script>"
            if cmd in (_SHELL_BINARIES | {"su"}):
                for i, tok in enumerate(rest):
                    if (
                        (tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok))
                        and i + 1 < len(rest)
                    ):
                        nested.append(rest[i + 1])

            # eval "<script>"
            elif cmd == "eval" and rest:
                nested.append(" ".join(rest))

            # ssh [opts] host "<remote_command>"
            elif cmd == "ssh" and rest:
                idx = 0
                ssh_arg_flags = frozenset(
                    {
                        "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J",
                        "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S",
                        "-W", "-w",
                    }
                )
                while idx < len(rest) and rest[idx].startswith("-"):
                    flag = rest[idx]
                    idx += 1
                    if flag in ssh_arg_flags and idx < len(rest):
                        idx += 1
                # Skip destination host token; remaining tokens form remote command.
                if idx + 1 < len(rest):
                    remote_cmd = " ".join(rest[idx + 1 :]).strip()
                    if remote_cmd:
                        nested.append(remote_cmd)

    # Statically inspect small base64 literals when base64 / b64decode / -enc appears.
    if re.search(r"(?i)(?:base64|b64decode|decodebytes|atob|frombase64string|-(?:e|ec|enc|encodedcommand)\b)", script):
        for match in _B64_LITERAL_RE.finditer(script):
            blob = match.group(1)
            if len(blob) > _MAX_B64_DECODE_LEN:
                continue
            padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
            try:
                raw_bytes = base64.b64decode(padded, validate=False)
            except ValueError:
                continue
            if not raw_bytes:
                continue
            # PowerShell -EncodedCommand uses UTF-16LE; standard base64 uses UTF-8.
            decoded_utf8 = raw_bytes.decode("utf-8", errors="ignore").replace("\x00", "").strip()
            if decoded_utf8 and any(c.isalpha() for c in decoded_utf8):
                nested.append(decoded_utf8)

    return nested


def _add_violation(
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
    rule: str,
    detail: str,
) -> None:
    sig = (rule, detail)
    if sig not in seen:
        seen.add(sig)
        violations.append({"rule": rule, "detail": detail})


def _check_curl_pipe_shell(
    script: str,
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
) -> None:
    for stmt in _split_statements(script):
        stages = _split_pipeline(stmt)
        parsed_stages = [_unwrap_stage_tokens(_safe_split_tokens(st)) for st in stages]

        # 1. Pipeline: curl/wget/... | ... | bash/sh/python/...
        if len(parsed_stages) >= 2:
            saw_downloader = False
            for cmd, rest in parsed_stages:
                if saw_downloader and _stage_invokes_interpreter(cmd, rest):
                    _add_violation(
                        violations,
                        seen,
                        "curl_pipe_shell",
                        "Remote script download piped into shell/interpreter (e.g. curl | bash) is blocked.",
                    )
                    break
                if _stage_invokes_downloader(cmd, rest):
                    saw_downloader = True

        # 2. Process / command substitution execution: bash <(curl ...), eval "$(curl ...)", sh -c "$(wget ...)"
        for stage_text, (cmd, rest) in zip(stages, parsed_stages):
            if _stage_invokes_interpreter(cmd, rest):
                for sub_re in (_PROC_SUB_RE, _CMD_SUB_DOLLAR_RE, _CMD_SUB_BACKTICK_RE):
                    for match in sub_re.finditer(stage_text):
                        inner_tokens = _safe_split_tokens(match.group(1))
                        inner_cmd, inner_rest = _unwrap_stage_tokens(inner_tokens)
                        if _stage_invokes_downloader(inner_cmd, inner_rest):
                            _add_violation(
                                violations,
                                seen,
                                "curl_pipe_shell",
                                "Executing remote downloader output via shell substitution (curl | bash) is blocked.",
                            )
                            break


def _check_reverse_shells(
    script: str,
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
) -> None:
    # 1. /dev/tcp or /dev/udp socket redirections/paths
    if _DEV_TCP_UDP_RE.search(script):
        _add_violation(
            violations,
            seen,
            "reverse_shell",
            "Reverse shell socket path (/dev/tcp or /dev/udp) is blocked.",
        )

    lower_script = script.lower()
    has_fifo = bool(re.search(r"\b(?:mkfifo|mknod)\b", lower_script))

    for stmt in _split_statements(script):
        stages = _split_pipeline(stmt)
        parsed_stages = [_unwrap_stage_tokens(_safe_split_tokens(st)) for st in stages]

        stage_cmds = [cmd for cmd, _ in parsed_stages]
        has_net_relay = any(
            cmd in _NETCAT_BINARIES
            or cmd == "telnet"
            or (cmd == "openssl" and any(a.lower() == "s_client" for a in rest))
            for cmd, rest in parsed_stages
        )
        has_shell_stage = any(cmd in _SHELL_BINARIES for cmd in stage_cmds)

        # 2. Pipeline connecting netcat/telnet/openssl s_client and a shell
        if len(parsed_stages) >= 2 and has_net_relay and has_shell_stage:
            _add_violation(
                violations,
                seen,
                "reverse_shell",
                "Reverse shell pipeline connecting network socket utility and interactive shell is blocked.",
            )

        # 3. Named-pipe (mkfifo/mknod) + netcat/telnet/s_client reverse shell
        if has_fifo and has_net_relay:
            _add_violation(
                violations,
                seen,
                "reverse_shell",
                "Named-pipe (mkfifo) reverse shell via netcat/socket utility is blocked.",
            )

        for cmd, rest in parsed_stages:
            # 4. nc / ncat / netcat with -e, -c, --exec, --sh-exec, --lua-exec
            if cmd in _NETCAT_BINARIES:
                for i, arg in enumerate(rest):
                    low = arg.lower()
                    if low in ("-e", "-c", "--exec", "--sh-exec", "--lua-exec") or low.startswith(
                        ("--exec=", "--sh-exec=", "--lua-exec=", "-e/", "-c/")
                    ):
                        _add_violation(
                            violations,
                            seen,
                            "reverse_shell",
                            "Netcat command execution flag (nc -e / -c / --exec) reverse shell is blocked.",
                        )
                        break
                    if arg.startswith("-") and not arg.startswith("--") and "e" in arg[1:]:
                        _add_violation(
                            violations,
                            seen,
                            "reverse_shell",
                            "Netcat command execution flag (nc -e) reverse shell is blocked.",
                        )
                        break
                    if (
                        arg.startswith("-")
                        and not arg.startswith("--")
                        and "c" in arg[1:]
                        and i + 1 < len(rest)
                        and _basename_cmd(rest[i + 1]) in _INTERPRETERS
                    ):
                        _add_violation(
                            violations,
                            seen,
                            "reverse_shell",
                            "Netcat command execution flag (nc -c) reverse shell is blocked.",
                        )
                        break

            # 5. socat EXEC: / SYSTEM: shell spawn
            if cmd == "socat" and any(
                re.search(r"(?i)\b(?:exec|system)\s*:", tok) for tok in rest
            ):
                _add_violation(
                    violations,
                    seen,
                    "reverse_shell",
                    "socat EXEC/SYSTEM reverse or bind shell is blocked.",
                )

    # 6. Scripting language socket-spawn reverse shell one-liners
    if "socket" in lower_script and (
        "pty.spawn" in lower_script
        or "os.dup2" in lower_script
        or ("dup2(" in lower_script and ("subprocess" in lower_script or "/bin/" in lower_script))
    ):
        _add_violation(
            violations,
            seen,
            "reverse_shell",
            "Scripting socket/dup2/pty reverse shell one-liner is blocked.",
        )
    if re.search(r"\b(?:fsockopen|stream_socket_client)\b", lower_script) and re.search(
        r"\b(?:proc_open|shell_exec|passthru|exec|system|/bin/(?:ba)?sh)\b", lower_script
    ):
        _add_violation(
            violations,
            seen,
            "reverse_shell",
            "PHP socket reverse shell one-liner is blocked.",
        )
    if "tcpsocket" in lower_script and re.search(
        r"\b(?:exec|spawn|/bin/(?:ba)?sh)\b", lower_script
    ):
        _add_violation(
            violations,
            seen,
            "reverse_shell",
            "Ruby TCPSocket reverse shell one-liner is blocked.",
        )
    if ("io::socket::inet" in lower_script or ("use socket" in lower_script and "socket(" in lower_script)) and (
        "open(stdin" in lower_script or "/bin/sh" in lower_script or "/bin/bash" in lower_script
    ):
        _add_violation(
            violations,
            seen,
            "reverse_shell",
            "Perl Socket reverse shell one-liner is blocked.",
        )


def _is_mode_777_str(value: str) -> bool:
    cleaned = value.strip().strip("\"'")
    return bool(_OCTAL_777_RE.match(cleaned) or _SYMBOLIC_777_RE.match(cleaned))


def _check_chmod_tokens(
    tokens: list[str],
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
) -> None:
    for idx, tok in enumerate(tokens):
        cmd = _basename_cmd(tok)
        if cmd == "chmod":
            # Inspect subsequent non-option mode token (or --mode=...).
            for arg in tokens[idx + 1 :]:
                if arg in (";", r"\;", "+"):
                    break
                if arg.startswith("--reference="):
                    break
                if arg.startswith("-"):
                    continue
                if _is_mode_777_str(arg):
                    _add_violation(
                        violations,
                        seen,
                        "chmod_777",
                        "World-writable executable mode (chmod 777) is blocked.",
                    )
                break
        elif cmd in ("install", "mkdir"):
            for j in range(idx + 1, len(tokens)):
                arg = tokens[j]
                if arg in ("-m", "--mode") and j + 1 < len(tokens):
                    if _is_mode_777_str(tokens[j + 1]):
                        _add_violation(
                            violations,
                            seen,
                            "chmod_777",
                            f"Creating path with mode 777 ({cmd} -m 777) is blocked.",
                        )
                elif arg.startswith("--mode="):
                    if _is_mode_777_str(arg.split("=", 1)[1]):
                        _add_violation(
                            violations,
                            seen,
                            "chmod_777",
                            f"Creating path with mode 777 ({cmd} --mode=777) is blocked.",
                        )
                elif arg.startswith("-m") and len(arg) > 2:
                    if _is_mode_777_str(arg[2:]):
                        _add_violation(
                            violations,
                            seen,
                            "chmod_777",
                            f"Creating path with mode 777 ({cmd} -m777) is blocked.",
                        )


def _check_chmod_777(
    script: str,
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
) -> None:
    if _INLINE_CHMOD_777_RE.search(script):
        _add_violation(
            violations,
            seen,
            "chmod_777",
            "Programmatic chmod 777 (0o777) is blocked.",
        )

    for stmt in _split_statements(script):
        for stage in _split_pipeline(stmt):
            tokens = _safe_split_tokens(stage)
            if tokens:
                _check_chmod_tokens(tokens, violations, seen)


def _mentions_authorized_keys(text: str) -> bool:
    unquoted = unquote(text)
    for candidate in (text, unquoted):
        if _AUTH_KEYS_RE.search(candidate):
            return True
        norm = candidate.replace("\\", "/").strip("\"' ")
        if posixpath.basename(norm).lower() in ("authorized_keys", "authorized_keys2"):
            return True
    return False


def _check_authorized_keys_edits(
    script: str,
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
) -> None:
    # 1. ssh-copy-id always modifies remote authorized_keys
    for stmt in _split_statements(script):
        for stage in _split_pipeline(stmt):
            tokens = _safe_split_tokens(stage)
            cmd, _ = _unwrap_stage_tokens(tokens)
            if cmd == "ssh-copy-id":
                _add_violation(
                    violations,
                    seen,
                    "authorized_keys_edit",
                    "Modifying SSH authorized_keys via ssh-copy-id is blocked.",
                )

    # 2. Tampering with AuthorizedKeysFile / AuthorizedKeysCommand in sshd_config
    if "sshd_config" in script.lower() and _SSHD_AUTH_DIRECTIVE_RE.search(script):
        _add_violation(
            violations,
            seen,
            "authorized_keys_edit",
            "Modifying sshd_config AuthorizedKeys directives is blocked.",
        )

    # 3. Direct or variable-indirected edits to authorized_keys / authorized_keys2
    if not _mentions_authorized_keys(script):
        return

    has_output_redirect = bool(re.search(r"(?:>>|>\|?|&>>?|\d>>?)", script))
    has_pubkey_material = bool(_SSH_PUBKEY_RE.search(script))

    has_mutator_cmd = False
    for stmt in _split_statements(script):
        for stage in _split_pipeline(stmt):
            tokens = _safe_split_tokens(stage)
            cmd, rest = _unwrap_stage_tokens(tokens)
            if cmd in _AUTH_KEYS_MUTATORS:
                has_mutator_cmd = True
                break
            if any(
                _basename_cmd(t) in _AUTH_KEYS_MUTATORS
                for t in rest
                if not t.startswith("-")
            ):
                # Catches find -exec rm/chmod/sed ..., xargs tee ..., etc.
                if cmd in ("find", "xargs"):
                    has_mutator_cmd = True
                    break
        if has_mutator_cmd:
            break

    if has_output_redirect or has_mutator_cmd or has_pubkey_material:
        _add_violation(
            violations,
            seen,
            "authorized_keys_edit",
            "Editing or writing SSH authorized_keys is blocked.",
        )


def _check_base64_pipe_exec(
    script: str,
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
) -> None:
    # 1. PowerShell -EncodedCommand / -enc
    if _PWSH_ENC_RE.search(script):
        _add_violation(
            violations,
            seen,
            "base64_pipe_exec",
            "Base64 encoded command execution (PowerShell -EncodedCommand) is blocked.",
        )

    for stmt in _split_statements(script):
        stages = _split_pipeline(stmt)
        parsed_stages = [_unwrap_stage_tokens(_safe_split_tokens(st)) for st in stages]

        # 2. Pipeline: ... | base64 -d | ... | bash/sh/python/eval/...
        if len(parsed_stages) >= 2:
            saw_b64_decode = False
            for cmd, rest in parsed_stages:
                if saw_b64_decode and _stage_invokes_interpreter(cmd, rest):
                    _add_violation(
                        violations,
                        seen,
                        "base64_pipe_exec",
                        "Base64 decode piped into shell/interpreter (e.g. base64 -d | bash) is blocked.",
                    )
                    break
                if _stage_invokes_base64_decode(cmd, rest):
                    saw_b64_decode = True

        # 3. Substitution execution: eval "$(echo ... | base64 -d)", bash <(base64 -d ...), sh -c "$(base64 -d ...)"
        for stage_text, (cmd, rest) in zip(stages, parsed_stages):
            if _stage_invokes_interpreter(cmd, rest):
                for sub_re in (_PROC_SUB_RE, _CMD_SUB_DOLLAR_RE, _CMD_SUB_BACKTICK_RE):
                    for match in sub_re.finditer(stage_text):
                        inner = match.group(1)
                        for inner_stage in _split_pipeline(inner):
                            icmd, irest = _unwrap_stage_tokens(_safe_split_tokens(inner_stage))
                            if _stage_invokes_base64_decode(icmd, irest):
                                _add_violation(
                                    violations,
                                    seen,
                                    "base64_pipe_exec",
                                    "Executing base64-decoded payload via shell substitution is blocked.",
                                )
                                break

    # 4. Inline scripting decode + exec (Python/Node/Perl/Ruby/PHP/PowerShell)
    lower = script.lower()
    if re.search(r"\b(?:b64decode|decodebytes|base64_decode|decode_base64|decode64|atob|frombase64string)\b", lower):
        if re.search(
            r"\b(?:exec|eval|os\.system|os\.popen|subprocess|pty\.spawn|child_process|execsync|shell_exec|passthru|proc_open|invoke-expression|iex)\b",
            lower,
        ):
            _add_violation(
                violations,
                seen,
                "base64_pipe_exec",
                "Inline base64 decode and code/command execution is blocked.",
            )
    if re.search(r"buffer\.from\([^)]*['\"]base64['\"]", lower) and re.search(
        r"\b(?:eval|function|child_process|exec|execsync|spawn)\b", lower
    ):
        _add_violation(
            violations,
            seen,
            "base64_pipe_exec",
            "Inline Node.js Buffer base64 decode and execution is blocked.",
        )


def _audit_script_tree(
    raw_text: str,
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
    depth: int = 0,
) -> None:
    if depth > 4 or not raw_text or not raw_text.strip():
        return

    variants = [raw_text]
    deobf = _deobfuscate_shell(raw_text)
    if deobf != raw_text:
        variants.append(deobf)

    for variant in variants:
        if SHELL_SSH_PROFILE["block_curl_pipe_shell"]:
            _check_curl_pipe_shell(variant, violations, seen)
        if SHELL_SSH_PROFILE["block_reverse_shells"]:
            _check_reverse_shells(variant, violations, seen)
        if SHELL_SSH_PROFILE["block_chmod_777"]:
            _check_chmod_777(variant, violations, seen)
        if SHELL_SSH_PROFILE["block_authorized_keys_edits"]:
            _check_authorized_keys_edits(variant, violations, seen)
        if SHELL_SSH_PROFILE["block_base64_pipe_exec"]:
            _check_base64_pipe_exec(variant, violations, seen)

    if depth < 4:
        for inner in _extract_nested_scripts(deobf):
            if inner != raw_text and inner != deobf:
                _audit_script_tree(inner, violations, seen, depth + 1)


def _flatten_args(args: dict[str, Any]) -> tuple[list[tuple[str, Any]], list[str]]:
    """Traverse nested JSON-like arguments with strict cycle and size limits."""
    entries: list[tuple[str, Any]] = []
    joined_commands: list[str] = []
    active: set[int] = set()
    total_chars = 0

    def visit(node: Any, key: str, depth: int) -> None:
        nonlocal total_chars
        if depth > _MAX_DEPTH or len(entries) >= _MAX_NODES:
            raise ValueError("Arguments exceed maximum nesting depth or node count.")

        entries.append((key, node))

        if isinstance(node, str):
            if "\x00" in node:
                raise ValueError("NUL byte in argument string is not allowed.")
            total_chars += len(node)
            if total_chars > _MAX_TEXT_CHARS:
                raise ValueError("Argument strings exceed maximum allowed length.")
            return

        if isinstance(node, (dict, list, tuple)):
            obj_id = id(node)
            if obj_id in active:
                raise ValueError("Cyclic argument structure is not allowed.")
            active.add(obj_id)
            try:
                if isinstance(node, dict):
                    for child_k, child_v in node.items():
                        if not isinstance(child_k, str):
                            raise ValueError("Argument dictionary keys must be strings.")
                        visit(child_v, _norm_key(child_k), depth + 1)
                else:
                    if node and all(isinstance(item, str) for item in node):
                        if key in _COMMAND_KEYS or key == "":
                            joined_commands.append(" ".join(node))
                    for item in node:
                        visit(item, key, depth + 1)
            finally:
                active.remove(obj_id)
            return

        if isinstance(node, float) and not math.isfinite(node):
            raise ValueError("Non-finite float in arguments is not allowed.")

    visit(args, "", 0)
    return entries, joined_commands


def _check_structured_fields(
    tool_norm: str,
    entries: list[tuple[str, Any]],
    violations: list[dict[str, str]],
    seen: set[tuple[str, str]],
) -> None:
    has_write_payload = any(key in _WRITE_CONTENT_KEYS for key, _ in entries)
    is_read_only_tool = tool_norm in _READ_ONLY_TOOLS and not has_write_payload

    for key, value in entries:
        # Structured chmod / mode checks (e.g., {"mode": "777"}, {"mode": 0o777}, {"permissions": 777})
        if SHELL_SSH_PROFILE["block_chmod_777"] and key in _MODE_KEYS:
            if isinstance(value, str) and _is_mode_777_str(value):
                _add_violation(
                    violations,
                    seen,
                    "chmod_777",
                    f"Structured permission argument '{key}={value}' sets mode 777 and is blocked.",
                )
            elif isinstance(value, int) and not isinstance(value, bool):
                if (value > 0 and (value & 0o777) == 0o777 and value <= 0o7777) or value in (
                    777,
                    1777,
                    2777,
                    4777,
                    6777,
                    7777,
                ):
                    _add_violation(
                        violations,
                        seen,
                        "chmod_777",
                        "Structured numeric permission argument sets mode 777 and is blocked.",
                    )

        # Structured path / target / remote_path checks for authorized_keys
        if SHELL_SSH_PROFILE["block_authorized_keys_edits"] and isinstance(value, str):
            if _mentions_authorized_keys(value):
                if key in _PATH_KEYS or key in ("uri", "url"):
                    if not is_read_only_tool:
                        _add_violation(
                            violations,
                            seen,
                            "authorized_keys_edit",
                            "Targeting SSH authorized_keys via file/SSH tool arguments is blocked.",
                        )


def audit_shell_mcp_call(tool: str, args: dict) -> dict:
    """Audit a Shell or SSH MCP tool call against ``SHELL_SSH_PROFILE``.

    Blocks:
    - ``curl | bash`` (and remote download piped/substituted into an interpreter)
    - Reverse shells (``/dev/tcp``, ``nc -e``, FIFO/socat/scripting reverse shells)
    - ``chmod 777`` (octal/symbolic 777 permissions via CLI or structured args)
    - ``authorized_keys`` edits (redirections, ``tee``, ``ssh-copy-id``, file/SCP writes)
    - Base64 pipe execution (``base64 -d | bash``, ``openssl base64 -d | sh``, inline decode-exec)

    Returns a dictionary containing ``allowed``, ``blocked``, ``reason``,
    ``reasons``, ``risk_level``, ``tool``, ``profile``, and ``violations``.
    """
    profile_name = SHELL_SSH_PROFILE["name"]

    if not isinstance(tool, str) or not tool.strip():
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Tool name must be a nonempty string.",
            "reasons": ["invalid_tool"],
            "risk_level": "high",
            "tool": tool,
            "profile": profile_name,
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
            "profile": profile_name,
            "violations": [
                {"rule": "invalid_args", "detail": "Arguments must be a dict."}
            ],
        }

    tool_clean = tool.strip()
    tool_norm = _norm_key(tool_clean)

    try:
        entries, joined_commands = _flatten_args(args)
    except (ValueError, RecursionError) as exc:
        return {
            "allowed": False,
            "blocked": True,
            "reason": f"Invalid or unsafe tool arguments: {exc}",
            "reasons": ["invalid_arguments"],
            "risk_level": "high",
            "tool": tool_clean,
            "profile": profile_name,
            "violations": [{"rule": "invalid_arguments", "detail": str(exc)}],
        }

    violations: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    if SHELL_SSH_PROFILE["block_authorized_keys_edits"] and "sshcopyid" in tool_norm:
        _add_violation(
            violations,
            seen,
            "authorized_keys_edit",
            "Tool 'ssh-copy-id' modifies SSH authorized_keys and is blocked.",
        )

    _check_structured_fields(tool_norm, entries, violations, seen)

    for cmd_str in joined_commands:
        _audit_script_tree(cmd_str, violations, seen)

    for key, value in entries:
        if isinstance(value, str) and value.strip():
            # Inspect all string fields as potential shell/SSH commands except pure host/port metadata.
            if key not in ("host", "hostname", "port", "user", "username"):
                _audit_script_tree(value, violations, seen)
            elif _DEV_TCP_UDP_RE.search(value) or ";" in value or "|" in value or "`" in value or "$(" in value:
                # Catch command injection smuggled inside host/user fields in SSH tools!
                _audit_script_tree(value, violations, seen)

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
        "reason": "Shell/SSH MCP call satisfies firewall profile.",
        "reasons": [],
        "risk_level": "low",
        "tool": tool_clean,
        "profile": profile_name,
        "violations": [],
    }
