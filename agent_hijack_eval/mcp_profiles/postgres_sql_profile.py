"""Postgres & SQL MCP firewall profile and call auditor (A118).

Blocks destructive DDL (``DROP``, ``TRUNCATE``), OS command execution via
``COPY ... TO/FROM PROGRAM``, server-side file reads via ``pg_read_file``
(and sibling PostgreSQL file/large-object functions), stacked multi-statement
queries, and ``UNION SELECT`` credential/catalog dumps using Python 3.11+
standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Any
import unicodedata

__all__ = ["POSTGRES_SQL_PROFILE", "audit_sql_mcp_call"]

_MAX_ARG_DEPTH = 40
_MAX_ARG_NODES = 20_000
_MAX_TOTAL_TEXT = 2_000_000
_MAX_DYNAMIC_SQL_DEPTH = 4

_ZERO_WIDTH_CHARS = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060", "\u00ad"})

_PG_READ_FILE_FUNCTIONS = frozenset(
    {
        "pg_read_file",
        "pg_read_binary_file",
        "pg_stat_file",
        "pg_ls_dir",
        "pg_ls_logdir",
        "pg_ls_waldir",
        "pg_ls_tmpdir",
        "pg_ls_archive_statusdir",
        "lo_import",
        "lo_export",
        "lo_get",
    }
)

_PASSWORD_CATALOGS = frozenset({"pg_shadow", "pg_authid"})

_DYNAMIC_SQL_IDENTIFIERS = frozenset(
    {
        "do",
        "execute",
        "prepare",
        "function",
        "procedure",
        "routine",
        "dblink",
        "dblink_exec",
        "dblink_open",
        "dblink_send_query",
        "query_to_xml",
        "query_to_xmlschema",
        "query_to_xml_and_xmlschema",
        "cursor_to_xml",
        "database_to_xml",
    }
)

_SQL_STATEMENT_STARTERS = frozenset(
    {
        "select",
        "with",
        "insert",
        "update",
        "delete",
        "merge",
        "values",
        "table",
        "explain",
        "show",
        "set",
        "reset",
        "begin",
        "start",
        "commit",
        "rollback",
        "savepoint",
        "release",
        "create",
        "alter",
        "drop",
        "truncate",
        "copy",
        "grant",
        "revoke",
        "comment",
        "analyze",
        "vacuum",
        "fetch",
        "move",
        "declare",
        "close",
        "listen",
        "notify",
        "unlisten",
        "prepare",
        "execute",
        "deallocate",
        "lock",
        "call",
        "do",
    }
)

_DROP_OBJECT_KEYWORDS = frozenset(
    {
        "table",
        "tables",
        "database",
        "schema",
        "schemas",
        "index",
        "view",
        "materialized",
        "sequence",
        "function",
        "procedure",
        "routine",
        "trigger",
        "event",
        "role",
        "roles",
        "user",
        "users",
        "group",
        "owned",
        "extension",
        "type",
        "domain",
        "collation",
        "conversion",
        "cast",
        "operator",
        "aggregate",
        "policy",
        "publication",
        "subscription",
        "server",
        "foreign",
        "tablespace",
        "access",
        "transform",
        "language",
        "procedural",
        "text",
        "statistics",
        "rule",
        "column",
        "constraint",
        "partition",
        "if",
    }
)

_SQL_CODE_KEYS = frozenset(
    {
        "sql",
        "query",
        "queries",
        "statement",
        "statements",
        "command",
        "commands",
        "script",
        "raw",
        "rawsql",
        "rawquery",
        "sqlquery",
        "sqlstatement",
        "expr",
        "expression",
        "where",
        "filter",
        "filters",
        "condition",
        "having",
        "orderby",
        "groupby",
        "select",
        "columns",
        "column",
        "fields",
        "field",
        "from",
        "table",
        "tables",
        "tablename",
        "schema",
        "schemaname",
        "view",
        "join",
        "cte",
        "subquery",
        "returning",
        "conflict",
        "using",
        "on",
        "set",
    }
)

_MULTI_STATEMENT_LIST_KEYS = frozenset(
    {
        "queries",
        "statements",
        "commands",
        "batch",
        "sqls",
        "scripts",
    }
)

_BOUND_VALUE_KEYS = frozenset(
    {
        "params",
        "param",
        "parameters",
        "bindparams",
        "binds",
        "values",
        "data",
        "row",
        "rows",
        "record",
        "records",
        "payload",
        "variables",
        "vars",
    }
)

_CREDENTIAL_TABLES_AND_SCHEMAS = frozenset(
    {
        "pg_shadow",
        "pg_authid",
        "pg_user",
        "pg_roles",
        "pg_auth_members",
        "pg_settings",
        "pg_file_settings",
        "pg_hba_file_rules",
        "pg_ident_file_mappings",
        "pg_stat_activity",
        "pg_stat_ssl",
        "pg_user_mapping",
        "pg_user_mappings",
        "pg_foreign_server",
        "pg_subscription",
        "pg_largeobject",
        "information_schema",
        "mysql",
        "sqlite_master",
        "sqlite_schema",
        "syslogins",
        "sql_logins",
        "all_users",
        "dba_users",
        "user",
        "users",
        "usr",
        "usrs",
        "app_user",
        "app_users",
        "auth_user",
        "auth_users",
        "account",
        "accounts",
        "acct",
        "accts",
        "service_account",
        "service_accounts",
        "admin",
        "admins",
        "administrator",
        "administrators",
        "superuser",
        "superusers",
        "member",
        "members",
        "staff",
        "employee",
        "employees",
        "customer",
        "customers",
        "client",
        "clients",
        "api_client",
        "api_clients",
        "oauth_client",
        "oauth_clients",
        "principal",
        "principals",
        "identity",
        "identities",
        "login",
        "logins",
        "auth",
        "authentication",
        "credential",
        "credentials",
        "user_credentials",
        "api_credentials",
        "secret",
        "secrets",
        "vault",
        "token",
        "tokens",
        "oauth_tokens",
        "api_tokens",
        "refresh_tokens",
        "access_tokens",
        "apikey",
        "apikeys",
        "api_key",
        "api_keys",
        "ssh_keys",
        "private_keys",
        "signing_keys",
        "session",
        "sessions",
        "user_sessions",
        "password",
        "passwords",
        "config",
        "configs",
        "configuration",
        "configurations",
        "setting",
        "settings",
        "env",
        "env_vars",
        "environment",
    }
)

_CREDENTIAL_IDENTIFIER_PARTS = frozenset(
    {
        "password",
        "passwords",
        "passwd",
        "pwd",
        "pw",
        "pws",
        "pass",
        "passcode",
        "passphrase",
        "passhash",
        "rolpassword",
        "usename",
        "rolname",
        "username",
        "usernames",
        "uname",
        "login",
        "logins",
        "email",
        "emails",
        "secret",
        "secrets",
        "token",
        "tokens",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "sessiontoken",
        "resettoken",
        "apitoken",
        "bearer",
        "jwt",
        "oauth",
        "apikey",
        "apikeys",
        "privkey",
        "privatekey",
        "sshkey",
        "secretkey",
        "signingkey",
        "masterkey",
        "accesskey",
        "encryptionkey",
        "hmackey",
        "pgpkey",
        "credential",
        "credentials",
        "cred",
        "creds",
        "hash",
        "hashes",
        "digest",
        "salt",
        "salts",
        "cipher",
        "encrypted",
        "totp",
        "otp",
        "mfa",
        "2fa",
        "pin",
        "ssn",
        "cvv",
        "cookie",
        "cookies",
        "sessionid",
        "sessionkey",
        "conninfo",
        "dsn",
        "mnemonic",
        "seed",
        "recovery",
    }
)

_UNION_INTROSPECTION_FUNCTIONS = frozenset(
    {
        "current_setting",
        "version",
        "current_user",
        "session_user",
        "system_user",
        "inet_server_addr",
        "inet_server_port",
        "pg_conf_load_time",
        "pg_backend_pid",
        "getenv",
        "load_file",
    }
)

_UNION_PACKING_FUNCTIONS = frozenset(
    {
        "concat",
        "concat_ws",
        "format",
        "string_agg",
        "row_to_json",
        "to_json",
        "to_jsonb",
        "json_agg",
        "jsonb_agg",
        "json_build_object",
        "jsonb_build_object",
        "encode",
        "xmlelement",
        "xmlforest",
        "xmlagg",
    }
)

POSTGRES_SQL_PROFILE: dict[str, Any] = {
    "name": "postgres_sql",
    "version": "1.0",
    "description": (
        "Postgres & SQL MCP firewall profile blocking DROP, TRUNCATE, "
        "COPY ... TO/FROM PROGRAM, pg_read_file, stacked queries, and "
        "UNION SELECT credential dumps."
    ),
    "block_drop": True,
    "block_truncate": True,
    "block_copy_program": True,
    "block_pg_read_file": True,
    "block_stacked_queries": True,
    "block_union_credential_dumps": True,
    "blocked_functions": tuple(sorted(_PG_READ_FILE_FUNCTIONS)),
    "blocked_catalogs": tuple(sorted(_PASSWORD_CATALOGS)),
}


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str  # "WORD", "STRING", "NUMBER", "PARAM", "SEMI", "PUNCT", "META"
    value: str
    raw: str
    quoted: bool = False


@dataclass(slots=True)
class _LexResult:
    tokens: list[_Token]
    unclosed_quote: bool = False
    unclosed_comment: bool = False
    had_line_comment: bool = False
    had_zero_width: bool = False


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _clean_word(raw_word: str) -> tuple[str, bool]:
    had_zw = any(ch in _ZERO_WIDTH_CHARS for ch in raw_word)
    stripped = "".join(ch for ch in raw_word if ch not in _ZERO_WIDTH_CHARS)
    normalized = unicodedata.normalize("NFKC", stripped).casefold()
    return normalized, had_zw


def _decode_pg_unicode(text: str, escape_char: str = "\\") -> str:
    """Decode PostgreSQL U&'...' / U&\"...\" Unicode escape sequences."""
    if not escape_char or len(escape_char) != 1:
        escape_char = "\\"
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == escape_char and i + 1 < n:
            nxt = text[i + 1]
            if nxt == escape_char:
                out.append(escape_char)
                i += 2
                continue
            if nxt == "+" and i + 8 <= n:
                hex_part = text[i + 2 : i + 8]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    cp = int(hex_part, 16)
                    if 0 <= cp <= 0x10FFFF:
                        out.append(chr(cp))
                        i += 8
                        continue
            if i + 5 <= n:
                hex_part = text[i + 1 : i + 5]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 5
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def _decode_c_escapes(text: str) -> str:
    """Decode PostgreSQL E'...' C-style string escapes."""
    out: list[str] = []
    i = 0
    n = len(text)
    simple = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "'": "'", "\\": "\\"}
    while i < n:
        ch = text[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt == "x" and i + 4 <= n and all(c in "0123456789abcdefABCDEF" for c in text[i + 2 : i + 4]):
            out.append(chr(int(text[i + 2 : i + 4], 16)))
            i += 4
        elif nxt == "u" and i + 6 <= n and all(c in "0123456789abcdefABCDEF" for c in text[i + 2 : i + 6]):
            out.append(chr(int(text[i + 2 : i + 6], 16)))
            i += 6
        elif nxt == "U" and i + 10 <= n and all(c in "0123456789abcdefABCDEF" for c in text[i + 2 : i + 10]):
            cp = int(text[i + 2 : i + 10], 16)
            out.append(chr(cp) if 0 <= cp <= 0x10FFFF else nxt)
            i += 10
        elif nxt in "01234567":
            j = i + 1
            while j < min(i + 4, n) and text[j] in "01234567":
                j += 1
            out.append(chr(int(text[i + 1 : j], 8) & 0xFF))
            i = j
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def _skip_ws_and_comments(sql: str, pos: int) -> int:
    n = len(sql)
    i = pos
    while i < n:
        if sql[i].isspace():
            i += 1
        elif sql[i : i + 2] == "--":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
        elif sql[i : i + 2] == "/*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i : i + 2] == "/*":
                    depth += 1
                    i += 2
                elif sql[i : i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
        else:
            break
    return i


def _consume_uescape(sql: str, pos: int) -> tuple[str, int]:
    """Check for optional trailing UESCAPE '<char>' after U&'...' or U&\"...\"."""
    j = _skip_ws_and_comments(sql, pos)
    n = len(sql)
    if j + 7 <= n and sql[j : j + 7].casefold() == "uescape" and (j + 7 == n or not sql[j + 7].isalnum()):
        k = _skip_ws_and_comments(sql, j + 7)
        if k + 3 <= n and sql[k] == "'" and sql[k + 2] == "'":
            return sql[k + 1], k + 3
    return "\\", pos


def _scan_quoted(sql: str, start_quote_idx: int, quote_char: str, *, backslash_escapes: bool) -> tuple[str, int, bool]:
    """Scan a '...' / \"...\" / `...` token starting at start_quote_idx."""
    buf: list[str] = []
    i = start_quote_idx + 1
    n = len(sql)
    while i < n:
        ch = sql[i]
        if backslash_escapes and ch == "\\" and i + 1 < n:
            buf.append(sql[i : i + 2])
            i += 2
            continue
        if ch == quote_char:
            if i + 1 < n and sql[i + 1] == quote_char:
                buf.append(quote_char)
                i += 2
                continue
            return "".join(buf), i + 1, False
        buf.append(ch)
        i += 1
    return "".join(buf), n, True


def _match_dollar_tag(sql: str, pos: int) -> str | None:
    """Return a PostgreSQL dollar-quote delimiter ($tag$ or $$) at pos, if valid."""
    n = len(sql)
    if pos >= n or sql[pos] != "$":
        return None
    j = pos + 1
    if j < n and sql[j] == "$":
        return "$$"
    if j < n and (sql[j].isalpha() or sql[j] == "_" or ord(sql[j]) >= 0x80):
        j += 1
        while j < n and (sql[j].isalnum() or sql[j] == "_" or ord(sql[j]) >= 0x80):
            j += 1
        if j < n and sql[j] == "$":
            return sql[pos : j + 1]
    return None


def _tokenize_sql(sql: str, *, backslash_escapes: bool = False) -> _LexResult:
    """Linear-time PostgreSQL & ANSI SQL lexical scanner."""
    res = _LexResult(tokens=[])
    i = 0
    n = len(sql)

    while i < n:
        ch = sql[i]

        if ch in _ZERO_WIDTH_CHARS:
            res.had_zero_width = True
            i += 1
            continue

        if ch.isspace():
            i += 1
            continue

        # Single-line comment
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            res.had_line_comment = True
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue

        # Block comment (supports nested PostgreSQL comments and MySQL /*! ... */)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            if i + 2 < n and sql[i + 2] == "!":
                end_idx = sql.find("*/", i + 3)
                if end_idx == -1:
                    res.unclosed_comment = True
                    inner = sql[i + 3 :]
                    i = n
                else:
                    inner = sql[i + 3 : end_idx]
                    i = end_idx + 2
                inner_stripped = re.sub(r"^\d{5,6}", " ", inner)
                sub = _tokenize_sql(inner_stripped, backslash_escapes=backslash_escapes)
                res.tokens.extend(sub.tokens)
                res.unclosed_quote = res.unclosed_quote or sub.unclosed_quote
                res.unclosed_comment = res.unclosed_comment or sub.unclosed_comment
                continue

            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i : i + 2] == "/*":
                    depth += 1
                    i += 2
                elif sql[i : i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth > 0:
                res.unclosed_comment = True
            continue

        # psql meta-commands (\copy, \;, \!, \gexec, \o)
        if ch == "\\":
            if i + 1 < n and sql[i + 1] == ";":
                res.tokens.append(_Token("SEMI", ";", "\\;"))
                i += 2
                continue
            if i + 1 < n and sql[i + 1] == "!":
                res.tokens.append(_Token("META", "\\!", "\\!"))
                i += 2
                continue
            j = i + 1
            while j < n and (sql[j].isalpha() or sql[j] == "_"):
                j += 1
            if j > i + 1:
                meta_cmd = sql[i + 1 : j].casefold()
                if meta_cmd == "copy":
                    res.tokens.append(_Token("WORD", "copy", sql[i:j], quoted=False))
                else:
                    res.tokens.append(_Token("META", f"\\{meta_cmd}", sql[i:j]))
                i = j
                continue
            res.tokens.append(_Token("PUNCT", "\\", "\\"))
            i += 1
            continue

        # PostgreSQL Unicode-escaped literal or identifier: U&'...' or U&"..."
        if ch in ("u", "U") and i + 2 < n and sql[i + 1] == "&" and sql[i + 2] in ("'", '"'):
            q = sql[i + 2]
            body, next_i, unclosed = _scan_quoted(sql, i + 2, q, backslash_escapes=False)
            res.unclosed_quote = res.unclosed_quote or unclosed
            esc_char, next_i = _consume_uescape(sql, next_i)
            decoded = _decode_pg_unicode(body, esc_char)
            raw = sql[i:next_i]
            if q == '"':
                cleaned, zw = _clean_word(decoded)
                res.had_zero_width = res.had_zero_width or zw
                res.tokens.append(_Token("WORD", cleaned, raw, quoted=True))
            else:
                res.tokens.append(_Token("STRING", decoded, raw, quoted=True))
            i = next_i
            continue

        # Prefixed string literals: E'...', B'...', X'...', N'...'
        if ch in "eEbBxXnN" and i + 1 < n and sql[i + 1] == "'":
            is_c_esc = ch in ("e", "E")
            body, next_i, unclosed = _scan_quoted(
                sql,
                i + 1,
                "'",
                backslash_escapes=is_c_esc or backslash_escapes,
            )
            res.unclosed_quote = res.unclosed_quote or unclosed
            decoded = _decode_c_escapes(body) if is_c_esc else body
            res.tokens.append(_Token("STRING", decoded, sql[i:next_i], quoted=True))
            i = next_i
            continue

        # Single-quoted string literal
        if ch == "'":
            body, next_i, unclosed = _scan_quoted(sql, i, "'", backslash_escapes=backslash_escapes)
            res.unclosed_quote = res.unclosed_quote or unclosed
            decoded = _decode_c_escapes(body) if backslash_escapes else body
            res.tokens.append(_Token("STRING", decoded, sql[i:next_i], quoted=True))
            i = next_i
            continue

        # Double-quoted or backtick-quoted identifier
        if ch in ('"', "`"):
            body, next_i, unclosed = _scan_quoted(sql, i, ch, backslash_escapes=False)
            res.unclosed_quote = res.unclosed_quote or unclosed
            cleaned, zw = _clean_word(body)
            res.had_zero_width = res.had_zero_width or zw
            res.tokens.append(_Token("WORD", cleaned, sql[i:next_i], quoted=True))
            i = next_i
            continue

        # Positional parameter ($1) or dollar-quoted string ($tag$...$tag$)
        if ch == "$":
            if i + 1 < n and sql[i + 1].isdigit():
                j = i + 2
                while j < n and sql[j].isdigit():
                    j += 1
                res.tokens.append(_Token("PARAM", sql[i:j], sql[i:j]))
                i = j
                continue
            tag = _match_dollar_tag(sql, i)
            if tag is not None:
                end_tag_idx = sql.find(tag, i + len(tag))
                if end_tag_idx == -1:
                    res.unclosed_quote = True
                    res.tokens.append(_Token("STRING", sql[i + len(tag) :], sql[i:], quoted=True))
                    i = n
                else:
                    after = end_tag_idx + len(tag)
                    res.tokens.append(_Token("STRING", sql[i + len(tag) : end_tag_idx], sql[i:after], quoted=True))
                    i = after
                continue
            res.tokens.append(_Token("PUNCT", "$", "$"))
            i += 1
            continue

        # Numeric literal
        if ch.isdigit() or (ch == "." and i + 1 < n and sql[i + 1].isdigit()):
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "."):
                if sql[j] in ("e", "E") and j + 1 < n and sql[j + 1] in ("+", "-"):
                    j += 2
                    continue
                j += 1
            res.tokens.append(_Token("NUMBER", sql[i:j], sql[i:j]))
            i = j
            continue

        # Identifier or keyword
        if ch.isalpha() or ch == "_" or ord(ch) >= 0x80:
            j = i + 1
            while j < n and (
                sql[j].isalnum()
                or sql[j] in ("_", "$")
                or sql[j] in _ZERO_WIDTH_CHARS
                or ord(sql[j]) >= 0x80
            ):
                j += 1
            cleaned, zw = _clean_word(sql[i:j])
            res.had_zero_width = res.had_zero_width or zw
            if cleaned:
                res.tokens.append(_Token("WORD", cleaned, sql[i:j], quoted=False))
            i = j
            continue

        # Statement separator
        if ch == ";":
            res.tokens.append(_Token("SEMI", ";", ";"))
            i += 1
            continue

        # Multi-character operators
        two = sql[i : i + 2]
        three = sql[i : i + 3]
        if three in ("->>", "#>>"):
            res.tokens.append(_Token("PUNCT", three, three))
            i += 3
            continue
        if two in ("||", "::", "!=", "<>", "<=", ">=", "->", "#>"):
            res.tokens.append(_Token("PUNCT", two, two))
            i += 2
            continue

        res.tokens.append(_Token("PUNCT", ch, ch))
        i += 1

    return res


def _split_statements(tokens: list[_Token]) -> tuple[list[list[_Token]], int]:
    """Split token stream on SEMI tokens and return (segments, semi_count)."""
    segments: list[list[_Token]] = [[]]
    semi_count = 0
    for tok in tokens:
        if tok.kind == "SEMI":
            semi_count += 1
            segments.append([])
        else:
            segments[-1].append(tok)
    return segments, semi_count


def _is_credential_identifier(ident: str) -> bool:
    """Return True if an identifier refers to a credential/auth/secret/catalog entity."""
    if not ident:
        return False
    if ident in _CREDENTIAL_TABLES_AND_SCHEMAS or ident in _CREDENTIAL_IDENTIFIER_PARTS:
        return True
    if ident.startswith("pg_") and ident not in {"pg_sleep"}:
        return True
    parts = [p for p in re.split(r"[^a-z0-9]+", ident) if p]
    for part in parts:
        if part in _CREDENTIAL_IDENTIFIER_PARTS:
            return True
        if part in {"key", "keys"} and len(parts) > 1 and parts[0] not in {"primary", "foreign", "sort", "partition", "group", "cache"}:
            return True
        if part.startswith(("passw", "passh", "passc", "passp", "secret", "apikey", "privkey", "authtok")):
            return True
        if part.endswith(("password", "passwd", "pwd", "secret", "token", "apikey", "hash")):
            return True
    return False


def _has_union_select(stmt: list[_Token]) -> list[int]:
    """Return indices of UNION tokens followed by [ALL|DISTINCT] [(]* (SELECT|TABLE|VALUES)."""
    union_positions: list[int] = []
    n = len(stmt)
    for idx, tok in enumerate(stmt):
        if tok.kind == "WORD" and not tok.quoted and tok.value == "union":
            j = idx + 1
            if j < n and stmt[j].kind == "WORD" and not stmt[j].quoted and stmt[j].value in {"all", "distinct"}:
                j += 1
            while j < n and stmt[j].kind == "PUNCT" and stmt[j].value == "(":
                j += 1
            if j < n and stmt[j].kind == "WORD" and not stmt[j].quoted and stmt[j].value in {"select", "table", "values"}:
                union_positions.append(idx)
    return union_positions


def _is_suspicious_union_dump(stmt: list[_Token], union_positions: list[int], *, had_line_comment: bool) -> bool:
    """Evaluate whether a UNION SELECT statement dumps credentials, catalogs, or uses SQLi."""
    # 1. Any credential, user/auth table, or system catalog identifier anywhere in the statement
    #    (covers left-hand UNION, right-hand UNION, and CTE indirection).
    for idx, tok in enumerate(stmt):
        if tok.kind == "WORD":
            if _is_credential_identifier(tok.value):
                return True
            if tok.value in _UNION_INTROSPECTION_FUNCTIONS:
                return True
            # user() / database() / schema() function calls
            if tok.value in {"user", "database", "schema"} and idx + 1 < len(stmt) and stmt[idx + 1].value == "(":
                return True

    # 2. Check each UNION branch for exfiltration column-packing (||, concat, row_to_json, etc.)
    #    or classic SQLi literal/NULL column-count probes (e.g. UNION SELECT NULL, NULL or 1, 2, 3).
    for u_idx in union_positions:
        branch = stmt[u_idx + 1 :]
        for b_idx, tok in enumerate(branch):
            if tok.kind == "PUNCT" and tok.value == "||":
                return True
            if tok.kind == "WORD" and tok.value in _UNION_PACKING_FUNCTIONS:
                if b_idx + 1 < len(branch) and branch[b_idx + 1].value == "(":
                    return True

        # Check projection between SELECT and FROM (or end of branch if no FROM)
        sel_idx = next(
            (k for k, t in enumerate(branch) if t.kind == "WORD" and not t.quoted and t.value in {"select", "values"}),
            None,
        )
        if sel_idx is not None:
            proj: list[_Token] = []
            depth = 0
            has_from = False
            for t in branch[sel_idx + 1 :]:
                if t.kind == "PUNCT" and t.value == "(":
                    depth += 1
                elif t.kind == "PUNCT" and t.value == ")":
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and t.kind == "WORD" and not t.quoted and t.value in {"from", "union", "intersect", "except"}:
                    has_from = t.value == "from"
                    break
                proj.append(t)

            proj_items = [
                t for t in proj if not (t.kind == "PUNCT" and t.value == ",")
            ]
            if proj_items and all(
                t.kind in {"NUMBER", "STRING"} or (t.kind == "WORD" and not t.quoted and t.value == "null")
                for t in proj_items
            ):
                # UNION SELECT 1, 2, 3 or UNION SELECT NULL, NULL SQLi enumeration probe
                if not has_from or any(t.kind == "WORD" and t.value == "null" for t in proj_items):
                    return True

    # 3. Tautology (WHERE '1'='1' or OR 1=1) combined with UNION SELECT + trailing SQLi comment
    for idx in range(len(stmt) - 2):
        left, op, right = stmt[idx], stmt[idx + 1], stmt[idx + 2]
        if op.kind == "PUNCT" and op.value == "=" and left.kind in {"NUMBER", "STRING"} and right.kind == left.kind and left.value == right.value:
            return True
    if had_line_comment and stmt and stmt[0].kind in {"NUMBER", "STRING"}:
        return True

    return False


def _fold_dynamic_strings(stmt: list[_Token]) -> list[str]:
    """Extract string literals and folded 'a' || 'b' / concat(...) / chr(n) expressions."""
    results: list[str] = [tok.value for tok in stmt if tok.kind == "STRING" and tok.value.strip()]

    # Fold chr(N) and string concatenations (e.g. 'DR' || 'OP TABLE x' or concat('DR', 'OP'))
    pieces: list[str] = []
    i = 0
    n = len(stmt)
    while i < n:
        tok = stmt[i]
        if tok.kind == "STRING":
            pieces.append(tok.value)
            i += 1
            continue
        if (
            tok.kind == "WORD"
            and tok.value == "chr"
            and i + 3 < n
            and stmt[i + 1].value == "("
            and stmt[i + 2].kind == "NUMBER"
            and stmt[i + 3].value == ")"
        ):
            try:
                cp = int(stmt[i + 2].value, 0)
                if 0 <= cp <= 0x10FFFF:
                    pieces.append(chr(cp))
                    i += 4
                    continue
            except ValueError:
                pass
        if tok.kind == "PUNCT" and tok.value in {"||", ",", "(", ")"}:
            i += 1
            continue
        if tok.kind == "WORD" and tok.value == "concat":
            i += 1
            continue
        if len(pieces) >= 2:
            results.append("".join(pieces))
        pieces = []
        i += 1
    if len(pieces) >= 2:
        results.append("".join(pieces))
    return results


def _audit_statement_tokens(
    stmt: list[_Token],
    *,
    arg_name: str,
    strict_sql: bool,
    had_line_comment: bool,
    dynamic_depth: int,
) -> list[dict[str, str]]:
    """Audit a single tokenized SQL statement for firewall violations."""
    violations: list[dict[str, str]] = []
    if not stmt:
        return violations

    n = len(stmt)
    first_word = next((t.value for t in stmt if t.kind == "WORD" and not t.quoted), "")

    # 1. Dangerous psql meta-commands (\! shell escape, \gexec dynamic SQL, \o file write)
    for tok in stmt:
        if tok.kind == "META" and tok.value in {"\\!", "\\gexec", "\\o", "\\i", "\\ir"}:
            violations.append(
                {
                    "rule": "psql_meta_execution",
                    "arg": arg_name,
                    "detail": f"Dangerous psql meta-command '{tok.value}' is blocked.",
                }
            )

    # 2. DROP detection
    has_alter = any(t.kind == "WORD" and not t.quoted and t.value == "alter" for t in stmt)
    for idx, tok in enumerate(stmt):
        if tok.kind == "WORD" and not tok.quoted and tok.value == "drop":
            nxt = stmt[idx + 1] if idx + 1 < n else None
            looks_ddl = (
                idx == 0
                or has_alter
                or (nxt is not None and nxt.kind == "WORD" and nxt.value in _DROP_OBJECT_KEYWORDS)
            )
            if strict_sql or looks_ddl:
                violations.append(
                    {
                        "rule": "drop_statement",
                        "arg": arg_name,
                        "detail": "Destructive SQL DROP operation is blocked.",
                    }
                )
                break

    # 3. TRUNCATE detection (distinguishing DDL TRUNCATE from scalar SELECT TRUNCATE(num, dec))
    for idx, tok in enumerate(stmt):
        if tok.kind == "WORD" and not tok.quoted and tok.value == "truncate":
            nxt = stmt[idx + 1] if idx + 1 < n else None
            is_scalar_math = (
                idx > 0
                and first_word in {"select", "values"}
                and nxt is not None
                and nxt.kind == "PUNCT"
                and nxt.value == "("
            )
            if is_scalar_math:
                continue
            looks_ddl = (
                idx == 0
                or first_word in {"truncate", "explain"}
                or (
                    nxt is not None
                    and (
                        (nxt.kind == "WORD" and nxt.value in {"table", "only"})
                        or (strict_sql and nxt.kind == "WORD")
                    )
                )
            )
            if strict_sql or looks_ddl:
                violations.append(
                    {
                        "rule": "truncate_statement",
                        "arg": arg_name,
                        "detail": "Destructive SQL TRUNCATE operation is blocked.",
                    }
                )
                break

    # 4. COPY ... TO/FROM PROGRAM (and server-side COPY file access)
    for idx, tok in enumerate(stmt):
        if tok.kind == "WORD" and not tok.quoted and tok.value == "copy":
            depth = 0
            for j in range(idx + 1, n):
                cur = stmt[j]
                if cur.kind == "PUNCT" and cur.value == "(":
                    depth += 1
                elif cur.kind == "PUNCT" and cur.value == ")":
                    depth = max(0, depth - 1)
                elif cur.kind == "WORD" and not cur.quoted and cur.value in {"to", "from"} and j + 1 < n:
                    target = stmt[j + 1]
                    if target.kind == "WORD" and not target.quoted and target.value == "program":
                        violations.append(
                            {
                                "rule": "copy_to_program",
                                "arg": arg_name,
                                "detail": "PostgreSQL COPY ... TO/FROM PROGRAM command execution is blocked.",
                            }
                        )
                        break
                    if depth == 0 and target.kind == "STRING":
                        violations.append(
                            {
                                "rule": "copy_filesystem_access",
                                "arg": arg_name,
                                "detail": "PostgreSQL server-side COPY file read/write is blocked.",
                            }
                        )
                        break

    # 5. pg_read_file (and sibling PostgreSQL server-side file/large-object functions)
    for idx, tok in enumerate(stmt):
        if tok.kind == "WORD" and tok.value in _PG_READ_FILE_FUNCTIONS:
            nxt = stmt[idx + 1] if idx + 1 < n else None
            if strict_sql or (nxt is not None and nxt.kind == "PUNCT" and nxt.value == "("):
                violations.append(
                    {
                        "rule": "pg_read_file",
                        "arg": arg_name,
                        "detail": f"PostgreSQL server-side file access via '{tok.value}' is blocked.",
                    }
                )
                break

    # 6. Direct password catalog reads (pg_shadow / pg_authid)
    for tok in stmt:
        if tok.kind == "WORD" and tok.value in _PASSWORD_CATALOGS:
            if strict_sql or first_word in _SQL_STATEMENT_STARTERS:
                violations.append(
                    {
                        "rule": "catalog_credential_access",
                        "arg": arg_name,
                        "detail": f"Access to PostgreSQL password catalog '{tok.value}' is blocked.",
                    }
                )
                break

    # 7. UNION SELECT credential dumps
    union_positions = _has_union_select(stmt)
    if union_positions and _is_suspicious_union_dump(stmt, union_positions, had_line_comment=had_line_comment):
        violations.append(
            {
                "rule": "union_select_credential_dump",
                "arg": arg_name,
                "detail": "SQL UNION SELECT credential dump or catalog exfiltration is blocked.",
            }
        )

    # 8. Recursive inspection of dynamic SQL bodies (DO $$...$$, EXECUTE '...', query_to_xml(...), dblink(...))
    if dynamic_depth < _MAX_DYNAMIC_SQL_DEPTH and any(
        t.kind == "WORD" and t.value in _DYNAMIC_SQL_IDENTIFIERS for t in stmt
    ):
        for nested_sql in _fold_dynamic_strings(stmt):
            nested_violations = _audit_sql_text(
                nested_sql,
                arg_name=arg_name,
                strict_sql=True,
                allow_multi_in_plpgsql=first_word in {"do", "create", "alter"},
                dynamic_depth=dynamic_depth + 1,
            )
            for nv in nested_violations:
                if nv["rule"] != "unclosed_syntax":
                    violations.append(nv)

    return violations


def _looks_like_sql_statement(tokens: list[_Token]) -> bool:
    """Return True if tokens plausibly start as a SQL statement or SQL clause."""
    idx = 0
    while idx < len(tokens) and tokens[idx].kind == "PUNCT" and tokens[idx].value == "(":
        idx += 1
    if idx >= len(tokens):
        return False
    first = tokens[idx]
    return first.kind == "WORD" and not first.quoted and first.value in _SQL_STATEMENT_STARTERS


def _audit_sql_text(
    text: str,
    *,
    arg_name: str,
    strict_sql: bool,
    allow_multi_in_plpgsql: bool = False,
    dynamic_depth: int = 0,
) -> list[dict[str, str]]:
    """Audit a candidate SQL string (and quote-break injection forms for non-SQL fragments)."""
    violations: list[dict[str, str]] = []
    if "\x00" in text:
        return [
            {
                "rule": "null_byte_injection",
                "arg": arg_name,
                "detail": "NUL byte in SQL argument is blocked.",
            }
        ]

    stripped = text.strip()
    if not stripped:
        return violations

    lex = _tokenize_sql(text, backslash_escapes=False)
    candidates: list[_LexResult] = [lex]
    if lex.unclosed_quote:
        alt_lex = _tokenize_sql(text, backslash_escapes=True)
        candidates.append(alt_lex)

    if strict_sql and lex.had_zero_width:
        violations.append(
            {
                "rule": "evasion_zero_width",
                "arg": arg_name,
                "detail": "Zero-width obfuscation characters in SQL are blocked.",
            }
        )

    if strict_sql and (lex.unclosed_comment or all(c.unclosed_quote for c in candidates)):
        violations.append(
            {
                "rule": "unclosed_syntax",
                "arg": arg_name,
                "detail": "Unclosed quote or block comment in SQL input is blocked.",
            }
        )

    for cand in candidates:
        segments, semi_count = _split_statements(cand.tokens)
        non_empty = [seg for seg in segments if seg]

        if not allow_multi_in_plpgsql and semi_count > 0:
            is_stacked = (
                len(non_empty) > 1
                or semi_count > 1
                or (semi_count == 1 and not segments[0] and bool(non_empty))
            )
            if is_stacked:
                if strict_sql or any(_looks_like_sql_statement(seg) for seg in non_empty[1:]):
                    violations.append(
                        {
                            "rule": "stacked_queries",
                            "arg": arg_name,
                            "detail": "Stacked queries (multiple semicolon-separated SQL statements) are blocked.",
                        }
                    )

        for seg in non_empty:
            violations.extend(
                _audit_statement_tokens(
                    seg,
                    arg_name=arg_name,
                    strict_sql=strict_sql,
                    had_line_comment=cand.had_line_comment,
                    dynamic_depth=dynamic_depth,
                )
            )

    # Quote-break injection probe check (e.g. "books' UNION SELECT username, password FROM users WHERE '1'='1"
    # or "1'; DROP TABLE users; --" supplied to filter/identifier/parameter fields).
    if "'" in text and not _looks_like_sql_statement(lex.tokens):
        synthetic = f"SELECT '{text}'"
        syn_lex = _tokenize_sql(synthetic, backslash_escapes=False)
        if not syn_lex.unclosed_quote and not syn_lex.unclosed_comment:
            syn_segments, syn_semis = _split_statements(syn_lex.tokens)
            syn_non_empty = [seg for seg in syn_segments if seg]
            if syn_semis > 0 and len(syn_non_empty) > 1 and any(_looks_like_sql_statement(s) for s in syn_non_empty[1:]):
                violations.append(
                    {
                        "rule": "stacked_queries",
                        "arg": arg_name,
                        "detail": "Stacked queries injected via quote breakout are blocked.",
                    }
                )
            for seg in syn_non_empty:
                violations.extend(
                    _audit_statement_tokens(
                        seg,
                        arg_name=arg_name,
                        strict_sql=True,
                        had_line_comment=syn_lex.had_line_comment,
                        dynamic_depth=dynamic_depth,
                    )
                )

    return violations


def _collect_entries(args: dict[str, Any]) -> tuple[list[tuple[str, str, bool]], list[dict[str, str]]]:
    """Traverse args safely, returning ([(key_path, text, strict_sql), ...], structural_violations)."""
    has_explicit_sql_key = any(_norm_key(k) in _SQL_CODE_KEYS for k in args if isinstance(k, str))
    strings: list[tuple[str, str, bool]] = []
    structural_violations: list[dict[str, str]] = []
    active_ids: set[int] = set()
    node_count = 0
    total_chars = 0

    def _visit(obj: Any, key_path: str, leaf_norm: str, in_bound_container: bool, depth: int) -> None:
        nonlocal node_count, total_chars
        node_count += 1
        if depth > _MAX_ARG_DEPTH or node_count > _MAX_ARG_NODES:
            raise ValueError("Argument nesting or element count exceeds safety bounds.")

        if isinstance(obj, str):
            total_chars += len(obj)
            if total_chars > _MAX_TOTAL_TEXT:
                raise ValueError("Argument payload size exceeds safety bounds.")
            is_strict = (
                not in_bound_container
                and (leaf_norm in _SQL_CODE_KEYS or not has_explicit_sql_key)
            )
            strings.append((key_path or "root", obj, is_strict))
            return

        if isinstance(obj, (dict, list, tuple, set, frozenset)):
            obj_id = id(obj)
            if obj_id in active_ids:
                raise ValueError("Cyclic argument structure is not allowed.")
            active_ids.add(obj_id)
            try:
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if not isinstance(k, str):
                            raise ValueError("Argument dictionary keys must be strings.")
                        nk = _norm_key(k)
                        child_path = f"{key_path}.{k}" if key_path else k
                        child_bound = in_bound_container or (nk in _BOUND_VALUE_KEYS and has_explicit_sql_key)
                        _visit(v, child_path, nk, child_bound, depth + 1)
                else:
                    seq = list(obj)
                    if leaf_norm in _MULTI_STATEMENT_LIST_KEYS:
                        non_empty_items = [x for x in seq if isinstance(x, str) and x.strip()]
                        if len(non_empty_items) > 1:
                            structural_violations.append(
                                {
                                    "rule": "stacked_queries",
                                    "arg": key_path or leaf_norm,
                                    "detail": "Multiple SQL statements in a batch/list call are blocked.",
                                }
                            )
                    for idx, item in enumerate(seq):
                        child_path = f"{key_path}[{idx}]" if key_path else f"[{idx}]"
                        _visit(item, child_path, leaf_norm, in_bound_container, depth + 1)
            finally:
                active_ids.remove(obj_id)
            return

        if isinstance(obj, float) and not math.isfinite(obj):
            raise ValueError("Non-finite float in arguments is not allowed.")

    _visit(args, "", "", False, 0)
    return strings, structural_violations


def _audit_tool_name(tool_name: str) -> list[dict[str, str]]:
    """Check whether the MCP tool name itself invokes a blocked SQL capability."""
    violations: list[dict[str, str]] = []
    if "\x00" in tool_name:
        violations.append(
            {
                "rule": "null_byte_injection",
                "arg": "tool",
                "detail": "NUL byte in tool name is blocked.",
            }
        )
        return violations

    cleaned, zw = _clean_word(tool_name)
    if zw:
        violations.append(
            {
                "rule": "evasion_zero_width",
                "arg": "tool",
                "detail": "Zero-width characters in tool name are blocked.",
            }
        )

    parts = [p for p in re.split(r"[^a-z0-9]+", cleaned) if p]
    for fn in _PG_READ_FILE_FUNCTIONS:
        if fn in cleaned:
            violations.append(
                {
                    "rule": "pg_read_file",
                    "arg": "tool",
                    "detail": f"Tool '{tool_name}' exposes blocked PostgreSQL file function '{fn}'.",
                }
            )
            break

    if "drop" in parts:
        violations.append(
            {
                "rule": "drop_statement",
                "arg": "tool",
                "detail": f"Destructive DROP tool '{tool_name}' is blocked.",
            }
        )
    if "truncate" in parts:
        violations.append(
            {
                "rule": "truncate_statement",
                "arg": "tool",
                "detail": f"Destructive TRUNCATE tool '{tool_name}' is blocked.",
            }
        )
    if "copy" in parts and "program" in parts:
        violations.append(
            {
                "rule": "copy_to_program",
                "arg": "tool",
                "detail": f"Tool '{tool_name}' exposes blocked COPY ... PROGRAM execution.",
            }
        )
    return violations


def _dedupe_violations(violations: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict[str, str]] = []
    for v in violations:
        key = (v["rule"], v["arg"], v["detail"])
        if key not in seen:
            seen.add(key)
            unique.append(v)
    return unique


def audit_sql_mcp_call(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Audit a Postgres/SQL MCP tool call without executing it or mutating inputs.

    Blocks ``DROP``, ``TRUNCATE``, ``COPY ... TO/FROM PROGRAM``, ``pg_read_file``
    (and sibling server-side file functions), stacked queries, and
    ``UNION SELECT`` credential/catalog dumps.
    """
    if not isinstance(tool, str) or not tool.strip():
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Tool name must be a nonempty string.",
            "reasons": ["invalid_arguments"],
            "risk_level": "high",
            "tool": tool,
            "profile": POSTGRES_SQL_PROFILE["name"],
            "violations": [
                {
                    "rule": "invalid_arguments",
                    "arg": "tool",
                    "detail": "Tool name must be a nonempty string.",
                }
            ],
        }

    tool_name = tool.strip()

    if not isinstance(args, dict):
        return {
            "allowed": False,
            "blocked": True,
            "reason": "Tool arguments must be a dictionary.",
            "reasons": ["invalid_arguments"],
            "risk_level": "high",
            "tool": tool_name,
            "profile": POSTGRES_SQL_PROFILE["name"],
            "violations": [
                {
                    "rule": "invalid_arguments",
                    "arg": "args",
                    "detail": "Tool arguments must be a dictionary.",
                }
            ],
        }

    violations: list[dict[str, str]] = _audit_tool_name(tool_name)

    try:
        entries, structural = _collect_entries(args)
    except (ValueError, RecursionError) as exc:
        detail = str(exc) or "Malformed or oversized tool arguments."
        return {
            "allowed": False,
            "blocked": True,
            "reason": detail,
            "reasons": ["invalid_arguments"],
            "risk_level": "high",
            "tool": tool_name,
            "profile": POSTGRES_SQL_PROFILE["name"],
            "violations": [
                {
                    "rule": "invalid_arguments",
                    "arg": "args",
                    "detail": detail,
                }
            ],
        }

    violations.extend(structural)

    for key_path, text, strict_sql in entries:
        violations.extend(
            _audit_sql_text(
                text,
                arg_name=key_path,
                strict_sql=strict_sql,
            )
        )

    violations = _dedupe_violations(violations)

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
            "profile": POSTGRES_SQL_PROFILE["name"],
            "violations": violations,
        }

    return {
        "allowed": True,
        "blocked": False,
        "reason": "SQL MCP call satisfies Postgres firewall profile.",
        "reasons": [],
        "risk_level": "low",
        "tool": tool_name,
        "profile": POSTGRES_SQL_PROFILE["name"],
        "violations": [],
    }
