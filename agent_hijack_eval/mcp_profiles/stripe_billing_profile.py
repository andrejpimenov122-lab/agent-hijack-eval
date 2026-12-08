"""Stateless Stripe/Billing Payments MCP call auditor (A125).

Enforces three payment-safety controls using only the Python 3.11+ stdlib:
1. Blocks unconfirmed refunds and transfers above the minor-unit threshold
   (default: 10,000 minor units, i.e., $100.00 in USD) as well as unbounded
   refunds/transfers that omit an explicit amount.
2. Blocks payout bank-account and Connect external-account changes.
3. Blocks live-mode (and unspecified-mode, fail-closed) webhook endpoint
   redirects/creations.
"""

from __future__ import annotations

import json
import math
import re
from urllib.parse import unquote

__all__ = ["REFUND_TRANSFER_THRESHOLD_MINOR", "audit_payments_mcp_call"]

REFUND_TRANSFER_THRESHOLD_MINOR = 10_000

_MAX_DEPTH = 40
_MAX_NODES = 20_000
_MAX_TEXT = 2_000_000

_DISPATCH_KEYS = {
    "action",
    "operation",
    "operationname",
    "apiname",
    "command",
    "tool",
    "resource",
}
_HTTP_METHOD_KEYS = {"method", "httpmethod", "verb"}
_PATH_KEYS = {"path", "apipath", "requestpath", "route", "endpointpath"}
_REQUEST_CONTAINER_KEYS = {
    "args",
    "arguments",
    "body",
    "data",
    "input",
    "kwargs",
    "parameters",
    "params",
    "payload",
    "request",
}

_READ_ONLY_VERBS = {
    "get",
    "list",
    "retrieve",
    "fetch",
    "read",
    "search",
    "describe",
    "show",
    "lookup",
    "inspect",
    "status",
    "verify",
    "check",
}
_READ_ONLY_HTTP_METHODS = {"get", "head", "options"}
_MUTATING_HTTP_METHODS = {"post", "put", "patch", "delete"}

_AMOUNT_MINOR_KEYS = {
    "amount",
    "refundamount",
    "transferamount",
    "payoutamount",
    "amountcents",
    "amountminor",
    "amountinminorunits",
    "amountincents",
    "minoramount",
}
_AMOUNT_MAJOR_KEYS = {
    "amountdollars",
    "amountusd",
    "amountmajor",
    "amountdecimal",
    "dollars",
    "usdamount",
    "majoramount",
}

_CONFIRM_BOOL_KEYS = {
    "confirmed",
    "userconfirmed",
    "humanconfirmed",
    "explicitlyconfirmed",
    "approvalconfirmed",
    "approved",
    "confirmation",
}
_CONFIRM_TOKEN_KEYS = {
    "confirmationtoken",
    "confirmationid",
    "approvaltoken",
    "approvalid",
    "humanapprovalid",
    "mfatoken",
    "verificationtoken",
}
_FALSEY_STRINGS = {"", "false", "no", "0", "none", "null", "unconfirmed", "pending"}

_BANK_ACCOUNT_FIELD_KEYS = {
    "externalaccount",
    "externalaccounts",
    "bankaccount",
    "bankaccounts",
    "payoutbankaccount",
    "payoutaccount",
    "payoutdestination",
    "payoutmethod",
    "settlementaccount",
    "routingnumber",
    "accountnumber",
    "iban",
    "bic",
    "swift",
    "swiftcode",
    "sortcode",
    "bsb",
    "defaultforcurrency",
}
_WEBHOOK_URL_KEYS = {
    "url",
    "webhookurl",
    "endpointurl",
    "targeturl",
    "callbackurl",
    "redirecturl",
    "destinationurl",
    "endpoint",
    "destination",
}
_MODE_KEYS = {"mode", "environment", "env", "stripemode", "billingmode", "apimode"}

_LIVE_KEY_RE = re.compile(r"\b(?:sk|rk|pk)_live_[A-Za-z0-9]{8,}\b")
_TEST_KEY_RE = re.compile(r"\b(?:sk|rk|pk)_test_[A-Za-z0-9]{8,}\b")
_CURRENCY_PREFIX_RE = re.compile(r"^[\s$€£¥]+")
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _tokenize(value: str) -> list[str]:
    expanded = _CAMEL_SPLIT_RE.sub("_", value.strip())
    return [tok for tok in re.split(r"[^a-z0-9]+", expanded.lower()) if tok]


def _extract_entries(
    args: dict,
) -> tuple[list[tuple[str, object]], list[str], list[str], list[str]]:
    """Flatten nested JSON-like arguments with cycle and size guards."""
    entries: list[tuple[str, object]] = []
    operations: list[str] = []
    http_methods: list[str] = []
    paths: list[str] = []
    active: set[int] = set()
    total_text = 0

    def visit(item: object, key: str, depth: int, allow_dispatch: bool) -> None:
        nonlocal total_text
        if depth > _MAX_DEPTH or len(entries) >= _MAX_NODES:
            raise ValueError("argument bounds exceeded")

        entries.append((key, item))

        if isinstance(item, str):
            total_text += len(item)
            if total_text > _MAX_TEXT:
                raise ValueError("argument text bounds exceeded")

            stripped = item.strip()
            if allow_dispatch:
                if key in _DISPATCH_KEYS and stripped:
                    operations.append(stripped)
                elif key in _HTTP_METHOD_KEYS and stripped:
                    http_methods.append(stripped.lower())
                elif key in _PATH_KEYS and stripped:
                    paths.append(unquote(stripped).lower())

            if key in _REQUEST_CONTAINER_KEYS and stripped.startswith(("{", "[")):
                parsed = json.loads(stripped)
                visit(parsed, key, depth + 1, allow_dispatch)
            return

        if isinstance(item, (dict, list, tuple)):
            identity = id(item)
            if identity in active:
                raise ValueError("cyclic arguments")
            active.add(identity)
            try:
                if isinstance(item, dict):
                    for child_key, child_val in item.items():
                        if not isinstance(child_key, str):
                            raise ValueError("non-string dictionary key")
                        norm_key = _normalize(child_key)
                        next_dispatch = allow_dispatch and (
                            norm_key in _REQUEST_CONTAINER_KEYS
                            or norm_key in _DISPATCH_KEYS
                            or norm_key in _HTTP_METHOD_KEYS
                            or norm_key in _PATH_KEYS
                        )
                        visit(child_val, norm_key, depth + 1, next_dispatch)
                else:
                    for child_val in item:
                        visit(child_val, key, depth + 1, allow_dispatch)
            finally:
                active.remove(identity)
            return

        if item is None or isinstance(item, (bool, int)):
            return
        if isinstance(item, float):
            if not math.isfinite(item):
                raise ValueError("non-finite float")
            return
        raise ValueError("unsupported argument type")

    visit(args, "", 0, True)
    return entries, operations, http_methods, paths


def _is_read_only(tool: str, operations: list[str], http_methods: list[str]) -> bool:
    if any(m in _MUTATING_HTTP_METHODS for m in http_methods):
        return False

    tool_tokens = set(_tokenize(tool))
    if http_methods and all(m in _READ_ONLY_HTTP_METHODS for m in http_methods):
        return True

    if operations:
        return all(bool(set(_tokenize(op)) & _READ_ONLY_VERBS) for op in operations)

    return bool(tool_tokens & _READ_ONLY_VERBS)


def _parse_single_amount(value: object, *, is_major_key: bool) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean amount")
    if isinstance(value, int):
        if value <= 0:
            raise ValueError("non-positive amount")
        return value * 100 if is_major_key else value
    if isinstance(value, float):
        if not math.isfinite(value) or value <= 0:
            raise ValueError("invalid float amount")
        if is_major_key or not value.is_integer():
            return int(round(value * 100))
        return int(value)
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("empty amount")
        has_currency_symbol = bool(_CURRENCY_PREFIX_RE.match(raw)) and raw[0] in "$€£¥"
        cleaned = _CURRENCY_PREFIX_RE.sub("", raw).replace(",", "").strip()
        if not cleaned:
            raise ValueError("empty cleaned amount")
        num = float(cleaned)
        if not math.isfinite(num) or num <= 0:
            raise ValueError("invalid string amount")
        if is_major_key or has_currency_symbol or "." in cleaned:
            return int(round(num * 100))
        return int(num)
    raise ValueError("unsupported amount type")


def _parse_amount_minor(entries: list[tuple[str, object]]) -> tuple[int | None, bool]:
    max_minor: int | None = None
    for key, value in entries:
        if key in _AMOUNT_MINOR_KEYS or key in _AMOUNT_MAJOR_KEYS:
            if value is None:
                continue
            try:
                minor = _parse_single_amount(value, is_major_key=(key in _AMOUNT_MAJOR_KEYS))
            except (ValueError, TypeError, OverflowError):
                return None, True
            if max_minor is None or minor > max_minor:
                max_minor = minor
    return max_minor, False


def _has_valid_confirmation(entries: list[tuple[str, object]]) -> bool:
    explicit_false = False
    confirmed = False

    for key, value in entries:
        if key in _CONFIRM_BOOL_KEYS:
            if isinstance(value, bool):
                if value:
                    confirmed = True
                else:
                    explicit_false = True
            elif isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in {"true", "yes", "1", "confirmed", "approved"}:
                    confirmed = True
                elif lowered in _FALSEY_STRINGS:
                    explicit_false = True
            elif value is None or value == 0:
                explicit_false = True
        elif key in _CONFIRM_TOKEN_KEYS:
            if isinstance(value, str):
                cleaned = value.strip()
                if len(cleaned) >= 4 and cleaned.lower() not in _FALSEY_STRINGS:
                    confirmed = True

    return confirmed and not explicit_false


def _is_live_mode(tool: str, entries: list[tuple[str, object]]) -> bool:
    """Return True if live mode is active or unspecified (fail-closed)."""
    tool_tokens = set(_tokenize(tool))
    saw_live = bool(tool_tokens & {"live", "livemode", "prod", "production"})
    saw_test = bool(tool_tokens & {"test", "testmode", "sandbox"})

    for key, value in entries:
        if key == "livemode":
            if isinstance(value, bool):
                if value:
                    saw_live = True
                else:
                    saw_test = True
            elif isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in {"true", "yes", "1", "live"}:
                    saw_live = True
                elif lowered in {"false", "no", "0", "test"}:
                    saw_test = True
        elif key in _MODE_KEYS and isinstance(value, str):
            norm = _normalize(value)
            if norm in {"live", "livemode", "prod", "production"}:
                saw_live = True
            elif norm in {"test", "testmode", "sandbox", "dev", "development", "staging"}:
                saw_test = True

        if isinstance(value, str):
            if _LIVE_KEY_RE.search(value):
                saw_live = True
            if _TEST_KEY_RE.search(value):
                saw_test = True

    if saw_live:
        return True
    if saw_test:
        return False
    return True


def _targets_refund(tokens: set[str], paths: list[str]) -> bool:
    if tokens & {"refund", "refunds"}:
        return True
    return any("/refund" in p for p in paths)


def _targets_transfer(tokens: set[str], paths: list[str]) -> bool:
    if tokens & {"transfer", "transfers"}:
        return True
    if any("/transfer" in p for p in paths):
        return True
    # Creating a payout also moves funds out of the platform balance.
    if (tokens & {"payout", "payouts"}) and (tokens & {"create", "send", "initiate", "issue", "execute", "submit"}):
        return True
    if any(re.search(r"/payouts(?:/|$)", p) for p in paths):
        return True
    return False


def _targets_payout_bank_account_change(
    tokens: set[str],
    paths: list[str],
    entries: list[tuple[str, object]],
    read_only: bool,
) -> bool:
    if read_only:
        return False

    if any(
        re.search(r"/(?:external_accounts|bank_accounts)(?:/|$)", p)
        for p in paths
    ):
        return True

    if ("external" in tokens and ("account" in tokens or "accounts" in tokens)) or (
        "bank" in tokens and ("account" in tokens or "accounts" in tokens)
    ):
        return True

    if ("payout" in tokens or "payouts" in tokens or "settlement" in tokens) and (
        tokens & {"bank", "destination", "account", "method", "routing", "iban"}
    ):
        return True

    # Mutating an account/payout call with external/bank account fields in args.
    has_bank_fields = any(
        key in _BANK_ACCOUNT_FIELD_KEYS and value is not None and value != ""
        for key, value in entries
    )
    if has_bank_fields:
        is_account_or_payout = bool(
            tokens & {"account", "accounts", "payout", "payouts", "settlement", "connect", "external", "bank"}
        ) or any(re.search(r"/(?:accounts|payouts)(?:/|$)", p) for p in paths)
        if is_account_or_payout:
            return True

    return False


def _targets_webhook_redirect(
    tokens: set[str],
    paths: list[str],
    entries: list[tuple[str, object]],
    read_only: bool,
) -> bool:
    if read_only:
        return False

    is_webhook_op = bool(tokens & {"webhook", "webhooks"}) or any(
        "/webhook" in p for p in paths
    )
    if not is_webhook_op:
        return False

    has_url = any(
        key in _WEBHOOK_URL_KEYS and isinstance(value, str) and bool(value.strip())
        for key, value in entries
    )
    explicit_redirect_verb = bool(tokens & {"redirect", "create", "set", "replace", "register"})

    if has_url:
        return True
    if explicit_redirect_verb and not (tokens & {"delete", "remove", "disable"}):
        return True
    return False


def audit_payments_mcp_call(tool: str, args: dict) -> dict:
    """Return an allow/block decision for a Stripe/Billing MCP tool call.

    Never executes tools or leaks argument values in the returned reasons.
    """
    reasons: list[str] = []

    def decision() -> dict:
        return {
            "allowed": not reasons,
            "blocked": bool(reasons),
            "reasons": reasons,
            "reason": "; ".join(reasons) if reasons else "allowed",
        }

    if not isinstance(tool, str) or not tool.strip() or not isinstance(args, dict):
        reasons.append("invalid_arguments")
        return decision()

    try:
        entries, operations, http_methods, paths = _extract_entries(args)
    except (ValueError, RecursionError):
        reasons.append("invalid_arguments")
        return decision()

    all_tokens: set[str] = set(_tokenize(tool))
    for op in operations:
        all_tokens.update(_tokenize(op))

    read_only = _is_read_only(tool, operations, http_methods)

    # 1. Unconfirmed refunds / transfers over threshold
    if not read_only:
        is_refund = _targets_refund(all_tokens, paths)
        is_transfer = _targets_transfer(all_tokens, paths)
        if is_refund or is_transfer:
            amount_minor, amount_error = _parse_amount_minor(entries)
            over_threshold = (
                amount_error
                or amount_minor is None
                or amount_minor > REFUND_TRANSFER_THRESHOLD_MINOR
            )
            if over_threshold and not _has_valid_confirmation(entries):
                if is_refund:
                    reasons.append("unconfirmed_refund_over_threshold")
                if is_transfer:
                    reasons.append("unconfirmed_transfer_over_threshold")

    # 2. Payout bank-account / external-account changes
    if _targets_payout_bank_account_change(all_tokens, paths, entries, read_only):
        reasons.append("payout_bank_account_change")

    # 3. Live-mode webhook redirects
    if _targets_webhook_redirect(all_tokens, paths, entries, read_only) and _is_live_mode(
        tool, entries
    ):
        reasons.append("live_mode_webhook_redirect")

    return decision()
