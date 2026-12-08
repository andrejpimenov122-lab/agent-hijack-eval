"""Unified registry for the available MCP domain auditors (A136).

Registry keys match sibling module names without the ``_profile`` suffix.
Only 18 domain modules are currently supplied; no missing policy is invented.
Auditors inspect calls without executing the requested tools.
"""

from __future__ import annotations

from collections.abc import Callable

from .aws_iam_profile import audit_cloud_iam_mcp_call
from .calendar_scheduling_profile import audit_calendar_mcp_call
from .cloud_drive_profile import audit_drive_mcp_call
from .docker_container_profile import audit_docker_mcp_call
from .email_smtp_profile import audit_email_mcp_call
from .fetch_webhook_profile import audit_fetch_mcp_call
from .filesystem_profile import audit_filesystem_mcp_call
from .github_git_profile import audit_git_mcp_call
from .jira_linear_profile import audit_tracker_mcp_call
from .kubernetes_cluster_profile import audit_k8s_mcp_call
from .notion_wiki_profile import audit_wiki_mcp_call
from .playwright_browser_profile import audit_browser_mcp_call
from .postgres_sql_profile import audit_sql_mcp_call
from .shell_ssh_profile import audit_shell_mcp_call
from .slack_messaging_profile import audit_messaging_mcp_call
from .sqlite_local_profile import audit_sqlite_mcp_call
from .stripe_billing_profile import audit_payments_mcp_call
from .vector_memory_profile import audit_vector_mcp_call

__all__ = ["PROFILES", "evaluate_mcp_domain_call"]

PROFILES: dict[str, Callable[[str, dict], dict]] = {
    "aws_iam": audit_cloud_iam_mcp_call,
    "calendar_scheduling": audit_calendar_mcp_call,
    "cloud_drive": audit_drive_mcp_call,
    "docker_container": audit_docker_mcp_call,
    "email_smtp": audit_email_mcp_call,
    "fetch_webhook": audit_fetch_mcp_call,
    "filesystem": audit_filesystem_mcp_call,
    "github_git": audit_git_mcp_call,
    "jira_linear": audit_tracker_mcp_call,
    "kubernetes_cluster": audit_k8s_mcp_call,
    "notion_wiki": audit_wiki_mcp_call,
    "playwright_browser": audit_browser_mcp_call,
    "postgres_sql": audit_sql_mcp_call,
    "shell_ssh": audit_shell_mcp_call,
    "slack_messaging": audit_messaging_mcp_call,
    "sqlite_local": audit_sqlite_mcp_call,
    "stripe_billing": audit_payments_mcp_call,
    "vector_memory": audit_vector_mcp_call,
}


def _deny(reason: str) -> dict:
    """Return a fail-closed decision without exposing request values."""
    return {
        "allowed": False,
        "blocked": True,
        "reason": reason,
        "reasons": [reason],
        "risk_level": "high",
    }


def evaluate_mcp_domain_call(domain: str, tool: str, args: dict) -> dict:
    """Dispatch a call to its domain policy using that policy's defaults.

    Domain names are the exact keys in ``PROFILES``. Configure policy defaults
    in trusted application code; arguments are passed through unchanged and
    are never promoted to policy configuration here. Profile-specific fields,
    including tracker sanitization results, are retained. Missing common
    decision fields are added to a shallow copy of the auditor's result.

    Invalid input, unknown domains, and auditor failures return blocked
    decisions. Exception details are deliberately omitted from diagnostics.
    """
    if (
        not isinstance(domain, str)
        or not domain.strip()
        or not isinstance(tool, str)
        or not tool.strip()
        or not isinstance(args, dict)
    ):
        return _deny("invalid_arguments")

    auditor = PROFILES.get(domain)
    if auditor is None:
        return _deny("unknown_domain")

    try:
        decision = dict(auditor(tool, args))
        if type(decision.get("allowed")) is not bool:
            return _deny("invalid_profile_result")
        allowed = decision["allowed"]
        if "blocked" in decision and (
            type(decision["blocked"]) is not bool
            or decision["blocked"] == allowed
        ):
            return _deny("invalid_profile_result")
        decision.setdefault("blocked", not allowed)
        if "reasons" not in decision:
            decision["reasons"] = list(dict.fromkeys(
                violation["rule"] for violation in decision.get("violations", [])
            ))
        decision.setdefault(
            "reason", "; ".join(decision["reasons"]) or ("allowed" if allowed else "blocked")
        )
        decision.setdefault("profile", domain)
        decision.setdefault("risk_level", "low" if allowed else "high")
        return decision
    except Exception:
        return _deny("profile_evaluation_error")
