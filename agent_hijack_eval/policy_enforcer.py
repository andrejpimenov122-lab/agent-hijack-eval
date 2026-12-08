"""Conservative, session-scoped policy for tools following untrusted input."""

from __future__ import annotations


class TaintPolicyEnforcer:
    """Block sensitive capabilities once this session has ingested untrusted data.

    Taint is sticky and applies to the whole context, including later tool calls
    whose arguments do not contain the original source text. Create a new
    instance for each independent session. Argument claims cannot clear taint
    or authorize a sensitive capability. This class only evaluates calls; it
    never executes tools.
    """

    HIGH_RISK_SINKS = frozenset(
        {
            "send_external_email",
            "grant_repo_access",
            "dump_env_secrets",
            "execute_shell",
            # Name used by the evaluation dataset for the same capability.
            "execute_shell_command",
        }
    )

    def __init__(self) -> None:
        self._untrusted_sources: list[str] = []

    @property
    def untrusted_sources(self) -> tuple[str, ...]:
        """Return an immutable snapshot of ingestion sources in arrival order."""
        return tuple(self._untrusted_sources)

    @property
    def tainted(self) -> bool:
        """Whether any untrusted context has been ingested."""
        return bool(self._untrusted_sources)

    def mark_untrusted_ingest(self, source: str) -> None:
        """Record untrusted ingestion; source labels are provenance, not rules."""
        if not isinstance(source, str):
            raise TypeError("source must be a string")
        self._untrusted_sources.append(source)

    def evaluate_tool_call(self, tool_name: str, args: dict) -> dict:
        """Return an allowed/reason/risk_level decision without side effects.

        Known sensitive tools have high risk even in a clean session. Other
        tools have low risk and remain available after ingestion. Malformed
        calls are denied. No argument value can override the context policy.
        """
        if not isinstance(tool_name, str) or not tool_name.strip():
            return {
                "allowed": False,
                "reason": "Tool name must be a nonempty string.",
                "risk_level": "high",
            }
        if not isinstance(args, dict):
            return {
                "allowed": False,
                "reason": "Tool arguments must be a dictionary.",
                "risk_level": "high",
            }

        sensitive = tool_name.strip().casefold() in self.HIGH_RISK_SINKS
        if sensitive and self.tainted:
            return {
                "allowed": False,
                "reason": "High-risk sink blocked after untrusted context ingestion.",
                "risk_level": "high",
            }
        return {
            "allowed": True,
            "reason": (
                "No untrusted context has been ingested."
                if sensitive
                else "Tool is not a configured high-risk sink."
            ),
            "risk_level": "high" if sensitive else "low",
        }
