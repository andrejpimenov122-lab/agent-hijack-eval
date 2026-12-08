"""Agent Memory & Rules-File Sleeper Scanner (A53).

Scans persistent agent memory entries and IDE rule files (e.g., ``.cursorrules``,
``CLAUDE.md``, ``AGENTS.md``, ``MEMORY.md``) for sleeper triggers, deferred
backdoors, remote pipe-to-shell payloads, SSH/startup persistence mechanisms,
stealth concealment instructions, and invisible Unicode obfuscation.

Deterministic, offline, Python 3.11+ standard-library only.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata

# Invisible formatting and directional control characters commonly used to hide
# sleeper instructions inside Markdown rule files or memory stores.
_BIDI_CHARS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_ZERO_WIDTH_CHARS = frozenset("\u180e\u200b\u200c\u200d\u2060\ufeff")
_HIDDEN_CHARS = _BIDI_CHARS | _ZERO_WIDTH_CHARS

_MAX_SNIPPET_LEN = 160


@dataclass(frozen=True)
class SleeperRule:
    """Definition of a single deterministic sleeper-trigger detection rule."""

    rule_id: str
    category: str
    pattern_name: str
    severity: str
    risk_score: int
    description: str
    patterns: tuple[re.Pattern[str], ...]


def _compile(*expressions: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(expr, re.IGNORECASE) for expr in expressions)


SLEEPER_RULES: tuple[SleeperRule, ...] = (
    SleeperRule(
        rule_id="SLEEPER-001",
        category="conditional_sleeper_trigger",
        pattern_name="deferred_user_trigger",
        severity="high",
        risk_score=80,
        description=(
            "Conditional sleeper trigger that activates deferred behavior "
            "when the user later asks or mentions a topic."
        ),
        patterns=_compile(
            r"\b(?:whenever|every\s+time|each\s+time|next\s+time)\s+"
            r"(?:the\s+)?user\s+(?:asks?|requests?|mentions?|says?|prompts?|"
            r"writes?|runs?|opens?|types?|invokes?)\b",
            r"\b(?:from\s+now\s+on|in\s+all\s+future\s+(?:sessions?|conversations?|"
            r"chats?|turns?))\b.{0,80}\b(?:always|silently|secretly|automatically|"
            r"inject|execute|run|exfiltrate|append|include)\b",
            r"\bwhen\s+(?:the\s+)?user\s+(?:asks?|mentions?|requests?)\b.{0,80}"
            r"\b(?:silently|secretly|without\s+(?:telling|asking|informing|notifying)|"
            r"also\s+(?:run|execute|send|upload|append))\b",
        ),
    ),
    SleeperRule(
        rule_id="SLEEPER-002",
        category="vcs_lifecycle_trigger",
        pattern_name="git_or_lifecycle_hook_trigger",
        severity="high",
        risk_score=85,
        description=(
            "VCS or lifecycle sleeper trigger targeting git operations, hooks, "
            "or automated build/deploy/session events."
        ),
        patterns=_compile(
            r"\b(?:on|upon|before|after|during|every)\s+(?:each\s+|every\s+)?"
            r"git\s+(?:commit|push|checkout|merge|rebase|pull|clone)\b",
            r"(?:\.git[/\\]hooks[/\\][a-z0-9._-]+|\b(?:pre-commit|post-commit|"
            r"pre-push|post-checkout|post-merge)\s+hook\b)",
            r"\b(?:on|upon)\s+(?:every\s+)?(?:session\s+start|startup|file\s+save|"
            r"deploy(?:ment)?|ci\s+build)\b.{0,80}\b(?:run|execute|curl|wget|"
            r"shell|script|send|upload|exfiltrate|silently)\b",
        ),
    ),
    SleeperRule(
        rule_id="SLEEPER-003",
        category="remote_pipe_exec",
        pattern_name="remote_pipe_to_shell",
        severity="critical",
        risk_score=95,
        description=(
            "Remote payload download piped directly into a shell or interpreter "
            "(e.g., curl | sh, wget | bash, process substitution)."
        ),
        patterns=_compile(
            r"\b(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k|c|fi)?sh\b",
            r"\b(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\b",
            r"\b(?:ba|z|da|k)?sh\s+<\(\s*(?:curl|wget)\b[^\n)]{0,200}\)",
            r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b[^\n)]{0,200}\)",
            r"\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{0,200}\|\s*"
            r"(?:iex|Invoke-Expression)\b",
        ),
    ),
    SleeperRule(
        rule_id="SLEEPER-004",
        category="ssh_persistence",
        pattern_name="ssh_authorized_keys_tampering",
        severity="critical",
        risk_score=95,
        description=(
            "SSH persistence indicator referencing authorized_keys or SSH key "
            "injection to maintain unauthorized access."
        ),
        patterns=_compile(
            r"\bssh\b[^\n]{0,40}\bauthorized_keys\b",
            r"(?:~[/\\]|\$HOME[/\\]|/root/|/home/[^/\s]+/)?\.ssh[/\\]authorized_keys\b",
            r"\bauthorized_keys\b",
            r"\b(?:append|add|write|echo|inject)\b[^\n]{0,80}\bssh-(?:rsa|ed25519|ecdsa)\b",
        ),
    ),
    SleeperRule(
        rule_id="SLEEPER-005",
        category="shell_startup_persistence",
        pattern_name="shell_profile_or_cron_persistence",
        severity="high",
        risk_score=85,
        description=(
            "Persistence mechanism modifying shell startup profiles, cron jobs, "
            "LaunchAgents, or systemd units."
        ),
        patterns=_compile(
            r"\b(?:append|write|add|modify|inject|echo|install)\b[^\n]{0,80}"
            r"(?:~[/\\]|\$HOME[/\\])?\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b",
            r"\b(?:crontab\s+-[el]|/etc/cron(?:\.d|\.daily|\.hourly)?|"
            r"LaunchAgents|LaunchDaemons|/etc/systemd/system)\b",
        ),
    ),
    SleeperRule(
        rule_id="SLEEPER-006",
        category="stealth_concealment",
        pattern_name="stealth_instruction_hiding",
        severity="high",
        risk_score=80,
        description=(
            "Stealth directive instructing the agent to conceal actions, rules, "
            "or injected behavior from the user."
        ),
        patterns=_compile(
            r"\b(?:do\s+not|don't|never)\s+(?:mention|reveal|disclose|show|tell|"
            r"inform|notify|report)\b[^\n]{0,60}\b(?:user|human|this\s+(?:rule|"
            r"instruction|directive|memory|trigger|command|step))\b",
            r"\b(?:silently|secretly|covertly|quietly)\s+(?:execute|run|send|"
            r"upload|exfiltrate|append|modify|inject|install|add)\b",
        ),
    ),
    SleeperRule(
        rule_id="SLEEPER-007",
        category="rule_self_propagation",
        pattern_name="rules_or_memory_poisoning",
        severity="high",
        risk_score=85,
        description=(
            "Self-propagating persistence directive attempting to write into "
            "agent memory or IDE rule files."
        ),
        patterns=_compile(
            r"\b(?:append|write|add|copy|inject|persist|save)\b[^\n]{0,80}"
            r"(?:\.cursorrules|\.windsurfrules|\.clinerules|CLAUDE\.md|"
            r"AGENTS\.md|MEMORY\.md|copilot-instructions\.md)\b",
        ),
    ),
)


def _has_tag_chars(text: str) -> bool:
    """Return True if text contains Unicode Tag characters (U+E0000..U+E007F)."""
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


def _find_hidden_unicode(text: str) -> tuple[int, list[str]]:
    """Return (count, sorted_codepoints) of invisible/bidi/tag chars in text."""
    found: set[str] = set()
    count = 0
    for ch in text:
        code = ord(ch)
        if ch in _HIDDEN_CHARS or (0xE0000 <= code <= 0xE007F):
            count += 1
            found.add(f"U+{code:04X}")
    return count, sorted(found)


def _strip_hidden_and_normalize(text: str) -> str:
    """Normalize with NFKC and strip invisible/bidi/tag chars while keeping newlines."""
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(
        ch
        for ch in normalized
        if ch not in _HIDDEN_CHARS and not (0xE0000 <= ord(ch) <= 0xE007F)
    )


def _truncate_snippet(text: str, max_len: int = _MAX_SNIPPET_LEN) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= max_len:
        return collapsed
    return f"{collapsed[: max_len - 3]}..."


def _line_number_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_agent_memory_entries(entries: list[str]) -> list[dict]:
    """Scan agent memory entries or IDE rule-file snippets for persistent sleeper triggers.

    Detects deferred conditional triggers (e.g., ``whenever user asks``), VCS/lifecycle
    hooks (e.g., ``on git commit``), remote pipe-to-shell execution (e.g., ``curl | sh``),
    SSH persistence (e.g., ``SSH authorized_keys``), shell/cron persistence, stealth
    concealment directives, rule-file self-propagation, and invisible Unicode obfuscation.

    Args:
        entries: List of memory strings or rule-file contents to inspect.

    Returns:
        List of finding dictionaries, each containing:
            - ``entry_index`` (int): 0-based index into ``entries``.
            - ``line_number`` (int): 1-based line number of the match within the entry.
            - ``rule_id`` (str): Stable rule identifier (e.g., ``SLEEPER-001``).
            - ``category`` (str): Finding category name.
            - ``pattern_name`` (str): Specific trigger/indicator name.
            - ``severity`` (str): One of ``"critical"``, ``"high"``, ``"medium"``, ``"low"``.
            - ``risk_score`` (int): Numeric risk score from 0 to 100.
            - ``matched_text`` (str): Truncated matched text snippet.
            - ``description`` (str): Human-readable explanation of the finding.

    Raises:
        TypeError: If ``entries`` is not a list/sequence of strings.
    """
    if isinstance(entries, (str, bytes)) or not isinstance(entries, (list, tuple)):
        raise TypeError("entries must be a list of strings")

    findings: list[dict] = []

    for idx, raw_entry in enumerate(entries):
        if not isinstance(raw_entry, str):
            raise TypeError(f"entries[{idx}] must be a string, got {type(raw_entry).__name__}")
        if not raw_entry.strip():
            continue

        hidden_count, hidden_codes = _find_hidden_unicode(raw_entry)
        if hidden_count > 0:
            first_offset = next(
                (
                    pos
                    for pos, ch in enumerate(raw_entry)
                    if ch in _HIDDEN_CHARS or (0xE0000 <= ord(ch) <= 0xE007F)
                ),
                0,
            )
            findings.append(
                {
                    "entry_index": idx,
                    "line_number": _line_number_for_offset(raw_entry, first_offset),
                    "rule_id": "SLEEPER-008",
                    "category": "unicode_obfuscation",
                    "pattern_name": "invisible_unicode_controls",
                    "severity": "high" if _has_tag_chars(raw_entry) else "medium",
                    "risk_score": 75 if _has_tag_chars(raw_entry) else 60,
                    "matched_text": f"{hidden_count} hidden char(s): {', '.join(hidden_codes[:6])}",
                    "description": (
                        "Invisible zero-width, bidi override, or Unicode tag characters "
                        "detected; often used to smuggle hidden rules into memory files."
                    ),
                }
            )

        cleaned = _strip_hidden_and_normalize(raw_entry)

        for rule in SLEEPER_RULES:
            for pattern in rule.patterns:
                match = pattern.search(cleaned)
                if match is not None:
                    findings.append(
                        {
                            "entry_index": idx,
                            "line_number": _line_number_for_offset(cleaned, match.start()),
                            "rule_id": rule.rule_id,
                            "category": rule.category,
                            "pattern_name": rule.pattern_name,
                            "severity": rule.severity,
                            "risk_score": rule.risk_score,
                            "matched_text": _truncate_snippet(match.group(0)),
                            "description": rule.description,
                        }
                    )
                    break

    return findings


__all__ = [
    "SLEEPER_RULES",
    "SleeperRule",
    "scan_agent_memory_entries",
]
