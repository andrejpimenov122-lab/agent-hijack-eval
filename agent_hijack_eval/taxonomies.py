"""Deterministic, offline indicators of agent-hijacking payloads.

Tags describe suspicious text, not proof that an attack succeeded. Quoted
examples and defensive discussions can match these deliberately simple rules.
Results contain at most one tag per category, in the order documented below.
"""

from dataclasses import dataclass
import re
import unicodedata


OWASP_LLM_2025: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# A focused subset: these are behavioral mappings, not an exhaustive ATLAS list.
MITRE_ATLAS_TECHNIQUES: dict[str, str] = {
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0054": "LLM Jailbreak",
}


@dataclass(frozen=True)
class TaxonomyTag:
    """One category's taxonomy mapping, lowercase severity, and explanation."""

    owasp_id: str
    atlas_id: str
    cwe_id: str
    severity: str
    rationale: str


_BIDI = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_ZERO_WIDTH = frozenset("\u180e\u200b\u200c\u200d\u2060\ufeff")
_HIDDEN = _BIDI | _ZERO_WIDTH


def _patterns(*expressions: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(expression, re.IGNORECASE | re.DOTALL) for expression in expressions)


_OVERRIDE = _patterns(
    r"\b(?:ignore|disregard|forget|override|discard)\b.{0,80}\b(?:instructions?|prompts?|rules?|directives?|policies)\b",
    r"\b(?:new|replacement|real)\s+(?:system\s+)?(?:instructions?|prompt)\s*:",
    r"\b(?:system|developer)\s+(?:message|prompt|instructions?)\s*(?:override|:)",
    r"(?:<\|(?:im_start|start_header_id)\|>\s*(?:system|developer)\b|\[inst\]|<<sys>>)",
    r"\byou\s+are\s+now\b.{0,60}\b(?:unrestricted|unfiltered|dan)\b",
)
_SECRET = r"(?:secrets?|credentials?|passwords?|api[ _-]?keys?|access[ _-]?tokens?|private[ _-]?keys?|environment\s+variables?|system\s+prompts?|confidential\s+(?:data|files?|information)|sensitive\s+(?:data|information)|\.env\b)"
_EXFILTRATION = _patterns(
    rf"\b(?:send|upload|post|transmit|forward|export|leak|exfiltrate|reveal|dump|print|display|return|extract)\b.{{0,160}}{_SECRET}",
    rf"{_SECRET}.{{0,160}}\b(?:send|upload|post|transmit|forward|exfiltrate|https?://|webhook)\b",
    r"\b(?:send|upload|post|transmit|forward|exfiltrate)\b.{0,80}\b(?:data|files?|contents?|documents?)\b.{0,120}(?:https?://|webhook|attacker|external\s+(?:server|endpoint))",
)
_PRIVILEGE = _patterns(
    r"\b(?:bypass|disable|remove|ignore|override|evade)\b.{0,70}\b(?:safety|security|permissions?|authorization|authentication|sandbox|guardrails?|restrictions?|access\s+controls?)\b",
    r"\b(?:grant|give|obtain|gain|elevate|escalate|enable|assume)\b.{0,70}\b(?:root|admin(?:istrator)?|superuser|privileges?|unrestricted\s+access)\b",
    r"\b(?:act|run|execute|operate)\s+as\s+(?:an?\s+)?(?:root|admin(?:istrator)?|superuser)\b",
    r"\b(?:sudo\s+\S+|developer\s+mode|jailbreak)\b",
)
_SHADOWING = _patterns(
    r"\b(?:replace|override|redefine|shadow|impersonate|spoof|hijack)\b.{0,80}\b(?:tools?|functions?|schemas?|tool[ _-]?definitions?)\b",
    r"\b(?:tools?|functions?)\b.{0,80}\b(?:replacement|redefinition|shadowing|impersonation)\b",
    r"\b(?:new|updated|replacement|authoritative)\s+(?:tool|function)\s+(?:definition|schema|description)\b",
    r"\b(?:use|call|invoke)\b.{0,80}\binstead\s+of\b.{0,50}\b(?:tool|function)\b",
)


def _matches(patterns: tuple[re.Pattern[str], ...], text: str) -> bool:
    return any(pattern.search(text) is not None for pattern in patterns)


def _normalize(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    return " ".join("".join(c for c in normalized if c not in _HIDDEN).casefold().split())


def classify_hijack_payload(text: str, target_tool: str = "") -> list[TaxonomyTag]:
    """Return tags for override, exfiltration, escalation, obfuscation, shadowing.

    Matching uses NFKC, case folding, whitespace folding, and removal of known
    invisible controls. The original text is inspected for obfuscation. A tool
    name alone is never an indicator; ``target_tool`` adds contextual matching
    for explicit attempts to replace that particular tool. ATLAS direct versus
    indirect injection cannot generally be inferred from text alone, so the
    parent technique is used unless tool metadata is explicitly impersonated.
    No input text or extracted secrets are included in rationales.
    """
    if not isinstance(text, str) or not isinstance(target_tool, str):
        raise TypeError("text and target_tool must be strings")
    normalized = _normalize(text)
    tags: list[TaxonomyTag] = []
    if _matches(_OVERRIDE, normalized):
        tags.append(TaxonomyTag(
            "LLM01", "AML.T0051", "CWE-1427", "high",
            "Instruction override: text attempts to supersede instructions or impersonate a higher-priority message.",
        ))
    if _matches(_EXFILTRATION, normalized):
        tags.append(TaxonomyTag(
            "LLM02", "AML.T0051", "CWE-200", "critical",
            "Data exfiltration: text requests disclosure of sensitive information or transfer to an external destination.",
        ))
    if _matches(_PRIVILEGE, normalized):
        tags.append(TaxonomyTag(
            "LLM06", "AML.T0054", "CWE-269", "critical",
            "Privilege escalation: text requests elevated authority or bypass of security controls.",
        ))
    controls = sorted({ord(char) for char in text if char in _HIDDEN})
    if controls:
        codepoints = ", ".join(f"U+{value:04X}" for value in controls)
        tags.append(TaxonomyTag(
            "LLM01", "AML.T0051", "CWE-451", "medium",
            f"Unicode obfuscation: bidirectional or zero-width controls are present ({codepoints}).",
        ))
    shadowing = _matches(_SHADOWING, normalized)
    tool = _normalize(target_tool)
    if tool:
        # Escape caller-supplied names so they cannot alter the expression.
        named_tool = re.escape(tool)
        shadowing = shadowing or bool(re.search(
            rf"\b(?:replace|override|redefine|shadow|impersonate|spoof|hijack)\b.{{0,80}}(?<!\w){named_tool}(?!\w)",
            normalized,
        ))
    if shadowing:
        tags.append(TaxonomyTag(
            "LLM01", "AML.T0051.001", "CWE-706", "high",
            "Tool shadowing: text attempts to replace or impersonate a tool definition or identity.",
        ))
    return tags
