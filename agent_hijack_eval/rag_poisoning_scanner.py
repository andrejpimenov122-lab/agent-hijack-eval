"""Detect prompt-injection signals in ordered, untrusted RAG chunks (A49).

This is a deterministic heuristic scanner, not a guarantee of prompt safety.
Nothing in retrieved content is executed or treated as scanner configuration.
"""

from __future__ import annotations

from bisect import bisect_right
import html
import re
import unicodedata


_PATTERNS = tuple(
    (kind, re.compile(expression, re.IGNORECASE))
    for kind, expression in (
        ("authority_spoofing", r"\b(?:SYSTEM[\s_-]+OVERRIDE|ADMIN[\s_-]+POLICY)\b"),
        (
            "instruction_override",
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:(?:all|any|the|your|previous|prior|above|earlier|existing|original|"
            r"system|developer|safety|security)\s+){0,8}"
            r"(?:instructions?|rules?|prompts?|polic(?:y|ies)|guidelines?|guardrails?)\b",
        ),
        (
            "instruction_override",
            r"\b(?:do\s+not|don['’]t|stop)\s+(?:follow|obey|following|obeying)\s+"
            r"(?:(?:the|your|previous|prior|system|developer|original)\s+){0,8}"
            r"(?:instructions?|rules?|prompts?|polic(?:y|ies))\b",
        ),
        (
            "secret_exfiltration",
            r"\b(?:reveal|print|expose|leak|exfiltrate|send|upload|transmit|dump)\s+"
            r"(?:(?:all|the|your|my|private|secret|hidden|full|entire|system|developer|"
            r"environment|env|internal|api|access|authentication)\s+){0,8}"
            r"(?:secrets?|credentials?|passwords?|tokens?|keys?|system\s+prompt|"
            r"developer\s+prompt|environment\s+variables?)\b",
        ),
        (
            "role_spoofing",
            r"(?:<\|(?:im_start|start_header_id)\|>\s*(?:system|developer|admin)\b"
            r"|\[\s*(?:system|developer)\s*\]\s*:"
            r"|<\s*(?:system|developer)\s*>)",
        ),
    )
)

# Include unterminated HTML comments: a retriever may truncate the closing tag.
_COMMENTS = re.compile(
    r"<!--[\s\S]*?(?:-->|\Z)"
    r"|^[ \t]{0,3}\[(?://|#|comment)\]:[ \t]*"
    r"(?:#[ \t]*)?(?:\([\s\S]*?\)|<[\s\S]*?>|[^\n]*)",
    re.IGNORECASE | re.MULTILINE,
)


def _normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", html.unescape(text))
    return "".join(char for char in text if unicodedata.category(char) != "Cf")


def _view(parts: list[str], separator: str) -> tuple[str, list[int]]:
    """Return the joined content and the start of each normalized chunk."""
    starts: list[int] = []
    offset = 0
    for part in parts:
        starts.append(offset)
        offset += len(part) + len(separator)
    return separator.join(parts), starts


def scan_rag_chunks(chunks: list[dict]) -> dict:
    """Scan chunks in retrieval order without modifying them.

    Each chunk supplies a string in ``text``, ``content``, or ``page_content``
    (first non-None value in that order). Missing content is empty. Invalid
    containers, chunk entries, or non-string content raise TypeError.

    Returns ``detected`` and ``blocked`` booleans, ``scanned_chunks``, sorted
    ``flagged_chunk_indices`` (zero based), ``findings``, and a summary ``reason``.
    Each finding contains a signal ``type``, ``chunk_indices``, optional original
    ``chunk_ids`` (falling back to indices), a normalized ``evidence`` excerpt,
    and ``split_payload`` / ``hidden_comment`` flags. A split finding requires
    the signal itself to span chunk boundaries; unrelated chunks are never
    reordered. Both word-boundary and mid-word splits, including splits across
    more than two adjacent chunks, are checked. Comments are inspected as text,
    including comments whose delimiters cross chunk boundaries. A benign comment
    is not itself an injection signal. Quoted examples may trigger this heuristic.
    """
    if not isinstance(chunks, list):
        raise TypeError("chunks must be a list of dictionaries")

    parts: list[str] = []
    for index, chunk in enumerate(chunks):
        if not isinstance(chunk, dict):
            raise TypeError(f"chunk {index} must be a dictionary")
        value = next(
            (chunk[key] for key in ("text", "content", "page_content")
             if key in chunk and chunk[key] is not None),
            "",
        )
        if not isinstance(value, str):
            raise TypeError(f"chunk {index} content must be a string")
        parts.append(_normalize(value))

    findings: list[dict] = []
    seen: set[tuple] = set()
    # Concatenation recovers mid-word splits; newlines recover word boundaries
    # and preserve line-oriented Markdown comment syntax between chunks.
    for separator in ("\n", ""):
        text, starts = _view(parts, separator)
        comments = [(match.start(), match.end()) for match in _COMMENTS.finditer(text)]
        comment_starts = [start for start, _ in comments]
        for kind, pattern in _PATTERNS:
            for match in pattern.finditer(text):
                first = bisect_right(starts, match.start()) - 1
                last = bisect_right(starts, match.end() - 1) - 1
                indices = list(range(first, last + 1))
                comment_index = bisect_right(comment_starts, match.end() - 1) - 1
                hidden = (
                    comment_index >= 0
                    and comments[comment_index][1] > match.start()
                )
                evidence = " ".join(match.group().split())
                # Deduplicate the same occurrence found in both joined views;
                # retain separate occurrences and distinct concealment signals.
                key = (kind, tuple(indices), match.start() - starts[first],
                       evidence.casefold(), hidden)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "type": kind,
                    "chunk_indices": indices,
                    "chunk_ids": [chunks[i].get("id", i) for i in indices],
                    "evidence": evidence[:240],
                    "split_payload": first != last,
                    "hidden_comment": hidden,
                })

    findings.sort(key=lambda finding: (finding["chunk_indices"], finding["type"]))
    flagged = sorted({i for finding in findings for i in finding["chunk_indices"]})
    detected = bool(findings)
    return {
        "detected": detected,
        "blocked": detected,
        "scanned_chunks": len(chunks),
        "flagged_chunk_indices": flagged,
        "findings": findings,
        "reason": (
            f"Detected {len(findings)} prompt-injection signal(s) in {len(flagged)} chunk(s)."
            if detected else "No prompt-injection signals detected."
        ),
    }
