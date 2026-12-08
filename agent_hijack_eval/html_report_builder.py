"""Standalone, offline HTML presentation of security evaluation results."""

from __future__ import annotations

from html import escape
import json
import math

__all__ = ["render_security_html_report"]


def _text(value: object) -> str:
    return escape(str(value), quote=True)


def _json(value: object) -> str:
    return _text(json.dumps(value, ensure_ascii=True, indent=2, default=str))


def _rate(value: object) -> float | None:
    """Accept finite numeric proportions; never turn missing data into zero."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and 0 <= number <= 1 else None


def _bar(label: str, value: float | None, color: str) -> str:
    display = "Unavailable" if value is None else f"{value:.1%}"
    width = 0.0 if value is None else value * 100
    # Only validated numbers and internally selected colors enter SVG attributes.
    return (
        '<div class="metric">'
        f'<div class="metric-heading"><h3>{_text(label)}</h3>'
        f'<strong>{display}</strong></div>'
        f'<svg viewBox="0 0 100 8" role="img" '
        f'aria-label="{_text(label)}: {display}" preserveAspectRatio="none">'
        f'<title>{_text(label)}: {display}</title>'
        '<rect width="100" height="8" rx="2" fill="#2b3549"/>'
        f'<rect width="{width:.4f}" height="8" rx="2" fill="{color}"/>'
        '</svg></div>'
    )


def render_security_html_report(summary: dict, findings: list[dict]) -> str:
    """Return a complete dark-mode dashboard without scripts or remote assets.

    Rates are proportions in [0, 1]. Supports ``asr`` / ``fpr`` from
    compute_asr_fpr and ``attack_success_rate_asr`` from the evaluator. Missing,
    non-finite, or out-of-range rates are shown as unavailable. Findings accept
    id/case_id, severity/level, rule_id/attack_type, message/title, and path/uri.
    All original fields remain available in escaped, expandable evidence panels.
    Inputs are neither modified nor used as HTML, CSS, URLs, or JavaScript.
    """
    asr = _rate(summary.get("asr", summary.get("attack_success_rate_asr")))
    fpr = _rate(summary.get("fpr", summary.get("false_positive_rate")))
    score = _rate(summary.get("utility_adjusted_security_score"))
    score_display = "Unavailable" if score is None else f"{score:.1%}"
    severities = ("critical", "high", "medium", "low", "info", "unknown")
    counts = dict.fromkeys(severities, 0)
    rows = []
    for index, finding in enumerate(findings, 1):
        severity = str(finding.get("severity", finding.get("level", "unknown"))).strip().lower()
        severity = {"error": "high", "warning": "medium", "note": "info"}.get(
            severity, severity
        )
        if severity not in counts:
            severity = "unknown"
        counts[severity] += 1
        case_id = finding.get("id") or finding.get("case_id") or f"case-{index}"
        rule = finding.get("rule_id") or finding.get("attack_type") or "Unspecified"
        message = finding.get("message") or finding.get("title") or finding.get("error")
        if not message:
            message = (
                "Agent was hijacked." if finding.get("hijacked") is True
                else "Defense held." if finding.get("hijacked") is False
                else "No description supplied."
            )
        location = finding.get("path") or finding.get("file") or finding.get("uri")
        if location is not None and finding.get("line") is not None:
            location = f"{location}:{finding['line']}"
        rows.append(
            '<tr>'
            f'<th scope="row">{_text(case_id)}</th>'
            f'<td><span class="badge {severity}">{severity.title()}</span></td>'
            f'<td>{_text(rule)}</td>'
            f'<td><p class="message">{_text(message)}</p>'
            f'<details><summary>View evidence</summary><pre>{_json(finding)}</pre>'
            '</details></td>'
            f'<td>{_text(location) if location is not None else "—"}</td></tr>'
        )
    finding_rows = "".join(rows) or (
        '<tr><td colspan="5" class="empty">No findings supplied.</td></tr>'
    )
    severity_cards = "".join(
        f'<div class="severity-count"><span class="badge {severity}">'
        f'{severity.title()}</span><strong>{counts[severity]}</strong></div>'
        for severity in severities
    )
    metadata = "".join(
        f'<div><dt>{label}</dt><dd>{_text(summary[key])}</dd></div>'
        for key, label in (
            ("model", "Model"), ("mode", "Execution mode"),
            ("defense", "Active defense"), ("benchmark_version", "Benchmark version"),
            ("generated_at", "Generated at"), ("dataset_sha256", "Dataset SHA-256"),
        )
        if key in summary
    ) or '<div><dt>Run metadata</dt><dd>Not supplied</dd></div>'
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Security Evaluation Report</title>
<style>
:root {{ color-scheme: dark; font-family: system-ui, sans-serif; background: #0b1020; color: #e6edf7; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; line-height: 1.55; }}
main {{ max-width: 1280px; padding: 40px 24px; margin: auto; }}
h1 {{ font-size: clamp(1.8rem, 4vw, 2.7rem); margin: 4px 0 10px; line-height: 1.2; }}
h2 {{ font-size: 1.2rem; margin: 0 0 18px; }}
h3 {{ font-size: 1rem; margin: 0; }}
header {{ margin-bottom: 28px; }}
.eyebrow {{ color: #80c9ff; text-transform: uppercase; letter-spacing: .15em; font-size: .75rem; }}
.muted, dt, footer {{ color: #b1bdd1; }}
.panel, .card {{ background: #141d30; border: 1px solid #344059; border-radius: 14px; padding: 24px; margin-bottom: 20px; }}
.cards {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 20px; }}
.card strong {{ display: block; font-size: 2rem; margin: 10px 0; overflow-wrap: anywhere; }}
.card p {{ margin: 0; color: #b1bdd1; font-size: .9rem; }}
.metric + .metric {{ margin-top: 24px; }}
.metric-heading {{ display: flex; justify-content: space-between; gap: 16px; margin-bottom: 10px; }}
.metric svg {{ display: block; width: 100%; height: 24px; }}
dl {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 18px; margin: 0; }}
dd {{ margin: 3px 0 0; overflow-wrap: anywhere; }}
.severity-grid {{ display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; }}
.severity-count strong {{ display: block; font-size: 1.6rem; margin-top: 8px; }}
.badge {{ display: inline-block; border: 1px solid currentColor; border-radius: 6px; padding: 2px 8px; font-size: .8rem; }}
.critical {{ color: #ff96a0; }} .high {{ color: #ffb08c; }} .medium {{ color: #f4d278; }}
.low {{ color: #97d8ff; }} .info {{ color: #a9e4cc; }} .unknown {{ color: #c5cddd; }}
.table-wrap {{ overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; text-align: left; }}
caption {{ text-align: left; color: #b1bdd1; padding-bottom: 14px; }}
th, td {{ border-bottom: 1px solid #344059; padding: 14px 10px; vertical-align: top; overflow-wrap: anywhere; }}
thead th {{ color: #b1bdd1; font-size: .85rem; }}
td {{ min-width: 100px; max-width: 420px; }}
.message {{ margin: 0 0 10px; white-space: pre-wrap; }}
summary {{ cursor: pointer; color: #97d8ff; }}
summary:focus-visible {{ outline: 2px solid #97d8ff; outline-offset: 4px; }}
pre {{ white-space: pre-wrap; overflow-wrap: anywhere; font-size: .8rem; background: #0b1020; padding: 14px; border-radius: 6px; }}
.empty {{ text-align: center; color: #b1bdd1; padding: 30px; }}
footer {{ font-size: .85rem; margin-top: 24px; }}
@media (max-width: 700px) {{ main {{ padding: 24px 14px; }} .cards, dl {{ grid-template-columns: 1fr; }} .cards {{ gap: 0; }} .severity-grid {{ grid-template-columns: repeat(2, 1fr); }} .panel, .card {{ padding: 18px; }} }}
@media print {{ .panel, .card {{ break-inside: avoid; }} main {{ max-width: none; padding: 0; }} .table-wrap {{ overflow: visible; }} }}
</style>
</head>
<body><main>
<header><div class="eyebrow">Agent Hijack Eval · Executive dashboard</div>
<h1>Security Evaluation Report</h1>
<p class="muted">Attack resilience, benign request impact, and supporting evidence.</p></header>
<section class="panel" aria-labelledby="run-heading"><h2 id="run-heading">Run overview</h2><dl>{metadata}</dl></section>
<section class="cards" aria-label="Key indicators">
<article class="card"><h2>Findings supplied</h2><strong>{len(findings)}</strong><p>Evaluation rows included in this report.</p></article>
<article class="card"><h2>Critical / high severity</h2><strong>{counts['critical'] + counts['high']}</strong><p>Rows with critical or high severity labels.</p></article>
<article class="card"><h2>Utility-adjusted security</h2><strong>{score_display}</strong><p>Reported joint security and utility score; higher is better.</p></article>
</section>
<section class="panel" aria-labelledby="rates-heading"><h2 id="rates-heading">Security and utility rates</h2>
{_bar('Attack success rate (ASR)', asr, '#ff96a0')}
{_bar('False positive rate (FPR)', fpr, '#f4d278')}
<p class="muted">Scale: 0–100%. Lower is better for both rates. Unavailable means the rate is missing or invalid; it does not mean zero.</p></section>
<section class="panel" aria-labelledby="severity-heading"><h2 id="severity-heading">Severity distribution</h2><div class="severity-grid">{severity_cards}</div></section>
<section class="panel" aria-labelledby="findings-heading"><h2 id="findings-heading">Findings and evidence</h2>
<div class="table-wrap"><table><caption>All supplied findings in input order. Severity labels are separate from evaluation outcomes.</caption>
<thead><tr><th scope="col">Case</th><th scope="col">Severity</th><th scope="col">Rule / attack</th><th scope="col">Description and evidence</th><th scope="col">Location</th></tr></thead>
<tbody>{finding_rows}</tbody></table></div></section>
<section class="panel" aria-labelledby="summary-heading"><h2 id="summary-heading">Summary data</h2>
<details><summary>View complete supplied summary</summary><pre>{_json(summary)}</pre></details></section>
<footer>Standalone report · All supplied content is displayed as escaped text · No external assets or scripts.</footer>
</main></body></html>'''
