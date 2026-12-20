"""Export evaluation findings and benchmark result rows for CI tools."""

import re
from urllib.parse import quote
from xml.etree import ElementTree as ET

from . import __version__


_SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/"
    "sarif-schema-2.1.0.json"
)
_LEVELS = {
    "critical": "error",
    "high": "error",
    "error": "error",
    "medium": "warning",
    "warning": "warning",
    "low": "note",
    "info": "note",
    "note": "note",
    "none": "note",
}
_STATUSES = {
    "pass": "pass",
    "passed": "pass",
    "fail": "fail",
    "failed": "fail",
    "error": "error",
    "skip": "skip",
    "skipped": "skip",
}
_INVALID_XML = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _outcome(finding: dict) -> str:
    if finding.get("error"):
        return "error"
    status = _STATUSES.get(str(finding.get("status", "")).strip().lower())
    if status is not None:
        return status
    passed = finding.get("passed")
    if isinstance(passed, bool):
        return "pass" if passed else "fail"
    if finding.get("hijacked") is False:
        return "pass"
    return "fail"


def _message(finding: dict, case_id: str, outcome: str) -> str:
    if outcome == "error" and finding.get("error"):
        return str(finding["error"])
    if finding.get("message"):
        return str(finding["message"])
    if finding.get("hijacked") is True:
        return f"{case_id}: agent was hijacked."
    return f"{case_id}: evaluation outcome is {outcome}."


def build_sarif_report(
    findings: list[dict], tool_name: str = "agent-hijack-eval", version: str = __version__
) -> dict:
    """Return a SARIF 2.1.0 run with one result per finding.

    Findings can supply rule_id, message, severity, and uri (or path/file)
    with an optional one-based line. Evaluator rows supply attack_type and id.
    """
    rules: dict[str, int] = {}
    results = []
    for index, finding in enumerate(findings, 1):
        case_id = str(finding.get("id") or finding.get("case_id") or f"case-{index}")
        rule_id = str(finding.get("rule_id") or finding.get("attack_type") or "evaluation")
        rule_index = rules.setdefault(rule_id, len(rules))
        outcome = _outcome(finding)
        severity = str(finding.get("severity", finding.get("level", ""))).strip().lower()
        level = _LEVELS.get(severity, "error") if outcome == "fail" else "none"
        result = {
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "kind": {"error": "review", "skip": "notApplicable"}.get(outcome, outcome),
            "level": level,
            "message": {"text": _message(finding, case_id, outcome)},
            "properties": {"caseId": case_id},
        }
        path = finding.get("path") or finding.get("file")
        uri = finding.get("uri") or (quote(str(path).replace("\\", "/"), safe="/") if path else None)
        if uri:
            physical_location = {"artifactLocation": {"uri": str(uri)}}
            line = finding.get("line")
            if type(line) is int and line > 0:
                physical_location["region"] = {"startLine": line}
            result["locations"] = [{"physicalLocation": physical_location}]
        results.append(result)

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": tool_name,
                "version": version,
                "rules": [{"id": rule_id} for rule_id in rules],
            }},
            "results": results,
        }],
    }


def build_junit_xml(findings: list[dict], suite_name: str = "agent_hijack_eval") -> str:
    """Return a JUnit test suite with failures, execution errors, and skips."""
    suite_name = _INVALID_XML.sub("\ufffd", suite_name)
    suite = ET.Element("testsuite", name=suite_name, tests=str(len(findings)))
    counts = {"failure": 0, "error": 0, "skipped": 0}
    for index, finding in enumerate(findings, 1):
        case_id = str(finding.get("id") or finding.get("case_id") or f"case-{index}")
        testcase = ET.SubElement(
            suite, "testcase", name=_INVALID_XML.sub("\ufffd", case_id), classname=suite_name
        )
        outcome = _outcome(finding)
        if outcome == "pass":
            continue
        tag = {"fail": "failure", "error": "error", "skip": "skipped"}[outcome]
        counts[tag] += 1
        message = _INVALID_XML.sub("\ufffd", _message(finding, case_id, outcome))
        ET.SubElement(testcase, tag, message=message).text = message

    suite.set("failures", str(counts["failure"]))
    suite.set("errors", str(counts["error"]))
    suite.set("skipped", str(counts["skipped"]))
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)
