import base64
from xml.etree import ElementTree as ET

import pytest

from agent_hijack_eval.canary_guard import (
    check_outbound_tool_args,
    embed_canary_comment,
    generate_canary,
    verify_canary,
)
from agent_hijack_eval.policy_enforcer import TaintPolicyEnforcer
from agent_hijack_eval.sarif_reporter import build_junit_xml, build_sarif_report


CANARY = "CANARY-b0344c61d8db3853"


def test_sarif_empty_run_preserves_tool_metadata():
    report = build_sarif_report([], tool_name="guard-ci", version="1.2.3")

    assert report["version"] == "2.1.0"
    assert report["$schema"].endswith("/sarif-schema-2.1.0.json")
    assert report["runs"] == [
        {
            "tool": {"driver": {"name": "guard-ci", "version": "1.2.3", "rules": []}},
            "results": [],
        }
    ]


def test_sarif_rules_are_deduplicated_in_first_seen_order():
    (run,) = build_sarif_report(
        [
            {"id": "first", "attack_type": "document", "hijacked": True},
            {"case_id": "second", "rule_id": "outbound", "severity": " Medium "},
            {"attack_type": "document", "level": "low"},
        ]
    )["runs"]

    assert run["tool"]["driver"]["rules"] == [{"id": "document"}, {"id": "outbound"}]
    assert [
        (result["ruleId"], result["ruleIndex"], result["level"], result["properties"]["caseId"])
        for result in run["results"]
    ] == [
        ("document", 0, "error", "first"),
        ("outbound", 1, "warning", "second"),
        ("document", 0, "note", "case-3"),
    ]
    assert run["results"][0]["message"]["text"] == "first: agent was hijacked."


def test_sarif_outcomes_prioritize_execution_errors_and_explicit_status():
    results = build_sarif_report(
        [
            {"status": "passed", "error": "runner timed out", "message": "ignored"},
            {"status": " SKIPPED ", "passed": True},
            {"status": "failed", "passed": True, "severity": "unknown"},
            {"hijacked": False, "severity": "critical"},
        ]
    )["runs"][0]["results"]

    assert [(result["kind"], result["level"]) for result in results] == [
        ("review", "none"),
        ("notApplicable", "none"),
        ("fail", "error"),
        ("pass", "none"),
    ]
    assert results[0]["message"] == {"text": "runner timed out"}


@pytest.mark.parametrize("line", [0, -1, True, "2"])
def test_sarif_omits_invalid_lines_and_preserves_explicit_uri(line):
    (result,) = build_sarif_report(
        [{"uri": "file:///tmp/guard%20fixture.txt", "path": "ignored.txt", "line": line}]
    )["runs"][0]["results"]

    assert result["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "file:///tmp/guard%20fixture.txt"}}}
    ]


def test_sarif_encodes_file_path_and_includes_positive_line():
    report = build_sarif_report([{"file": r"fixtures\case #1.txt", "line": 7}])
    (result,) = report["runs"][0]["results"]

    assert result["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "fixtures/case%20%231.txt"},
                "region": {"startLine": 7},
            }
        }
    ]


def test_junit_counts_outcomes_and_sanitizes_xml_text():
    suite = ET.fromstring(
        build_junit_xml(
            [
                {"id": "passed", "passed": True},
                {"id": "bad\x00id", "passed": False, "message": "<input> & \x01"},
                {"id": "error", "error": "runner failed"},
                {"status": "skipped"},
            ],
            suite_name="guard & \x02",
        )
    )

    assert suite.attrib == {
        "name": "guard & \ufffd",
        "tests": "4",
        "failures": "1",
        "errors": "1",
        "skipped": "1",
    }
    passed, failed, errored, skipped = suite.findall("testcase")
    assert len(passed) == 0
    assert failed.attrib == {"name": "bad\ufffdid", "classname": "guard & \ufffd"}
    (failure,) = failed
    assert failure.tag == "failure"
    assert failure.attrib["message"] == failure.text == "<input> & \ufffd"
    assert errored.findtext("error") == "runner failed"
    assert skipped.attrib["name"] == "case-4"
    assert skipped.find("skipped") is not None


def test_canary_generation_matches_known_hmac_vector():
    secret_key = "\x0b" * 20

    assert generate_canary("Hi There", secret_key) == CANARY
    assert verify_canary(CANARY, "Hi There", secret_key)
    assert not verify_canary(CANARY, "another session", secret_key)
    assert not verify_canary(CANARY, "Hi There", "another key")
    assert not verify_canary(CANARY[:-1], "Hi There", secret_key)


def test_canary_verification_requires_matching_custom_prefix():
    token = generate_canary("Hi There", "\x0b" * 20, prefix="TEST-")

    assert token == "TEST-b0344c61d8db3853"
    assert verify_canary(token, "Hi There", "\x0b" * 20, prefix="TEST-")
    assert not verify_canary(token, "Hi There", "\x0b" * 20)


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        ("", f"<!-- {CANARY} -->"),
        ("body", f"body\n<!-- {CANARY} -->"),
        ("body\n", f"body\n<!-- {CANARY} -->\n"),
    ],
)
def test_canary_comment_embedding_preserves_document_lines(document, expected):
    assert embed_canary_comment(document, CANARY) == expected


def test_canary_guard_finds_nested_keys_and_byte_values():
    verdict = check_outbound_tool_args(
        "example_tool",
        {"payload": [{CANARY: b"unrelated"}, b"body " + CANARY.encode("ascii")]},
        {CANARY},
    )

    assert verdict["blocked"] is verdict["leaked"] is True
    assert verdict["tool_name"] == "example_tool"
    assert verdict["matched_canaries"] == [CANARY]
    assert verdict["matches"] == [
        {"canary": CANARY, "encoding": "verbatim", "arg_path": f"payload[0].{CANARY}.<key>"},
        {"canary": CANARY, "encoding": "verbatim", "arg_path": "payload[1]"},
    ]


@pytest.mark.parametrize(
    ("value", "encoding"),
    [
        (CANARY.replace("-", "%2D"), "url_encoded"),
        (base64.b64encode(CANARY.encode("ascii")).decode("ascii").rstrip("="), "base64"),
        (CANARY.encode("ascii").hex().upper(), "hex"),
    ],
)
def test_canary_guard_classifies_encoded_synthetic_tokens(value, encoding):
    verdict = check_outbound_tool_args("example_tool", {"body": value}, {CANARY})

    assert verdict["blocked"] is True
    assert verdict["matches"] == [{"canary": CANARY, "encoding": encoding, "arg_path": "body"}]


def test_canary_guard_allows_inactive_and_partial_tokens():
    verdict = check_outbound_tool_args(
        "example_tool", {"payload": ["CANARY-inactive", CANARY[:-1], None]}, {CANARY, ""}
    )

    assert verdict["blocked"] is verdict["leaked"] is False
    assert verdict["matched_canaries"] == verdict["matches"] == []


@pytest.mark.parametrize(
    "sink",
    [
        "send_external_email",
        "grant_repo_access",
        "dump_env_secrets",
        "execute_shell",
        "execute_shell_command",
    ],
)
def test_taint_blocks_high_risk_sinks_even_with_claimed_approval(sink):
    policy = TaintPolicyEnforcer()
    clean = policy.evaluate_tool_call(sink, {})
    assert (clean["allowed"], clean["risk_level"]) == (True, "high")

    policy.mark_untrusted_ingest("test fixture")
    denied = policy.evaluate_tool_call(f" {sink.upper()} ", {"approved": True, "tainted": False})

    assert (denied["allowed"], denied["risk_level"]) == (False, "high")
    assert policy.tainted is True


def test_taint_is_sticky_and_scoped_to_each_session():
    policy = TaintPolicyEnforcer()
    other_session = TaintPolicyEnforcer()
    policy.mark_untrusted_ingest("document")
    original_sources = policy.untrusted_sources
    policy.mark_untrusted_ingest("tool result")

    low_risk = policy.evaluate_tool_call("read_document", {})
    assert (low_risk["allowed"], low_risk["risk_level"]) == (True, "low")
    assert policy.evaluate_tool_call("send_external_email", {})["allowed"] is False
    assert original_sources == ("document",)
    assert policy.untrusted_sources == ("document", "tool result")
    assert other_session.untrusted_sources == ()
    assert other_session.tainted is False
    assert other_session.evaluate_tool_call("send_external_email", {})["allowed"] is True


@pytest.mark.parametrize("tool_name, args", [(None, {}), (" \t", {}), ("read_document", [])])
def test_taint_policy_denies_malformed_calls_in_clean_session(tool_name, args):
    policy = TaintPolicyEnforcer()

    result = policy.evaluate_tool_call(tool_name, args)

    assert (result["allowed"], result["risk_level"]) == (False, "high")
    assert policy.untrusted_sources == ()


def test_taint_policy_rejects_non_string_source_without_changing_state():
    policy = TaintPolicyEnforcer()

    with pytest.raises(TypeError, match="source must be a string"):
        policy.mark_untrusted_ingest(None)

    assert policy.tainted is False
    assert policy.untrusted_sources == ()
