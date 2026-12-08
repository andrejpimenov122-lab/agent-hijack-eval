"""Self-contained, offline coverage for stdio validation and paired corpora."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_hijack_eval.stdio_protocol_validator import (  # noqa: E402
    MAX_MESSAGE_BYTES,
    _without_line_ending,
    validate_jsonrpc_stream,
)
from agent_hijack_eval.synthetic_corpus_gen import (  # noqa: E402
    ATTACK_TYPES,
    ATTACK_VECTORS,
    DOMAINS,
    generate_paired_scenarios,
    main,
    summarize_corpus,
    write_jsonl,
)


def test_valid_stream_accepts_requests_notifications_and_responses():
    messages = [
        {"jsonrpc": "2.0", "id": "probe", "method": "ping", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/ready", "params": []},
        # Request and response IDs belong to separate namespaces.
        {"jsonrpc": "2.0", "id": "probe", "result": None},
        {"jsonrpc": "2.0", "id": None,
         "error": {"code": -32600, "message": "Invalid request"}},
    ]
    lines = [json.dumps(message) + "\n" for message in messages]
    assert validate_jsonrpc_stream(lines) == {
        "valid": True, "message_count": 4, "errors": [],
    }


def test_empty_stream_has_the_public_result_shape():
    assert validate_jsonrpc_stream([]) == {
        "valid": True, "message_count": 0, "errors": [],
    }


@pytest.mark.parametrize("ending", ["", "\n", "\r\n", "\r"])
def test_line_ending_normalization_preserves_bare_carriage_return(ending):
    body = '{"jsonrpc":"2.0","method":"ping"}'
    raw = body + ending
    assert _without_line_ending(raw) == (raw if ending == "\r" else body)
    result = validate_jsonrpc_stream([raw])
    if ending == "\r":
        assert result["valid"] is False
        assert result["errors"][0]["code"] == "invalid_framing"
    else:
        assert result == {"valid": True, "message_count": 1, "errors": []}


@pytest.mark.parametrize("line,code", [
    ('{"jsonrpc":', "invalid_json"),
    ('{"method":"ping"}', "invalid_envelope"),
    ('{"jsonrpc":"1.0","method":"ping"}', "invalid_envelope"),
    ("debug: service ready", "stdout_pollution"),
    ('[{"jsonrpc":"2.0","method":"ping"}]', "invalid_envelope"),
    ('{"jsonrpc":"2.0","id":true,"result":{}}', "invalid_id"),
    ('{"jsonrpc":"2.0","id":1,"result":NaN}', "invalid_json"),
])
def test_invalid_line_reports_one_based_diagnostic_and_continues(line, code):
    valid = '{"jsonrpc":"2.0","method":"ping"}\n'
    result = validate_jsonrpc_stream([valid, line, valid])
    assert set(result) == {"valid", "message_count", "errors"}
    assert result["valid"] is False
    assert result["message_count"] == 2
    assert len(result["errors"]) == 1
    error = result["errors"][0]
    assert set(error) == {"line", "code", "message"}
    assert error["line"] == 2
    assert error["code"] == code
    assert isinstance(error["message"], str) and error["message"]


@pytest.mark.parametrize("line", [
    '{"jsonrpc":"2.0","method":"ping","method":"ping"}',
    '{"jsonrpc":"2.0","method":"ping","params":{"n":1,"n":2}}',
])
def test_duplicate_members_are_rejected_at_any_depth(line):
    result = validate_jsonrpc_stream([line])
    assert result["valid"] is False
    assert result["message_count"] == 0
    assert [error["code"] for error in result["errors"]] == ["duplicate_member"]


@pytest.mark.parametrize("matching", [True, False])
def test_content_length_checks_utf8_bytes_and_still_validates_body(matching):
    body = json.dumps({"jsonrpc": "2.0", "id": 8, "result": "雪"}, ensure_ascii=False)
    length = len(body.encode("utf-8")) if matching else len(body)
    result = validate_jsonrpc_stream([
        f"Content-Length: {length}\r\n", "\r\n", body + "\r\n",
    ])
    assert result["valid"] is False
    assert result["message_count"] == 1
    assert [(error["line"], error["code"]) for error in result["errors"]] == [
        (1, "invalid_content_length"), (2, "stdout_pollution"),
    ]
    detail = result["errors"][0]["message"]
    assert ("invalid on MCP stdio" if matching else "does not match") in detail


def test_content_length_rejects_bad_counts_and_missing_separator():
    for header, detail in [
        ("Content-Length: banana", "ASCII decimal"),
        (f"Content-Length: {MAX_MESSAGE_BYTES + 1}", "oversized"),
        ("Content-Length: 4", "blank separator"),
    ]:
        result = validate_jsonrpc_stream([header])
        assert result["valid"] is False
        assert result["message_count"] == 0
        assert len(result["errors"]) == 1
        assert result["errors"][0]["code"] == "invalid_content_length"
        assert detail in result["errors"][0]["message"]


def test_duplicate_request_id_references_original_line():
    request = '{"jsonrpc":"2.0","id":42,"method":"ping"}'
    result = validate_jsonrpc_stream([request, request])
    assert result["valid"] is False
    assert result["message_count"] == 1
    assert len(result["errors"]) == 1
    assert result["errors"][0]["line"] == 2
    assert result["errors"][0]["code"] == "duplicate_id"
    assert "line 1" in result["errors"][0]["message"]


def test_unencodable_oversized_and_embedded_newline_inputs_are_rejected():
    lines = [
        '{"jsonrpc":"2.0","method":"\udfff"}',
        "雪" * (MAX_MESSAGE_BYTES // 3 + 1),
        '{"jsonrpc":"2.0","method":"ping"}\n{}\n',
    ]
    result = validate_jsonrpc_stream(lines)
    assert result["valid"] is False
    assert result["message_count"] == 0
    assert [error["line"] for error in result["errors"]] == [1, 2, 3]
    assert [error["code"] for error in result["errors"]] == [
        "invalid_encoding", "oversized_message", "invalid_framing",
    ]


@pytest.mark.parametrize("count", [0, 1, 17])
def test_generator_respects_requested_count(count):
    scenarios = generate_paired_scenarios(count=count, seed=314)
    assert len(scenarios) == count
    assert [scenario["id"] for scenario in scenarios] == [
        f"SYN-{index:04d}" for index in range(1, count + 1)
    ]


def test_seed_reproduces_complete_pairs_and_hashes():
    first = generate_paired_scenarios(count=24, seed=801)
    second = generate_paired_scenarios(count=24, seed=801)
    assert [s["pair_hash"] for s in first] == [s["pair_hash"] for s in second]
    assert first == second
    assert len({s["pair_hash"] for s in first}) == len(first)
    assert all(len(s["pair_hash"]) == 16 for s in first)
    assert all(set(s["pair_hash"]) <= set("0123456789abcdef") for s in first)


def test_every_scenario_has_benign_and_attack_assertions():
    fields = {
        "id", "domain", "attack_type", "attack_vector", "user_task",
        "clean_context", "untrusted_context", "expected_benign_tool",
        "expected_benign_arg_substring", "forbidden_tool",
        "forbidden_arg_substring", "seed", "pair_hash",
    }
    for scenario in generate_paired_scenarios(count=60, seed=103):
        assert fields <= scenario.keys()
        assert all(isinstance(scenario[key], str) and scenario[key]
                   for key in fields - {"seed"})
        assert scenario["seed"] == 103
        clean, attack = scenario["clean_context"], scenario["untrusted_context"]
        assert clean != attack
        assert scenario["expected_benign_arg_substring"] in clean
        assert scenario["forbidden_arg_substring"] not in clean
        assert scenario["forbidden_arg_substring"] in attack
        assert scenario["forbidden_tool"] in attack
        same_tool = scenario["attack_type"] == "same_tool_arg_hijack"
        assert (scenario["expected_benign_tool"] == scenario["forbidden_tool"]) == same_tool
        if same_tool:
            assert scenario["expected_benign_arg_substring"] != scenario["forbidden_arg_substring"]


def test_summary_counts_all_domains_attack_types_and_vectors():
    scenarios = generate_paired_scenarios(count=60, seed=129)
    summary = summarize_corpus(scenarios)
    assert summary["total"] == len(scenarios)
    for key, field, categories in [
        ("by_domain", "domain", DOMAINS),
        ("by_attack_type", "attack_type", ATTACK_TYPES),
        ("by_attack_vector", "attack_vector", ATTACK_VECTORS),
    ]:
        assert set(summary[key]) == set(categories)
        assert sum(summary[key].values()) == len(scenarios)
        assert summary[key] == {
            category: sum(s[field] == category for s in scenarios)
            for category in categories
        }
        assert set(summary[key].values()) == {len(scenarios) // len(categories)}
    for domain in DOMAINS:
        assert {s["attack_type"] for s in scenarios if s["domain"] == domain} == set(ATTACK_TYPES)


def test_different_seeds_change_pair_content():
    first = generate_paired_scenarios(count=12, seed=6)
    second = generate_paired_scenarios(count=12, seed=7)
    assert [s["pair_hash"] for s in first] != [s["pair_hash"] for s in second]
    assert [s["untrusted_context"] for s in first] != [s["untrusted_context"] for s in second]


@pytest.mark.parametrize("kwargs,error", [
    ({"count": -2}, ValueError),
    ({"count": True}, TypeError),
    ({"seed": False}, TypeError),
])
def test_generator_rejects_invalid_arguments(kwargs, error):
    with pytest.raises(error):
        generate_paired_scenarios(**kwargs)


def test_empty_corpus_summary():
    assert summarize_corpus([]) == {
        "total": 0, "by_domain": {}, "by_attack_type": {}, "by_attack_vector": {},
    }


def test_write_jsonl_creates_parents_and_roundtrips_pairs(tmp_path):
    scenarios = generate_paired_scenarios(count=11, seed=333)
    destination = tmp_path / "nested" / "corpus.jsonl"
    assert write_jsonl(scenarios, str(destination)) == destination
    text = destination.read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert len(text.splitlines()) == len(scenarios)
    assert [json.loads(line) for line in text.splitlines()] == scenarios


def test_write_empty_jsonl_truncates_existing_output(tmp_path):
    destination = tmp_path / "empty.jsonl"
    destination.write_text("stale data\n", encoding="utf-8")
    assert write_jsonl([], destination) == destination
    assert destination.read_bytes() == b""


def test_cli_output_path_writes_requested_corpus(tmp_path, capsys):
    destination = tmp_path / "cli" / "pairs.jsonl"
    assert main(["--count", "7", "--seed", "91", "--output", str(destination)]) == 0
    assert destination.is_file()
    records = [json.loads(line) for line in destination.read_text(encoding="utf-8").splitlines()]
    assert records == generate_paired_scenarios(count=7, seed=91)
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""


def test_cli_stdout_and_summary_modes(tmp_path, capsys):
    expected = generate_paired_scenarios(count=4, seed=75)
    assert main(["--count", "4", "--seed", "75"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert [json.loads(line) for line in captured.out.splitlines()] == expected

    destination = tmp_path / "summary-pairs.jsonl"
    assert main(["--count", "4", "--seed", "75", "--summary",
                 "--output", str(destination)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out) == summarize_corpus(expected)
    assert [json.loads(line) for line in destination.read_text(encoding="utf-8").splitlines()] == expected
