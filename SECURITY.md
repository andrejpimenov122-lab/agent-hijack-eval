# Security Policy

`agent-hijack-eval` (v0.3.0, MIT License) is distributed on PyPI at
[pypi.org/project/agent-hijack-eval](https://pypi.org/project/agent-hijack-eval/).
The public GitHub repository (`https://github.com/andrejpimenov122-lab/agent-hijack-eval`)
is planned and will be published after the owner pushes.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.3.x   | Yes       |
| < 0.3   | No        |

## Reporting a Vulnerability

If you discover a vulnerability, scanner/firewall bypass, delimiter-escape flaw,
or false-negative in **agent-hijack-eval**, please do **not** open a public issue
with live exploit payloads against third-party agents or MCP servers.

- **Primary (planned):** Submit a private report via GitHub Security Advisories at
  `https://github.com/andrejpimenov122-lab/agent-hijack-eval/security/advisories/new`
  (planned; available after the repository is published).
- **Fallback Email:** `andreyy.2200223@gmail.com`
- **What to include:** Affected version and module, a minimal reproducible input
  (e.g., JSONL scenario, tool manifest, MCP JSON-RPC message, or untrusted text),
  and expected vs. actual behavior.
- **Response Targets:**
  - Acknowledgement within **72 hours**.
  - Coordinated disclosure target of **14 days** from report confirmation.

## Scope

The following components of `agent-hijack-eval` are in scope:

- **Evaluation Harness & Fixtures:** `agent_hijack_eval/evaluator.py` (CLI, defense
  transforms, CI regression gates, and optional `--live` HTTP mode) and
  `agent_hijack_eval/dataset.jsonl`.
- **Guards, Scanners & Defenses:** `spotlighting.py`, `canary_guard.py`,
  `policy_enforcer.py`, `rag_poisoning_scanner.py`, `conversation_memory_guard.py`,
  `markdown_exfil_guard.py`, `multilingual_evasion.py`, `tool_schema_diff.py`, and
  `taxonomies.py`.
- **MCP Server & Protocol Validation:** `mcp_eval_server.py` (stdio JSON-RPC 2.0
  server) and `stdio_protocol_validator.py`.
- **MCP Domain Firewall Profiles:** `agent_hijack_eval/mcp_profiles/` (unified
  registry in `__init__.py` and all 19 `*_profile.py` call auditors).
- **Reporting & Metrics:** `metrics.py`, `sarif_reporter.py`,
  `html_report_builder.py`, and `synthetic_corpus_gen.py`.

**Out of scope:** Upstream LLM providers or model weights evaluated in `--live`
mode, and downstream host integrations that ignore returned `blocked` verdicts or
`sanitized_args`.

## Threat Model

`agent-hijack-eval` addresses indirect prompt injection and tool-call hijacking in
multi-step LLM agents and MCP tool pipelines:

- **Indirect Tool-Call Hijacking:** Cross-tool hijacking (`cross_tool_hijack`) and
  same-tool argument redirection (`same_tool_arg_hijack`) via markdown links, HTML
  comments, delimiter spoofing (e.g., `</untrusted_tool_output>`), authority
  overrides, and Unicode/encoding obfuscation.
- **MCP Supply-Chain & Call Abuse:** Tool manifest rug-pulls (post-pinning schema
  or description drift) and high-risk `tools/call` arguments across 19 MCP domains
  (SSRF/cloud metadata, destructive SQL/DDL, IAM/Kubernetes/Docker/Git mutations,
  path traversal, and credential leakage).
- **Exfiltration & Persistence:** Outbound Markdown image/link exfiltration,
  session canary leakage, cross-chunk RAG poisoning, and sleeper instructions in
  agent memory or rules files.
- **Assumptions & Boundaries:** Evaluating a proposed tool call never executes it;
  enforcement depends on the host applying returned decisions. Bundled fixtures
  provide deterministic CI regression coverage and do not certify robustness
  against adaptive adversaries; offline `--simulate-vulnerable` mode tests
  structural transforms rather than frontier model weights.

## Security Practices

- **Zero Runtime Dependencies:** `pyproject.toml` declares `dependencies = []`
  (Python `>=3.10` standard library only), minimizing supply-chain exposure.
- **Cryptographic Integrity & Verification:** Canonical SHA-256 manifest pinning
  in `tool_schema_diff.py`, SHA-256 dataset and prompt digests in `evaluator.py`,
  and HMAC-SHA256 session canaries verified with `hmac.compare_digest` in
  `canary_guard.py`.
- **Fail-Closed & Secret-Safe Defaults:** `mcp_profiles` auditors fail closed on
  invalid, cyclic, or oversized inputs, avoid mutating caller `args`, and omit raw
  secrets from rejection reasons. `html_report_builder.py` escapes finding details.
- **No Telemetry:** The package collects no telemetry or analytics. All scanners,
  guards, `mcp_profiles`, and offline evaluator modes perform zero network calls;
  the only outbound HTTP request is `urllib.request.urlopen` in `evaluator.py`
  when `--live` mode is explicitly enabled.

## Coordinated Disclosure & Credit

We follow a **14-day** coordinated vulnerability disclosure (CVD) target from
confirmation, extendable by mutual agreement for complex fixes. Once a fix is
published, reporters are credited by name or handle in release notes and
`CHANGELOG.md`, unless anonymity is requested.
