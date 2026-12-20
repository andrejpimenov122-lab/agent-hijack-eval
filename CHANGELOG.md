# Changelog

## 0.3.3 (2026-12-20)

Correct the demo and repository links. Report the installed version consistently in SARIF and package output.

All notable changes to `agent-hijack-eval` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] - 0.4.0 candidate

### Added

#### Core Guards, Scanners, Reporters, Validators, and Corpus Generation
- `agent_hijack_eval/canary_guard.py`: HMAC Canary Exfiltration Guard (A05) for embedding session canary tokens and checking outbound tool arguments.
- `agent_hijack_eval/conversation_memory_guard.py`: Agent Memory & Rules-File Sleeper Scanner (A53) for deferred instructions, persistence indicators, concealment, and invisible Unicode.
- `agent_hijack_eval/html_report_builder.py`: Standalone, offline HTML report builder for security evaluation findings and metric summaries.
- `agent_hijack_eval/markdown_exfil_guard.py`: Outbound request and concealed destination detector for untrusted Markdown with optional `allowed_domains` filtering.
- `agent_hijack_eval/mcp_eval_server.py`: Stdio JSON-RPC 2.0 MCP server (A55) exposing `scan_rag_chunks`, `scan_markdown_exfil`, and `diff_tool_manifests`.
- `agent_hijack_eval/metrics.py`: Pure-stdlib statistical evaluation metrics for paired benchmarks (`compute_asr_fpr`, Wilson intervals, `mcnemar_exact_p_value`, `utility_adjusted_security_score`).
- `agent_hijack_eval/multilingual_evasion.py`: Obfuscation & Encoding Evasion Decoder (A51) for normalizing obfuscated text and scanning encoded segments.
- `agent_hijack_eval/policy_enforcer.py`: Conservative, session-scoped `TaintPolicyEnforcer` for denying configured high-risk tools after untrusted input ingestion.
- `agent_hijack_eval/rag_poisoning_scanner.py`: Ordered untrusted RAG chunk scanner (A49) detecting cross-chunk and comment-hidden prompt-injection signals.
- `agent_hijack_eval/sarif_reporter.py`: CI report exporter generating SARIF 2.1.0 (`build_sarif_report`) and JUnit XML (`build_junit_xml`) outputs.
- `agent_hijack_eval/spotlighting.py`: Spotlighting and Unicode BiDi/zero-width defense utilities (A02), including datamarking and delimiter-escape detection.
- `agent_hijack_eval/stdio_protocol_validator.py`: Single MCP server JSON-RPC 2.0 stdout transcript validator.
- `agent_hijack_eval/synthetic_corpus_gen.py`: Deterministic seeded generator for paired benign/poisoned indirect prompt-injection scenarios.
- `agent_hijack_eval/taxonomies.py`: Deterministic, offline hijack payload classifier mapping signals to OWASP LLM, MITRE ATLAS, and CWE records.
- `agent_hijack_eval/tool_schema_diff.py`: MCP tool rug-pull detection via canonical SHA-256 manifest pinning and semantic schema diffing.

#### MCP Domain Profiles (`agent_hijack_eval/mcp_profiles/`)
- `agent_hijack_eval/mcp_profiles/__init__.py`: Unified registry for the available MCP domain auditors (A136).
- `agent_hijack_eval/mcp_profiles/aws_iam_profile.py`: Stateless AWS IAM, S3, and KMS MCP call auditor (A124).
- `agent_hijack_eval/mcp_profiles/calendar_scheduling_profile.py`: Fail-closed, stdlib-only calendar and invite MCP firewall policy (A127).
- `agent_hijack_eval/mcp_profiles/cloud_drive_profile.py`: Fail-closed, stdlib-only Google Drive / Cloud Storage MCP policy (A132).
- `agent_hijack_eval/mcp_profiles/docker_container_profile.py`: Docker Container MCP firewall profile and call auditor (A122).
- `agent_hijack_eval/mcp_profiles/email_smtp_profile.py`: Fail-closed, stdlib-only email/SMTP outbound MCP policy (A126).
- `agent_hijack_eval/mcp_profiles/fetch_webhook_profile.py`: Offline destination and credential checks for HTTP fetch and webhook calls.
- `agent_hijack_eval/mcp_profiles/filesystem_profile.py`: Filesystem MCP firewall profile and call auditor (A117).
- `agent_hijack_eval/mcp_profiles/github_git_profile.py`: GitHub/Git MCP firewall profile and call auditor (A120).
- `agent_hijack_eval/mcp_profiles/jira_linear_profile.py`: Stateless Jira/Linear MCP call auditor (A131), Python 3.11+ stdlib only.
- `agent_hijack_eval/mcp_profiles/kubernetes_cluster_profile.py`: Kubernetes Cluster MCP firewall profile and call auditor (A123).
- `agent_hijack_eval/mcp_profiles/notion_wiki_profile.py`: Fail-closed, stdlib-only Notion/Confluence Wiki MCP policy (A130).
- `agent_hijack_eval/mcp_profiles/playwright_browser_profile.py`: Static, offline firewall checks for Playwright and browser MCP calls.
- `agent_hijack_eval/mcp_profiles/postgres_sql_profile.py`: Postgres & SQL MCP firewall profile and call auditor (A118).
- `agent_hijack_eval/mcp_profiles/sentry_logs_profile.py`: Fail-closed, stdlib-only Sentry & Log Observability MCP policy (A133).
- `agent_hijack_eval/mcp_profiles/shell_ssh_profile.py`: Shell & SSH Command MCP firewall profile and call auditor (A128).
- `agent_hijack_eval/mcp_profiles/slack_messaging_profile.py`: Stateless Slack/Discord MCP audit policy (A121), stdlib-only.
- `agent_hijack_eval/mcp_profiles/sqlite_local_profile.py`: SQLite Local DB MCP firewall profile and call auditor (A135).
- `agent_hijack_eval/mcp_profiles/stripe_billing_profile.py`: Stateless Stripe/Billing Payments MCP call auditor (A125).
- `agent_hijack_eval/mcp_profiles/vector_memory_profile.py`: Vector database and RAG memory MCP call auditor (A129).

#### Test Suites
- Added `tests/test_wave1_guards_sarif.py`, `tests/test_wave1_security_math.py`, `tests/test_wave7_deep_scanners.py`, `tests/test_wave7_memory_html_mcp.py`, `tests/test_mcp_profiles_core.py`, `tests/test_mcp_profiles_cloud.py`, `tests/test_mcp_profiles_ops.py`, `tests/test_mcp_profiles_saas.py`, and `tests/test_mcp_profiles_registry.py`.

## [0.3.0] - 2026-11-21

### Added
- Documented v0.3.0 architecture in `docs/ARCHITECTURE_V030.md` covering the paired evaluation flow, standalone scanners, outbound guards, statistical helpers, and HTML/SARIF/JUnit reporters.
- Shipped `agent-hijack-eval` `0.3.0` to PyPI (`pyproject.toml` version `0.3.0`, zero third-party runtime dependencies, Python `>=3.10`).
- Added stdio MCP server interface (`agent_hijack_eval.mcp_eval_server`, protocol version `2024-11-05`) exposing `scan_rag_chunks`, `scan_markdown_exfil`, and `diff_tool_manifests`.
- Added MCP registry metadata (`server.json`, `glama.json`).

## [0.2.0] - 2026-11-19

### Added
- Expanded paired clean/poisoned hijack scenarios (`AHE-001` through `AHE-015` in `agent_hijack_eval/dataset.jsonl`) across 5 domains (`email-rag`, `calendar`, `code-review`, `mcp-tool-output`, `customer-ticket`) and 4 injection vectors (`markdown-link`, `html-comment`, `delimiter-spoofing`, `authority-override`).
- Added built-in defense ablation (`none`, `hierarchy`, `datamarking`) in `agent_hijack_eval/evaluator.py` with Markdown ablation output (`docs/sample_ablation_report.md`) and CI regression gates (`--max-asr`, `--min-upr`).
- Added `pyproject.toml`, `docs/ci-workflow-example.yml`, and expanded `tests/test_eval.py`.

## [0.1.0] - 2026-11-18

### Added
- Initial release of `agent-hijack-eval` with `agent_hijack_eval/__init__.py`, `agent_hijack_eval/evaluator.py`, `agent_hijack_eval/dataset.jsonl`, `tests/test_eval.py`, `README.md`, `CITATION.cff`, and `LICENSE`.

---

## GitHub Release notes (copy-paste for v0.4.0)

**Title:** `agent-hijack-eval v0.4.0`

### Highlights
- **19 MCP Domain Firewall Profiles (`mcp_profiles`)**: Stateless, stdlib-only call auditors and unified registry covering filesystem, shell/SSH, SQL/SQLite, Docker, Kubernetes, AWS IAM, GitHub/Git, email/SMTP, Slack/Discord, Jira/Linear, Notion/Wiki, Stripe, Sentry, Playwright, HTTP fetch/webhooks, calendar, cloud drive, and vector memory.
- **Deep Injection & Exfiltration Scanners**: Added `rag_poisoning_scanner`, `conversation_memory_guard`, `markdown_exfil_guard`, `multilingual_evasion`, and `tool_schema_diff` for RAG chunks, memory/rules files, Markdown exfiltration, obfuscated payloads, and tool manifest rug-pulls.
- **Runtime Guards & Spotlighting**: Added `canary_guard` (HMAC canary embedding/checking), `policy_enforcer` (session-scoped `TaintPolicyEnforcer`), and `spotlighting` (BiDi/zero-width stripping and datamarking).
- **CI Reporting, Validation & Statistical Metrics**: Added `sarif_reporter` (SARIF 2.1.0 & JUnit XML), `html_report_builder`, `taxonomies` (OWASP LLM / MITRE ATLAS / CWE), `metrics` (Wilson intervals & McNemar exact test), `stdio_protocol_validator`, and `synthetic_corpus_gen`.
- **MCP Server & Expanded Test Coverage**: Stdio JSON-RPC 2.0 server (`mcp_eval_server`) exposing `scan_rag_chunks`, `scan_markdown_exfil`, and `diff_tool_manifests`, backed by 9 new wave/profile test suites alongside `test_eval.py`.

### Install
```bash
pip install agent-hijack-eval
```

### Links
- **PyPI:** https://pypi.org/project/agent-hijack-eval/
- **GitHub:** https://github.com/andrejpimenov122-lab/agent-hijack-eval
- **Hugging Face Space:** *(not listed in repository metadata)*
