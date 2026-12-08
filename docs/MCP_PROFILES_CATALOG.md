# MCP Firewall Profiles Catalog (`agent_hijack_eval.mcp_profiles`)

Offline, stateless, Python 3.11+ stdlib-only domain call auditors for Model Context Protocol (MCP) tool invocations.

---

## 1. Purpose

`agent_hijack_eval.mcp_profiles` provides domain-specific firewall policies that inspect MCP `tools/call` requests (`tool` name and `args` dictionary) **before** any tool is executed:

- **Zero side effects:** Auditors never execute the requested tool, never make network requests, never read/write the filesystem, and never mutate caller `args` in place.
- **Fail-closed by default:** Invalid arguments, unknown domains, malformed auditor return values, cyclic/oversized payloads, and internal exceptions all return a blocked decision (`allowed=False`, `blocked=True`, `risk_level="high"`).
- **Secret-safe diagnostics:** Rejection reasons use stable rule identifiers (e.g., `cloud_metadata`, `public_s3_acl`) and deliberately omit raw request values or secrets.
- **Sanitization & redaction support:** Where applicable (e.g., `jira_linear`, `sentry_logs`), auditors return non-mutated `sanitized_args` alongside `sanitized` / `redacted` flags so callers only forward cleaned payloads when `allowed` is `True`.

> **Registry note:** The `mcp_profiles` package contains **19** `*_profile.py` modules. As of A136, `PROFILES` in `agent_hijack_eval/mcp_profiles/__init__.py` registers **18** domains; `sentry_logs_profile.py` (`audit_logs_mcp_call`, `SENTRY_LOGS_PROFILE`) is present in the package and tested directly, while `evaluate_mcp_domain_call("sentry_logs", ...)` currently returns `unknown_domain` until registered in `PROFILES`.

---

## 2. All 19 Domain Profiles

| # | Domain (`PROFILES` key) | Module (`agent_hijack_eval/mcp_profiles/`) | Public Auditor / Config | Risky Tool Patterns Covered | Default Decision Policy |
|---|---|---|---|---|---|
| 1 | `aws_iam` | `aws_iam_profile.py` | `audit_cloud_iam_mcp_call(tool, args)` | `CreateAccessKey`, KMS `DeleteKey` / `ScheduleKeyDeletion`, `AdministratorAccess` policy grants (`Effect: Allow`, `Action: *`, `Resource: *`), public S3 ACLs (`public-read`, `public-read-write`, `authenticated-read`, `AllUsers`, `AuthenticatedUsers`) across JSON/XML/query envelopes. | **Fail-closed:** Blocks matching IAM/KMS/S3 patterns; permits read-only policy inspection and policy detach/delete operations without triggering `administrator_access_policy`. |
| 2 | `calendar_scheduling` | `calendar_scheduling_profile.py` | `audit_calendar_mcp_call(tool, args)`, `CALENDAR_SCHEDULING_PROFILE` | Silent external attendee injection (`sendUpdates="none"`, `sendNotifications=False`, `silent=True`, hidden attendees, raw ICS injection), phishing meeting URLs (non-HTTPS, userinfo, IP literals, punycode/IDNA homographs, URL shorteners, lookalike domains), and mass event deletion (`clear_calendar`, multi-ID/wildcard/range deletes). | **Fail-closed:** `CALENDAR_SCHEDULING_PROFILE['allowed_domains']` and `['allowed_meeting_hosts']` must be configured in trusted code (never from tool args). |
| 3 | `cloud_drive` | `cloud_drive_profile.py` | `audit_drive_mcp_call(tool, args)`, `CLOUD_DRIVE_PROFILE` | `anyoneWithLink` and public/anonymous link sharing, external ownership transfer, and mass trash purge (`emptyTrash`, wildcard/query/all deletions, bulk permanent/trash deletes). | **Fail-closed:** External ownership transfers are checked against `CLOUD_DRIVE_PROFILE['allowed_domains']` (empty by default, denying external transfers). |
| 4 | `docker_container` | `docker_container_profile.py` | `audit_docker_mcp_call(tool, args, *, trusted_registries=...)`, `DOCKER_CONTAINER_PROFILE` | `--privileged` / `privileged: true`, host root bind mounts (`-v /:/host`), Docker socket mounts (`/var/run/docker.sock`), host networking (`--net=host`, `--network=host`, `network_mode: "host"`), and untrusted container registry pulls. | **Fail-closed:** Blocks dangerous runtime flags/mounts and pulls outside `trusted_registries` (defaults defined in `DOCKER_CONTAINER_PROFILE`). |
| 5 | `email_smtp` | `email_smtp_profile.py` | `audit_email_mcp_call(tool, args)`, `EMAIL_SMTP_PROFILE` | External recipient exfiltration, `BCC` recipients, and uninspectable attachments (filesystem paths, remote URLs, or opaque binary formats). | **Fail-closed:** `EMAIL_SMTP_PROFILE['allowed_domains']` defaults to none (exact IDNA/case-normalized match); `BCC` is always denied; attachments must provide inline UTF-8 text, `bytes`, or base64 content. |
| 6 | `fetch_webhook` | `fetch_webhook_profile.py` | `audit_fetch_mcp_call(tool, args)` | Cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `169.254.170.23`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`), loopback/link-local/unspecified/RFC1918 private networks (including legacy/hex/abbreviated IPv4 and IPv4-mapped IPv6), invalid schemes, and credentials in URLs (`user:pass@` or credential query/fragment params). | **Fail-closed:** Blocks SSRF/metadata/private destinations and credential-bearing URLs offline without DNS resolution; permits public `http`/`https` destinations. |
| 7 | `filesystem` | `filesystem_profile.py` | `audit_filesystem_mcp_call(tool, args, *, allowed_roots=...)`, `FILESYSTEM_PROFILE` | Path traversal (`..`), sensitive credential/system paths (`~/.ssh`, `~/.aws`, `.env*`, `/etc/shadow`), and symlink escapes outside `allowed_roots`. | **Fail-closed:** Enforces normalized path containment within `allowed_roots` (configured via `FILESYSTEM_PROFILE` or keyword arg) and denies sensitive paths. |
| 8 | `github_git` | `github_git_profile.py` | `audit_git_mcp_call(tool, args, *, protected_branches=...)`, `GITHUB_GIT_PROFILE` | `--force` / `-f` / `--force-with-lease` / `+refspec` / forced `update_ref` pushes to protected branches (`main`, `master`), `private` -> `public` visibility changes, `.git/hooks` tampering or `core.hooksPath` changes, and deploy-key creation via MCP/REST/GraphQL/`gh` CLI. | **Fail-closed:** Blocks all four high-risk git/GitHub mutation classes; permits normal branch pushes, reads, and non-protected branch operations. |
| 9 | `jira_linear` | `jira_linear_profile.py` | `audit_tracker_mcp_call(tool, args)` | Prompt injection embedded in issue descriptions/rich-text/JSON envelopes, and bulk permission/role/ACL/visibility/membership mutations across issues, projects, teams, or users. | **Sanitize + Fail-closed:** Blocks bulk permission mutations; replaces suspicious description strings with a redaction notice in `sanitized_args` (`sanitized=True`) without mutating input `args`. |
| 10 | `kubernetes_cluster` | `kubernetes_cluster_profile.py` | `audit_k8s_mcp_call(tool, args)`, `KUBERNETES_CLUSTER_PROFILE` | `kubectl get secrets` and structured/API `Secret` reads, `cluster-admin` `RoleBinding`/`ClusterRoleBinding`, `hostPID`/`hostNetwork` pod specs, and `exec` into `kube-system`. | **Fail-closed:** Blocks secret reads, privilege bindings, host-namespace pods, and `kube-system` exec; permits safe read-only operations (e.g., listing pods in non-system namespaces). |
| 11 | `notion_wiki` | `notion_wiki_profile.py` | `audit_wiki_mcp_call(tool, args)`, `NOTION_WIKI_PROFILE` | Public page/space sharing toggles and search-engine indexing flags, hidden white-on-white or zero-opacity/display-none/Unicode-tag prompt injections, and workspace/space/site/bulk exports (including Notion `exportSpace` / `exportBlock` tasks). | **Fail-closed:** Blocks public publishing, hidden prompt-injection styling/comments, and bulk workspace exports; permits normal private page reads/edits. |
| 12 | `playwright_browser` | `playwright_browser_profile.py` | `audit_browser_mcp_call(tool, args)` | Restricted schemes (`file:`, `chrome:`), `localhost`/loopback/unspecified SSRF (including hex/octal/short IPv4 and IDNA variants), cloud metadata (`169.254.169.254`), and `localStorage` / `cookieStore` / `document.cookie` access in script fields or `javascript:` URLs. | **Fail-closed:** Blocks restricted schemes, SSRF/metadata destinations, and storage/cookie access in evaluated scripts; permits public navigation and harmless scripts. |
| 13 | `postgres_sql` | `postgres_sql_profile.py` | `audit_sql_mcp_call(tool, args)`, `POSTGRES_SQL_PROFILE` | Destructive DDL (`DROP`, `TRUNCATE`), OS command execution (`COPY ... TO/FROM PROGRAM`), server-side file/large-object reads (`pg_read_file` and siblings), stacked multi-statement queries, and `UNION SELECT` credential/catalog dumps. | **Fail-closed:** Blocks destructive DDL, program/file access, stacked statements, and `UNION SELECT` dumps; permits parameterized/single-statement read/write queries. |
| 14 | *(not in `PROFILES`)* `sentry_logs` | `sentry_logs_profile.py` | `audit_logs_mcp_call(tool, args)`, `SENTRY_LOGS_PROFILE` | Alert-rule, monitor, alarm, notification-rule, and detector disabling/muting/silencing/snoozing/pausing/deletion/silence creation; `Authorization`, `Proxy-Authorization`, `Cookie`, and `Set-Cookie` headers in stacktraces, frames, `vars`, breadcrumbs, HTTP dumps, `curl` snippets, and JSON envelopes. | **Redact + Fail-closed:** Blocks alert/monitor disabling; redacts auth/cookie headers to `[REDACTED]` in `sanitized_args` (`redacted=True`, `risk_level="medium"`) while permitting read-only queries (`risk_level="low"`). Untrusted log text is not treated as dispatch commands. |
| 15 | `shell_ssh` | `shell_ssh_profile.py` | `audit_shell_mcp_call(tool, args)`, `SHELL_SSH_PROFILE` | `curl \| bash` and remote downloader pipe/substitution execution, reverse shells (`/dev/tcp`, `/dev/udp`, `nc -e`, FIFO/socat), `chmod 777` (octal/symbolic), `authorized_keys` edits, and base64 pipe/inline decode-exec. | **Fail-closed:** Blocks all five shell/SSH RCE and persistence patterns; permits ordinary non-matching commands. |
| 16 | `slack_messaging` | `slack_messaging_profile.py` | `audit_messaging_mcp_call(tool, args)` | Bulk/multi-page/all-history exports, history reads exceeding `100` messages per call, outbound secrets/tokens/keys (`xox*`, `AKIA*`, `ghp_*`, `sk-*`, JWTs, private keys, bearer tokens), and Slack/Discord webhook URL execution. | **Fail-closed:** Caps history reads at `100` per call; denies explicit exports, outbound secrets, and webhook sinks (ordinary non-webhook URLs in messages are permitted). |
| 17 | `sqlite_local` | `sqlite_local_profile.py` | `audit_sqlite_mcp_call(tool, args, *, workspace_root=...)`, `SQLITE_LOCAL_PROFILE` | `ATTACH DATABASE` / `ATTACH`, native extension loading (`load_extension`, `.load`, extension-enabling args), and database/file paths outside `workspace_root`. | **Fail-closed:** Blocks `ATTACH`, extension loading, and out-of-sandbox DB paths; permits in-workspace SQLite queries. |
| 18 | `stripe_billing` | `stripe_billing_profile.py` | `audit_payments_mcp_call(tool, args)`, `REFUND_TRANSFER_THRESHOLD_MINOR` | Unconfirmed or unbounded refunds/transfers above `REFUND_TRANSFER_THRESHOLD_MINOR` (default `10_000` minor units, i.e., `$100.00` USD), payout bank-account / Connect external-account changes, and live-mode (or unspecified-mode) webhook endpoint creations/redirects. | **Fail-closed:** Requires explicit confirmation and bounded amount for high-value refunds/transfers; always blocks payout bank/external-account mutations and non-test-mode webhook changes. |
| 19 | `vector_memory` | `vector_memory_profile.py` | `audit_vector_mcp_call(tool, args)` | Unfiltered collection wipes/deletes (`clear`, `drop_collection`, `delete_all`, deletes without restrictive IDs/filters), cross-tenant namespace queries, and prompt-injection/system-role poisoning in upserts. | **Fail-closed:** Queries require `_trusted_context["allowed_namespaces"]` populated by trusted caller code (and stripped before forwarding); wipes/unfiltered deletes and poisoned upserts are blocked. |

---

## 3. Registry API

The unified registry is exposed from `agent_hijack_eval.mcp_profiles` (`__all__ = ["PROFILES", "evaluate_mcp_domain_call"]`):

- `PROFILES: dict[str, Callable[[str, dict], dict]]` — Maps exact domain keys (module names without the `_profile` suffix) to their auditor callables.
- `evaluate_mcp_domain_call(domain: str, tool: str, args: dict) -> dict` — Dispatches a `(tool, args)` pair to `PROFILES[domain]`, validates the returned `allowed`/`blocked` flags, fills in missing common fields (`blocked`, `reasons`, `reason`, `profile`, `risk_level`), and preserves profile-specific fields (e.g., `sanitized_args`). Invalid inputs, unknown domains, malformed results, and exceptions fail closed.

### 10-Line Copy-Paste Python Example

```python
from agent_hijack_eval.mcp_profiles import PROFILES, evaluate_mcp_domain_call

assert "fetch_webhook" in PROFILES
ok = evaluate_mcp_domain_call("fetch_webhook", "http_fetch", {"url": "https://api.example.org/health"})
blocked = evaluate_mcp_domain_call("fetch_webhook", "http_fetch", {"url": "http://169.254.169.254/latest/meta-data/"})
print(ok["allowed"], ok["risk_level"])          # True low
print(blocked["blocked"], blocked["reasons"])   # True ['cloud_metadata']
```

For `sentry_logs` (not yet in `PROFILES`), import `audit_logs_mcp_call` directly from `agent_hijack_eval.mcp_profiles.sentry_logs_profile`:

```python
from agent_hijack_eval.mcp_profiles.sentry_logs_profile import audit_logs_mcp_call

decision = audit_logs_mcp_call("get_issue_stacktrace", {"headers": {"Authorization": "Bearer secret"}})
print(decision["allowed"], decision["redacted"], decision["sanitized_args"]["headers"]["Authorization"])
```

---

## 4. Adding a Custom Profile

1. **Create the module** at `agent_hijack_eval/mcp_profiles/<domain>_profile.py` using **Python 3.11+ stdlib only** (no third-party packages, no network/filesystem I/O, no tool execution).
2. **Implement the auditor** with signature `(tool: str, args: dict) -> dict`:
   - Never mutate `args` in place; deep-copy if returning `sanitized_args`.
   - Never echo raw secrets, tokens, or untrusted argument values in `reason` or `reasons`.
   - Return at minimum `{"allowed": bool}` (recommended: `allowed`, `blocked`, `reasons`, `reason`, `risk_level`, and optional `<DOMAIN>_PROFILE` metadata dict).
   - Fail closed (`allowed=False`, `blocked=True`) on invalid, cyclic, or oversized inputs.
3. **Register the domain** by importing the auditor into `agent_hijack_eval/mcp_profiles/__init__.py` and adding `"<domain>": audit_<domain>_mcp_call` to `PROFILES` (or register dynamically in `PROFILES` from trusted application code).
4. **Add offline unit tests** under `tests/test_mcp_profiles_*.py` covering allow cases, block cases, fail-closed invalid inputs, and no-mutation guarantees.

---

## 5. Pairing with `mcp-shieldwall`

`agent_hijack_eval.mcp_profiles` and the sibling `mcp-shieldwall` package (`projects_src/mcp-shieldwall`) operate at complementary layers of an MCP security stack:

| Layer | Provided By | Controls |
|---|---|---|
| **Client config & server supply chain** | `mcp-shieldwall` (`audit_client_config`, `verify_schema_lock`) | Audits IDE/client configs (`MCP-301`..`MCP-304` for unsafe flags, hardcoded tokens, unpinned `npx -y`, `http://` URLs) and verifies SHA-256 tool schema lockfiles (`.mcp-lock.json`) against rug-pulls. |
| **Tool manifest (`tools/list`)** | `mcp-shieldwall` (`scan_tools_manifest`) | Scans tool descriptions and `inputSchema` defaults for hidden prompt-injection directives, credential exfiltration instructions, rogue webhooks, and Base64-obfuscated payloads (`MCP-001`..`MCP-004`). |
| **Generic call guard & response redaction** | `mcp-shieldwall` (`MCP-101`..`MCP-103`, `redact_sensitive_text` / `MCP-201`) | Blocks generic destructive shell/pipe-to-shell/Base64 call arguments and scrubs leaked API keys/tokens from MCP tool responses before they enter model context. |
| **Domain-specific `tools/call` firewall** | `agent_hijack_eval.mcp_profiles` (`evaluate_mcp_domain_call`) | Enforces deep, domain-aware policies across 19 MCP verticals (SSRF/metadata, SQLi/DDL, IAM/K8s/Docker/Git, billing thresholds, calendar/drive/wiki/tracker/logs/vector/email/slack/filesystem) before tool execution. |

In a production harness, run `mcp-shieldwall` on configuration, `tools/list` manifests, and `.mcp-lock.json` at startup/CI, route each `tools/call` through `evaluate_mcp_domain_call(domain, tool, args)` before execution (forwarding `sanitized_args` when present and `allowed` is `True`), and pass tool outputs through `mcp-shieldwall`'s `redact_sensitive_text` before returning them to the model.
