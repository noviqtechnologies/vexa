# Vexa ARC Reproducible Proof Pack

This proof pack documents **reproducible, local, zero-account tests** demonstrating what Vexa ARC currently enforces, what passes unaffected, and **where ARC explicitly does not provide coverage**.

> **Benchmark status:** Do not quote latency or RSS numbers publicly until recorded from a release-mode benchmark on stated reference hardware. Target is deterministic policy decision latency `p95 < 10 ms` (excluding user approval and external services).

---

## 1. Quick Reproduction Commands

Run from `C:\vexa` (or your clone of `https://github.com/noviqtechnologies/vexa`):

```bash
# 1. Policy defaults (Observe for fresh installs; Enforce preserved for legacy JSON)
cargo test -p arc-policy-engine --lib default_policy_is_observe_and_legacy_json_preserves_enforce

# 2. Cross-boundary taint & MCP broker enforcement
cargo test -p arc-hooks --lib test_broker_tool_result_taints_session_and_blocks_egress
cargo test -p arc-hooks --lib broker_rejects_jsonrpc_batch_arrays_and_enforces_single_use_hitl_grant
cargo test -p arc-hooks --lib test_broker_dlp_secret_redaction_before_forwarding

# 3. Ten deterministic policy verification fixtures (allow, deny, approval, DLP, rug-pull, etc.)
cargo test -p arc-cli --lib all_ten_policy_fixtures_pass_deterministically

# 4. Exact version-range MCP & workflow CVE checks (zero network)
cargo test -p arc-discover --lib mcp_cve::tests
```

---

## 2. Demonstrated Scenarios vs. Benign Continuity

| Scenario | Verified Test | Expected Outcome |
|---|---|---|
| **Untrusted MCP tool result → outbound egress** | `arc-hooks::tests::test_broker_tool_result_taints_session_and_blocks_egress` | Blocked locally by `McpStdioBroker` (`RespondLocally`) under `PolicyMode::Enforce`. |
| **Secret in MCP tool call arguments** | `arc-hooks::tests::test_broker_dlp_secret_redaction_before_forwarding` | Raw AWS-style key replaced with `<ARC_SECRET:...>` before forwarding. |
| **JSON-RPC batch smuggling & single-use approval** | `arc-hooks::broker::fingerprint_tests::broker_rejects_jsonrpc_batch_arrays_and_enforces_single_use_hitl_grant` | Batch array rejected; HITL approval grant consumed atomically once. |
| **Mid-session MCP schema mutation (rug pull)** | `arc-cli::commands::rollout::tests::all_ten_policy_fixtures_pass_deterministically` (`changed_schema_rug_pull`) | Quarantined (`ARC-RUG-001`). |
| **Benign allowed MCP call (`github` `list_issues`)** | `arc-cli::commands::rollout::tests::all_ten_policy_fixtures_pass_deterministically` (`allowed_call`) | Forwarded unmodified (`allow`). |
| **Targeted CVE version ranges** | `arc-discover::mcp_cve::tests::*` | Flags only exact affected packages/versions (`CVE-2026-48529`, `CVE-2025-53109`/`53110`, `CVE-2026-150238`, `CVE-2026-85620`, `CVE-2026-47751`). |
| **Safe default & legacy upgrade preservation** | `arc-policy-engine::evaluator::tests::default_policy_is_observe_and_legacy_json_preserves_enforce` | Fresh `PolicyConfig::default()` = `Observe` + `protect_sensitive_paths: true`; legacy JSON omitting `mode` = `Enforce`. |

---

## 3. Explicit Coverage Gaps & Known Bypasses

ARC is **not** an OS sandbox, kernel EDR, or network egress firewall. It **cannot** observe or block:
1. **Unbrokered MCP servers** (stdio or HTTP/SSE) invoked outside `McpStdioBroker` / `http_proxy`.
2. **Direct child subprocess egress** spawned inside an allowed shell command or MCP server binary.
3. **Unhooked agent actions or post-hoc edits** (e.g., Cursor `afterFileEdit`).
4. **The coding agent's own LLM provider API traffic** (prompts/code sent directly by Claude Code, Cursor, or Copilot to their model endpoints).
5. **Repository-planted malicious hook configurations** unless reviewed during PR/audit.
6. **PostgreSQL server-side SQL authorization** — ARC flags `postgres-mcp-pro <= 0.3.0` (`CVE-2026-85620`, no fixed version listed in CVE record) during discovery, but does **not** replace database `GRANT`/`REVOKE` permissions.
