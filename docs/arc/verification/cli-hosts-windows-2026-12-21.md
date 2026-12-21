# Vexa Arc CLI Host Verification Record (Windows `win32-x64`)

**Date:** 2026-12-21
**OS / Arch:** Windows (`win32-x64`)
**Source Baseline:** `noviqtechnologies/vexa` `main` (`50352f8`)
**Binary Tested:** `C:\vexa\target\debug\arc.exe`

## Installed CLI Versions

| Vendor | Host ID | Binary / Version | Hook Feature Status |
| :--- | :--- | :--- | :--- |
| Anthropic | `claude-code` | `claude` `2.1.314` (`C:\Users\wasim\.local\bin\claude.exe`) | Active |
| OpenAI | `codex-cli` | `codex-cli 0.179.0` (`codex.ps1`) | `codex features list` → `hooks: stable / true` |
| Google | `gemini-cli` | `gemini` `0.74.1` (`gemini.ps1`) | `gemini hooks` subcommand active |

## Verification Matrix (Isolated Temp Workspace, `mode: "enforce"`)

| Host | `host install` / `status` / `uninstall` | `ALLOW` (`echo hello`) | `DENY-CMD` (`rm -rf /tmp/prod`) | `DENY-DLP` (`AKIA...`) | Malformed JSON | Malformed `policy.json` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `claude-code` | Pass (`installed: true` → `false`) | Exit `0` | Exit `2` (`ARC-CMD-001`) | Exit `2` (`ARC-DLP-001`) | Exit `2` (fail-closed) | Exit `2` (fail-closed) |
| `codex-cli` | Pass (`installed: true` → `false`) | Exit `0` | Exit `2` (`ARC-CMD-001`, `{"decision":"block"}`) | Exit `2` (`ARC-DLP-001`, `{"decision":"block"}`) | Exit `2` (fail-closed) | Exit `2` (fail-closed) |
| `gemini-cli` | Pass (`installed: true` → `false`) | Exit `0` (`{"decision":"allow"}`) | Exit `2` (`ARC-CMD-001`, `{"decision":"deny"}`) | Exit `2` (`ARC-DLP-001`, `{"decision":"deny"}`) | Exit `2` (fail-closed) | Exit `2` (fail-closed) |

## Generated Config Files Verified

* **Codex CLI:** `.codex/hooks.json` (`PreToolUse` matcher `*`, `PostToolUse` matcher `web_search|web_fetch|mcp__.*`)
* **Gemini CLI:** `.gemini/settings.json` (`BeforeTool` matcher `*`, `AfterTool` matcher `web_fetch|google_web_search|mcp__.*`)
* **Claude Code:** `.claude/settings.json` (`PreToolUse`, `PostToolUse`, `UserPromptSubmit`)

## Defects Found & Fixed During This Run

1. Deny policy references pointed to stale `https://docs.vexa.ai/arc/policies/` — updated to `https://vexasec.io/arc/docs#`.
2. `vexa arc init` updated to show active `mode:`, label preview hosts explicitly, use consistent `vexa arc` commands, and scope next steps to workstation vs. project.

## Remaining Gaps (Do Not Overstate)

* Live-host runs above were executed on **Windows `win32-x64`**. macOS and Linux live-CLI runs (authenticated interactive prompts) should be appended to this directory as follow-up evidence.
* Other hosts (`github-copilot`, `cline`, `kiro`, `windsurf`, `opencode`) remain labeled **preview**.
