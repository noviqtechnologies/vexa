# Vexa Security Platform

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/noviqtechnologies/vexa/ci.yml?branch=main&label=CI)](.github/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-DEA584?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](#quick-start-windows-macos-linux)
[![Tests](https://img.shields.io/badge/Tests-524%20Passing-success.svg)](#quick-start-windows-macos-linux)
[![Website](https://img.shields.io/badge/Website-vexasec.io-blue.svg)](https://vexasec.io)

Unified open-source Rust monorepo for **Vexa SCA** (Software Composition Analysis, AST Reachability, SAST & Supply-Chain Firewall) and **Vexa Arc** (AI Agent Runtime Control, DLP, Policy Engine & MCP Security Broker).

<p align="center">
  <a href="#workspace-crates"><b>Workspace Crates</b></a> •
  <a href="#key-capabilities"><b>Capabilities</b></a> •
  <a href="#quick-start-windows-macos-linux"><b>Quick Start</b></a> •
  <a href="#security--privacy-model"><b>Security Model</b></a> •
  <a href="docs/sca/README.md"><b>Vexa SCA Docs</b></a> •
  <a href="docs/arc/README.md"><b>Vexa Arc Docs</b></a> •
  <a href="CONTRIBUTING.md"><b>Contributing</b></a>
</p>

---

## Workspace Crates

| Crate | Policy | Purpose |
| :--- | :--- | :--- |
| [`vexa-core`](crates/vexa-core) | `#![forbid(unsafe_code)]` | Shared pure-Rust security primitives: CVSS v3/v4, OpenSSF `MAL-*` malware intel, FS traversal guards, CycloneDX AI-BOM, Python lockfile parser (`uv.lock` / `poetry.lock`), and single-pass JS/TS (`oxc_parser`) & Python (`rustpython-parser`) AST context analysis (`ast_context`). |
| [`vexa-sca`](crates/vexa-sca) | `#![forbid(unsafe_code)]` | Evidence-aware SCA scanner, lockfile & container parsers, OSV/KEV/EPSS client, SAST, license auditing, same-major PR patcher, `.vexadb` Ed25519 verification, and `vexa-sca` / `vexa` / `sca` CLI binaries. |
| [`arc-core`](crates/arc-core) | `#![forbid(unsafe_code)]` | Core normalized action events, MCP risk profiling, and shared Arc primitives. |
| [`arc-dlp`](crates/arc-dlp) | `#![forbid(unsafe_code)]` | Secret scanning engine, PII/credential redaction, secure vault, and pure-Rust AST code-pattern verification (`vexa-core::ast_context`). |
| [`arc-discover`](crates/arc-discover) | `#![forbid(unsafe_code)]` | Parallel `.gitignore`/`.arcignore`-aware AI workspace discovery (MCP servers, agent skills/instructions, model assets, CycloneDX v1.6 export). |
| [`arc-telemetry`](crates/arc-telemetry) | `#![forbid(unsafe_code)]` | Canonical Vexa Cloud (`https://api.vexasec.io/v1`) auth, Device Flow, and inventory/telemetry upload with local spooling. |
| [`arc-policy-engine`](crates/arc-policy-engine) | `#![deny(unsafe_code)]` | Deterministic policy evaluation, Ed25519-signed organization policy bundles, Session Taint DAG, and OS human-approval modals. |
| [`arc-firewall`](crates/arc-firewall) | `#![deny(unsafe_code)]` | Package firewall (OpenSSF `MAL-*`, slopsquatting, OSV, npm Sigstore / PyPI PEP 740) and scoped disposable-worktree SCA remediation. |
| [`arc-hooks`](crates/arc-hooks) | `#![deny(unsafe_code)]` | Cross-platform IDE/agent hook integrations (Claude Code, Cursor, Codex CLI, Gemini CLI, Windsurf, Copilot, Cline, Kiro, OpenCode) and MCP stdio/HTTP broker. |
| [`arc-cli`](crates/arc-cli) | — | `arc` CLI binary (`ci-report`, `audit`, `protect`, `sca`, `shield`, `mcp-server`, `auth`). |

---

## Key Capabilities

### Vexa SCA (`vexa-sca` / `vexa` / `sca`)
- **AST Reachability & Evidence-Aware Triage:** Single-pass JS/TS (`oxc_parser`) and Python (`rustpython-parser`) AST analysis with conservative `NoSymbolData` preservation when coverage is incomplete.
- **Zero-Code-Sync CI SAST & Secret Detection:** Intra-procedural taint checks (`CWE-78`, `CWE-89`, `CWE-22`, `CWE-918`, `CWE-94`, `CWE-502`), redacted secret scanning, and SARIF v2.1.0 ingestion.
- **SBOM, VEX & Container Scanning:** CycloneDX v1.6 (including AI-BOM) and SPDX v2.3 export, plus Alpine APK, Debian/Ubuntu DPKG, and Google Distroless rootfs scanning.
- **Supply-Chain Firewall (`wrap`) & Same-Major Fixer (`fix`):** Pre-install zero-shell gate for `npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, and `cargo`, plus automated lockfile remediation.

### Vexa Arc (`arc`)
- **Pre-Execution Agent Guardrails:** Native hook adapters across 9 AI coding hosts enforcing `ARC-DLP-001` (fail-closed secret blocking), `ARC-FS-001`, `ARC-CMD-001`, `ARC-MCP-001`, and `ARC-PKG-001`.
- **MCP Schema Pinning & Poisoning Defense:** RFC 8785 JCS hashing, `ARC-MCP-POISON-001` pre-pin quarantine, and `arc protect stdio` process containment (Windows Job Objects / Unix `PR_SET_PDEATHSIG`).
- **CI Posture & SCA Bridge (`ci-report`):** Unified `VexaFactsPayload` v2 reporting combining AI-BOM discovery, secret/DLP findings, and `vexa-sca` reachability.

> [!NOTE]
> **Community Scope:** The local CLI engines in this repository are Apache-2.0 open source. Vexa Arc is designed for pre-execution checks on explicitly mediated paths (configured hooks and `arc protect` / `arc mcp-server`), not as a kernel-level EDR. See [`docs/arc/community-release-scope.md`](docs/arc/community-release-scope.md) and [`docs/arc/product-tiers.md`](docs/arc/product-tiers.md).

---

## Quick Start (Windows, macOS, Linux)

```bash
git clone https://github.com/noviqtechnologies/vexa.git
cd vexa

# Check & test the entire workspace (524 tests)
cargo check --workspace
cargo test --workspace

# Build both primary CLI binaries
cargo build --release -p vexa-sca --bin vexa-sca
cargo build --release -p arc-cli --bin arc
```

Run quick local checks:

```bash
# Vexa SCA: scan a project and emit a standalone offline HTML report
cargo run -p vexa-sca --bin vexa-sca -- scan --html-file sca-report.html

# Vexa Arc: audit workspace AI assets, secrets, and MCP configs
cargo run -p arc-cli --bin arc -- audit
```

---

## Security & Privacy Model

- **Two-Tier `unsafe_code` Policy:** Pure-Rust domain crates enforce `#![forbid(unsafe_code)]`; OS-FFI crates (`arc-hooks`, `arc-firewall`, `arc-policy-engine`) enforce `#![deny(unsafe_code)]` with targeted, documented `allow` annotations. Verified in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Pure-Rust Parsing:** Zero `tree-sitter` C/C++ build dependencies; JS/TS and Python AST verification runs in pure Rust via [`vexa_core::ast_context`](crates/vexa-core/src/ast_context.rs).
- **Zero-Code Cloud Retention:** Cloud sync (`VEXA_API_BASE_URL`, defaulting to `https://api.vexasec.io/v1`; credentials path override `VEXA_CREDENTIALS_PATH`) never uploads raw source code, prompts, or unredacted secrets.
- **Dependency Hygiene:** `sha2` unified on `0.11` across the workspace; `cargo audit` is enforced in CI.

---

## Documentation & Contributing

- **Vexa SCA Documentation:** [`docs/sca/README.md`](docs/sca/README.md) · [`docs/sca/cli-usage.md`](docs/sca/cli-usage.md) · [`docs/sca/cicd-integration.md`](docs/sca/cicd-integration.md)
- **Vexa Arc Documentation:** [`docs/arc/README.md`](docs/arc/README.md) · [`docs/arc/user-guide.md`](docs/arc/user-guide.md) · [`docs/arc/developer-guide.md`](docs/arc/developer-guide.md)
- **Contributing:** [`CONTRIBUTING.md`](CONTRIBUTING.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
