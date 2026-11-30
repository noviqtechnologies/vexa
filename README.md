<div align="center">

# Vexa Security Platform

**Unified Rust security CLI (`vexa`) for Software Composition Analysis (`vexa sca`) and AI Agent Runtime Control (`vexa arc`).**

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/noviqtechnologies/vexa/ci.yml?branch=main&label=CI)](.github/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-DEA584?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](#installation--quick-start)
[![Tests](https://img.shields.io/badge/Tests-524%20Passing-success.svg)](#development--testing)
[![Website](https://img.shields.io/badge/Website-vexasec.io-blue.svg)](https://vexasec.io)

[Architecture](#architecture) •
[Capabilities](#capabilities) •
[Quick Start](#installation--quick-start) •
[Configuration](#configuration--environment-variables) •
[Security Model](#security--privacy-model) •
[Documentation](#documentation) •
[Contributing](#contributing)

</div>

---

## Overview

**Vexa** unifies two complementary, local-first security engines under a single zero-dependency Rust binary (`vexa`) built on a shared pure-Rust core ([`vexa-core`](crates/vexa-core)):

1. **Vexa SCA (`vexa sca`)** — Evidence-aware Software Composition Analysis, single-pass JS/TS and Python AST reachability, zero-code-sync SAST & secret detection, CycloneDX v1.6 / SPDX v2.3 SBOM + AI-BOM generation, container rootfs scanning, and a pre-install package manager firewall (`vexa sca wrap`).
2. **Vexa Arc (`vexa arc`)** — Pre-execution AI coding agent guardrails across 9 host integrations, MCP schema pinning & tool-poisoning quarantine, Session Taint DAG, secret/DLP redaction, and CI posture reporting.
3. **Shared Platform Commands (`vexa auth`, `vexa mcp`, `vexa doctor`, `vexa usage`, `vexa db`, `vexa version`)** — Single credentials store, unified MCP stdio server, diagnostics, and offline `.vexadb` verification.

> [!NOTE]
> **Scope & Non-Goals:** `vexa` is a local-first Apache-2.0 CLI. Vexa Arc mediates **explicitly configured paths** (host lifecycle hooks, `vexa arc protect stdio`, and `vexa mcp`) and is **not** a kernel-level EDR or network egress firewall. Legacy `vexa-sca` and `arc` commands remain available as deprecated forwarding shims during migration. See [`docs/arc/community-release-scope.md`](docs/arc/community-release-scope.md) and [`docs/arc/product-tiers.md`](docs/arc/product-tiers.md).

---

## Architecture

```text
┌───────────────────────────────────────────────────────────────────────────┐
│                         Unified CLI Binary: vexa                          │
│                           (crates/vexa-cli)                               │
│       vexa auth | mcp | doctor | usage | db | version                     │
│             vexa sca <cmd>               vexa arc <cmd>                   │
└───────────────────┬─────────────────────────────┬─────────────────────────┘
                    │                             │
                    ▼                             ▼
               crates/vexa-sca               crates/arc-cli
                    │         ┌───────────────────┴───────────────────┐
                    │         ▼                   ▼                   ▼
                    │   arc-hooks           arc-firewall        arc-policy-engine
                    │   arc-discover        arc-dlp             arc-telemetry
                    │         │                   │                   │
                    ▼         ▼                   ▼                   ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                         vexa-core  &  arc-core                            │
│  CVSS v3/v4 • MAL-* Intel • Pure-Rust AST (oxc_parser / rustpython)       │
│  Python Lockfile Graphs • CycloneDX AI-BOM • FS & Event Contracts         │
└───────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼ (optional, zero-code-retention)
                         Vexa Cloud (api.vexasec.io/v1)
```

### Workspace Crates

| Crate | Responsibility |
| :--- | :--- |
| [`vexa-cli`](crates/vexa-cli) | Unified `vexa` CLI binary (`vexa sca`, `vexa arc`, `vexa auth`, `vexa mcp`, `vexa doctor`, `vexa usage`, `vexa db`, `vexa version`). |
| [`vexa-core`](crates/vexa-core) | Shared pure-Rust primitives: CVSS v3/v4, OpenSSF `MAL-*` classification, FS traversal guards, AI-BOM, `uv.lock`/`poetry.lock` parser, and single-pass JS/TS (`oxc_parser`) & Python (`rustpython-parser`) AST context analysis. |
| [`vexa-sca`](crates/vexa-sca) | SCA scanner, lockfile & container parsers (APK/DPKG/Distroless), OSV/KEV/EPSS client, SAST, license auditing, same-major PR patcher, and `.vexadb` Ed25519 verification. |
| [`arc-core`](crates/arc-core) | Normalized action events, MCP risk profiling, and shared Arc types. |
| [`arc-dlp`](crates/arc-dlp) | Secret scanning, PII/credential redaction, secure vault, and pure-Rust AST code-pattern verification. |
| [`arc-discover`](crates/arc-discover) | Parallel `.gitignore`/`.arcignore`-aware AI workspace discovery (MCP servers, agent skills, model assets, CycloneDX v1.6 export). |
| [`arc-telemetry`](crates/arc-telemetry) | Canonical Vexa Cloud (`https://api.vexasec.io/v1`) auth, Device Flow, and spooled inventory/telemetry upload. |
| [`arc-policy-engine`](crates/arc-policy-engine) | Deterministic policy evaluation, Ed25519-signed org policy bundles, Session Taint DAG, and OS human-approval modals. |
| [`arc-firewall`](crates/arc-firewall) | Package firewall (OpenSSF `MAL-*`, slopsquatting, OSV, npm Sigstore / PyPI PEP 740) and scoped disposable-worktree SCA remediation. |
| [`arc-hooks`](crates/arc-hooks) | Cross-platform IDE/agent hook adapters (Claude Code, Cursor, Codex CLI, Gemini CLI, Windsurf, Copilot, Cline, Kiro, OpenCode) and MCP stdio/HTTP broker. |
| [`arc-cli`](crates/arc-cli) | Arc CLI command library & legacy `arc` compatibility wrapper (`init`, `setup`, `audit`, `ci-report`, `shield`, `protect`, `policy`, `host`, `intercept`). |

---

## Capabilities

### Vexa SCA (`vexa-sca`)
- **AST Reachability & Positive-Proof VEX:** Single-pass JS/TS (`oxc_parser`) and Python (`rustpython-parser`) AST analysis with conservative `NoSymbolData` preservation when symbol coverage is incomplete.
- **Zero-Code-Sync SAST & Secret Detection:** Intra-procedural taint checks (`CWE-78`, `CWE-89`, `CWE-22`, `CWE-918`, `CWE-94`, `CWE-502`), redacted secret scanning, and SARIF v2.1.0 ingestion.
- **SBOM & Container Auditing:** CycloneDX v1.6 (with AI-BOM components) and SPDX v2.3 export, plus Alpine APK, Debian/Ubuntu DPKG, and Google Distroless rootfs scanning.
- **Supply-Chain Firewall (`wrap`) & Remediation (`fix`):** Zero-shell pre-install gate for `npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, and `cargo`, plus same-major lockfile patching.
- **Deterministic CI Exit Codes:** `0` (pass), `1` (quality gate failure), `2` (configuration/CLI error), `3` (advisory outage / incomplete scan data).

### Vexa Arc (`arc`)
- **Pre-Execution Agent Guardrails:** Native hook adapters across 9 AI coding hosts enforcing `ARC-DLP-001` (fail-closed secret blocking), `ARC-FS-001`, `ARC-CMD-001`, `ARC-MCP-001`, and `ARC-PKG-001`.
- **MCP Schema Pinning & Tool-Poisoning Defense:** RFC 8785 JCS hashing, `ARC-MCP-POISON-001` pre-pin quarantine, and `arc protect stdio` process containment (Windows Job Objects / Unix `PR_SET_PDEATHSIG`).
- **CI Posture & SCA Bridge (`ci-report`):** Unified `VexaFactsPayload` v2 reporting combining AI-BOM discovery, secret/DLP findings, and `vexa-sca` reachability.

---

## Installation & Quick Start

### Prerequisites

- **Rust:** stable toolchain (`>= 1.78` recommended) via [rustup.rs](https://rustup.rs/)
- **OS:** Linux, macOS, or Windows (zero external C/OpenSSL or `tree-sitter` build dependencies)

### Build from Source

```bash
git clone https://github.com/noviqtechnologies/vexa.git
cd vexa

cargo build --release -p vexa-cli --bin vexa
```

### Common Workflows

```bash
# Authenticate once for both SCA & Arc
target/release/vexa auth login

# Vexa SCA: scan a repository and generate a standalone offline HTML report
target/release/vexa sca scan --html-file sca-report.html

# Vexa SCA: gate a package install before execution
target/release/vexa sca wrap npm install lodash

# Vexa Arc: audit workspace AI assets, secrets, and MCP configs
target/release/vexa arc audit

# Vexa Arc: generate unified CI posture report
target/release/vexa arc ci-report --fail-on high

# Unified MCP server for Cursor / Claude Code / Copilot
target/release/vexa mcp
```

---

## Configuration & Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `VEXA_API_BASE_URL` | `https://api.vexasec.io/v1` | Canonical Vexa Cloud API base URL. |
| `VEXA_CREDENTIALS_PATH` | `~/.vexa/credentials.json` | Override credentials file location (useful for CI/isolated tests). |
| `VEXA_CACHE_DIR` | OS cache dir (`vexa/cache`) | Override local advisory/package cache directory. |
| `VEXA_VULN_SYMBOLS_PATH` | — | Path to synced `vuln_symbols_v1.json` reachability symbol map. |
| `ARC_SESSION_HMAC_KEY` | `~/.arc/session.key` | HMAC-SHA256 key for Session Taint DAG integrity. |

---

## Security & Privacy Model

- **Two-Tier `unsafe_code` Policy:** Pure-Rust domain crates enforce `#![forbid(unsafe_code)]`; OS-FFI crates (`arc-hooks`, `arc-firewall`, `arc-policy-engine`) enforce `#![deny(unsafe_code)]` with targeted, documented `allow` annotations. Enforced in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Zero-Code Cloud Retention:** Cloud sync (`VexaFactsPayload` v2) never uploads raw source code, prompts, file contents, or unredacted secrets.
- **Supply-Chain Hygiene:** `sha2` unified on `0.11`, pure-Rust TLS (`rustls`), and automated `cargo audit` checks in CI.
- **Vulnerability Disclosure:** Do **not** open public GitHub issues for security vulnerabilities. Report them to **security@vexasec.io** (48-hour triage target).

---

## Development & Testing

```bash
# Type-check & lint (zero warnings policy)
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

# Run the full workspace test suite (524 tests)
cargo test --workspace
```

---

## Documentation

| Product | Guides |
| :--- | :--- |
| **Vexa SCA** | [Overview](docs/sca/README.md) · [CLI Reference](docs/sca/cli-usage.md) · [CI/CD Integration](docs/sca/cicd-integration.md) · [Architecture](docs/sca/open-source-sca.md) |
| **Vexa Arc** | [Overview](docs/arc/README.md) · [User Guide](docs/arc/user-guide.md) · [Developer Guide](docs/arc/developer-guide.md) · [Product Tiers](docs/arc/product-tiers.md) |
| **Monorepo** | [Contributing Guide](CONTRIBUTING.md) · [CI Workflow](.github/workflows/ci.yml) |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
