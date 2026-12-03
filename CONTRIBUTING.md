# Contributing to the Vexa Monorepo

Thank you for contributing to the Vexa Security Platform. This document covers the development workflow, code standards, and test requirements for the unified `vexa` workspace.

> [!IMPORTANT]
> Every code change — no matter how small — **must** keep tests, README docs, and user guides in sync. PRs that break this contract will be rejected.

---

## Table of Contents

- [Workspace Layout](#workspace-layout)
- [Prerequisites](#prerequisites)
- [Development Workflow](#development-workflow)
- [Code Standards](#code-standards)
- [Testing Requirements](#testing-requirements)
- [Documentation Requirements](#documentation-requirements)
- [Branch & PR Policy](#branch--pr-policy)
- [Security Vulnerabilities](#security-vulnerabilities)

---

## Workspace Layout

```
vexa/
├── Cargo.toml             # Workspace root — shared deps & resolver
├── crates/
│   ├── vexa-core/         # Pure-Rust shared primitives (CVSS, AST, lockfile parsers)
│   ├── vexa-sca/          # SCA scanner binary (v1.8.x track)
│   ├── arc-core/          # Arc shared types & MCP risk profiling
│   ├── arc-dlp/           # DLP / secret scanning
│   ├── arc-policy-engine/ # Policy evaluation, Ed25519 bundle verification
│   ├── arc-firewall/      # Package firewall & SCA remediation
│   ├── arc-hooks/         # IDE & agent hook integrations
│   ├── arc-telemetry/     # Cloud auth & telemetry upload
│   ├── arc-discover/      # AI workspace discovery
│   └── arc-cli/           # `arc` CLI binary (v1.9.x track)
├── docs/
│   ├── arc/               # Arc user & developer documentation
│   └── sca/               # SCA user documentation
├── tests/                 # Workspace-level integration tests
└── .github/workflows/     # CI pipeline (3-OS matrix)
```

---

## Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| Rust | stable (≥ 1.78) | `rustup update stable` |
| `rustfmt` | — | `rustup component add rustfmt` |
| `clippy` | — | `rustup component add clippy` |
| `cargo-audit` | latest | `cargo install cargo-audit --locked` |

> [!TIP]
> Use `rustup show` to confirm your active toolchain. This workspace uses the `resolver = "2"` edition 2021 resolver — Rust stable ≥ 1.65 is required; ≥ 1.78 is recommended.

---

## Development Workflow

### 1. Build & Check

```bash
# Fast type/borrow check across the whole workspace
cargo check --workspace --all-targets

# Release build
cargo build --release --workspace
```

### 2. Run Tests

```bash
# All workspace tests (unit + integration)
cargo test --workspace

# Single crate
cargo test -p arc-dlp

# Single test by name
cargo test -p arc-cli -- ci_report::tests::build_facts_payload_uses_sca_facts_when_set
```

### 3. Lint & Format

```bash
# Clippy — zero warnings policy
cargo clippy --workspace --all-targets -- -D warnings

# Auto-format (must pass before commit)
cargo fmt --all
```

### 4. Security Audit

```bash
cargo audit
```

---

## Code Standards

### Unsafe Code Policy

This workspace enforces a **two-tier unsafe policy**:

| Crate | Required attribute | Notes |
|-------|--------------------|-------|
| `vexa-core`, `vexa-sca`, `arc-core`, `arc-dlp`, `arc-discover`, `arc-telemetry` | `#![forbid(unsafe_code)]` | Pure-Rust only. PRs adding unsafe will be rejected outright. |
| `arc-hooks`, `arc-firewall`, `arc-policy-engine` | `#![deny(unsafe_code)]` in `lib.rs` + `#![allow(unsafe_code)]` in affected files | Each allow must be accompanied by a `// SAFETY:` comment explaining the invariant. |

**Never** add `#[allow(unsafe_code)]` to a whole module or crate without explicit sign-off from a maintainer.

### No Hardcoding

- All URLs must come from environment variables with documented fallbacks (e.g. `VEXA_API_BASE_URL`, defaulting to `https://api.vexasec.io/v1`).
- File paths must use `std::path::Path` APIs — never string concatenation.
- Credentials paths use `VEXA_CREDENTIALS_PATH` env var.

### sha2 Version

The workspace pins `sha2 = "0.11"`. The `.finalize()` method returns `GenericArray<u8, _>` which does **not** implement `LowerHex`. Convert to hex via:

```rust
// ✅ Correct
let digest: String = hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect();

// ❌ Wrong — compiles with 0.10, fails with 0.11
let digest = format!("{:x}", hasher.finalize());
```

### Cross-Platform

- Use `cfg(windows)` / `cfg(unix)` / `cfg(not(any(windows, unix)))` trios for platform-specific code.
- Provide a no-op or error fallback for every platform-specific function.
- CI runs on `ubuntu-latest`, `macos-latest`, and `windows-latest` — all three must pass.

---

## Testing Requirements

> [!IMPORTANT]
> **Every new function must have at least one unit test. Every bug fix must have a regression test.**

| Change type | Required test coverage |
|-------------|------------------------|
| New public function | Unit test in the same file `#[cfg(test)]` module |
| Bug fix | Regression test that would have caught the bug |
| New CLI subcommand | Integration test in `crates/<crate>/tests/` |
| Struct field added/removed | Update all struct literals in tests; ensure they still compile |
| URL change | Test verifies the constant/env var default |

### Struct Literals in Tests

When you add or remove fields from a public struct that is used in test literals (e.g. `VexaFactsPayload`, `CiReport`), search all test files and update them:

```bash
# Find all struct literal usages
grep -r "VexaFactsPayload {" crates/ tests/
grep -r "CiReport {" crates/ tests/
```

---

## Documentation Requirements

Every PR must update the relevant docs **before** merge:

| Changed area | Docs to update |
|--------------|---------------|
| New CLI flag or subcommand | `docs/arc/user-guide.md` or `docs/sca/cli-usage.md` |
| New environment variable | Corresponding crate `README.md` + relevant user guide |
| API endpoint change | `docs/arc/developer-guide.md` + `docs/sca/README.md` |
| New crate added to workspace | `README.md` workspace table + `Cargo.toml` workspace members |
| Security policy change | This `CONTRIBUTING.md` + `.github/workflows/ci.yml` |

---

## Branch & PR Policy

| Branch prefix | Purpose |
|---------------|---------|
| `fix/` | Bug fixes (triggers CI) |
| `feat/` | New features (triggers CI) |
| `docs/` | Documentation only (triggers CI) |
| `chore/` | Tooling, CI, deps (triggers CI) |

- **Never commit directly to `main`**. All changes go through a PR.
- PRs require CI green (all 3 OS) before merge.
- Squash-merge preferred to keep main history linear.

---

## Release & Dependency Hygiene Policy

- **Immutable Git Tags:** Never force-move a published release tag (e.g. `v1.12.0`). Always cut a new patch tag (`v1.12.1`) so downstream lockfiles (`vexa-sca-cloud`) remain reproducible.
- **Automated `vexa-sca-cloud` Sync:** `.github/workflows/release.yml` dispatches `vexa-core-release` to `vexa-sca-cloud` once release artifacts are verified (requires `secrets.CLOUD_REPO_DISPATCH_TOKEN` with `contents:write` on the cloud repo).
- **Centralized Workspace Dependencies:** Shared crate versions (`oxc_*`, `rustpython-parser`, `serde`, `toml`, `regex`, `cvss`, etc.) belong in root `Cargo.toml` under `[workspace.dependencies]`.
- **CI Hygiene Gates:** Every PR runs `cargo audit`, `cargo deny check` (`deny.toml`), `cargo machete` (zero unused dependencies), and `#![forbid(unsafe_code)]` enforcement on pure crates.

---

## Security Vulnerabilities

> [!CAUTION]
> Do **not** open a public GitHub issue for security vulnerabilities.

Report security issues by emailing **security@vexasec.io** with:
1. Description of the vulnerability
2. Steps to reproduce
3. Affected crates and versions
4. Proposed fix (optional)

We aim to triage within 48 hours and issue a CVE advisory within 90 days.
