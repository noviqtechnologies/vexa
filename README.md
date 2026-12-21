<div align="center">

# Vexa

**One native Rust CLI for AI Agent Runtime Control (`vexa arc`) and Evidence-Aware Supply-Chain Security (`vexa sca`).**

Local-first policy enforcement and explicit MCP stdio brokering for selected AI coding agents (Claude Code, Cursor, Codex CLI & Gemini CLI), plus evidence-aware SCA (Tier 1 GA: npm/pnpm; other ecosystems preview/experimental) that keeps `UNKNOWN`/`INCOMPLETE` visible — in a single zero-dependency binary.

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/noviqtechnologies/vexa/ci.yml?branch=main&label=CI)](.github/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@vexasec/vexa?color=cb3837&label=npm)](https://www.npmjs.com/package/@vexasec/vexa)
[![GitHub Release](https://img.shields.io/github/v/release/noviqtechnologies/vexa?label=release)](https://github.com/noviqtechnologies/vexa/releases)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](#installation)

[Installation](#installation) •
[Quick Start](#quick-start) •
[Why Vexa](#why-vexa) •
[Command Reference](#command-reference) •
[CI/CD](#cicd-integration) •
[Architecture](#architecture) •
[Security Model](#security--privacy-model) •
[Docs](#documentation)

</div>

---

## Installation

### npm (Recommended — Linux, macOS, Windows)

Prebuilt native binaries distributed via platform-specific `optionalDependencies` (`linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`, `win32-x64`). **Zero `postinstall` scripts** — safe with `npm ci --ignore-scripts` (requires Node.js `>= 18`).

```bash
# Install globally
npm install -g @vexasec/vexa@latest
vexa --version

# Or run directly without installing (inside your repo, or pass a path)
npx @vexasec/vexa@latest sca scan [path/to/repo]
npx @vexasec/vexa@latest arc audit [--path path/to/repo]
```

<details>
<summary>Upgrading from legacy <code>@vexasec/sca</code> or <code>@vexasec/arc</code>?</summary>

Remove the legacy standalone packages first so npm does not hit `EEXIST` on global shims:

```bash
npm uninstall -g @vexasec/sca @vexasec/arc
npm install -g @vexasec/vexa@latest
```

</details>

### Standalone Binary Installer (SHA-256 + Cosign Verified)

**macOS & Linux:**
```bash
curl -fsSL https://vexasec.io/install/install.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://vexasec.io/install/install.ps1 | iex
```

### Build from Source (Rust `>= 1.78`)

```bash
git clone https://github.com/noviqtechnologies/vexa.git
cd vexa
cargo build --release -p vexa-cli --bin vexa
./target/release/vexa --version
```

---

## Quick Start

```bash
# 1. Scan dependencies with AST reachability + generate an offline HTML report
vexa sca scan --html-file sca-report.html

# 2. Gate a package install before it runs (blocks malware, slopsquatting & critical CVEs)
vexa sca wrap npm install lodash

# 3. Audit workspace AI assets, MCP configs, and leaked secrets
vexa arc audit

# 4. Protect your project & install IDE hooks (Claude Code, Cursor, Codex CLI, Gemini CLI; other hosts preview)
vexa arc init

# 5. Launch the unified MCP server for AI coding assistants
vexa mcp
```

---

## Why Vexa

| Challenge | How Vexa Solves It |
| :--- | :--- |
| **Noisy SCA alerts** | Real single-pass AST reachability (`oxc_parser` for JS/TS, `rustpython-parser` for Python) with **positive-proof `UNREACHABLE`** verdicts — any ambiguity conservatively stays `UNKNOWN` (no false-safe suppression). |
| **Malicious & hallucinated packages** | Zero-shell policy-gated preflight (`vexa sca wrap`) checks locally available signals, OpenSSF `MAL-*` advisories, slopsquatting heuristics, and OSV before `npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, or `cargo` executes. Unavailable remote checks should be surfaced explicitly rather than treated as clean. |
| **Uncontrolled AI coding agents & MCP** | Native pre-execution hooks for **Claude Code, Cursor, Codex CLI, and Gemini CLI** (selected hook events; ordinary Cursor editor writes are not mediated) plus an explicitly wrapped MCP stdio broker (`--pin-schema` or dev-only `--allow-tofu`) enforce secret/DLP blocking (`ARC-DLP-001`), RFC 8785 JCS MCP schema pinning, tool-poisoning quarantine (`ARC-MCP-POISON-001`), deterministic loop/sub-agent circuit breakers (`ARC-CIRCUIT-001`), HMAC-chained audit trails, and Session Taint DAG tracking. Not an OS sandbox or universal DLP; `arc shield` is advisory-only. |
| **Flaky CI security gates** | Deterministic exit-code contract (`0` pass, `1` gate failure, `2` config error, `3` incomplete data / advisory outage) so CI fails closed instead of silently passing on network errors. |
| **Zero-code cloud privacy** | Local-first by default. Optional Vexa Cloud sync (`VexaFactsPayload` v2) transmits structured findings and SBOM/AI-BOM metadata — never raw source code, prompts, or unredacted secrets. |

---

## Command Reference

Vexa uses a 3-tier CLI layout designed for clarity and multi-product growth:

### Shared Platform Commands (`vexa <command>`)

| Command | Purpose |
| :--- | :--- |
| `vexa auth <login\|status\|logout>` | Manage Vexa Cloud authentication (`~/.vexa/credentials.json`) |
| `vexa mcp` | Launch workspace-confined unified stdio MCP server (`arc_scan_secrets`, `arc_check_package`, `arc_sca_audit`, `arc_audit_ai_assets`, plus legacy unprefixed aliases) |
| `vexa doctor [--json] [--metrics]` | Diagnose installation, IDE hooks, policies, and storage health |
| `vexa usage [--json]` | Display scan volume quota and plan usage |
| `vexa db verify --offline-db <file>` | Verify Ed25519 signature of an offline `.vexadb` advisory bundle |
| `vexa version` | Display unified platform and engine versions |

### Vexa SCA (`vexa sca <command>`)

| Command | Purpose |
| :--- | :--- |
| `vexa sca scan [path]` | Scan dependencies (npm/pnpm/yarn/bun, PyPI, Cargo, Go, Maven/Gradle, NuGet, RubyGems, Packagist), licenses, SAST, secrets, and OpenVEX (`--vex`) |
| `vexa sca ci [path]` | Fail-closed CI/CD gate profile (exits `3` on incomplete data or advisory outage; supports `--vex`) |
| `vexa sca wrap <pm> <args...>` | Pre-install package manager firewall (`npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, `cargo`) |
| `vexa sca fix [--package <pkg> --version <ver>] [--allow-breaking]` | Safe-by-default same-major lockfile remediation with rollback (target a single package/version or opt in to major upgrades via `--allow-breaking`) |
| `vexa sca licenses` | Audit open-source licenses and copyleft risk |
| `vexa sca container <target>` | Scan remote OCI images (`alpine:3.20`, `ghcr.io/org/app:v1`), `.tar`/`.tar.gz` archives, rootfs (APK/Wolfi/Chainguard, DPKG, RPM + app lockfiles), or audit Dockerfile misconfigurations |
| `vexa sca score <pkg>` | Package health & supply-chain scorecard (0–100) backed by OSV, CISA KEV, Google `deps.dev`, OpenSSF Scorecard, and SPDX license risk |
| `vexa sca diff <base> [head]` | Show only newly introduced findings between two git refs |
| `vexa sca explain <id>` | Explain severity, KEV/EPSS, CWE/OWASP, reachability, and fix for a finding |
| `vexa sca graph` / `test` / `init` | Visualize dependency graph, test a single `pkg@version`, or scaffold GitHub Actions workflow |

### Vexa Arc (`vexa arc <command>`)

| Command | Purpose |
| :--- | :--- |
| `vexa arc setup` | One-command workstation onboarding (Device Flow login, IDE hooks, signed policy sync) |
| `vexa arc init` | Project onboarding: create `.arc/policy.json`, install IDE hooks, and run baseline audit |
| `vexa arc audit [--path <path>] [--workstation]` | Zero-touch AI & MCP asset discovery (JSON/JSONC, Codex `config.toml`, `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`SKILL.md`, ML weights) across repos and workstations |
| `vexa arc bom` | Export CycloneDX v1.6 AI-BOM (`$schema`, `modelCard`, unique `bom-ref`s, RFC 3987 IRI `endpoints`, SHA-256 `hashes`, `dependencies`) |
| `vexa arc scan-secrets` | Scan files, directories (`.gitignore`/`.arcignore`-aware, AST comment suppression), or stdin for leaked credentials with optional redaction |
| `vexa arc shield` | Evaluate packages for OpenSSF `MAL-*`, AI slopsquatting/combosquatting (npm/PyPI/Cargo/Go), CISA KEV, EPSS, and OSV advisories |
| `vexa arc protect` | Fail-closed MCP stdio / HTTP runtime proxy with process containment |
| `vexa arc host` / `intercept` | Manage and execute pre-execution hooks for Claude Code, Cursor, Codex CLI & Gemini CLI (other hosts preview; see [community-release-scope.md](docs/arc/community-release-scope.md)) |
| `vexa arc policy` / `allow` | Sync Ed25519-signed org policies, run policy tests/simulations, and manage scoped allowlists |
| `vexa arc ci-report` | Generate consolidated PR/CI security report (AI-BOM + secrets + policy + optional SCA) |
| `vexa arc session` / `trace` / `test` | Inspect Session Taint DAGs, trace causal decision evidence, and run adversarial fixtures |

> **Backward Compatibility:** Legacy `vexa-sca` and `arc` commands remain available as deprecated forwarding shims during migration.

---

## Supported Ecosystems & AI Coding Hosts

- **Dependency & Container Ecosystems:** Tier 1 GA: Node.js (`package-lock.json` v2/v3, `npm-shrinkwrap.json`, `pnpm-lock.yaml` v5/v6/v9). Preview / Experimental: Yarn (`yarn.lock`), Python (`uv.lock`, `poetry.lock`, `requirements.txt`), Rust (`Cargo.lock`), Go (`go.sum`), Java Maven (`pom.xml`), and Container OS (Alpine APK, Debian/Ubuntu DPKG, Distroless). See [COMPATIBILITY_MATRIX.md](crates/vexa-sca/COMPATIBILITY_MATRIX.md).
- **AI Coding Hosts (`vexa arc`):** GA (selected native hook events): **Claude Code**, **Cursor** (ordinary Cursor editor writes are not mediated), **Codex CLI**, and **Gemini CLI** (see [Windows verification record](docs/arc/verification/cli-hosts-windows-2026-12-21.md)). Preview: `github-copilot`, `cline`, `kiro`, `windsurf`, and `opencode`. See [docs/arc/community-release-scope.md](docs/arc/community-release-scope.md) for the exact scope boundary.

---

## CI/CD Integration

Run a fail-closed SCA + SAST + Secrets + SBOM gate in GitHub Actions:

```yaml
- name: Vexa Security Gate
  run: |
    npx --yes @vexasec/vexa@latest sca ci . \
      --sast \
      --secrets \
      --fail-on high \
      --ignore-unfixed \
      --sarif-file vexa-sca.sarif \
      --sbom cyclonedx \
      --sbom-file sbom.cdx.json
```

See [docs/sca/cicd-integration.md](docs/sca/cicd-integration.md) for GitLab CI, Azure DevOps, Bitbucket Pipelines, and SARIF upload examples.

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

<details>
<summary>Workspace Crates (16 crates)</summary>

| Crate | Responsibility |
| :--- | :--- |
| [`vexa-cli`](crates/vexa-cli) | Unified `vexa` CLI binary (`vexa sca`, `vexa arc`, and shared root commands). |
| [`vexa-schema`](crates/vexa-schema) | Contract-first sans-I/O schemas (zero AST/FS/HTTP deps): `VexaFactsPayload` wire DTOs, spec-compliant OpenVEX v0.2.0 + percent-encoded PURL builder, FIRST.org CVSS v2/v3/v4, CVE Record v5 (CNA/ADP) parser, OpenSSF `MAL-*`, OWASP LLM 2025 / OWASP Agentic / MITRE ATLAS taxonomy, model policy, and Ed25519/JCS signing envelopes (`AiThreatFeedV1`, `VEXA-ARC-POLICY-V1`). |
| [`vexa-ast`](crates/vexa-ast) | Feature-gated (`js`, `python`, `go`, `context`), sans-I/O pure-Rust AST analyzers (`oxc_parser` with constant folding & `createRequire`, `rustpython-parser`, Go comment-stripped analyzer) and AST comment/docstring suppression. |
| [`vexa-secrets`](crates/vexa-secrets) | Unified sans-I/O `SecretScanEngine` (16 detectors including `SEC-VXA-001` for `vexa_pat_*`), Shannon entropy, credential masking, rich rule metadata, and optional AST comment suppression. |
| [`vexa-sca-engine`](crates/vexa-sca-engine) | Sans-I/O, streaming pure-Rust SCA engine (`ScanBudget`, cross-OS path normalization, lockfile & manifest parsers, SPDX license classification, and streaming zero-retention `analyze_source_file` → `WorkspaceFacts::merge`). |
| [`vexa-fs`](crates/vexa-fs) | Workstation-only cross-OS (Linux/macOS/Windows) filesystem guards, symlink/reparse protection, MCP config discovery, unified cache/credentials paths, and local threat-feed loader. |
| [`vexa-core`](crates/vexa-core) | Thin backwards-compatibility facade re-exporting `vexa-schema`, `vexa-ast`, `vexa-secrets`, `vexa-sca-engine`, and `vexa-fs`. |
| [`vexa-sca`](crates/vexa-sca) | SCA scanner, lockfile & container parsers (Alpine/Wolfi/Chainguard/Debian/Ubuntu/RPM), OSV + CVE List v5 (CNA) fallback, multi-source KEV (CISA + ENISA EUVD), EPSS, CISA SSVC v2.1 prioritization, standalone OpenVEX v0.2.0 & CycloneDX 1.6 VEX/SBOM export, verified exploit intel, ZIP/Pickle/Keras/ONNX model scanner, `deps.dev`/Scorecard health (`SC-020`), SAST, license auditing, same-major PR patcher, and `.vexadb` Ed25519 verification. |
| [`arc-core`](crates/arc-core) | Normalized action events, MCP risk profiling, and shared Arc contracts. |
| [`arc-dlp`](crates/arc-dlp) | Secret scanning, PII/credential redaction, local pseudonymization vault, and AST verification. |
| [`arc-discover`](crates/arc-discover) | Parallel `.gitignore`/`.arcignore`-aware AI workspace discovery, exact version-scoped MCP/agent CVE checks (`mcp_cve`), and CycloneDX v1.6 AI-BOM export. |
| [`arc-telemetry`](crates/arc-telemetry) | Vexa Cloud (`https://api.vexasec.io/v1`) auth, Device Flow, and spooled inventory/telemetry sync. |
| [`arc-policy-engine`](crates/arc-policy-engine) | Deterministic policy evaluation, Ed25519-signed org policy bundles, Session Taint DAG, and OS human-approval modals. |
| [`arc-firewall`](crates/arc-firewall) | Package firewall (`MAL-*`, slopsquatting, OSV, npm Sigstore / PyPI PEP 740) and disposable-worktree remediation. |
| [`arc-hooks`](crates/arc-hooks) | Cross-platform IDE/agent hook adapters (9 hosts) and MCP stdio/HTTP broker with process containment. |
| [`arc-cli`](crates/arc-cli) | Arc CLI command library and legacy `arc` compatibility binary. |

</details>

---

## Configuration & Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `VEXA_API_BASE_URL` | `https://api.vexasec.io/v1` | Canonical Vexa Cloud API base URL. |
| `VEXA_CREDENTIALS_PATH` | `~/.vexa/credentials.json` | Override credentials file path (useful for CI/isolated tests). |
| `VEXA_CACHE_DIR` | OS cache dir (`vexa/cache`) | Override local advisory/package cache directory. |
| `VEXA_VULN_SYMBOLS_PATH` | — | Path to synced `vuln_symbols_v1.json` reachability symbol map (auto-enriched on live scans). |
| `VEXA_EXTRA_KEV_URL` | — | Optional HTTPS URL for an additional KEV feed (e.g., VulnCheck KEV mirror or internal enterprise KEV). |
| `VEXA_DISABLE_CNA_FALLBACK` | `0` | Set to `1` to disable direct CVE List v5 (CNA/ADP) fallback lookups when OSV lacks CVSS scores. |
| `VEXA_DISABLE_DEPSDEV` | `0` | Set to `1` to disable Google `deps.dev` / OpenSSF Scorecard package health lookups (`SC-020`). |
| `VEXA_AI_THREAT_FEED_PATH` | `<cache>/ai_threat_feed_v1.json` | Path to a signed or local `AiThreatFeedV1` bundle (`ARC-ADV-*`, malicious MCP servers, dynamic poison rules). |
| `VEXA_AI_THREAT_FEED_PUBKEY_HEX` | — | 64-hex Ed25519 public key used to fail-closed verify signed `AiThreatFeedV1` envelopes. |
| `VEXA_EXTRA_OAST_DOMAINS` | — | Optional comma-separated list of additional OAST/callback domains blocked on tainted agent egress (`ARC-EGRESS-001`). |
| `ARC_SESSION_HMAC_KEY` | `~/.arc/session.key` | HMAC-SHA256 key for Session Taint DAG integrity. |

---

## Security & Privacy Model

> [!NOTE]
> **Scope & Non-Goals:** `vexa` is a local-first Apache-2.0 CLI. Vexa Arc mediates **explicitly configured paths** (IDE lifecycle hooks, `vexa arc protect stdio`, and `vexa mcp`) and is **not** a kernel-level EDR or network egress firewall. See [docs/arc/community-release-scope.md](docs/arc/community-release-scope.md) and [docs/arc/product-tiers.md](docs/arc/product-tiers.md).

- **Default Policy & Safe Upgrade Semantics:** New policies created via `PolicyConfig::default()` / `vexa arc init` default to `mode: "observe"` with `protect_sensitive_paths: true` so first-time users can inspect decisions before enforcing. Existing `.arc/policy.json` files are never overwritten by `vexa arc init`, and legacy files omitting `"mode"` deserialize as `enforce` so existing enforcement is never silently downgraded.
- **Targeted MCP / Agent CVE Version Checks:** `vexa arc audit` includes zero-network, exact version-range checks (`arc-discover::mcp_cve`) for `CVE-2026-48529` (`github-mcp-server >=0.22.0, <1.1.2`), `CVE-2025-53109`/`CVE-2025-53110` (`@modelcontextprotocol/server-filesystem <0.6.4` / `<2025.7.01`), `CVE-2026-150238` (`@agent-infra/mcp-server-filesystem <=1.2.29`), `CVE-2026-85620` (`postgres-mcp-pro <=0.3.0`; no fixed version listed in CVE record), and `CVE-2026-47751` (`anthropics/claude-code-action <1.0.74`).
- **Two-Tier `unsafe_code` Policy:** Pure-Rust crates (`vexa-cli`, `vexa-schema`, `vexa-ast`, `vexa-secrets`, `vexa-sca-engine`, `vexa-fs`, `vexa-core`, `vexa-sca`, `arc-core`, `arc-dlp`, `arc-discover`, `arc-telemetry`) enforce `#![forbid(unsafe_code)]`; OS-FFI crates enforce `#![deny(unsafe_code)]` with targeted, audited `allow` sites. Verified on every PR in [.github/workflows/ci.yml](.github/workflows/ci.yml).
- **Zero-Code Cloud Retention:** Cloud sync never uploads raw source code, prompts, file contents, or unredacted secrets.
- **Supply-Chain Hygiene:** Pure-Rust TLS (`rustls`), unified `sha2 0.11`, zero npm `postinstall` scripts, SHA-256 + Cosign release attestations, and `cargo audit` in CI.
- **Vulnerability Disclosure:** Do **not** open public GitHub issues for security vulnerabilities. Report them to **security@vexasec.io** (48-hour triage target).

---

## Development & Testing

```bash
# Format & lint (zero-warnings policy)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

# Run the full workspace test suite
cargo test --workspace --all-targets --locked
```

---

## Documentation

| Product | Guides |
| :--- | :--- |
| **Vexa SCA** | [Overview](docs/sca/README.md) · [CLI Reference](docs/sca/cli-usage.md) · [CI/CD Integration](docs/sca/cicd-integration.md) · [Container Scanning](docs/sca/container-deployment.md) · [Architecture](docs/sca/open-source-sca.md) |
| **Vexa Arc** | [Overview](docs/arc/README.md) · [User Guide](docs/arc/user-guide.md) · [Developer Guide](docs/arc/developer-guide.md) · [Product Tiers](docs/arc/product-tiers.md) · [Verification & Benchmarks](docs/arc/verification/README.md) |
| **Monorepo** | [Contributing Guide](CONTRIBUTING.md) · [npm Package README](npm/vexa/README.md) · [CI Workflow](.github/workflows/ci.yml) |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
