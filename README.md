# Vexa Security Platform (Unified Monorepo)

Unified open-source workspace for **Vexa SCA** (Software Composition Analysis, AST Reachability, SAST & Supply-Chain Firewall) and **Vexa Arc** (AI Agent Runtime Control, DLP, Policy Engine & MCP Firewall).

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| [`vexa-core`](crates/vexa-core) | Shared pure-Rust security primitives: CVSS v3/v4, OpenSSF `MAL-*` malware intel, FS traversal guards, AI BOM, Python lockfile parser, single-pass JS/TS (`oxc`) and Python (`rustpython-parser`) AST reachability. |
| [`vexa-sca`](crates/vexa-sca) | Evidence-aware SCA scanner, lockfile parsers, OSV/KEV/EPSS client, SAST, container & license auditing, PR patcher, and `vexa-sca` / `vexa` / `sca` CLI binaries. |
| [`arc-core`](crates/arc-core) | Core types, MCP risk profiling, and shared Arc primitives. |
| [`arc-dlp`](crates/arc-dlp) | Secret scanning engine, PII/credential redaction, and secure vault. |
| [`arc-policy-engine`](crates/arc-policy-engine) | Deterministic policy evaluation, signed policy bundles, and rollout fixtures. |
| [`arc-discover`](crates/arc-discover) | AI workspace discovery (MCP servers, agent skills/instructions, model assets). |
| [`arc-firewall`](crates/arc-firewall) | Package firewall (slopsquatting, malware, OSV) and scoped SCA remediation. |
| [`arc-hooks`](crates/arc-hooks) | Cross-platform IDE/agent hook integrations. |
| [`arc-telemetry`](crates/arc-telemetry) | Canonical Vexa Cloud (`https://api.vexasec.io/v1`) auth, Device Flow, and inventory/telemetry upload with local spooling. |
| [`arc-cli`](crates/arc-cli) | `arc` CLI binary (`ci-report`, `audit`, `protect`, `sca`, `mcp-server`, `auth`). |

## Building & Testing (Windows, macOS, Linux)

```bash
# Check the entire workspace
cargo check --workspace

# Run tests across all crates
cargo test --workspace

# Build both primary CLI binaries
cargo build --release -p vexa-sca --bin vexa-sca
cargo build --release -p arc-cli --bin arc
```

## Documentation

- **Vexa SCA Docs**: [`docs/sca/README.md`](docs/sca/README.md)
- **Vexa Arc Docs**: [`docs/arc/README.md`](docs/arc/README.md) and [`docs/arc/developer-guide.md`](docs/arc/developer-guide.md)

## License

Apache-2.0
