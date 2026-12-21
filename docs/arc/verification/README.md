# Release & Live Host Verification Evidence

This directory stores versioned, reproducible host-verification evidence for **Vexa Arc** releases before promoting any host adapter from `Preview` / `Verified` to `GA`.

## 1. Cross-OS CI Verification Workflow

Every change to `crates/arc-*`, `crates/vexa-cli`, or the benchmark corpus triggers [`.github/workflows/arc-host-verify.yml`](../../../.github/workflows/arc-host-verify.yml) across:

- **OS Matrix:** `ubuntu-latest`, `macos-latest`, `windows-latest`
- **Host Matrix:** `claude-code`, `codex-cli`, `gemini-cli`, `cursor` (`install` / `status` / `uninstall` lifecycle)

> [!IMPORTANT]
> **Authenticated interactive CLI sessions:** CI verifies adapter config lifecycle and deterministic policy evaluation. Live authenticated interactive hook runs for `claude-code` (`PreToolUse`), `codex-cli`, `gemini-cli`, and `cursor` **must** also be recorded per OS on a disposable account. Non-interactive print mode (`claude -p`) can bypass interactive hook loops.

### Recorded Evidence Files
- **Windows (`win32-x64`):** [cli-hosts-windows-2026-12-21.md](cli-hosts-windows-2026-12-21.md) (`claude-code`, `codex-cli`, `gemini-cli`)
- **macOS & Linux:** User-validated on 2026-12-21 (no transcripts attached yet; append versioned logs here as `cli-hosts-macos-<date>.md` and `cli-hosts-linux-<date>.md` when archiving per release tag).

## 2. Reproducible Benchmark Corpus

Run the deterministic Tier-0 benchmark corpus (secret egress, destructive shell commands, sensitive paths, MCP `tools/list` poisoning, benign dev workflows, and **honest known semantic bypasses**):

```sh
cargo test -p arc-policy-engine --test benchmark_corpus --locked -- --nocapture
```

Corpus fixture: [`tests/fixtures/arc_benchmark_corpus.json`](../../../tests/fixtures/arc_benchmark_corpus.json).

Latest local run (Windows `win32-x64`, debug profile, 23 cases):
- **Tier-0 Recall:** `15/15 (100.0%)` (secrets redacted via `Obligation::Redact`; destructive shell, sensitive paths, and MCP poisoning blocked/quarantined)
- **Benign False-Block Rate:** `0/6 (0.0%)`
- **Known Semantic Bypass Gap:** `0/2` caught by Tier-0 deterministic rules (no ML intent classifier)
- **Latency (debug build):** `p50=790us`, `p99=8032us`

## 3. Optional Zero-Dependency Ed25519 Release Key Setup (CI)

Both `vexa` (`vexa arc` / `vexa sca`) releases sign artifacts with keyless **Sigstore Cosign** + **GitHub SLSA Build Provenance** by default. To also emit `checksums.txt.ed25519.sig` for zero-dependency verification via Node's built-in `crypto.verify` or OpenSSL:

```sh
# Generate an offline Ed25519 release signing keypair:
openssl genpkey -algorithm ED25519 -out vexa-release-private.pem
openssl pkey -in vexa-release-private.pem -pubout -out vexa-release-public.pem

# Store vexa-release-private.pem in GitHub Actions Secret: VEXA_RELEASE_SIGNING_KEY_PEM
# Distribute vexa-release-public.pem to endpoints via ARC_RELEASE_PUBLIC_KEY_FILE / VEXA_RELEASE_PUBLIC_KEY_FILE
```
