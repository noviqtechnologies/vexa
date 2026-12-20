//! Targeted, version-specific CVE checks for MCP servers and coding-agent workflows.
//!
//! Each rule matches ONLY the exact affected package/product and version range documented
//! in public CVE records—never flagging unrelated packages in the same category.

use crate::scanner::{DiscoveredMcpServer, SupplyChainSignal};
use std::fs;
use std::path::Path;

/// Parses a `major.minor.patch` (or `major.minor`) version string with optional leading `v`.
/// Ignores prerelease/build metadata suffixes after `-` or `+` for numeric tuple extraction.
pub fn parse_numeric_version(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    if trimmed.is_empty() {
        return None;
    }
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed).trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .unwrap_or(0);
    // Reject trailing non-numeric junk such as "1.2.3abc"
    if let Some(extra) = parts.next() {
        if !extra.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    Some((major, minor, patch))
}

/// Extracts an explicit version following a known package identifier from command/args strings.
/// Supports `@scope/pkg@1.2.3`, `pkg==1.2.3`, `pkg:v1.2.3`, and `pkg@1.2.3`.
fn extract_version_for_token(args_and_cmd: &[String], needle: &str) -> Option<(u64, u64, u64)> {
    let needle_lower = needle.to_ascii_lowercase();
    for part in args_and_cmd {
        let lower = part.to_ascii_lowercase();
        if let Some(idx) = lower.find(&needle_lower) {
            let after = &part[idx + needle.len()..];
            if let Some(rest) = after
                .strip_prefix("==")
                .or_else(|| after.strip_prefix('@'))
                .or_else(|| after.strip_prefix(':'))
            {
                let ver_token = rest
                    .split([' ', '\t', ',', ';', '"', '\''])
                    .next()
                    .unwrap_or(rest);
                if let Some(v) = parse_numeric_version(ver_token) {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Evaluates discovered MCP servers against exact, verified CVE version ranges.
pub fn scan_mcp_server_cves(servers: &[DiscoveredMcpServer]) -> Vec<SupplyChainSignal> {
    let mut signals = Vec::new();

    for srv in servers {
        let mut tokens: Vec<String> = Vec::with_capacity(srv.args.len() + 2);
        if let Some(ref cmd) = srv.command {
            tokens.push(cmd.clone());
        }
        tokens.extend(srv.args.iter().cloned());
        if let Some(ref url) = srv.url {
            tokens.push(url.clone());
        }
        let joined_lower = tokens.join(" ").to_ascii_lowercase();
        let file_path = Some(srv.source_file.display().to_string());

        // 1. GitHub MCP server — CVE-2026-48529: >= 0.22.0, < 1.1.2 (fixed in 1.1.2)
        if joined_lower.contains("github-mcp-server") {
            if let Some(ver) = extract_version_for_token(&tokens, "github-mcp-server") {
                if ((0, 22, 0)..(1, 1, 2)).contains(&ver) {
                    signals.push(SupplyChainSignal {
                        rule_id: "ARC-CVE-GHMCP-001".to_string(),
                        signal_name: "CVE-2026-48529 (GitHub MCP server HTTP lockdown auth/cache)"
                            .to_string(),
                        severity: "high".to_string(),
                        message: format!(
                            "MCP server '{}' uses github-mcp-server {}.{}.{} (affected range >=0.22.0, <1.1.2). Upgrade to >=1.1.2.",
                            srv.name, ver.0, ver.1, ver.2
                        ),
                        file_path: file_path.clone(),
                        line: None,
                    });
                }
            }
        }

        // 2. Official Anthropic Filesystem MCP — CVE-2025-53109 & CVE-2025-53110:
        //    < 0.6.4 (semver) or < 2025.7.1 (CalVer)
        if joined_lower.contains("@modelcontextprotocol/server-filesystem") {
            if let Some(ver) =
                extract_version_for_token(&tokens, "@modelcontextprotocol/server-filesystem")
            {
                let is_vuln_calver = ver.0 >= 2025 && ver < (2025, 7, 1);
                let is_vuln_semver = ver.0 < 2025 && ver < (0, 6, 4);
                if is_vuln_calver || is_vuln_semver {
                    signals.push(SupplyChainSignal {
                        rule_id: "ARC-CVE-FS-001".to_string(),
                        signal_name: "CVE-2025-53109 / CVE-2025-53110 (Filesystem MCP symlink/prefix bypass)".to_string(),
                        severity: "high".to_string(),
                        message: format!(
                            "MCP server '{}' uses @modelcontextprotocol/server-filesystem {}.{}.{} (fixed in 0.6.4 / 2025.7.01). Upgrade immediately.",
                            srv.name, ver.0, ver.1, ver.2
                        ),
                        file_path: file_path.clone(),
                        line: None,
                    });
                }
            }
        }

        // 3. @agent-infra/mcp-server-filesystem (archived UI-TARS Desktop) — CVE-2026-150238: <= 1.2.29
        //    Distinct package from @modelcontextprotocol/server-filesystem.
        if joined_lower.contains("@agent-infra/mcp-server-filesystem") {
            if let Some(ver) =
                extract_version_for_token(&tokens, "@agent-infra/mcp-server-filesystem")
            {
                if ver <= (1, 2, 29) {
                    signals.push(SupplyChainSignal {
                        rule_id: "ARC-CVE-FS-002".to_string(),
                        signal_name: "CVE-2026-150238 (@agent-infra/mcp-server-filesystem path traversal)".to_string(),
                        severity: "high".to_string(),
                        message: format!(
                            "MCP server '{}' uses archived @agent-infra/mcp-server-filesystem {}.{}.{} (<=1.2.29 affected). Migrate to a maintained, patched server.",
                            srv.name, ver.0, ver.1, ver.2
                        ),
                        file_path: file_path.clone(),
                        line: None,
                    });
                }
            }
        }

        // 4. Postgres MCP Pro — CVE-2026-85620: <= 0.3.0 (no fixed version listed in CVE record)
        if joined_lower.contains("postgres-mcp-pro") || joined_lower.contains("postgres_mcp_pro") {
            let ver = extract_version_for_token(&tokens, "postgres-mcp-pro")
                .or_else(|| extract_version_for_token(&tokens, "postgres_mcp_pro"));
            if let Some(v) = ver {
                if v <= (0, 3, 0) {
                    signals.push(SupplyChainSignal {
                        rule_id: "ARC-CVE-PG-001".to_string(),
                        signal_name: "CVE-2026-85620 (Postgres MCP Pro restricted-mode bypass)"
                            .to_string(),
                        severity: "critical".to_string(),
                        message: format!(
                            "MCP server '{}' uses Postgres MCP Pro {}.{}.{} (<=0.3.0 affected; no fixed version listed in CVE record). Enforce database-side least-privilege GRANTs and do not rely on MCP restricted mode.",
                            srv.name, v.0, v.1, v.2
                        ),
                        file_path,
                        line: None,
                    });
                }
            }
        }
    }

    signals
}

/// Scans `.github/workflows/*.{yml,yaml}` for Claude Code Action < 1.0.74 (CVE-2026-47751).
pub fn scan_claude_code_action_cve(root: &Path) -> Vec<SupplyChainSignal> {
    let workflows_dir = root.join(".github").join("workflows");
    let Ok(entries) = fs::read_dir(&workflows_dir) else {
        return Vec::new();
    };

    let mut signals = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase());
        if !matches!(ext.as_deref(), Some("yml") | Some("yaml")) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let Some(pos) = lower.find("anthropics/claude-code-action@") else {
                continue;
            };
            let rest = &trimmed[pos + "anthropics/claude-code-action@".len()..];
            let ref_tok = rest
                .split([' ', '\t', '#', '"', '\''])
                .next()
                .unwrap_or(rest);
            // Skip full commit SHAs (40 hex chars) — cannot infer version without lookup.
            if ref_tok.len() == 40 && ref_tok.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            if let Some(ver) = parse_numeric_version(ref_tok) {
                if ver < (1, 0, 74) {
                    signals.push(SupplyChainSignal {
                        rule_id: "ARC-CVE-CC-ACTION-001".to_string(),
                        signal_name: "CVE-2026-47751 (Claude Code Action untrusted PR MCP config)"
                            .to_string(),
                        severity: "high".to_string(),
                        message: format!(
                            "Workflow uses anthropics/claude-code-action@{} (<1.0.74 affected). Upgrade to >=1.0.74 or a pinned commit SHA.",
                            ref_tok
                        ),
                        file_path: Some(path.display().to_string()),
                        line: Some(idx + 1),
                    });
                }
            }
        }
    }

    signals
}

#[cfg(test)]
mod tests {
    use super::*;
    use arc_core::mcp_profile::Mcp3DCapabilityProfile;
    use std::path::PathBuf;

    fn make_server(name: &str, cmd: &str, args: Vec<&str>) -> DiscoveredMcpServer {
        DiscoveredMcpServer {
            name: name.to_string(),
            source_file: PathBuf::from(".mcp.json"),
            transport: "stdio".to_string(),
            command: Some(cmd.to_string()),
            url: None,
            args: args.into_iter().map(str::to_string).collect(),
            env_keys: Vec::new(),
            schema_hash: None,
            profile: Mcp3DCapabilityProfile::calculate(0, 0, 0, [0u8; 32]),
        }
    }

    #[test]
    fn parses_versions_safely() {
        assert_eq!(parse_numeric_version("v1.1.2"), Some((1, 1, 2)));
        assert_eq!(parse_numeric_version("2025.7.01"), Some((2025, 7, 1)));
        assert_eq!(parse_numeric_version("0.3.0-beta.1"), Some((0, 3, 0)));
        assert_eq!(parse_numeric_version("main"), None);
        assert_eq!(parse_numeric_version(""), None);
    }

    #[test]
    fn github_mcp_server_exact_range() {
        let vuln = make_server(
            "gh",
            "docker",
            vec!["run", "ghcr.io/github/github-mcp-server:v0.22.0"],
        );
        let fixed = make_server(
            "gh",
            "docker",
            vec!["run", "ghcr.io/github/github-mcp-server:v1.1.2"],
        );
        let older = make_server(
            "gh",
            "docker",
            vec!["run", "ghcr.io/github/github-mcp-server:v0.21.9"],
        );
        assert_eq!(scan_mcp_server_cves(&[vuln]).len(), 1);
        assert!(scan_mcp_server_cves(&[fixed]).is_empty());
        assert!(scan_mcp_server_cves(&[older]).is_empty());
    }

    #[test]
    fn filesystem_mcp_packages_stay_strictly_separate() {
        let official_vuln_semver = make_server(
            "fs",
            "npx",
            vec!["-y", "@modelcontextprotocol/server-filesystem@0.6.3"],
        );
        let official_fixed_semver = make_server(
            "fs",
            "npx",
            vec!["-y", "@modelcontextprotocol/server-filesystem@0.6.4"],
        );
        let official_vuln_calver = make_server(
            "fs",
            "npx",
            vec!["-y", "@modelcontextprotocol/server-filesystem@2025.6.30"],
        );
        let official_fixed_calver = make_server(
            "fs",
            "npx",
            vec!["-y", "@modelcontextprotocol/server-filesystem@2025.7.01"],
        );
        let agent_infra_vuln = make_server(
            "fs2",
            "npx",
            vec!["-y", "@agent-infra/mcp-server-filesystem@1.2.29"],
        );
        let agent_infra_newer = make_server(
            "fs2",
            "npx",
            vec!["-y", "@agent-infra/mcp-server-filesystem@1.2.30"],
        );

        let s1 = scan_mcp_server_cves(&[official_vuln_semver]);
        assert_eq!(s1.len(), 1);
        assert_eq!(s1[0].rule_id, "ARC-CVE-FS-001");
        assert!(scan_mcp_server_cves(&[official_fixed_semver]).is_empty());
        assert_eq!(scan_mcp_server_cves(&[official_vuln_calver]).len(), 1);
        assert!(scan_mcp_server_cves(&[official_fixed_calver]).is_empty());

        let s2 = scan_mcp_server_cves(&[agent_infra_vuln]);
        assert_eq!(s2.len(), 1);
        assert_eq!(s2[0].rule_id, "ARC-CVE-FS-002");
        assert!(scan_mcp_server_cves(&[agent_infra_newer]).is_empty());
    }

    #[test]
    fn postgres_mcp_pro_notes_no_fixed_version() {
        let vuln = make_server("pg", "uvx", vec!["postgres-mcp-pro==0.3.0"]);
        let unrelated = make_server("pg2", "uvx", vec!["other-postgres-mcp==0.3.0"]);

        let sigs = scan_mcp_server_cves(&[vuln]);
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].rule_id, "ARC-CVE-PG-001");
        assert!(sigs[0].message.contains("no fixed version listed"));
        assert!(scan_mcp_server_cves(&[unrelated]).is_empty());
    }

    #[test]
    fn claude_code_action_workflow_cve_boundary() {
        let tmp = std::env::temp_dir().join(format!("arc_cve_test_{}", uuid::Uuid::new_v4()));
        let wf = tmp.join(".github").join("workflows");
        fs::create_dir_all(&wf).unwrap();
        fs::write(
            wf.join("ci.yml"),
            "steps:\n  - uses: anthropics/claude-code-action@v1.0.73\n  - uses: anthropics/claude-code-action@v1.0.74\n  # anthropics/claude-code-action@v1.0.10\n",
        )
        .unwrap();

        let sigs = scan_claude_code_action_cve(&tmp);
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].rule_id, "ARC-CVE-CC-ACTION-001");
        assert_eq!(sigs[0].line, Some(2));
    }
}
