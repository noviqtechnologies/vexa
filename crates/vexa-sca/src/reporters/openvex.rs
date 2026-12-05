#![forbid(unsafe_code)]

//! Standalone OpenVEX v0.2.0 Document Generator.
//!
//! Emits spec-compliant OpenVEX (`https://openvex.dev/ns/v0.2.0`) JSON statements
//! backed by Vexa's positive-proof AST reachability verdicts:
//! - `not_affected` + `vulnerable_code_not_in_execute_path` is emitted **ONLY** when
//!   `reachability.status == Unreachable` AND `reason_code == AnalysisCompleteNoUsage`.
//! - `affected` is emitted for confirmed `Reachable` findings.
//! - `under_investigation` is emitted conservatively for `Unknown` / inconclusive findings.

use crate::scanner::vuln_scanner::ScanResult;
use crate::types::ReachabilityStatus;
use chrono::Utc;
use vexa_schema::openvex::{
    build_openvex_document, OpenVexDocumentMeta, OpenVexStatementInput, NO_USAGE_REASON,
};

pub use vexa_schema::openvex::OPENVEX_CONTEXT;

/// Generates a standalone OpenVEX v0.2.0 JSON document from a `ScanResult`.
pub fn format_openvex_document(scan_result: &ScanResult, author: &str) -> String {
    let timestamp = Utc::now().to_rfc3339();
    let inputs: Vec<OpenVexStatementInput> = scan_result
        .vulnerabilities
        .iter()
        .map(|v| {
            let vuln_id = v.cve.as_deref().unwrap_or(&v.id).to_string();
            let ssvc = crate::scanner::ssvc::evaluate_ssvc(v);
            let (reachability, reachability_reason) = match v.reachability.as_ref() {
                Some(r) => {
                    let reach_str = match r.status {
                        ReachabilityStatus::Reachable => "REACHABLE",
                        ReachabilityStatus::Unreachable => "UNREACHABLE",
                        ReachabilityStatus::Unknown => "UNKNOWN",
                    };
                    let reason = r.reason_code.as_ref().map(|rc| {
                        if *rc == crate::types::ReasonCode::AnalysisCompleteNoUsage {
                            NO_USAGE_REASON.to_string()
                        } else {
                            format!("{rc:?}")
                        }
                    });
                    (reach_str.to_string(), reason)
                }
                None => ("UNKNOWN".to_string(), None),
            };
            OpenVexStatementInput {
                vuln_id,
                description: Some(v.title.clone()),
                aliases: v.aliases.clone(),
                ecosystem: Some(v.ecosystem.clone()),
                package_name: v.package.clone(),
                version: v.version.clone(),
                reachability,
                reachability_reason,
                fixed_in: v.fixed_in.first().cloned(),
                ssvc_vector: Some(ssvc.vector),
            }
        })
        .collect();

    let tooling = format!("vexa-sca/{}", env!("CARGO_PKG_VERSION"));
    let meta = OpenVexDocumentMeta {
        id_prefix: "https://vexasec.io/vex",
        id_seed: author,
        author,
        role: "Vexa Automated SCA Reachability Engine",
        tooling: &tooling,
        supplier: Some(author),
        timestamp_rfc3339: &timestamp,
    };

    let doc = build_openvex_document(&inputs, &meta);
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

/// Parsed OpenVEX v0.2.0 suppression rule (`status == "not_affected"` or `"fixed"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VexSuppressionRule {
    pub vulnerability_id: String,
    pub aliases: Vec<String>,
    pub product_ids: Vec<String>,
    pub status: String,
    pub justification: String,
}

impl VexSuppressionRule {
    /// Returns true if this OpenVEX statement matches the given finding.
    pub fn matches(&self, finding: &crate::types::VulnerabilityFinding) -> bool {
        let id_matches = |candidate: &str| -> bool {
            let norm = candidate.trim().to_ascii_uppercase();
            if norm.is_empty() {
                return false;
            }
            finding.id.eq_ignore_ascii_case(&norm)
                || finding
                    .cve
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(&norm))
                || finding
                    .aliases
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&norm))
        };

        let vuln_match =
            id_matches(&self.vulnerability_id) || self.aliases.iter().any(|a| id_matches(a));
        if !vuln_match {
            return false;
        }

        if self.product_ids.is_empty() {
            return true;
        }

        let pkg_lower = finding.package.to_ascii_lowercase();
        let pkg_ver = format!("{}@{}", pkg_lower, finding.version.to_ascii_lowercase());
        self.product_ids.iter().any(|pid| {
            let p = pid
                .to_ascii_lowercase()
                .replace("%40", "@")
                .replace("%3a", ":")
                .replace("%2f", "/");
            // Require exact version match when a version is present in the product ID; never match all versions.
            p == pkg_lower
                || p == pkg_ver
                || p.ends_with(&format!("/{}", pkg_ver))
                || p.ends_with(&format!(":{}", pkg_ver))
        })
    }
}

/// Ingests a standard OpenVEX v0.2.0 JSON document and extracts actionable `not_affected` / `fixed` statements.
pub fn load_openvex_suppressions(
    path: &std::path::Path,
) -> Result<Vec<VexSuppressionRule>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read OpenVEX file '{}': {}", path.display(), e))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid JSON in OpenVEX file '{}': {}", path.display(), e))?;

    let statements = val
        .get("statements")
        .and_then(|s| s.as_array())
        .ok_or_else(|| {
            format!(
                "OpenVEX file '{}' is missing top-level 'statements' array",
                path.display()
            )
        })?;

    let mut rules = Vec::new();
    for stmt in statements {
        let status = stmt
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if status != "not_affected" && status != "fixed" {
            continue;
        }

        let vuln_obj = stmt.get("vulnerability");
        let vuln_id = vuln_obj
            .and_then(|v| {
                v.get("name")
                    .or_else(|| v.get("@id"))
                    .and_then(|s| s.as_str())
            })
            .unwrap_or("")
            .trim()
            .to_string();
        if vuln_id.is_empty() {
            continue;
        }

        let aliases: Vec<String> = vuln_obj
            .and_then(|v| v.get("aliases"))
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let product_ids: Vec<String> = stmt
            .get("products")
            .and_then(|p| p.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|prod| {
                        prod.get("@id")
                            .or_else(|| prod.get("id"))
                            .and_then(|s| s.as_str())
                            .map(|s| s.trim().to_string())
                    })
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let justification = stmt
            .get("justification")
            .and_then(|s| s.as_str())
            .or_else(|| stmt.get("impact_statement").and_then(|s| s.as_str()))
            .or_else(|| stmt.get("status_notes").and_then(|s| s.as_str()))
            .unwrap_or("Suppressed via OpenVEX document")
            .to_string();

        rules.push(VexSuppressionRule {
            vulnerability_id: vuln_id,
            aliases,
            product_ids,
            status,
            justification,
        });
    }

    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        ReachabilityResult, ReasonCode, SeverityInfo, SeverityLevel, VulnerabilityFinding,
    };
    use serde_json::Value;

    #[test]
    fn openvex_ingestion_suppresses_matching_not_affected_statement() {
        let tmp = std::env::temp_dir().join("vexa-test-ingest-openvex.json");
        let doc = r#"{
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": { "name": "CVE-2026-1001" },
                    "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path"
                },
                {
                    "vulnerability": { "name": "CVE-2026-9999" },
                    "products": [{ "@id": "pkg:npm/axios@1.6.0" }],
                    "status": "affected"
                }
            ]
        }"#;
        std::fs::write(&tmp, doc).unwrap();
        let rules = load_openvex_suppressions(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].vulnerability_id, "CVE-2026-1001");

        let matching = VulnerabilityFinding {
            id: "GHSA-xxxx-yyyy-zzzz".to_string(),
            cve: Some("CVE-2026-1001".to_string()),
            package: "lodash".to_string(),
            version: "4.17.20".to_string(),
            ..Default::default()
        };
        assert!(rules[0].matches(&matching));
    }

    #[test]
    fn openvex_emits_not_affected_only_with_positive_proof() {
        let mut sr = ScanResult::default();
        sr.vulnerabilities.push(VulnerabilityFinding {
            id: "CVE-2026-1001".to_string(),
            cve: Some("CVE-2026-1001".to_string()),
            title: "Proven unreachable bug".to_string(),
            package: "lodash".to_string(),
            version: "4.17.20".to_string(),
            ecosystem: "npm".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: None,
            },
            reachability: Some(ReachabilityResult {
                status: ReachabilityStatus::Unreachable,
                is_direct_call: false,
                call_sites: vec![],
                target_functions: vec!["template".to_string()],
                reason_code: Some(ReasonCode::AnalysisCompleteNoUsage),
                analyzer_version: "1.10.0".to_string(),
            }),
            ..Default::default()
        });
        sr.vulnerabilities.push(VulnerabilityFinding {
            id: "CVE-2026-1002".to_string(),
            cve: Some("CVE-2026-1002".to_string()),
            title: "Inconclusive bug".to_string(),
            package: "axios".to_string(),
            version: "1.6.0".to_string(),
            ecosystem: "npm".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: None,
            },
            reachability: Some(ReachabilityResult {
                status: ReachabilityStatus::Unknown,
                is_direct_call: false,
                call_sites: vec![],
                target_functions: vec![],
                reason_code: Some(ReasonCode::DynamicConstruct),
                analyzer_version: "1.10.0".to_string(),
            }),
            ..Default::default()
        });

        let raw = format_openvex_document(&sr, "vexa-ci");
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["@context"], OPENVEX_CONTEXT);
        let stmts = parsed["statements"].as_array().unwrap();
        assert_eq!(stmts.len(), 2);
        assert_eq!(stmts[0]["status"], "not_affected");
        assert_eq!(
            stmts[0]["justification"],
            "vulnerable_code_not_in_execute_path"
        );
        assert_eq!(stmts[1]["status"], "under_investigation");
    }

    #[test]
    fn openvex_cli_emits_percent_encoded_scoped_npm_and_cargo_purls() {
        let mut sr = ScanResult::default();
        sr.vulnerabilities.push(VulnerabilityFinding {
            id: "CVE-2026-2001".to_string(),
            cve: Some("CVE-2026-2001".to_string()),
            title: "Scoped npm bug".to_string(),
            package: "@babel/core".to_string(),
            version: "7.24.0".to_string(),
            ecosystem: "yarn".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: None,
            },
            ..Default::default()
        });
        sr.vulnerabilities.push(VulnerabilityFinding {
            id: "CVE-2026-2002".to_string(),
            cve: Some("CVE-2026-2002".to_string()),
            title: "Cargo crate bug".to_string(),
            package: "serde".to_string(),
            version: "1.0.210".to_string(),
            ecosystem: "crates.io".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::Medium,
                score: 5.0,
                vector: None,
            },
            ..Default::default()
        });

        let raw = format_openvex_document(&sr, "vexa-ci");
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        let stmts = parsed["statements"].as_array().unwrap();
        assert_eq!(
            stmts[0]["products"][0]["@id"],
            "pkg:npm/%40babel/core@7.24.0"
        );
        assert_eq!(stmts[1]["products"][0]["@id"], "pkg:cargo/serde@1.0.210");
    }
}
