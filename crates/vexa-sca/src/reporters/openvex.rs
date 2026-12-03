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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        ReachabilityResult, ReasonCode, SeverityInfo, SeverityLevel, VulnerabilityFinding,
    };
    use serde_json::Value;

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
