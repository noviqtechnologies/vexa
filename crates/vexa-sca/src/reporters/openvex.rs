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
use crate::types::{ReachabilityStatus, ReasonCode};
use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const OPENVEX_CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

/// Generates a standalone OpenVEX v0.2.0 JSON document from a `ScanResult`.
pub fn format_openvex_document(scan_result: &ScanResult, author: &str) -> String {
    let timestamp = Utc::now().to_rfc3339();
    let mut hasher = Sha256::new();
    hasher.update(author.as_bytes());
    hasher.update(timestamp.as_bytes());
    hasher.update(scan_result.vulnerabilities.len().to_le_bytes());
    let digest = hex::encode(hasher.finalize());
    let doc_id = format!("https://vexasec.io/vex/{}", &digest[..24]);

    let mut statements: Vec<Value> = Vec::with_capacity(scan_result.vulnerabilities.len());

    for v in &scan_result.vulnerabilities {
        let vuln_id = v.cve.as_deref().unwrap_or(&v.id);
        let purl = format!(
            "pkg:{}/{}@{}",
            v.ecosystem.to_ascii_lowercase(),
            v.package,
            v.version
        );

        let proven_unreachable = v.reachability.as_ref().is_some_and(|r| {
            r.status == ReachabilityStatus::Unreachable
                && r.reason_code == Some(ReasonCode::AnalysisCompleteNoUsage)
        });
        let proven_reachable = v
            .reachability
            .as_ref()
            .is_some_and(|r| r.status == ReachabilityStatus::Reachable);

        let ssvc = crate::scanner::ssvc::evaluate_ssvc(v);

        let mut stmt = json!({
            "vulnerability": {
                "name": vuln_id,
                "description": v.title,
                "aliases": v.aliases,
            },
            "products": [
                {
                    "@id": purl,
                }
            ],
            "timestamp": timestamp,
            "supplier": author,
        });

        if proven_unreachable {
            stmt["status"] = json!("not_affected");
            stmt["justification"] = json!("vulnerable_code_not_in_execute_path");
            stmt["impact_statement"] = json!(format!(
                "Vexa AST reachability positively proved no call path to vulnerable symbols in {}@{} (SSVC: {}).",
                v.package, v.version, ssvc.vector
            ));
        } else if proven_reachable {
            stmt["status"] = json!("affected");
            stmt["action_statement"] = json!(format!(
                "Upgrade {} to {} (SSVC: {}).",
                v.package,
                v.fixed_in
                    .first()
                    .map(String::as_str)
                    .unwrap_or("latest patched release"),
                ssvc.vector
            ));
        } else {
            stmt["status"] = json!("under_investigation");
            stmt["status_notes"] = json!(format!(
                "Reachability evidence is inconclusive; conservative triage retained (SSVC: {}).",
                ssvc.vector
            ));
        }

        statements.push(stmt);
    }

    let doc = json!({
        "@context": OPENVEX_CONTEXT,
        "@id": doc_id,
        "author": author,
        "role": "Vexa Automated SCA Reachability Engine",
        "timestamp": timestamp,
        "version": 1,
        "tooling": format!("vexa-sca/{}", env!("CARGO_PKG_VERSION")),
        "statements": statements,
    });

    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ReachabilityResult, SeverityInfo, SeverityLevel, VulnerabilityFinding};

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
}
