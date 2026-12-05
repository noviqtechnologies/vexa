#![forbid(unsafe_code)]

//! Unified OpenVEX v0.2.0 (`https://openvex.dev/ns/v0.2.0`) and Package URL (PURL) builder
//! shared across `vexa-sca` CLI and `vexa-cloud-api`.
//!
//! Positive-proof invariant (fail-closed):
//! - `not_affected` + `vulnerable_code_not_in_execute_path` is emitted **ONLY** when
//!   reachability is `UNREACHABLE` **and** `reachability_reason == ANALYSIS_COMPLETE_NO_USAGE`.
//! - `affected` is emitted for confirmed `REACHABLE` findings.
//! - Everything else degrades conservatively to `under_investigation`.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const OPENVEX_CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";
pub const NO_USAGE_REASON: &str = "ANALYSIS_COMPLETE_NO_USAGE";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VexStatus {
    NotAffected = 0,
    UnderInvestigation = 1,
    Affected = 2,
}

/// Percent-encodes a Package URL component while preserving `/` so scoped npm names
/// encode as `%40scope/name` per the PURL specification.
pub fn purl_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Normalizes ecosystem labels into canonical ECMA-427 PURL types (`crates.io` -> `cargo`, `go` -> `golang`, `yarn`/`pnpm`/`bun` -> `npm`).
pub fn normalize_purl_ecosystem(ecosystem: Option<&str>) -> String {
    match ecosystem
        .unwrap_or("generic")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "crates.io" | "cargo" => "cargo".to_string(),
        "pypi" | "python" | "pip" => "pypi".to_string(),
        "go" | "golang" => "golang".to_string(),
        "maven" | "java" | "gradle" => "maven".to_string(),
        "rubygems" | "ruby" | "gem" => "gem".to_string(),
        "nuget" => "nuget".to_string(),
        "packagist" | "composer" => "composer".to_string(),
        "pnpm" | "yarn" | "bun" | "npm" => "npm".to_string(),
        "" => "generic".to_string(),
        other => other.to_string(),
    }
}

/// Builds a spec-compliant ECMA-427 Package URL (`pkg:npm/%40scope/name@1.0.0`, `pkg:maven/group/artifact@1.0.0`, `pkg:golang/github.com/org/mod@v1.0.0`).
pub fn build_purl(ecosystem: Option<&str>, package_name: &str, version: &str) -> String {
    let eco = normalize_purl_ecosystem(ecosystem);
    let encoded_name = match eco.as_str() {
        "maven" => {
            if let Some((group, artifact)) = package_name.split_once(':') {
                format!("{}/{}", purl_encode(group), purl_encode(artifact))
            } else {
                purl_encode(package_name)
            }
        }
        "pypi" => {
            // PEP 503 normalization: lowercase and collapse runs of [-_.] to '-'
            let mut norm = String::with_capacity(package_name.len());
            let mut prev_sep = false;
            for ch in package_name.chars() {
                if ch == '-' || ch == '_' || ch == '.' {
                    if !prev_sep {
                        norm.push('-');
                        prev_sep = true;
                    }
                } else {
                    norm.push(ch.to_ascii_lowercase());
                    prev_sep = false;
                }
            }
            purl_encode(&norm)
        }
        _ => {
            // Preserve '/' path separators for scoped npm (@scope/pkg -> %40scope/pkg) and golang modules
            package_name
                .split('/')
                .map(purl_encode)
                .collect::<Vec<_>>()
                .join("/")
        }
    };
    format!(
        "pkg:{}/{}@{}",
        purl_encode(&eco),
        encoded_name,
        purl_encode(version)
    )
}

/// Evaluates the fail-closed OpenVEX status for a finding's reachability state and reason code.
pub fn classify_vex_status(reachability: &str, reachability_reason: Option<&str>) -> VexStatus {
    let reach = reachability.trim().to_ascii_uppercase();
    let has_positive_proof = reachability_reason == Some(NO_USAGE_REASON);
    if (reach == "UNREACHABLE" || reach == "NOT_REACHABLE") && has_positive_proof {
        VexStatus::NotAffected
    } else if reach == "REACHABLE" {
        VexStatus::Affected
    } else {
        VexStatus::UnderInvestigation
    }
}

/// Surface-agnostic statement input used by both `vexa-sca` CLI and `vexa-cloud-api`.
#[derive(Debug, Clone)]
pub struct OpenVexStatementInput {
    pub vuln_id: String,
    pub description: Option<String>,
    pub aliases: Vec<String>,
    pub ecosystem: Option<String>,
    pub package_name: String,
    pub version: String,
    pub reachability: String,
    pub reachability_reason: Option<String>,
    pub fixed_in: Option<String>,
    pub ssvc_vector: Option<String>,
}

/// Metadata header for generating a deterministic OpenVEX v0.2.0 JSON document.
#[derive(Debug, Clone)]
pub struct OpenVexDocumentMeta<'a> {
    pub id_prefix: &'a str,
    pub id_seed: &'a str,
    pub author: &'a str,
    pub role: &'a str,
    pub tooling: &'a str,
    pub supplier: Option<&'a str>,
    pub timestamp_rfc3339: &'a str,
}

/// Generates a deterministic, spec-compliant OpenVEX v0.2.0 JSON document.
/// When multiple inputs share `(vuln_id, purl)`, the most severe status wins:
/// `affected` > `under_investigation` > `not_affected`.
pub fn build_openvex_document(
    inputs: &[OpenVexStatementInput],
    meta: &OpenVexDocumentMeta<'_>,
) -> Value {
    let mut merged: BTreeMap<(String, String), (VexStatus, &OpenVexStatementInput)> =
        BTreeMap::new();

    for item in inputs {
        let purl = build_purl(item.ecosystem.as_deref(), &item.package_name, &item.version);
        let status = classify_vex_status(&item.reachability, item.reachability_reason.as_deref());
        let key = (item.vuln_id.clone(), purl);
        merged
            .entry(key)
            .and_modify(|(cur, rep)| {
                if status > *cur {
                    *cur = status;
                    *rep = item;
                }
            })
            .or_insert((status, item));
    }

    let mut statements: Vec<Value> = Vec::with_capacity(merged.len());
    for ((vuln_id, purl), (status, item)) in &merged {
        let ssvc = item.ssvc_vector.as_deref().unwrap_or("n/a");
        let mut vuln = json!({ "name": vuln_id });
        if let Some(desc) = item.description.as_deref().filter(|d| !d.is_empty()) {
            vuln["description"] = json!(desc);
        }
        if !item.aliases.is_empty() {
            vuln["aliases"] = json!(item.aliases);
        }

        let mut stmt = json!({
            "vulnerability": vuln,
            "products": [{ "@id": purl }],
            "timestamp": meta.timestamp_rfc3339,
        });
        if let Some(supplier) = meta.supplier {
            stmt["supplier"] = json!(supplier);
        }

        match status {
            VexStatus::NotAffected => {
                stmt["status"] = json!("not_affected");
                stmt["justification"] = json!("vulnerable_code_not_in_execute_path");
                stmt["impact_statement"] = json!(format!(
                    "Vexa AST reachability proved no call path to vulnerable symbols in {}@{} (SSVC: {ssvc}).",
                    item.package_name, item.version
                ));
            }
            VexStatus::Affected => {
                let fix = item
                    .fixed_in
                    .as_deref()
                    .filter(|f| !f.is_empty())
                    .map(|f| format!("Upgrade {} to {f}.", item.package_name))
                    .unwrap_or_else(|| {
                        format!(
                            "No fixed version published for {}; apply compensating controls.",
                            item.package_name
                        )
                    });
                stmt["status"] = json!("affected");
                stmt["action_statement"] = json!(format!("{fix} (SSVC: {ssvc})"));
            }
            VexStatus::UnderInvestigation => {
                stmt["status"] = json!("under_investigation");
                stmt["status_notes"] = json!(format!(
                    "Reachability evidence is inconclusive; conservative triage retained (SSVC: {ssvc})."
                ));
            }
        }
        statements.push(stmt);
    }

    let mut hasher = Sha256::new();
    hasher.update(meta.id_seed.as_bytes());
    hasher.update(meta.timestamp_rfc3339.as_bytes());
    hasher.update((statements.len() as u64).to_le_bytes());
    let digest = hex::encode(hasher.finalize());

    json!({
        "@context": OPENVEX_CONTEXT,
        "@id": format!("{}/{}", meta.id_prefix.trim_end_matches('/'), &digest[..24]),
        "author": meta.author,
        "role": meta.role,
        "timestamp": meta.timestamp_rfc3339,
        "version": 1,
        "tooling": meta.tooling,
        "statements": statements,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purl_encodes_scoped_npm_and_normalizes_ecosystems() {
        assert_eq!(
            build_purl(Some("npm"), "@babel/core", "7.24.0"),
            "pkg:npm/%40babel/core@7.24.0"
        );
        assert_eq!(
            build_purl(Some("yarn"), "@scope/pkg", "1.0.0"),
            "pkg:npm/%40scope/pkg@1.0.0"
        );
        assert_eq!(
            build_purl(Some("crates.io"), "serde", "1.0.210"),
            "pkg:cargo/serde@1.0.210"
        );
    }

    #[test]
    fn positive_proof_and_most_severe_status_invariant() {
        let inputs = vec![
            OpenVexStatementInput {
                vuln_id: "CVE-2026-1001".to_string(),
                description: Some("Proven unreachable".to_string()),
                aliases: vec![],
                ecosystem: Some("crates.io".to_string()),
                package_name: "serde".to_string(),
                version: "1.0.0".to_string(),
                reachability: "UNREACHABLE".to_string(),
                reachability_reason: Some(NO_USAGE_REASON.to_string()),
                fixed_in: None,
                ssvc_vector: Some("SSVCv2/E:N/A:N/T:P/D:Track".to_string()),
            },
            OpenVexStatementInput {
                vuln_id: "CVE-2026-1002".to_string(),
                description: Some("Missing reason code".to_string()),
                aliases: vec![],
                ecosystem: Some("npm".to_string()),
                package_name: "@scope/pkg".to_string(),
                version: "2.0.0".to_string(),
                reachability: "UNREACHABLE".to_string(),
                reachability_reason: None,
                fixed_in: None,
                ssvc_vector: None,
            },
        ];
        let meta = OpenVexDocumentMeta {
            id_prefix: "https://vexasec.io/vex",
            id_seed: "acme:*",
            author: "vexa",
            role: "Automated reachability analysis",
            tooling: "vexa-test/1.0",
            supplier: None,
            timestamp_rfc3339: "2026-12-03T00:00:00Z",
        };
        let doc = build_openvex_document(&inputs, &meta);
        assert_eq!(doc["@context"], OPENVEX_CONTEXT);
        assert_eq!(doc["statements"][0]["status"], "not_affected");
        assert_eq!(
            doc["statements"][0]["products"][0]["@id"],
            "pkg:cargo/serde@1.0.0"
        );
        assert_eq!(doc["statements"][1]["status"], "under_investigation");
        assert_eq!(
            doc["statements"][1]["products"][0]["@id"],
            "pkg:npm/%40scope/pkg@2.0.0"
        );
    }
}
