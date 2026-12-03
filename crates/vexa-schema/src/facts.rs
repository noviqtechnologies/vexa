#![forbid(unsafe_code)]

//! Canonical Zero-Code-Retention `.vexa.facts.json` wire contract (`POST /v1/facts/sync`)
//! shared across `vexa-sca`, `arc-cli`, and `vexa-cloud-api`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FactCoverage {
    #[serde(default)]
    pub files_analysed: usize,
    #[serde(default)]
    pub files_skipped: usize,
    #[serde(default)]
    pub limits_hit: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VexaFactsPayload {
    pub version: u32,
    pub timestamp: String,
    pub project_name: String,
    pub project_version: String,
    pub ecosystem: String,
    pub total_packages: usize,
    pub direct_dependencies: usize,
    pub transitive_dependencies: usize,
    #[serde(default)]
    pub packages: Vec<FactPackageItem>,
    pub reachable_vulnerabilities: usize,
    pub unreachable_vulnerabilities: usize,
    #[serde(default)]
    pub unknown_reachability_vulnerabilities: usize,
    pub total_vulnerabilities: usize,
    #[serde(default)]
    pub findings: Vec<FactFindingItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_private: Option<bool>,
    #[serde(default)]
    pub code_findings: Vec<FactCodeFindingItem>,
    #[serde(default)]
    pub components: Vec<FactComponentItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_default_branch: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<FactCoverage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<FactModelItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<FactMcpServerItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactModelItem {
    pub name: String,
    pub file_path: String,
    pub format: String,
    pub rule_id: String,
    pub severity: String,
    pub signal_name: String,
    /// Inferred open-weight license identifier (e.g. `Meta-Llama-Community`, `Apache-2.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_license: Option<String>,
    /// `permissive` | `restricted_commercial` | `non_commercial` | `unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_license_tier: Option<String>,
    /// `false` when the model reference is a mutable tag (`:latest`, `@main`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_pinned: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactMcpServerItem {
    pub name: String,
    pub source_file: String,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default)]
    pub unpinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
}

pub fn default_code_finding_category() -> String {
    "SAST".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactCodeFindingItem {
    pub rule_id: String,
    #[serde(default = "default_code_finding_category")]
    pub category: String,
    pub severity: String,
    pub title: String,
    #[serde(default)]
    pub cwe: Option<String>,
    pub file_path: String,
    pub line: usize,
    #[serde(default)]
    pub matched_sink: Option<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    /// OWASP LLM Top 10 (2025) mapping for AI/supply-chain rules (from `ai_taxonomy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_llm: Option<String>,
    /// OWASP Top 10 for Agentic Applications mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_agentic: Option<String>,
    /// MITRE ATLAS technique IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_atlas: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactComponentItem {
    pub id: String,
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub findings_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactPackageItem {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub is_direct: bool,
    #[serde(default)]
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// `deps.dev` deprecation flag (`None` = not assessed / offline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_deprecated: Option<bool>,
    /// SLSA / Sigstore provenance attestation present (`None` = not assessed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_slsa_provenance: Option<bool>,
    /// OpenSSF Scorecard overall score 0.0–10.0 (`None` = unavailable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scorecard_overall: Option<f64>,
    /// OpenSSF Scorecard `Maintained` check score 0–10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scorecard_maintained: Option<i32>,
    /// `healthy` | `caution` | `high_risk`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_risk: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactFindingItem {
    pub id: String,
    pub package_name: String,
    pub package_version: String,
    pub severity: String,
    pub reachability: String,
    pub title: String,
    #[serde(default)]
    pub is_kev: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub propagation_path: Vec<String>,
    /// Full CVSS vector (v2.0 / v3.x / v4.0); v4.0 vectors can exceed 150 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_vector: Option<String>,
    /// KEV provenance: `CISA-KEV`, `ENISA-EUVD`, `CUSTOM-KEV`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kev_sources: Vec<String>,
    /// `verified` (Exploit-DB / Metasploit / Nuclei / Packet Storm) or `unverified` (generic GitHub PoC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exploit_confidence: Option<String>,
    /// CISA SSVC v2.1 decision: `Act` | `Attend` | `Track*` | `Track`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssvc_decision: Option<String>,
    /// Canonical SSVC vector, e.g. `SSVCv2/E:A/A:Y/T:T/D:Act`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssvc_vector: Option<String>,
    /// Reachability reason code (e.g. `ANALYSIS_COMPLETE_NO_USAGE`); required by the cloud to emit OpenVEX `not_affected`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability_reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_cli_payload_without_optional_fields_deserializes_cleanly() {
        let legacy_json = serde_json::json!({
            "version": 2,
            "timestamp": "2026-01-01T00:00:00Z",
            "project_name": "demo",
            "project_version": "1.0.0",
            "ecosystem": "npm",
            "total_packages": 1,
            "direct_dependencies": 1,
            "transitive_dependencies": 0,
            "packages": [{
                "name": "lodash",
                "version": "4.17.20",
                "ecosystem": "npm",
                "is_direct": true
            }],
            "reachable_vulnerabilities": 0,
            "unreachable_vulnerabilities": 0,
            "total_vulnerabilities": 1,
            "findings": [{
                "id": "CVE-2021-23337",
                "package_name": "lodash",
                "package_version": "4.17.20",
                "severity": "HIGH",
                "reachability": "UNKNOWN",
                "title": "Command Injection"
            }]
        });

        let parsed: VexaFactsPayload =
            serde_json::from_value(legacy_json).expect("legacy payload must deserialize");
        assert_eq!(parsed.project_name, "demo");
        assert!(parsed.is_private.is_none());
        assert!(parsed.models.is_empty());
        assert!(parsed.mcp_servers.is_empty());
        assert!(!parsed.findings[0].is_kev);
    }
}
