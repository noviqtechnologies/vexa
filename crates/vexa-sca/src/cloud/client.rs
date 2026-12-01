#![forbid(unsafe_code)]

use crate::cloud::auth::AuthManager;
use crate::core::dep_graph::DepGraph;
use crate::scanner::vuln_scanner::ScanResult;
use crate::types::ReachabilityStatus;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FactCoverage {
    #[serde(default)]
    pub files_analysed: usize,
    #[serde(default)]
    pub files_skipped: usize,
    #[serde(default)]
    pub limits_hit: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VexaFactsPayload {
    pub version: u32,
    pub timestamp: String,
    pub project_name: String,
    pub project_version: String,
    pub ecosystem: String,
    pub total_packages: usize,
    pub direct_dependencies: usize,
    pub transitive_dependencies: usize,
    pub packages: Vec<FactPackageItem>,
    pub reachable_vulnerabilities: usize,
    pub unreachable_vulnerabilities: usize,
    #[serde(default)]
    pub unknown_reachability_vulnerabilities: usize,
    pub total_vulnerabilities: usize,
    pub findings: Vec<FactFindingItem>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactMcpServerItem {
    pub name: String,
    pub source_file: String,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub unpinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactCodeFindingItem {
    pub rule_id: String,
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
    /// OWASP LLM Top 10 (2025) mapping for AI/supply-chain rules (from `vexa_core::ai_taxonomy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_llm: Option<String>,
    /// OWASP Top 10 for Agentic Applications mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_agentic: Option<String>,
    /// MITRE ATLAS technique IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_atlas: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactComponentItem {
    pub id: String,
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub findings_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactPackageItem {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub is_direct: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactFindingItem {
    pub id: String,
    pub package_name: String,
    pub package_version: String,
    pub severity: String,
    pub reachability: String,
    pub title: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResult {
    pub scan_id: String,
    pub org_slug: String,
    pub project_slug: String,
    pub dashboard_url: String,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitContext {
    pub branch: Option<String>,
    pub commit_sha: Option<String>,
    pub is_default_branch: Option<bool>,
    pub pr_number: Option<u64>,
    pub repo_url: Option<String>,
}

pub struct CloudClient;

impl CloudClient {
    /// Resolves OWASP LLM (2025), OWASP Agentic, and MITRE ATLAS tags for a rule from the shared
    /// `vexa_core::ai_taxonomy` (single source of truth; never hardcoded per-surface).
    fn taxonomy_for_rule(rule_id: &str) -> (Option<String>, Option<String>, Vec<String>) {
        match vexa_core::ai_taxonomy::map_rule_id(rule_id) {
            Some(t) => (
                t.owasp_llm.map(str::to_string),
                t.owasp_agentic.map(str::to_string),
                t.mitre_atlas.iter().map(|s| s.to_string()).collect(),
            ),
            None => (None, None, Vec::new()),
        }
    }

    /// Extract zero-code facts payload from a ScanResult and DepGraph (.vexa.facts.json specification)
    pub fn extract_facts(dep_graph: &DepGraph, result: &ScanResult) -> VexaFactsPayload {
        let pkgs = dep_graph.get_all_pkgs();
        let total_pkgs = pkgs.len();

        let root_deps = dep_graph
            .nodes
            .get(&dep_graph.root_node_id)
            .map(|n| n.deps.as_slice())
            .unwrap_or(&[]);

        let mut direct_count = 0;
        let mut fact_pkgs = Vec::new();

        // Index `deps.dev` / OpenSSF Scorecard reports so package health is only reported when truly assessed.
        let health_index: std::collections::HashMap<
            (String, String, String),
            &crate::supply_chain::package_health::PackageHealthReport,
        > = result
            .package_health
            .iter()
            .map(|h| {
                (
                    (
                        h.ecosystem.to_ascii_lowercase(),
                        h.package.clone(),
                        h.version.clone(),
                    ),
                    h,
                )
            })
            .collect();

        for pkg in &pkgs {
            let is_root = pkg.name == dep_graph.root_pkg.name;
            if is_root {
                continue;
            }
            // Check if direct dependency of root
            let is_direct = root_deps.iter().any(|d| {
                if let Some(n) = dep_graph.nodes.get(d) {
                    n.pkg_id == pkg.id
                } else {
                    false
                }
            });

            if is_direct {
                direct_count += 1;
            }

            let is_dev_only = dep_graph
                .nodes
                .values()
                .filter(|n| n.pkg_id == pkg.id)
                .all(|n| n.info.scope == "dev")
                && dep_graph
                    .nodes
                    .values()
                    .any(|n| n.pkg_id == pkg.id && n.info.scope == "dev");
            let scope = if is_dev_only {
                "dev".to_string()
            } else {
                "prod".to_string()
            };

            let health = health_index.get(&(
                pkg.ecosystem.to_ascii_lowercase(),
                pkg.name.clone(),
                pkg.version.clone(),
            ));
            fact_pkgs.push(FactPackageItem {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                ecosystem: pkg.ecosystem.clone(),
                is_direct,
                scope,
                license: None,
                is_deprecated: health.map(|h| h.is_deprecated),
                has_slsa_provenance: health.map(|h| h.has_slsa_provenance),
                scorecard_overall: health.and_then(|h| h.scorecard_overall),
                scorecard_maintained: health.and_then(|h| h.scorecard_maintained),
                health_risk: health.map(|h| {
                    match h.risk {
                        crate::supply_chain::package_health::PackageHealthRisk::Healthy => {
                            "healthy"
                        }
                        crate::supply_chain::package_health::PackageHealthRisk::Caution => {
                            "caution"
                        }
                        crate::supply_chain::package_health::PackageHealthRisk::HighRisk => {
                            "high_risk"
                        }
                    }
                    .to_string()
                }),
            });
        }

        let transitive_count = total_pkgs.saturating_sub(direct_count);

        let mut reachable_count = 0;
        let mut unreachable_count = 0;
        let mut fact_findings = Vec::new();

        for f in &result.vulnerabilities {
            let (reach_status, reach_str) = match &f.reachability {
                Some(r) => (r.status, r.status.as_str().to_string()),
                None => (ReachabilityStatus::Unknown, "UNKNOWN".to_string()),
            };

            if reach_status == ReachabilityStatus::Reachable {
                reachable_count += 1;
            } else if reach_status == ReachabilityStatus::Unreachable {
                unreachable_count += 1;
            }

            let fixed_in = if f.fixed_in.is_empty() {
                None
            } else if let Some(cur) = crate::core::semver_utils::clean_or_coerce_version(&f.version)
            {
                let mut valid_upgrades: Vec<String> = f
                    .fixed_in
                    .iter()
                    .filter(|fix| {
                        crate::core::semver_utils::clean_or_coerce_version(fix)
                            .map(|v| v > cur)
                            .unwrap_or(false)
                    })
                    .cloned()
                    .collect();
                valid_upgrades.sort_by(|a, b| {
                    let va = crate::core::semver_utils::clean_or_coerce_version(a);
                    let vb = crate::core::semver_utils::clean_or_coerce_version(b);
                    match (va, vb) {
                        (Some(x), Some(y)) => x.cmp(&y),
                        _ => a.cmp(b),
                    }
                });
                let same_major = valid_upgrades.iter().find(|fix| {
                    crate::core::semver_utils::clean_or_coerce_version(fix)
                        .map(|v| v.major == cur.major)
                        .unwrap_or(false)
                });
                same_major
                    .cloned()
                    .or_else(|| valid_upgrades.first().cloned())
                    .or_else(|| f.fixed_in.last().cloned())
            } else {
                f.fixed_in.last().cloned()
            };

            let epss = f.epss.as_ref().and_then(|e| {
                if e.source != crate::types::EpssSource::Unavailable {
                    Some(e.score)
                } else {
                    None
                }
            });

            let call_site = f.reachability.as_ref().and_then(|r| {
                r.call_sites
                    .first()
                    .map(|cs| format!("{}:{} ({})", cs.file, cs.line, cs.matched_function))
            });

            let cwe = f
                .cwe_ids
                .first()
                .cloned()
                .or_else(|| f.cwes.first().cloned());

            let cvss_score = if f.severity.score > 0.0 {
                Some(f.severity.score)
            } else {
                None
            };

            let scope = Some(if f.is_transitive {
                "transitive".to_string()
            } else {
                "direct".to_string()
            });

            let propagation_path = f.paths.first().cloned().unwrap_or_default();

            let cvss_vector = f
                .cvss_vector
                .clone()
                .or_else(|| f.severity.vector.clone())
                .filter(|v| !v.trim().is_empty());

            let exploit_refs =
                crate::scanner::exploit_intel::ExploitClassifier::classify_references(&f.poc_urls);
            let exploit_confidence = if exploit_refs
                .iter()
                .any(|e| e.confidence == crate::scanner::exploit_intel::ExploitConfidence::Verified)
            {
                Some("verified".to_string())
            } else if !exploit_refs.is_empty() {
                Some("unverified".to_string())
            } else {
                None
            };

            let ssvc = crate::scanner::ssvc::evaluate_ssvc(f);
            let reachability_reason = f
                .reachability
                .as_ref()
                .and_then(|r| r.reason_code)
                .map(|rc| rc.as_str().to_string());

            fact_findings.push(FactFindingItem {
                id: f.id.clone(),
                package_name: f.package.clone(),
                package_version: f.version.clone(),
                severity: f.severity.level.as_str().to_string(),
                reachability: reach_str,
                title: f.title.clone(),
                is_kev: f.is_kev,
                fixed_in,
                epss,
                call_site,
                cwe,
                cvss_score,
                scope,
                propagation_path,
                cvss_vector,
                kev_sources: f.kev_sources.clone(),
                exploit_confidence,
                ssvc_decision: Some(ssvc.decision.as_str().to_string()),
                ssvc_vector: Some(ssvc.vector),
                reachability_reason,
            });
        }

        let mut code_findings = Vec::new();
        let mut sast_count = 0usize;
        let mut secret_count = 0usize;
        let mut sc_count = 0usize;

        for cf in &result.code_findings {
            if cf.category == "SECRET" {
                secret_count += 1;
            } else if cf.category == "SUPPLY_CHAIN" {
                sc_count += 1;
            } else {
                sast_count += 1;
            }
            let (owasp_llm, owasp_agentic, mitre_atlas) = Self::taxonomy_for_rule(&cf.rule_id);
            code_findings.push(FactCodeFindingItem {
                rule_id: cf.rule_id.clone(),
                category: cf.category.clone(),
                severity: cf.severity.clone(),
                title: cf.title.clone(),
                cwe: cf.cwe.clone(),
                file_path: crate::scanner::sast::normalize_workspace_relative_path(
                    Path::new(""),
                    Path::new(&cf.file_path),
                ),
                line: cf.line,
                matched_sink: cf
                    .matched_sink
                    .as_deref()
                    .map(crate::scanner::sast::sanitize_sink_signature),
                remediation: cf.remediation.clone(),
                owasp_llm,
                owasp_agentic,
                mitre_atlas,
            });
        }

        for sc in &result.supply_chain_findings {
            let sc_rel_path = sc
                .file_path
                .as_deref()
                .map(|p| {
                    crate::scanner::sast::normalize_workspace_relative_path(
                        Path::new(""),
                        Path::new(p),
                    )
                })
                .unwrap_or_else(|| "package.json".to_string());
            let sc_line = sc.line.unwrap_or(1);

            // Avoid sending duplicate findings if code_findings already contains a finding on this file and line
            if code_findings
                .iter()
                .any(|cf| cf.file_path == sc_rel_path && cf.line == sc_line)
            {
                continue;
            }

            sc_count += 1;
            let cwe = match sc.rule_id.as_str() {
                "SC-014" | "SC-015" => Some("CWE-829".to_string()),
                "SC-016" => Some("CWE-1036".to_string()),
                "SC-017" => Some("CWE-506".to_string()),
                "SC-018" => Some("CWE-502".to_string()),
                "SC-019" => Some("CWE-829".to_string()),
                "SC-020" => Some("CWE-1104".to_string()),
                "SC-007" => Some("CWE-200".to_string()),
                "SC-003" => Some("CWE-94".to_string()),
                "SC-004" => Some("CWE-78".to_string()),
                "SC-008" => Some("CWE-1036".to_string()),
                "SC-013" => Some("CWE-78".to_string()),
                _ => None,
            };

            let remediation = match sc.rule_id.as_str() {
                "SC-014" => Some(
                    "Pin GitHub Action to an immutable 40-character commit SHA (e.g. uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1) to prevent supply chain tampering."
                        .to_string(),
                ),
                "SC-015" => Some(
                    "Pin MCP server packages to an explicit version (e.g. npx -y @pkg/server@1.2.3), use HTTPS for remote MCP endpoints, and scope filesystem paths to the project directory."
                        .to_string(),
                ),
                "SC-016" => Some(
                    "Remove invisible Unicode characters and prompt-injection / credential-exfiltration directives from AI coding agent instruction files."
                        .to_string(),
                ),
                "SC-007" => Some(
                    "Avoid direct access to host filesystem credentials or sensitive configuration files (/etc/passwd, .ssh, .aws)."
                        .to_string(),
                ),
                "SC-018" => Some(
                    "Migrate pickle-based model checkpoints (.pkl/.pt/.ckpt/.joblib) to SafeTensors or enforce torch.load(..., weights_only=True)."
                        .to_string(),
                ),
                "SC-019" => Some(
                    "Pin Hugging Face models to an immutable commit-SHA revision=, remove trust_remote_code=True, and pin notebook pip installs with ==."
                        .to_string(),
                ),
                _ => Some(format!("Review supply chain signal '{}'", sc.signal_name)),
            };

            let (owasp_llm, owasp_agentic, mitre_atlas) = Self::taxonomy_for_rule(&sc.rule_id);
            code_findings.push(FactCodeFindingItem {
                rule_id: sc.rule_id.clone(),
                category: "SUPPLY_CHAIN".to_string(),
                severity: sc.severity.as_str().to_string(),
                title: sc.message.clone(),
                cwe,
                file_path: sc_rel_path,
                line: sc_line,
                matched_sink: sc
                    .snippet
                    .as_deref()
                    .map(crate::scanner::sast::sanitize_sink_signature),
                remediation,
                owasp_llm,
                owasp_agentic,
                mitre_atlas,
            });
        }

        let mut components = vec![FactComponentItem {
            id: "vexa-sca-engine".to_string(),
            name: "Vexa Dependency & Reachability Engine".to_string(),
            status: "COMPLETED".to_string(),
            findings_count: fact_findings.len(),
        }];
        if sast_count > 0 {
            components.push(FactComponentItem {
                id: "vexa-sast-engine".to_string(),
                name: "Vexa Multi-Language SAST Engine".to_string(),
                status: "COMPLETED".to_string(),
                findings_count: sast_count,
            });
        }
        if secret_count > 0 {
            components.push(FactComponentItem {
                id: "vexa-secrets-engine".to_string(),
                name: "Vexa Zero-Leak Secret Scanner".to_string(),
                status: "COMPLETED".to_string(),
                findings_count: secret_count,
            });
        }
        if sc_count > 0 {
            components.push(FactComponentItem {
                id: "vexa-supply-chain-engine".to_string(),
                name: "Vexa Supply Chain Heuristics Engine".to_string(),
                status: "COMPLETED".to_string(),
                findings_count: sc_count,
            });
        }

        let project_name = Self::resolve_project_name(dep_graph);
        let unknown_reach_count = result
            .vulnerabilities
            .len()
            .saturating_sub(reachable_count + unreachable_count);
        let git_ctx = Self::detect_git_context(Path::new("."));

        let mut models = Vec::new();
        let mut seen_models = std::collections::HashSet::new();
        for sc in &result.supply_chain_findings {
            if sc.rule_id == "SC-018" || sc.rule_id == "SC-019" {
                if let Some(ref fp) = sc.file_path {
                    if seen_models.insert(fp.clone()) {
                        let name = fp.rsplit('/').next().unwrap_or(fp.as_str()).to_string();
                        let format = fp
                            .rsplit('.')
                            .next()
                            .unwrap_or("unknown")
                            .to_ascii_lowercase();
                        let policy = vexa_core::model_policy::assess_model_asset(&name);
                        let tier = match policy.license_tier {
                            vexa_core::model_policy::ModelLicenseTier::Permissive => "permissive",
                            vexa_core::model_policy::ModelLicenseTier::RestrictedCommercial => {
                                "restricted_commercial"
                            }
                            vexa_core::model_policy::ModelLicenseTier::NonCommercial => {
                                "non_commercial"
                            }
                            vexa_core::model_policy::ModelLicenseTier::Unknown => "unknown",
                        };
                        models.push(FactModelItem {
                            name,
                            file_path: fp.clone(),
                            format,
                            rule_id: sc.rule_id.clone(),
                            severity: sc.severity.as_str().to_string(),
                            signal_name: sc.signal_name.clone(),
                            model_license: Some(policy.license_id.to_string()),
                            model_license_tier: Some(tier.to_string()),
                            provenance_pinned: Some(policy.provenance_pinned),
                        });
                    }
                }
            }
        }

        let mcp_servers: Vec<FactMcpServerItem> =
            vexa_core::ai_bom::discover_mcp_configs(Path::new("."))
                .into_iter()
                .map(|m| {
                    let matching_sc = result.supply_chain_findings.iter().find(|sc| {
                        sc.rule_id == "SC-015"
                            && sc.file_path.as_deref() == Some(m.source_file.as_str())
                    });
                    FactMcpServerItem {
                        name: m.name,
                        source_file: m.source_file,
                        transport: m.transport,
                        command: m.command,
                        unpinned: matching_sc.is_some(),
                        rule_id: matching_sc.map(|s| s.rule_id.clone()),
                        severity: matching_sc.map(|s| s.severity.as_str().to_string()),
                    }
                })
                .collect();

        VexaFactsPayload {
            version: 2,
            timestamp: chrono::Utc::now().to_rfc3339(),
            project_name,
            project_version: dep_graph.root_pkg.version.clone(),
            ecosystem: dep_graph.pkg_manager.name.clone(),
            total_packages: total_pkgs,
            direct_dependencies: direct_count,
            transitive_dependencies: transitive_count,
            packages: fact_pkgs,
            reachable_vulnerabilities: reachable_count,
            unreachable_vulnerabilities: unreachable_count,
            unknown_reachability_vulnerabilities: unknown_reach_count,
            total_vulnerabilities: result.vulnerabilities.len(),
            findings: fact_findings,
            code_findings,
            components,
            branch: git_ctx.branch,
            commit_sha: git_ctx.commit_sha,
            is_default_branch: git_ctx.is_default_branch,
            pr_number: git_ctx.pr_number,
            repo_url: git_ctx.repo_url,
            coverage: None,
            models,
            mcp_servers,
        }
    }

    /// Cross-OS (Windows/macOS/Linux) git & CI context detector without spawning external processes.
    pub fn detect_git_context(workspace_root: &Path) -> GitContext {
        let gh_head_ref = std::env::var("GITHUB_HEAD_REF")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let gh_ref_name = std::env::var("GITHUB_REF_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let gh_base_ref = std::env::var("GITHUB_BASE_REF")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let ci_branch = std::env::var("CI_COMMIT_REF_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty());

        let pr_number = std::env::var("GITHUB_REF")
            .ok()
            .and_then(|r| {
                r.strip_prefix("refs/pull/")
                    .and_then(|rest| rest.split('/').next())
                    .and_then(|num| num.parse::<u64>().ok())
            })
            .or_else(|| {
                std::env::var("CI_MERGE_REQUEST_IID")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
            });

        let branch = gh_head_ref
            .clone()
            .or(gh_ref_name)
            .or(ci_branch)
            .or_else(|| Self::read_dot_git_branch(workspace_root));

        let commit_sha = std::env::var("GITHUB_SHA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("CI_COMMIT_SHA")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| Self::read_dot_git_sha(workspace_root));

        let is_default_branch =
            if pr_number.is_some() || gh_head_ref.is_some() || gh_base_ref.is_some() {
                Some(false)
            } else {
                branch.as_deref().map(|b| b == "main" || b == "master")
            };

        let repo_url = match (
            std::env::var("GITHUB_SERVER_URL").ok(),
            std::env::var("GITHUB_REPOSITORY").ok(),
        ) {
            (Some(srv), Some(repo)) if !srv.trim().is_empty() && !repo.trim().is_empty() => {
                Some(format!("{}/{}", srv.trim_end_matches('/'), repo.trim()))
            }
            _ => None,
        };

        GitContext {
            branch,
            commit_sha,
            is_default_branch,
            pr_number,
            repo_url,
        }
    }

    fn read_dot_git_branch(root: &Path) -> Option<String> {
        let head = std::fs::read_to_string(root.join(".git").join("HEAD")).ok()?;
        let trimmed = head.trim();
        trimmed
            .strip_prefix("ref: refs/heads/")
            .map(|b| b.to_string())
    }

    fn read_dot_git_sha(root: &Path) -> Option<String> {
        let git_dir = root.join(".git");
        let head = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
        let trimmed = head.trim();
        if let Some(rel_ref) = trimmed.strip_prefix("ref: ") {
            let mut ref_path = git_dir;
            for seg in rel_ref.split('/') {
                ref_path = ref_path.join(seg);
            }
            std::fs::read_to_string(ref_path)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else if trimmed.len() >= 7 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            Some(trimmed.to_string())
        } else {
            None
        }
    }

    /// Resolve effective project name, prioritizing VEXA_PROJECT, then GITHUB_REPOSITORY
    /// when the root package is generic or an upstream Go/Git module path (e.g. forks).
    pub fn resolve_project_name(dep_graph: &DepGraph) -> String {
        Self::resolve_project_name_from_env(
            dep_graph,
            std::env::var("VEXA_PROJECT").ok().as_deref(),
            std::env::var("GITHUB_REPOSITORY").ok().as_deref(),
        )
    }

    /// Pure resolver for project name given dependency graph and optional environment overrides
    pub fn resolve_project_name_from_env(
        dep_graph: &DepGraph,
        env_project: Option<&str>,
        env_github_repo: Option<&str>,
    ) -> String {
        if let Some(proj) = env_project.map(|s| s.trim()) {
            if !proj.is_empty() {
                return proj.to_string();
            }
        }

        let pkg_name = dep_graph.root_pkg.name.trim();

        // In GitHub Actions, prefer GITHUB_REPOSITORY if root_pkg is generic or an upstream Go/Git path
        if let Some(gh_repo) = env_github_repo.map(|s| s.trim()) {
            if !gh_repo.is_empty()
                && (pkg_name.is_empty()
                    || pkg_name == "root"
                    || pkg_name == "workspace"
                    || pkg_name == "project"
                    || pkg_name.starts_with("github.com/")
                    || pkg_name.starts_with("gitlab.com/")
                    || pkg_name.starts_with("bitbucket.org/")
                    || pkg_name.starts_with("gopkg.in/"))
            {
                return gh_repo.to_string();
            }
        }

        if !pkg_name.is_empty() {
            pkg_name.to_string()
        } else {
            "workspace".to_string()
        }
    }

    /// Save `.vexa.facts.json` file in project directory (zero code retention schema)
    pub fn save_facts_file(
        project_dir: &Path,
        payload: &VexaFactsPayload,
    ) -> Result<std::path::PathBuf, String> {
        let facts_path = project_dir.join(".vexa.facts.json");
        let json = serde_json::to_string_pretty(payload)
            .map_err(|e| format!("Failed to serialize .vexa.facts.json: {}", e))?;
        std::fs::write(&facts_path, json)
            .map_err(|e| format!("Failed to write .vexa.facts.json: {}", e))?;
        Ok(facts_path)
    }

    /// Upload `.vexa.facts.json` to Vexa SCA Cloud API
    pub async fn upload_facts(
        payload: &VexaFactsPayload,
        api_base_url: Option<&str>,
    ) -> Result<SyncResult, String> {
        let token = AuthManager::get_token().ok_or_else(|| {
            "Authentication required to upload scan facts. Run 'vexa-sca auth login' first or set VEXA_TOKEN.".to_string()
        })?;

        let base_url = crate::cloud::auth::AuthManager::resolve_api_base_url(api_base_url);
        let sync_url = format!("{}/facts/sync", base_url);

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("Failed to initialize HTTPS client for cloud upload: {}", e))?;

        let org_slug = std::env::var("VEXA_ORG")
            .or_else(|_| std::env::var("VEXA_ORG_SLUG"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| AuthManager::load_stored_credentials().and_then(|c| c.org_slug));

        let mut req = client
            .post(&sync_url)
            .header("Authorization", format!("Bearer {}", token));

        if let Some(ref org) = org_slug {
            req = req.header("X-Vexa-Org", org);
        }

        // Log the resolved endpoint (stderr) so a wrong-environment upload is obvious.
        eprintln!("Uploading scan facts to {}", base_url);

        let resp =
            req.json(payload).send().await.map_err(|e| {
                format!("Failed to connect to Vexa SCA Cloud ({}): {}", sync_url, e)
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            let hint = if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                format!(
                    " Hint: token was rejected by {}. If this key was issued for a different \
                     environment (dev/staging/prod), set VEXA_API_URL or the action's `api-url` \
                     input accordingly.",
                    base_url
                )
            } else {
                String::new()
            };
            return Err(format!(
                "Cloud upload failed with status {}: {}{}",
                status, body, hint
            ));
        }

        let sync_result: SyncResult = resp
            .json()
            .await
            .map_err(|e| format!("Failed to parse sync response: {}", e))?;

        Ok(sync_result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vexa_facts_payload_backward_compat_and_branch_fields() {
        // Legacy v2 payload without branch/commit/coverage fields must deserialize cleanly
        let legacy_json = r#"{
            "version": 2,
            "timestamp": "2026-01-01T00:00:00Z",
            "project_name": "acme/api",
            "project_version": "1.0.0",
            "ecosystem": "npm",
            "total_packages": 10,
            "direct_dependencies": 2,
            "transitive_dependencies": 8,
            "packages": [],
            "reachable_vulnerabilities": 1,
            "unreachable_vulnerabilities": 2,
            "total_vulnerabilities": 5,
            "findings": []
        }"#;
        let parsed: VexaFactsPayload = serde_json::from_str(legacy_json).expect("legacy v2 parse");
        assert_eq!(parsed.unknown_reachability_vulnerabilities, 0);
        assert!(parsed.branch.is_none());
        assert!(parsed.commit_sha.is_none());
        assert!(parsed.coverage.is_none());

        // Cross-OS .git/HEAD detection in temp directory
        let tmp = std::env::temp_dir().join(format!("vexa_git_ctx_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join(".git").join("refs").join("heads")).unwrap();
        std::fs::write(tmp.join(".git").join("HEAD"), "ref: refs/heads/feat/ast\n").unwrap();
        std::fs::write(
            tmp.join(".git")
                .join("refs")
                .join("heads")
                .join("feat")
                .join("ast"),
            "",
        )
        .ok();
        std::fs::create_dir_all(tmp.join(".git").join("refs").join("heads").join("feat")).unwrap();
        std::fs::write(
            tmp.join(".git")
                .join("refs")
                .join("heads")
                .join("feat")
                .join("ast"),
            "0123456789abcdef0123456789abcdef01234567\n",
        )
        .unwrap();

        assert_eq!(
            CloudClient::read_dot_git_branch(&tmp).as_deref(),
            Some("feat/ast")
        );
        assert_eq!(
            CloudClient::read_dot_git_sha(&tmp).as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn extract_facts_populates_phase_1_to_4_threat_intel_and_ai_governance() {
        use crate::core::dep_graph::{DepGraph, PkgManagerInfo};
        use crate::supply_chain::local_analyzer::SupplyChainFinding;
        use crate::supply_chain::package_health::{PackageHealthReport, PackageHealthRisk};
        use crate::types::{
            ExploitMaturity, PkgInfo, ReachabilityResult, ReachabilityStatus, ReasonCode,
            SeverityInfo, SeverityLevel, VulnerabilityFinding,
        };

        let root = PkgInfo::new("ai-app", "1.0.0", "npm");
        let mut graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "npm".to_string(),
                version: "10.0.0".to_string(),
            },
        );
        let dep = PkgInfo::new("lodash", "4.17.20", "npm");
        graph.add_pkg(dep);

        let v4_vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        let mut sr = ScanResult::default();
        sr.vulnerabilities.push(VulnerabilityFinding {
            id: "CVE-2026-9001".to_string(),
            package: "lodash".to_string(),
            version: "4.17.20".to_string(),
            ecosystem: "npm".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::Critical,
                score: 9.3,
                vector: Some(v4_vec.to_string()),
            },
            cvss_vector: Some(v4_vec.to_string()),
            is_kev: true,
            kev_sources: vec!["CISA-KEV".to_string(), "ENISA-EUVD".to_string()],
            exploit_maturity: ExploitMaturity::ActiveKev,
            poc_urls: vec!["https://www.exploit-db.com/exploits/52001".to_string()],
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
        sr.package_health.push(PackageHealthReport {
            package: "lodash".to_string(),
            version: "4.17.20".to_string(),
            ecosystem: "npm".to_string(),
            is_deprecated: false,
            has_slsa_provenance: true,
            source_project: Some("github.com/lodash/lodash".to_string()),
            scorecard_overall: Some(7.8),
            scorecard_maintained: Some(9),
            risk: PackageHealthRisk::Healthy,
            risk_reasons: vec![],
            fetched_at: "2026-11-30T00:00:00Z".to_string(),
        });
        sr.supply_chain_findings.push(SupplyChainFinding {
            rule_id: "SC-018".to_string(),
            signal_name: "ai_model_pickle_rce".to_string(),
            severity: SeverityLevel::Critical,
            message: "Pickle RCE in meta-llama-3.1-8b:latest.pt".to_string(),
            file_path: Some("models/meta-llama-3.1-8b:latest".to_string()),
            line: Some(1),
            snippet: Some("posix.system".to_string()),
        });

        let payload = CloudClient::extract_facts(&graph, &sr);
        let finding = &payload.findings[0];
        assert_eq!(finding.cvss_vector.as_deref(), Some(v4_vec));
        assert_eq!(finding.kev_sources, vec!["CISA-KEV", "ENISA-EUVD"]);
        assert_eq!(finding.exploit_confidence.as_deref(), Some("verified"));
        assert_eq!(finding.ssvc_decision.as_deref(), Some("Attend"));
        assert_eq!(
            finding.reachability_reason.as_deref(),
            Some("ANALYSIS_COMPLETE_NO_USAGE")
        );

        let pkg = payload
            .packages
            .iter()
            .find(|p| p.name == "lodash")
            .unwrap();
        assert_eq!(pkg.has_slsa_provenance, Some(true));
        assert_eq!(pkg.scorecard_overall, Some(7.8));
        assert_eq!(pkg.health_risk.as_deref(), Some("healthy"));

        let cf = &payload.code_findings[0];
        assert_eq!(cf.owasp_llm.as_deref(), Some("LLM03:2025-Supply Chain"));
        assert_eq!(
            cf.owasp_agentic.as_deref(),
            Some("ASI05-Unexpected Code Execution")
        );

        let model = &payload.models[0];
        assert_eq!(model.model_license.as_deref(), Some("Meta-Llama-Community"));
        assert_eq!(
            model.model_license_tier.as_deref(),
            Some("restricted_commercial")
        );
        assert_eq!(model.provenance_pinned, Some(false));
    }
}
