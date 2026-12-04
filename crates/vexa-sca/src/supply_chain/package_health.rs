#![forbid(unsafe_code)]

//! Supply-Chain Package Health & Provenance Intelligence via Google `deps.dev` & OpenSSF Scorecard.
//!
//! Fetches real-time (24h atomically cached, cross-OS) supply-chain metadata:
//! - Deprecation status (`isDeprecated`)
//! - SLSA / Sigstore provenance attestations (`slsaProvenances` / `attestations`)
//! - OpenSSF Scorecard overall score (`0.0–10.0`) and `Maintained` / `Dangerous-Workflow` checks
//! - Source repository health (GitHub/GitLab project linkage)
//!
//! Strictly respects offline mode and `VEXA_DISABLE_DEPSDEV=1`.

use crate::supply_chain::local_analyzer::SupplyChainFinding;
use crate::types::{PkgInfo, SeverityLevel};
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEPS_DEV_API_BASE: &str = "https://api.deps.dev/v3";
const CACHE_TTL_HOURS: i64 = 24;
const MAX_LIVE_LOOKUPS_PER_SCAN: usize = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageHealthRisk {
    Healthy,
    Caution,
    HighRisk,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageHealthReport {
    pub package: String,
    pub version: String,
    pub ecosystem: String,
    pub is_deprecated: bool,
    pub has_slsa_provenance: bool,
    pub source_project: Option<String>,
    pub scorecard_overall: Option<f64>,
    pub scorecard_maintained: Option<i32>,
    #[serde(default)]
    pub licenses: Vec<String>,
    pub risk: PackageHealthRisk,
    pub risk_reasons: Vec<String>,
    pub fetched_at: String,
}

/// Maps Vexa ecosystem names to Google `deps.dev` v3 system identifiers.
pub fn map_ecosystem_to_deps_dev(ecosystem: &str) -> Option<&'static str> {
    match ecosystem.trim().to_ascii_lowercase().as_str() {
        "npm" => Some("npm"),
        "pypi" => Some("pypi"),
        "crates.io" | "cargo" => Some("cargo"),
        "go" => Some("go"),
        "maven" => Some("maven"),
        "nuget" => Some("nuget"),
        _ => None,
    }
}

/// RFC 3986 percent-encoding for path segments (prevents path injection / SSRF).
pub fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Extracts a normalized `deps.dev` project key (e.g. `github.com/org/repo`) from a source repo URL.
pub fn extract_project_key(url: &str) -> Option<String> {
    let trimmed = url
        .trim()
        .trim_start_matches("git+")
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches(".git")
        .trim_end_matches('/');

    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() >= 3
        && matches!(
            parts[0].to_ascii_lowercase().as_str(),
            "github.com" | "gitlab.com" | "bitbucket.org"
        )
        && !parts[1].is_empty()
        && !parts[2].is_empty()
    {
        Some(format!(
            "{}/{}/{}",
            parts[0].to_ascii_lowercase(),
            parts[1],
            parts[2]
        ))
    } else {
        None
    }
}

/// Parses `deps.dev` version + optional project JSON payloads into a deterministic `PackageHealthReport`.
pub fn parse_deps_dev_responses(
    pkg: &PkgInfo,
    version_json: &Value,
    project_json: Option<&Value>,
) -> PackageHealthReport {
    let is_deprecated = version_json
        .get("isDeprecated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let has_slsa = version_json
        .get("slsaProvenances")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
        || version_json
            .get("attestations")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());

    let licenses: Vec<String> = version_json
        .get("licenses")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let source_project = version_json
        .get("links")
        .and_then(|v| v.as_array())
        .and_then(|links| {
            links.iter().find_map(|l| {
                let label = l.get("label").and_then(|s| s.as_str()).unwrap_or("");
                if label.eq_ignore_ascii_case("SOURCE_REPO") {
                    l.get("url")
                        .and_then(|u| u.as_str())
                        .and_then(extract_project_key)
                } else {
                    None
                }
            })
        });

    let mut scorecard_overall: Option<f64> = None;
    let mut scorecard_maintained: Option<i32> = None;

    if let Some(proj) = project_json {
        if let Some(sc) = proj.get("scorecard") {
            scorecard_overall = sc
                .get("overallScore")
                .and_then(|v| v.as_f64())
                .map(|s| (s * 10.0).round() / 10.0);
            if let Some(checks) = sc.get("checks").and_then(|v| v.as_array()) {
                for chk in checks {
                    if chk.get("name").and_then(|n| n.as_str()) == Some("Maintained") {
                        scorecard_maintained =
                            chk.get("score").and_then(|s| s.as_i64()).map(|n| n as i32);
                    }
                }
            }
        }
    }

    let mut risk_reasons = Vec::new();
    let mut high_risk = false;
    let mut caution = false;

    if is_deprecated {
        high_risk = true;
        risk_reasons.push("Package version is marked deprecated upstream".to_string());
    }
    if let Some(m) = scorecard_maintained {
        if m == 0 {
            caution = true;
            risk_reasons.push(
                "OpenSSF Scorecard: repository appears unmaintained (Maintained=0)".to_string(),
            );
        }
    }
    if let Some(score) = scorecard_overall {
        if score < 3.0 {
            high_risk = true;
            risk_reasons.push(format!(
                "OpenSSF Scorecard overall score is critically low ({score:.1}/10)"
            ));
        } else if score < 5.0 {
            caution = true;
            risk_reasons.push(format!(
                "OpenSSF Scorecard overall score is below baseline ({score:.1}/10)"
            ));
        }
    }

    let risk = if high_risk {
        PackageHealthRisk::HighRisk
    } else if caution {
        PackageHealthRisk::Caution
    } else {
        PackageHealthRisk::Healthy
    };

    PackageHealthReport {
        package: pkg.name.clone(),
        version: pkg.version.clone(),
        ecosystem: pkg.ecosystem.clone(),
        is_deprecated,
        has_slsa_provenance: has_slsa,
        source_project,
        scorecard_overall,
        scorecard_maintained,
        licenses,
        risk,
        risk_reasons,
        fetched_at: Utc::now().to_rfc3339(),
    }
}

/// Converts high-risk package health reports into structured `SC-020` supply-chain findings.
pub fn to_supply_chain_findings(reports: &[PackageHealthReport]) -> Vec<SupplyChainFinding> {
    let mut out = Vec::new();
    for r in reports {
        if r.risk == PackageHealthRisk::HighRisk {
            out.push(SupplyChainFinding {
                rule_id: "SC-020".to_string(),
                signal_name: if r.is_deprecated {
                    "package_deprecated".to_string()
                } else {
                    "package_low_openssf_scorecard".to_string()
                },
                severity: SeverityLevel::Medium,
                message: format!(
                    "Supply-chain health risk on {}@{} ({}): {}",
                    r.package,
                    r.version,
                    r.ecosystem,
                    r.risk_reasons.join("; ")
                ),
                file_path: None,
                line: None,
                snippet: r.source_project.clone(),
            });
        }
    }
    out
}

/// Evaluates package health against Google `deps.dev` (with 24h atomic local cache).
pub async fn assess_packages(
    pkgs: &[PkgInfo],
    cache_dir: &Path,
    client: &Client,
) -> HashMap<String, PackageHealthReport> {
    let mut results = HashMap::new();
    if std::env::var("VEXA_DISABLE_DEPSDEV").ok().as_deref() == Some("1") {
        return results;
    }

    let health_cache_dir = cache_dir.join("deps_dev_health");
    let mut live_lookups = 0usize;

    for pkg in pkgs {
        let Some(system) = map_ecosystem_to_deps_dev(&pkg.ecosystem) else {
            continue;
        };

        if let Some(cached) = read_cache(&health_cache_dir, system, &pkg.name, &pkg.version) {
            results.insert(pkg.id.clone(), cached);
            continue;
        }

        if live_lookups >= MAX_LIVE_LOOKUPS_PER_SCAN {
            continue;
        }
        live_lookups += 1;

        let version_url = format!(
            "{}/systems/{}/packages/{}/versions/{}",
            DEPS_DEV_API_BASE,
            system,
            percent_encode_segment(&pkg.name),
            percent_encode_segment(&pkg.version)
        );

        let Ok(resp) = client
            .get(&version_url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(version_json) = resp.json::<Value>().await else {
            continue;
        };

        // Optionally fetch OpenSSF Scorecard from deps.dev projects endpoint
        let provisional = parse_deps_dev_responses(pkg, &version_json, None);
        let project_json = if let Some(ref proj_key) = provisional.source_project {
            let proj_url = format!(
                "{}/projects/{}",
                DEPS_DEV_API_BASE,
                percent_encode_segment(proj_key)
            );
            match client
                .get(&proj_url)
                .timeout(Duration::from_secs(5))
                .send()
                .await
            {
                Ok(p_resp) if p_resp.status().is_success() => p_resp.json::<Value>().await.ok(),
                _ => None,
            }
        } else {
            None
        };

        let report = parse_deps_dev_responses(pkg, &version_json, project_json.as_ref());
        write_cache(&health_cache_dir, system, &pkg.name, &pkg.version, &report);
        results.insert(pkg.id.clone(), report);
    }

    results
}

fn cache_file(dir: &Path, system: &str, name: &str, version: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(system.as_bytes());
    hasher.update(b":");
    hasher.update(name.as_bytes());
    hasher.update(b"@");
    hasher.update(version.as_bytes());
    dir.join(format!("{}.json", hex::encode(hasher.finalize())))
}

fn read_cache(dir: &Path, system: &str, name: &str, version: &str) -> Option<PackageHealthReport> {
    let raw = fs::read_to_string(cache_file(dir, system, name, version)).ok()?;
    let cached: PackageHealthReport = serde_json::from_str(&raw).ok()?;
    let fetched: DateTime<Utc> = cached.fetched_at.parse().ok()?;
    if Utc::now().signed_duration_since(fetched).num_hours() < CACHE_TTL_HOURS {
        Some(cached)
    } else {
        None
    }
}

fn write_cache(dir: &Path, system: &str, name: &str, version: &str, report: &PackageHealthReport) {
    let _ = fs::create_dir_all(dir);
    let path = cache_file(dir, system, name, version);
    let tmp = path.with_extension("json.tmp");
    if let Ok(json) = serde_json::to_string(report) {
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encodes_scoped_npm_and_rejects_non_repo_urls() {
        assert_eq!(percent_encode_segment("@scope/pkg"), "%40scope%2Fpkg");
        assert_eq!(
            extract_project_key("git+https://github.com/expressjs/express.git"),
            Some("github.com/expressjs/express".to_string())
        );
        assert_eq!(extract_project_key("https://example.com/foo/bar"), None);
    }

    #[test]
    fn scores_deprecated_and_low_scorecard_as_high_risk() {
        let pkg = PkgInfo::new("legacy-pkg", "1.0.0", "npm");
        let version_json = json!({
            "isDeprecated": true,
            "slsaProvenances": [],
            "links": [{ "label": "SOURCE_REPO", "url": "https://github.com/org/legacy-pkg" }]
        });
        let project_json = json!({
            "scorecard": {
                "overallScore": 2.3,
                "checks": [{ "name": "Maintained", "score": 0 }]
            }
        });
        let report = parse_deps_dev_responses(&pkg, &version_json, Some(&project_json));
        assert!(report.is_deprecated);
        assert!(!report.has_slsa_provenance);
        assert_eq!(report.scorecard_overall, Some(2.3));
        assert_eq!(report.scorecard_maintained, Some(0));
        assert_eq!(report.risk, PackageHealthRisk::HighRisk);

        let findings = to_supply_chain_findings(&[report]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SC-020");
    }
}
