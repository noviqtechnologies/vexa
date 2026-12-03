#![forbid(unsafe_code)]

//! Direct CVE List v5 (CNA / ADP) Fallback Resolver.
//!
//! When OSV returns a `CVE-*` advisory without CVSS severity scores (common during
//! NVD enrichment backlogs), this resolver fetches the authoritative CVE Record v5
//! directly from the CVE Program (`cveawg.mitre.org/api/cve/{cve_id}`), extracts
//! CNA or ADP CVSS v4.0 / v3.1 / v3.0 / v2.0 vectors and CWE IDs, and caches the
//! result locally for 24 hours across all operating systems.

use crate::types::{SeverityInfo, SeverityLevel, VulnerabilityFinding};
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use vexa_schema::cna_v5::{is_valid_cve_id, CVE_LIST_V5_API_BASE};
const CNA_CACHE_TTL_HOURS: i64 = 24;
const MAX_FALLBACK_LOOKUPS_PER_SCAN: usize = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CnaEnrichment {
    pub cve_id: String,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub cwes: Vec<String>,
    pub fetched_at: String,
}

/// Extracts the highest-precedence CVSS score/vector (v4.0 -> v3.1 -> v3.0 -> v2.0) and CWEs
/// from a CVE Record v5 JSON payload (`containers.cna` and `containers.adp[]`).
pub fn parse_cve_v5_record(cve_id: &str, record: &Value) -> CnaEnrichment {
    let parsed = vexa_schema::cna_v5::parse_cve_v5_record(cve_id, record);
    CnaEnrichment {
        cve_id: parsed.cve_id,
        cvss_score: parsed.cvss_score,
        cvss_vector: parsed.cvss_vector,
        cwes: parsed.cwe_ids,
        fetched_at: Utc::now().to_rfc3339(),
    }
}

/// Enriches findings that have a `CVE-*` identifier but `Unknown` severity or missing CVSS score
/// by querying the official CVE List v5 API (with 24h local file cache).
pub async fn enrich_missing_cvss_from_cna(
    findings: &mut [VulnerabilityFinding],
    cache_dir: &Path,
    client: &Client,
) {
    if std::env::var("VEXA_DISABLE_CNA_FALLBACK").ok().as_deref() == Some("1") {
        return;
    }

    let cna_cache_dir = cache_dir.join("cna_cve_v5");
    let mut lookups = 0usize;

    for finding in findings.iter_mut() {
        let needs_cvss =
            finding.severity.level == SeverityLevel::Unknown || finding.severity.score <= 0.0;
        if !needs_cvss {
            continue;
        }

        let Some(cve_id) = finding
            .cve
            .as_deref()
            .filter(|c| is_valid_cve_id(c))
            .or_else(|| {
                if is_valid_cve_id(&finding.id) {
                    Some(finding.id.as_str())
                } else {
                    finding
                        .aliases
                        .iter()
                        .map(String::as_str)
                        .find(|a| is_valid_cve_id(a))
                }
            })
            .map(str::to_string)
        else {
            continue;
        };

        let enrichment = if let Some(cached) = read_cna_cache(&cna_cache_dir, &cve_id) {
            Some(cached)
        } else if lookups < MAX_FALLBACK_LOOKUPS_PER_SCAN {
            lookups += 1;
            let url = format!("{}/{}", CVE_LIST_V5_API_BASE, cve_id);
            match client
                .get(&url)
                .timeout(Duration::from_secs(5))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                    Ok(json) => {
                        let parsed = parse_cve_v5_record(&cve_id, &json);
                        write_cna_cache(&cna_cache_dir, &parsed);
                        Some(parsed)
                    }
                    Err(_) => None,
                },
                _ => None,
            }
        } else {
            None
        };

        if let Some(info) = enrichment {
            if let Some(score) = info.cvss_score {
                let sev_str = vexa_core::cvss::severity_from_cvss_score(score);
                finding.severity = SeverityInfo {
                    level: SeverityLevel::from_str_loose(&sev_str),
                    score,
                    vector: info.cvss_vector.clone().or(finding.severity.vector.clone()),
                };
                if finding.cvss_vector.is_none() {
                    finding.cvss_vector = info.cvss_vector;
                }
            }
            for cwe in info.cwes {
                if !finding.cwes.contains(&cwe) {
                    finding.cwes.push(cwe.clone());
                }
                if !finding.cwe_ids.contains(&cwe) {
                    finding.cwe_ids.push(cwe);
                }
            }
            if finding.owasp_category.is_none() && !finding.cwes.is_empty() {
                let (_, owasp) = crate::scanner::cwe_owasp_map::classify_cwes(&finding.cwes);
                finding.owasp_category = owasp;
            }
        }
    }
}

fn cache_path(dir: &Path, cve_id: &str) -> PathBuf {
    dir.join(format!("{}.json", cve_id))
}

fn read_cna_cache(dir: &Path, cve_id: &str) -> Option<CnaEnrichment> {
    let path = cache_path(dir, cve_id);
    let raw = fs::read_to_string(path).ok()?;
    let cached: CnaEnrichment = serde_json::from_str(&raw).ok()?;
    let fetched: DateTime<Utc> = cached.fetched_at.parse().ok()?;
    if Utc::now().signed_duration_since(fetched).num_hours() < CNA_CACHE_TTL_HOURS {
        Some(cached)
    } else {
        None
    }
}

fn write_cna_cache(dir: &Path, data: &CnaEnrichment) {
    let _ = fs::create_dir_all(dir);
    let path = cache_path(dir, &data.cve_id);
    let tmp = dir.join(format!("{}.json.tmp", data.cve_id));
    if let Ok(json) = serde_json::to_string(data) {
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
    fn validates_cve_ids_strictly() {
        assert!(is_valid_cve_id("CVE-2025-12345"));
        assert!(is_valid_cve_id("CVE-2024-0001"));
        assert!(!is_valid_cve_id("../etc/passwd"));
        assert!(!is_valid_cve_id("CVE-2024-1234/../../secret"));
        assert!(!is_valid_cve_id("GHSA-abcd-1234-efgh"));
    }

    #[test]
    fn parses_cve_v5_cvss4_and_cwe() {
        let sample = json!({
            "containers": {
                "cna": {
                    "metrics": [{
                        "cvssV4_0": {
                            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                            "baseScore": 9.3
                        }
                    }],
                    "problemTypes": [{
                        "descriptions": [{ "cweId": "CWE-502" }]
                    }]
                }
            }
        });
        let enriched = parse_cve_v5_record("CVE-2026-99999", &sample);
        assert_eq!(enriched.cvss_score, Some(9.3));
        assert!(enriched
            .cvss_vector
            .as_deref()
            .unwrap_or("")
            .starts_with("CVSS:4.0/"));
        assert_eq!(enriched.cwes, vec!["CWE-502".to_string()]);
    }
}
