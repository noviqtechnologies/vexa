#![forbid(unsafe_code)]

//! Pure, sans-I/O CVE Record v5 (CNA / ADP) parser shared by `vexa-sca` and `vexa-indexer-jobs`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CVE_LIST_V5_API_BASE: &str = "https://cveawg.mitre.org/api/cve";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CnaCveMetadata {
    pub cve_id: String,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f64>,
    pub cwe_ids: Vec<String>,
}

/// Validates a strict `CVE-YYYY-NNNN...` format to prevent path traversal or SSRF injection.
pub fn is_valid_cve_id(cve: &str) -> bool {
    let bytes = cve.as_bytes();
    if bytes.len() < 13 || bytes.len() > 24 || !cve.starts_with("CVE-") {
        return false;
    }
    let rest = &cve[4..];
    let Some((year, seq)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
}

/// Normalizes a CWE identifier to uppercase `CWE-<digits>` when valid.
pub fn normalize_cwe_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_uppercase();
    if let Some(rest) = trimmed.strip_prefix("CWE-") {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            return format!("CWE-{digits}");
        }
    }
    trimmed
}

/// Extracts the highest-precedence CVSS score/vector (v4.0 -> v3.1 -> v3.0 -> v2.0) and CWE IDs
/// from a CVE Record v5 JSON payload (`containers.cna` and `containers.adp[]`).
pub fn parse_cve_v5_record(cve_id: &str, record: &Value) -> CnaCveMetadata {
    let mut best_score: Option<f64> = None;
    let mut best_vector: Option<String> = None;
    let mut cwe_ids: Vec<String> = Vec::new();

    let mut containers: Vec<&Value> = Vec::new();
    if let Some(cna) = record.pointer("/containers/cna") {
        containers.push(cna);
    }
    if let Some(adps) = record.pointer("/containers/adp").and_then(|v| v.as_array()) {
        for adp in adps {
            containers.push(adp);
        }
    }

    for container in containers {
        if let Some(metrics) = container.get("metrics").and_then(|m| m.as_array()) {
            for metric in metrics {
                for key in ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"] {
                    if let Some(cvss_obj) = metric.get(key) {
                        let vector = cvss_obj
                            .get("vectorString")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && s.starts_with("CVSS:"))
                            .map(str::to_string);
                        let score = vector
                            .as_deref()
                            .and_then(crate::cvss::parse_cvss_score)
                            .or_else(|| {
                                cvss_obj
                                    .get("baseScore")
                                    .and_then(|s| s.as_f64())
                                    .filter(|s| s.is_finite() && (0.0..=10.0).contains(s))
                                    .map(|s| (s * 10.0).round() / 10.0)
                            });

                        if vector.is_some() || score.is_some() {
                            let replace = match (best_score, score) {
                                (None, Some(_)) => true,
                                (Some(cur), Some(new)) => new > cur,
                                (None, None) => best_vector.is_none(),
                                _ => false,
                            };
                            if replace {
                                best_score = score.or(best_score);
                                best_vector = vector.or(best_vector);
                            }
                        }
                    }
                }
            }
        }

        if let Some(problem_types) = container.get("problemTypes").and_then(|p| p.as_array()) {
            for pt in problem_types {
                if let Some(descs) = pt.get("descriptions").and_then(|d| d.as_array()) {
                    for desc in descs {
                        if let Some(cwe) = desc.get("cweId").and_then(|c| c.as_str()) {
                            let norm = normalize_cwe_id(cwe);
                            if norm.starts_with("CWE-") && !cwe_ids.contains(&norm) {
                                cwe_ids.push(norm);
                            }
                        }
                    }
                }
            }
        }
    }

    CnaCveMetadata {
        cve_id: cve_id.to_string(),
        cvss_vector: best_vector,
        cvss_score: best_score,
        cwe_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cve_ids_and_parses_cvss_v4_and_cwes() {
        assert!(is_valid_cve_id("CVE-2026-12345"));
        assert!(!is_valid_cve_id("../etc/passwd"));
        assert!(!is_valid_cve_id("GHSA-xxxx-xxxx-xxxx"));

        let v4_vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        let record = serde_json::json!({
            "containers": {
                "cna": {
                    "metrics": [{
                        "cvssV4_0": { "vectorString": v4_vec, "baseScore": 9.3 }
                    }],
                    "problemTypes": [{
                        "descriptions": [{ "cweId": "cwe-79" }]
                    }]
                }
            }
        });
        let meta = parse_cve_v5_record("CVE-2026-12345", &record);
        assert_eq!(meta.cvss_vector.as_deref(), Some(v4_vec));
        assert_eq!(meta.cvss_score, Some(9.3));
        assert_eq!(meta.cwe_ids, vec!["CWE-79"]);
    }
}
