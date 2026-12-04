#![forbid(unsafe_code)]

//! Multi-Source Known Exploited Vulnerabilities (KEV) Catalog.
//!
//! Aggregates authoritative exploited-in-the-wild vulnerability catalogs with
//! 24-hour atomic local caching (cross-OS safe) and source attribution:
//! 1. CISA KEV (US Cybersecurity & Infrastructure Security Agency)
//! 2. ENISA EUVD Exploited Vulnerabilities (European Union Agency for Cybersecurity)
//! 3. Optional `VEXA_EXTRA_KEV_URL` (e.g. VulnCheck KEV mirror or internal enterprise feed)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CISA_KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

pub const ENISA_EUVD_EXPLOITED_URL: &str =
    "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevVulnerability {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    #[serde(rename = "vendorProject")]
    pub vendor_project: Option<String>,
    pub product: Option<String>,
    #[serde(rename = "vulnerabilityName")]
    pub vulnerability_name: Option<String>,
    #[serde(rename = "dateAdded")]
    pub date_added: String,
    #[serde(rename = "shortDescription")]
    pub short_description: Option<String>,
    #[serde(rename = "requiredAction")]
    pub required_action: Option<String>,
    #[serde(rename = "dueDate")]
    pub due_date: Option<String>,
    #[serde(default)]
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevCatalogPayload {
    pub title: Option<String>,
    #[serde(rename = "catalogVersion")]
    pub catalog_version: Option<String>,
    #[serde(rename = "dateReleased")]
    pub date_released: Option<String>,
    pub count: Option<usize>,
    pub vulnerabilities: Vec<KevVulnerability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedKevData {
    pub fetched_at: String,
    pub vulnerabilities: Vec<KevVulnerability>,
}

#[derive(Debug, Clone, Default)]
pub struct CisaKevCatalog {
    entries: HashMap<String, KevVulnerability>,
}

impl CisaKevCatalog {
    /// Create a catalog pre-seeded with verified prominent CISA KEV entries for offline fallback.
    pub fn new() -> Self {
        let mut catalog = Self::default();
        catalog.populate_builtin_fallbacks();
        if catalog.is_empty() {
            catalog.populate_builtin_fallbacks();
        }

        catalog
    }

    fn populate_builtin_fallbacks(&mut self) {
        // Strictly verified CISA KEV entries ONLY (never include unverified/non-KEV CVEs).
        let prominent = [
            (
                "CVE-2021-44228",
                "2021-12-10",
                "Apache Log4j Remote Code Execution",
            ),
            (
                "CVE-2021-45046",
                "2021-12-14",
                "Apache Log4j Denial of Service and RCE",
            ),
            (
                "CVE-2022-22965",
                "2022-04-01",
                "Spring Framework RCE (Spring4Shell)",
            ),
            (
                "CVE-2023-38606",
                "2023-07-26",
                "Apple WebKit and Kernel Vulnerability",
            ),
        ];

        for (cve, date, name) in prominent {
            self.merge_entry(
                KevVulnerability {
                    cve_id: cve.to_string(),
                    vendor_project: None,
                    product: None,
                    vulnerability_name: Some(name.to_string()),
                    date_added: date.to_string(),
                    short_description: None,
                    required_action: None,
                    due_date: None,
                    sources: vec!["CISA-KEV".to_string()],
                },
                "CISA-KEV",
            );
        }
    }

    /// Merges a KEV entry into the catalog, preserving and deduplicating provenance sources.
    pub fn merge_entry(&mut self, mut entry: KevVulnerability, source_tag: &str) {
        let key = entry.cve_id.trim().to_uppercase();
        if key.is_empty() {
            return;
        }
        entry.cve_id = key.clone();
        if !entry.sources.iter().any(|s| s == source_tag) {
            entry.sources.push(source_tag.to_string());
        }

        if let Some(existing) = self.entries.get_mut(&key) {
            for s in entry.sources {
                if !existing.sources.contains(&s) {
                    existing.sources.push(s);
                }
            }
            if existing.date_added.is_empty() && !entry.date_added.is_empty() {
                existing.date_added = entry.date_added;
            }
            if existing.vulnerability_name.is_none() {
                existing.vulnerability_name = entry.vulnerability_name;
            }
        } else {
            self.entries.insert(key, entry);
        }
    }

    /// Parses ENISA EUVD exploited vulnerabilities JSON (array of objects with `aliases` / `id` / `datePublished`)
    /// or generic KEV payloads (`vulnerabilities` array with `cveID` / `cve`).
    pub fn parse_extra_kev_json(payload: &Value, source_tag: &str) -> Vec<KevVulnerability> {
        let mut out = Vec::new();
        let items: Option<&Vec<Value>> = payload
            .as_array()
            .or_else(|| payload.get("vulnerabilities").and_then(|v| v.as_array()))
            .or_else(|| payload.get("items").and_then(|v| v.as_array()))
            .or_else(|| payload.get("data").and_then(|v| v.as_array()));

        let Some(arr) = items else {
            return out;
        };

        for item in arr {
            let mut cve_ids: Vec<String> = Vec::new();
            for field in ["cveID", "cve_id", "cve", "id"] {
                if let Some(s) = item.get(field).and_then(|v| v.as_str()) {
                    let up = s.trim().to_uppercase();
                    if up.starts_with("CVE-") && !cve_ids.contains(&up) {
                        cve_ids.push(up);
                    }
                }
            }
            if let Some(aliases) = item.get("aliases").and_then(|v| v.as_str()) {
                for tok in aliases.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                    let up = tok.trim().to_uppercase();
                    if up.starts_with("CVE-") && !cve_ids.contains(&up) {
                        cve_ids.push(up);
                    }
                }
            } else if let Some(aliases) = item.get("aliases").and_then(|v| v.as_array()) {
                for a in aliases.iter().filter_map(|v| v.as_str()) {
                    let up = a.trim().to_uppercase();
                    if up.starts_with("CVE-") && !cve_ids.contains(&up) {
                        cve_ids.push(up);
                    }
                }
            }

            let date_added = item
                .get("dateAdded")
                .or_else(|| item.get("datePublished"))
                .or_else(|| item.get("dateUpdated"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .chars()
                .take(10)
                .collect::<String>();

            let name = item
                .get("vulnerabilityName")
                .or_else(|| item.get("description"))
                .and_then(|v| v.as_str())
                .map(|s| s.chars().take(120).collect::<String>());

            for cve_id in cve_ids {
                out.push(KevVulnerability {
                    cve_id,
                    vendor_project: None,
                    product: None,
                    vulnerability_name: name.clone(),
                    date_added: date_added.clone(),
                    short_description: None,
                    required_action: None,
                    due_date: None,
                    sources: vec![source_tag.to_string()],
                });
            }
        }
        out
    }

    /// Load KEV catalog from `<cache_dir>/cisa_kev.json` if fresh (<24h),
    /// or fetch online from CISA KEV + ENISA EUVD + optional `VEXA_EXTRA_KEV_URL` and atomically save cache.
    /// Built-in offline fallbacks are ONLY used if neither cache nor live feeds are available.
    pub async fn load_or_fetch(cache_dir: &Path, client: Option<&reqwest::Client>) -> Self {
        let mut catalog = Self::default();
        let cache_file = cache_dir.join("cisa_kev.json");

        // Try reading fresh cache first
        if let Some(cached) = Self::read_cache(&cache_file) {
            for v in cached.vulnerabilities {
                let src = v
                    .sources
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "CISA-KEV".to_string());
                catalog.merge_entry(v, &src);
            }
            return catalog;
        }

        // Attempt online fetch if client is provided
        if let Some(http_client) = client {
            let mut fetched_any = false;

            // 1. Primary: CISA KEV
            if let Ok(resp) = http_client
                .get(CISA_KEV_FEED_URL)
                .timeout(Duration::from_secs(10))
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(payload) = resp.json::<KevCatalogPayload>().await {
                        fetched_any = true;
                        for v in payload.vulnerabilities {
                            catalog.merge_entry(v, "CISA-KEV");
                        }
                    }
                }
            }

            // 2. Secondary: ENISA EUVD Exploited Vulnerabilities (non-blocking best-effort)
            if let Ok(resp) = http_client
                .get(ENISA_EUVD_EXPLOITED_URL)
                .timeout(Duration::from_secs(8))
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(val) = resp.json::<Value>().await {
                        let parsed = Self::parse_extra_kev_json(&val, "ENISA-EUVD");
                        if !parsed.is_empty() {
                            fetched_any = true;
                            for v in parsed {
                                catalog.merge_entry(v, "ENISA-EUVD");
                            }
                        }
                    }
                }
            }

            // 3. Optional enterprise / VulnCheck KEV mirror via VEXA_EXTRA_KEV_URL
            if let Ok(extra_url) = std::env::var("VEXA_EXTRA_KEV_URL") {
                let trimmed = extra_url.trim();
                if trimmed.starts_with("https://") {
                    if let Ok(resp) = http_client
                        .get(trimmed)
                        .timeout(Duration::from_secs(8))
                        .send()
                        .await
                    {
                        if resp.status().is_success() {
                            if let Ok(val) = resp.json::<Value>().await {
                                let parsed = Self::parse_extra_kev_json(&val, "CUSTOM-KEV");
                                if !parsed.is_empty() {
                                    fetched_any = true;
                                    for v in parsed {
                                        catalog.merge_entry(v, "CUSTOM-KEV");
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if fetched_any {
                let cached = CachedKevData {
                    fetched_at: Utc::now().to_rfc3339(),
                    vulnerabilities: catalog.entries.values().cloned().collect(),
                };
                Self::write_cache(&cache_file, &cached);
                return catalog;
            }
        }

        // If online fetch failed or no client, read stale cache if available
        if cache_file.exists() {
            if let Ok(bytes) = fs::read(&cache_file) {
                if let Ok(cached) = serde_json::from_slice::<CachedKevData>(&bytes) {
                    for v in cached.vulnerabilities {
                        let src = v
                            .sources
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "CISA-KEV".to_string());
                        catalog.merge_entry(v, &src);
                    }
                }
            }
        }

        if catalog.is_empty() {
            catalog.populate_builtin_fallbacks();
        }

        catalog
    }

    fn read_cache(cache_file: &PathBuf) -> Option<CachedKevData> {
        if !cache_file.exists() {
            return None;
        }
        let bytes = fs::read(cache_file).ok()?;
        let cached: CachedKevData = serde_json::from_slice(&bytes).ok()?;
        let fetched: DateTime<Utc> = cached.fetched_at.parse().ok()?;
        let age = Utc::now().signed_duration_since(fetched);
        if age.num_hours() < 24 {
            Some(cached)
        } else {
            None
        }
    }

    fn write_cache(cache_file: &Path, data: &CachedKevData) {
        if let Some(parent) = cache_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(data) {
            let tmp = cache_file.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, cache_file);
            }
        }
    }

    pub fn is_kev(&self, cve: &str) -> bool {
        let norm = cve.trim().to_uppercase();
        self.entries.contains_key(&norm)
    }

    pub fn get_date_added(&self, cve: &str) -> Option<&str> {
        let norm = cve.trim().to_uppercase();
        self.entries.get(&norm).map(|v| v.date_added.as_str())
    }

    pub fn get_sources(&self, cve: &str) -> Vec<String> {
        let norm = cve.trim().to_uppercase();
        self.entries
            .get(&norm)
            .map(|v| v.sources.clone())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_builtin_kev_lookups() {
        let catalog = CisaKevCatalog::new();
        assert!(catalog.is_kev("CVE-2021-44228"));
        assert!(catalog.is_kev("cve-2022-22965"));
        // Non-KEV CVEs must NEVER be falsely flagged as CISA KEV
        assert!(!catalog.is_kev("CVE-2020-8203"));
        assert!(!catalog.is_kev("CVE-2021-23337"));
        assert_eq!(catalog.get_date_added("CVE-2021-44228"), Some("2021-12-10"));
        assert_eq!(
            catalog.get_sources("CVE-2021-44228"),
            vec!["CISA-KEV".to_string()]
        );
        assert!(!catalog.is_kev("CVE-1999-99999"));
    }

    #[test]
    fn test_enisa_euvd_multi_source_merge() {
        let mut catalog = CisaKevCatalog::new();
        let euvd_payload = json!([
            {
                "id": "EUVD-2025-0001",
                "aliases": "CVE-2021-44228\nCVE-2025-77777",
                "datePublished": "2025-02-01T00:00:00Z",
                "description": "Actively exploited RCE"
            }
        ]);
        let entries = CisaKevCatalog::parse_extra_kev_json(&euvd_payload, "ENISA-EUVD");
        assert_eq!(entries.len(), 2);
        for e in entries {
            catalog.merge_entry(e, "ENISA-EUVD");
        }
        assert!(catalog.is_kev("CVE-2025-77777"));
        assert_eq!(
            catalog.get_sources("CVE-2025-77777"),
            vec!["ENISA-EUVD".to_string()]
        );
        // Log4j should now carry both CISA-KEV and ENISA-EUVD provenance
        let log4j_sources = catalog.get_sources("CVE-2021-44228");
        assert!(log4j_sources.contains(&"CISA-KEV".to_string()));
        assert!(log4j_sources.contains(&"ENISA-EUVD".to_string()));
    }
}
