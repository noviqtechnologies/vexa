use crate::core::dep_graph::DepGraph;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LicenseCategory {
    #[serde(rename = "PERMISSIVE")]
    Permissive,
    #[serde(rename = "WEAK_COPYLEFT")]
    WeakCopyleft,
    #[serde(rename = "STRONG_COPYLEFT")]
    StrongCopyleft,
    #[serde(rename = "UNKNOWN")]
    #[default]
    Unknown,
}

impl LicenseCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            LicenseCategory::Permissive => "PERMISSIVE",
            LicenseCategory::WeakCopyleft => "WEAK_COPYLEFT",
            LicenseCategory::StrongCopyleft => "STRONG_COPYLEFT",
            LicenseCategory::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseRisk {
    pub level: String,
    pub score: u32,
}

impl Default for LicenseRisk {
    fn default() -> Self {
        LicenseRisk {
            level: "UNKNOWN".to_string(),
            score: 1,
        }
    }
}

impl LicenseCategory {
    pub fn risk(&self) -> LicenseRisk {
        match self {
            LicenseCategory::StrongCopyleft => LicenseRisk {
                level: "HIGH".to_string(),
                score: 3,
            },
            LicenseCategory::WeakCopyleft => LicenseRisk {
                level: "MEDIUM".to_string(),
                score: 2,
            },
            LicenseCategory::Unknown => LicenseRisk {
                level: "UNKNOWN".to_string(),
                score: 1,
            },
            LicenseCategory::Permissive => LicenseRisk {
                level: "LOW".to_string(),
                score: 0,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategorizedLicense {
    pub id: String,
    pub category: LicenseCategory,
    pub risk: LicenseRisk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PackageLicenseResult {
    pub package: String,
    pub version: String,
    pub ecosystem: String,
    pub license: String,
    pub category: LicenseCategory,
    pub risk: LicenseRisk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dep_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LicenseSummary {
    pub total: usize,
    pub permissive: usize,
    pub weak_copyleft: usize,
    pub strong_copyleft: usize,
    pub unknown: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseAudit {
    pub summary: LicenseSummary,
    pub results: Vec<PackageLicenseResult>,
}

pub struct LicenseScanner;

impl LicenseScanner {
    /// Canonicalizes known SPDX identifiers and handles WITH exception expressions
    pub fn canonicalize_spdx_id(raw_token: &str) -> String {
        let t = raw_token.trim();
        let lower = t.to_lowercase();
        match lower.as_str() {
            "mit" => "MIT".to_string(),
            "apache-2.0" | "apache 2.0" | "apache/2.0" | "asl 2.0" | "apache" => {
                "Apache-2.0".to_string()
            }
            "bsd-2-clause" => "BSD-2-Clause".to_string(),
            "bsd-3-clause" => "BSD-3-Clause".to_string(),
            "bsd-1-clause" => "BSD-1-Clause".to_string(),
            "0bsd" => "0BSD".to_string(),
            "isc" => "ISC".to_string(),
            "cc0-1.0" | "cc0" => "CC0-1.0".to_string(),
            "unlicense" => "Unlicense".to_string(),
            "zlib" => "Zlib".to_string(),
            "unicode-3.0" => "Unicode-3.0".to_string(),
            "unicode-dfs-2016" => "Unicode-DFS-2016".to_string(),
            "unicode" => "Unicode-3.0".to_string(),
            "bsl-1.0" | "boost" => "BSL-1.0".to_string(),
            "cdla-permissive-2.0" | "cdla-permissive" => "CDLA-Permissive-2.0".to_string(),
            "mit-0" => "MIT-0".to_string(),
            "openssl" => "OpenSSL".to_string(),
            "curl" => "curl".to_string(),
            "libpng" => "libpng".to_string(),
            "artistic-2.0" => "Artistic-2.0".to_string(),
            "mpl-2.0" | "mpl" => "MPL-2.0".to_string(),
            "mpl-1.1" => "MPL-1.1".to_string(),
            "epl-1.0" => "EPL-1.0".to_string(),
            "epl-2.0" | "epl" => "EPL-2.0".to_string(),
            "cddl-1.0" | "cddl" => "CDDL-1.0".to_string(),
            "cddl-1.1" => "CDDL-1.1".to_string(),
            "lgpl-2.1" => "LGPL-2.1".to_string(),
            "lgpl-2.1-or-later" | "lgpl-2.1+" => "LGPL-2.1-or-later".to_string(),
            "lgpl-3.0" => "LGPL-3.0".to_string(),
            "lgpl-3.0-or-later" | "lgpl-3.0+" => "LGPL-3.0-or-later".to_string(),
            "lgpl" => "LGPL-3.0".to_string(),
            "gpl-2.0" => "GPL-2.0".to_string(),
            "gpl-2.0-or-later" | "gpl-2.0+" => "GPL-2.0-or-later".to_string(),
            "gpl-3.0" | "gpl" => "GPL-3.0".to_string(),
            "gpl-3.0-or-later" | "gpl-3.0+" => "GPL-3.0-or-later".to_string(),
            "agpl-3.0" | "agpl" => "AGPL-3.0".to_string(),
            "agpl-3.0-or-later" | "agpl-3.0+" => "AGPL-3.0-or-later".to_string(),
            "sspl" | "sspl-1.0" => "SSPL-1.0".to_string(),
            "eupl-1.1" => "EUPL-1.1".to_string(),
            "eupl-1.2" | "eupl" => "EUPL-1.2".to_string(),
            "cc-by-sa-4.0" | "cc-by-sa" => "CC-BY-SA-4.0".to_string(),
            "osl-3.0" | "osl" => "OSL-3.0".to_string(),
            _ => {
                let lower_with = lower.replace(" with ", " WITH ");
                if lower_with.contains(" WITH ") {
                    let parts: Vec<&str> = lower_with.splitn(2, " WITH ").collect();
                    if parts.len() == 2 {
                        let lic = Self::canonicalize_spdx_id(parts[0]);
                        let exc_raw = parts[1].trim();
                        let exc = if exc_raw.eq_ignore_ascii_case("llvm-exception") {
                            "LLVM-exception".to_string()
                        } else {
                            exc_raw.to_string()
                        };
                        return format!("{} WITH {}", lic, exc);
                    }
                }
                t.to_string()
            }
        }
    }

    /// Normalizes and canonicalizes SPDX license expressions:
    /// - Normalizes legacy slash ('/') and pipe ('|') delimiters to standard 'OR'
    /// - Sorts disjunctive terms alphabetically to deduplicate order variations (e.g. 'Apache-2.0 OR MIT')
    /// - Preserves nested expressions, parentheses, and AND conjunctions
    pub fn normalize_license_expression(raw: &str) -> String {
        let clean = raw.trim();
        if clean.is_empty()
            || clean.eq_ignore_ascii_case("unknown")
            || clean.eq_ignore_ascii_case("none")
            || clean.eq_ignore_ascii_case("null")
            || clean.eq_ignore_ascii_case("noassertion")
        {
            return "UNKNOWN".to_string();
        }

        // Pre-clean legacy Apache slashes
        let mut text = clean
            .replace("Apache/2.0", "Apache-2.0")
            .replace("apache/2.0", "Apache-2.0");

        // Convert legacy slash notation and pipe notation to standard SPDX boolean operator OR
        text = text
            .replace(" / ", " OR ")
            .replace('/', " OR ")
            .replace(" | ", " OR ");

        // Normalize boolean operators case-insensitively
        let re_and = regex::Regex::new(r"(?i)\s+and\s+|\s+&\s+").unwrap();
        text = re_and.replace_all(&text, " AND ").to_string();

        let re_or = regex::Regex::new(r"(?i)\s+or\s+").unwrap();
        text = re_or.replace_all(&text, " OR ").to_string();

        let re_with = regex::Regex::new(r"(?i)\s+with\s+").unwrap();
        text = re_with.replace_all(&text, " WITH ").to_string();

        Self::normalize_expr_ast(&text)
    }

    fn normalize_expr_ast(expr: &str) -> String {
        let clean = expr.trim();
        if clean.is_empty() {
            return String::new();
        }

        // Fast path: pure disjunctive OR expression without parentheses or conjunctions
        if !clean.contains(" AND ") && !clean.contains('(') {
            let mut parts: Vec<String> = clean
                .split(" OR ")
                .map(|p| Self::canonicalize_spdx_id(p.trim()))
                .filter(|p| !p.is_empty())
                .collect();
            parts.sort();
            parts.dedup();
            return parts.join(" OR ");
        }

        let and_parts = Self::split_top_level(clean, " AND ");
        if and_parts.len() > 1 {
            let norm_parts: Vec<String> = and_parts
                .iter()
                .map(|p| {
                    let unwrapped = Self::unwrap_parens(p);
                    if unwrapped != p.trim() {
                        format!("({})", Self::normalize_expr_ast(unwrapped))
                    } else {
                        Self::normalize_expr_ast(p)
                    }
                })
                .collect();
            return norm_parts.join(" AND ");
        }

        let or_parts = Self::split_top_level(clean, " OR ");
        if or_parts.len() > 1 {
            let mut norm_parts: Vec<String> = or_parts
                .iter()
                .map(|p| {
                    let unwrapped = Self::unwrap_parens(p);
                    if unwrapped != p.trim() {
                        format!("({})", Self::normalize_expr_ast(unwrapped))
                    } else {
                        Self::normalize_expr_ast(p)
                    }
                })
                .collect();
            norm_parts.sort();
            norm_parts.dedup();
            return norm_parts.join(" OR ");
        }

        let unwrapped = Self::unwrap_parens(clean);
        if unwrapped != clean {
            return format!("({})", Self::normalize_expr_ast(unwrapped));
        }

        Self::canonicalize_spdx_id(clean)
    }

    fn split_top_level(expr: &str, op: &str) -> Vec<String> {
        let mut parts = Vec::new();
        let mut depth = 0;
        let mut last = 0;
        let bytes = expr.as_bytes();
        let op_len = op.len();

        let mut i = 0;
        while i < expr.len() {
            if bytes[i] == b'(' {
                depth += 1;
                i += 1;
            } else if bytes[i] == b')' {
                if depth > 0 {
                    depth -= 1;
                }
                i += 1;
            } else if depth == 0 && i + op_len <= expr.len() && &expr[i..i + op_len] == op {
                parts.push(expr[last..i].trim().to_string());
                i += op_len;
                last = i;
            } else {
                i += 1;
            }
        }
        if last < expr.len() {
            let rem = expr[last..].trim();
            if !rem.is_empty() {
                parts.push(rem.to_string());
            }
        }
        parts
    }

    fn unwrap_parens(mut s: &str) -> &str {
        s = s.trim();
        while s.starts_with('(') && s.ends_with(')') {
            let mut depth = 0;
            let mut full_wrap = true;
            for (idx, b) in s.bytes().enumerate() {
                if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth -= 1;
                    if depth == 0 && idx < s.len() - 1 {
                        full_wrap = false;
                        break;
                    }
                }
            }
            if full_wrap && depth == 0 {
                s = s[1..s.len() - 1].trim();
            } else {
                break;
            }
        }
        s
    }

    pub fn categorize_license(raw: &str) -> CategorizedLicense {
        let normalized_id = Self::normalize_license_expression(raw);
        if normalized_id == "UNKNOWN" {
            return CategorizedLicense {
                id: "UNKNOWN".to_string(),
                category: LicenseCategory::Unknown,
                risk: LicenseCategory::Unknown.risk(),
                resolution_note: None,
            };
        }

        let (category, resolution_note) = Self::eval_license_expr(&normalized_id);
        CategorizedLicense {
            id: normalized_id,
            category,
            risk: category.risk(),
            resolution_note,
        }
    }

    fn eval_license_expr(expr: &str) -> (LicenseCategory, Option<String>) {
        let clean = Self::unwrap_parens(expr.trim());
        if clean.is_empty() || clean == "UNKNOWN" {
            return (LicenseCategory::Unknown, None);
        }

        // Top-level conjunction AND: all obligations apply (worst-case risk)
        let and_parts = Self::split_top_level(clean, " AND ");
        if and_parts.len() > 1 {
            let mut highest_cat = LicenseCategory::Permissive;
            for part in and_parts {
                let (part_cat, _) = Self::eval_license_expr(&part);
                if part_cat == LicenseCategory::StrongCopyleft {
                    highest_cat = LicenseCategory::StrongCopyleft;
                    break;
                } else if part_cat == LicenseCategory::WeakCopyleft {
                    if highest_cat != LicenseCategory::StrongCopyleft {
                        highest_cat = LicenseCategory::WeakCopyleft;
                    }
                } else if part_cat == LicenseCategory::Unknown
                    && highest_cat == LicenseCategory::Permissive
                {
                    highest_cat = LicenseCategory::Unknown;
                }
            }
            return (highest_cat, None);
        }

        // Top-level disjunction OR: licensee can choose the most permissive option
        let or_parts = Self::split_top_level(clean, " OR ");
        if or_parts.len() > 1 {
            let mut has_permissive = false;
            let mut has_weak = false;
            let mut has_strong = false;
            let mut has_unknown = false;

            for part in or_parts {
                let (part_cat, _) = Self::eval_license_expr(&part);
                match part_cat {
                    LicenseCategory::Permissive => has_permissive = true,
                    LicenseCategory::WeakCopyleft => has_weak = true,
                    LicenseCategory::StrongCopyleft => has_strong = true,
                    LicenseCategory::Unknown => has_unknown = true,
                }
            }

            if has_permissive {
                let note = if has_weak || has_strong {
                    Some("Multi-licensed (OR); permissive option chosen under commercial compliance policy".to_string())
                } else {
                    None
                };
                return (LicenseCategory::Permissive, note);
            } else if has_weak {
                return (LicenseCategory::WeakCopyleft, None);
            } else if has_strong {
                return (LicenseCategory::StrongCopyleft, None);
            } else if has_unknown {
                return (LicenseCategory::Unknown, None);
            }
        }

        // Base single license classification
        let single_cat = Self::classify_single_license(clean);
        (single_cat, None)
    }

    fn classify_single_license(token: &str) -> LicenseCategory {
        let clean = token.trim().to_lowercase();
        if clean.is_empty()
            || clean == "unknown"
            || clean == "none"
            || clean == "null"
            || clean == "noassertion"
        {
            return LicenseCategory::Unknown;
        }

        // Weak Copyleft (must check before Strong because LGPL contains "gpl")
        let weak_indicators = ["lgpl", "mpl", "epl", "cddl"];
        if weak_indicators.iter().any(|k| clean.contains(k)) {
            return LicenseCategory::WeakCopyleft;
        }

        // Strong Copyleft
        let strong_indicators = ["gpl", "agpl", "sspl", "eupl", "cc-by-sa", "osl"];
        if strong_indicators.iter().any(|k| clean.contains(k)) {
            return LicenseCategory::StrongCopyleft;
        }

        // Permissive
        let permissive_indicators = [
            "mit",
            "apache",
            "asl",
            "bsd",
            "0bsd",
            "isc",
            "cc0",
            "unlicense",
            "artistic",
            "zlib",
            "unicode",
            "bsl",
            "boost",
            "cdla-permissive",
            "mit-0",
            "openssl",
            "curl",
            "libpng",
            "public-domain",
            "blessing",
            "bzip2",
        ];
        if permissive_indicators.iter().any(|k| clean.contains(k)) {
            return LicenseCategory::Permissive;
        }

        LicenseCategory::Unknown
    }

    pub fn scan_graph_licenses(dep_graph: &DepGraph, project_dir: &Path) -> LicenseAudit {
        Self::scan_graph_licenses_with_overrides(dep_graph, project_dir, None)
    }

    pub fn scan_graph_licenses_with_overrides(
        dep_graph: &DepGraph,
        project_dir: &Path,
        overrides: Option<&HashMap<String, String>>,
    ) -> LicenseAudit {
        let base_dir = if project_dir.is_file() {
            project_dir.parent().unwrap_or(project_dir)
        } else {
            project_dir
        };

        let packages = dep_graph.get_all_pkgs();
        let mut results = Vec::new();
        let mut summary = LicenseSummary {
            total: packages.len(),
            ..Default::default()
        };

        let lockfile_licenses = Self::read_lockfile_licenses(base_dir);

        for pkg in &packages {
            let key_with_ver = format!("{}@{}", pkg.name, pkg.version);
            let raw_license = overrides
                .and_then(|ov| ov.get(&key_with_ver).or_else(|| ov.get(&pkg.name)))
                .cloned()
                .or_else(|| lockfile_licenses.get(&key_with_ver).cloned())
                .or_else(|| lockfile_licenses.get(&pkg.name).cloned())
                .or_else(|| Self::find_package_json_license(base_dir, &pkg.name))
                .or_else(|| {
                    if pkg.ecosystem.eq_ignore_ascii_case("go") {
                        Self::find_go_mod_cache_license(&pkg.name, &pkg.version)
                    } else {
                        None
                    }
                })
                .or_else(|| Self::resolve_fallback_license(&pkg.name, &pkg.ecosystem))
                .unwrap_or_else(|| "UNKNOWN".to_string());

            let cat = Self::categorize_license(&raw_license);
            match cat.category {
                LicenseCategory::Permissive => summary.permissive += 1,
                LicenseCategory::WeakCopyleft => summary.weak_copyleft += 1,
                LicenseCategory::StrongCopyleft => summary.strong_copyleft += 1,
                LicenseCategory::Unknown => summary.unknown += 1,
            }

            // Trace dependency ancestry chain from root to this package
            let dep_path = dep_graph
                .pkg_paths_to_root(&pkg.id, 1)
                .into_iter()
                .next()
                .and_then(|path| {
                    if path.len() >= 2 {
                        Some(
                            path.iter()
                                .map(|p| p.name.as_str())
                                .collect::<Vec<_>>()
                                .join(" -> "),
                        )
                    } else if path.len() == 1 {
                        Some(format!("{} (direct)", path[0].name))
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if let Some(root_node) = dep_graph.nodes.get(&dep_graph.root_node_id) {
                        for dep_node_id in &root_node.deps {
                            if let Some(dep_node) = dep_graph.nodes.get(dep_node_id) {
                                if dep_node.pkg_id.starts_with(&format!("{}@", pkg.name))
                                    || dep_node.pkg_id == pkg.name
                                {
                                    return Some(format!(
                                        "{} -> {}",
                                        dep_graph.root_pkg.name, pkg.name
                                    ));
                                }
                            }
                        }
                    }
                    None
                });

            results.push(PackageLicenseResult {
                package: pkg.name.clone(),
                version: pkg.version.clone(),
                ecosystem: pkg.ecosystem.clone(),
                license: cat.id,
                category: cat.category,
                risk: cat.risk,
                dep_path,
                resolution_note: cat.resolution_note,
            });
        }

        // Sort by risk score (Strong Copyleft first, then Weak Copyleft, then Unknown)
        results.sort_by_key(|b| std::cmp::Reverse(b.risk.score));

        LicenseAudit { summary, results }
    }

    /// Validates and builds a safe npm registry metadata URL for a package/version.
    /// Rejects path-traversal, query, or fragment characters.
    pub fn build_npm_registry_license_url(name: &str, version: &str) -> Option<String> {
        let valid_name = !name.is_empty()
            && !name.contains("..")
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '@'));
        let valid_ver = !version.is_empty()
            && !version.contains("..")
            && version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
        if !valid_name || !valid_ver {
            return None;
        }
        let encoded_name = if name.starts_with('@') {
            name.replacen('/', "%2f", 1)
        } else {
            name.to_string()
        };
        Some(format!(
            "https://registry.npmjs.org/{}/{}",
            encoded_name, version
        ))
    }

    /// Extracts an SPDX license string from an npm registry version JSON object.
    pub fn extract_license_from_npm_json(data: &Value) -> Option<String> {
        if let Some(lic) = data.get("license") {
            if let Some(s) = lic.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
            if let Some(t) = lic.get("type").and_then(|s| s.as_str()) {
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        if let Some(licenses) = data.get("licenses").and_then(|l| l.as_array()) {
            if let Some(first) = licenses.first() {
                if let Some(t) = first.get("type").and_then(|s| s.as_str()) {
                    let trimmed = t.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
                if let Some(s) = first.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
        None
    }

    /// Resolves missing npm package licenses from local cache (`npm_licenses_v1.json`)
    /// and, when `offline == false`, from `https://registry.npmjs.org/<pkg>/<ver>` with bounded concurrency.
    pub async fn fetch_missing_npm_licenses(
        dep_graph: &DepGraph,
        project_dir: &Path,
        offline: bool,
    ) -> HashMap<String, String> {
        let base_dir = if project_dir.is_file() {
            project_dir.parent().unwrap_or(project_dir)
        } else {
            project_dir
        };

        let lockfile_licenses = Self::read_lockfile_licenses(base_dir);
        let cache_dir = crate::scanner::paths::default_cache_dir();
        let cache_file = cache_dir.join("npm_licenses_v1.json");

        let mut cache: HashMap<String, String> = fs::read_to_string(&cache_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        let mut resolved: HashMap<String, String> = HashMap::new();
        let mut to_fetch: Vec<(String, String, String)> = Vec::new();

        for pkg in dep_graph.get_all_pkgs() {
            if !pkg.ecosystem.eq_ignore_ascii_case("npm") {
                continue;
            }
            let key = format!("{}@{}", pkg.name, pkg.version);
            if lockfile_licenses.contains_key(&key)
                || lockfile_licenses.contains_key(&pkg.name)
                || Self::find_package_json_license(base_dir, &pkg.name).is_some()
                || Self::resolve_fallback_license(&pkg.name, &pkg.ecosystem).is_some()
            {
                continue;
            }
            if let Some(cached) = cache.get(&key) {
                resolved.insert(key, cached.clone());
            } else if !offline {
                if let Some(url) = Self::build_npm_registry_license_url(&pkg.name, &pkg.version) {
                    to_fetch.push((key, url, pkg.name.clone()));
                }
            }
        }

        if to_fetch.is_empty() {
            return resolved;
        }

        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .connect_timeout(std::time::Duration::from_secs(2))
            .user_agent("vexa-sca/license-resolver")
            .build()
        else {
            return resolved;
        };

        let mut cache_updated = false;
        for chunk in to_fetch.chunks(24) {
            let mut join_set = tokio::task::JoinSet::new();
            for (key, url, _name) in chunk {
                let client_cl = client.clone();
                let key_cl = key.clone();
                let url_cl = url.clone();
                join_set.spawn(async move {
                    let resp = client_cl.get(&url_cl).send().await.ok()?;
                    if !resp.status().is_success() {
                        return None;
                    }
                    let json: Value = resp.json().await.ok()?;
                    let lic = Self::extract_license_from_npm_json(&json)?;
                    Some((key_cl, lic))
                });
            }
            while let Some(res) = join_set.join_next().await {
                if let Ok(Some((key, lic))) = res {
                    cache.insert(key.clone(), lic.clone());
                    resolved.insert(key, lic);
                    cache_updated = true;
                }
            }
        }

        if cache_updated {
            let _ = fs::create_dir_all(&cache_dir);
            if let Ok(serialized) = serde_json::to_string(&cache) {
                let _ = fs::write(&cache_file, serialized);
            }
        }

        resolved
    }

    /// Validates a PyPI package name and version before building a `https://pypi.org/pypi/...` URL
    /// to prevent path traversal or SSRF injection.
    pub fn build_pypi_license_url(name: &str, version: &str) -> Option<String> {
        let clean_name = name.trim();
        if clean_name.is_empty()
            || clean_name.contains("..")
            || !clean_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return None;
        }
        let clean_ver = version.trim();
        if !clean_ver.is_empty()
            && clean_ver != "*"
            && !clean_ver.eq_ignore_ascii_case("unresolved")
            && !clean_ver.contains("..")
            && clean_ver
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        {
            Some(format!(
                "https://pypi.org/pypi/{}/{}/json",
                clean_name, clean_ver
            ))
        } else {
            Some(format!("https://pypi.org/pypi/{}/json", clean_name))
        }
    }

    /// Extracts an SPDX-friendly license string from a PyPI JSON API response (`info`).
    pub fn extract_license_from_pypi_json(json: &Value) -> Option<String> {
        let info = json.get("info")?;

        // 1. Prefer PEP 639 `license_expression` when present
        if let Some(expr) = info.get("license_expression").and_then(|v| v.as_str()) {
            let trimmed = expr.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unknown") {
                return Some(trimmed.to_string());
            }
        }

        // 2. Check `classifiers` for OSI Approved license classifiers (more structured than free-form `info.license`)
        if let Some(classifiers) = info.get("classifiers").and_then(|v| v.as_array()) {
            let mut matched: Vec<&str> = Vec::new();
            for c in classifiers {
                if let Some(s) = c.as_str() {
                    if let Some(rest) = s.strip_prefix("License :: OSI Approved :: ") {
                        let mapped = match rest.trim() {
                            "MIT License" => Some("MIT"),
                            "BSD License" => Some("BSD-3-Clause"),
                            "Apache Software License" => Some("Apache-2.0"),
                            "ISC License (ISCL)" => Some("ISC"),
                            "Mozilla Public License 2.0 (MPL 2.0)" => Some("MPL-2.0"),
                            "Python Software Foundation License" => Some("PSF-2.0"),
                            "GNU Lesser General Public License v2 (LGPLv2)" => Some("LGPL-2.1"),
                            "GNU Lesser General Public License v3 (LGPLv3)" => Some("LGPL-3.0"),
                            "GNU General Public License v2 (GPLv2)" => Some("GPL-2.0"),
                            "GNU General Public License v3 (GPLv3)" => Some("GPL-3.0"),
                            "GNU Affero General Public License v3" => Some("AGPL-3.0"),
                            "The Unlicense (Unlicense)" => Some("Unlicense"),
                            "Zope Public License" => Some("ZPL-2.1"),
                            _ => None,
                        };
                        if let Some(m) = mapped {
                            matched.push(m);
                        }
                    }
                }
            }
            if !matched.is_empty() {
                matched.dedup();
                return Some(matched.join(" OR "));
            }
        }

        // 3. Fallback to `info.license` if short and non-empty
        if let Some(lic) = info.get("license").and_then(|v| v.as_str()) {
            let trimmed = lic.trim();
            if !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("unknown")
                && !trimmed.eq_ignore_ascii_case("none")
                && trimmed.len() <= 80
                && !trimmed.contains('\n')
            {
                return Some(trimmed.to_string());
            }
        }

        None
    }

    /// Resolves missing PyPI package licenses from local cache (`pypi_licenses_v1.json`)
    /// and, when `offline == false`, from `https://pypi.org/pypi/<pkg>/<ver>/json`.
    pub async fn fetch_missing_pypi_licenses(
        dep_graph: &DepGraph,
        _project_dir: &Path,
        offline: bool,
    ) -> HashMap<String, String> {
        let cache_dir = crate::scanner::paths::default_cache_dir();
        let cache_file = cache_dir.join("pypi_licenses_v1.json");

        let mut cache: HashMap<String, String> = fs::read_to_string(&cache_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        let mut resolved: HashMap<String, String> = HashMap::new();
        let mut to_fetch: Vec<(String, String, String)> = Vec::new();

        for pkg in dep_graph.get_all_pkgs() {
            if !pkg.ecosystem.eq_ignore_ascii_case("pypi") {
                continue;
            }
            let key = format!("{}@{}", pkg.name, pkg.version);
            if Self::resolve_fallback_license(&pkg.name, &pkg.ecosystem).is_some() {
                continue;
            }
            if let Some(cached) = cache.get(&key) {
                resolved.insert(key, cached.clone());
            } else if !offline {
                if let Some(url) = Self::build_pypi_license_url(&pkg.name, &pkg.version) {
                    to_fetch.push((key, url, pkg.name.clone()));
                }
            }
        }

        if to_fetch.is_empty() {
            return resolved;
        }

        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .connect_timeout(std::time::Duration::from_secs(2))
            .user_agent("vexa-sca/license-resolver")
            .build()
        else {
            return resolved;
        };

        let mut cache_updated = false;
        for chunk in to_fetch.chunks(24) {
            let mut join_set = tokio::task::JoinSet::new();
            for (key, url, name) in chunk {
                let client_cl = client.clone();
                let key_cl = key.clone();
                let url_cl = url.clone();
                let name_cl = name.clone();
                join_set.spawn(async move {
                    let resp = client_cl.get(&url_cl).send().await.ok()?;
                    let resp = if resp.status().is_success() {
                        resp
                    } else {
                        let fallback_url = Self::build_pypi_license_url(&name_cl, "*")?;
                        let r2 = client_cl.get(&fallback_url).send().await.ok()?;
                        if !r2.status().is_success() {
                            return None;
                        }
                        r2
                    };
                    let json: Value = resp.json().await.ok()?;
                    let lic = Self::extract_license_from_pypi_json(&json)?;
                    Some((key_cl, lic))
                });
            }
            while let Some(res) = join_set.join_next().await {
                if let Ok(Some((key, lic))) = res {
                    cache.insert(key.clone(), lic.clone());
                    resolved.insert(key, lic);
                    cache_updated = true;
                }
            }
        }

        if cache_updated {
            let _ = fs::create_dir_all(&cache_dir);
            if let Ok(serialized) = serde_json::to_string(&cache) {
                let _ = fs::write(&cache_file, serialized);
            }
        }

        resolved
    }

    fn read_lockfile_licenses(project_dir: &Path) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let base_dir = if project_dir.is_file() {
            project_dir.parent().unwrap_or(project_dir)
        } else {
            project_dir
        };

        // 1. Node.js (package-lock.json)
        let mut lock_files: Vec<std::path::PathBuf> = Vec::new();
        let root_lock = base_dir.join("package-lock.json");
        if root_lock.exists() {
            lock_files.push(root_lock);
        } else {
            // Find in subdirectories if base_dir has no top-level package-lock.json
            for p in crate::parsers::detector::discover_manifests(base_dir, 4) {
                if p.file_name().and_then(|n| n.to_str()) == Some("package-lock.json") {
                    lock_files.push(p);
                }
            }
        }

        for lock_path in lock_files {
            if let Ok(content) = fs::read_to_string(&lock_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&content) {
                    if let Some(pkgs) = val.get("packages").and_then(|p| p.as_object()) {
                        for (path, data) in pkgs {
                            let name = data
                                .get("name")
                                .and_then(|n| n.as_str())
                                .map(|s| s.to_string())
                                .or_else(|| {
                                    path.split("node_modules/").last().map(|s| s.to_string())
                                });
                            let version = data.get("version").and_then(|v| v.as_str());
                            if let (Some(n), Some(lic)) = (name, data.get("license")) {
                                let lic_str = lic.as_str().map(|s| s.to_string()).or_else(|| {
                                    lic.get("type")
                                        .and_then(|t| t.as_str())
                                        .map(|s| s.to_string())
                                });
                                if let Some(l) = lic_str {
                                    if let Some(v) = version {
                                        map.insert(format!("{}@{}", n, v), l.clone());
                                    }
                                    map.insert(n, l);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Cargo / Rust (root + nested workspaces/subprojects)
        let mut seen_cargo_dirs = std::collections::HashSet::new();
        let cargo_toml = base_dir.join("Cargo.toml");
        let cargo_lock = base_dir.join("Cargo.lock");
        if (cargo_toml.exists() || cargo_lock.exists())
            && seen_cargo_dirs.insert(base_dir.to_path_buf())
        {
            map.extend(Self::read_cargo_licenses(base_dir));
        }

        // 3. pnpm / Yarn / node_modules(.pnpm) / nested Cargo
        for p in crate::parsers::detector::discover_manifests(base_dir, 4) {
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            match fname {
                "Cargo.lock" | "Cargo.toml" => {
                    if let Some(dir) = p.parent() {
                        if seen_cargo_dirs.insert(dir.to_path_buf()) {
                            map.extend(Self::read_cargo_licenses(dir));
                        }
                    }
                }
                "pnpm-lock.yaml" | "pnpm-lock.yml" | "yarn.lock" => {
                    if let Some(dir) = p.parent() {
                        Self::read_node_modules_licenses(dir, &mut map);
                    }
                }
                "uv.lock" | "poetry.lock" => {
                    Self::read_python_toml_licenses(&p, &mut map);
                }
                "Pipfile.lock" => {
                    Self::read_pipfile_licenses(&p, &mut map);
                }
                "requirements.txt" => {
                    if let Some(dir) = p.parent() {
                        Self::read_python_dist_info_licenses(dir, &mut map);
                    }
                }
                "pom.xml" => {
                    Self::read_pom_xml_licenses(&p, &mut map);
                }
                "go.mod" | "go.sum" => {
                    if let Some(dir) = p.parent() {
                        Self::read_go_vendor_licenses(dir, &mut map);
                    }
                }
                _ => {}
            }
        }

        map
    }

    fn read_node_modules_licenses(dir: &Path, map: &mut HashMap<String, String>) {
        let nm = dir.join("node_modules");
        if !nm.is_dir() {
            return;
        }
        for entry in walkdir::WalkDir::new(&nm)
            .max_depth(5)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() && entry.file_name() == "package.json" {
                if let Ok(content) = fs::read_to_string(entry.path()) {
                    if let Ok(val) = serde_json::from_str::<Value>(&content) {
                        let name = val.get("name").and_then(|n| n.as_str());
                        let version = val.get("version").and_then(|v| v.as_str());
                        let lic = val
                            .get("license")
                            .and_then(|l| {
                                l.as_str()
                                    .or_else(|| l.get("type").and_then(|t| t.as_str()))
                            })
                            .map(|s| s.to_string());
                        if let (Some(n), Some(l)) = (name, lic) {
                            if let Some(v) = version {
                                map.insert(format!("{}@{}", n, v), l.clone());
                            }
                            map.entry(n.to_string()).or_insert(l);
                        }
                    }
                }
            }
        }
    }

    fn read_python_toml_licenses(lock_path: &Path, map: &mut HashMap<String, String>) {
        if let Ok(content) = fs::read_to_string(lock_path) {
            if let Ok(parsed) = toml::from_str::<toml::Value>(&content) {
                if let Some(packages) = parsed.get("package").and_then(|p| p.as_array()) {
                    for pkg in packages {
                        let name = pkg.get("name").and_then(|n| n.as_str());
                        let version = pkg.get("version").and_then(|v| v.as_str());
                        let license = pkg.get("license").and_then(|l| l.as_str());
                        if let (Some(n), Some(lic)) = (name, license) {
                            if let Some(v) = version {
                                map.insert(format!("{}@{}", n, v), lic.to_string());
                            }
                            map.insert(n.to_string(), lic.to_string());
                        }
                    }
                }
            }
        }
        if let Some(dir) = lock_path.parent() {
            let pyproj = dir.join("pyproject.toml");
            if let Ok(content) = fs::read_to_string(&pyproj) {
                if let Ok(parsed) = toml::from_str::<toml::Value>(&content) {
                    if let Some(proj) = parsed.get("project") {
                        let name = proj.get("name").and_then(|n| n.as_str());
                        let lic = proj.get("license").and_then(|l| {
                            l.as_str()
                                .or_else(|| l.get("text").and_then(|t| t.as_str()))
                        });
                        if let (Some(n), Some(l)) = (name, lic) {
                            map.entry(n.to_string()).or_insert_with(|| l.to_string());
                        }
                    }
                }
            }
            Self::read_python_dist_info_licenses(dir, map);
        }
    }

    fn read_pipfile_licenses(lock_path: &Path, map: &mut HashMap<String, String>) {
        if let Ok(content) = fs::read_to_string(lock_path) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&content) {
                for section in ["default", "develop"] {
                    if let Some(pkgs) = parsed.get(section).and_then(|s| s.as_object()) {
                        for (name, details) in pkgs {
                            if let Some(lic) = details.get("license").and_then(|l| l.as_str()) {
                                let ver = details
                                    .get("version")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .trim_start_matches("==");
                                if !ver.is_empty() {
                                    map.insert(format!("{}@{}", name, ver), lic.to_string());
                                }
                                map.insert(name.clone(), lic.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    fn read_python_dist_info_licenses(dir: &Path, map: &mut HashMap<String, String>) {
        for venv_name in [".venv", "venv", "site-packages"] {
            let venv = dir.join(venv_name);
            if !venv.is_dir() {
                continue;
            }
            for entry in walkdir::WalkDir::new(&venv)
                .max_depth(6)
                .into_iter()
                .flatten()
            {
                if entry.file_type().is_file() && entry.file_name() == "METADATA" {
                    if let Ok(content) = fs::read_to_string(entry.path()) {
                        let mut pkg_name = None;
                        let mut pkg_ver = None;
                        let mut license = None;
                        for line in content.lines() {
                            if let Some(n) = line.strip_prefix("Name: ") {
                                pkg_name = Some(n.trim().to_string());
                            } else if let Some(v) = line.strip_prefix("Version: ") {
                                pkg_ver = Some(v.trim().to_string());
                            } else if let Some(l) = line.strip_prefix("License: ") {
                                let trimmed = l.trim();
                                if !trimmed.is_empty() && trimmed != "UNKNOWN" {
                                    license = Some(trimmed.to_string());
                                }
                            } else if line.is_empty() {
                                break;
                            }
                        }
                        if let (Some(n), Some(lic)) = (pkg_name, license) {
                            if let Some(v) = pkg_ver {
                                map.insert(format!("{}@{}", n, v), lic.clone());
                            }
                            map.entry(n).or_insert(lic);
                        }
                    }
                }
            }
        }
    }

    fn read_pom_xml_licenses(pom_path: &Path, map: &mut HashMap<String, String>) {
        if let Ok(content) = fs::read_to_string(pom_path) {
            if let Ok(doc) = roxmltree::Document::parse(&content) {
                let root = doc.root_element();
                let group = root
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "groupId")
                    .and_then(|n| n.text())
                    .unwrap_or("com.example")
                    .trim();
                let artifact = root
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "artifactId")
                    .and_then(|n| n.text())
                    .unwrap_or("")
                    .trim();
                if let Some(licenses_node) = root
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "licenses")
                {
                    let mut lic_names = Vec::new();
                    for lic_node in licenses_node
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "license")
                    {
                        if let Some(name_node) = lic_node
                            .children()
                            .find(|n| n.is_element() && n.tag_name().name() == "name")
                        {
                            if let Some(txt) = name_node.text() {
                                lic_names.push(txt.trim().to_string());
                            }
                        }
                    }
                    if !lic_names.is_empty() && !artifact.is_empty() {
                        let joined = lic_names.join(" OR ");
                        map.insert(format!("{}:{}", group, artifact), joined.clone());
                        map.insert(artifact.to_string(), joined);
                    }
                }
            }
        }
    }

    fn detect_license_from_text(content: &str) -> Option<&'static str> {
        let upper = content.to_uppercase();
        if upper.contains("APACHE LICENSE") && upper.contains("VERSION 2.0") {
            Some("Apache-2.0")
        } else if upper.contains("PERMISSION IS HEREBY GRANTED, FREE OF CHARGE") {
            Some("MIT")
        } else if upper.contains("REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS") {
            if upper.contains("NEITHER THE NAME OF")
                || upper.contains("ENDORSE OR PROMOTE PRODUCTS")
            {
                Some("BSD-3-Clause")
            } else {
                Some("BSD-2-Clause")
            }
        } else if upper.contains("PERMISSION TO USE, COPY, MODIFY, AND/OR DISTRIBUTE THIS SOFTWARE")
        {
            Some("ISC")
        } else if upper.contains("MOZILLA PUBLIC LICENSE") {
            Some("MPL-2.0")
        } else if upper.contains("GNU LESSER GENERAL PUBLIC LICENSE") {
            Some("LGPL-3.0-only")
        } else if upper.contains("GNU GENERAL PUBLIC LICENSE") {
            Some("GPL-3.0-only")
        } else {
            None
        }
    }

    fn is_license_filename(name: &str) -> bool {
        let upper = name.to_uppercase();
        matches!(
            upper.as_str(),
            "LICENSE"
                | "LICENSE.TXT"
                | "LICENSE.MD"
                | "LICENSE.APACHE"
                | "LICENSE.MIT"
                | "COPYING"
                | "COPYING.TXT"
        )
    }

    fn encode_go_module_path(module_path: &str) -> String {
        let mut out = String::with_capacity(module_path.len());
        for ch in module_path.chars() {
            if ch.is_ascii_uppercase() {
                out.push('!');
                out.push(ch.to_ascii_lowercase());
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn resolve_go_mod_cache_dirs() -> Vec<std::path::PathBuf> {
        let mut dirs = Vec::new();
        if let Some(cache) = std::env::var_os("GOMODCACHE") {
            if !cache.is_empty() {
                dirs.push(std::path::PathBuf::from(cache));
            }
        }
        if let Some(gopath) = std::env::var_os("GOPATH") {
            for entry in std::env::split_paths(&gopath) {
                dirs.push(entry.join("pkg").join("mod"));
            }
        }
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            dirs.push(
                std::path::PathBuf::from(home)
                    .join("go")
                    .join("pkg")
                    .join("mod"),
            );
        }
        dirs
    }

    fn find_go_mod_cache_license(module_name: &str, version: &str) -> Option<String> {
        let encoded_mod = Self::encode_go_module_path(module_name);
        let ver_tag = if version.starts_with('v') {
            version.to_string()
        } else {
            format!("v{}", version)
        };
        let folder_name = format!("{}@{}", encoded_mod, ver_tag);
        let rel_path = folder_name.replace('/', std::path::MAIN_SEPARATOR_STR);

        for cache_root in Self::resolve_go_mod_cache_dirs() {
            let mod_dir = cache_root.join(&rel_path);
            if !mod_dir.is_dir() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(&mod_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                            if Self::is_license_filename(fname) {
                                if let Ok(content) = fs::read_to_string(&path) {
                                    if let Some(lic) = Self::detect_license_from_text(&content) {
                                        return Some(lic.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn read_go_vendor_licenses(dir: &Path, map: &mut HashMap<String, String>) {
        let vendor = dir.join("vendor");
        if !vendor.is_dir() {
            return;
        }
        for entry in walkdir::WalkDir::new(&vendor)
            .max_depth(5)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() {
                let fname = entry.file_name().to_string_lossy();
                if Self::is_license_filename(&fname) {
                    if let Ok(content) = fs::read_to_string(entry.path()) {
                        if let Some(lic) = Self::detect_license_from_text(&content) {
                            if let Some(pkg_dir) = entry.path().parent() {
                                if let Ok(rel) = pkg_dir.strip_prefix(&vendor) {
                                    let mod_name = rel.to_string_lossy().replace('\\', "/");
                                    map.insert(mod_name, lic.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn read_cargo_licenses(base_dir: &Path) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let cargo_toml = base_dir.join("Cargo.toml");

        // Strategy 1: Fast metadata extraction via `cargo metadata --format-version 1 --locked --offline`
        let mut cmd = std::process::Command::new("cargo");
        cmd.arg("metadata")
            .arg("--format-version")
            .arg("1")
            .arg("--locked")
            .arg("--offline");
        if cargo_toml.exists() {
            cmd.arg("--manifest-path").arg(&cargo_toml);
        } else {
            cmd.current_dir(base_dir);
        }

        if let Ok(output) = cmd.output() {
            if output.status.success() {
                if let Ok(val) = serde_json::from_slice::<Value>(&output.stdout) {
                    if let Some(packages) = val.get("packages").and_then(|p| p.as_array()) {
                        for pkg in packages {
                            let name = pkg.get("name").and_then(|n| n.as_str());
                            let version = pkg.get("version").and_then(|v| v.as_str());
                            let license = pkg
                                .get("license")
                                .and_then(|l| l.as_str())
                                .or_else(|| pkg.get("license_file").and_then(|l| l.as_str()));

                            if let (Some(n), Some(lic)) = (name, license) {
                                if let Some(v) = version {
                                    map.insert(format!("{}@{}", n, v), lic.to_string());
                                }
                                map.insert(n.to_string(), lic.to_string());
                            }
                        }
                        if !map.is_empty() {
                            return map;
                        }
                    }
                }
            }
        }

        // Strategy 2: Fallback to inspecting ~/.cargo/registry/src
        if let Some(cargo_home) = Self::find_cargo_home() {
            let reg_src = cargo_home.join("registry").join("src");
            if reg_src.is_dir() {
                if let Ok(entries) = fs::read_dir(&reg_src) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            Self::scan_crates_dir(&path, &mut map);
                        }
                    }
                }
            }
        }

        map
    }

    fn find_cargo_home() -> Option<std::path::PathBuf> {
        if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
            let p = std::path::PathBuf::from(cargo_home);
            if p.exists() {
                return Some(p);
            }
        }
        if let Ok(user_profile) = std::env::var("USERPROFILE") {
            let p = std::path::PathBuf::from(user_profile).join(".cargo");
            if p.exists() {
                return Some(p);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let p = std::path::PathBuf::from(home).join(".cargo");
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    fn scan_crates_dir(crates_dir: &Path, map: &mut HashMap<String, String>) {
        if let Ok(entries) = fs::read_dir(crates_dir) {
            for entry in entries.flatten() {
                let dir_path = entry.path();
                if dir_path.is_dir() {
                    let toml_path = dir_path.join("Cargo.toml");
                    if toml_path.exists() {
                        if let Ok(content) = fs::read_to_string(&toml_path) {
                            if let Some(lic) = Self::extract_license_from_toml(&content) {
                                let dir_name = entry.file_name().to_string_lossy().to_string();
                                if let Some((name, ver)) = dir_name.rsplit_once('-') {
                                    map.insert(format!("{}@{}", name, ver), lic.clone());
                                    map.entry(name.to_string()).or_insert_with(|| lic.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn extract_license_from_toml(content: &str) -> Option<String> {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("license") {
                let parts: Vec<&str> = trimmed.splitn(2, '=').collect();
                if parts.len() == 2 && parts[0].trim() == "license" {
                    let lic = parts[1].trim().trim_matches('"').trim_matches('\'').trim();
                    if !lic.is_empty() {
                        return Some(lic.to_string());
                    }
                }
            }
        }
        None
    }

    fn find_package_json_license(project_dir: &Path, pkg_name: &str) -> Option<String> {
        let base_dir = if project_dir.is_file() {
            project_dir.parent().unwrap_or(project_dir)
        } else {
            project_dir
        };
        let pkg_json = base_dir
            .join("node_modules")
            .join(pkg_name)
            .join("package.json");
        if !pkg_json.exists() {
            return None;
        }

        let content = fs::read_to_string(pkg_json).ok()?;
        let data: Value = serde_json::from_str(&content).ok()?;

        if let Some(lic) = data.get("license") {
            if let Some(s) = lic.as_str() {
                return Some(s.to_string());
            }
            if let Some(t) = lic.get("type").and_then(|s| s.as_str()) {
                return Some(t.to_string());
            }
        }
        if let Some(licenses) = data.get("licenses").and_then(|l| l.as_array()) {
            if let Some(first) = licenses.first() {
                if let Some(t) = first.get("type").and_then(|s| s.as_str()) {
                    return Some(t.to_string());
                }
                if let Some(s) = first.as_str() {
                    return Some(s.to_string());
                }
            }
        }

        None
    }

    pub fn resolve_fallback_license(name: &str, ecosystem: &str) -> Option<String> {
        let lower = name.to_lowercase();
        let eco_lower = ecosystem.to_lowercase();

        // 1. Go Ecosystem Well-Known Modules (where go.mod does not declare license fields)
        if eco_lower.contains("go") || lower.contains('/') || lower.contains('.') {
            if lower.starts_with("golang.org/x/") {
                return Some("BSD-3-Clause".to_string());
            }
            if lower.starts_with("cloud.google.com/go")
                || lower.starts_with("google.golang.org/")
                || lower.starts_with("go.opentelemetry.io/")
                || lower.starts_with("sigs.k8s.io/")
                || lower.starts_with("github.com/go-openapi/")
                || lower.starts_with("github.com/go-logr/")
                || lower.starts_with("github.com/google/renameio")
                || lower.starts_with("github.com/google/yamlfmt")
                || lower.starts_with("github.com/adguardteam/")
                || lower.starts_with("github.com/ti-mo/")
                || lower.starts_with("github.com/nytimes/gziphandler")
            {
                return Some("Apache-2.0".to_string());
            }
            if lower.starts_with("github.com/google/go-cmp")
                || lower.starts_with("github.com/julienschmidt/httprouter")
                || lower.starts_with("github.com/jessevdk/go-flags")
                || lower.starts_with("github.com/google/gopacket")
                || lower.starts_with("github.com/gopacket/gopacket")
                || lower.starts_with("github.com/miekg/dns")
                || lower.starts_with("github.com/fsnotify/fsnotify")
                || lower.starts_with("github.com/insomniacslk/dhcp")
                || lower.starts_with("github.com/pmezard/go-difflib")
                || lower.starts_with("mvdan.cc/")
                || lower.starts_with("github.com/rogpeppe/go-internal")
            {
                return Some("BSD-3-Clause".to_string());
            }
            if lower.starts_with("github.com/gin-gonic/")
                || lower.starts_with("github.com/gin-contrib/")
                || lower.starts_with("github.com/go-chi/")
                || lower.starts_with("github.com/mattn/go-sqlite3")
                || lower.starts_with("github.com/stretchr/testify")
                || lower.starts_with("github.com/stretchr/objx")
                || lower.starts_with("go.etcd.io/bbolt")
                || lower.starts_with("github.com/quic-go/")
                || lower.starts_with("github.com/c2h5oh/datasize")
                || lower.starts_with("github.com/digineo/go-ipset")
                || lower.starts_with("github.com/mdlayher/")
                || lower.starts_with("gopkg.in/natefinch/lumberjack")
                || lower.starts_with("github.com/sirupsen/logrus")
                || lower.starts_with("github.com/mitchellh/mapstructure")
                || lower.starts_with("github.com/burntsushi/toml")
                || lower.starts_with("github.com/cespare/xxhash")
                || lower.starts_with("github.com/bmatcuk/doublestar")
                || lower.starts_with("github.com/robfig/cron")
                || lower.starts_with("github.com/invopop/jsonschema")
                || lower.starts_with("github.com/felixge/httpsnoop")
                || lower.starts_with("github.com/ccojocar/zxcvbn-go")
                || lower.starts_with("github.com/gookit/color")
                || lower.starts_with("github.com/go-ping/ping")
            {
                return Some("MIT".to_string());
            }
            if lower.starts_with("github.com/bluele/gcache")
                || lower.starts_with("howett.net/plist")
                || lower.starts_with("github.com/pkg/errors")
            {
                return Some("BSD-2-Clause".to_string());
            }
            if lower.starts_with("github.com/davecgh/go-spew") {
                return Some("ISC".to_string());
            }
            if lower.starts_with("go.yaml.in/") || lower.starts_with("gopkg.in/yaml") {
                return Some("Apache-2.0".to_string());
            }
            if lower.starts_with("github.com/kardianos/service") {
                return Some("Zlib".to_string());
            }
        }

        // 2. npm / JavaScript Well-Known Ecosystem Scope Defaults
        if lower.starts_with("@babel/")
            || lower.starts_with("@types/")
            || lower.starts_with("@emotion/")
            || lower.starts_with("@floating-ui/")
            || lower.starts_with("@solid-primitives/")
            || lower.starts_with("@zag-js/")
            || lower.starts_with("@modular-forms/")
            || lower.starts_with("@solidjs/")
            || lower.starts_with("@swc/")
            || lower.starts_with("@ark-ui/")
            || lower.starts_with("@kurkle/")
            || lower == "recharts"
            || lower == "valibot"
            || lower == "uqr"
            || lower == "warning"
            || lower == "prop-types"
            || lower == "seroval"
            || lower == "seroval-plugins"
            || lower == "react-smooth"
            || lower == "react-is"
            || lower == "react-lifecycles-compat"
            || lower == "reduce-reducers"
            || lower == "react-input-autosize"
            || lower == "proxy-compare"
            || lower == "proxy-memoize"
            || lower == "perfect-freehand"
            || lower == "picocolors"
            || lower == "side-channel"
            || lower.starts_with("side-channel-")
        {
            return Some("MIT".to_string());
        }

        if lower.starts_with("@internationalized/") || lower == "typescript" {
            return Some("Apache-2.0".to_string());
        }

        if lower == "tslib" {
            return Some("0BSD".to_string());
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_license_categorization() {
        assert_eq!(
            LicenseScanner::categorize_license("MIT").category,
            LicenseCategory::Permissive
        );
        assert_eq!(
            LicenseScanner::categorize_license("Apache-2.0").category,
            LicenseCategory::Permissive
        );
        assert_eq!(
            LicenseScanner::categorize_license("BSD-3-Clause").category,
            LicenseCategory::Permissive
        );
        assert_eq!(
            LicenseScanner::categorize_license("ISC").category,
            LicenseCategory::Permissive
        );
        assert_eq!(
            LicenseScanner::categorize_license("MIT OR Apache-2.0").category,
            LicenseCategory::Permissive
        );
        assert_eq!(
            LicenseScanner::categorize_license("Unicode-3.0").category,
            LicenseCategory::Permissive
        );

        // SPDX normalization and deduplication
        let dual_slash = LicenseScanner::categorize_license("MIT/Apache-2.0");
        assert_eq!(dual_slash.id, "Apache-2.0 OR MIT");
        assert_eq!(dual_slash.category, LicenseCategory::Permissive);

        let dual_rev = LicenseScanner::categorize_license("MIT OR Apache-2.0");
        assert_eq!(dual_rev.id, "Apache-2.0 OR MIT");

        // Multi-license policy resolution transparency note
        let multi_or = LicenseScanner::categorize_license("MIT OR Apache-2.0 OR LGPL-2.1-or-later");
        assert_eq!(multi_or.category, LicenseCategory::Permissive);
        assert!(multi_or.resolution_note.is_some());

        let lgpl = LicenseScanner::categorize_license("LGPL-3.0");
        assert_eq!(lgpl.category, LicenseCategory::WeakCopyleft);
        assert_eq!(lgpl.risk.level, "MEDIUM");

        let mpl = LicenseScanner::categorize_license("MPL-2.0");
        assert_eq!(mpl.category, LicenseCategory::WeakCopyleft);
        assert_eq!(mpl.risk.level, "MEDIUM");

        let gpl = LicenseScanner::categorize_license("GPL-3.0");
        assert_eq!(gpl.category, LicenseCategory::StrongCopyleft);
        assert_eq!(gpl.risk.level, "HIGH");

        let agpl = LicenseScanner::categorize_license("AGPL-3.0");
        assert_eq!(agpl.category, LicenseCategory::StrongCopyleft);
        assert_eq!(agpl.risk.level, "HIGH");

        // Conjunction AND worst-case risk evaluation
        let conjunctive_gpl = LicenseScanner::categorize_license("MIT AND GPL-3.0");
        assert_eq!(conjunctive_gpl.category, LicenseCategory::StrongCopyleft);

        let conjunctive_lgpl = LicenseScanner::categorize_license("LGPL-3.0 AND MIT");
        assert_eq!(conjunctive_lgpl.category, LicenseCategory::WeakCopyleft);

        let conjunctive_permissive = LicenseScanner::categorize_license("Apache-2.0 AND ISC");
        assert_eq!(conjunctive_permissive.category, LicenseCategory::Permissive);
    }

    #[test]
    fn test_go_mod_cache_license_detection_cross_platform() {
        let temp_cache = std::env::temp_dir().join(format!(
            "vexa_gomodcache_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // Simulate Go's !uppercase encoding in GOMODCACHE
        let mod_dir = temp_cache
            .join("github.com")
            .join("!example-!org")
            .join("custompkg@v1.2.3");
        fs::create_dir_all(&mod_dir).unwrap();
        fs::write(
            mod_dir.join("LICENSE"),
            "Permission is hereby granted, free of charge, to any person obtaining a copy...",
        )
        .unwrap();

        let encoded = LicenseScanner::encode_go_module_path("github.com/Example-Org/custompkg");
        assert_eq!(encoded, "github.com/!example-!org/custompkg");

        let lic_path = mod_dir.join("LICENSE");
        let content = fs::read_to_string(&lic_path).unwrap();
        assert_eq!(
            LicenseScanner::detect_license_from_text(&content),
            Some("MIT")
        );

        let _ = fs::remove_dir_all(&temp_cache);
    }

    #[test]
    fn test_npm_registry_url_validation_and_license_extraction() {
        assert_eq!(
            LicenseScanner::build_npm_registry_license_url("@babel/core", "7.29.6").as_deref(),
            Some("https://registry.npmjs.org/@babel%2fcore/7.29.6")
        );
        assert_eq!(
            LicenseScanner::build_npm_registry_license_url("lodash", "4.17.21").as_deref(),
            Some("https://registry.npmjs.org/lodash/4.17.21")
        );
        assert!(LicenseScanner::build_npm_registry_license_url("../evil", "1.0.0").is_none());
        assert!(LicenseScanner::build_npm_registry_license_url("lodash?foo=1", "1.0.0").is_none());

        let v1: Value = serde_json::json!({ "name": "lodash", "license": "MIT" });
        assert_eq!(
            LicenseScanner::extract_license_from_npm_json(&v1).as_deref(),
            Some("MIT")
        );
        let v2: Value = serde_json::json!({ "licenses": [{ "type": "ISC" }] });
        assert_eq!(
            LicenseScanner::extract_license_from_npm_json(&v2).as_deref(),
            Some("ISC")
        );
    }

    #[test]
    fn test_pypi_registry_url_validation_and_license_extraction() {
        assert_eq!(
            LicenseScanner::build_pypi_license_url("django", "4.2").as_deref(),
            Some("https://pypi.org/pypi/django/4.2/json")
        );
        assert_eq!(
            LicenseScanner::build_pypi_license_url("requests", "*").as_deref(),
            Some("https://pypi.org/pypi/requests/json")
        );
        assert!(LicenseScanner::build_pypi_license_url("../evil", "1.0.0").is_none());
        assert!(LicenseScanner::build_pypi_license_url("django?foo=1", "4.2").is_none());

        let pep639: Value = serde_json::json!({
            "info": { "license_expression": "BSD-3-Clause" }
        });
        assert_eq!(
            LicenseScanner::extract_license_from_pypi_json(&pep639).as_deref(),
            Some("BSD-3-Clause")
        );

        let classifier: Value = serde_json::json!({
            "info": {
                "license": "",
                "classifiers": [
                    "License :: OSI Approved :: MIT License",
                    "Programming Language :: Python :: 3"
                ]
            }
        });
        assert_eq!(
            LicenseScanner::extract_license_from_pypi_json(&classifier).as_deref(),
            Some("MIT")
        );

        let fallback_lic: Value = serde_json::json!({
            "info": { "license": "Apache-2.0", "classifiers": [] }
        });
        assert_eq!(
            LicenseScanner::extract_license_from_pypi_json(&fallback_lic).as_deref(),
            Some("Apache-2.0")
        );
    }

    #[test]
    fn test_nested_cargo_workspace_license_collection() {
        let dir = std::env::temp_dir().join(format!(
            "vexa_nested_cargo_lic_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sub = dir.join("sub-crate");
        std::fs::create_dir_all(sub.join("src")).unwrap();
        std::fs::write(
            sub.join("Cargo.toml"),
            r#"[package]
name = "nested-demo"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"
"#,
        )
        .unwrap();
        std::fs::write(sub.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::write(
            sub.join("Cargo.lock"),
            r#"[[package]]
name = "nested-demo"
version = "0.1.0"
"#,
        )
        .unwrap();

        let map = LicenseScanner::read_lockfile_licenses(&dir);
        assert_eq!(
            map.get("nested-demo@0.1.0").map(|s| s.as_str()),
            Some("Apache-2.0")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
