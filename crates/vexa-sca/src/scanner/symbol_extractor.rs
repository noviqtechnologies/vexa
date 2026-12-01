#![forbid(unsafe_code)]

//! Dynamic Vulnerability-to-Symbol Extractor & `vuln_symbols_v1.json` Sync Engine.
//!
//! Eliminates reliance on tiny static symbol tables by:
//! 1. Extracting authoritative symbols from OSV `ecosystem_specific.imports`,
//!    `affected_functions`, `database_specific.functions`, and structured advisory prose.
//! 2. Parsing unified git/GitHub patch diffs (`@@ ... @@` hunk headers & changed function
//!    definitions) across JS/TS, Python, Go, and Rust.
//! 3. Atomically merging newly discovered symbols into `<cache_dir>/vuln_symbols_v1.json`
//!    (cross-OS safe temp-file + rename) and supporting remote sync via `VEXA_VULN_SYMBOLS_URL`.

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnSymbolEntry {
    pub advisory_id: String,
    pub symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnSymbolsCatalog {
    pub schema_version: u32,
    pub updated_at: String,
    pub entries: Vec<VulnSymbolEntry>,
}

static PROSE_FUNC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:function|method|helper|routine|api|handler|endpoint)\s+`([A-Za-z_][A-Za-z0-9_$.]{1,64})(?:\(\))?`|`([A-Za-z_][A-Za-z0-9_$.]{1,64})\(\)`"#,
    )
    .unwrap()
});

static HUNK_FN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})|(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\s*=\s*(?:async\s*)?\(|(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]{1,64})\s*\(|func\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]{1,64})\s*\(|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]{1,64})\s*[<(])"#,
    )
    .unwrap()
});

fn is_noisy_symbol(sym: &str) -> bool {
    let lower = sym.to_ascii_lowercase();
    if sym.len() < 2 || sym.len() > 64 {
        return true;
    }
    if lower.starts_with("test_") || lower.ends_with("_test") {
        return true;
    }
    matches!(
        lower.as_str(),
        "main"
            | "init"
            | "new"
            | "default"
            | "constructor"
            | "tostring"
            | "valueof"
            | "render"
            | "setup"
            | "teardown"
            | "index"
            | "exports"
            | "module"
            | "require"
            | "import"
            | "return"
            | "function"
            | "class"
            | "self"
            | "this"
            | "super"
    )
}

fn normalize_symbol(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_end_matches("()")
        .trim_start_matches("_.")
        .trim();
    let leaf = trimmed.rsplit('.').next().unwrap_or(trimmed).trim();
    if leaf.is_empty() || is_noisy_symbol(leaf) {
        return None;
    }
    if !leaf
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
    {
        return None;
    }
    Some(leaf.to_string())
}

/// Extracts vulnerable function/method/export names from an OSV advisory JSON record
/// across structured `ecosystem_specific`, `database_specific`, and high-precision prose callouts.
pub fn extract_symbols_from_osv_advisory(advisory: &Value) -> Vec<String> {
    let mut symbols: BTreeSet<String> = BTreeSet::new();

    if let Some(affected) = advisory.get("affected").and_then(|v| v.as_array()) {
        for aff in affected {
            if let Some(eco) = aff.get("ecosystem_specific") {
                if let Some(imports) = eco.get("imports").and_then(|v| v.as_array()) {
                    for imp in imports {
                        if let Some(syms) = imp.get("symbols").and_then(|v| v.as_array()) {
                            for s in syms.iter().filter_map(|x| x.as_str()) {
                                if let Some(norm) = normalize_symbol(s) {
                                    symbols.insert(norm);
                                }
                            }
                        }
                    }
                }
                for key in ["affected_functions", "functions", "symbols"] {
                    if let Some(arr) = eco.get(key).and_then(|v| v.as_array()) {
                        for s in arr.iter().filter_map(|x| x.as_str()) {
                            if let Some(norm) = normalize_symbol(s) {
                                symbols.insert(norm);
                            }
                        }
                    }
                }
            }
            if let Some(db) = aff.get("database_specific") {
                for key in ["affected_functions", "functions", "symbols"] {
                    if let Some(arr) = db.get(key).and_then(|v| v.as_array()) {
                        for s in arr.iter().filter_map(|x| x.as_str()) {
                            if let Some(norm) = normalize_symbol(s) {
                                symbols.insert(norm);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(db) = advisory.get("database_specific") {
        for key in ["affected_functions", "functions", "symbols"] {
            if let Some(arr) = db.get(key).and_then(|v| v.as_array()) {
                for s in arr.iter().filter_map(|x| x.as_str()) {
                    if let Some(norm) = normalize_symbol(s) {
                        symbols.insert(norm);
                    }
                }
            }
        }
    }

    // High-precision prose extraction when structured fields are empty
    if symbols.is_empty() {
        for field in ["summary", "details"] {
            if let Some(text) = advisory.get(field).and_then(|v| v.as_str()) {
                for cap in PROSE_FUNC_RE.captures_iter(text) {
                    let matched = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str());
                    if let Some(raw) = matched {
                        if let Some(norm) = normalize_symbol(raw) {
                            symbols.insert(norm);
                        }
                    }
                }
            }
        }
    }

    symbols.into_iter().collect()
}

/// Extracts patched function/method names from a unified git diff (`@@ ... @@` hunk context
/// and modified `+`/`-` function declarations) across JS/TS, Python, Go, and Rust.
/// Ignores test files automatically so test helpers never pollute reachability symbol maps.
pub fn extract_symbols_from_unified_diff(diff_text: &str) -> Vec<String> {
    let mut symbols: BTreeSet<String> = BTreeSet::new();
    let mut in_test_file = false;

    for line in diff_text.lines() {
        if let Some(path) = line
            .strip_prefix("+++ b/")
            .or_else(|| line.strip_prefix("diff --git a/"))
        {
            let lower = path.to_ascii_lowercase();
            in_test_file = lower.contains("/test/")
                || lower.contains("/tests/")
                || lower.contains("__tests__")
                || lower.contains(".test.")
                || lower.contains(".spec.")
                || lower.ends_with("_test.go")
                || lower.ends_with("_test.py")
                || lower.starts_with("test_");
            continue;
        }
        if in_test_file {
            continue;
        }

        let inspect_slice = if let Some(rest) = line.strip_prefix("@@") {
            // Take hunk context after the closing "@@"
            rest.split_once("@@").map(|(_, ctx)| ctx).unwrap_or("")
        } else if (line.starts_with('+') && !line.starts_with("+++"))
            || (line.starts_with('-') && !line.starts_with("---"))
        {
            &line[1..]
        } else {
            continue;
        };

        for cap in HUNK_FN_RE.captures_iter(inspect_slice) {
            for idx in 1..=5 {
                if let Some(m) = cap.get(idx) {
                    if let Some(norm) = normalize_symbol(m.as_str()) {
                        symbols.insert(norm);
                    }
                }
            }
        }
    }

    symbols.into_iter().collect()
}

/// Atomically merges newly discovered `(advisory_id -> symbols)` into
/// `<cache_dir>/vuln_symbols_v1.json` so `ReachabilityEngine` benefits on subsequent scans.
pub fn persist_discovered_symbols(
    cache_dir: &Path,
    discovered: &[(String, Vec<String>)],
    source_tag: &str,
) -> Result<usize, String> {
    if discovered.is_empty() {
        return Ok(0);
    }

    let target = cache_dir.join("vuln_symbols_v1.json");
    let mut merged: BTreeMap<String, (BTreeSet<String>, Option<String>)> = BTreeMap::new();

    if let Ok(raw) = fs::read_to_string(&target) {
        if let Ok(existing) = serde_json::from_str::<VulnSymbolsCatalog>(&raw) {
            for e in existing.entries {
                let entry = merged
                    .entry(e.advisory_id)
                    .or_insert_with(|| (BTreeSet::new(), e.source));
                entry.0.extend(e.symbols);
            }
        }
    }

    let mut added_count = 0usize;
    for (id, syms) in discovered {
        if id.trim().is_empty() || syms.is_empty() {
            continue;
        }
        let entry = merged
            .entry(id.trim().to_string())
            .or_insert_with(|| (BTreeSet::new(), Some(source_tag.to_string())));
        for s in syms {
            if entry.0.insert(s.clone()) {
                added_count += 1;
            }
        }
    }

    if added_count == 0 && target.exists() {
        return Ok(0);
    }

    let catalog = VulnSymbolsCatalog {
        schema_version: 1,
        updated_at: Utc::now().to_rfc3339(),
        entries: merged
            .into_iter()
            .map(|(advisory_id, (syms, source))| VulnSymbolEntry {
                advisory_id,
                symbols: syms.into_iter().collect(),
                source,
            })
            .collect(),
    };

    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create cache dir: {e}"))?;
    }
    let json = serde_json::to_string_pretty(&catalog)
        .map_err(|e| format!("Failed to serialize vuln_symbols_v1.json: {e}"))?;
    let tmp = target.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("Failed to write temp symbol catalog: {e}"))?;
    fs::rename(&tmp, &target).map_err(|e| format!("Failed to commit symbol catalog: {e}"))?;
    Ok(added_count)
}

/// Synchronizes `vuln_symbols_v1.json` from an HTTPS feed URL (supports either a raw
/// `VulnSymbolsCatalog` JSON or an Ed25519-signed `OfflineDbEnvelope` bundle).
pub async fn sync_symbols_from_url(
    url: &str,
    cache_dir: &Path,
    client: &reqwest::Client,
) -> Result<usize, String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") {
        return Err("Symbol sync URL must use https://".to_string());
    }
    let resp = client
        .get(trimmed)
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("Failed to fetch symbol catalog: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Symbol sync HTTP error: {}", resp.status()));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| format!("Failed to read symbol catalog body: {e}"))?;

    // If signed envelope, verify Ed25519 signature first
    let payload_str = if body.contains("\"signature_ed25519_hex\"") {
        let (_verified, env) =
            crate::cloud::OfflineBundleVerifier::verify_bundle_content(&body, None)?;
        env.payload_json
    } else {
        body
    };

    let catalog: VulnSymbolsCatalog = serde_json::from_str(&payload_str)
        .map_err(|e| format!("Invalid vuln_symbols_v1.json payload: {e}"))?;
    let pairs: Vec<(String, Vec<String>)> = catalog
        .entries
        .into_iter()
        .map(|e| (e.advisory_id, e.symbols))
        .collect();
    persist_discovered_symbols(cache_dir, &pairs, "remote-sync")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_symbols_from_osv_structured_and_prose() {
        let structured = json!({
            "id": "GO-2025-1234",
            "affected": [{
                "ecosystem_specific": {
                    "imports": [{ "path": "net/http", "symbols": ["ListenAndServe", "Server.Serve"] }]
                }
            }]
        });
        let syms = extract_symbols_from_osv_advisory(&structured);
        assert!(syms.contains(&"ListenAndServe".to_string()));
        assert!(syms.contains(&"Serve".to_string()));

        let prose = json!({
            "id": "GHSA-test-1234",
            "summary": "Prototype pollution in the `zipObjectDeep()` function",
            "details": "Calling `_.mergeWith()` with untrusted keys leads to pollution."
        });
        let prose_syms = extract_symbols_from_osv_advisory(&prose);
        assert!(prose_syms.contains(&"zipObjectDeep".to_string()));
        assert!(prose_syms.contains(&"mergeWith".to_string()));
    }

    #[test]
    fn extracts_patched_symbols_from_unified_diff_and_skips_tests() {
        let diff = r#"
diff --git a/src/parser.js b/src/parser.js
@@ -40,6 +40,8 @@ export function parseHeaders(input) {
+  export const sanitizeHeaderValue = (v) => v.trim();
diff --git a/src/utils.py b/src/utils.py
@@ -10,4 +10,5 @@ def load_yaml_safe(stream):
-def unsafe_eval_node(node):
diff --git a/tests/parser.test.js b/tests/parser.test.js
@@ -1,4 +1,5 @@ function helperOnlyInTests() {
+function test_should_be_ignored() {}
"#;
        let syms = extract_symbols_from_unified_diff(diff);
        assert!(syms.contains(&"parseHeaders".to_string()));
        assert!(syms.contains(&"sanitizeHeaderValue".to_string()));
        assert!(syms.contains(&"load_yaml_safe".to_string()));
        assert!(syms.contains(&"unsafe_eval_node".to_string()));
        assert!(!syms.contains(&"helperOnlyInTests".to_string()));
        assert!(!syms.contains(&"test_should_be_ignored".to_string()));
    }

    #[test]
    fn persists_and_merges_vuln_symbols_atomically() {
        let dir = std::env::temp_dir().join("vexa_symbol_extractor_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let added = persist_discovered_symbols(
            &dir,
            &[("CVE-2026-1111".to_string(), vec!["parseUrl".to_string()])],
            "osv-live",
        )
        .unwrap();
        assert_eq!(added, 1);

        let added2 = persist_discovered_symbols(
            &dir,
            &[(
                "CVE-2026-1111".to_string(),
                vec!["parseUrl".to_string(), "normalizePath".to_string()],
            )],
            "diff-harvest",
        )
        .unwrap();
        assert_eq!(added2, 1);

        let raw = fs::read_to_string(dir.join("vuln_symbols_v1.json")).unwrap();
        let cat: VulnSymbolsCatalog = serde_json::from_str(&raw).unwrap();
        assert_eq!(cat.entries.len(), 1);
        assert_eq!(cat.entries[0].symbols.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
