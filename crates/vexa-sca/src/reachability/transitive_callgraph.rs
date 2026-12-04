#![forbid(unsafe_code)]

//! Inter-Procedural Transitive Call-Graph Reachability Engine (JS/TS `node_modules`).
//!
//! Traces multi-hop dependency chains (`app -> direct_dep -> ... -> vuln_pkg`) across
//! installed `node_modules` packages using real `oxc_parser` AST analysis:
//! 1. Verifies the first-party application imports `direct_dep` in non-test production code.
//! 2. Walks each intermediate package hop in `node_modules` (bounded by file count, file size,
//!    and symlink-safe traversal) verifying `hop_i` imports `hop_{i+1}`.
//! 3. On the final parent hop (`hop_{k-1} -> vuln_pkg`), verifies via AST that `hop_{k-1}`
//!    imports `vuln_pkg` AND invokes a vulnerable target symbol.
//! 4. Returns traceable multi-hop `CallSite` records; never suppresses or claims `Unreachable`
//!    when `node_modules` is absent or incomplete.

use crate::reachability::js_ast_analyzer::{analyze_file, source_type_for_path};
use crate::reachability::workspace_index::WorkspaceAstIndex;
use crate::types::{CallSite, VulnerabilityFinding};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const MAX_FILES_PER_PACKAGE: usize = 40;
const MAX_FILE_BYTES: u64 = 512 * 1024; // 512 KB
const MAX_HOP_DEPTH: usize = 5;

/// Strips `@version` from a dependency path segment while preserving scoped packages (`@scope/pkg@1.2.3`).
pub fn strip_version_from_segment(segment: &str) -> String {
    let trimmed = segment.trim();
    if let Some(rest) = trimmed.strip_prefix('@') {
        if let Some(at_pos) = rest.find('@') {
            return format!("@{}", &rest[..at_pos]);
        }
        return trimmed.to_string();
    }
    trimmed
        .split_once('@')
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| trimmed.to_string())
}

fn resolve_package_dir(
    source_dir: &Path,
    pkg_name: &str,
    parent_dir: Option<&Path>,
) -> Option<PathBuf> {
    // Prefer nested node_modules inside parent package if present, else hoisted root node_modules
    if let Some(pdir) = parent_dir {
        let nested = pdir.join("node_modules").join(pkg_name);
        if nested.is_dir() {
            return Some(nested);
        }
    }
    let hoisted = source_dir.join("node_modules").join(pkg_name);
    if hoisted.is_dir() {
        return Some(hoisted);
    }
    None
}

fn is_js_source_file(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("js" | "cjs" | "mjs" | "ts" | "mts" | "cts" | "jsx" | "tsx")
    )
}

fn collect_pkg_source_files(pkg_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in WalkDir::new(pkg_dir)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir()
                && (name == "node_modules"
                    || name == "test"
                    || name == "tests"
                    || name == "__tests__"
                    || name == "examples"
                    || name == "docs"
                    || name.starts_with('.')))
        })
        .flatten()
    {
        if files.len() >= MAX_FILES_PER_PACKAGE {
            break;
        }
        let path = entry.path();
        if !path.is_file() || !is_js_source_file(path) {
            continue;
        }
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".d.ts") || n.ends_with(".min.js"))
        {
            continue;
        }
        if let Ok(meta) = fs::metadata(path) {
            if meta.len() <= MAX_FILE_BYTES {
                files.push(path.to_path_buf());
            }
        }
    }
    files
}

fn package_imports_next_hop(pkg_dir: &Path, next_pkg: &str) -> bool {
    for file in collect_pkg_source_files(pkg_dir) {
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        if !content.contains(next_pkg) {
            continue;
        }
        let Some(st) = source_type_for_path(&file) else {
            continue;
        };
        let analysis = analyze_file(&content, st, next_pkg, None);
        if analysis.is_imported {
            return true;
        }
    }
    false
}

/// Traces transitive JS/TS call chains for `vuln` through installed `node_modules`.
/// Returns confirmed multi-hop `CallSite` entries if an unbroken AST import+call chain
/// from first-party production source to `vuln.package` calling `target_functions` exists.
pub fn find_transitive_call_sites(
    source_dir: &Path,
    ast_index: &WorkspaceAstIndex,
    vuln: &VulnerabilityFinding,
    target_functions: &[String],
) -> Vec<CallSite> {
    if !vuln.is_transitive
        || target_functions.is_empty()
        || !vuln.ecosystem.eq_ignore_ascii_case("npm")
        || !source_dir.join("node_modules").is_dir()
    {
        return Vec::new();
    }

    let mut confirmed_sites: Vec<CallSite> = Vec::new();

    for path_chain in &vuln.paths {
        // Expect at least: [root_app, direct_parent, ..., vuln_pkg]
        if path_chain.len() < 3 || path_chain.len() - 1 > MAX_HOP_DEPTH {
            continue;
        }

        let hops: Vec<String> = path_chain[1..]
            .iter()
            .map(|seg| strip_version_from_segment(seg))
            .collect();
        if hops.len() < 2 {
            continue;
        }

        let direct_dep = &hops[0];
        let vuln_pkg = hops.last().unwrap();

        // Step 1: Confirm first-party production source imports `direct_dep`
        let app_uses_direct = ast_index.files.values().any(|f| {
            !f.is_test
                && f.external_imports
                    .keys()
                    .any(|imp| imp == direct_dep || imp.starts_with(&format!("{}/", direct_dep)))
        });
        if !app_uses_direct {
            continue;
        }

        // Step 2: Walk intermediate hops hop[0] -> hop[1] -> ... -> hop[k-2]
        let mut current_dir = resolve_package_dir(source_dir, direct_dep, None);
        let mut chain_connected = current_dir.is_some();

        for i in 0..(hops.len() - 2) {
            let Some(ref cur_dir) = current_dir else {
                chain_connected = false;
                break;
            };
            let next_hop = &hops[i + 1];
            if !package_imports_next_hop(cur_dir, next_hop) {
                chain_connected = false;
                break;
            }
            current_dir = resolve_package_dir(source_dir, next_hop, Some(cur_dir));
            if current_dir.is_none() {
                chain_connected = false;
                break;
            }
        }

        if !chain_connected {
            continue;
        }

        // Step 3: On the final parent hop, verify AST import of `vuln_pkg` AND invocation of a vulnerable symbol
        let Some(final_parent_dir) = current_dir else {
            continue;
        };
        let parent_chain_label = hops[..hops.len() - 1].join(" -> ");

        for file in collect_pkg_source_files(&final_parent_dir) {
            let Ok(content) = fs::read_to_string(&file) else {
                continue;
            };
            if !content.contains(vuln_pkg.as_str()) {
                continue;
            }
            let Some(st) = source_type_for_path(&file) else {
                continue;
            };
            let analysis = analyze_file(&content, st, vuln_pkg, Some(target_functions));
            if !analysis.is_imported {
                continue;
            }
            for (line, snippet, matched_fn, is_specific) in analysis.call_sites {
                if !is_specific {
                    continue;
                }
                let rel_file = file
                    .strip_prefix(source_dir)
                    .unwrap_or(&file)
                    .to_string_lossy()
                    .replace('\\', "/");
                confirmed_sites.push(CallSite {
                    file: rel_file,
                    line,
                    code: snippet,
                    matched_function: format!("{} -> {}", parent_chain_label, matched_fn),
                    is_specific_function_match: true,
                });
                if confirmed_sites.len() >= 3 {
                    return confirmed_sites;
                }
            }
        }
    }

    confirmed_sites
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{SeverityInfo, SeverityLevel};

    #[test]
    fn confirms_two_hop_transitive_call_site_via_oxc_ast() {
        let dir =
            std::env::temp_dir().join(format!("vexa-test-transitive-cg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("node_modules/express-jwt/lib")).unwrap();

        // First-party app imports express-jwt
        fs::write(
            dir.join("src/server.ts"),
            "import expressJwt from 'express-jwt';\nexport const auth = expressJwt({ secret: 's' });\n",
        )
        .unwrap();

        // Intermediate package express-jwt imports jsonwebtoken and calls jwt.verify()
        fs::write(
            dir.join("node_modules/express-jwt/lib/index.js"),
            "const jwt = require('jsonwebtoken');\nmodule.exports = function(opts) { return (req) => jwt.verify(req.token, opts.secret); };\n",
        )
        .unwrap();

        let ast_index = WorkspaceAstIndex::build(&dir, 1000);
        let vuln = VulnerabilityFinding {
            id: "GHSA-qwph-4952-7xr6".to_string(),
            cve: Some("CVE-2022-23540".to_string()),
            package: "jsonwebtoken".to_string(),
            version: "0.1.0".to_string(),
            ecosystem: "npm".to_string(),
            is_transitive: true,
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: None,
            },
            paths: vec![vec![
                "my-app@1.0.0".to_string(),
                "express-jwt@0.1.3".to_string(),
                "jsonwebtoken@0.1.0".to_string(),
            ]],
            ..Default::default()
        };

        let sites = find_transitive_call_sites(&dir, &ast_index, &vuln, &["verify".to_string()]);
        assert_eq!(sites.len(), 1);
        assert!(sites[0]
            .file
            .contains("node_modules/express-jwt/lib/index.js"));
        assert!(sites[0].matched_function.contains("express-jwt"));
        assert!(sites[0].matched_function.contains("verify"));

        // Non-called symbol must NOT match
        let no_sites = find_transitive_call_sites(&dir, &ast_index, &vuln, &["sign".to_string()]);
        assert!(no_sites.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
