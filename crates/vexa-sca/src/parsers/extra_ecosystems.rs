#![forbid(unsafe_code)]

//! Lockfile parsers for NuGet (`packages.lock.json`), RubyGems (`Gemfile.lock`),
//! PHP Packagist (`composer.lock`), and Bun (`bun.lock` JSONC).
//! All parsers enforce size and recursion-depth guards and build full `DepGraph`s.

use crate::core::dep_graph::{DepGraph, NodeInfo, PkgManagerInfo};
use crate::parsers::{check_json_depth, MAX_MANIFEST_SIZE_BYTES};
use crate::types::PkgInfo;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

fn read_bounded(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("Failed to read metadata for {}: {}", path.display(), e))?;
    if meta.len() as usize > MAX_MANIFEST_SIZE_BYTES {
        return Err(format!(
            "Manifest {} exceeds maximum size limit of {} MB",
            path.display(),
            MAX_MANIFEST_SIZE_BYTES / (1024 * 1024)
        ));
    }
    fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))
}

fn dir_project_name(path: &Path, fallback: &str) -> String {
    path.parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

/// Parses .NET NuGet `packages.lock.json` (version 1+).
pub struct NugetLockParser;

impl NugetLockParser {
    pub fn parse_file(path: &Path) -> Result<DepGraph, String> {
        let content = read_bounded(path)?;
        let root_name = dir_project_name(path, "dotnet-project");
        Self::parse_str(&content, &root_name)
    }

    pub fn parse_str(content: &str, root_name: &str) -> Result<DepGraph, String> {
        let val: Value = serde_json::from_str(content)
            .map_err(|e| format!("Invalid JSON in packages.lock.json: {}", e))?;
        check_json_depth(&val, 0)?;

        let root_pkg = PkgInfo::new(root_name, "0.0.0", "NuGet");
        let mut graph = DepGraph::new(
            root_pkg,
            PkgManagerInfo {
                name: "nuget".to_string(),
                version: val
                    .get("version")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "1".to_string()),
            },
        );

        let Some(deps_by_tfm) = val.get("dependencies").and_then(|v| v.as_object()) else {
            return Ok(graph);
        };

        let mut pkg_node_ids: HashMap<String, String> = HashMap::new();
        let mut pending_edges: Vec<(String, Vec<String>)> = Vec::new();
        let mut direct_nodes: HashSet<String> = HashSet::new();

        for (_tfm, pkgs_val) in deps_by_tfm {
            let Some(pkgs_obj) = pkgs_val.as_object() else {
                continue;
            };
            for (pkg_name, info) in pkgs_obj {
                let dep_type = info
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("Direct");
                if dep_type.eq_ignore_ascii_case("Project") {
                    continue;
                }
                let Some(resolved) = info.get("resolved").and_then(|v| v.as_str()) else {
                    continue;
                };
                let integrity = info
                    .get("contentHash")
                    .and_then(|v| v.as_str())
                    .map(|h| format!("sha512-{}", h));

                let pkg_info = PkgInfo::new(pkg_name, resolved, "NuGet");
                let node_id = format!("nuget:{}@{}", pkg_name.to_ascii_lowercase(), resolved);
                if graph.get_node(&node_id).is_none() {
                    graph.add_pkg(pkg_info.clone());
                    graph.add_node(
                        node_id.clone(),
                        pkg_info.id,
                        NodeInfo {
                            scope: "prod".to_string(),
                            path: None,
                            integrity,
                        },
                    );
                }
                pkg_node_ids.insert(pkg_name.to_ascii_lowercase(), node_id.clone());

                if dep_type.eq_ignore_ascii_case("Direct") {
                    direct_nodes.insert(node_id.clone());
                }

                if let Some(sub_deps) = info.get("dependencies").and_then(|d| d.as_object()) {
                    let children: Vec<String> =
                        sub_deps.keys().map(|k| k.to_ascii_lowercase()).collect();
                    pending_edges.push((node_id, children));
                }
            }
        }

        let root_id = graph.root_node_id.clone();
        for d in direct_nodes {
            let _ = graph.add_edge(&root_id, &d);
        }
        for (parent_id, children) in pending_edges {
            for child_key in children {
                if let Some(child_id) = pkg_node_ids.get(&child_key) {
                    let _ = graph.add_edge(&parent_id, child_id);
                }
            }
        }

        Ok(graph)
    }
}

/// Parses Ruby Bundler `Gemfile.lock`.
pub struct RubyGemfileLockParser;

impl RubyGemfileLockParser {
    pub fn parse_file(path: &Path) -> Result<DepGraph, String> {
        let content = read_bounded(path)?;
        let root_name = dir_project_name(path, "ruby-project");
        Self::parse_str(&content, &root_name)
    }

    pub fn parse_str(content: &str, root_name: &str) -> Result<DepGraph, String> {
        let root_pkg = PkgInfo::new(root_name, "0.0.0", "RubyGems");
        let mut graph = DepGraph::new(
            root_pkg,
            PkgManagerInfo {
                name: "bundler".to_string(),
                version: "2".to_string(),
            },
        );

        let mut in_gem_specs = false;
        let mut in_dependencies = false;
        let mut current_gem_node: Option<String> = None;
        let mut name_to_node: HashMap<String, String> = HashMap::new();
        let mut pending_edges: Vec<(String, String)> = Vec::new();
        let mut direct_names: HashSet<String> = HashSet::new();

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                in_gem_specs = false;
                in_dependencies = false;
                current_gem_node = None;
                continue;
            }
            if !raw_line.starts_with(' ') {
                in_gem_specs = false;
                in_dependencies = trimmed == "DEPENDENCIES";
                current_gem_node = None;
                continue;
            }
            if trimmed == "specs:" {
                in_gem_specs = true;
                current_gem_node = None;
                continue;
            }

            let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
            if in_gem_specs {
                if indent == 4 {
                    // e.g. "    rack (2.2.8)"
                    if let Some((name_part, rest)) = trimmed.split_once(" (") {
                        let name = name_part.trim();
                        let version = rest.trim_end_matches(')').trim();
                        if !name.is_empty() && !version.is_empty() {
                            let pkg_info = PkgInfo::new(name, version, "RubyGems");
                            let node_id = format!("rubygems:{}@{}", name, version);
                            if graph.get_node(&node_id).is_none() {
                                graph.add_pkg(pkg_info.clone());
                                graph.add_node(
                                    node_id.clone(),
                                    pkg_info.id,
                                    NodeInfo {
                                        scope: "prod".to_string(),
                                        path: None,
                                        integrity: None,
                                    },
                                );
                            }
                            name_to_node.insert(name.to_string(), node_id.clone());
                            current_gem_node = Some(node_id);
                        }
                    }
                } else if indent >= 6 {
                    if let Some(ref parent_node) = current_gem_node {
                        let dep_name = trimmed
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .trim_end_matches('!');
                        if !dep_name.is_empty() {
                            pending_edges.push((parent_node.clone(), dep_name.to_string()));
                        }
                    }
                }
            } else if in_dependencies {
                let dep_name = trimmed
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('!');
                if !dep_name.is_empty() {
                    direct_names.insert(dep_name.to_string());
                }
            }
        }

        let root_id = graph.root_node_id.clone();
        for name in direct_names {
            if let Some(nid) = name_to_node.get(&name) {
                let _ = graph.add_edge(&root_id, nid);
            }
        }
        for (parent_node, child_name) in pending_edges {
            if let Some(child_node) = name_to_node.get(&child_name) {
                let _ = graph.add_edge(&parent_node, child_node);
            }
        }

        Ok(graph)
    }
}

/// Parses PHP Composer `composer.lock`.
pub struct PhpComposerLockParser;

impl PhpComposerLockParser {
    pub fn parse_file(path: &Path, include_dev: bool) -> Result<DepGraph, String> {
        let content = read_bounded(path)?;
        let root_name = dir_project_name(path, "php-project");
        Self::parse_str(&content, &root_name, include_dev)
    }

    pub fn parse_str(content: &str, root_name: &str, include_dev: bool) -> Result<DepGraph, String> {
        let val: Value = serde_json::from_str(content)
            .map_err(|e| format!("Invalid JSON in composer.lock: {}", e))?;
        check_json_depth(&val, 0)?;

        let root_pkg = PkgInfo::new(root_name, "0.0.0", "Packagist");
        let mut graph = DepGraph::new(
            root_pkg,
            PkgManagerInfo {
                name: "composer".to_string(),
                version: "2".to_string(),
            },
        );

        let mut name_to_node: HashMap<String, String> = HashMap::new();
        let mut pending_edges: Vec<(String, Vec<String>)> = Vec::new();
        let mut required_by_others: HashSet<String> = HashSet::new();

        let mut ingest_section = |section_key: &str, scope: &str| {
            if let Some(arr) = val.get(section_key).and_then(|v| v.as_array()) {
                for item in arr {
                    let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Some(raw_ver) = item.get("version").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let version = raw_ver.trim_start_matches('v');
                    let integrity = item
                        .get("dist")
                        .and_then(|d| d.get("shasum"))
                        .and_then(|s| s.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|h| format!("sha1-{}", h));

                    let pkg_info = PkgInfo::new(name, version, "Packagist");
                    let node_id = format!("packagist:{}@{}", name, version);
                    if graph.get_node(&node_id).is_none() {
                        graph.add_pkg(pkg_info.clone());
                        graph.add_node(
                            node_id.clone(),
                            pkg_info.id,
                            NodeInfo {
                                scope: scope.to_string(),
                                path: None,
                                integrity,
                            },
                        );
                    }
                    name_to_node.insert(name.to_string(), node_id.clone());

                    if let Some(req) = item.get("require").and_then(|r| r.as_object()) {
                        let children: Vec<String> = req
                            .keys()
                            .filter(|k| k.contains('/'))
                            .cloned()
                            .collect();
                        for c in &children {
                            required_by_others.insert(c.clone());
                        }
                        pending_edges.push((node_id, children));
                    }
                }
            }
        };

        ingest_section("packages", "prod");
        if include_dev {
            ingest_section("packages-dev", "dev");
        }

        let root_id = graph.root_node_id.clone();
        for (name, node_id) in &name_to_node {
            if !required_by_others.contains(name) {
                let _ = graph.add_edge(&root_id, node_id);
            }
        }
        for (parent_node, children) in pending_edges {
            for child_name in children {
                if let Some(child_node) = name_to_node.get(&child_name) {
                    let _ = graph.add_edge(&parent_node, child_node);
                }
            }
        }

        Ok(graph)
    }
}

/// Strips trailing commas from Bun's JSONC `bun.lock` format so `serde_json` can parse it cleanly.
fn strip_trailing_commas_jsonc(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Parses Bun text lockfile `bun.lock` (JSONC format, Bun v1.2+).
pub struct BunLockParser;

impl BunLockParser {
    pub fn parse_file(path: &Path, include_dev: bool) -> Result<DepGraph, String> {
        let content = read_bounded(path)?;
        let root_name = dir_project_name(path, "bun-project");
        Self::parse_str(&content, &root_name, include_dev)
    }

    pub fn parse_str(content: &str, root_name: &str, include_dev: bool) -> Result<DepGraph, String> {
        let cleaned = strip_trailing_commas_jsonc(content);
        let val: Value = serde_json::from_str(&cleaned)
            .map_err(|e| format!("Invalid JSONC in bun.lock: {}", e))?;
        check_json_depth(&val, 0)?;

        let root_pkg = PkgInfo::new(root_name, "0.0.0", "npm");
        let mut graph = DepGraph::new(
            root_pkg,
            PkgManagerInfo {
                name: "bun".to_string(),
                version: val
                    .get("lockfileVersion")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "1".to_string()),
            },
        );

        let mut direct_prod: HashSet<String> = HashSet::new();
        let mut direct_dev: HashSet<String> = HashSet::new();
        if let Some(workspaces) = val.get("workspaces").and_then(|w| w.as_object()) {
            for ws in workspaces.values() {
                if let Some(deps) = ws.get("dependencies").and_then(|d| d.as_object()) {
                    for k in deps.keys() {
                        direct_prod.insert(k.clone());
                    }
                }
                if let Some(ddeps) = ws.get("devDependencies").and_then(|d| d.as_object()) {
                    for k in ddeps.keys() {
                        direct_dev.insert(k.clone());
                    }
                }
            }
        }

        let Some(packages) = val.get("packages").and_then(|p| p.as_object()) else {
            return Ok(graph);
        };

        let mut name_to_node: HashMap<String, String> = HashMap::new();
        let mut pending_edges: Vec<(String, Vec<String>)> = Vec::new();

        for (pkg_key, entry) in packages {
            let Some(arr) = entry.as_array() else {
                continue;
            };
            let Some(ident) = arr.first().and_then(|v| v.as_str()) else {
                continue;
            };
            // Format: "lodash@4.17.21" or "@scope/pkg@1.2.3"
            let Some(at_idx) = ident.rfind('@') else {
                continue;
            };
            if at_idx == 0 {
                continue;
            }
            let name = &ident[..at_idx];
            let version = &ident[at_idx + 1..];
            let is_dev_only = direct_dev.contains(name) && !direct_prod.contains(name);
            if is_dev_only && !include_dev {
                continue;
            }
            let scope = if is_dev_only { "dev" } else { "prod" };
            let integrity = arr
                .get(3)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            let pkg_info = PkgInfo::new(name, version, "npm");
            let node_id = format!("npm:{}@{}", name, version);
            if graph.get_node(&node_id).is_none() {
                graph.add_pkg(pkg_info.clone());
                graph.add_node(
                    node_id.clone(),
                    pkg_info.id,
                    NodeInfo {
                        scope: scope.to_string(),
                        path: None,
                        integrity,
                    },
                );
            }
            name_to_node.insert(pkg_key.clone(), node_id.clone());
            name_to_node.insert(name.to_string(), node_id.clone());

            if let Some(meta) = arr.get(2).and_then(|v| v.as_object()) {
                if let Some(deps) = meta.get("dependencies").and_then(|d| d.as_object()) {
                    pending_edges.push((node_id, deps.keys().cloned().collect()));
                }
            }
        }

        let root_id = graph.root_node_id.clone();
        for d in direct_prod.iter().chain(direct_dev.iter()) {
            if let Some(nid) = name_to_node.get(d) {
                let _ = graph.add_edge(&root_id, nid);
            }
        }
        for (parent_node, children) in pending_edges {
            for child in children {
                if let Some(child_node) = name_to_node.get(&child) {
                    let _ = graph.add_edge(&parent_node, child_node);
                }
            }
        }

        Ok(graph)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nuget_packages_lock_json() {
        let sample = r#"{
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": {
                        "type": "Direct",
                        "resolved": "13.0.3",
                        "contentHash": "HrC5BXdl00IP9zeV+0Z848QWPAoCr9P3bDEZguI+gkLcBKAOxix/tLEAAHC+UvDNPv4a2d18lOReHMOagPa+zQ=="
                    },
                    "System.Text.Json": {
                        "type": "Transitive",
                        "resolved": "8.0.0"
                    }
                }
            }
        }"#;
        let graph = NugetLockParser::parse_str(sample, "MyApp").unwrap();
        assert!(graph
            .get_all_pkgs()
            .iter()
            .any(|p| p.name == "Newtonsoft.Json" && p.version == "13.0.3" && p.ecosystem == "NuGet"));
        assert!(graph
            .get_all_pkgs()
            .iter()
            .any(|p| p.name == "System.Text.Json" && p.version == "8.0.0"));
    }

    #[test]
    fn parses_ruby_gemfile_lock() {
        let sample = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    rails (7.1.0)\n      rack (>= 2.2.4)\n\nDEPENDENCIES\n  rails (~> 7.1)\n";
        let graph = RubyGemfileLockParser::parse_str(sample, "MyRailsApp").unwrap();
        assert!(graph
            .get_all_pkgs()
            .iter()
            .any(|p| p.name == "rack" && p.version == "2.2.8" && p.ecosystem == "RubyGems"));
        assert!(graph
            .get_all_pkgs()
            .iter()
            .any(|p| p.name == "rails" && p.version == "7.1.0"));
    }

    #[test]
    fn parses_php_composer_lock() {
        let sample = r#"{
            "packages": [
                { "name": "symfony/http-foundation", "version": "v6.4.0", "require": { "php": ">=8.1" } }
            ],
            "packages-dev": [
                { "name": "phpunit/phpunit", "version": "10.5.0" }
            ]
        }"#;
        let graph = PhpComposerLockParser::parse_str(sample, "MyPhpApp", true).unwrap();
        assert!(graph
            .get_all_pkgs()
            .iter()
            .any(|p| p.name == "symfony/http-foundation" && p.version == "6.4.0" && p.ecosystem == "Packagist"));
        assert!(graph
            .get_all_pkgs()
            .iter()
            .any(|p| p.name == "phpunit/phpunit" && p.version == "10.5.0"));
    }

    #[test]
    fn parses_bun_lock_jsonc() {
        let sample = r#"{
            "lockfileVersion": 1,
            "workspaces": {
                "": {
                    "dependencies": { "lodash": "^4.17.21", },
                },
            },
            "packages": {
                "lodash": ["lodash@4.17.21", "", {}, "sha512-abc",],
            },
        }"#;
        let graph = BunLockParser::parse_str(sample, "MyBunApp", true).unwrap();
        assert!(graph
            .get_all_pkgs()
            .iter()
            .any(|p| p.name == "lodash" && p.version == "4.17.21" && p.ecosystem == "npm"));
    }
}
