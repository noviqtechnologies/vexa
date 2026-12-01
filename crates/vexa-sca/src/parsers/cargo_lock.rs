#![forbid(unsafe_code)]

use crate::core::dep_graph::{DepGraph, NodeInfo, PkgManagerInfo};
use crate::parsers::MAX_MANIFEST_SIZE_BYTES;
use crate::types::PkgInfo;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

pub struct CargoLockParser;

#[derive(Debug, Deserialize)]
struct CargoLockToml {
    #[serde(default)]
    package: Vec<CargoPackage>,
}

#[derive(Debug, Deserialize, Clone)]
struct CargoPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

impl CargoLockParser {
    pub fn parse(path_or_dir: &Path) -> Result<DepGraph, String> {
        let lock_path = if path_or_dir.is_dir() {
            path_or_dir.join("Cargo.lock")
        } else {
            path_or_dir.to_path_buf()
        };

        if !lock_path.exists() {
            return Err(format!("Cargo.lock not found at {}", lock_path.display()));
        }

        let content = fs::read_to_string(&lock_path)
            .map_err(|e| format!("Failed to read Cargo.lock: {}", e))?;

        if content.len() > MAX_MANIFEST_SIZE_BYTES {
            return Err("Cargo.lock exceeds maximum size limit of 15 MB".to_string());
        }

        let parsed: CargoLockToml = toml::from_str(&content)
            .map_err(|e| format!("Failed to parse Cargo.lock TOML: {}", e))?;

        let cargo_toml_path = lock_path
            .parent()
            .unwrap_or(Path::new("."))
            .join("Cargo.toml");

        // Resolve active (feature-enabled) packages via `cargo metadata --locked --offline`
        // so optional/disabled dependencies (e.g. `quinn` when `http3` feature is off)
        // are not reported as false positives. Falls back gracefully if cache is incomplete.
        let active_packages = if cargo_toml_path.exists() {
            Self::resolve_active_cargo_packages(&cargo_toml_path)
        } else {
            None
        };

        let packages: Vec<CargoPackage> = if let Some(ref active) = active_packages {
            parsed
                .package
                .into_iter()
                .filter(|p| {
                    p.source.is_none() || active.contains(&(p.name.clone(), p.version.clone()))
                })
                .collect()
        } else {
            Self::prune_disabled_optional_deps(
                lock_path.parent().unwrap_or(Path::new(".")),
                parsed.package,
            )
        };

        if packages.is_empty() {
            return Err("No active packages found in Cargo.lock".to_string());
        }

        // Determine real root package
        let toml_pkg_name = if cargo_toml_path.exists() {
            fs::read_to_string(&cargo_toml_path)
                .ok()
                .and_then(|toml_str| {
                    let toml_val: Option<toml::Value> = toml::from_str(&toml_str).ok();
                    toml_val.and_then(|v| {
                        v.get("package")
                            .and_then(|p| p.get("name"))
                            .and_then(|n| n.as_str())
                            .map(|s| s.to_string())
                    })
                })
        } else {
            None
        };

        let dir_name = lock_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str());

        let root_pkg_data = if let Some(ref name) = toml_pkg_name {
            packages.iter().find(|p| &p.name == name)
        } else {
            None
        }
        .or_else(|| {
            if let Some(dname) = dir_name {
                packages
                    .iter()
                    .find(|p| p.source.is_none() && p.name == dname)
            } else {
                None
            }
        })
        .or_else(|| packages.iter().find(|p| p.source.is_none()))
        .unwrap_or(&packages[0]);

        let root_pkg = PkgInfo::new(&root_pkg_data.name, &root_pkg_data.version, "crates.io");
        let mut graph = DepGraph::new(
            root_pkg.clone(),
            PkgManagerInfo {
                name: "cargo".to_string(),
                version: "lock".to_string(),
            },
        );

        let mut name_to_node_id = HashMap::new();
        let mut name_and_ver_to_node_id = HashMap::new();

        // 1. Register all nodes
        for pkg in &packages {
            if pkg.name == root_pkg.name && pkg.version == root_pkg.version {
                continue;
            }

            let pkg_info = PkgInfo::new(&pkg.name, &pkg.version, "crates.io");
            graph.add_pkg(pkg_info.clone());

            let node_id = format!("cargo:{}@{}", pkg.name, pkg.version);
            name_to_node_id.insert(pkg.name.clone(), node_id.clone());
            name_and_ver_to_node_id
                .insert((pkg.name.clone(), pkg.version.clone()), node_id.clone());

            graph.add_node(
                node_id,
                pkg_info.id,
                NodeInfo {
                    scope: "prod".to_string(),
                    path: None,
                    integrity: pkg.checksum.clone(),
                },
            );
        }

        // 2. Connect dependencies
        for pkg in &packages {
            let parent_node_id = if pkg.name == root_pkg.name && pkg.version == root_pkg.version {
                graph.root_node_id.clone()
            } else {
                match name_and_ver_to_node_id.get(&(pkg.name.clone(), pkg.version.clone())) {
                    Some(id) => id.clone(),
                    None => match name_to_node_id.get(&pkg.name) {
                        Some(id) => id.clone(),
                        None => continue,
                    },
                }
            };

            for dep in &pkg.dependencies {
                // "bytes 1.4.0" or "bytes"
                let mut parts = dep.split_whitespace();
                let dep_name = parts.next().unwrap_or(dep.as_str());
                let dep_ver = parts.next();

                let child_node_id = if let Some(v) = dep_ver {
                    name_and_ver_to_node_id
                        .get(&(dep_name.to_string(), v.to_string()))
                        .or_else(|| name_to_node_id.get(dep_name))
                } else {
                    name_to_node_id.get(dep_name)
                };

                if let Some(cid) = child_node_id {
                    let _ = graph.add_edge(&parent_node_id, cid);
                }
            }
        }

        // 3. Connect other workspace root packages (source.is_none()) and their direct
        //    dependencies to root so first-party workspace member deps are treated as Direct.
        let root_id = graph.root_node_id.clone();
        for pkg in &packages {
            if pkg.source.is_none()
                && (pkg.name != root_pkg.name || pkg.version != root_pkg.version)
            {
                if let Some(nid) =
                    name_and_ver_to_node_id.get(&(pkg.name.clone(), pkg.version.clone()))
                {
                    let _ = graph.add_edge(&root_id, nid);
                }
                for dep in &pkg.dependencies {
                    let mut parts = dep.split_whitespace();
                    let dep_name = parts.next().unwrap_or(dep.as_str());
                    let dep_ver = parts.next();
                    let child_node_id = if let Some(v) = dep_ver {
                        name_and_ver_to_node_id
                            .get(&(dep_name.to_string(), v.to_string()))
                            .or_else(|| name_to_node_id.get(dep_name))
                    } else {
                        name_to_node_id.get(dep_name)
                    };
                    if let Some(cid) = child_node_id {
                        let _ = graph.add_edge(&root_id, cid);
                    }
                }
            }
        }

        Ok(graph)
    }

    /// Uses `cargo metadata --format-version 1 --locked --offline` to determine which
    /// `(name, version)` packages are actually compiled under the workspace's active features.
    fn resolve_active_cargo_packages(cargo_toml_path: &Path) -> Option<HashSet<(String, String)>> {
        let output = std::process::Command::new("cargo")
            .arg("metadata")
            .arg("--format-version")
            .arg("1")
            .arg("--locked")
            .arg("--offline")
            .arg("--manifest-path")
            .arg(cargo_toml_path)
            .output()
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let val: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
        let mut id_to_pkg: HashMap<String, (String, String)> = HashMap::new();
        if let Some(pkgs) = val.get("packages").and_then(|v| v.as_array()) {
            for p in pkgs {
                if let (Some(id), Some(name), Some(ver)) = (
                    p.get("id").and_then(|v| v.as_str()),
                    p.get("name").and_then(|v| v.as_str()),
                    p.get("version").and_then(|v| v.as_str()),
                ) {
                    id_to_pkg.insert(id.to_string(), (name.to_string(), ver.to_string()));
                }
            }
        }

        let nodes = val
            .get("resolve")
            .and_then(|r| r.get("nodes"))
            .and_then(|n| n.as_array())?;

        let mut active = HashSet::new();
        for node in nodes {
            if let Some(id) = node.get("id").and_then(|v| v.as_str()) {
                if let Some(nv) = id_to_pkg.get(id) {
                    active.insert(nv.clone());
                }
            }
        }

        if active.is_empty() {
            None
        } else {
            Some(active)
        }
    }

    /// Pure-Rust fallback when `cargo metadata --offline` cannot run (e.g. partial local cache):
    /// prunes optional dependencies of directly-used crates when their features are disabled in
    /// workspace `Cargo.toml` manifests and the crate's `Cargo.toml` is present in `~/.cargo/registry/src`.
    fn prune_disabled_optional_deps(
        workspace_dir: &Path,
        mut packages: Vec<CargoPackage>,
    ) -> Vec<CargoPackage> {
        let ws_specs = Self::collect_workspace_dep_specs(workspace_dir);
        if ws_specs.is_empty() {
            return packages;
        }

        // Map each package name to the set of packages in Cargo.lock that depend on it
        let mut reverse_deps: HashMap<String, Vec<String>> = HashMap::new();
        let mut is_workspace_pkg: HashSet<String> = HashSet::new();
        for p in &packages {
            if p.source.is_none() {
                is_workspace_pkg.insert(p.name.clone());
            }
            for d in &p.dependencies {
                let dname = d.split_whitespace().next().unwrap_or(d.as_str());
                reverse_deps
                    .entry(dname.to_string())
                    .or_default()
                    .push(p.name.clone());
            }
        }

        let reg_dirs = Self::find_cargo_registry_src_dirs();
        if reg_dirs.is_empty() {
            return packages;
        }

        for p in &mut packages {
            if p.source.is_none() {
                continue;
            }
            // Conservative: only prune optional deps if every parent in Cargo.lock is a workspace crate
            let parents = reverse_deps.get(&p.name);
            let only_workspace_parents = parents
                .map(|ps| !ps.is_empty() && ps.iter().all(|par| is_workspace_pkg.contains(par)))
                .unwrap_or(false);
            if !only_workspace_parents {
                continue;
            }
            let Some((use_default, explicit_feats)) = ws_specs.get(&p.name) else {
                continue;
            };
            let Some(crate_toml) = Self::find_cached_crate_toml(&reg_dirs, &p.name, &p.version)
            else {
                continue;
            };
            if let Some(disabled_opt_deps) =
                Self::compute_disabled_optional_deps(&crate_toml, *use_default, explicit_feats)
            {
                p.dependencies.retain(|d| {
                    let dname = d.split_whitespace().next().unwrap_or(d.as_str());
                    !disabled_opt_deps.contains(dname)
                });
            }
        }

        // BFS from workspace packages to drop unreferenced optional subtrees (e.g. quinn -> quinn-proto)
        let mut name_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
        let mut nv_to_idx: HashMap<(String, String), usize> = HashMap::new();
        for (i, p) in packages.iter().enumerate() {
            name_to_indices.entry(p.name.clone()).or_default().push(i);
            nv_to_idx.insert((p.name.clone(), p.version.clone()), i);
        }

        let mut visited = vec![false; packages.len()];
        let mut queue = std::collections::VecDeque::new();
        for (i, p) in packages.iter().enumerate() {
            if p.source.is_none() {
                visited[i] = true;
                queue.push_back(i);
            }
        }
        if queue.is_empty() {
            return packages;
        }

        while let Some(idx) = queue.pop_front() {
            for dep in &packages[idx].dependencies {
                let mut parts = dep.split_whitespace();
                let dname = parts.next().unwrap_or(dep.as_str());
                let dver = parts.next();
                if let Some(v) = dver {
                    if let Some(&ci) = nv_to_idx.get(&(dname.to_string(), v.to_string())) {
                        if !visited[ci] {
                            visited[ci] = true;
                            queue.push_back(ci);
                        }
                        continue;
                    }
                }
                if let Some(indices) = name_to_indices.get(dname) {
                    for &ci in indices {
                        if !visited[ci] {
                            visited[ci] = true;
                            queue.push_back(ci);
                        }
                    }
                }
            }
        }

        packages
            .into_iter()
            .enumerate()
            .filter_map(|(i, p)| if visited[i] { Some(p) } else { None })
            .collect()
    }

    fn collect_workspace_dep_specs(workspace_dir: &Path) -> HashMap<String, (bool, Vec<String>)> {
        let mut specs: HashMap<String, (bool, Vec<String>)> = HashMap::new();
        let root_toml = workspace_dir.join("Cargo.toml");
        let mut toml_paths = vec![root_toml.clone()];
        if let Ok(raw) = fs::read_to_string(&root_toml) {
            if let Ok(val) = toml::from_str::<toml::Value>(&raw) {
                if let Some(members) = val
                    .get("workspace")
                    .and_then(|w| w.get("members"))
                    .and_then(|m| m.as_array())
                {
                    for m in members.iter().filter_map(|v| v.as_str()) {
                        toml_paths.push(workspace_dir.join(m).join("Cargo.toml"));
                    }
                }
            }
        }

        for path in toml_paths {
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
                continue;
            };
            let tables = [
                val.get("dependencies"),
                val.get("dev-dependencies"),
                val.get("build-dependencies"),
                val.get("workspace").and_then(|w| w.get("dependencies")),
            ];
            for tbl_opt in tables {
                let Some(tbl) = tbl_opt.and_then(|v| v.as_table()) else {
                    continue;
                };
                for (dep_name, dep_val) in tbl {
                    let entry = specs.entry(dep_name.clone()).or_insert((false, Vec::new()));
                    match dep_val {
                        toml::Value::Table(t) => {
                            let is_ws = t
                                .get("workspace")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            if !is_ws {
                                let def = t
                                    .get("default-features")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(true);
                                if def {
                                    entry.0 = true;
                                }
                            }
                            if let Some(feats) = t.get("features").and_then(|v| v.as_array()) {
                                for f in feats.iter().filter_map(|v| v.as_str()) {
                                    entry.1.push(f.to_string());
                                }
                            }
                        }
                        toml::Value::String(_) => {
                            entry.0 = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        specs
    }

    fn find_cargo_registry_src_dirs() -> Vec<std::path::PathBuf> {
        let mut dirs = Vec::new();
        let cargo_home = std::env::var("CARGO_HOME")
            .ok()
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var("USERPROFILE")
                    .ok()
                    .map(|p| std::path::PathBuf::from(p).join(".cargo"))
            })
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .map(|p| std::path::PathBuf::from(p).join(".cargo"))
            });
        if let Some(home) = cargo_home {
            let reg_src = home.join("registry").join("src");
            if let Ok(entries) = fs::read_dir(reg_src) {
                for e in entries.flatten() {
                    if e.path().is_dir() {
                        dirs.push(e.path());
                    }
                }
            }
        }
        dirs
    }

    fn find_cached_crate_toml(
        reg_dirs: &[std::path::PathBuf],
        name: &str,
        version: &str,
    ) -> Option<std::path::PathBuf> {
        let folder = format!("{}-{}", name, version);
        for d in reg_dirs {
            let candidate = d.join(&folder).join("Cargo.toml");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn compute_disabled_optional_deps(
        crate_toml_path: &Path,
        use_default: bool,
        explicit_feats: &[String],
    ) -> Option<HashSet<String>> {
        let raw = fs::read_to_string(crate_toml_path).ok()?;
        let val: toml::Value = toml::from_str(&raw).ok()?;

        let mut optional_deps: HashSet<String> = HashSet::new();
        let mut collect_opt = |tbl: Option<&toml::map::Map<String, toml::Value>>| {
            let Some(t) = tbl else { return };
            for (k, v) in t {
                if v.get("optional")
                    .and_then(|o| o.as_bool())
                    .unwrap_or(false)
                {
                    let pkg_name = v
                        .get("package")
                        .and_then(|p| p.as_str())
                        .unwrap_or(k.as_str());
                    optional_deps.insert(pkg_name.to_string());
                }
            }
        };
        collect_opt(val.get("dependencies").and_then(|v| v.as_table()));
        if let Some(targets) = val.get("target").and_then(|v| v.as_table()) {
            for (_, tval) in targets {
                collect_opt(tval.get("dependencies").and_then(|v| v.as_table()));
            }
        }
        if optional_deps.is_empty() {
            return None;
        }

        let features_tbl = val.get("features").and_then(|v| v.as_table());
        let mut active_feats: HashSet<String> = HashSet::new();
        let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        if use_default {
            queue.push_back("default".to_string());
        }
        for f in explicit_feats {
            queue.push_back(f.clone());
        }

        let mut enabled_opt_deps: HashSet<String> = HashSet::new();
        while let Some(feat) = queue.pop_front() {
            if !active_feats.insert(feat.clone()) {
                continue;
            }
            if let Some(dep_name) = feat.strip_prefix("dep:") {
                enabled_opt_deps.insert(dep_name.to_string());
                continue;
            }
            if optional_deps.contains(&feat) {
                enabled_opt_deps.insert(feat.clone());
            }
            if let Some(tbl) = features_tbl {
                if let Some(arr) = tbl.get(&feat).and_then(|v| v.as_array()) {
                    for item in arr.iter().filter_map(|v| v.as_str()) {
                        let clean = item.split('/').next().unwrap_or(item);
                        if !clean.ends_with('?') {
                            queue.push_back(clean.to_string());
                        }
                    }
                }
            }
        }

        let disabled: HashSet<String> = optional_deps
            .difference(&enabled_opt_deps)
            .cloned()
            .collect();
        Some(disabled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cargo_lock_parser_fixture() {
        let fixture_dir = Path::new("test/fixtures/rust-app");
        let graph = CargoLockParser::parse(fixture_dir).expect("should parse Cargo.lock");

        let pkgs = graph.get_all_pkgs();
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();

        assert!(names.contains(&"tokio"));
        assert!(names.contains(&"bytes"));

        let tokio = pkgs.iter().find(|p| p.name == "tokio").unwrap();
        assert_eq!(tokio.version, "1.28.0");
        assert_eq!(tokio.ecosystem, "crates.io");
    }
}
