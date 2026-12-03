use crate::types::PkgInfo;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkgManagerInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
}

fn default_scope() -> String {
    "prod".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    #[serde(rename = "nodeId")]
    pub node_id: String,
    #[serde(rename = "pkgId")]
    pub pkg_id: String,
    pub info: NodeInfo,
    pub deps: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DepGraph {
    pub root_pkg: PkgInfo,
    pub root_node_id: String,
    pub pkg_manager: PkgManagerInfo,
    pub nodes: HashMap<String, GraphNode>,
    pub pkgs: HashMap<String, PkgInfo>,
    pub parents: HashMap<String, HashSet<String>>,
}

impl DepGraph {
    pub fn new(root_pkg: PkgInfo, pkg_manager: PkgManagerInfo) -> Self {
        let root_node_id = format!("root:{}@{}", root_pkg.name, root_pkg.version);
        let mut graph = Self {
            root_pkg: root_pkg.clone(),
            root_node_id: root_node_id.clone(),
            pkg_manager,
            nodes: HashMap::new(),
            pkgs: HashMap::new(),
            parents: HashMap::new(),
        };

        graph.add_pkg(root_pkg.clone());
        graph.add_node(
            root_node_id,
            root_pkg.id,
            NodeInfo {
                scope: "prod".to_string(),
                path: None,
                integrity: None,
            },
        );

        graph
    }

    pub fn add_pkg(&mut self, pkg: PkgInfo) -> String {
        let id = pkg.id.clone();
        self.pkgs.entry(id.clone()).or_insert(pkg);
        id
    }

    pub fn add_node(&mut self, node_id: String, pkg_id: String, info: NodeInfo) {
        if !self.nodes.contains_key(&node_id) {
            self.nodes.insert(
                node_id.clone(),
                GraphNode {
                    node_id: node_id.clone(),
                    pkg_id,
                    info,
                    deps: Vec::new(),
                },
            );
            self.parents.entry(node_id).or_default();
        }
    }

    pub fn add_edge(&mut self, from_node_id: &str, to_node_id: &str) -> Result<(), String> {
        if !self.nodes.contains_key(from_node_id) {
            return Err(format!(
                "Parent node \"{}\" does not exist in graph",
                from_node_id
            ));
        }
        if !self.nodes.contains_key(to_node_id) {
            return Err(format!(
                "Child node \"{}\" does not exist in graph",
                to_node_id
            ));
        }

        let parent = self.nodes.get_mut(from_node_id).unwrap();
        if !parent.deps.contains(&to_node_id.to_string()) {
            parent.deps.push(to_node_id.to_string());
        }

        self.parents
            .entry(to_node_id.to_string())
            .or_default()
            .insert(from_node_id.to_string());

        Ok(())
    }

    /// Merges another dependency graph (e.g. from a monorepo subproject or second ecosystem)
    /// into this graph while preserving its subproject root boundary.
    pub fn merge(&mut self, other: &DepGraph) {
        // 1. Merge packages (including other's root_pkg so subproject root can be rendered in paths)
        for (pkg_id, pkg) in &other.pkgs {
            self.pkgs
                .entry(pkg_id.clone())
                .or_insert_with(|| pkg.clone());
        }

        // 2. Merge nodes (excluding other's root node)
        for (node_id, node) in &other.nodes {
            if node_id != &other.root_node_id {
                self.nodes
                    .entry(node_id.clone())
                    .or_insert_with(|| node.clone());
            }
        }

        // 3. Create a subproject root node for `other` under `self.root_node_id`
        let base_sub_id = format!("subproject:{}", other.root_pkg.id);
        let mut sub_root_id = base_sub_id.clone();
        let mut idx = 1usize;
        while self.nodes.contains_key(&sub_root_id) {
            sub_root_id = format!("{}#{}", base_sub_id, idx);
            idx += 1;
        }

        self.add_node(
            sub_root_id.clone(),
            other.root_pkg.id.clone(),
            NodeInfo {
                scope: "subproject_root".to_string(),
                path: None,
                integrity: None,
            },
        );
        let root_id = self.root_node_id.clone();
        let _ = self.add_edge(&root_id, &sub_root_id);

        // 4. Connect other's direct dependencies to the subproject root node
        if let Some(other_root) = other.nodes.get(&other.root_node_id) {
            for dep in &other_root.deps {
                let _ = self.add_edge(&sub_root_id, dep);
            }
        }

        // 5. Merge parent relationships, remapping other's root_node_id -> sub_root_id
        for (node_id, parent_set) in &other.parents {
            if node_id != &other.root_node_id {
                let entry = self.parents.entry(node_id.clone()).or_default();
                for p in parent_set {
                    if p == &other.root_node_id {
                        entry.insert(sub_root_id.clone());
                    } else {
                        entry.insert(p.clone());
                    }
                }
            }
        }
    }

    pub fn get_node(&self, node_id: &str) -> Option<&GraphNode> {
        self.nodes.get(node_id)
    }

    pub fn get_pkg(&self, pkg_id: &str) -> Option<&PkgInfo> {
        self.pkgs.get(pkg_id)
    }

    pub fn get_all_pkgs(&self) -> Vec<PkgInfo> {
        // Exclude synthetic root and subproject_root-only packages from vulnerability scanning
        let mut normal_pkg_ids = HashSet::new();
        let mut subproject_pkg_ids = HashSet::new();
        for node in self.nodes.values() {
            if node.info.scope == "subproject_root" {
                subproject_pkg_ids.insert(node.pkg_id.as_str());
            } else if node.node_id != self.root_node_id {
                normal_pkg_ids.insert(node.pkg_id.as_str());
            }
        }
        self.pkgs
            .values()
            .filter(|p| {
                p.id != self.root_pkg.id
                    && !(subproject_pkg_ids.contains(p.id.as_str())
                        && !normal_pkg_ids.contains(p.id.as_str()))
            })
            .cloned()
            .collect()
    }

    pub fn get_all_nodes(&self) -> Vec<GraphNode> {
        self.nodes.values().cloned().collect()
    }

    pub fn get_pkg_node_ids(&self, pkg_id: &str) -> Vec<String> {
        self.nodes
            .values()
            .filter(|n| n.pkg_id == pkg_id)
            .map(|n| n.node_id.clone())
            .collect()
    }

    pub fn is_transitive(&self, pkg_id: &str) -> bool {
        let root_node = match self.nodes.get(&self.root_node_id) {
            Some(n) => n,
            None => return false,
        };

        let mut direct_dep_pkg_ids: HashSet<String> = HashSet::new();

        // Direct children of main root (excluding subproject_root wrapper nodes and indirect)
        for dep_id in &root_node.deps {
            if let Some(n) = self.nodes.get(dep_id) {
                if n.info.scope == "subproject_root" {
                    // Direct children of a subproject root are direct dependencies of that subproject
                    for sub_dep_id in &n.deps {
                        if let Some(sub_n) = self.nodes.get(sub_dep_id) {
                            if sub_n.info.scope != "indirect"
                                && sub_n.info.scope != "subproject_root"
                            {
                                direct_dep_pkg_ids.insert(sub_n.pkg_id.clone());
                            }
                        }
                    }
                } else if n.info.scope != "indirect" {
                    direct_dep_pkg_ids.insert(n.pkg_id.clone());
                }
            }
        }

        !direct_dep_pkg_ids.contains(pkg_id)
    }

    /// Returns true if all resolved nodes for `pkg_id` in the dependency graph are marked `dev`.
    pub fn is_dev_only(&self, pkg_id: &str) -> bool {
        let node_ids = self.get_pkg_node_ids(pkg_id);
        if node_ids.is_empty() {
            return false;
        }
        node_ids.iter().all(|nid| {
            self.nodes
                .get(nid)
                .map(|n| n.info.scope == "dev")
                .unwrap_or(false)
        })
    }

    pub fn pkg_paths_to_root(&self, pkg_id: &str, limit: usize) -> Vec<Vec<PkgInfo>> {
        let target_node_ids = self.get_pkg_node_ids(pkg_id);
        let mut all_paths = Vec::new();
        let per_node_cap = limit.max(8);

        for target_node_id in target_node_ids {
            let paths = self.find_paths_to_root_dfs(&target_node_id, per_node_cap);
            for mut p in paths {
                // If path enters through a subproject_root node, strip the outer workspace root
                // so cross-ecosystem paths start cleanly at their own manifest root.
                if p.len() >= 3 && p[0] == self.root_node_id {
                    if let Some(second) = self.nodes.get(&p[1]) {
                        if second.info.scope == "subproject_root" {
                            p.remove(0);
                        }
                    }
                }
                all_paths.push(p);
            }
        }

        // Sort shortest paths first so direct dependencies are always shown before deep transitive paths
        all_paths.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        all_paths.dedup();
        all_paths.truncate(limit);

        all_paths
            .into_iter()
            .map(|node_path| {
                node_path
                    .into_iter()
                    .map(|node_id| {
                        if let Some(node) = self.nodes.get(&node_id) {
                            if let Some(pkg) = self.pkgs.get(&node.pkg_id) {
                                return pkg.clone();
                            }
                        }
                        PkgInfo::new(node_id.clone(), "*", "unknown")
                    })
                    .collect()
            })
            .collect()
    }

    fn find_paths_to_root_dfs(
        &self,
        current_node_id: &str,
        remaining_limit: usize,
    ) -> Vec<Vec<String>> {
        let mut paths = Vec::new();
        if remaining_limit == 0 {
            return paths;
        }

        let mut visited = HashSet::new();
        visited.insert(current_node_id.to_string());

        let mut current_path = Vec::new();
        self.dfs_traverse(
            current_node_id,
            &mut current_path,
            &mut visited,
            &mut paths,
            remaining_limit,
        );

        paths
    }

    fn dfs_traverse(
        &self,
        node_id: &str,
        current_path: &mut Vec<String>,
        visited: &mut HashSet<String>,
        paths: &mut Vec<Vec<String>>,
        limit: usize,
    ) {
        if paths.len() >= limit {
            return;
        }

        if node_id == self.root_node_id {
            let mut full_path = current_path.clone();
            full_path.push(node_id.to_string());
            full_path.reverse();
            paths.push(full_path);
            return;
        }

        if let Some(parent_ids) = self.parents.get(node_id) {
            for parent_id in parent_ids {
                if !visited.contains(parent_id) {
                    visited.insert(parent_id.clone());
                    current_path.push(node_id.to_string());

                    self.dfs_traverse(parent_id, current_path, visited, paths, limit);

                    current_path.pop();
                    visited.remove(parent_id);
                }
            }
        }
    }

    pub fn has_cycles(&self) -> bool {
        let mut visited = HashSet::new();
        let mut in_stack = HashSet::new();

        for node_id in self.nodes.keys() {
            if !visited.contains(node_id) && self.cycle_dfs(node_id, &mut visited, &mut in_stack) {
                return true;
            }
        }

        false
    }

    fn cycle_dfs(
        &self,
        node_id: &str,
        visited: &mut HashSet<String>,
        in_stack: &mut HashSet<String>,
    ) -> bool {
        visited.insert(node_id.to_string());
        in_stack.insert(node_id.to_string());

        if let Some(node) = self.nodes.get(node_id) {
            for dep_id in &node.deps {
                if !visited.contains(dep_id) {
                    if self.cycle_dfs(dep_id, visited, in_stack) {
                        return true;
                    }
                } else if in_stack.contains(dep_id) {
                    return true;
                }
            }
        }

        in_stack.remove(node_id);
        false
    }

    /// Returns up to `max_cycles` human-readable dependency cycle paths (`name@version` chains).
    pub fn find_cycles(&self, max_cycles: usize) -> Vec<Vec<String>> {
        let mut visited = HashSet::new();
        let mut in_stack = HashSet::new();
        let mut stack = Vec::new();
        let mut cycles = Vec::new();

        for node_id in self.nodes.keys() {
            if cycles.len() >= max_cycles {
                break;
            }
            if !visited.contains(node_id) {
                self.find_cycles_dfs(
                    node_id,
                    &mut visited,
                    &mut in_stack,
                    &mut stack,
                    &mut cycles,
                    max_cycles,
                );
            }
        }

        cycles
    }

    fn find_cycles_dfs(
        &self,
        node_id: &str,
        visited: &mut HashSet<String>,
        in_stack: &mut HashSet<String>,
        stack: &mut Vec<String>,
        cycles: &mut Vec<Vec<String>>,
        max_cycles: usize,
    ) {
        if cycles.len() >= max_cycles {
            return;
        }
        visited.insert(node_id.to_string());
        in_stack.insert(node_id.to_string());
        stack.push(node_id.to_string());

        if let Some(node) = self.nodes.get(node_id) {
            for dep_id in &node.deps {
                if cycles.len() >= max_cycles {
                    break;
                }
                if !visited.contains(dep_id) {
                    self.find_cycles_dfs(dep_id, visited, in_stack, stack, cycles, max_cycles);
                } else if in_stack.contains(dep_id) {
                    if let Some(pos) = stack.iter().position(|id| id == dep_id) {
                        let mut cycle: Vec<String> = stack[pos..]
                            .iter()
                            .map(|id| {
                                self.nodes
                                    .get(id)
                                    .and_then(|n| self.pkgs.get(&n.pkg_id))
                                    .map(|p| format!("{}@{}", p.name, p.version))
                                    .unwrap_or_else(|| id.clone())
                            })
                            .collect();
                        if let Some(first) = cycle.first().cloned() {
                            cycle.push(first);
                        }
                        cycles.push(cycle);
                    }
                }
            }
        }

        stack.pop();
        in_stack.remove(node_id);
    }

    pub fn to_json(&self) -> serde_json::Value {
        let pkgs_val: Vec<serde_json::Value> = self
            .pkgs
            .values()
            .map(|p| {
                serde_json::json!({
                    "id": p.id,
                    "info": {
                        "name": p.name,
                        "version": p.version,
                        "purl": p.purl,
                    }
                })
            })
            .collect();

        let nodes_val: Vec<serde_json::Value> = self
            .nodes
            .values()
            .map(|n| {
                serde_json::json!({
                    "nodeId": n.node_id,
                    "pkgId": n.pkg_id,
                    "info": n.info,
                    "deps": n.deps.iter().map(|id| serde_json::json!({ "nodeId": id })).collect::<Vec<_>>(),
                })
            })
            .collect();

        serde_json::json!({
            "schemaVersion": "1.2.0",
            "pkgManager": self.pkg_manager,
            "pkgs": pkgs_val,
            "graph": {
                "rootNodeId": self.root_node_id,
                "nodes": nodes_val,
            }
        })
    }

    /// Renders an industry-standard ASCII tree representation of the dependency graph.
    pub fn render_ascii_tree(&self, max_depth: Option<usize>) -> String {
        let mut out = String::new();
        let root_label = format!("{}@{}", self.root_pkg.name, self.root_pkg.version);
        out.push_str(&root_label);
        out.push('\n');

        let max_d = max_depth.unwrap_or(6);
        let mut visited_path = HashSet::new();
        visited_path.insert(self.root_node_id.clone());

        if let Some(root_node) = self.nodes.get(&self.root_node_id) {
            let mut sorted_deps = root_node.deps.clone();
            sorted_deps.sort();
            let total = sorted_deps.len();
            for (idx, child_id) in sorted_deps.into_iter().enumerate() {
                let is_last = idx + 1 == total;
                self.render_tree_dfs(
                    &child_id,
                    "",
                    is_last,
                    1,
                    max_d,
                    &mut visited_path,
                    &mut out,
                );
            }
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    fn render_tree_dfs(
        &self,
        node_id: &str,
        prefix: &str,
        is_last: bool,
        current_depth: usize,
        max_depth: usize,
        visited_path: &mut HashSet<String>,
        out: &mut String,
    ) {
        let branch = if is_last { "└── " } else { "├── " };
        let node = match self.nodes.get(node_id) {
            Some(n) => n,
            None => {
                out.push_str(&format!("{}{}{}\n", prefix, branch, node_id));
                return;
            }
        };

        let pkg_label = match self.pkgs.get(&node.pkg_id) {
            Some(p) => format!("{}@{}", p.name, p.version),
            None => node.pkg_id.clone(),
        };

        if visited_path.contains(node_id) {
            out.push_str(&format!("{}{}{} (*)\n", prefix, branch, pkg_label));
            return;
        }

        out.push_str(&format!("{}{}{}\n", prefix, branch, pkg_label));

        if current_depth >= max_depth {
            if !node.deps.is_empty() {
                let next_prefix = format!("{}{}", prefix, if is_last { "    " } else { "│   " });
                out.push_str(&format!(
                    "{}└── ... ({} dependencies truncated)\n",
                    next_prefix,
                    node.deps.len()
                ));
            }
            return;
        }

        visited_path.insert(node_id.to_string());
        let next_prefix = format!("{}{}", prefix, if is_last { "    " } else { "│   " });

        let mut sorted_deps = node.deps.clone();
        sorted_deps.sort();
        let total = sorted_deps.len();

        for (idx, child_id) in sorted_deps.into_iter().enumerate() {
            let child_is_last = idx + 1 == total;
            self.render_tree_dfs(
                &child_id,
                &next_prefix,
                child_is_last,
                current_depth + 1,
                max_depth,
                visited_path,
                out,
            );
        }

        visited_path.remove(node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dep_graph_basic() {
        let root = PkgInfo::new("my-app", "1.0.0", "npm");
        let mut graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "npm".into(),
                version: "1.0.0".into(),
            },
        );

        let dep1 = PkgInfo::new("express", "4.18.2", "npm");
        let pkg_id = graph.add_pkg(dep1.clone());
        graph.add_node(
            "node-express".into(),
            pkg_id,
            NodeInfo {
                scope: "prod".into(),
                path: None,
                integrity: None,
            },
        );
        graph
            .add_edge(&graph.root_node_id.clone(), "node-express")
            .unwrap();

        assert_eq!(graph.get_all_pkgs().len(), 1);
        assert!(!graph.is_transitive(&dep1.id));
    }

    #[test]
    fn test_dep_graph_transitive_and_paths() {
        let root = PkgInfo::new("my-app", "1.0.0", "npm");
        let mut graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "npm".into(),
                version: "1.0.0".into(),
            },
        );

        let direct = PkgInfo::new("express", "4.18.2", "npm");
        let transitive = PkgInfo::new("qs", "6.11.0", "npm");

        graph.add_pkg(direct.clone());
        graph.add_pkg(transitive.clone());

        graph.add_node(
            "node-direct".into(),
            direct.id.clone(),
            NodeInfo {
                scope: "prod".into(),
                path: None,
                integrity: None,
            },
        );
        graph.add_node(
            "node-transitive".into(),
            transitive.id.clone(),
            NodeInfo {
                scope: "prod".into(),
                path: None,
                integrity: None,
            },
        );

        graph
            .add_edge(&graph.root_node_id.clone(), "node-direct")
            .unwrap();
        graph.add_edge("node-direct", "node-transitive").unwrap();

        assert!(graph.is_transitive(&transitive.id));

        let paths = graph.pkg_paths_to_root(&transitive.id, 10);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0][0].name, "my-app");
        assert_eq!(paths[0][1].name, "express");
        assert_eq!(paths[0][2].name, "qs");
    }

    #[test]
    fn test_dep_graph_cycle_detection() {
        let root = PkgInfo::new("cycle-app", "1.0.0", "npm");
        let mut graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "npm".into(),
                version: "1.0.0".into(),
            },
        );

        let a = PkgInfo::new("a", "1.0.0", "npm");
        let b = PkgInfo::new("b", "1.0.0", "npm");

        graph.add_pkg(a.clone());
        graph.add_pkg(b.clone());

        graph.add_node(
            "node-a".into(),
            a.id.clone(),
            NodeInfo {
                scope: "prod".into(),
                path: None,
                integrity: None,
            },
        );
        graph.add_node(
            "node-b".into(),
            b.id.clone(),
            NodeInfo {
                scope: "prod".into(),
                path: None,
                integrity: None,
            },
        );

        graph
            .add_edge(&graph.root_node_id.clone(), "node-a")
            .unwrap();
        graph.add_edge("node-a", "node-b").unwrap();
        assert!(!graph.has_cycles());

        graph.add_edge("node-b", "node-a").unwrap();
        assert!(graph.has_cycles());
    }

    #[test]
    fn test_dep_graph_serialization() {
        let root = PkgInfo::new("schema-app", "1.0.0", "npm");
        let graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "npm".into(),
                version: "1.0.0".into(),
            },
        );
        let json = graph.to_json();

        assert_eq!(json["schemaVersion"], "1.2.0");
        assert!(json["graph"]["rootNodeId"].is_string());
        assert!(json["graph"]["nodes"].is_array());
        assert!(json["pkgs"].is_array());
    }

    #[test]
    fn test_dep_graph_is_dev_only() {
        let root = PkgInfo::new("app", "1.0.0", "npm");
        let mut graph = DepGraph::new(
            root,
            PkgManagerInfo {
                name: "npm".into(),
                version: "3".into(),
            },
        );
        let dev_pkg = PkgInfo::new("vitest", "4.0.0", "npm");
        let mixed_pkg = PkgInfo::new("lodash", "4.17.21", "npm");
        graph.add_pkg(dev_pkg.clone());
        graph.add_pkg(mixed_pkg.clone());

        graph.add_node(
            "npm:node_modules/vitest@4.0.0".into(),
            dev_pkg.id.clone(),
            NodeInfo {
                scope: "dev".into(),
                path: None,
                integrity: None,
            },
        );
        graph.add_node(
            "npm:node_modules/lodash@4.17.21".into(),
            mixed_pkg.id.clone(),
            NodeInfo {
                scope: "prod".into(),
                path: None,
                integrity: None,
            },
        );
        graph.add_node(
            "npm:node_modules/vitest/node_modules/lodash@4.17.21".into(),
            mixed_pkg.id.clone(),
            NodeInfo {
                scope: "dev".into(),
                path: None,
                integrity: None,
            },
        );

        assert!(graph.is_dev_only(&dev_pkg.id));
        assert!(!graph.is_dev_only(&mixed_pkg.id));
        assert!(!graph.is_dev_only("npm:missing@0.0.0"));
    }
}
