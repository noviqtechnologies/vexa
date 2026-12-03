#![forbid(unsafe_code)]

use crate::core::dep_graph::{DepGraph, NodeInfo, PkgManagerInfo};
use crate::types::PkgInfo;
use roxmltree::{Document, Node};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub struct PomXmlParser;

impl PomXmlParser {
    pub fn parse(path_or_dir: &Path) -> Result<DepGraph, String> {
        if path_or_dir.is_file() {
            let file_name = path_or_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if file_name == "gradle.lockfile" {
                let project_dir = path_or_dir.parent().unwrap_or(Path::new("."));
                return Self::parse_gradle_lockfile(project_dir, path_or_dir);
            }
        } else if path_or_dir.is_dir() {
            let gradle_lock = path_or_dir.join("gradle.lockfile");
            if gradle_lock.exists() {
                return Self::parse_gradle_lockfile(path_or_dir, &gradle_lock);
            }
        }

        let (project_dir, pom_path) = if path_or_dir.is_dir() {
            (path_or_dir.to_path_buf(), path_or_dir.join("pom.xml"))
        } else {
            (
                path_or_dir.parent().unwrap_or(Path::new(".")).to_path_buf(),
                path_or_dir.to_path_buf(),
            )
        };

        if !pom_path.exists() {
            return Err(format!("pom.xml not found at {}", pom_path.display()));
        }

        let content =
            fs::read_to_string(&pom_path).map_err(|e| format!("Failed to read pom.xml: {}", e))?;

        if content.len() > crate::parsers::MAX_MANIFEST_SIZE_BYTES {
            return Err("pom.xml exceeds maximum size limit of 15 MB".to_string());
        }

        let doc = Document::parse(&content)
            .map_err(|e| format!("Failed to parse XML in {}: {}", pom_path.display(), e))?;
        let root = doc.root_element();

        let mut properties = HashMap::new();
        let mut managed_versions = HashMap::new();

        // 1. Check parent POM chain (local relativePath + ~/.m2/repository, bounded to 5 hops)
        let mut parent_coords: Option<(String, String, String)> = None;
        if let Some(parent_node) = Self::find_child(root, "parent") {
            let pg = Self::child_text(parent_node, "groupId");
            let pa = Self::child_text(parent_node, "artifactId");
            let pv = Self::child_text(parent_node, "version");
            if let (Some(g), Some(a), Some(v)) = (pg, pa, pv) {
                parent_coords = Some((g, a, v));
            }
        }
        Self::load_parent_pom(&pom_path, root, &mut properties, &mut managed_versions, 0);

        // 2. Load current POM properties
        Self::extract_properties(root, &mut properties);

        let root_artifact = Self::child_text(root, "artifactId").unwrap_or_else(|| {
            project_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("java-app")
                .to_string()
        });
        let root_group = Self::child_text(root, "groupId")
            .or_else(|| {
                Self::find_child(root, "parent").and_then(|p| Self::child_text(p, "groupId"))
            })
            .unwrap_or_else(|| "com.example".to_string());
        let root_version = Self::child_text(root, "version")
            .or_else(|| {
                Self::find_child(root, "parent").and_then(|p| Self::child_text(p, "version"))
            })
            .unwrap_or_else(|| "1.0.0".to_string());

        properties.insert("project.version".to_string(), root_version.clone());
        properties.insert("version".to_string(), root_version.clone());
        properties.insert("project.groupId".to_string(), root_group.clone());
        properties.insert("groupId".to_string(), root_group);
        properties.insert("project.artifactId".to_string(), root_artifact.clone());
        properties.insert("artifactId".to_string(), root_artifact.clone());

        // 3. Load dependencyManagement from current POM (including BOM imports from ~/.m2)
        Self::extract_dependency_management(root, &properties, &mut managed_versions);

        let root_pkg = PkgInfo::new(root_artifact, root_version, "Maven");
        let mut graph = DepGraph::new(
            root_pkg,
            PkgManagerInfo {
                name: "maven".to_string(),
                version: "pom.xml".to_string(),
            },
        );

        // 3b. Try `mvn dependency:tree` if Maven/mvnw is available and not disabled.
        // This resolves full parent BOMs, properties, exclusions, and transitive trees.
        if Self::try_populate_via_mvn(&project_dir, &pom_path, &mut graph) {
            return Ok(graph);
        }

        let mut direct_coords_for_m2: Vec<(String, String, String, String)> = Vec::new();

        // 4. Parse <dependencies> directly under <project> (excluding <dependencyManagement>)
        if let Some(deps_node) = Self::find_child(root, "dependencies") {
            for dep in deps_node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "dependency")
            {
                let group_id =
                    Self::child_text(dep, "groupId").map(|g| Self::interpolate(&g, &properties));
                let artifact_id =
                    Self::child_text(dep, "artifactId").map(|a| Self::interpolate(&a, &properties));
                let mut version =
                    Self::child_text(dep, "version").map(|v| Self::interpolate(&v, &properties));
                let scope = Self::child_text(dep, "scope")
                    .map(|s| Self::interpolate(&s, &properties))
                    .unwrap_or_else(|| "prod".to_string());

                if let (Some(gid), Some(aid)) = (group_id, artifact_id) {
                    if version.is_none()
                        || version.as_deref() == Some("")
                        || version.as_deref() == Some("unresolved")
                    {
                        if let Some(mv) = managed_versions.get(&(gid.clone(), aid.clone())) {
                            version = Some(mv.clone());
                        } else if let Some((ref pg, ref pa, ref pv)) = parent_coords {
                            // Spring Boot parent BOM: spring-boot-* starters share the parent version
                            if pg == "org.springframework.boot"
                                && (pa == "spring-boot-starter-parent"
                                    || pa == "spring-boot-dependencies")
                                && gid == "org.springframework.boot"
                                && aid.starts_with("spring-boot")
                            {
                                version = Some(pv.clone());
                            }
                        }
                    }
                    let ver_str = version.unwrap_or_else(|| "unresolved".to_string());
                    let full_name = format!("{}:{}", gid, aid);
                    let pkg_info = PkgInfo::new(&full_name, &ver_str, "Maven");
                    graph.add_pkg(pkg_info.clone());

                    let node_id = format!("maven:{}@{}", full_name, ver_str);
                    graph.add_node(
                        node_id.clone(),
                        pkg_info.id,
                        NodeInfo {
                            scope: scope.clone(),
                            path: None,
                            integrity: None,
                        },
                    );

                    let _ = graph.add_edge(&graph.root_node_id.clone(), &node_id);

                    if ver_str != "unresolved" && scope != "test" {
                        direct_coords_for_m2.push((gid, aid, ver_str, node_id));
                    }
                }
            }
        }

        // 5. Fallback transitive resolution from local ~/.m2/repository if present
        if let Some(m2_repo) = Self::m2_repository_dir() {
            let mut visited_poms = std::collections::HashSet::new();
            for (gid, aid, ver, parent_node_id) in direct_coords_for_m2 {
                Self::resolve_m2_transitives(
                    &m2_repo,
                    &gid,
                    &aid,
                    &ver,
                    &parent_node_id,
                    &managed_versions,
                    &mut graph,
                    &mut visited_poms,
                    0,
                );
            }
        }

        Ok(graph)
    }

    pub fn parse_gradle_lockfile(project_dir: &Path, lock_path: &Path) -> Result<DepGraph, String> {
        let content = fs::read_to_string(lock_path)
            .map_err(|e| format!("Failed to read {}: {}", lock_path.display(), e))?;

        if content.len() > crate::parsers::MAX_MANIFEST_SIZE_BYTES {
            return Err("gradle.lockfile exceeds maximum size limit of 15 MB".to_string());
        }

        let root_name = project_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("gradle-app");

        let root_pkg = PkgInfo::new(root_name, "1.0.0", "Maven");
        let mut graph = DepGraph::new(
            root_pkg,
            PkgManagerInfo {
                name: "gradle".to_string(),
                version: "gradle.lockfile".to_string(),
            },
        );

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("empty=") {
                continue;
            }
            // Format: group:artifact:version=configurations (e.g. org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath,runtimeClasspath)
            let coord_part = trimmed.split('=').next().unwrap_or(trimmed).trim();
            let parts: Vec<&str> = coord_part.split(':').collect();
            if parts.len() >= 3 {
                let group = parts[0].trim();
                let artifact = parts[1].trim();
                let version = parts[2].trim();
                if !group.is_empty() && !artifact.is_empty() && !version.is_empty() {
                    let full_name = format!("{}:{}", group, artifact);
                    let pkg_info = PkgInfo::new(&full_name, version, "Maven");
                    graph.add_pkg(pkg_info.clone());

                    let node_id = format!("maven:{}@{}", full_name, version);
                    graph.add_node(
                        node_id.clone(),
                        pkg_info.id,
                        NodeInfo {
                            scope: "prod".to_string(),
                            path: None,
                            integrity: None,
                        },
                    );
                    let _ = graph.add_edge(&graph.root_node_id.clone(), &node_id);
                }
            }
        }

        Ok(graph)
    }

    fn find_child<'a, 'input>(node: Node<'a, 'input>, tag: &str) -> Option<Node<'a, 'input>> {
        node.children()
            .find(|n| n.is_element() && n.tag_name().name() == tag)
    }

    fn child_text(node: Node<'_, '_>, tag: &str) -> Option<String> {
        Self::find_child(node, tag)
            .and_then(|n| n.text())
            .map(|t| t.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn interpolate(val: &str, properties: &HashMap<String, String>) -> String {
        let mut result = val.to_string();
        for _ in 0..5 {
            let start = match result.find("${") {
                Some(s) => s,
                None => break,
            };
            let end = match result[start..].find('}') {
                Some(e) => start + e,
                None => break,
            };
            let prop_key = &result[start + 2..end];
            if let Some(prop_val) = properties.get(prop_key) {
                result.replace_range(start..=end, prop_val);
            } else {
                break;
            }
        }
        result
    }

    fn extract_properties(root: Node<'_, '_>, properties: &mut HashMap<String, String>) {
        if let Some(props_node) = Self::find_child(root, "properties") {
            for prop in props_node.children().filter(|n| n.is_element()) {
                let key = prop.tag_name().name().to_string();
                if let Some(val) = prop.text() {
                    properties.insert(key, val.trim().to_string());
                }
            }
        }
    }

    fn extract_dependency_management(
        root: Node<'_, '_>,
        properties: &HashMap<String, String>,
        managed_versions: &mut HashMap<(String, String), String>,
    ) {
        if let Some(dm_node) = Self::find_child(root, "dependencyManagement") {
            if let Some(deps_node) = Self::find_child(dm_node, "dependencies") {
                for dep in deps_node
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "dependency")
                {
                    let gid =
                        Self::child_text(dep, "groupId").map(|g| Self::interpolate(&g, properties));
                    let aid = Self::child_text(dep, "artifactId")
                        .map(|a| Self::interpolate(&a, properties));
                    let ver =
                        Self::child_text(dep, "version").map(|v| Self::interpolate(&v, properties));
                    let scope =
                        Self::child_text(dep, "scope").map(|s| Self::interpolate(&s, properties));
                    let dep_type =
                        Self::child_text(dep, "type").map(|t| Self::interpolate(&t, properties));
                    if let (Some(g), Some(a), Some(v)) = (gid, aid, ver) {
                        if scope.as_deref() == Some("import") && dep_type.as_deref() == Some("pom")
                        {
                            if let Some(m2) = Self::m2_repository_dir() {
                                if let Some(bom_path) = Self::m2_pom_path(&m2, &g, &a, &v) {
                                    if let Ok(bom_content) = fs::read_to_string(&bom_path) {
                                        if bom_content.len()
                                            <= crate::parsers::MAX_MANIFEST_SIZE_BYTES
                                        {
                                            if let Ok(bom_doc) = Document::parse(&bom_content) {
                                                let bom_root = bom_doc.root_element();
                                                let mut bom_props = properties.clone();
                                                Self::extract_properties(bom_root, &mut bom_props);
                                                Self::extract_dependency_management(
                                                    bom_root,
                                                    &bom_props,
                                                    managed_versions,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            managed_versions.entry((g, a)).or_insert(v);
                        }
                    }
                }
            }
        }
    }

    fn load_parent_pom(
        pom_path: &Path,
        root: Node<'_, '_>,
        properties: &mut HashMap<String, String>,
        managed_versions: &mut HashMap<(String, String), String>,
        depth: usize,
    ) {
        if depth >= 5 {
            return;
        }
        if let Some(parent_node) = Self::find_child(root, "parent") {
            let rel_path = Self::child_text(parent_node, "relativePath")
                .unwrap_or_else(|| "../pom.xml".to_string());
            let local_parent = pom_path.parent().unwrap_or(Path::new(".")).join(&rel_path);
            let parent_pom_path = if local_parent.is_file() {
                Some(local_parent)
            } else if let (Some(pg), Some(pa), Some(pv)) = (
                Self::child_text(parent_node, "groupId"),
                Self::child_text(parent_node, "artifactId"),
                Self::child_text(parent_node, "version"),
            ) {
                Self::m2_repository_dir().and_then(|m2| Self::m2_pom_path(&m2, &pg, &pa, &pv))
            } else {
                None
            };

            if let Some(pp) = parent_pom_path {
                if let Ok(parent_content) = fs::read_to_string(&pp) {
                    if parent_content.len() <= crate::parsers::MAX_MANIFEST_SIZE_BYTES {
                        if let Ok(parent_doc) = Document::parse(&parent_content) {
                            let parent_root = parent_doc.root_element();
                            Self::load_parent_pom(
                                &pp,
                                parent_root,
                                properties,
                                managed_versions,
                                depth + 1,
                            );
                            Self::extract_properties(parent_root, properties);
                            Self::extract_dependency_management(
                                parent_root,
                                properties,
                                managed_versions,
                            );
                        }
                    }
                }
            }
        }
    }

    fn m2_repository_dir() -> Option<std::path::PathBuf> {
        if let Some(m2_home) = std::env::var_os("MAVEN_USER_HOME") {
            let repo = std::path::PathBuf::from(m2_home).join("repository");
            if repo.is_dir() {
                return Some(repo);
            }
        }
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(std::path::PathBuf::from)?;
        let repo = home.join(".m2").join("repository");
        if repo.is_dir() {
            Some(repo)
        } else {
            None
        }
    }

    fn is_safe_coord_segment(s: &str) -> bool {
        !s.is_empty()
            && !s.contains("..")
            && !s.contains('/')
            && !s.contains('\\')
            && !s.contains('\0')
    }

    fn m2_pom_path(
        m2_repo: &Path,
        group_id: &str,
        artifact_id: &str,
        version: &str,
    ) -> Option<std::path::PathBuf> {
        if !Self::is_safe_coord_segment(group_id)
            || !Self::is_safe_coord_segment(artifact_id)
            || !Self::is_safe_coord_segment(version)
        {
            return None;
        }
        let mut path = m2_repo.to_path_buf();
        for seg in group_id.split('.') {
            if seg.is_empty() {
                return None;
            }
            path.push(seg);
        }
        path.push(artifact_id);
        path.push(version);
        path.push(format!("{}-{}.pom", artifact_id, version));
        if path.is_file() {
            Some(path)
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_m2_transitives(
        m2_repo: &Path,
        group_id: &str,
        artifact_id: &str,
        version: &str,
        parent_node_id: &str,
        parent_managed: &HashMap<(String, String), String>,
        graph: &mut DepGraph,
        visited: &mut std::collections::HashSet<String>,
        depth: usize,
    ) {
        if depth >= 4 {
            return;
        }
        let key = format!("{}:{}@{}", group_id, artifact_id, version);
        if !visited.insert(key) {
            return;
        }
        let Some(pom_path) = Self::m2_pom_path(m2_repo, group_id, artifact_id, version) else {
            return;
        };
        let Ok(content) = fs::read_to_string(&pom_path) else {
            return;
        };
        if content.len() > crate::parsers::MAX_MANIFEST_SIZE_BYTES {
            return;
        }
        let Ok(doc) = Document::parse(&content) else {
            return;
        };
        let root = doc.root_element();
        let mut props = HashMap::new();
        let mut managed = parent_managed.clone();
        Self::load_parent_pom(&pom_path, root, &mut props, &mut managed, 0);
        Self::extract_properties(root, &mut props);
        props.insert("project.version".to_string(), version.to_string());
        props.insert("project.groupId".to_string(), group_id.to_string());
        props.insert("project.artifactId".to_string(), artifact_id.to_string());
        Self::extract_dependency_management(root, &props, &mut managed);

        if let Some(deps_node) = Self::find_child(root, "dependencies") {
            for dep in deps_node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "dependency")
            {
                if Self::child_text(dep, "optional").as_deref() == Some("true") {
                    continue;
                }
                let scope = Self::child_text(dep, "scope")
                    .map(|s| Self::interpolate(&s, &props))
                    .unwrap_or_else(|| "compile".to_string());
                if scope == "test" || scope == "provided" {
                    continue;
                }
                let Some(gid) =
                    Self::child_text(dep, "groupId").map(|g| Self::interpolate(&g, &props))
                else {
                    continue;
                };
                let Some(aid) =
                    Self::child_text(dep, "artifactId").map(|a| Self::interpolate(&a, &props))
                else {
                    continue;
                };
                let ver = Self::child_text(dep, "version")
                    .map(|v| Self::interpolate(&v, &props))
                    .or_else(|| managed.get(&(gid.clone(), aid.clone())).cloned());
                let Some(ver_str) = ver.filter(|v| !v.is_empty() && !v.contains("${")) else {
                    continue;
                };

                let full_name = format!("{}:{}", gid, aid);
                let pkg_info = PkgInfo::new(&full_name, &ver_str, "Maven");
                graph.add_pkg(pkg_info.clone());

                let child_node_id = format!("maven:{}@{}", full_name, ver_str);
                graph.add_node(
                    child_node_id.clone(),
                    pkg_info.id,
                    NodeInfo {
                        scope: "prod".to_string(),
                        path: None,
                        integrity: None,
                    },
                );
                let _ = graph.add_edge(parent_node_id, &child_node_id);

                Self::resolve_m2_transitives(
                    m2_repo,
                    &gid,
                    &aid,
                    &ver_str,
                    &child_node_id,
                    &managed,
                    graph,
                    visited,
                    depth + 1,
                );
            }
        }
    }

    fn try_populate_via_mvn(project_dir: &Path, pom_path: &Path, graph: &mut DepGraph) -> bool {
        if std::env::var_os("VEXA_DISABLE_MVN").is_some()
            || std::env::var_os("VEXA_OFFLINE_MAVEN").is_some()
        {
            return false;
        }
        let wrapper_name = if cfg!(windows) { "mvnw.cmd" } else { "mvnw" };
        let mvn_cmd = if project_dir.join(wrapper_name).is_file() {
            project_dir.join(wrapper_name)
        } else {
            std::path::PathBuf::from(if cfg!(windows) { "mvn.cmd" } else { "mvn" })
        };

        let output = std::process::Command::new(&mvn_cmd)
            .current_dir(project_dir)
            .arg("-f")
            .arg(pom_path)
            .args(["dependency:tree", "-DoutputType=text", "-B", "-ntp", "-q"])
            .output();

        let Ok(out) = output else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Self::parse_mvn_dependency_tree(&stdout, graph)
    }

    /// Parses standard `mvn dependency:tree` text output into `graph`.
    pub fn parse_mvn_dependency_tree(output: &str, graph: &mut DepGraph) -> bool {
        let mut stack: Vec<(usize, String)> = vec![(0, graph.root_node_id.clone())];
        let mut added = 0usize;

        for raw_line in output.lines() {
            let line = raw_line.strip_prefix("[INFO] ").unwrap_or(raw_line);
            let Some(marker_pos) = line.find("+- ").or_else(|| line.find("\\- ")) else {
                continue;
            };
            let depth = (marker_pos / 3) + 1;
            let coord = line[marker_pos + 3..].trim();
            // Format: groupId:artifactId:packaging:version:scope (or with classifier: 6 parts)
            let parts: Vec<&str> = coord.split(':').collect();
            if parts.len() < 5 {
                continue;
            }
            let gid = parts[0].trim();
            let aid = parts[1].trim();
            let (ver, scope) = if parts.len() >= 6 {
                (parts[4].trim(), parts[5].trim())
            } else {
                (parts[3].trim(), parts[4].trim())
            };
            if gid.is_empty() || aid.is_empty() || ver.is_empty() {
                continue;
            }

            while stack.last().is_some_and(|(d, _)| *d >= depth) {
                stack.pop();
            }
            let parent_id = stack
                .last()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| graph.root_node_id.clone());

            let full_name = format!("{}:{}", gid, aid);
            let pkg_info = PkgInfo::new(&full_name, ver, "Maven");
            graph.add_pkg(pkg_info.clone());

            let node_id = format!("maven:{}@{}", full_name, ver);
            let mapped_scope = if scope == "test" { "test" } else { "prod" };
            graph.add_node(
                node_id.clone(),
                pkg_info.id,
                NodeInfo {
                    scope: mapped_scope.to_string(),
                    path: None,
                    integrity: None,
                },
            );
            let _ = graph.add_edge(&parent_id, &node_id);
            stack.push((depth, node_id));
            added += 1;
        }

        added > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pom_xml_parser_fixture() {
        let fixture_dir = Path::new("test/fixtures/java-app");
        let graph = PomXmlParser::parse(fixture_dir).expect("should parse pom.xml");

        let pkgs = graph.get_all_pkgs();
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();

        assert!(names.contains(&"org.apache.logging.log4j:log4j-core"));
        assert!(names.contains(&"org.springframework.boot:spring-boot-starter-web"));

        let log4j = pkgs
            .iter()
            .find(|p| p.name == "org.apache.logging.log4j:log4j-core")
            .unwrap();
        assert_eq!(log4j.version, "2.14.1");
        assert_eq!(log4j.ecosystem, "Maven");
    }

    #[test]
    fn test_pom_xml_property_interpolation_and_dep_mgmt() {
        let temp_dir = std::env::temp_dir().join(format!("vexa_test_pom_{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let pom = temp_dir.join("pom.xml");
        fs::write(
            &pom,
            r#"
<project>
  <groupId>com.acme</groupId>
  <artifactId>my-app</artifactId>
  <version>3.2.1</version>
  <properties>
    <guava.version>31.1-jre</guava.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>commons-io</groupId>
        <artifactId>commons-io</artifactId>
        <version>2.11.0</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>${guava.version}</version>
    </dependency>
    <dependency>
      <groupId>commons-io</groupId>
      <artifactId>commons-io</artifactId>
    </dependency>
  </dependencies>
</project>
"#,
        )
        .unwrap();

        let graph = PomXmlParser::parse(&temp_dir).expect("should parse interpolated pom.xml");
        let pkgs = graph.get_all_pkgs();

        let guava = pkgs
            .iter()
            .find(|p| p.name == "com.google.guava:guava")
            .unwrap();
        assert_eq!(guava.version, "31.1-jre");

        let commons = pkgs
            .iter()
            .find(|p| p.name == "commons-io:commons-io")
            .unwrap();
        assert_eq!(commons.version, "2.11.0");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_spring_boot_parent_version_inheritance_and_safe_coords() {
        let temp_dir =
            std::env::temp_dir().join(format!("vexa_test_sb_parent_{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let pom_path = temp_dir.join("pom.xml");
        fs::write(
            &pom_path,
            r#"<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>2.1.13.RELEASE</version>
  </parent>
  <groupId>com.acme</groupId>
  <artifactId>demo</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
  </dependencies>
</project>"#,
        )
        .unwrap();

        let graph = PomXmlParser::parse(&temp_dir).expect("should parse spring boot parent pom");
        let pkgs = graph.get_all_pkgs();
        let web = pkgs
            .iter()
            .find(|p| p.name == "org.springframework.boot:spring-boot-starter-web")
            .unwrap();
        assert_eq!(web.version, "2.1.13.RELEASE");

        assert!(!PomXmlParser::is_safe_coord_segment("../evil"));
        assert!(!PomXmlParser::is_safe_coord_segment("a/b"));
        assert!(PomXmlParser::is_safe_coord_segment(
            "org.springframework.boot"
        ));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_gradle_lockfile_parser() {
        let temp_dir =
            std::env::temp_dir().join(format!("vexa_test_gradle_{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let lock = temp_dir.join("gradle.lockfile");
        fs::write(
            &lock,
            r#"# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
# This file is expected to be part of source control.
com.fasterxml.jackson.core:jackson-databind:2.13.4.2=compileClasspath,runtimeClasspath
org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath,runtimeClasspath
empty=
"#,
        )
        .unwrap();

        let graph = PomXmlParser::parse(&lock).expect("should parse gradle.lockfile");
        let pkgs = graph.get_all_pkgs();
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"com.fasterxml.jackson.core:jackson-databind"));
        assert!(names.contains(&"org.apache.logging.log4j:log4j-core"));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_pom_xml_rejects_xxe_doctype() {
        let temp_dir = std::env::temp_dir().join(format!("vexa_test_xxe_{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let pom = temp_dir.join("pom.xml");
        fs::write(
            &pom,
            r#"<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<project><groupId>x</groupId><artifactId>y</artifactId><version>&lol2;</version></project>
"#,
        )
        .unwrap();

        let res = PomXmlParser::parse(&pom);
        assert!(res.is_err(), "roxmltree must reject DOCTYPE / XXE payloads");
        let _ = fs::remove_dir_all(&temp_dir);
    }
}
