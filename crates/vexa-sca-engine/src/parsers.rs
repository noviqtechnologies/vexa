#![forbid(unsafe_code)]

//! Pure, sans-I/O lockfile and manifest parsers shared across CLI and Cloud.

use crate::licenses::resolve_python_license;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq)]
pub struct Dep {
    pub name: String,
    pub version: String,
    /// OSV ecosystem name.
    pub ecosystem: &'static str,
    pub direct: bool,
    pub license: Option<String>,
    pub manifest_path: Option<String>,
}

pub fn lockfile_kind(path: &str) -> Option<&'static str> {
    if path.contains("node_modules/") || path.contains(".git/") {
        return None;
    }
    let filename = path.rsplit('/').next().unwrap_or(path);
    match filename {
        "Cargo.lock" => Some("Cargo.lock"),
        "package-lock.json" => Some("package-lock.json"),
        "pnpm-lock.yaml" => Some("pnpm-lock.yaml"),
        "yarn.lock" => Some("yarn.lock"),
        "poetry.lock" => Some("poetry.lock"),
        "uv.lock" => Some("uv.lock"),
        "go.mod" => Some("go.mod"),
        "Gemfile.lock" => Some("Gemfile.lock"),
        _ => {
            if (path.contains("requirements") || filename.contains("requirements"))
                && filename.ends_with(".txt")
            {
                Some("requirements.txt")
            } else {
                None
            }
        }
    }
}

pub fn parse_cargo_lock(src: &str) -> Result<Vec<Dep>, String> {
    let v: toml::Value = src
        .parse()
        .map_err(|e| format!("invalid Cargo.lock: {e}"))?;
    let pkgs = v
        .get("package")
        .and_then(|p| p.as_array())
        .ok_or("Cargo.lock has no packages")?;

    // Workspace members have no `source`; their dependency lists define the direct set.
    let mut direct: HashSet<String> = HashSet::new();
    for p in pkgs.iter().filter(|p| p.get("source").is_none()) {
        for d in p
            .get("dependencies")
            .and_then(|d| d.as_array())
            .into_iter()
            .flatten()
        {
            if let Some(s) = d.as_str() {
                direct.insert(s.split(' ').next().unwrap_or(s).to_string());
            }
        }
    }

    let mut out = Vec::new();
    for p in pkgs {
        if p.get("source").is_none() {
            continue; // local crate, not a third-party dependency
        }
        let (Some(name), Some(version)) = (
            p.get("name").and_then(|n| n.as_str()),
            p.get("version").and_then(|n| n.as_str()),
        ) else {
            continue;
        };
        out.push(Dep {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem: "crates.io",
            direct: direct.contains(name),
            license: None,
            manifest_path: None,
        });
    }
    Ok(out)
}

pub fn parse_package_lock(src: &str) -> Result<Vec<Dep>, String> {
    let v: serde_json::Value =
        serde_json::from_str(src).map_err(|e| format!("invalid package-lock.json: {e}"))?;
    let mut out = Vec::new();

    if let Some(packages) = v.get("packages").and_then(|p| p.as_object()) {
        // lockfileVersion 2/3: "" is the root project.
        let mut direct: HashSet<String> = HashSet::new();
        if let Some(root) = packages.get("") {
            for key in ["dependencies", "devDependencies", "optionalDependencies"] {
                if let Some(m) = root.get(key).and_then(|d| d.as_object()) {
                    direct.extend(m.keys().cloned());
                }
            }
        }
        for (path, meta) in packages {
            if path.is_empty() || meta.get("link").and_then(|l| l.as_bool()).unwrap_or(false) {
                continue;
            }
            let Some(version) = meta.get("version").and_then(|x| x.as_str()) else {
                continue;
            };
            let name = path
                .rsplit("node_modules/")
                .next()
                .unwrap_or(path)
                .to_string();
            if name.is_empty() {
                continue;
            }
            let lic = meta
                .get("license")
                .and_then(|l| l.as_str())
                .map(|s| s.to_string());
            let is_direct = !path.contains("/node_modules/") && direct.contains(&name);
            out.push(Dep {
                direct: is_direct,
                name,
                version: version.to_string(),
                ecosystem: "npm",
                license: lic,
                manifest_path: None,
            });
        }
    } else if let Some(deps) = v.get("dependencies").and_then(|d| d.as_object()) {
        // lockfileVersion 1: nested tree, top level entries are direct.
        fn walk(map: &serde_json::Map<String, serde_json::Value>, top: bool, out: &mut Vec<Dep>) {
            for (name, meta) in map {
                if let Some(version) = meta.get("version").and_then(|x| x.as_str()) {
                    out.push(Dep {
                        name: name.clone(),
                        version: version.to_string(),
                        ecosystem: "npm",
                        direct: top,
                        license: None,
                        manifest_path: None,
                    });
                }
                if let Some(child) = meta.get("dependencies").and_then(|d| d.as_object()) {
                    walk(child, false, out);
                }
            }
        }
        walk(deps, true, &mut out);
    } else {
        return Err("package-lock.json has neither `packages` nor `dependencies`".to_string());
    }
    Ok(out)
}

pub fn parse_yarn_lock(src: &str) -> Result<Vec<Dep>, String> {
    let mut out = Vec::new();
    let mut current_name = None;
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ')
            && !line.starts_with('\t')
            && (trimmed.ends_with(':') || trimmed.contains('@'))
        {
            let first_spec = trimmed
                .trim_end_matches(':')
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            if let Some(idx) = first_spec.rfind('@') {
                if idx > 0 {
                    current_name = Some(first_spec[..idx].to_string());
                } else {
                    current_name = None;
                }
            } else {
                current_name = None;
            }
        } else if let Some(name) = &current_name {
            if trimmed.starts_with("version") {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() >= 2 {
                    let version = parts[1]
                        .trim_matches('"')
                        .trim_matches(':')
                        .trim_matches('"')
                        .to_string();
                    out.push(Dep {
                        name: name.clone(),
                        version,
                        ecosystem: "npm",
                        direct: false,
                        license: None,
                        manifest_path: None,
                    });
                    current_name = None;
                }
            }
        }
    }
    if out.is_empty() {
        return Err("yarn.lock contains no valid packages".to_string());
    }
    Ok(out)
}

pub fn parse_pnpm_lock(src: &str) -> Result<Vec<Dep>, String> {
    let mut out = Vec::new();
    let mut direct_deps: HashSet<String> = HashSet::new();
    let mut section = "";
    let mut in_root_importer = false;
    let mut in_importer_deps = false;

    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if indent == 0 {
            in_root_importer = false;
            in_importer_deps = false;
            if trimmed == "packages:" {
                section = "packages";
                continue;
            } else if trimmed == "importers:" {
                section = "importers";
                continue;
            } else if matches!(
                trimmed,
                "dependencies:" | "devDependencies:" | "optionalDependencies:"
            ) {
                section = "top_deps";
                continue;
            } else if trimmed.ends_with(':') {
                section = "other";
                continue;
            }
        }

        if section == "top_deps" {
            // pnpm v6/v9 top-level dependencies block
            if indent == 2 {
                let raw_key = trimmed
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('\'')
                    .trim_matches('"');
                if !raw_key.is_empty() {
                    direct_deps.insert(raw_key.to_string());
                }
            }
        } else if section == "importers" {
            if indent == 2 && trimmed.ends_with(':') {
                let imp_name = trimmed
                    .trim_end_matches(':')
                    .trim()
                    .trim_matches('\'')
                    .trim_matches('"');
                in_root_importer = imp_name == ".";
                in_importer_deps = false;
            } else if in_root_importer && indent == 4 {
                in_importer_deps = matches!(
                    trimmed,
                    "dependencies:" | "devDependencies:" | "optionalDependencies:"
                );
            } else if in_root_importer && in_importer_deps && indent == 6 {
                let raw_key = trimmed
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('\'')
                    .trim_matches('"');
                if !raw_key.is_empty() {
                    direct_deps.insert(raw_key.to_string());
                }
            }
        } else if section == "packages"
            && indent == 2
            && trimmed.ends_with(':')
            && trimmed.contains('@')
        {
            let spec = trimmed
                .trim_end_matches(':')
                .trim_matches('\'')
                .trim_matches('"')
                .trim_start_matches('/');
            if let Some(idx) = spec.rfind('@') {
                if idx > 0 {
                    let name = spec[..idx].to_string();
                    let version = spec[idx + 1..]
                        .split('(')
                        .next()
                        .unwrap_or(&spec[idx + 1..])
                        .to_string();
                    if !version.is_empty() {
                        let is_direct = direct_deps.contains(&name);
                        out.push(Dep {
                            name,
                            version,
                            ecosystem: "npm",
                            direct: is_direct,
                            license: None,
                            manifest_path: None,
                        });
                    }
                }
            }
        }
    }

    // Backfill direct flag in case `importers:` appeared after `packages:` in the YAML
    if !direct_deps.is_empty() {
        for dep in &mut out {
            if direct_deps.contains(&dep.name) {
                dep.direct = true;
            }
        }
    }

    if out.is_empty() {
        return Err("pnpm lockfile contains no packages".to_string());
    }
    Ok(out)
}

pub fn parse_package_json_direct_deps(src: &str) -> HashSet<String> {
    let mut direct = HashSet::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(src) else {
        return direct;
    };
    for key in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(obj) = v.get(key).and_then(|d| d.as_object()) {
            for k in obj.keys() {
                direct.insert(k.clone());
            }
        }
    }
    direct
}

pub fn normalize_python_pkg_name(name: &str) -> String {
    crate::python_lock::normalize_python_pkg_name(name)
}

fn extract_pep508_pkg_name(spec: &str) -> Option<String> {
    let clean = spec.split(';').next().unwrap_or(spec).trim();
    if clean.is_empty() {
        return None;
    }
    let end = clean
        .find(|c: char| {
            c.is_whitespace() || matches!(c, '[' | '<' | '>' | '=' | '~' | '!' | '@' | '(')
        })
        .unwrap_or(clean.len());
    let name = clean[..end].trim();
    if name.is_empty() {
        None
    } else {
        Some(normalize_python_pkg_name(name))
    }
}

pub fn parse_pyproject_toml_direct_deps(src: &str) -> HashSet<String> {
    let mut direct = HashSet::new();
    let Ok(v) = src.parse::<toml::Value>() else {
        return direct;
    };

    // PEP 621: [project] dependencies = ["requests>=2.28", ...]
    if let Some(deps) = v
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
    {
        for item in deps {
            if let Some(s) = item.as_str() {
                if let Some(name) = extract_pep508_pkg_name(s) {
                    direct.insert(name);
                }
            }
        }
    }

    // PEP 621: [project.optional-dependencies]
    if let Some(opt_table) = v
        .get("project")
        .and_then(|p| p.get("optional-dependencies"))
        .and_then(|d| d.as_table())
    {
        for arr in opt_table.values().filter_map(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Some(name) = extract_pep508_pkg_name(s) {
                        direct.insert(name);
                    }
                }
            }
        }
    }

    // Poetry: [tool.poetry.dependencies] & [tool.poetry.dev-dependencies] & [tool.poetry.group.*.dependencies]
    if let Some(poetry) = v.get("tool").and_then(|t| t.get("poetry")) {
        for key in ["dependencies", "dev-dependencies"] {
            if let Some(tbl) = poetry.get(key).and_then(|d| d.as_table()) {
                for pkg_name in tbl.keys() {
                    if !pkg_name.eq_ignore_ascii_case("python") {
                        direct.insert(normalize_python_pkg_name(pkg_name));
                    }
                }
            }
        }
        if let Some(groups) = poetry.get("group").and_then(|g| g.as_table()) {
            for grp in groups.values() {
                if let Some(tbl) = grp.get("dependencies").and_then(|d| d.as_table()) {
                    for pkg_name in tbl.keys() {
                        if !pkg_name.eq_ignore_ascii_case("python") {
                            direct.insert(normalize_python_pkg_name(pkg_name));
                        }
                    }
                }
            }
        }
    }

    // uv: [dependency-groups]
    if let Some(dep_groups) = v.get("dependency-groups").and_then(|g| g.as_table()) {
        for arr in dep_groups.values().filter_map(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Some(name) = extract_pep508_pkg_name(s) {
                        direct.insert(name);
                    }
                }
            }
        }
    }

    direct
}

pub fn parse_requirements_txt(src: &str) -> Result<Vec<Dep>, String> {
    let mut out = Vec::new();
    let mut current_section_license: Option<String> = None;
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            let comment = trimmed.trim_start_matches('#').trim();
            let upper = comment.to_uppercase();
            if upper.contains("GPL-3.0")
                || upper.contains("GPLV3")
                || upper.contains("STRONG COPYLEFT")
            {
                if upper.contains("AGPL") {
                    current_section_license = Some("AGPL-3.0".to_string());
                } else if upper.contains("LGPL") {
                    current_section_license = Some("LGPL-3.0".to_string());
                } else {
                    current_section_license = Some("GPL-3.0".to_string());
                }
            } else if upper.contains("AGPL-3.0")
                || upper.contains("AGPLV3")
                || upper.contains("AGPL")
            {
                current_section_license = Some("AGPL-3.0".to_string());
            } else if upper.contains("LGPL-3.0")
                || upper.contains("LGPL-2.1")
                || upper.contains("LGPL")
                || upper.contains("WEAK COPYLEFT")
            {
                current_section_license = Some("LGPL-3.0".to_string());
            } else if upper.contains("MIT") {
                current_section_license = Some("MIT".to_string());
            } else if upper.contains("APACHE") {
                current_section_license = Some("Apache-2.0".to_string());
            } else if upper.contains("BSD") {
                current_section_license = Some("BSD-3-Clause".to_string());
            }
            continue;
        }
        if trimmed.starts_with('-') {
            continue;
        }
        let inline_comment = if let Some(idx) = trimmed.find('#') {
            let c = trimmed[idx + 1..].trim();
            if !c.is_empty() {
                Some(c)
            } else {
                None
            }
        } else {
            None
        };
        let spec = trimmed
            .split(';')
            .next()
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("")
            .trim();
        if spec.is_empty() {
            continue;
        }
        // Match multi-character PEP-440 operators before single-character `<` / `>`.
        let operators = ["===", "==", ">=", "<=", "~=", "!=", "<", ">"];
        let mut matched = false;
        for op in operators {
            if let Some(idx) = spec.find(op) {
                let raw_name = spec[..idx].trim();
                let name = raw_name
                    .split('[')
                    .next()
                    .unwrap_or(raw_name)
                    .trim()
                    .to_string();
                let ver_part = spec[idx + op.len()..].trim();
                let raw_version = ver_part.split(',').next().unwrap_or(ver_part).trim();
                // Only exact pins (`==`, `===`) and lower-bound pins (`>=`, `~=`) carry a
                // concrete version to evaluate; upper-bound-only (`<`, `<=`) or exclusion (`!=`)
                // specifiers do not specify an installed version.
                let version = match op {
                    "==" | "===" | ">=" | "~=" if !raw_version.is_empty() => {
                        raw_version.to_string()
                    }
                    _ => "unpinned".to_string(),
                };
                if !name.is_empty() {
                    let lic = resolve_python_license(
                        &name,
                        inline_comment,
                        current_section_license.as_deref(),
                    );
                    out.push(Dep {
                        name,
                        version,
                        ecosystem: "PyPI",
                        direct: true,
                        license: Some(lic),
                        manifest_path: None,
                    });
                    matched = true;
                    break;
                }
            }
        }
        if !matched && !spec.is_empty() {
            let raw_name = spec.split_whitespace().next().unwrap_or(spec);
            let name = raw_name
                .split('[')
                .next()
                .unwrap_or(raw_name)
                .trim()
                .to_string();
            if !name.is_empty() {
                let lic = resolve_python_license(
                    &name,
                    inline_comment,
                    current_section_license.as_deref(),
                );
                out.push(Dep {
                    name,
                    version: "unpinned".to_string(),
                    ecosystem: "PyPI",
                    direct: true,
                    license: Some(lic),
                    manifest_path: None,
                });
            }
        }
    }
    if out.is_empty() {
        return Err("requirements.txt contains no packages".to_string());
    }
    Ok(out)
}

pub fn parse_poetry_or_uv_lock(src: &str) -> Result<Vec<Dep>, String> {
    let graph = crate::python_lock::parse_python_toml_lock(src)?;
    let out: Vec<Dep> = graph
        .packages
        .into_iter()
        .map(|p| Dep {
            name: p.name,
            version: p.version,
            ecosystem: "PyPI",
            direct: p.is_direct,
            license: None,
            manifest_path: None,
        })
        .collect();
    if out.is_empty() {
        return Err("no package entries found".to_string());
    }
    Ok(out)
}

pub fn parse_go_mod(src: &str) -> Result<Vec<Dep>, String> {
    let mut out = Vec::new();
    let mut in_require = false;
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("require (") {
            in_require = true;
            continue;
        }
        if in_require && trimmed == ")" {
            in_require = false;
            continue;
        }
        if in_require || trimmed.starts_with("require ") {
            let s = if trimmed.starts_with("require ") {
                trimmed.strip_prefix("require ").unwrap().trim()
            } else {
                trimmed
            };
            if s.is_empty() || s.starts_with("//") {
                continue;
            }
            let direct = !s.contains("// indirect");
            let clean = s.split("//").next().unwrap_or("").trim();
            let parts: Vec<&str> = clean.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();
                let version = parts[1].trim_start_matches('v').to_string();
                out.push(Dep {
                    name,
                    version,
                    ecosystem: "Go",
                    direct,
                    license: None,
                    manifest_path: None,
                });
            }
        }
    }
    if out.is_empty() {
        return Err("go.mod contains no require directives".to_string());
    }
    Ok(out)
}

pub fn parse_gemfile_lock(src: &str) -> Result<Vec<Dep>, String> {
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed == "specs:" {
            in_specs = true;
            continue;
        }
        if in_specs {
            if !line.starts_with("  ") && !line.is_empty() {
                in_specs = false;
                continue;
            }
            if line.starts_with("    ")
                && !line.starts_with("      ")
                && trimmed.contains('(')
                && trimmed.ends_with(')')
            {
                let name = trimmed.split('(').next().unwrap_or("").trim().to_string();
                let ver_part = trimmed
                    .split('(')
                    .nth(1)
                    .unwrap_or("")
                    .trim_end_matches(')')
                    .trim();
                let version = ver_part
                    .split_whitespace()
                    .last()
                    .unwrap_or(ver_part)
                    .to_string();
                if !name.is_empty() && !version.is_empty() {
                    out.push(Dep {
                        name,
                        version,
                        ecosystem: "RubyGems",
                        direct: true,
                        license: None,
                        manifest_path: None,
                    });
                }
            }
        }
    }
    if out.is_empty() {
        return Err("Gemfile.lock contains no specs".to_string());
    }
    Ok(out)
}

pub fn parse_lockfile(kind: &str, src: &str) -> Result<Vec<Dep>, String> {
    match kind {
        "Cargo.lock" => parse_cargo_lock(src),
        "package-lock.json" => parse_package_lock(src),
        "pnpm-lock.yaml" => parse_pnpm_lock(src),
        "yarn.lock" => parse_yarn_lock(src),
        "requirements.txt" => parse_requirements_txt(src),
        "poetry.lock" | "uv.lock" => parse_poetry_or_uv_lock(src),
        "go.mod" => parse_go_mod(src),
        "Gemfile.lock" => parse_gemfile_lock(src),
        other => Err(format!("unsupported lockfile {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_requirements_handles_pep440_upper_bounds_extras_and_unpinned() {
        let reqs = "urllib3<2\r\ntorch\nrequests[security]==2.31.0\npyyaml>=6.0,<7.0\nscipy>1.10\n";
        let deps = parse_requirements_txt(reqs).expect("should parse requirements");
        assert_eq!(deps.len(), 5);

        assert_eq!(deps[0].name, "urllib3");
        assert_eq!(deps[0].version, "unpinned");

        assert_eq!(deps[1].name, "torch");
        assert_eq!(deps[1].version, "unpinned");

        assert_eq!(deps[2].name, "requests");
        assert_eq!(deps[2].version, "2.31.0");

        assert_eq!(deps[3].name, "pyyaml");
        assert_eq!(deps[3].version, "6.0");

        assert_eq!(deps[4].name, "scipy");
        assert_eq!(deps[4].version, "unpinned");
    }
}
