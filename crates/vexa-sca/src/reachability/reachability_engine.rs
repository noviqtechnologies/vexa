use crate::reachability::js_ast_analyzer::{
    analyze_file, source_type_for_path, ImportResolutionState,
};
use crate::reachability::workspace_index::WorkspaceAstIndex;
use crate::types::{
    ReachabilityResult, ReachabilityStatus, ReasonCode, UsageSignal, VulnerabilityFinding,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct IndexedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub is_test: bool,
    pub content: String,
    pub parse_failed: bool,
    pub has_dynamic_construct: bool,
    pub has_unresolved_dynamic: bool,
    pub has_reexports: bool,
    pub import_states: Vec<ImportResolutionState>,
}

pub struct ReachabilityEngine {
    pub source_dir: PathBuf,
    pub source_files: Vec<PathBuf>,
    pub indexed_files: Vec<IndexedFile>,
    pub ast_index: WorkspaceAstIndex,
    /// Baseline CVE/GHSA -> vulnerable symbol map loaded from `VEXA_CVE_SYMBOLS_PATH`
    /// or the embedded `data/cve_symbols.json` dataset.
    pub known_functions: HashMap<String, Vec<String>>,
    /// Authoritative vulnerable symbol map loaded from synced `vuln_symbols_v1.json`
    /// (`VEXA_VULN_SYMBOLS_PATH` or `<source_dir>/.sca-cache/vuln_symbols_v1.json`).
    pub external_vuln_symbols: HashMap<String, Vec<String>>,
    pub max_files: usize,
    pub files_discovered: usize,
    pub files_skipped: usize,
    pub files_failed: usize,
    pub file_limit_hit: bool,
    pub has_any_parse_failure: bool,
    pub has_any_unresolved_dynamic: bool,
    pub config_referenced_pkgs: HashSet<String>,
}

static REQ_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r#"(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*require\(['"]([^'"]+)['"]\)"#).unwrap()
});
static ESM_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r#"import\s+(?:\*\s+as\s+)?([a-zA-Z0-9_$]+)\s+from\s+['"]([^'"]+)['"]"#).unwrap()
});
static NAMED_ESM_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r#"import\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]"#).unwrap()
});
static DYN_IMPORT_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r#"(?:const|let|var)\s+(\{[^}]+\}|[a-zA-Z0-9_$]+)\s*=\s*(?:await\s+)?import\(['"]([^'"]+)['"]\)"#).unwrap()
});
static PY_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r#"^import\s+([a-zA-Z0-9_]+)(?:\s+as\s+([a-zA-Z0-9_]+))?"#).unwrap()
});
static PY_FROM_RE: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r#"^from\s+([a-zA-Z0-9_]+)\s+import\s+(.+)"#).unwrap());

fn ecosystem_to_language(
    ecosystem: &str,
) -> Option<crate::reachability::workspace_index::SourceLanguage> {
    use crate::reachability::workspace_index::SourceLanguage;
    match ecosystem.to_ascii_lowercase().as_str() {
        "crates.io" | "rust" | "cargo" => Some(SourceLanguage::Rust),
        "go" => Some(SourceLanguage::Go),
        "npm" | "javascript" | "typescript" => Some(SourceLanguage::JavaScriptOrTypeScript),
        "pypi" | "python" => Some(SourceLanguage::Python),
        "maven" | "gradle" | "java" => Some(SourceLanguage::Java),
        _ => None,
    }
}

pub fn is_test_path(rel_path: &str) -> bool {
    let s = rel_path.to_lowercase().replace('\\', "/");
    let name = s.rsplit('/').next().unwrap_or(&s);
    name.contains(".test.")
        || name.contains(".spec.")
        || name.starts_with("test_")
        || name.ends_with("_test.js")
        || name.ends_with("_test.ts")
        || name.ends_with("_test.mts")
        || name.ends_with("_test.cts")
        || s.contains("/test/")
        || s.contains("/tests/")
        || s.contains("/__tests__/")
        || s.starts_with("test/")
        || s.starts_with("tests/")
        || s.starts_with("__tests__/")
        || is_build_tooling_path(&s, name)
}

fn is_build_tooling_path(path: &str, file_name: &str) -> bool {
    file_name.starts_with("webpack.")
        || file_name.ends_with(".webpack.js")
        || file_name.starts_with("vite.config.")
        || file_name.starts_with("rollup.config.")
        || file_name.starts_with("jest.config.")
        || file_name.starts_with("tsconfig.")
        || file_name.starts_with(".eslintrc")
        || file_name.starts_with("eslint.config.")
        || file_name.starts_with("babel.config.")
        || file_name.ends_with(".babelrc")
        || file_name.starts_with("postcss.config.")
        || file_name.starts_with("tailwind.config.")
        || path.contains("/webpack/")
        || path.starts_with("webpack/")
}

impl ReachabilityEngine {
    pub fn new(source_dir: &Path) -> Self {
        let max_files = std::env::var("VEXA_MAX_SOURCE_FILES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(10_000);
        Self::new_with_limit(source_dir, max_files)
    }

    pub fn new_with_limit(source_dir: &Path, max_files: usize) -> Self {
        let ast_index = WorkspaceAstIndex::build(source_dir, max_files);
        let config_referenced_pkgs = Self::find_config_referenced_pkgs(source_dir);

        let known = Self::load_known_cve_symbols();

        let files_discovered = ast_index.files_discovered;
        let files_skipped = ast_index.files_skipped;
        let file_limit_hit = ast_index.file_limit_hit;
        let files_failed = ast_index.files_failed;
        let has_any_parse_failure = ast_index.has_any_parse_failure;
        let has_any_unresolved_dynamic = ast_index.has_any_unresolved_dynamic;
        let source_files: Vec<PathBuf> = ast_index.files.keys().cloned().collect();

        let indexed_files: Vec<IndexedFile> = ast_index
            .files
            .iter()
            .map(|(path, facts)| IndexedFile {
                path: path.clone(),
                relative_path: facts.relative_path.clone(),
                is_test: facts.is_test,
                content: String::new(),
                parse_failed: facts.parse_failed,
                has_dynamic_construct: facts.has_dynamic_loading,
                has_unresolved_dynamic: facts.has_dynamic_loading,
                has_reexports: facts.has_reexports || !facts.barrel_reexports.is_empty(),
                import_states: Vec::new(),
            })
            .collect();

        let external_vuln_symbols = Self::load_external_vuln_symbols(source_dir);

        Self {
            source_dir: source_dir.to_path_buf(),
            source_files,
            indexed_files,
            ast_index,
            known_functions: known,
            external_vuln_symbols,
            max_files,
            files_discovered,
            files_skipped,
            files_failed,
            file_limit_hit,
            has_any_parse_failure,
            has_any_unresolved_dynamic,
            config_referenced_pkgs,
        }
    }

    fn load_known_cve_symbols() -> HashMap<String, Vec<String>> {
        if let Ok(path) = std::env::var("VEXA_CVE_SYMBOLS_PATH") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                if let Ok(raw) = fs::read_to_string(trimmed) {
                    if let Ok(parsed) = serde_json::from_str::<HashMap<String, Vec<String>>>(&raw) {
                        return parsed;
                    }
                }
            }
        }
        serde_json::from_str::<HashMap<String, Vec<String>>>(include_str!(
            "../../data/cve_symbols.json"
        ))
        .unwrap_or_default()
    }

    fn load_external_vuln_symbols(source_dir: &Path) -> HashMap<String, Vec<String>> {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        let mut candidate_paths: Vec<PathBuf> = Vec::new();
        if let Some(env_path) = std::env::var("VEXA_VULN_SYMBOLS_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
        {
            candidate_paths.push(env_path);
        } else {
            let global_path =
                crate::scanner::paths::default_cache_dir().join("vuln_symbols_v1.json");
            if global_path.exists() {
                candidate_paths.push(global_path);
            }
            let local_path = source_dir.join(".sca-cache").join("vuln_symbols_v1.json");
            if local_path.exists() {
                candidate_paths.push(local_path);
            }
        }

        for candidate_path in candidate_paths {
            let Ok(raw) = fs::read_to_string(&candidate_path) else {
                continue;
            };
            let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            if let Some(entries) = json.get("entries").and_then(|e| e.as_array()) {
                for entry in entries {
                    let Some(id) = entry.get("advisory_id").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if let Some(syms) = entry.get("symbols").and_then(|v| v.as_array()) {
                        let collected: Vec<String> = syms
                            .iter()
                            .filter_map(|s| s.as_str().map(|x| x.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !collected.is_empty() {
                            map.entry(id.to_string()).or_default().extend(collected);
                        }
                    }
                }
            }
        }
        map
    }

    fn find_config_referenced_pkgs(dir: &Path) -> HashSet<String> {
        let mut referenced = HashSet::new();

        let pkg_json = dir.join("package.json");
        if let Ok(content) = fs::read_to_string(&pkg_json) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(scripts) = val.get("scripts").and_then(|s| s.as_object()) {
                    for (_k, v) in scripts {
                        if let Some(cmd) = v.as_str() {
                            for token in cmd.split_whitespace() {
                                let clean = token.trim_matches(|c: char| {
                                    !c.is_alphanumeric()
                                        && c != '-'
                                        && c != '_'
                                        && c != '@'
                                        && c != '/'
                                });
                                if !clean.is_empty() {
                                    referenced.insert(clean.to_string());
                                }
                            }
                        }
                    }
                }
                if let Some(bin) = val.get("bin") {
                    if let Some(s) = bin.as_str() {
                        referenced.insert(s.to_string());
                    } else if let Some(obj) = bin.as_object() {
                        for k in obj.keys() {
                            referenced.insert(k.clone());
                        }
                    }
                }
            }
        }

        let config_names = [
            "tsconfig.json",
            ".eslintrc",
            ".eslintrc.json",
            ".eslintrc.js",
            "eslint.config.js",
            "eslint.config.mjs",
            "webpack.config.js",
            "vite.config.js",
            "vite.config.ts",
            "rollup.config.js",
            "jest.config.js",
            "jest.config.json",
        ];

        for cfg in &config_names {
            let p = dir.join(cfg);
            if let Ok(content) = fs::read_to_string(&p) {
                for token in content.split(|c: char| {
                    !c.is_alphanumeric() && c != '-' && c != '_' && c != '@' && c != '/'
                }) {
                    let clean = token.trim();
                    if !clean.is_empty()
                        && (clean.contains('/') || clean.starts_with('@') || clean.len() >= 3)
                    {
                        referenced.insert(clean.to_string());
                    }
                }
            }
        }

        referenced
    }

    pub fn evaluate_reachability(
        &self,
        mut vulnerabilities: Vec<VulnerabilityFinding>,
    ) -> Vec<VulnerabilityFinding> {
        for v in &mut vulnerabilities {
            let (reach, usage) = self.check_vulnerability_and_usage(v);
            v.reason_code = reach.reason_code;
            v.reachability = Some(reach);
            v.usage_signal = usage;
            v.priority_score = v.compute_priority_score();
        }
        vulnerabilities
    }

    pub fn check_vulnerability(&self, vuln: &VulnerabilityFinding) -> ReachabilityResult {
        let (reach, _) = self.check_vulnerability_and_usage(vuln);
        reach
    }

    pub fn check_vulnerability_and_usage(
        &self,
        vuln: &VulnerabilityFinding,
    ) -> (ReachabilityResult, UsageSignal) {
        self.check_vulnerability_and_usage_with_scope(vuln, |_| true)
    }

    pub fn check_vulnerability_and_usage_with_scope<F>(
        &self,
        vuln: &VulnerabilityFinding,
        is_file_in_scope: F,
    ) -> (ReachabilityResult, UsageSignal)
    where
        F: Fn(&str) -> bool,
    {
        let mut combined_targets: Vec<String> = Vec::new();
        let mut push_unique = |list: Vec<String>| {
            for s in list {
                if !combined_targets.contains(&s) {
                    combined_targets.push(s);
                }
            }
        };

        if let Some(cve) = &vuln.cve {
            if let Some(syms) = self
                .external_vuln_symbols
                .get(cve.as_str())
                .or_else(|| self.known_functions.get(cve.as_str()))
            {
                push_unique(syms.clone());
            }
        }
        if let Some(syms) = self
            .external_vuln_symbols
            .get(vuln.id.as_str())
            .or_else(|| self.known_functions.get(vuln.id.as_str()))
        {
            push_unique(syms.clone());
        }
        for alias in &vuln.aliases {
            if let Some(syms) = self
                .external_vuln_symbols
                .get(alias.as_str())
                .or_else(|| self.known_functions.get(alias.as_str()))
            {
                push_unique(syms.clone());
            }
        }
        if !vuln.affected_symbols.is_empty() {
            push_unique(vuln.affected_symbols.clone());
        }
        // Always merge symbols inferred from the advisory title/details so auto-extracted
        // patch-diff symbols (which may include test helpers like `catch_unwind`) never
        // shadow the primary vulnerable function named in the advisory itself.
        if let Some(inferred) = self.infer_functions_from_details(vuln) {
            push_unique(inferred);
        }

        let target_functions: Option<Vec<String>> = if combined_targets.is_empty() {
            None
        } else {
            Some(combined_targets)
        }
        .map(|mut syms| {
            let title_lower = vuln.title.to_ascii_lowercase();
            let title_mentions_open = title_lower.contains("image.open")
                || title_lower.contains("open()")
                || title_lower.contains("opening");
            let is_non_open_operation = [
                "save",
                "save_all",
                "encoder",
                "encoding",
                "writing",
                "merge",
                "quantize",
                "transform",
                "crop",
                "paste",
                "compile",
                "apply",
                "seek",
                "fontfile",
                "bdffontfile",
                "pcffontfile",
                "pdfparser",
                "imagecms",
                "imagefilter",
                "windowsviewer",
                "_tiffwriteproc",
            ]
            .iter()
            .any(|kw| title_lower.contains(kw));
            if is_non_open_operation && !title_mentions_open {
                syms.retain(|s| s != "open");
            }
            syms
        })
        .filter(|syms| !syms.is_empty());

        let (maven_group, raw_pkg) = if let Some(idx) = vuln.package.find(':') {
            (Some(&vuln.package[..idx]), &vuln.package[idx + 1..])
        } else {
            (None, vuln.package.as_str())
        };

        let pkg_name = if let Some(idx) = raw_pkg.find('@') {
            if idx > 0 {
                &raw_pkg[..idx]
            } else {
                raw_pkg
            }
        } else {
            raw_pkg
        };

        let mut candidates = vec![pkg_name.to_string()];
        let lower = pkg_name.to_lowercase();
        if lower != pkg_name {
            candidates.push(lower.clone());
        }
        let hyphen = pkg_name.replace('_', "-");
        if hyphen != pkg_name {
            candidates.push(hyphen);
        }
        let under = pkg_name.replace('-', "_");
        if under != pkg_name {
            candidates.push(under);
        }
        match lower.as_str() {
            "pyyaml" | "yaml" => candidates.push("pyyaml".to_string()),
            "beautifulsoup4" | "bs4" => candidates.push("beautifulsoup4".to_string()),
            "pillow" | "pil" => candidates.push("pillow".to_string()),
            "opencv-python" | "cv2" => candidates.push("opencv-python".to_string()),
            _ => {}
        }
        if let Some(gid) = maven_group {
            candidates.push(gid.to_string());
            if pkg_name == "spring-boot-starter-web" {
                candidates.push("org.springframework.web".to_string());
                candidates.push("org.springframework.webmvc".to_string());
            } else if pkg_name == "spring-boot-starter-websocket" {
                candidates.push("org.springframework.web.socket".to_string());
            } else if pkg_name == "spring-boot-starter-log4j2" {
                candidates.push("org.apache.logging.log4j".to_string());
            } else if pkg_name == "jackson-dataformat-yaml" {
                candidates.push("org.yaml.snakeyaml".to_string());
            }
        }

        let expected_lang = ecosystem_to_language(&vuln.ecosystem);
        let mut imported_in_prod = false;
        let mut imported_in_test = false;
        let mut dynamic_construct_detected = false;
        let mut has_reexports = false;
        let mut parse_failed = self.has_any_parse_failure;

        // First-party imports resolve to direct dependencies (or hoisted top-level packages),
        // never to nested transitive copies (e.g. `express-jwt -> jsonwebtoken@0.1.0` when
        // direct `jsonwebtoken@0.4.0` is also present). Do not attribute first-party call sites
        // of `pkg_name` directly to transitive vulnerabilities; evaluate their parent paths instead.
        if !vuln.is_transitive {
            for cand in &candidates {
                if let Some(files) = self.ast_index.package_importers.get(cand) {
                    for fpath in files {
                        if let Some(facts) = self.ast_index.files.get(fpath) {
                            if !is_file_in_scope(&facts.relative_path) {
                                continue;
                            }
                            if let Some(lang) = expected_lang {
                                if facts.language != lang {
                                    continue;
                                }
                            }
                            if facts.is_test {
                                imported_in_test = true;
                            } else {
                                imported_in_prod = true;
                            }
                            if facts.has_dynamic_loading {
                                dynamic_construct_detected = true;
                            }
                            if facts.has_reexports || !facts.barrel_reexports.is_empty() {
                                has_reexports = true;
                            }
                            if facts.parse_failed {
                                parse_failed = true;
                            }
                        }
                    }
                }
            }
        }

        let mut prod_call_sites = Vec::new();
        let mut test_call_sites = Vec::new();
        let mut seen_sites: HashSet<(String, usize)> = HashSet::new();
        let lang_matches = |file: &str| -> bool {
            match expected_lang {
                Some(lang) => self
                    .ast_index
                    .file_languages
                    .get(file)
                    .map(|&fl| fl == lang)
                    .unwrap_or(true),
                None => true,
            }
        };

        if !vuln.is_transitive {
            for cand in &candidates {
                if let Some(ref targets) = target_functions {
                    // Only fall back to subpackage wildcard (`pkg/subpkg`, "*") when no specific
                    // function/symbol targets were identified for this advisory.
                    let has_specific_targets = targets.iter().any(|t| !t.contains('/'));
                    for t in targets {
                        if let Some(sites) =
                            self.ast_index.symbol_calls.get(&(cand.clone(), t.clone()))
                        {
                            for s in sites {
                                if !is_file_in_scope(&s.file) || !lang_matches(&s.file) {
                                    continue;
                                }
                                if seen_sites.insert((s.file.clone(), s.line)) {
                                    if is_test_path(&s.file) {
                                        test_call_sites.push(s.clone());
                                    } else {
                                        prod_call_sites.push(s.clone());
                                    }
                                }
                            }
                        }
                        // If target itself is a subpackage path (e.g. `golang.org/x/crypto/ssh`) and no
                        // specific symbol targets exist, check its exact wildcard.
                        if !has_specific_targets && t.contains('/') {
                            if let Some(sites) = self
                                .ast_index
                                .symbol_calls
                                .get(&(t.clone(), "*".to_string()))
                            {
                                for s in sites {
                                    if !is_file_in_scope(&s.file) || !lang_matches(&s.file) {
                                        continue;
                                    }
                                    if seen_sites.insert((s.file.clone(), s.line)) {
                                        if is_test_path(&s.file) {
                                            test_call_sites.push(s.clone());
                                        } else {
                                            prod_call_sites.push(s.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    for ((p, _sym), sites) in &self.ast_index.symbol_calls {
                        if p == cand {
                            for s in sites {
                                if !is_file_in_scope(&s.file) || !lang_matches(&s.file) {
                                    continue;
                                }
                                if seen_sites.insert((s.file.clone(), s.line)) {
                                    if is_test_path(&s.file) {
                                        test_call_sites.push(s.clone());
                                    } else {
                                        prod_call_sites.push(s.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let has_prod_call_sites = !prod_call_sites.is_empty();
        let has_targeted_prod_call_sites = target_functions.is_some() && has_prod_call_sites;
        let is_specific = prod_call_sites.iter().any(|c| c.is_specific_function_match)
            || test_call_sites.iter().any(|c| c.is_specific_function_match);

        // Determine UsageSignal per FR-007a
        let usage_signal = if has_prod_call_sites || imported_in_prod || has_reexports {
            UsageSignal::ImportedSource
        } else if !test_call_sites.is_empty()
            || imported_in_test
            || self.config_referenced_pkgs.contains(pkg_name)
        {
            UsageSignal::ReferencedConfigOrScript
        } else if self.file_limit_hit || self.source_files.is_empty() {
            UsageSignal::Unknown
        } else {
            UsageSignal::NoReferenceFoundWithinScope
        };

        // Determine Reachability Verdict under conservative positive-proof scope (DDD Section 3.2.3)
        let (status, reason_code) = if has_targeted_prod_call_sites {
            // Proven syntactic usage signal of target vulnerable symbol found in production code path
            (
                ReachabilityStatus::Reachable,
                Some(ReasonCode::DirectUsageFound),
            )
        } else if self.files_failed > 0 {
            (ReachabilityStatus::Unknown, Some(ReasonCode::AnalysisError))
        } else if parse_failed {
            // Syntax error prevented complete verification
            (ReachabilityStatus::Unknown, Some(ReasonCode::ParseError))
        } else if self.has_any_unresolved_dynamic {
            // Unresolved variable or dynamic import where package cannot be ruled out
            (
                ReachabilityStatus::Unknown,
                Some(ReasonCode::DynamicConstruct),
            )
        } else if dynamic_construct_detected
            && (imported_in_prod
                || imported_in_test
                || self.config_referenced_pkgs.contains(pkg_name))
        {
            (
                ReachabilityStatus::Unknown,
                Some(ReasonCode::DynamicConstruct),
            )
        } else if has_reexports {
            (
                ReachabilityStatus::Unknown,
                Some(ReasonCode::CrossFileUnresolved),
            )
        } else if self.file_limit_hit {
            (ReachabilityStatus::Unknown, Some(ReasonCode::FileLimitHit))
        } else if self.source_files.is_empty() {
            (
                ReachabilityStatus::Unknown,
                Some(ReasonCode::SourceUnavailable),
            )
        } else if vuln.is_transitive {
            let transitive_sites = if let Some(ref targets) = target_functions {
                crate::reachability::transitive_callgraph::find_transitive_call_sites(
                    &self.source_dir,
                    &self.ast_index,
                    vuln,
                    targets,
                )
            } else {
                Vec::new()
            };

            if !transitive_sites.is_empty() {
                prod_call_sites.extend(transitive_sites);
                (
                    ReachabilityStatus::Reachable,
                    Some(ReasonCode::DirectUsageFound),
                )
            } else if self.are_all_transitive_parent_paths_unreachable(vuln) {
                (
                    ReachabilityStatus::Unreachable,
                    Some(ReasonCode::AnalysisCompleteNoUsage),
                )
            } else {
                (
                    ReachabilityStatus::Unknown,
                    Some(ReasonCode::TransitiveNotAnalyzed),
                )
            }
        } else if (imported_in_prod || has_prod_call_sites) && target_functions.is_none() {
            // Package is imported/used in production, but no structured symbol data is available
            (ReachabilityStatus::Unknown, Some(ReasonCode::NoSymbolData))
        } else if expected_lang == Some(crate::reachability::workspace_index::SourceLanguage::Java)
            && (pkg_name.contains("starter")
                || maven_group.is_some_and(|gid| {
                    self.ast_index.files.values().any(|f| {
                        f.language == crate::reachability::workspace_index::SourceLanguage::Java
                            && !f.is_test
                            && f.external_imports.keys().any(|k| k.starts_with(gid))
                    })
                }))
        {
            // Java starter/BOM or groupId-imported package cannot be positively proven unreachable
            // without full Java type-resolved call-graph analysis.
            (
                ReachabilityStatus::Unknown,
                Some(ReasonCode::CrossFileUnresolved),
            )
        } else {
            // Positive proof of unreachability under complete coverage (BUG-004):
            // Either package has NO_REFERENCE_FOUND_WITHIN_SCOPE, or imported but target vulnerable symbols are not called
            (
                ReachabilityStatus::Unreachable,
                Some(ReasonCode::AnalysisCompleteNoUsage),
            )
        };

        let mut combined_call_sites = prod_call_sites;
        if combined_call_sites.is_empty() {
            combined_call_sites = test_call_sites;
        }

        let result = ReachabilityResult {
            status,
            is_direct_call: is_specific,
            call_sites: combined_call_sites.into_iter().take(5).collect(),
            target_functions: target_functions.unwrap_or_else(|| vec!["*".to_string()]),
            reason_code,
            analyzer_version: env!("CARGO_PKG_VERSION").to_string(),
        };

        (result, usage_signal)
    }

    fn are_all_transitive_parent_paths_unreachable(&self, vuln: &VulnerabilityFinding) -> bool {
        if vuln.paths.is_empty() {
            return false;
        }
        for path in &vuln.paths {
            // path is [root_pkg@ver, direct_parent@ver, ..., transitive_pkg@ver]
            let direct_parent_coord = if path.len() >= 2 {
                &path[1]
            } else if let Some(first) = path.first() {
                first
            } else {
                return false;
            };
            let parent_name = if let Some(idx) = direct_parent_coord.rfind('@') {
                if idx > 0 {
                    &direct_parent_coord[..idx]
                } else {
                    direct_parent_coord.as_str()
                }
            } else {
                direct_parent_coord.as_str()
            };
            let parent_name = parent_name.split(':').next_back().unwrap_or(parent_name);

            if self.ast_index.package_importers.contains_key(parent_name)
                || self.config_referenced_pkgs.contains(parent_name)
            {
                return false;
            }
        }
        true
    }

    fn infer_functions_from_details(&self, vuln: &VulnerabilityFinding) -> Option<Vec<String>> {
        let raw_pkg = vuln
            .package
            .split(':')
            .next_back()
            .unwrap_or(&vuln.package)
            .split('@')
            .next()
            .unwrap_or(&vuln.package)
            .trim();
        let pkg_lower = raw_pkg.to_lowercase();
        let pkg_ident = pkg_lower.replace('-', "_");
        let pkg_short = pkg_lower.rsplit('/').next().unwrap_or(&pkg_lower);

        let mut inferred = Vec::new();
        let mut seen = HashSet::new();

        let is_valid_symbol = |sym: &str| -> bool {
            let s = sym.trim();
            if s.len() < 2 || s.len() > 48 {
                return false;
            }
            let mut chars = s.chars();
            let Some(first) = chars.next() else {
                return false;
            };
            if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
                return false;
            }
            if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
                return false;
            }
            let sl = s.to_lowercase();
            !(sl == pkg_lower
                || sl == pkg_ident
                || sl == pkg_short
                || sl.starts_with("cve_")
                || sl.starts_with("ghsa_")
                || matches!(
                    sl.as_str(),
                    "true"
                        | "false"
                        | "null"
                        | "none"
                        | "undefined"
                        | "self"
                        | "this"
                        | "object"
                        | "string"
                        | "number"
                        | "boolean"
                        | "array"
                        | "function"
                        | "method"
                        | "class"
                        | "module"
                        | "package"
                        | "version"
                        | "default"
                        | "options"
                        | "config"
                        | "error"
                        | "input"
                        | "output"
                        | "result"
                        | "value"
                        | "data"
                        | "http"
                        | "https"
                        | "json"
                        | "yaml"
                        | "html"
                ))
        };

        let mut push_sym = |cand: &str| {
            let clean = cand
                .trim()
                .trim_end_matches("()")
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$');
            if is_valid_symbol(clean) && seen.insert(clean.to_string()) {
                inferred.push(clean.to_string());
            }
        };

        let mut inspect_text = |text: &str, is_title: bool| {
            // 1. Extract backticked code spans: `pkg.fn()`, `fn()`, or `fn` in title
            let mut rest = text;
            while let Some(start) = rest.find('`') {
                let after_start = &rest[start + 1..];
                if let Some(end) = after_start.find('`') {
                    let span = after_start[..end].trim();
                    let has_parens = span.ends_with("()");
                    let core = span.trim_end_matches("()");
                    if let Some(dot_idx) = core.rfind('.') {
                        let prefix = core[..dot_idx].trim().to_lowercase();
                        let member = core[dot_idx + 1..].trim();
                        if prefix == pkg_lower
                            || prefix == pkg_ident
                            || prefix == pkg_short
                            || prefix == "_"
                            || has_parens
                            || is_title
                        {
                            push_sym(member);
                        }
                    } else if let Some(col_idx) = core.rfind("::") {
                        let member = core[col_idx + 2..].trim();
                        push_sym(member);
                    } else if has_parens || is_title {
                        push_sym(core);
                    }
                    rest = &after_start[end + 1..];
                } else {
                    break;
                }
            }

            // 2. Extract unquoted <pkg>.<symbol> or <pkg>::<symbol> tokens
            for raw_token in text.split_whitespace() {
                let token = raw_token.trim_matches(|c: char| {
                    matches!(
                        c,
                        ',' | ';' | ':' | '.' | '(' | ')' | '[' | ']' | '"' | '\'' | '`'
                    )
                });
                let token_no_parens = raw_token
                    .trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '`'))
                    .trim_end_matches("()");
                if let Some(dot_idx) = token_no_parens.rfind('.') {
                    let raw_prefix = &token_no_parens[..dot_idx];
                    let prefix = raw_prefix.to_lowercase();
                    let top_prefix = prefix.split('.').next().unwrap_or(&prefix);
                    let suffix = &token_no_parens[dot_idx + 1..];
                    let last_segment = raw_prefix.rsplit('.').next().unwrap_or(raw_prefix);
                    let is_pascal_receiver = last_segment
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_uppercase())
                        .unwrap_or(false);
                    if (prefix == pkg_lower
                        || prefix == pkg_ident
                        || prefix == pkg_short
                        || top_prefix == pkg_lower
                        || top_prefix == pkg_ident
                        || top_prefix == "pil"
                        || is_pascal_receiver)
                        && !suffix
                            .chars()
                            .next()
                            .map(|c| c.is_ascii_digit())
                            .unwrap_or(true)
                    {
                        push_sym(suffix);
                    }
                } else if let Some(col_idx) = token_no_parens.rfind("::") {
                    let prefix = token_no_parens[..col_idx].to_lowercase();
                    let suffix = &token_no_parens[col_idx + 2..];
                    if prefix.contains(&pkg_lower)
                        || prefix.contains(&pkg_ident)
                        || prefix.contains(pkg_short)
                    {
                        push_sym(suffix);
                    }
                } else if raw_token.ends_with("()")
                    || raw_token.ends_with("(),")
                    || raw_token.ends_with("().")
                {
                    push_sym(token);
                }
            }
        };

        inspect_text(&vuln.title, true);
        if let Some(ref details) = vuln.details {
            inspect_text(details, false);
        }

        // Prevent generic `open` (e.g. `Image.open()` mentioned as setup boilerplate in advisory
        // descriptions) from marking non-open vulnerabilities (save, merge, quantize, font
        // compilation, PDF saving, TIFF encoding) as reachable.
        let title_lower = vuln.title.to_ascii_lowercase();
        let title_mentions_open = title_lower.contains("image.open")
            || title_lower.contains("open()")
            || title_lower.contains("opening");
        let is_non_open_operation = [
            "save",
            "save_all",
            "encoder",
            "encoding",
            "writing",
            "merge",
            "quantize",
            "transform",
            "crop",
            "paste",
            "compile",
            "apply",
            "seek",
            "fontfile",
            "bdffontfile",
            "pcffontfile",
            "pdfparser",
            "imagecms",
            "imagefilter",
            "windowsviewer",
            "_tiffwriteproc",
        ]
        .iter()
        .any(|kw| title_lower.contains(kw));
        if is_non_open_operation && !title_mentions_open {
            inferred.retain(|s| s != "open");
        }

        if inferred.is_empty() {
            None
        } else {
            Some(inferred)
        }
    }

    pub fn inspect_file_path(
        &self,
        path: &Path,
        content: &str,
        pkg_name: &str,
        target_functions: Option<&[String]>,
    ) -> (bool, Vec<(usize, String, String, bool)>) {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        // 1. JS / TS: dispatch via oxc_parser with source type derived from path (BUG-003)
        if let Some(source_type) = source_type_for_path(path) {
            let ast_res = analyze_file(content, source_type, pkg_name, target_functions);
            if !ast_res.parse_failed && ast_res.is_imported {
                return (true, ast_res.call_sites);
            }
        } else if ext == "py" {
            let py_res = crate::reachability::python_ast_analyzer::analyze_python_file(
                content,
                pkg_name,
                target_functions,
            );
            if !py_res.parse_failed && py_res.is_imported {
                return (true, py_res.call_sites);
            }
        } else if ext == "rs" || ext == "go" || ext == "java" {
            // Other non-JS/non-Python languages: fall through to conservative heuristic
        } else {
            // Unknown extensions: do NOT pass to oxc_parser or map to mjs (BUG-003)
            return (false, Vec::new());
        }

        self.inspect_file_fallback(content, pkg_name, target_functions)
    }

    pub fn inspect_file(
        &self,
        content: &str,
        pkg_name: &str,
        target_functions: Option<&[String]>,
    ) -> (bool, Vec<(usize, String, String, bool)>) {
        // Only attempt oxc_parser if content looks like JS/TS, NOT Rust/Python/Go/Java (BUG-003)
        let is_rust =
            content.contains("fn ") || content.contains("use ") || content.contains("pub mod ");
        let is_python =
            content.contains("def ") || content.contains("import ") && content.contains(":\n");
        let is_go = content.contains("package ") || content.contains("func ");
        let is_java = content.contains("public class ") || content.contains("package ");

        if is_python {
            let py_res = crate::reachability::python_ast_analyzer::analyze_python_file(
                content,
                pkg_name,
                target_functions,
            );
            if !py_res.parse_failed && py_res.is_imported {
                return (true, py_res.call_sites);
            }
        } else if !is_rust && !is_go && !is_java {
            let ast_res = analyze_file(
                content,
                oxc_span::SourceType::mjs(),
                pkg_name,
                target_functions,
            );
            if !ast_res.parse_failed && ast_res.is_imported {
                return (true, ast_res.call_sites);
            }
        }

        self.inspect_file_fallback(content, pkg_name, target_functions)
    }

    fn inspect_file_fallback(
        &self,
        content: &str,
        pkg_name: &str,
        target_functions: Option<&[String]>,
    ) -> (bool, Vec<(usize, String, String, bool)>) {
        if !content.contains(pkg_name) {
            return (false, Vec::new());
        }

        let lines: Vec<&str> = content.lines().collect();
        let mut matches = Vec::new();
        let mut import_alias: Option<String> = None;
        let mut imported_named_functions: HashSet<String> = HashSet::new();

        for line in &lines {
            if let Some(cap) = REQ_RE.captures(line) {
                if cap.get(2).map_or("", |m| m.as_str()) == pkg_name {
                    import_alias = Some(cap.get(1).unwrap().as_str().to_string());
                }
            } else if let Some(cap) = ESM_RE.captures(line) {
                if cap.get(2).map_or("", |m| m.as_str()) == pkg_name {
                    import_alias = Some(cap.get(1).unwrap().as_str().to_string());
                }
            } else if let Some(cap) = NAMED_ESM_RE.captures(line) {
                if cap.get(2).map_or("", |m| m.as_str()) == pkg_name {
                    if let Some(funcs) = cap.get(1) {
                        for f in funcs.as_str().split(',') {
                            let clean_f = f.split(" as ").next().unwrap().trim();
                            if !clean_f.is_empty() {
                                imported_named_functions.insert(clean_f.to_string());
                            }
                        }
                    }
                }
            } else if let Some(cap) = DYN_IMPORT_RE.captures(line) {
                if cap.get(2).map_or("", |m| m.as_str()) == pkg_name {
                    if let Some(binding) = cap.get(1) {
                        let b_str = binding.as_str().trim();
                        if b_str.starts_with('{') && b_str.ends_with('}') {
                            let inner = &b_str[1..b_str.len() - 1];
                            for f in inner.split(',') {
                                let clean = f.split(':').next().unwrap_or(f).trim();
                                if !clean.is_empty() {
                                    imported_named_functions.insert(clean.to_string());
                                }
                            }
                        } else {
                            import_alias = Some(b_str.to_string());
                        }
                    }
                }
            } else if let Some(cap) = PY_RE.captures(line) {
                if cap.get(1).map_or("", |m| m.as_str()) == pkg_name {
                    let alias = cap
                        .get(2)
                        .map(|m| m.as_str())
                        .unwrap_or_else(|| cap.get(1).unwrap().as_str());
                    import_alias = Some(alias.to_string());
                }
            } else if let Some(cap) = PY_FROM_RE.captures(line) {
                if cap.get(1).map_or("", |m| m.as_str()) == pkg_name {
                    if let Some(funcs) = cap.get(2) {
                        for f in funcs.as_str().split(',') {
                            let clean_f = f.split(" as ").next().unwrap().trim();
                            if !clean_f.is_empty() {
                                imported_named_functions.insert(clean_f.to_string());
                            }
                        }
                    }
                }
            }
        }

        let is_imported = import_alias.is_some() || !imported_named_functions.is_empty();
        if !is_imported {
            return (false, matches);
        }

        let targets: Vec<String> = if let Some(funcs) = target_functions {
            funcs.to_vec()
        } else {
            vec!["*".to_string()]
        };

        for (idx, line) in lines.iter().enumerate() {
            let line_num = idx + 1;
            let trimmed = line.trim();

            if let Some(alias) = &import_alias {
                for fn_name in &targets {
                    let pattern = if fn_name == "*" {
                        format!(r#"\b{}\.([a-zA-Z0-9_]+)\("#, regex::escape(alias))
                    } else {
                        format!(
                            r#"\b{}\.{}\("#,
                            regex::escape(alias),
                            regex::escape(fn_name)
                        )
                    };
                    if let Ok(re) = Regex::new(&pattern) {
                        if let Some(cap) = re.captures(trimmed) {
                            let matched_fn = if fn_name == "*" {
                                cap.get(1).map_or("*", |m| m.as_str()).to_string()
                            } else {
                                fn_name.clone()
                            };
                            matches.push((
                                line_num,
                                trimmed.chars().take(80).collect(),
                                format!("{}.{}", alias, matched_fn),
                                fn_name != "*",
                            ));
                            break;
                        }
                    }
                }
            }

            for fn_name in &imported_named_functions {
                let is_match = targets.contains(&"*".to_string()) || targets.contains(fn_name);
                if is_match {
                    let pattern = format!(r#"\b{}\("#, regex::escape(fn_name));
                    if let Ok(re) = Regex::new(&pattern) {
                        if re.is_match(trimmed) {
                            matches.push((
                                line_num,
                                trimmed.chars().take(80).collect(),
                                fn_name.clone(),
                                true,
                            ));
                            break;
                        }
                    }
                }
            }
        }

        (true, matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{SeverityInfo, SeverityLevel};

    #[test]
    fn test_reachability_engine_fixture() {
        let fixture_dir = Path::new("test/fixtures/reachability-app");
        let engine = ReachabilityEngine::new(fixture_dir);

        let template_vuln = VulnerabilityFinding {
            id: "GHSA-35jh-r3h4-6jhm".to_string(),
            title: "Command Injection in lodash.template".to_string(),
            package: "lodash".to_string(),
            version: "4.17.15".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "lodash@4.17.15".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: None,
            },
            cve: Some("CVE-2021-23337".to_string()),
            ..Default::default()
        };

        let res = engine.check_vulnerability(&template_vuln);
        assert_eq!(res.status, ReachabilityStatus::Reachable);
        assert!(!res.call_sites.is_empty());

        let unset_vuln = VulnerabilityFinding {
            id: "GHSA-f23m-r3pf-42rh".to_string(),
            title: "Prototype Pollution in lodash.unset".to_string(),
            package: "lodash".to_string(),
            version: "4.17.15".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "lodash@4.17.15".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: None,
            },
            cve: Some("CVE-2026-2950".to_string()),
            ..Default::default()
        };

        let res2 = engine.check_vulnerability(&unset_vuln);
        assert_eq!(res2.status, ReachabilityStatus::Unreachable);
        assert_eq!(res2.reason_code, Some(ReasonCode::AnalysisCompleteNoUsage));
        assert!(res2.call_sites.is_empty());
    }

    #[test]
    fn test_dynamic_import_reachability() {
        let fixture_dir = Path::new("test/fixtures/reachability-app");
        let engine = ReachabilityEngine::new(fixture_dir);

        let template_vuln = VulnerabilityFinding {
            id: "GHSA-35jh-r3h4-6jhm".to_string(),
            title: "Command Injection in lodash.template".to_string(),
            package: "lodash".to_string(),
            version: "4.17.15".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "lodash@4.17.15".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: None,
            },
            cve: Some("CVE-2021-23337".to_string()),
            cwes: vec![],
            fixed_in: vec!["4.17.21".to_string()],
            ..Default::default()
        };

        let res = engine.check_vulnerability(&template_vuln);
        assert_eq!(res.status, ReachabilityStatus::Reachable);
        assert!(!res.call_sites.is_empty());
    }

    #[test]
    fn test_inspect_file_destructured_dynamic_import() {
        let temp = temp_project("", "destructured-dynamic");
        let engine = ReachabilityEngine::new(&temp);
        let _ = std::fs::remove_dir_all(&temp);
        let source = r#"
async function run() {
    const { template } = await import('lodash');
    const compiled = template('Hello <%= name %>!');
    return compiled({ name: 'world' });
}
"#;
        let (imported, call_sites) =
            engine.inspect_file(source, "lodash", Some(&["template".to_string()]));
        assert!(imported);
        assert!(!call_sites.is_empty());
    }

    fn temp_project(source: &str, label: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vexa-reachability-{}-{}-{}",
            label,
            std::process::id(),
            unique
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.js"), source).unwrap();
        dir
    }

    fn lodash_template_finding() -> VulnerabilityFinding {
        VulnerabilityFinding {
            id: "GHSA-35jh-r3h4-6jhm".to_string(),
            title: "Command Injection in lodash.template".to_string(),
            package: "lodash".to_string(),
            version: "4.17.15".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "lodash@4.17.15".to_string(),
            severity: SeverityInfo {
                level: SeverityLevel::High,
                score: 7.5,
                vector: None,
            },
            cve: Some("CVE-2021-23337".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn chained_dynamic_import_without_binding_is_not_declared_unreachable() {
        let dir = temp_project(
            "import('lodash').then(({ template }) => template('Hello <%= name %>!'));",
            "chained-dynamic",
        );
        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let result = engine.check_vulnerability(&lodash_template_finding());
        assert_ne!(result.status, ReachabilityStatus::Unreachable);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn shadowed_dynamic_import_binding_is_not_declared_unreachable() {
        let dir = temp_project(
            "const moduleName = 'lodash';\nasync function run() { const mod = await import(moduleName); mod.template('Hello'); function unrelated() { const moduleName = 'not-lodash'; return import(moduleName); } }",
            "shadowed-dynamic",
        );
        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let result = engine.check_vulnerability(&lodash_template_finding());
        assert_ne!(result.status, ReachabilityStatus::Unreachable);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reexports_star_and_named_is_not_declared_unreachable() {
        let dir = temp_project(
            "export * from 'lodash'; export { template } from 'lodash';",
            "reexports",
        );
        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let result = engine.check_vulnerability(&lodash_template_finding());
        assert_ne!(result.status, ReachabilityStatus::Unreachable);
        assert_eq!(result.status, ReachabilityStatus::Unknown);
        assert_eq!(
            result.reason_code,
            Some(crate::types::ReasonCode::CrossFileUnresolved)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn syntax_error_in_source_is_not_declared_unreachable() {
        let dir = temp_project(
            "function broken() { if (true) { return 1; // missing closing braces",
            "syntax-error",
        );
        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let result = engine.check_vulnerability(&lodash_template_finding());
        assert_ne!(result.status, ReachabilityStatus::Unreachable);
        assert_eq!(result.status, ReachabilityStatus::Unknown);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_syntactic_match_when_coverage_complete_yields_unreachable() {
        // Safe app with no lodash references
        let dir = temp_project(
            "console.log('completely unrelated application code');",
            "no-match",
        );
        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let (result, usage) = engine.check_vulnerability_and_usage(&lodash_template_finding());
        // BUG-004: Direct dependency with complete coverage and no references -> proven Unreachable
        assert_eq!(result.status, ReachabilityStatus::Unreachable);
        assert_eq!(
            result.reason_code,
            Some(crate::types::ReasonCode::AnalysisCompleteNoUsage)
        );
        assert_eq!(
            usage,
            crate::types::UsageSignal::NoReferenceFoundWithinScope
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bundler_plugin_dynamic_require_pattern_is_not_declared_unreachable() {
        let dir = temp_project(
            "const ctx = require.context('./plugins', true, /\\.js$/); const req = eval('require'); req('lodash');",
            "bundler-plugins",
        );
        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let result = engine.check_vulnerability(&lodash_template_finding());
        assert_ne!(result.status, ReachabilityStatus::Unreachable);
        assert_eq!(result.status, ReachabilityStatus::Unknown);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn source_file_limit_hit_is_not_declared_unreachable() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vexa-limit-hit-{}", unique));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.js"), "console.log(1);").unwrap();
        std::fs::write(dir.join("b.js"), "console.log(2);").unwrap();
        std::fs::write(dir.join("c.js"), "console.log(3);").unwrap();

        // Limit to 1 file so files_skipped > 0 and file_limit_hit is true
        let engine = ReachabilityEngine::new_with_limit(&dir, 1);
        assert!(engine.file_limit_hit);
        let result = engine.check_vulnerability(&lodash_template_finding());
        assert_ne!(result.status, ReachabilityStatus::Unreachable);
        assert_eq!(result.status, ReachabilityStatus::Unknown);
        assert_eq!(
            result.reason_code,
            Some(crate::types::ReasonCode::FileLimitHit)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_rust_ast_reachability() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vexa-rust-reach-{}", unique));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("main.rs"),
            r#"
use serde_json::from_str;

fn main() {
    let _ = serde_json::from_str::<serde_json::Value>("{}");
}
"#,
        )
        .unwrap();

        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let serde_vuln = VulnerabilityFinding {
            id: "RUSTSEC-2023-0001".to_string(),
            title: "Denial of Service in serde_json".to_string(),
            package: "serde-json".to_string(),
            version: "1.0.80".to_string(),
            ecosystem: "Cargo".to_string(),
            pkg_id: "serde-json@1.0.80".to_string(),
            affected_symbols: vec!["from_str".to_string()],
            ..Default::default()
        };

        let result = engine.check_vulnerability(&serde_vuln);
        assert_eq!(result.status, ReachabilityStatus::Reachable);
        assert!(!result.call_sites.is_empty());

        let unused_vuln = VulnerabilityFinding {
            id: "RUSTSEC-2023-0002".to_string(),
            title: "Flaw in to_vec".to_string(),
            package: "serde-json".to_string(),
            version: "1.0.80".to_string(),
            ecosystem: "Cargo".to_string(),
            pkg_id: "serde-json@1.0.80".to_string(),
            affected_symbols: vec!["to_vec".to_string()],
            ..Default::default()
        };

        let result2 = engine.check_vulnerability(&unused_vuln);
        assert_eq!(result2.status, ReachabilityStatus::Unreachable);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_python_ast_reachability() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vexa-python-reach-{}", unique));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("app.py"),
            r#"
import yaml

def load_config():
    return yaml.load("a: 1")
"#,
        )
        .unwrap();

        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let pyyaml_vuln = VulnerabilityFinding {
            id: "PYSEC-2020-001".to_string(),
            title: "Code Execution in PyYAML load".to_string(),
            package: "pyyaml".to_string(),
            version: "5.3.1".to_string(),
            ecosystem: "PyPI".to_string(),
            pkg_id: "pyyaml@5.3.1".to_string(),
            affected_symbols: vec!["load".to_string()],
            ..Default::default()
        };

        let result = engine.check_vulnerability(&pyyaml_vuln);
        assert_eq!(result.status, ReachabilityStatus::Reachable);
        assert!(!result.call_sites.is_empty());

        let unused_vuln = VulnerabilityFinding {
            id: "PYSEC-2020-002".to_string(),
            title: "Flaw in dump".to_string(),
            package: "pyyaml".to_string(),
            version: "5.3.1".to_string(),
            ecosystem: "PyPI".to_string(),
            pkg_id: "pyyaml@5.3.1".to_string(),
            affected_symbols: vec!["dump".to_string()],
            ..Default::default()
        };

        let result2 = engine.check_vulnerability(&unused_vuln);
        assert_eq!(result2.status, ReachabilityStatus::Unreachable);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_imported_package_without_symbol_data_returns_unknown_no_symbol_data() {
        let dir = temp_project(
            "import customPkg from 'custom-pkg';\ncustomPkg.safeHelper('hello');\n",
            "no-symbol-data",
        );
        let engine = ReachabilityEngine::new_with_limit(&dir, 100);
        let vuln_without_symbols = VulnerabilityFinding {
            id: "GHSA-0000-0000-0001".to_string(),
            title: "Improper Input Validation in custom-pkg".to_string(),
            package: "custom-pkg".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "custom-pkg@1.0.0".to_string(),
            affected_symbols: vec![],
            ..Default::default()
        };

        let (reach, usage) = engine.check_vulnerability_and_usage(&vuln_without_symbols);
        assert_eq!(usage, UsageSignal::ImportedSource);
        assert_eq!(reach.status, ReachabilityStatus::Unknown);
        assert_eq!(reach.reason_code, Some(ReasonCode::NoSymbolData));
        assert!(!reach.call_sites.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_infer_functions_from_details_extracts_symbols_and_proves_reachability() {
        let dir = temp_project(
            "import customPkg from 'custom-pkg';\ncustomPkg.safeHelper('hello');\n",
            "inferred-symbols",
        );
        let engine = ReachabilityEngine::new_with_limit(&dir, 100);

        // 1. Advisory mentions `custom-pkg.dangerousParse` which is NOT called -> Unreachable!
        let uncalled_vuln = VulnerabilityFinding {
            id: "GHSA-0000-0000-0002".to_string(),
            title: "Prototype Pollution in custom-pkg.dangerousParse".to_string(),
            details: Some(
                "Calling `dangerousParse()` with untrusted input pollutes Object.prototype."
                    .to_string(),
            ),
            package: "custom-pkg".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "custom-pkg@1.0.0".to_string(),
            affected_symbols: vec![],
            ..Default::default()
        };
        let (reach1, usage1) = engine.check_vulnerability_and_usage(&uncalled_vuln);
        assert_eq!(usage1, UsageSignal::ImportedSource);
        assert_eq!(reach1.status, ReachabilityStatus::Unreachable);
        assert_eq!(
            reach1.reason_code,
            Some(ReasonCode::AnalysisCompleteNoUsage)
        );

        // 2. Advisory mentions `safeHelper()` which IS called -> Reachable!
        let called_vuln = VulnerabilityFinding {
            id: "GHSA-0000-0000-0003".to_string(),
            title: "Command Injection in `safeHelper()`".to_string(),
            package: "custom-pkg".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "custom-pkg@1.0.0".to_string(),
            affected_symbols: vec![],
            ..Default::default()
        };
        let (reach2, usage2) = engine.check_vulnerability_and_usage(&called_vuln);
        assert_eq!(usage2, UsageSignal::ImportedSource);
        assert_eq!(reach2.status, ReachabilityStatus::Reachable);
        assert_eq!(reach2.reason_code, Some(ReasonCode::DirectUsageFound));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_external_vuln_symbols_json_and_cross_file_python_ast() {
        let dir = std::env::temp_dir().join("vexa_test_ext_symbols_and_py_ast");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pkg")).unwrap();
        std::fs::create_dir_all(dir.join(".sca-cache")).unwrap();

        // Write synced vuln_symbols_v1.json (same schema produced by vexa-indexer-jobs)
        std::fs::write(
            dir.join(".sca-cache").join("vuln_symbols_v1.json"),
            r#"{"entries":[{"advisory_id":"CVE-2099-9001","symbols":["unsafe_deserialize"]}]}"#,
        )
        .unwrap();

        std::fs::write(
            dir.join("pkg").join("helpers.py"),
            r#"
"""
import fake_pkg
fake_pkg.unsafe_deserialize("x")
"""
from custom_ser import (
    unsafe_deserialize as parse_blob,
)

def decode(raw):
    return parse_blob(raw)
"#,
        )
        .unwrap();

        std::fs::write(
            dir.join("pkg").join("app.py"),
            "from .helpers import decode\n\ndef main(x):\n    return decode(x)\n",
        )
        .unwrap();

        let engine = ReachabilityEngine::new(&dir);
        let vuln = VulnerabilityFinding {
            id: "GHSA-9999-0000-0001".to_string(),
            cve: Some("CVE-2099-9001".to_string()),
            title: "Arbitrary deserialization".to_string(),
            package: "custom-ser".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: "PyPI".to_string(),
            pkg_id: "custom-ser@1.0.0".to_string(),
            affected_symbols: vec![],
            ..Default::default()
        };

        let (reach, usage) = engine.check_vulnerability_and_usage(&vuln);
        assert_eq!(usage, UsageSignal::ImportedSource);
        assert_eq!(reach.status, ReachabilityStatus::Reachable);
        assert_eq!(reach.reason_code, Some(ReasonCode::DirectUsageFound));

        // Verify cross-file propagation attached `custom-ser` to `pkg/app.py` via `from .helpers import decode`
        let app_path = dir.join("pkg").join("app.py");
        let app_facts = engine
            .ast_index
            .files
            .get(&app_path)
            .expect("app.py indexed");
        assert!(app_facts.external_imports.contains_key("custom-ser"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn embedded_cve_symbols_json_parses_and_covers_baseline() {
        let map = ReachabilityEngine::load_known_cve_symbols();
        assert_eq!(
            map.get("CVE-2021-23337"),
            Some(&vec!["template".to_string()])
        );
        assert_eq!(
            map.get("GHSA-7fh5-64p2-3v2j"),
            Some(&vec!["parse".to_string(), "process".to_string()])
        );
        assert!(map.len() >= 60, "expected baseline CVEs loaded from JSON");
    }

    #[test]
    fn go_bcrypt_does_not_mark_ssh_cve_reachable_and_go_url_does_not_hit_rust_url() {
        let dir = std::env::temp_dir().join(format!("vexa_go_subpkg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("auth.go"),
            r#"
package handler
import (
    "net/url"
    "golang.org/x/crypto/bcrypt"
)
func Auth(pw string, u string) {
    _, _ = bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
    _ = url.QueryEscape(u)
}
"#,
        )
        .unwrap();

        let engine = ReachabilityEngine::new(&dir);

        // 1. Go x/crypto/ssh CVE must NOT be marked Reachable by bcrypt.GenerateFromPassword
        let ssh_vuln = VulnerabilityFinding {
            id: "GHSA-vgwf-h737-ff37".to_string(),
            cve: Some("CVE-2026-39830".to_string()),
            title: "Server deadlock in golang.org/x/crypto/ssh".to_string(),
            package: "golang.org/x/crypto".to_string(),
            version: "0.31.0".to_string(),
            ecosystem: "Go".to_string(),
            pkg_id: "golang.org/x/crypto@0.31.0".to_string(),
            affected_symbols: vec!["ssh.NewClientConn".to_string()],
            ..Default::default()
        };
        let (ssh_reach, _) = engine.check_vulnerability_and_usage(&ssh_vuln);
        assert_eq!(ssh_reach.status, ReachabilityStatus::Unreachable);

        // 2. Rust `url` crate CVE must NOT match Go `net/url`
        let rust_url_vuln = VulnerabilityFinding {
            id: "RUSTSEC-2026-0592".to_string(),
            cve: None,
            title: "Stack overflow in Url::origin()".to_string(),
            package: "url".to_string(),
            version: "2.5.8".to_string(),
            ecosystem: "crates.io".to_string(),
            pkg_id: "url@2.5.8".to_string(),
            affected_symbols: vec!["origin".to_string()],
            ..Default::default()
        };
        let (url_reach, url_usage) = engine.check_vulnerability_and_usage(&rust_url_vuln);
        assert_eq!(url_reach.status, ReachabilityStatus::Unreachable);
        assert_eq!(url_usage, UsageSignal::NoReferenceFoundWithinScope);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rust_qualified_calls_do_not_collide_on_new_or_decode() {
        let dir = std::env::temp_dir().join(format!("vexa_rust_scoping_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("validator.rs"),
            r#"
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use tokio::sync::Semaphore;

pub fn check(raw: &str, key: &DecodingKey) {
    let _ = hex::decode(raw);
    let _ = base64::engine::general_purpose::STANDARD.decode(raw);
    let _ = tokio::task::JoinSet::<()>::new();
    let _ = Semaphore::new(4);
    let _ = decode::<()>(raw, key, &Validation::new(Algorithm::EdDSA));
}
"#,
        )
        .unwrap();

        let engine = ReachabilityEngine::new(&dir);

        // 1. tokio AsyncFd::new must NOT match JoinSet::new or Semaphore::new
        let tokio_vuln = VulnerabilityFinding {
            id: "RUSTSEC-2026-0386".to_string(),
            cve: None,
            title: "AsyncFd::new violates I/O safety".to_string(),
            package: "tokio".to_string(),
            version: "1.52.1".to_string(),
            ecosystem: "crates.io".to_string(),
            pkg_id: "tokio@1.52.1".to_string(),
            affected_symbols: vec!["AsyncFd::new".to_string()],
            ..Default::default()
        };
        let (tokio_reach, _) = engine.check_vulnerability_and_usage(&tokio_vuln);
        assert_eq!(tokio_reach.status, ReachabilityStatus::Unreachable);

        // 2. jsonwebtoken::decode MUST match line 10 (`decode::<()>(...)`), NOT hex::decode (line 6) or STANDARD.decode (line 7)
        let jwt_vuln = VulnerabilityFinding {
            id: "GHSA-h395-gr6q-cpjc".to_string(),
            cve: Some("CVE-2026-25537".to_string()),
            title: "jsonwebtoken type confusion".to_string(),
            package: "jsonwebtoken".to_string(),
            version: "9.3.1".to_string(),
            ecosystem: "crates.io".to_string(),
            pkg_id: "jsonwebtoken@9.3.1".to_string(),
            affected_symbols: vec!["decode".to_string()],
            ..Default::default()
        };
        let (jwt_reach, _) = engine.check_vulnerability_and_usage(&jwt_vuln);
        assert_eq!(jwt_reach.status, ReachabilityStatus::Reachable);
        assert_eq!(jwt_reach.call_sites.len(), 1);
        assert_eq!(jwt_reach.call_sites[0].line, 10);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rust_method_call_on_typed_receiver_is_reachable() {
        let dir = std::env::temp_dir().join(format!(
            "vexa_rust_method_reach_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("fetch.rs"),
            r#"
use url::Url;

pub fn validate(url: &Url) -> String {
    url.origin().ascii_serialization()
}
"#,
        )
        .unwrap();

        let engine = ReachabilityEngine::new(&dir);
        let url_vuln = VulnerabilityFinding {
            id: "RUSTSEC-2026-0592".to_string(),
            title: "Stack overflow in `Url::origin()` on nested `blob:` URLs".to_string(),
            package: "url".to_string(),
            version: "2.5.4".to_string(),
            ecosystem: "crates.io".to_string(),
            pkg_id: "url@2.5.4".to_string(),
            ..Default::default()
        };
        let (reach, usage) = engine.check_vulnerability_and_usage(&url_vuln);
        assert_eq!(reach.status, ReachabilityStatus::Reachable);
        assert_eq!(usage, UsageSignal::ImportedSource);
        assert!(!reach.call_sites.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn go_symbol_and_subpackage_reachability_precision() {
        let dir = std::env::temp_dir().join(format!(
            "vexa_go_reach_precision_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("main.go"),
            r#"package main

import (
	"net"
	"github.com/gin-gonic/gin"
	"golang.org/x/net/netutil"
)

func start(l net.Listener) {
	_ = netutil.LimitListener(l, 10)
	_ = gin.Default()
}
"#,
        )
        .unwrap();

        let engine = ReachabilityEngine::new(&dir);

        // 1. x/net/http2 advisory must NOT match netutil.LimitListener
        let http2_vuln = VulnerabilityFinding {
            id: "GO-2023-1571".to_string(),
            cve: Some("CVE-2022-41723".to_string()),
            title: "Denial of service via crafted HTTP/2 stream in golang.org/x/net/http2"
                .to_string(),
            package: "golang.org/x/net".to_string(),
            version: "0.0.0-20220127200216-cd36cc0744dd".to_string(),
            ecosystem: "Go".to_string(),
            pkg_id: "golang.org/x/net@0.0.0-20220127200216-cd36cc0744dd".to_string(),
            affected_symbols: vec!["golang.org/x/net/http2".to_string()],
            ..Default::default()
        };
        let (http2_reach, _) = engine.check_vulnerability_and_usage(&http2_vuln);
        assert_eq!(http2_reach.status, ReachabilityStatus::Unreachable);

        // 2. gin Context.FileAttachment advisory must NOT fall back to package wildcard on gin.Default()
        let gin_file_vuln = VulnerabilityFinding {
            id: "GO-2023-1737".to_string(),
            cve: Some("CVE-2023-29401".to_string()),
            title: "Gin Web Framework does not properly sanitize filename parameter of Context.FileAttachment function".to_string(),
            package: "github.com/gin-gonic/gin".to_string(),
            version: "1.7.4".to_string(),
            ecosystem: "Go".to_string(),
            pkg_id: "github.com/gin-gonic/gin@1.7.4".to_string(),
            affected_symbols: vec!["github.com/gin-gonic/gin".to_string()],
            ..Default::default()
        };
        let (gin_reach, _) = engine.check_vulnerability_and_usage(&gin_file_vuln);
        assert_eq!(gin_reach.status, ReachabilityStatus::Unreachable);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transitive_package_does_not_inherit_direct_package_call_sites() {
        let dir = std::env::temp_dir().join(format!(
            "vexa_reach_trans_scope_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("auth.ts"),
            r#"import jwt from 'jsonwebtoken';
import expressJwt from 'express-jwt';
export function sign(u: any) { return jwt.sign(u, 'k'); }
export const mw = expressJwt({ secret: 'k' });
"#,
        )
        .unwrap();

        let engine = ReachabilityEngine::new(&dir);

        let direct_vuln = VulnerabilityFinding {
            id: "GHSA-8cf7-32gw-wr33".to_string(),
            cve: Some("CVE-2022-23539".to_string()),
            package: "jsonwebtoken".to_string(),
            version: "0.4.0".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "jsonwebtoken@0.4.0".to_string(),
            is_transitive: false,
            affected_symbols: vec!["sign".to_string()],
            ..Default::default()
        };
        let (direct_reach, _) = engine.check_vulnerability_and_usage(&direct_vuln);
        assert_eq!(direct_reach.status, ReachabilityStatus::Reachable);

        let transitive_vuln = VulnerabilityFinding {
            id: "GHSA-8cf7-32gw-wr33".to_string(),
            cve: Some("CVE-2022-23539".to_string()),
            package: "jsonwebtoken".to_string(),
            version: "0.1.0".to_string(),
            ecosystem: "npm".to_string(),
            pkg_id: "jsonwebtoken@0.1.0".to_string(),
            is_transitive: true,
            paths: vec![vec![
                "app@1.0.0".to_string(),
                "express-jwt@0.1.3".to_string(),
                "jsonwebtoken@0.1.0".to_string(),
            ]],
            affected_symbols: vec!["sign".to_string()],
            ..Default::default()
        };
        let (trans_reach, _) = engine.check_vulnerability_and_usage(&transitive_vuln);
        assert_ne!(trans_reach.status, ReachabilityStatus::Reachable);
        assert_eq!(trans_reach.status, ReachabilityStatus::Unknown);
        assert_eq!(
            trans_reach.reason_code,
            Some(ReasonCode::TransitiveNotAnalyzed)
        );
        assert!(trans_reach.call_sites.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pillow_imagemath_eval_reachable_and_non_open_save_not_flagged_by_open() {
        let dir =
            std::env::temp_dir().join(format!("vexa_test_pillow_scope_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lab")).unwrap();
        std::fs::write(
            dir.join("lab/app.py"),
            "from PIL import Image, ImageMath\nimg = Image.open('x.png')\nout = ImageMath.eval('a+b', a=img)\n",
        )
        .unwrap();

        let engine = ReachabilityEngine::new(&dir);

        // 1. CVE-2022-22817 (ImageMath.eval) must be REACHABLE
        let eval_vuln = VulnerabilityFinding {
            id: "GHSA-8vj2-vxx3-667w".to_string(),
            cve: Some("CVE-2022-22817".to_string()),
            title: "Arbitrary expression injection in Pillow".to_string(),
            details: Some(
                "PIL.ImageMath.eval allows evaluation of arbitrary expressions.".to_string(),
            ),
            package: "pillow".to_string(),
            version: "8.0.0".to_string(),
            ecosystem: "PyPI".to_string(),
            pkg_id: "pillow@8.0.0".to_string(),
            ..Default::default()
        };
        let (eval_reach, _) = engine.check_vulnerability_and_usage(&eval_vuln);
        assert_eq!(eval_reach.status, ReachabilityStatus::Reachable);

        // 2. Non-open save/encoder CVE mentioning Image.open() in details must NOT be flagged by Image.open
        let save_vuln = VulnerabilityFinding {
            id: "GHSA-test-tiff-save".to_string(),
            cve: Some("CVE-2026-112902".to_string()),
            title: "Pillow: Memory disclosure in libtiff encoder when saving TIFF".to_string(),
            details: Some(
                "After calling `Image.open()`, saving TIFF via `Image.save()` leaks memory."
                    .to_string(),
            ),
            package: "pillow".to_string(),
            version: "8.0.0".to_string(),
            ecosystem: "PyPI".to_string(),
            pkg_id: "pillow@8.0.0".to_string(),
            ..Default::default()
        };
        let (save_reach, _) = engine.check_vulnerability_and_usage(&save_vuln);
        assert_ne!(save_reach.status, ReachabilityStatus::Reachable);

        // 3. Scope filter: root-only package must NOT match lab/app.py
        let (scoped_reach, _) = engine
            .check_vulnerability_and_usage_with_scope(&eval_vuln, |rel| {
                !rel.replace('\\', "/").starts_with("lab/")
            });
        assert_ne!(scoped_reach.status, ReachabilityStatus::Reachable);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
