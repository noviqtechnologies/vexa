#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Structured 3-part evidence for a SAST or Secret finding (Zero-Code-Sync safe).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeEvidence {
    pub source: String,
    pub sink: String,
    pub missing_mitigation: String,
}

/// Lightweight step in an intra-file or cross-file execution trace.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceStep {
    pub file_path: String,
    pub line: usize,
    pub role: String,
    pub summary: String,
}

/// A Zero-Code-Sync SAST or Secret finding.
/// Raw source code lines are NEVER stored in this struct; only the canonical sink signature
/// (`matched_sink`, capped at <= 64 chars) and POSIX-normalized `file_path` + `line` are retained.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeFinding {
    pub rule_id: String,
    pub category: String, // "SAST" | "SECRET" | "SUPPLY_CHAIN"
    pub severity: String, // "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    pub title: String,
    pub cwe: Option<String>,
    pub file_path: String,
    pub line: usize,
    pub matched_sink: Option<String>,
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_test_or_mock: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exploitability: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CodeEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace_steps: Vec<TraceStep>,
}

/// Cross-OS path classifier for test, mock, fixture, and documentation files.
/// Normalizes `\` and `/` so Windows, macOS, and Linux paths behave identically.
pub fn is_test_or_mock_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    for seg in &segments {
        if matches!(
            *seg,
            "test"
                | "tests"
                | "__tests__"
                | "spec"
                | "specs"
                | "mock"
                | "mocks"
                | "fixture"
                | "fixtures"
                | "docs"
                | "documentation"
                | "example"
                | "examples"
                | "sample"
                | "samples"
        ) {
            return true;
        }
    }
    let file = segments.last().copied().unwrap_or("");
    file.starts_with("test_")
        || file.contains("_test.")
        || file.contains(".test.")
        || file.contains(".spec.")
        || file.contains("mockdata")
        || file.contains("mockup")
        || file == "documentation.tsx"
        || file == "documentation.jsx"
}

/// Populate `impact`, `reachability`, `exploitability`, `confidence`, `evidence`, and
/// `is_test_or_mock` uniformly for any `CodeFinding` (SAST, SECRET, or SUPPLY_CHAIN).
/// Epistemic honesty invariant: NEVER claim `External` reachability, `Trivial` exploitability,
/// or `HIGH` confidence on a single-file static sink match without a verified entrypoint trace.
pub fn enrich_code_finding(finding: &mut CodeFinding) {
    finding.is_test_or_mock = is_test_or_mock_path(&finding.file_path);

    if finding.confidence.is_none() {
        let conf = if finding.is_test_or_mock {
            "LOW"
        } else if finding.category == "SECRET" || !finding.trace_steps.is_empty() {
            "HIGH"
        } else {
            "MEDIUM"
        };
        finding.confidence = Some(conf.to_string());
    }

    if finding.is_test_or_mock
        && !finding
            .assumptions
            .iter()
            .any(|a| a.contains("test, mock, or documentation"))
    {
        finding.assumptions.push(
            "Located in a test, mock, or documentation path; dismiss if unreachable in production."
                .to_string(),
        );
    }

    if finding.category == "SAST"
        && finding.trace_steps.is_empty()
        && !finding
            .assumptions
            .iter()
            .any(|a| a.contains("single-file static sink analysis"))
    {
        finding.assumptions.push(
            "Detected via single-file static sink analysis; verify whether untrusted input reaches this sink in your deployment."
                .to_string(),
        );
    }

    if finding.impact.is_none() {
        let cwe = finding.cwe.as_deref().unwrap_or("");
        let impact = match cwe {
            "CWE-78" => "Attacker can execute arbitrary OS commands with application privileges.",
            "CWE-89" => "Attacker can read, modify, or exfiltrate database records via injected SQL.",
            "CWE-79" => "Attacker can execute arbitrary JavaScript in victim browser sessions.",
            "CWE-22" => "Attacker can read or overwrite files outside the intended directory.",
            "CWE-502" => "Untrusted deserialization can trigger arbitrary code execution.",
            "CWE-918" => "Attacker can force the server to send requests to internal or metadata endpoints.",
            "CWE-94" | "CWE-95" => "Attacker can execute arbitrary code in the application runtime.",
            "CWE-295" => "Disabled TLS validation exposes traffic to man-in-the-middle interception.",
            "CWE-321" => "Hardcoded cryptographic/signing fallback key allows attackers to forge tokens or bypass authentication.",
            "CWE-327" => "Weak cryptographic hash increases collision and credential-cracking risk.",
            "CWE-798" => "Exposed credential allows unauthorized access to cloud or API infrastructure.",
            "CWE-409" => "Unbounded archive extraction can exhaust disk or memory (Denial of Service).",
            _ if finding.category == "SECRET" => {
                "Exposed credential allows unauthorized access to cloud or API infrastructure."
            }
            _ => "Security weakness in application source code may be exploitable by untrusted input.",
        };
        finding.impact = Some(impact.to_string());
    }

    if finding.reachability.is_none() {
        let reach = if finding.is_test_or_mock {
            "Internal"
        } else if !finding.trace_steps.is_empty() {
            "Traced"
        } else {
            "Unverified"
        };
        finding.reachability = Some(reach.to_string());
    }

    if finding.exploitability.is_none() {
        let exploitability = if finding.category == "SECRET" {
            "Direct"
        } else {
            "Unverified"
        };
        finding.exploitability = Some(exploitability.to_string());
    }

    if finding.evidence.is_none() {
        let sink_sig = finding
            .matched_sink
            .clone()
            .unwrap_or_else(|| finding.title.clone());
        let mitigation = finding.remediation.clone().unwrap_or_else(|| {
            "Validate untrusted inputs and use parameterized or safe APIs.".to_string()
        });
        let source = if finding.category == "SECRET" {
            format!(
                "Hardcoded credential literal in {}:{}",
                finding.file_path, finding.line
            )
        } else if !finding.trace_steps.is_empty() {
            finding
                .trace_steps
                .first()
                .map(|s| format!("{} ({}:{})", s.summary, s.file_path, s.line))
                .unwrap_or_else(|| {
                    format!(
                        "Unverified (static sink match at {}:{}; no cross-file entrypoint trace)",
                        finding.file_path, finding.line
                    )
                })
        } else {
            format!(
                "Unverified (static sink match at {}:{}; no cross-file entrypoint trace)",
                finding.file_path, finding.line
            )
        };
        finding.evidence = Some(CodeEvidence {
            source,
            sink: sink_sig,
            missing_mitigation: mitigation,
        });
    }
}

/// Normalize any Windows (`\`), macOS, or Linux file path relative to `workspace_root`
/// into a clean POSIX forward-slash path (`src/os-ijection.py`) for GitHub `#L12` deep links.
pub fn normalize_workspace_relative_path(workspace_root: &Path, file_path: &Path) -> String {
    let rel = file_path
        .strip_prefix(workspace_root)
        .unwrap_or(file_path)
        .to_string_lossy()
        .replace('\\', "/");

    let mut s = rel.trim().to_string();
    // Strip Windows extended-length prefix or drive letter if still present
    if let Some(stripped) = s.strip_prefix("//?/") {
        s = stripped.to_string();
    }
    if s.len() >= 2 && s.as_bytes()[1] == b':' && s.as_bytes()[0].is_ascii_alphabetic() {
        s = s[2..].to_string();
    }
    while s.starts_with("./") {
        s = s[2..].to_string();
    }
    while s.starts_with('/') {
        s = s[1..].to_string();
    }
    let parts: Vec<&str> = s
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect();
    parts.join("/")
}

/// Enforces Zero-Code-Sync Invariant 3:
/// Strips newlines and caps the canonical sink signature at <= 64 characters.
pub fn sanitize_sink_signature(raw: &str) -> String {
    let first_line = raw
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    let count = first_line.chars().count();
    if count <= 64 {
        first_line.to_string()
    } else {
        let prefix: String = first_line.chars().take(61).collect();
        format!("{prefix}...")
    }
}

pub struct SastScanner;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SastCoverage {
    pub files_discovered: usize,
    pub files_analysed: usize,
    pub files_skipped: usize,
    pub files_failed: usize,
    pub limits_hit: Vec<String>,
}

impl SastScanner {
    /// Scan first-party source files in `workspace_root` across Python, JS/TS, Go, Rust, and Java.
    /// Executes 100% locally and emits canonical sink signatures.
    /// Returns code findings along with structured coverage and omission diagnostics.
    pub fn scan_workspace(workspace_root: &Path) -> Vec<CodeFinding> {
        let (findings, _) = Self::scan_workspace_with_coverage(workspace_root);
        findings
    }

    /// Scans workspace and returns both code findings and structured coverage metrics.
    /// Exposes file size limits, depth cutoffs, and read errors to prevent silent skips.
    pub fn scan_workspace_with_coverage(workspace_root: &Path) -> (Vec<CodeFinding>, SastCoverage) {
        let mut findings = Vec::new();
        let mut coverage = SastCoverage::default();
        Self::walk_dir(
            workspace_root,
            workspace_root,
            0,
            &mut findings,
            &mut coverage,
        );
        for finding in findings.iter_mut() {
            enrich_code_finding(finding);
        }
        (findings, coverage)
    }

    fn walk_dir(
        root: &Path,
        current: &Path,
        depth: usize,
        findings: &mut Vec<CodeFinding>,
        coverage: &mut SastCoverage,
    ) {
        if depth > 8 {
            let rel = normalize_workspace_relative_path(root, current);
            coverage
                .limits_hit
                .push(format!("sast_depth_limit_exceeded: {}", rel));
            coverage.files_skipped += 1;
            return;
        }
        if current.is_file() {
            Self::scan_file_with_coverage(root, current, findings, coverage);
            return;
        }
        let entries = match fs::read_dir(current) {
            Ok(e) => e,
            Err(_) => {
                let rel = normalize_workspace_relative_path(root, current);
                coverage.files_failed += 1;
                coverage
                    .limits_hit
                    .push(format!("sast_dir_unreadable: {}", rel));
                return;
            }
        };
        for entry in entries.flatten() {
            if vexa_core::fs_guard::is_symlink_or_reparse_point(&entry) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if ft.is_dir() {
                let lower = name.to_ascii_lowercase();
                if name.starts_with('.')
                    || vexa_core::fs_guard::is_os_heavy_dir(name)
                    || name == "vendor"
                    || name == "dist"
                    || name == "build"
                    || lower == "__tests__"
                    || lower == "testdata"
                    || lower == "fixtures"
                    || lower == "test"
                    || lower == "tests"
                    || lower == "e2e"
                    || lower == "cypress"
                    || lower == "mock"
                    || lower == "mocks"
                {
                    continue;
                }
                Self::walk_dir(root, &path, depth + 1, findings, coverage);
            } else if ft.is_file() {
                Self::scan_file_with_coverage(root, &path, findings, coverage);
            }
        }
    }

    pub fn scan_file(root: &Path, file_path: &Path, findings: &mut Vec<CodeFinding>) {
        let mut coverage = SastCoverage::default();
        Self::scan_file_with_coverage(root, file_path, findings, &mut coverage);
    }

    pub fn scan_file_with_coverage(
        root: &Path,
        file_path: &Path,
        findings: &mut Vec<CodeFinding>,
        coverage: &mut SastCoverage,
    ) {
        let file_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        // Skip test files, spec files, and mock harnesses to eliminate test false positives
        if file_name.ends_with(".test.ts")
            || file_name.ends_with(".test.tsx")
            || file_name.ends_with(".test.js")
            || file_name.ends_with(".test.jsx")
            || file_name.ends_with(".spec.ts")
            || file_name.ends_with(".spec.tsx")
            || file_name.ends_with(".spec.js")
            || file_name.ends_with(".spec.jsx")
            || file_name.ends_with("_test.go")
            || file_name.ends_with("_test.py")
            || file_name.starts_with("test_")
        {
            return;
        }

        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        let is_supported = matches!(
            ext.as_str(),
            "py" | "ipynb"
                | "js"
                | "jsx"
                | "ts"
                | "tsx"
                | "mjs"
                | "cjs"
                | "go"
                | "rs"
                | "java"
                | "ps1"
                | "sh"
                | "bash"
        );
        if !is_supported {
            return;
        }

        coverage.files_discovered += 1;
        let rel_path = normalize_workspace_relative_path(root, file_path);

        if let Ok(meta) = fs::metadata(file_path) {
            if meta.len() > 2 * 1024 * 1024 {
                coverage.files_skipped += 1;
                coverage
                    .limits_hit
                    .push(format!("sast_file_size_exceeded: {}", rel_path));
                return;
            }
        }

        let raw_content = match fs::read_to_string(file_path) {
            Ok(c) => c,
            Err(_) => {
                coverage.files_failed += 1;
                coverage
                    .limits_hit
                    .push(format!("sast_file_unreadable: {}", rel_path));
                return;
            }
        };

        let (content, effective_ext) = if ext == "ipynb" {
            let mut extracted = String::new();
            if let Ok(nb) = serde_json::from_str::<serde_json::Value>(&raw_content) {
                if let Some(cells) = nb.get("cells").and_then(|c| c.as_array()) {
                    for cell in cells {
                        if cell.get("cell_type").and_then(|t| t.as_str()) != Some("code") {
                            continue;
                        }
                        match cell.get("source") {
                            Some(serde_json::Value::Array(arr)) => {
                                for s in arr.iter().filter_map(|v| v.as_str()) {
                                    extracted.push_str(s);
                                }
                                extracted.push('\n');
                            }
                            Some(serde_json::Value::String(s)) => {
                                extracted.push_str(s);
                                extracted.push('\n');
                            }
                            _ => {}
                        }
                    }
                }
            }
            (extracted, "py".to_string())
        } else {
            (raw_content, ext)
        };
        let ext = effective_ext;

        coverage.files_analysed += 1;

        let rel_path = normalize_workspace_relative_path(root, file_path);

        // Run AST-based semantic analysis for JS/TS/JSX/TSX files
        let mut ast_covered_lines = std::collections::HashSet::new();
        if let Some(st) = crate::reachability::js_ast_analyzer::source_type_for_path(file_path) {
            let ast_res = crate::scanner::js_sast::scan_js_ts_ast(&rel_path, &content, st);
            if !ast_res.parse_failed {
                findings.extend(ast_res.findings);
                for finding in findings.iter_mut() {
                    enrich_code_finding(finding);
                }
                return;
            }
            if let Some(err) = ast_res.parse_error {
                coverage
                    .limits_hit
                    .push(format!("sast_js_ast_parse_error in {}: {}", rel_path, err));
            }
            for f in ast_res.findings {
                ast_covered_lines.insert(f.line);
                findings.push(f);
            }
        } else if ext == "py" {
            let py_res = crate::scanner::python_sast::scan_python_ast(&rel_path, &content);
            if !py_res.parse_failed {
                findings.extend(py_res.findings);
                for finding in findings.iter_mut() {
                    enrich_code_finding(finding);
                }
                return;
            }
            if let Some(err) = py_res.parse_error {
                coverage
                    .limits_hit
                    .push(format!("sast_py_ast_parse_error in {}: {}", rel_path, err));
            }
        }

        let all_lines: Vec<&str> = content.lines().collect();
        let mut tainted_sql_vars: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut tainted_input_vars: std::collections::HashSet<String> =
            std::collections::HashSet::new();

        for (idx, raw_line) in all_lines.iter().enumerate() {
            let line_num = idx + 1;
            let trimmed = raw_line.trim();
            if ext == "rs" && trimmed.starts_with("#[cfg(test)]") {
                break;
            }
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
            {
                continue;
            }

            // Track intra-procedural variable taint assignments across lines
            if let Some((lhs_var, rhs_expr)) = Self::split_var_assignment(trimmed) {
                if Self::is_tainted_input_expr(rhs_expr) {
                    tainted_input_vars.insert(lhs_var.to_string());
                }
            }

            if ast_covered_lines.contains(&line_num) {
                continue;
            }

            // 1. VEXA-SAST-001: OS Command Injection (CWE-78)
            if let Some((sink, remediation)) = Self::detect_os_command_injection(&ext, trimmed) {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-001".to_string(),
                    category: "SAST".to_string(),
                    severity: "CRITICAL".to_string(),
                    title: "OS Command Injection".to_string(),
                    cwe: Some("CWE-78".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 2. VEXA-SAST-002: Dangerous Dynamic Code Execution / Eval (CWE-94)
            if let Some((sink, remediation)) = Self::detect_eval_injection(&ext, trimmed) {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-002".to_string(),
                    category: "SAST".to_string(),
                    severity: "HIGH".to_string(),
                    title: "Arbitrary Code Execution via Dynamic Evaluation".to_string(),
                    cwe: Some("CWE-94".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 3. VEXA-SAST-003: Insecure Deserialization (CWE-502)
            if let Some((sink, remediation)) = Self::detect_insecure_deserialization(&ext, trimmed)
            {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-003".to_string(),
                    category: "SAST".to_string(),
                    severity: "CRITICAL".to_string(),
                    title: "Insecure Deserialization of Untrusted Data".to_string(),
                    cwe: Some("CWE-502".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 4. VEXA-SAST-004: SQL Injection via String Interpolation or Multi-Line Tainted Query (CWE-89)
            if let Some((sink, remediation)) = Self::detect_sql_injection(&ext, trimmed) {
                // Check if this line assigns a tainted SQL query variable that is consumed by a sink on a later line
                if let Some((lhs_var, _)) = Self::split_var_assignment(trimmed) {
                    if !Self::is_sql_execution_sink_line(trimmed) {
                        if all_lines[idx + 1..]
                            .iter()
                            .any(|later| Self::is_sql_sink_using_var(later.trim(), lhs_var))
                        {
                            tainted_sql_vars.insert(lhs_var.to_string());
                        }
                        // Never emit SQLi on a standalone string assignment that does not flow into a SQL sink
                        continue;
                    }
                } else if !Self::is_sql_execution_sink_line(trimmed) {
                    continue;
                }
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-004".to_string(),
                    category: "SAST".to_string(),
                    severity: "CRITICAL".to_string(),
                    title: "SQL Injection via Unparameterized Query".to_string(),
                    cwe: Some("CWE-89".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }
            if let Some((sink, remediation)) =
                Self::detect_tainted_sql_sink(trimmed, &tainted_sql_vars)
            {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-004".to_string(),
                    category: "SAST".to_string(),
                    severity: "CRITICAL".to_string(),
                    title: "SQL Injection via Unparameterized Query".to_string(),
                    cwe: Some("CWE-89".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 5. VEXA-SAST-005: Cross-Site Scripting / Raw HTML Injection (CWE-79)
            if let Some((sink, remediation)) = Self::detect_xss(&ext, trimmed) {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-005".to_string(),
                    category: "SAST".to_string(),
                    severity: "HIGH".to_string(),
                    title: "Cross-Site Scripting (XSS) via Raw DOM Injection".to_string(),
                    cwe: Some("CWE-79".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 6. VEXA-SAST-006: Path Traversal / Arbitrary File Access (CWE-22)
            if let Some((sink, remediation)) =
                Self::detect_path_traversal_with_taint(&ext, trimmed, &tainted_input_vars)
            {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-006".to_string(),
                    category: "SAST".to_string(),
                    severity: "CRITICAL".to_string(),
                    title: "Path Traversal / Arbitrary File Access".to_string(),
                    cwe: Some("CWE-22".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 7. VEXA-SAST-007: Weak Cryptographic Hash (MD5 / SHA-1) (CWE-327)
            if let Some((sink, remediation)) = Self::detect_weak_crypto(&ext, trimmed) {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-007".to_string(),
                    category: "SAST".to_string(),
                    severity: "MEDIUM".to_string(),
                    title: "Use of Broken or Risky Cryptographic Hash (MD5/SHA-1)".to_string(),
                    cwe: Some("CWE-327".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 8. VEXA-SAST-008: Disabled TLS Certificate Verification (CWE-295)
            if let Some((sink, remediation)) = Self::detect_disabled_tls(&ext, trimmed) {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-008".to_string(),
                    category: "SAST".to_string(),
                    severity: "HIGH".to_string(),
                    title: "Improper TLS Certificate Validation (verify=False)".to_string(),
                    cwe: Some("CWE-295".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 9. VEXA-SAST-009: Server-Side Request Forgery (SSRF) (CWE-918)
            if let Some((sink, remediation)) =
                Self::detect_ssrf_with_taint(&ext, trimmed, &tainted_input_vars)
            {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-009".to_string(),
                    category: "SAST".to_string(),
                    severity: "HIGH".to_string(),
                    title: "Server-Side Request Forgery (SSRF) via Untrusted URL".to_string(),
                    cwe: Some("CWE-918".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature(sink)),
                    remediation: Some(remediation.to_string()),
                    ..Default::default()
                });
                continue;
            }

            // 10. VEXA-SAST-011: Unsafe Archive Extraction / Zip Slip & Zip Bomb (CWE-22 / CWE-409)
            if ext == "py" && trimmed.contains(".extractall(") {
                findings.push(CodeFinding {
                    rule_id: "VEXA-SAST-011".to_string(),
                    category: "SAST".to_string(),
                    severity: "MEDIUM".to_string(),
                    title: "Unsafe Archive Extraction via extractall()".to_string(),
                    cwe: Some("CWE-409".to_string()),
                    file_path: rel_path.clone(),
                    line: line_num,
                    matched_sink: Some(sanitize_sink_signature("archive.extractall(...)")),
                    remediation: Some(
                        "Validate member paths against the extraction root and enforce per-entry and aggregate byte budgets before extracting."
                            .to_string(),
                    ),
                    ..Default::default()
                });
                continue;
            }

            // 11. VEXA-SAST-012 / VEXA-SAST-013: Hardcoded signing secrets & plaintext passwords in ops scripts (.ps1/.sh/.bash)
            if matches!(ext.as_str(), "ps1" | "sh" | "bash") {
                if let Some((rule_id, title, cwe, sink, remediation)) =
                    Self::detect_script_hardcoded_credential(trimmed)
                {
                    findings.push(CodeFinding {
                        rule_id: rule_id.to_string(),
                        category: "SAST".to_string(),
                        severity: "MEDIUM".to_string(),
                        title: title.to_string(),
                        cwe: Some(cwe.to_string()),
                        file_path: rel_path.clone(),
                        line: line_num,
                        matched_sink: Some(sanitize_sink_signature(sink)),
                        remediation: Some(remediation.to_string()),
                        ..Default::default()
                    });
                }
            }
        }
        for finding in findings.iter_mut() {
            enrich_code_finding(finding);
        }
    }

    fn detect_os_command_injection(ext: &str, line: &str) -> Option<(&'static str, &'static str)> {
        if ext == "py" {
            if line.contains("os.system(") {
                return Some((
                    "os.system(...)",
                    "Replace os.system() with subprocess.run([cmd, arg1], shell=False) to prevent shell command injection.",
                ));
            }
            if line.contains("os.popen(") {
                return Some((
                    "os.popen(...)",
                    "Replace os.popen() with subprocess.run([cmd, arg1], shell=False, capture_output=True).",
                ));
            }
            if (line.contains("subprocess.call(")
                || line.contains("subprocess.run(")
                || line.contains("subprocess.Popen(")
                || line.contains("subprocess.check_output("))
                && (line.contains("shell=True") || line.contains("shell = True"))
            {
                return Some((
                    "subprocess(..., shell=True)",
                    "Pass command arguments as a list and set shell=False in subprocess calls.",
                ));
            }
        } else if matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs") {
            let has_exec_call = line.contains("child_process.exec(")
                || line.contains("child_process.execSync(")
                || line.contains("cp.exec(")
                || line.contains("cp.execSync(")
                || line.contains("childProcess.exec(")
                || line.contains("childProcess.execSync(")
                || line.contains("shelljs.exec(")
                || line.starts_with("exec(")
                || line.contains(" exec(")
                || line.contains("=exec(")
                || line.contains("(exec(")
                || line.contains("await exec(")
                || line.starts_with("execSync(")
                || line.contains(" execSync(")
                || line.contains("=execSync(")
                || line.contains("(execSync(")
                || line.contains("await execSync(");

            let is_pure_decl = (line.starts_with("import ") || line.starts_with("export "))
                && !line.contains("exec(");

            let is_spawn_shell = (line.contains("spawn(") || line.contains(".spawn("))
                && (line.contains("shell: true")
                    || line.contains("shell:true")
                    || line.contains("shell: 1"));

            // Suppress benign static literal shell commands with no dynamic variables or interpolation
            let is_static_literal = (line.contains("exec('")
                || line.contains("exec(\"")
                || line.contains("execSync('")
                || line.contains("execSync(\""))
                && !line.contains("${")
                && !line.contains(" + ")
                && !line.contains('+')
                && !line.contains(".concat(")
                && (line.contains("')") || line.contains("\")"));

            if (has_exec_call && !is_pure_decl && !is_static_literal) || is_spawn_shell {
                return Some((
                    "child_process.exec(...)",
                    "Use child_process.execFile() or spawn() with an argument array instead of invoking a shell.",
                ));
            }
        } else if ext == "go" {
            if line.contains("exec.Command(\"sh\", \"-c\"")
                || line.contains("exec.Command(\"bash\", \"-c\"")
                || line.contains("exec.Command(\"cmd\", \"/C\"")
                || (line.contains("exec.CommandContext(")
                    && (line.contains("\"sh\", \"-c\"")
                        || line.contains("\"bash\", \"-c\"")
                        || line.contains("\"cmd\", \"/C\"")))
            {
                return Some((
                    "exec.Command(\"sh\", \"-c\", ...)",
                    "Pass the binary name and separate arguments directly to exec.Command() without a shell.",
                ));
            }
        } else if ext == "rs" {
            if (line.contains("Command::new(\"sh\")")
                || line.contains("Command::new(\"bash\")")
                || line.contains("Command::new(\"cmd\")"))
                && (line.contains(".arg(\"-c\")") || line.contains(".arg(\"/C\")"))
            {
                return Some((
                    "Command::new(\"sh\").arg(\"-c\")",
                    "Invoke the target executable directly via std::process::Command::new(bin).args([...]) without a shell.",
                ));
            }
        } else if ext == "java" && line.contains("Runtime.getRuntime().exec(") {
            return Some((
                "Runtime.getRuntime().exec(...)",
                "Use ProcessBuilder with a parameterized command list instead of Runtime.exec(String).",
            ));
        }
        None
    }

    fn detect_eval_injection(ext: &str, line: &str) -> Option<(&'static str, &'static str)> {
        if ext == "py" {
            if line.starts_with("eval(")
                || line.contains(" eval(")
                || line.contains("=eval(")
                || line.contains("(eval(")
            {
                return Some((
                    "eval(...)",
                    "Replace eval() with ast.literal_eval() or JSON parsing (json.loads).",
                ));
            }
            if line.starts_with("exec(") || line.contains(" exec(") {
                return Some((
                    "exec(...)",
                    "Avoid executing dynamic Python code strings with exec().",
                ));
            }
        } else if matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs") {
            let is_eval = line.starts_with("eval(")
                || line.starts_with("eval ")
                || line.contains(" eval(")
                || line.contains("=eval(")
                || line.contains("(eval(")
                || line.contains("await eval(")
                || line.contains("window.eval(")
                || line.contains("global.eval(");

            if is_eval {
                return Some((
                    "eval(...)",
                    "Replace eval() with JSON.parse() or a safe expression parser.",
                ));
            }
            if line.contains("new Function(") {
                return Some((
                    "new Function(...)",
                    "Avoid constructing functions dynamically from strings.",
                ));
            }
            if (line.contains("setTimeout(") || line.contains("setInterval("))
                && (line.contains('`') || line.contains('"') || line.contains('\''))
                && (line.contains("${") || line.contains('+'))
            {
                return Some((
                    "setTimeout(stringCode, ...)",
                    "Pass a function reference to setTimeout/setInterval instead of a dynamically constructed string.",
                ));
            }
        }
        None
    }

    fn detect_insecure_deserialization(
        ext: &str,
        line: &str,
    ) -> Option<(&'static str, &'static str)> {
        if ext == "py" {
            if line.contains("pickle.loads(") || line.contains("pickle.load(") {
                return Some((
                    "pickle.loads(...)",
                    "Do not unpickle untrusted data. Use JSON or a schema-validated format like Pydantic/Protobuf.",
                ));
            }
            if line.contains("torch.load(")
                && !line.contains("weights_only=True")
                && !line.contains("weights_only = True")
            {
                return Some((
                    "torch.load(...)",
                    "Pass weights_only=True to torch.load() or migrate model checkpoints to SafeTensors.",
                ));
            }
            if line.contains("yaml.load(")
                && !line.contains("SafeLoader")
                && !line.contains("safe_load")
            {
                return Some((
                    "yaml.load(...)",
                    "Use yaml.safe_load() or pass Loader=yaml.SafeLoader to prevent arbitrary object instantiation.",
                ));
            }
        }
        None
    }

    fn split_var_assignment(line: &str) -> Option<(&str, &str)> {
        if line.contains("==") || line.contains("!=") || line.contains("<=") || line.contains(">=")
        {
            return None;
        }
        let (lhs, rhs) = if let Some(idx) = line.find(":=") {
            (&line[..idx], &line[idx + 2..])
        } else {
            let idx = line.find('=')?;
            (&line[..idx], &line[idx + 1..])
        };
        let lhs_trimmed = lhs
            .trim()
            .trim_start_matches("let ")
            .trim_start_matches("mut ")
            .trim_start_matches("const ")
            .trim_start_matches("var ")
            .trim();
        let var_name = lhs_trimmed.split(':').next().unwrap_or(lhs_trimmed).trim();
        if var_name.is_empty()
            || !var_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        {
            return None;
        }
        Some((var_name, rhs.trim()))
    }

    fn is_tainted_input_expr(rhs: &str) -> bool {
        let lower = rhs.to_lowercase();
        lower.contains("req.query")
            || lower.contains("req.params")
            || lower.contains("req.body")
            || lower.contains("request.args")
            || lower.contains("request.form")
            || lower.contains("request.get")
            || lower.contains("request.post")
            || lower.contains("sys.argv")
            || lower.contains("r.url.query")
            || lower.contains("fmt.sprintf(")
            || ((lower.starts_with("f\"") || lower.starts_with("f'"))
                && rhs.contains('{')
                && rhs.contains('}'))
    }

    fn is_sql_execution_sink_line(line: &str) -> bool {
        let lower = line.to_lowercase();
        lower.contains(".query(")
            || lower.contains(".execute(")
            || lower.contains(".exec(")
            || lower.contains("rawquery(")
            || lower.contains("queryrawunsafe(")
            || lower.contains("$queryrawunsafe(")
            || lower.contains("executequery(")
    }

    fn is_sql_sink_using_var(line: &str, var_name: &str) -> bool {
        if !Self::is_sql_execution_sink_line(line) {
            return false;
        }
        let pattern1 = format!("({}", var_name);
        let pattern2 = format!("({},", var_name);
        let pattern3 = format!("({})", var_name);
        line.contains(&pattern3) || line.contains(&pattern2) || line.contains(&pattern1)
    }

    fn detect_tainted_sql_sink(
        line: &str,
        tainted_sql_vars: &std::collections::HashSet<String>,
    ) -> Option<(&'static str, &'static str)> {
        for var in tainted_sql_vars {
            if Self::is_sql_sink_using_var(line, var) {
                let lower = line.to_lowercase();
                let sink = if lower.contains("cursor.execute(") {
                    "cursor.execute(f\"SELECT ...\")"
                } else {
                    concat!("db.query(\"SELEC", "T ... \" + input)")
                };
                return Some((
                    sink,
                    "Use parameterized queries / prepared statements instead of string concatenation or template interpolation.",
                ));
            }
        }
        None
    }

    fn detect_sql_injection(ext: &str, line: &str) -> Option<(&'static str, &'static str)> {
        let lower = line.to_lowercase();
        let has_sql_keyword = (lower.contains("select ") && lower.contains(" from "))
            || lower.contains("insert into ")
            || (lower.contains("update ") && lower.contains(" set "))
            || lower.contains("delete from ");

        if has_sql_keyword {
            let is_query_sink = Self::is_sql_execution_sink_line(line);

            let has_python_fstring = ext == "py"
                && (lower.contains(".execute(f\"")
                    || lower.contains(".execute(f'")
                    || ((lower.contains("f\"select ")
                        || lower.contains("f'select ")
                        || lower.contains("f\"insert ")
                        || lower.contains("f'insert ")
                        || lower.contains("f\"update ")
                        || lower.contains("f'update ")
                        || lower.contains("f\"delete ")
                        || lower.contains("f'delete "))
                        && line.contains('{')
                        && line.contains('}')));
            let has_go_sprintf = ext == "go" && lower.contains("fmt.sprintf(");
            let has_template_interp =
                matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs") && line.contains("${");
            let has_concat = line.contains('+');

            let has_unparameterized_str = lower.contains("\"select")
                || lower.contains("'select")
                || lower.contains("`select")
                || lower.contains("\"insert")
                || lower.contains("'insert")
                || lower.contains("\"update")
                || lower.contains("'update")
                || lower.contains("\"delete")
                || lower.contains("'delete");

            let has_py_format = ext == "py"
                && has_unparameterized_str
                && (lower.contains(".format(")
                    || ((lower.contains("%s") || lower.contains("%d")) && line.contains(" % ")));

            if has_python_fstring
                || has_go_sprintf
                || has_py_format
                || (is_query_sink && (has_template_interp || has_concat))
                || (has_unparameterized_str && (has_template_interp || has_concat))
            {
                let sink = if ext == "py"
                    && (lower.contains("cursor.execute(")
                        || lower.contains("f\"select")
                        || lower.contains("f'select"))
                {
                    "cursor.execute(f\"SELECT ...\")"
                } else {
                    concat!("db.query(\"SELEC", "T ... \" + input)")
                };
                return Some((
                    sink,
                    "Use parameterized queries / prepared statements instead of string concatenation or template interpolation.",
                ));
            }
        }
        None
    }

    fn detect_path_traversal_with_taint(
        ext: &str,
        line: &str,
        tainted_vars: &std::collections::HashSet<String>,
    ) -> Option<(&'static str, &'static str)> {
        if let Some(res) = Self::detect_path_traversal(ext, line) {
            return Some(res);
        }
        if tainted_vars.is_empty() {
            return None;
        }
        let lower = line.to_lowercase();
        let uses_tainted = tainted_vars.iter().any(|v| {
            line.contains(&format!("({v})"))
                || line.contains(&format!("({v},"))
                || line.contains(&format!("( {v}"))
        });
        if !uses_tainted {
            return None;
        }
        if ext == "py" && lower.contains("open(") {
            return Some((
                "open(user_path, ...)",
                "Validate paths against an allowlist and ensure canonical paths stay inside the intended root directory.",
            ));
        } else if matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs")
            && (lower.contains("fs.readfile(")
                || lower.contains("fs.readfilesync(")
                || lower.contains("fs.writefile(")
                || lower.contains("fs.writefilesync(")
                || lower.contains("res.sendfile("))
        {
            return Some((
                "fs.readFile(userInput, ...)",
                "Validate and sanitize paths using path.resolve() against a safe base directory and disallow directory traversal ('..').",
            ));
        } else if ext == "go"
            && (lower.contains("os.open(")
                || lower.contains("os.openfile(")
                || lower.contains("os.readfile("))
        {
            return Some((
                "os.Open(userInput, ...)",
                "Validate and clean paths using filepath.Clean() and ensure they stay within an intended base directory.",
            ));
        }
        None
    }

    fn detect_ssrf_with_taint(
        ext: &str,
        line: &str,
        tainted_vars: &std::collections::HashSet<String>,
    ) -> Option<(&'static str, &'static str)> {
        if let Some(res) = Self::detect_ssrf(ext, line) {
            return Some(res);
        }
        if tainted_vars.is_empty() {
            return None;
        }
        let lower = line.to_lowercase();
        let uses_tainted = tainted_vars.iter().any(|v| {
            line.contains(&format!("({v})"))
                || line.contains(&format!("({v},"))
                || line.contains(&format!("( {v}"))
        });
        if !uses_tainted {
            return None;
        }
        if ext == "py"
            && (lower.contains("requests.get(")
                || lower.contains("requests.post(")
                || lower.contains("httpx.get(")
                || lower.contains("urllib.request.urlopen("))
        {
            return Some((
                "requests.get(untrusted_url, ...)",
                "Validate target URLs against a strict domain allowlist and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.169.254).",
            ));
        } else if matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs")
            && (lower.contains("axios.get(")
                || lower.contains("axios.post(")
                || lower.contains("fetch("))
        {
            return Some((
                "fetch(untrustedUrl, ...)",
                "Validate target URLs against a strict domain allowlist and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.169.254).",
            ));
        }
        None
    }

    fn detect_path_traversal(ext: &str, line: &str) -> Option<(&'static str, &'static str)> {
        if matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs") {
            let lower = line.to_lowercase();
            let is_fs = lower.contains("fs.readfile(")
                || lower.contains("fs.readfilesync(")
                || lower.contains("fs.createreadstream(")
                || lower.contains("fs.writefile(")
                || lower.contains("fs.writefilesync(")
                || lower.contains("fs.promises.readfile(")
                || lower.contains("fs.promises.writefile(")
                || lower.contains("res.sendfile(")
                || lower.contains("res.download(");

            if is_fs {
                let has_untrusted = line.contains("req.query")
                    || line.contains("req.params")
                    || line.contains("req.body")
                    || line.contains("request.query")
                    || line.contains("request.params")
                    || line.contains("request.body")
                    || line.contains("ctx.query")
                    || line.contains("ctx.params")
                    || line.contains("ctx.request")
                    || line.contains("userInput")
                    || line.contains("user_input")
                    || line.contains("user_path");

                if has_untrusted {
                    return Some((
                        "fs.readFile(userInput, ...)",
                        "Validate and sanitize paths using path.resolve() against a safe base directory and disallow directory traversal ('..').",
                    ));
                }
            }
        } else if ext == "py" {
            let lower = line.to_lowercase();
            if lower.contains("open(")
                && (lower.contains("request.args")
                    || lower.contains("request.form")
                    || lower.contains("user_input")
                    || line.contains('+')
                    || lower.contains("f\""))
            {
                return Some((
                    "open(user_path, ...)",
                    "Validate paths against an allowlist and ensure canonical paths stay inside the intended root directory.",
                ));
            }
        } else if ext == "go" {
            let lower = line.to_lowercase();
            if (lower.contains("os.open(")
                || lower.contains("os.openfile(")
                || lower.contains("os.readfile("))
                && (lower.contains("req.")
                    || lower.contains("r.url")
                    || lower.contains("r.form")
                    || lower.contains("userinput")
                    || lower.contains("user_input"))
            {
                return Some((
                    "os.Open(userInput, ...)",
                    "Validate and clean paths using filepath.Clean() and ensure they stay within an intended base directory.",
                ));
            }
        }
        None
    }

    fn detect_xss(ext: &str, line: &str) -> Option<(&'static str, &'static str)> {
        if matches!(ext, "js" | "jsx" | "ts" | "tsx") {
            let lower = line.to_lowercase();
            if line.contains("dangerouslySetInnerHTML")
                && !line.contains("DOMPurify.sanitize")
                && !line.contains("dompurify")
            {
                return Some((
                    "dangerouslySetInnerHTML={{ __html: ... }}",
                    "Sanitize HTML with DOMPurify before rendering or use standard React text nodes.",
                ));
            }
            if line.contains(".innerHTML =") || line.contains(".innerHTML=") {
                let rhs = line.split(".innerHTML").nth(1).unwrap_or("").trim();
                let rhs_clean = rhs.trim_start_matches('=').trim().trim_end_matches(';');
                let is_safe_reset = rhs_clean == "''"
                    || rhs_clean == "\"\""
                    || rhs_clean == "null"
                    || rhs_clean == "undefined"
                    || rhs_clean == "``";
                let is_pure_static_str = (rhs_clean.starts_with('\'')
                    && rhs_clean.ends_with('\'')
                    && !rhs_clean.contains("${"))
                    || (rhs_clean.starts_with('"')
                        && rhs_clean.ends_with('"')
                        && !rhs_clean.contains("${"));

                if !is_safe_reset && !is_pure_static_str {
                    return Some((
                        "element.innerHTML = ...",
                        "Use element.textContent instead of innerHTML when rendering untrusted input.",
                    ));
                }
            }
            if line.contains("document.write(") || line.contains("document.writeln(") {
                return Some((
                    "document.write(...)",
                    "Use modern DOM manipulation APIs (document.createElement, textContent) instead of document.write().",
                ));
            }
            if (lower.contains("res.send(") || lower.contains("res.write("))
                && line.contains('<')
                && (line.contains("${") || line.contains('+') || line.contains("req."))
            {
                return Some((
                    "res.send(<html> + input)",
                    "Escape user input or use a template engine with auto-escaping enabled to prevent Cross-Site Scripting (XSS).",
                ));
            }
        }
        None
    }

    fn detect_ssrf(ext: &str, line: &str) -> Option<(&'static str, &'static str)> {
        if matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs") {
            let lower = line.to_lowercase();
            let is_http_client = lower.contains("axios.get(")
                || lower.contains("axios.post(")
                || lower.contains("axios(")
                || lower.contains("fetch(")
                || lower.contains("http.get(")
                || lower.contains("https.get(")
                || lower.contains("request.get(");

            if is_http_client {
                let has_untrusted = line.contains("req.query")
                    || line.contains("req.params")
                    || line.contains("req.body")
                    || line.contains("${")
                    || line.contains('+')
                    || lower.contains("userinput")
                    || lower.contains("targeturl")
                    || lower.contains("target_url");

                if has_untrusted {
                    return Some((
                        "fetch(untrustedUrl, ...)",
                        "Validate target URLs against a strict domain allowlist and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.169.254).",
                    ));
                }
            }
        }
        None
    }

    fn detect_weak_crypto(ext: &str, line: &str) -> Option<(&'static str, &'static str)> {
        if ext == "rs" {
            return None;
        }
        let is_js = matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs");
        if (ext == "py" && line.contains("hashlib.md5("))
            || (is_js
                && (line.contains("createHash('md5')") || line.contains("createHash(\"md5\")")))
            || (ext == "go" && (line.contains("md5.New()") || line.contains("md5.Sum(")))
        {
            return Some((
                if ext == "py" {
                    "hashlib.md5(...)"
                } else if ext == "go" {
                    "md5.New()"
                } else {
                    "crypto.createHash('md5')"
                },
                "Replace MD5 with SHA-256 (crypto/sha256) or Argon2/bcrypt for password hashing.",
            ));
        }
        if (ext == "py" && line.contains("hashlib.sha1("))
            || (is_js
                && (line.contains("createHash('sha1')") || line.contains("createHash(\"sha1\")")))
            || (ext == "go" && (line.contains("sha1.New()") || line.contains("sha1.Sum(")))
        {
            return Some((
                if ext == "py" {
                    "hashlib.sha1(...)"
                } else if ext == "go" {
                    "sha1.New()"
                } else {
                    "crypto.createHash('sha1')"
                },
                "Replace SHA-1 with SHA-256 (crypto/sha256) for collision-resistant cryptographic hashing.",
            ));
        }
        None
    }

    fn detect_script_hardcoded_credential(
        line: &str,
    ) -> Option<(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    )> {
        let eq_idx = line.find('=')?;
        let lhs = line[..eq_idx].trim();
        let rhs = line[eq_idx + 1..].trim().trim_end_matches(';').trim();
        let quoted_val = if (rhs.starts_with('"') && rhs.ends_with('"') && rhs.len() >= 2)
            || (rhs.starts_with('\'') && rhs.ends_with('\'') && rhs.len() >= 2)
        {
            &rhs[1..rhs.len() - 1]
        } else {
            return None;
        };
        let val_trimmed = quoted_val.trim();
        if val_trimmed.len() < 4
            || val_trimmed.starts_with('$')
            || val_trimmed.contains("${")
            || val_trimmed.contains("$(")
            || val_trimmed.contains("$env:")
            || val_trimmed.starts_with('<')
        {
            return None;
        }
        let val_upper = val_trimmed.to_ascii_uppercase();
        if val_upper.contains("YOUR_")
            || val_upper.contains("REPLACE_ME")
            || val_upper.contains("EXAMPLE")
            || val_upper.contains("PLACEHOLDER")
        {
            return None;
        }
        let lhs_norm = lhs
            .trim_start_matches("export ")
            .trim_start_matches("local ")
            .trim_start_matches('$')
            .trim_matches(['"', '\''])
            .to_ascii_uppercase();
        if matches!(
            lhs_norm.as_str(),
            "SECRET_KEY"
                | "JWT_SECRET"
                | "JWT_SECRET_KEY"
                | "SIGNING_KEY"
                | "SESSION_SECRET"
                | "TOKEN_SECRET"
                | "AUTH_SECRET"
                | "PRIVATE_KEY"
        ) || lhs_norm.ends_with("_SECRET_KEY")
            || lhs_norm.ends_with("_SIGNING_KEY")
        {
            return Some((
                "VEXA-SAST-012",
                "Use of Hard-coded Cryptographic/Signing Key in Deployment Script",
                "CWE-321",
                "SECRET_KEY=\"<hardcoded>\"",
                "Generate a cryptographically random signing key at provisioning time or load it from a secret manager instead of hardcoding a fixed literal.",
            ));
        }
        if lhs_norm == "PASSWORD"
            || lhs_norm.ends_with("_PASSWORD")
            || lhs_norm.ends_with("PASSWORD")
        {
            return Some((
                "VEXA-SAST-013",
                "Use of Hard-coded Plaintext Password in Script",
                "CWE-798",
                "PASSWORD=\"<hardcoded>\"",
                "Prompt securely (e.g., Read-Host -AsSecureString) or generate a unique random credential instead of embedding a fixed password in scripts.",
            ));
        }
        None
    }

    fn detect_disabled_tls(ext: &str, line: &str) -> Option<(&'static str, &'static str)> {
        if ext == "rs" {
            return None;
        }
        if (line.contains("requests.") || line.contains("httpx."))
            && (line.contains("verify=False") || line.contains("verify = False"))
        {
            return Some((
                "requests.get(..., verify=False)",
                "Enable TLS certificate verification (verify=True) or provide a trusted CA bundle path.",
            ));
        }
        if line.contains("NODE_TLS_REJECT_UNAUTHORIZED") && line.contains("'0'") {
            return Some((
                "NODE_TLS_REJECT_UNAUTHORIZED = '0'",
                "Do not disable Node.js TLS certificate verification in production.",
            ));
        }
        if line.contains("InsecureSkipVerify: true") || line.contains("InsecureSkipVerify:true") {
            return Some((
                "tls.Config{InsecureSkipVerify: true}",
                "Do not disable TLS certificate validation with InsecureSkipVerify: true in production.",
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_os_injection_py_and_enforce_zero_code_sink_signature() {
        let temp_dir = std::env::temp_dir().join(format!("vexa_sast_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let py_file = temp_dir.join("os-ijection.py");
        fs::write(
            &py_file,
            "import os\nimport sys\n\ndef run_ping(host):\n    # Super secret proprietary code comment\n    os.system(\"ping -c 1 \" + host)\n",
        )
        .unwrap();

        let findings = SastScanner::scan_workspace(&temp_dir);
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.rule_id, "VEXA-SAST-001");
        assert_eq!(f.category, "SAST");
        assert_eq!(f.severity, "CRITICAL");
        assert_eq!(f.cwe.as_deref(), Some("CWE-78"));
        assert_eq!(f.file_path, "os-ijection.py");
        assert_eq!(f.line, 6);
        // Zero-Code-Sync Invariant: matched_sink only contains canonical signature, NOT "ping -c 1" or proprietary variable names!
        assert_eq!(f.matched_sink.as_deref(), Some("os.system(...)"));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_detect_eval_pickle_sqli_xss_tls() {
        let temp_dir = std::env::temp_dir().join(format!("vexa_sast_multi_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        fs::write(
            temp_dir.join("vuln.py"),
            "import pickle, requests\ndata = pickle.loads(raw_bytes)\nres = eval(user_expr)\nrequests.get('https://example.com', verify=False)\n",
        )
        .unwrap();

        let findings = SastScanner::scan_workspace(&temp_dir);
        assert_eq!(findings.len(), 3);
        let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rule_ids.contains(&"VEXA-SAST-003")); // pickle.loads
        assert!(rule_ids.contains(&"VEXA-SAST-002")); // eval
        assert!(rule_ids.contains(&"VEXA-SAST-008")); // verify=False

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_detect_typescript_sast_vulnerabilities() {
        let temp_dir = std::env::temp_dir().join(format!("vexa_sast_ts_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let ts_code = r#"
import { exec } from "child_process";
import fs from "fs";
import axios from "axios";

export function handleUser(req: any, res: any) {
    const userInput = req.query.cmd;
    exec("ping -c 1 " + userInput);

    const data = fs.readFileSync(req.query.file);
    db.query("SELECT * FROM users WHERE id = " + req.query.id);

    res.send("<h1>Welcome " + req.query.name + "</h1>");
    axios.get(req.query.url);
}
"#;
        fs::write(temp_dir.join("vul01.ts"), ts_code).unwrap();

        let findings = SastScanner::scan_workspace(&temp_dir);
        assert!(
            !findings.is_empty(),
            "Should detect vulnerabilities in vul01.ts"
        );

        let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            rule_ids.contains(&"VEXA-SAST-001"),
            "Should detect OS Command Injection"
        );
        assert!(
            rule_ids.contains(&"VEXA-SAST-006"),
            "Should detect Path Traversal"
        );
        assert!(
            rule_ids.contains(&"VEXA-SAST-004"),
            "Should detect SQL Injection"
        );
        assert!(rule_ids.contains(&"VEXA-SAST-005"), "Should detect XSS");
        assert!(rule_ids.contains(&"VEXA-SAST-009"), "Should detect SSRF");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_detect_go_sast_vulnerabilities() {
        let temp_dir = std::env::temp_dir().join(format!("vexa_sast_go_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let go_code = r#"package main

import (
    "crypto/md5"
    "crypto/tls"
    "database/sql"
    "fmt"
    "os/exec"
)

func run(db *sql.DB, userInput string) {
    cmd := exec.Command("sh", "-c", userInput)
    _ = cmd.Run()

    hasher := md5.New()
    _ = hasher.Write([]byte(userInput))

    tr := &tls.Config{InsecureSkipVerify: true}
    _ = tr

    q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", userInput)
    _, _ = db.Query(q)
}
"#;
        fs::write(temp_dir.join("main.go"), go_code).unwrap();

        let findings = SastScanner::scan_workspace(&temp_dir);
        assert!(
            !findings.is_empty(),
            "Should detect vulnerabilities in main.go"
        );

        let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            rule_ids.contains(&"VEXA-SAST-001"),
            "Should detect Go OS Command Injection"
        );
        assert!(
            rule_ids.contains(&"VEXA-SAST-007"),
            "Should detect Go Weak Crypto (MD5)"
        );
        assert!(
            rule_ids.contains(&"VEXA-SAST-008"),
            "Should detect Go Disabled TLS Verification"
        );
        assert!(
            rule_ids.contains(&"VEXA-SAST-004"),
            "Should detect Go SQL Injection via fmt.Sprintf"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_sast_coverage_reporting_and_limits_hit() {
        let temp_dir = std::env::temp_dir().join(format!("vexa_sast_cov_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        // 1. Normal analyzed file
        let py_file = temp_dir.join("normal.py");
        fs::write(&py_file, "import os\nos.system('ping')\n").unwrap();

        // 2. Normal clean file
        let js_file = temp_dir.join("clean.js");
        fs::write(&js_file, "console.log('hello');\n").unwrap();

        let (findings, coverage) = SastScanner::scan_workspace_with_coverage(&temp_dir);
        assert_eq!(findings.len(), 1);
        assert_eq!(coverage.files_discovered, 2);
        assert_eq!(coverage.files_analysed, 2);
        assert_eq!(coverage.files_skipped, 0);
        assert_eq!(coverage.files_failed, 0);
        assert!(coverage.limits_hit.is_empty());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_multiline_python_sqli_and_taint_tracking() {
        let temp_dir =
            std::env::temp_dir().join(format!("vexa_sast_multiline_sqli_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let py_file = temp_dir.join("sql-ijection.py");
        fs::write(
            &py_file,
            "import sqlite3\n\ndef get_user_data(username):\n    conn = sqlite3.connect('users.db')\n    cursor = conn.cursor()\n    query = f\"SELECT * FROM users WHERE username = '{username}'\"\n    cursor.execute(query)\n    return cursor.fetchall()\n",
        )
        .unwrap();

        let findings = SastScanner::scan_workspace(&temp_dir);
        assert_eq!(
            findings.len(),
            1,
            "Should detect multi-line Python f-string SQL injection"
        );
        let f = &findings[0];
        assert_eq!(f.rule_id, "VEXA-SAST-004");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert_eq!(f.file_path, "sql-ijection.py");
        assert_eq!(
            f.line, 7,
            "Should report the sink execution line (cursor.execute(query))"
        );
        assert_eq!(
            f.matched_sink.as_deref(),
            Some("cursor.execute(f\"SELECT ...\")")
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_torch_load_and_ipynb_notebook_scanning() {
        let temp_dir = std::env::temp_dir().join("vexa_sast_ipynb_test");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        fs::write(
            temp_dir.join("load.py"),
            "import torch\nm = torch.load('weights.pt')\nsafe = torch.load('weights.pt', weights_only=True)\n",
        )
        .unwrap();

        fs::write(
            temp_dir.join("train.ipynb"),
            r#"{"cells":[{"cell_type":"code","source":["import pickle\n","pickle.loads(raw_data)\n"]}]}"#,
        )
        .unwrap();

        let findings = SastScanner::scan_workspace(&temp_dir);
        assert!(
            findings
                .iter()
                .any(|f| f.file_path == "load.py" && f.line == 2 && f.rule_id == "VEXA-SAST-003"),
            "Expected torch.load without weights_only=True to trigger VEXA-SAST-003"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.file_path == "load.py" && f.line == 3),
            "Expected torch.load with weights_only=True not to trigger"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.file_path == "train.ipynb" && f.rule_id == "VEXA-SAST-003"),
            "Expected .ipynb code cell pickle.loads to trigger VEXA-SAST-003"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_cross_os_test_mock_path_and_enrichment_and_extractall() {
        assert!(is_test_or_mock_path(r"backend\tests\secret_test.py"));
        assert!(is_test_or_mock_path("frontend/services/mockData.ts"));
        assert!(is_test_or_mock_path(
            "frontend/components/Documentation.tsx"
        ));
        assert!(is_test_or_mock_path(
            "frontend/components/AIRemediationMockup.tsx"
        ));
        assert!(!is_test_or_mock_path(
            "backend/app/services/orchestrator.py"
        ));

        // English prose containing "update " + "+" must not trigger SQL injection
        assert!(
            SastScanner::detect_sql_injection("py", "msg = \"Update config: \" + name").is_none()
        );
        // Real SQL query with interpolation must still trigger
        assert!(SastScanner::detect_sql_injection(
            "py",
            "cursor.execute(f\"SELECT id FROM users WHERE name = '{user}'\")"
        )
        .is_some());
        // Python f-string SQL must not match in TSX files
        assert!(SastScanner::detect_sql_injection(
            "tsx",
            "cursor.execute(f\"SELECT id FROM users WHERE name = '{user}'\")"
        )
        .is_none());

        let temp_dir = std::env::temp_dir().join("vexa_sast_enrichment_test");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(temp_dir.join("backend/app")).unwrap();
        fs::write(
            temp_dir.join("backend/app/storage.py"),
            "import zipfile\ndef extract(zf, dst):\n    zf.extractall(dst)\n",
        )
        .unwrap();

        let findings = SastScanner::scan_workspace(&temp_dir);
        let extract_finding = findings
            .iter()
            .find(|f| f.rule_id == "VEXA-SAST-011")
            .expect("Expected VEXA-SAST-011 for zipfile.extractall");
        assert_eq!(extract_finding.cwe.as_deref(), Some("CWE-409"));
        assert!(!extract_finding.is_test_or_mock);
        assert_eq!(extract_finding.confidence.as_deref(), Some("MEDIUM"));
        assert_eq!(extract_finding.reachability.as_deref(), Some("Unverified"));
        assert_eq!(
            extract_finding.exploitability.as_deref(),
            Some("Unverified")
        );
        assert!(extract_finding
            .assumptions
            .iter()
            .any(|a| a.contains("single-file static sink analysis")));
        assert!(extract_finding.impact.is_some());
        assert!(extract_finding
            .evidence
            .as_ref()
            .is_some_and(|e| e.source.starts_with("Unverified (")));

        // Verify PowerShell & Shell deployment scripts catch hardcoded credentials without leaking literals
        fs::write(
            temp_dir.join("create-test-user.ps1"),
            "$Password = \"TestPass123!\"\r\n$Safe = $env:USER_PASSWORD\r\n",
        )
        .unwrap();
        fs::write(
            temp_dir.join("deploy.ps1"),
            "$SECRET_KEY = \"predictable-signing-key\"\r\n$JWT_SECRET = \"YOUR_SECRET\"\r\n",
        )
        .unwrap();
        fs::write(
            temp_dir.join("deploy.sh"),
            "export JWT_SECRET=\"fixed-shell-key\"\nPASSWORD=\"${ADMIN_PASSWORD}\"\n",
        )
        .unwrap();
        let script_findings = SastScanner::scan_workspace(&temp_dir);
        let rules: Vec<(&str, &str)> = script_findings
            .iter()
            .map(|f| (f.file_path.as_str(), f.rule_id.as_str()))
            .collect();
        assert!(
            rules.contains(&("create-test-user.ps1", "VEXA-SAST-013")),
            "rules={rules:?}"
        );
        assert!(
            rules.contains(&("deploy.ps1", "VEXA-SAST-012")),
            "rules={rules:?}"
        );
        assert!(
            rules.contains(&("deploy.sh", "VEXA-SAST-012")),
            "rules={rules:?}"
        );
        // Must never leak raw password literal in matched_sink
        assert!(script_findings.iter().all(|f| !f
            .matched_sink
            .as_deref()
            .unwrap_or("")
            .contains("TestPass123")));

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
