#![forbid(unsafe_code)]

//! Streaming, zero-retention per-file source analyzer and mergeable fact index.
//!
//! Designed so both local disk walkers (`vexa-sca` CLI) and bounded-concurrency
//! GitHub App blob fetchers (`vexa-cloud-api`) extract stripped metadata facts
//! in a single pass and immediately drop raw source bytes.

use crate::budget::{normalize_rel_path, ScanBudget};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use vexa_secrets::{detector_metadata, SecretScanEngine};

/// Stripped, zero-code-retention metadata finding emitted during streaming analysis.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StreamedSecretFinding {
    pub detector: String,
    pub cwe: String,
    pub title: String,
    pub severity: String,
    pub file_path: String,
    pub line: usize,
    pub masked_snippet: String,
    pub remediation: String,
}

/// Stripped per-file analysis facts returned by `analyze_source_file`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileAnalysisFacts {
    pub rel_path: String,
    pub skipped_budget: bool,
    pub imported_packages: BTreeMap<String, usize>,
    pub called_symbols: BTreeSet<(String, String)>,
    pub has_unresolved_dynamic: bool,
    pub parse_failed: bool,
    pub secret_findings: Vec<StreamedSecretFinding>,
}

/// Order-deterministic, mergeable workspace fact accumulator (monoid).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceFacts {
    pub files_analysed: usize,
    pub files_skipped: usize,
    pub imported_packages: BTreeMap<String, Vec<(String, usize)>>,
    pub called_symbols: BTreeMap<(String, String), BTreeSet<String>>,
    pub has_unresolved_dynamic: bool,
    pub parse_failures: BTreeSet<String>,
    pub secret_findings: Vec<StreamedSecretFinding>,
}

impl WorkspaceFacts {
    /// Merges a single file's facts into the workspace index deterministically.
    pub fn merge(&mut self, file: FileAnalysisFacts) {
        if file.skipped_budget {
            self.files_skipped += 1;
            return;
        }
        self.files_analysed += 1;
        if file.has_unresolved_dynamic {
            self.has_unresolved_dynamic = true;
        }
        if file.parse_failed {
            self.parse_failures.insert(file.rel_path.clone());
        }
        for (pkg, line) in file.imported_packages {
            let entry = self.imported_packages.entry(pkg).or_default();
            entry.push((file.rel_path.clone(), line));
            entry.sort();
            entry.dedup();
        }
        for (pkg, sym) in file.called_symbols {
            self.called_symbols
                .entry((pkg, sym))
                .or_default()
                .insert(file.rel_path.clone());
        }
        self.secret_findings.extend(file.secret_findings);
        self.secret_findings.sort();
        self.secret_findings.dedup();
    }
}

fn shared_secret_engine() -> &'static SecretScanEngine {
    static ENGINE: OnceLock<SecretScanEngine> = OnceLock::new();
    ENGINE.get_or_init(SecretScanEngine::new)
}

fn line_number_at_byte(text: &str, byte_offset: usize) -> usize {
    let idx = byte_offset.min(text.len());
    text.as_bytes()[..idx]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

/// Analyzes a single source file buffer in-memory and returns stripped metadata facts.
/// Callers can drop `content` immediately upon return to maintain zero-code-retention.
pub fn analyze_source_file(
    rel_path: &str,
    content: &str,
    budget: &ScanBudget,
) -> FileAnalysisFacts {
    let norm_path = normalize_rel_path(rel_path);
    if content.len() > budget.max_source_file_bytes {
        return FileAnalysisFacts {
            rel_path: norm_path,
            skipped_budget: true,
            ..Default::default()
        };
    }

    let ext = norm_path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut facts = FileAnalysisFacts {
        rel_path: norm_path.clone(),
        ..Default::default()
    };

    // 1. Single-pass language AST extraction via `vexa-ast`
    match ext.as_str() {
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => {
            let js = vexa_ast::js_ast::analyze_js_ts_single_pass(content, &ext);
            facts.parse_failed = js.parse_failed;
            facts.has_unresolved_dynamic = js.has_unresolved_dynamic;
            for (pkg, line) in js.imported_packages {
                facts.imported_packages.insert(pkg, line);
            }
            for (pkg, sym) in js.called_symbols.into_keys() {
                facts.called_symbols.insert((pkg, sym));
            }
        }
        "py" | "pyw" => {
            let py = vexa_ast::py_ast::analyze_python_single_pass(content);
            facts.parse_failed = py.parse_failed;
            facts.has_unresolved_dynamic = py.has_unresolved_dynamic;
            for (pkg, line) in py.imported_packages {
                facts.imported_packages.insert(pkg, line);
            }
            for cs in py.call_sites {
                facts.called_symbols.insert((cs.package, cs.symbol));
            }
        }
        "go" => {
            let go = vexa_ast::go_ast::analyze_go_source(content);
            facts.has_unresolved_dynamic = go.has_dynamic_reflection;
            for imp in go.imports {
                facts
                    .imported_packages
                    .entry(imp.module_path)
                    .or_insert(imp.line);
            }
            for cs in go.call_sites {
                facts.called_symbols.insert((cs.module_path, cs.symbol));
            }
        }
        _ => {}
    }

    // 2. Unified secret scanning with AST comment/docstring suppression via `vexa-secrets`
    let raw_secrets = shared_secret_engine().scan_with_context(content, Some(&ext));
    for finding in raw_secrets {
        if matches!(finding.detector, "SEC-AWS-001" | "SEC-AWS-003") {
            if let Some(slice) = content.get(finding.start..finding.end) {
                if slice.contains("EXAMPLE") {
                    continue;
                }
            }
        }
        let meta = detector_metadata(finding.detector);
        facts.secret_findings.push(StreamedSecretFinding {
            detector: finding.detector.to_string(),
            cwe: meta.cwe.to_string(),
            title: meta.title.to_string(),
            severity: meta.severity.to_string(),
            file_path: norm_path.clone(),
            line: line_number_at_byte(content, finding.start),
            masked_snippet: finding.snippet,
            remediation: meta.remediation.to_string(),
        });
    }

    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_parity_between_lf_crlf_and_merge_order() {
        let budget = ScanBudget::default();
        let tok = concat!("vexa_pat_", "1234567890abcdefGHIJKL");
        let js_lf =
            format!("import _ from 'lodash';\n// {tok}\nconst k = \"{tok}\";\n_.template(x);\n");
        let js_crlf = js_lf.replace('\n', "\r\n");
        let py_lf = "import yaml\nyaml.safe_load(data)\n";
        let py_crlf = py_lf.replace('\n', "\r\n");

        // Order A (Unix LF + POSIX paths)
        let mut ws_a = WorkspaceFacts::default();
        ws_a.merge(analyze_source_file("src/app.ts", &js_lf, &budget));
        ws_a.merge(analyze_source_file("api/load.py", py_lf, &budget));

        // Order B (Reversed order + Windows CRLF + backslash paths)
        let mut ws_b = WorkspaceFacts::default();
        ws_b.merge(analyze_source_file(r".\api\load.py", &py_crlf, &budget));
        ws_b.merge(analyze_source_file(r"src\app.ts", &js_crlf, &budget));

        assert_eq!(
            ws_a, ws_b,
            "Streaming analysis must be 100% deterministic across OS paths, line endings, and merge order"
        );
        assert!(ws_a.imported_packages.contains_key("lodash"));
        assert!(ws_a.imported_packages.contains_key("yaml"));
        assert_eq!(
            ws_a.secret_findings.len(),
            1,
            "commented token suppressed, live token detected on line 3"
        );
        assert_eq!(ws_a.secret_findings[0].line, 3);
        assert_eq!(ws_a.secret_findings[0].detector, "SEC-VXA-001");
    }

    #[test]
    fn enforces_scan_budget_max_file_size() {
        let budget = ScanBudget {
            max_source_file_bytes: 32,
            ..Default::default()
        };
        let oversized = "const a = 1;\n".repeat(10);
        let f = analyze_source_file("src/big.js", &oversized, &budget);
        assert!(f.skipped_budget);
    }
}
