#![forbid(unsafe_code)]

//! Pure-Rust Go Source Import & Call-Site Reachability Analyzer.
//!
//! Parses Go `.go` source files (stripping `//` line comments, `/* ... */` block comments,
//! and string literals outside import blocks) to extract:
//! - Single and grouped `import (...)` declarations with explicit aliases, dot imports, and blank imports
//! - Qualified symbol calls (`pkg.Symbol(`) matched back to imported module paths
//! - Dynamic/reflection usage signals (`reflect.`, `plugin.Open`) so reachability stays conservative

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoImport {
    pub module_path: String,
    pub local_alias: String,
    pub is_dot_import: bool,
    pub is_blank_import: bool,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoCallSite {
    pub module_path: String,
    pub symbol: String,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GoFileFacts {
    pub imports: Vec<GoImport>,
    pub call_sites: Vec<GoCallSite>,
    pub has_dynamic_reflection: bool,
}

/// Analyzes a Go source file for module imports and qualified symbol call sites.
pub fn analyze_go_source(source: &str) -> GoFileFacts {
    let mut facts = GoFileFacts::default();
    let cleaned_lines = strip_go_comments_preserve_lines(source);

    let mut in_import_block = false;
    let mut alias_to_module: HashMap<String, String> = HashMap::new();
    let mut dot_modules: Vec<String> = Vec::new();

    // Pass 1: Extract imports
    for (idx, raw_line) in cleaned_lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if in_import_block {
            if trimmed.starts_with(')') {
                in_import_block = false;
                continue;
            }
            if let Some(imp) = parse_go_import_spec(trimmed, line_no) {
                if imp.is_dot_import {
                    dot_modules.push(imp.module_path.clone());
                } else if !imp.is_blank_import {
                    alias_to_module.insert(imp.local_alias.clone(), imp.module_path.clone());
                }
                facts.imports.push(imp);
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("import") {
            let after = rest.trim();
            if after.starts_with('(') {
                in_import_block = true;
                // Handle single-line `import ( "fmt" )`
                if let Some(inner) = after.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
                    in_import_block = false;
                    if let Some(imp) = parse_go_import_spec(inner.trim(), line_no) {
                        if !imp.is_blank_import {
                            alias_to_module
                                .insert(imp.local_alias.clone(), imp.module_path.clone());
                        }
                        facts.imports.push(imp);
                    }
                }
            } else if let Some(imp) = parse_go_import_spec(after, line_no) {
                if imp.is_dot_import {
                    dot_modules.push(imp.module_path.clone());
                } else if !imp.is_blank_import {
                    alias_to_module.insert(imp.local_alias.clone(), imp.module_path.clone());
                }
                facts.imports.push(imp);
            }
        }
    }

    // Pass 2: Extract `alias.Symbol(` call sites and dynamic reflection/plugin signals
    let mut seen_sites: HashSet<(String, String, usize)> = HashSet::new();
    for (idx, raw_line) in cleaned_lines.iter().enumerate() {
        let line_no = idx + 1;
        let code = strip_go_string_literals(raw_line);
        if code.contains("reflect.") || code.contains("plugin.Open") {
            facts.has_dynamic_reflection = true;
        }

        for (alias, module_path) in &alias_to_module {
            let needle = format!("{alias}.");
            let mut search_from = 0usize;
            while let Some(rel) = code[search_from..].find(&needle) {
                let start = search_from + rel;
                let prev_ok = start == 0
                    || !code.as_bytes()[start - 1].is_ascii_alphanumeric()
                        && code.as_bytes()[start - 1] != b'_';
                let sym_start = start + needle.len();
                if prev_ok && sym_start < code.len() {
                    let sym: String = code[sym_start..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    let after_sym = code[sym_start + sym.len()..].trim_start();
                    if !sym.is_empty()
                        && (after_sym.starts_with('(') || after_sym.starts_with('['))
                        && seen_sites.insert((module_path.clone(), sym.clone(), line_no))
                    {
                        facts.call_sites.push(GoCallSite {
                            module_path: module_path.clone(),
                            symbol: sym,
                            line: line_no,
                        });
                    }
                }
                search_from = sym_start;
            }
        }
    }

    facts
}

fn parse_go_import_spec(spec: &str, line: usize) -> Option<GoImport> {
    let first_quote = spec.find('"')?;
    let rest = &spec[first_quote + 1..];
    let second_quote = rest.find('"')?;
    let module_path = rest[..second_quote].trim().to_string();
    if module_path.is_empty() {
        return None;
    }

    let prefix = spec[..first_quote].trim();
    let is_dot_import = prefix == ".";
    let is_blank_import = prefix == "_";
    let local_alias = if !prefix.is_empty() && !is_dot_import && !is_blank_import {
        prefix.to_string()
    } else {
        // Default Go package name is the last path segment (stripping major version suffix like /v2)
        let mut segments = module_path.rsplit('/');
        let last = segments.next().unwrap_or(&module_path);
        if last.starts_with('v') && last[1..].bytes().all(|b| b.is_ascii_digit()) {
            segments.next().unwrap_or(last).to_string()
        } else {
            last.to_string()
        }
    };

    Some(GoImport {
        module_path,
        local_alias,
        is_dot_import,
        is_blank_import,
        line,
    })
}

fn strip_go_comments_preserve_lines(source: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut in_block = false;
    for raw in source.lines() {
        let bytes = raw.as_bytes();
        let mut out = String::with_capacity(raw.len());
        let mut i = 0usize;
        let mut in_str = false;
        let mut in_raw_str = false;

        while i < bytes.len() {
            if in_block {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    in_block = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if !in_str && !in_raw_str {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    break;
                }
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    in_block = true;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_str = true;
                } else if bytes[i] == b'`' {
                    in_raw_str = true;
                }
            } else if in_str {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i] as char);
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_str = false;
                }
            } else if in_raw_str && bytes[i] == b'`' {
                in_raw_str = false;
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        lines.push(out);
    }
    lines
}

fn strip_go_string_literals(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut in_raw = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_raw {
            if bytes[i] == b'`' {
                in_raw = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'`' {
            in_raw = true;
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_go_imports_aliases_and_call_sites_ignoring_comments() {
        let src = r#"
package main

import (
    "net/http"
    yaml "gopkg.in/yaml.v3"
    jwt "github.com/golang-jwt/jwt/v5"
    _ "github.com/lib/pq"
)

func main() {
    // yaml.Unmarshal should be ignored in comments
    /* http.ListenAndServe(":8080", nil) */
    _ = "jwt.ParseWithClaims in string literal"
    var out any
    _ = yaml.Unmarshal([]byte("a: 1"), &out)
    _ = jwt.Parse("tok", nil)
    _ = http.ListenAndServe(":8080", nil)
}
"#;
        let facts = analyze_go_source(src);
        assert_eq!(facts.imports.len(), 4);
        assert!(facts
            .call_sites
            .iter()
            .any(|c| c.module_path == "gopkg.in/yaml.v3" && c.symbol == "Unmarshal"));
        assert!(facts
            .call_sites
            .iter()
            .any(|c| c.module_path == "github.com/golang-jwt/jwt/v5" && c.symbol == "Parse"));
        assert!(facts
            .call_sites
            .iter()
            .any(|c| c.module_path == "net/http" && c.symbol == "ListenAndServe"));
        assert!(!facts
            .call_sites
            .iter()
            .any(|c| c.symbol == "ParseWithClaims"));
        assert!(!facts.has_dynamic_reflection);
    }
}
