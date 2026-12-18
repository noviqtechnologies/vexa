#![forbid(unsafe_code)]

//! Unified SPDX license classification and known-package license resolution.

pub fn resolve_python_license(
    name: &str,
    inline_comment: Option<&str>,
    section_comment: Option<&str>,
) -> String {
    if let Some(comment) = inline_comment {
        let upper = comment.to_uppercase();
        if upper.contains("AGPL") {
            return "AGPL-3.0".to_string();
        }
        if upper.contains("LGPL-3") || upper.contains("LGPL-2") || upper.contains("LGPL") {
            return "LGPL-3.0".to_string();
        }
        if upper.contains("GPL-3") || upper.contains("GPLV3") || upper.contains("GPL") {
            return "GPL-3.0".to_string();
        }
        if upper.contains("MIT") {
            return "MIT".to_string();
        }
        if upper.contains("APACHE") {
            return "Apache-2.0".to_string();
        }
        if upper.contains("BSD") {
            return "BSD-3-Clause".to_string();
        }
        if upper.contains("PUBLIC DOMAIN") {
            return "Public Domain".to_string();
        }
    }
    if let Some(sec) = section_comment {
        return sec.to_string();
    }
    let lower = name.to_lowercase();
    match lower.as_str() {
        "pygobject" => "GPL-3.0".to_string(),
        "pycrypto" => "Public Domain".to_string(),
        "pyqt5" | "pyqt6" | "pyqt4" => "GPL-3.0".to_string(),
        "psycopg2" | "psycopg2-binary" => "LGPL-3.0".to_string(),
        "ansible" | "ansible-core" => "GPL-3.0".to_string(),
        "scapy" => "GPL-2.0".to_string(),
        "readline" => "GPL-3.0".to_string(),
        "requests" => "Apache-2.0".to_string(),
        "urllib3" => "MIT".to_string(),
        "flask" => "BSD-3-Clause".to_string(),
        "jinja2" => "BSD-3-Clause".to_string(),
        "django" => "BSD-3-Clause".to_string(),
        "numpy" => "BSD-3-Clause".to_string(),
        "pandas" => "BSD-3-Clause".to_string(),
        "scipy" => "BSD-3-Clause".to_string(),
        "celery" => "BSD-3-Clause".to_string(),
        "redis" => "MIT".to_string(),
        "fastapi" => "MIT".to_string(),
        "pydantic" => "MIT".to_string(),
        "pytest" => "MIT".to_string(),
        "cryptography" => "Apache-2.0".to_string(),
        "paramiko" => "LGPL-2.1".to_string(),
        _ => "UNKNOWN".to_string(),
    }
}

pub fn resolve_known_license(name: &str, ecosystem: &str) -> String {
    let lower = name.trim().to_lowercase();
    let eco = ecosystem.trim().to_lowercase();

    // Python-specific resolver
    if eco == "pypi" || eco == "pip" || eco == "python" {
        let lic = resolve_python_license(name, None, None);
        if lic != "UNKNOWN" {
            return lic;
        }
    }

    // High profile copyleft indicators across any ecosystem
    if lower == "pygobject"
        || lower.starts_with("pyqt")
        || lower == "ansible"
        || lower == "scapy"
        || lower == "readline"
    {
        return "GPL-3.0".to_string();
    }
    if lower == "psycopg2" || lower == "psycopg2-binary" || lower == "paramiko" {
        return "LGPL-3.0".to_string();
    }
    if lower.contains("agpl") {
        return "AGPL-3.0".to_string();
    }
    if lower.contains("gplv3") || lower.contains("gpl-3") {
        return "GPL-3.0".to_string();
    }
    if lower.contains("lgpl") {
        return "LGPL-3.0".to_string();
    }

    // Known popular crates
    if eco == "cargo" || eco == "crates.io" || eco == "rust" {
        match lower.as_str() {
            "serde" | "serde_json" | "serde_derive" | "tokio" | "tokio-util" | "axum"
            | "actix-web" | "reqwest" | "syn" | "quote" | "proc-macro2" | "anyhow"
            | "thiserror" | "clap" | "rand" | "regex" | "tracing" | "tracing-subscriber"
            | "log" | "chrono" | "sha2" | "uuid" | "hyper" | "tower" => {
                return "MIT OR Apache-2.0".to_string();
            }
            "ring" => return "ISC".to_string(),
            _ => {}
        }
    }

    // Known Go packages & standard pseudo-modules
    if eco == "go"
        || eco == "golang"
        || lower.starts_with("golang.org/")
        || lower.starts_with("google.golang.org/")
    {
        if lower.starts_with("golang.org/x/") || lower.starts_with("google.golang.org/protobuf") {
            return "BSD-3-Clause".to_string();
        }
        if lower.starts_with("google.golang.org/")
            || lower.starts_with("cloud.google.com/")
            || lower.starts_with("k8s.io/")
            || lower.starts_with("sigs.k8s.io/")
            || lower.starts_with("go.opentelemetry.io/")
            || lower.starts_with("github.com/prometheus/")
            || lower.starts_with("github.com/coredns/")
        {
            return "Apache-2.0".to_string();
        }
        if lower.starts_with("go.uber.org/")
            || lower.starts_with("github.com/stretchr/")
            || lower.starts_with("github.com/gin-gonic/")
            || lower.starts_with("github.com/gofiber/")
            || lower.starts_with("github.com/sirupsen/")
            || lower.starts_with("github.com/spf13/")
            || lower.starts_with("github.com/quic-go/")
            || lower.starts_with("github.com/adguardteam/")
        {
            return "MIT".to_string();
        }
        if lower.starts_with("github.com/miekg/dns")
            || lower.starts_with("github.com/gorilla/")
            || lower.starts_with("github.com/klauspost/")
        {
            return "BSD-3-Clause".to_string();
        }
    }

    // Known official scopes & exact popular npm packages (never guess MIT from generic prefixes like react-*/webpack-*)
    if eco == "npm" || eco == "pnpm" || eco == "yarn" || eco == "bun" {
        if lower.starts_with("@babel/")
            || lower.starts_with("@types/")
            || lower.starts_with("@vitejs/")
            || lower.starts_with("@testing-library/")
            || lower.starts_with("@radix-ui/")
            || lower.starts_with("@tanstack/")
            || lower.starts_with("@reduxjs/")
            || lower.starts_with("@emotion/")
        {
            return "MIT".to_string();
        }
        if lower.starts_with("@typescript-eslint/") || lower.starts_with("d3-") {
            return "BSD-2-Clause".to_string();
        }
        if lower.starts_with("@aws-sdk/") || lower.starts_with("@playwright/") {
            return "Apache-2.0".to_string();
        }
        match lower.as_str() {
            "react" | "react-dom" | "next" | "vue" | "express" | "lodash" | "axios" | "chalk"
            | "commander" | "debug" | "dotenv" | "fastify" | "mocha" | "jest" | "vite"
            | "esbuild" | "tailwindcss" | "postcss" | "eslint" | "prettier" | "webpack"
            | "rollup" | "glob" | "uuid" | "semver" | "tslib" | "core-js" | "socket.io"
            | "zustand" | "lucide-react" | "minimatch" | "rimraf" | "mkdirp" | "ws" | "yargs"
            | "cross-spawn" | "chokidar" | "picocolors" | "clsx" | "classnames" | "dayjs"
            | "moment" | "nanoid" | "zod" | "minimist" => {
                return "MIT".to_string();
            }
            "typescript" | "rxjs" | "aws-sdk" | "@aws-sdk/client-s3" | "echarts" => {
                return "Apache-2.0".to_string();
            }
            "isc" | "once" | "wrappy" | "inflight" | "inherits" | "graceful-fs" => {
                return "ISC".to_string();
            }
            _ => {}
        }
    }

    // Known Python packages
    match lower.as_str() {
        "requests" | "cryptography" | "boto3" | "botocore" => "Apache-2.0".to_string(),
        "urllib3" | "redis" | "fastapi" | "pydantic" | "pytest" => "MIT".to_string(),
        "flask" | "jinja2" | "django" | "numpy" | "pandas" | "scipy" | "celery" | "click" => {
            "BSD-3-Clause".to_string()
        }
        "pycrypto" => "Public Domain".to_string(),
        _ => "UNKNOWN".to_string(),
    }
}

fn license_risk_rank(category: &str) -> u8 {
    match category {
        "PERMISSIVE" => 0,
        "UNKNOWN" => 1,
        "WEAK_COPYLEFT" => 2,
        "STRONG_COPYLEFT" => 3,
        _ => 1,
    }
}

fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    loop {
        if !(cur.starts_with('(') && cur.ends_with(')')) {
            return cur;
        }
        let mut depth = 0usize;
        let mut wraps_all = true;
        for (i, ch) in cur.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i + ch.len_utf8() < cur.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            cur = cur[1..cur.len() - 1].trim();
        } else {
            return cur;
        }
    }
}

/// Splits an SPDX expression at top-level occurrences of `op` (e.g. `"or"` or `"and"`),
/// respecting parentheses and word boundaries.
fn split_top_level_spdx_op<'a>(expr: &'a str, op: &str) -> Vec<&'a str> {
    let bytes = expr.as_bytes();
    let op_bytes = op.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && i + op_bytes.len() <= bytes.len() => {
                let slice = &expr[i..i + op_bytes.len()];
                let prev_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
                let next_ws = i + op_bytes.len() < bytes.len()
                    && bytes[i + op_bytes.len()].is_ascii_whitespace();
                if prev_ws && next_ws && slice.eq_ignore_ascii_case(op) {
                    parts.push(expr[start..i].trim());
                    i += op_bytes.len();
                    start = i;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !parts.is_empty() {
        parts.push(expr[start..].trim());
    }
    parts
}

fn classify_atomic_license(raw: &str) -> (&'static str, &'static str, bool, &'static str) {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.is_empty() || clean == "unknown" || clean == "none" || clean == "null" {
        return (
            "UNKNOWN",
            "UNKNOWN",
            false,
            "Unspecified license: requires developer audit to verify intellectual property usage rights.",
        );
    }
    if clean.contains("agpl") {
        return (
            "STRONG_COPYLEFT",
            "HIGH",
            true,
            "AGPL-3.0 (Network Copyleft): Extreme risk for SaaS applications. Network interaction triggers requirement to open-source your entire proprietary backend.",
        );
    }
    if clean.contains("lgpl-3") || clean.contains("lgplv3") {
        return (
            "WEAK_COPYLEFT",
            "MEDIUM",
            true,
            "LGPL-3.0 (Weak Copyleft): Dynamic linking required. Any source modifications to this library must be published under LGPL.",
        );
    }
    if clean.contains("lgpl")
        || clean.contains("mpl")
        || clean.contains("epl")
        || clean.contains("cddl")
    {
        return (
            "WEAK_COPYLEFT",
            "MEDIUM",
            true,
            "Weak Copyleft: Dynamic linking permitted. Any direct modifications to this library must be shared under copyleft terms.",
        );
    }
    if clean.contains("gpl")
        || clean.contains("sspl")
        || clean.contains("eupl")
        || clean.contains("cc-by-sa")
        || clean.contains("osl")
    {
        return (
            "STRONG_COPYLEFT",
            "HIGH",
            true,
            "GPL-3.0 (Strong Copyleft): High risk for proprietary software. Distribution requires full source code disclosure under GPL.",
        );
    }
    if clean.contains("mit")
        || clean.contains("apache")
        || clean.contains("bsd")
        || clean.contains("isc")
        || clean.contains("unlicense")
        || clean.contains("public domain")
        || clean.contains("0bsd")
        || clean.contains("python")
        || clean.contains("psf")
        || clean.contains("zlib")
        || clean.contains("cc0")
        || clean.contains("cc-by-3")
        || clean.contains("cc-by-4")
        || clean.contains("blueoak")
        || clean.contains("wtfpl")
        || clean.contains("postgresql")
        || clean.contains("artistic")
    {
        return (
            "PERMISSIVE",
            "LOW",
            false,
            "Permissive License: Commercially friendly. Standard copyright attribution required.",
        );
    }
    (
        "UNKNOWN",
        "UNKNOWN",
        false,
        "Custom or unclassified license: review required.",
    )
}

/// Evaluates an SPDX license expression with proper `OR` / `AND` precedence and parentheses.
/// - `OR` (dual-licensed, e.g. `(MPL-2.0 OR Apache-2.0)`): licensee may choose the least restrictive option.
/// - `AND` (conjunctive, e.g. `MIT AND MPL-2.0`): licensee must satisfy all terms (most restrictive wins).
pub fn classify_license(raw: &str) -> (&'static str, &'static str, bool, &'static str) {
    let trimmed = strip_outer_parens(raw);
    if trimmed.is_empty() {
        return classify_atomic_license("");
    }

    // `OR` has lower precedence than `AND`: split on top-level `OR` first and pick least restrictive.
    let or_branches = split_top_level_spdx_op(trimmed, "or");
    if or_branches.len() > 1 {
        return or_branches
            .into_iter()
            .map(classify_license)
            .min_by_key(|(cat, _, _, _)| license_risk_rank(cat))
            .unwrap_or_else(|| classify_atomic_license(""));
    }

    // `AND` has higher precedence: split on top-level `AND` and pick most restrictive.
    let and_branches = split_top_level_spdx_op(trimmed, "and");
    if and_branches.len() > 1 {
        return and_branches
            .into_iter()
            .map(classify_license)
            .max_by_key(|(cat, _, _, _)| license_risk_rank(cat))
            .unwrap_or_else(|| classify_atomic_license(""));
    }

    classify_atomic_license(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spdx_or_dual_license_picks_least_restrictive_permissive_option() {
        let (cat, risk, is_copyleft, _) = classify_license("(MPL-2.0 OR Apache-2.0)");
        assert_eq!(cat, "PERMISSIVE");
        assert_eq!(risk, "LOW");
        assert!(!is_copyleft);

        let (cat2, _, is_copyleft2, _) = classify_license("(GPL-3.0-only OR MIT)");
        assert_eq!(cat2, "PERMISSIVE");
        assert!(!is_copyleft2);

        let (cat3, _, is_copyleft3, _) = classify_license("MIT AND (MPL-2.0 OR Apache-2.0)");
        assert_eq!(cat3, "PERMISSIVE");
        assert!(!is_copyleft3);
    }

    #[test]
    fn spdx_and_conjunctive_license_picks_most_restrictive_term() {
        let (cat, risk, is_copyleft, _) = classify_license("MIT AND MPL-2.0");
        assert_eq!(cat, "WEAK_COPYLEFT");
        assert_eq!(risk, "MEDIUM");
        assert!(is_copyleft);

        let (cat2, risk2, is_copyleft2, _) = classify_license("(GPL-3.0-only AND LGPL-3.0-only)");
        assert_eq!(cat2, "STRONG_COPYLEFT");
        assert_eq!(risk2, "HIGH");
        assert!(is_copyleft2);
    }

    #[test]
    fn unknown_and_custom_licenses_stay_unknown() {
        assert_eq!(classify_license("UNKNOWN").0, "UNKNOWN");
        assert_eq!(classify_license("").0, "UNKNOWN");
        assert_eq!(
            resolve_known_license("react-proprietary-widget", "npm"),
            "UNKNOWN"
        );
    }
}
