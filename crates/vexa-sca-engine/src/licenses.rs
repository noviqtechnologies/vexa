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

    // Known popular npm packages & scopes
    if eco == "npm" || eco == "pnpm" || eco == "yarn" || eco == "bun" {
        if lower.starts_with("@babel/")
            || lower.starts_with("@types/")
            || lower.starts_with("@vitejs/")
            || lower.starts_with("@testing-library/")
            || lower.starts_with("@radix-ui/")
            || lower.starts_with("@tanstack/")
            || lower.starts_with("@reduxjs/")
            || lower.starts_with("@emotion/")
            || lower.starts_with("eslint-")
            || lower.starts_with("vite-")
            || lower.starts_with("react-")
            || lower.starts_with("webpack-")
            || lower.starts_with("postcss-")
            || lower.starts_with("rollup-")
        {
            return "MIT".to_string();
        }
        if lower.starts_with("@typescript-eslint/") || lower.starts_with("d3-") {
            return "BSD-2-Clause".to_string();
        }
        if lower.starts_with("@aws-sdk/")
            || lower.starts_with("@Playwright/")
            || lower.starts_with("firebase")
        {
            return "Apache-2.0".to_string();
        }
        match lower.as_str() {
            "react" | "react-dom" | "next" | "vue" | "express" | "lodash" | "axios" | "chalk"
            | "commander" | "debug" | "dotenv" | "fastify" | "mocha" | "jest" | "vite"
            | "esbuild" | "tailwindcss" | "postcss" | "eslint" | "prettier" | "webpack"
            | "rollup" | "glob" | "uuid" | "semver" | "tslib" | "core-js" | "socket.io"
            | "zustand" | "lucide-react" | "minimatch" | "rimraf" | "mkdirp" | "ws" | "yargs"
            | "Cross-spawn" | "chokidar" | "picocolors" | "clsx" | "classnames" | "dayjs"
            | "moment" | "nanoid" | "zod" => {
                return "MIT".to_string();
            }
            "typescript" | "rxjs" | "aws-sdk" | "@aws-sdk/client-s3" | "echarts" => {
                return "Apache-2.0".to_string();
            }
            "isc" | "once" | "wrappy" | "inflight" | "inherits" | " graceful-fs" | "minimist" => {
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

pub fn classify_license(raw: &str) -> (&'static str, &'static str, bool, &'static str) {
    let clean = raw.trim().to_lowercase();
    if clean.is_empty() || clean == "unknown" || clean == "none" || clean == "null" {
        return ("UNKNOWN", "UNKNOWN", false, "Unspecified license: requires developer audit to verify intellectual property usage rights.");
    }
    if clean.contains("lgpl-3") || clean.contains("lgplv3") {
        return ("WEAK_COPYLEFT", "MEDIUM", true, "LGPL-3.0 (Weak Copyleft): Dynamic linking required. Any source modifications to this library must be published under LGPL.");
    }
    if clean.contains("lgpl")
        || clean.contains("mpl")
        || clean.contains("epl")
        || clean.contains("cddl")
    {
        return ("WEAK_COPYLEFT", "MEDIUM", true, "Weak Copyleft: Dynamic linking permitted. Any direct modifications to this library must be shared under copyleft terms.");
    }
    if clean.contains("agpl") {
        return ("STRONG_COPYLEFT", "HIGH", true, "AGPL-3.0 (Network Copyleft): Extreme risk for SaaS applications. Network interaction triggers requirement to open-source your entire proprietary backend.");
    }
    if clean.contains("gpl")
        || clean.contains("sspl")
        || clean.contains("eupl")
        || clean.contains("cc-by-sa")
        || clean.contains("osl")
    {
        return ("STRONG_COPYLEFT", "HIGH", true, "GPL-3.0 (Strong Copyleft): High risk for proprietary software. Distribution requires full source code disclosure under GPL.");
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
