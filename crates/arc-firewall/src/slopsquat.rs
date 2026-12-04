use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRegistryMetadata {
    pub name: String,
    pub ecosystem: String,
    pub age_days: u32,
    pub monthly_downloads: u64,
    pub has_verified_repository_link: bool,
    pub repository_stars: u32,
    pub repository_commits: u32,
    pub has_slsa_provenance: bool,
    pub has_dangerous_lifecycle_scripts: bool,
    pub recent_registry_404: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malicious_advisory_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SlopsquatVerdict {
    Permitted {
        reason: &'static str,
    },
    Review {
        gate: &'static str,
        reason: String,
        containment_recommendation: String,
    },
    Blocked {
        gate: &'static str,
        reason: String,
    },
}

impl SlopsquatVerdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, SlopsquatVerdict::Blocked { .. })
    }

    pub fn requires_review(&self) -> bool {
        matches!(self, SlopsquatVerdict::Review { .. })
    }

    pub fn is_permitted(&self) -> bool {
        matches!(self, SlopsquatVerdict::Permitted { .. })
    }

    /// Provides actionable remediation guidance based on the evaluation verdict and package ecosystem.
    pub fn suggested_action(&self, ecosystem: &str) -> Option<String> {
        match self {
            SlopsquatVerdict::Permitted { .. } => None,
            SlopsquatVerdict::Review { containment_recommendation, .. } => {
                Some(containment_recommendation.clone())
            }
            SlopsquatVerdict::Blocked { gate, reason } => match *gate {
                "CompoundMalwareGate" => Some(
                    "DO NOT INSTALL: Package matches an active OpenSSF Malicious Package (MAL-*) advisory. Remove it immediately and audit recent installs."
                        .to_string(),
                ),
                "CompoundTyposquatGate" => {
                    if let Some(target) = reason.split("of '").nth(1).and_then(|s| s.split('\'').next()) {
                        let install_cmd = match ecosystem.to_lowercase().as_str() {
                            "pypi" | "pip" => format!("pip install {target}"),
                            "cargo" | "rust" => format!("cargo add {target}"),
                            "go" => format!("go get {target}"),
                            _ => format!("npm install {target}"),
                        };
                        Some(format!("Did you mean: '{target}'? Run: {install_cmd}"))
                    } else {
                        Some("Verify spelling against official registry package listings.".to_string())
                    }
                }
                "CompoundLifecycleGate" => {
                    let eco = ecosystem.to_ascii_lowercase();
                    let advice = match eco.as_str() {
                        "npm" | "node" | "pnpm" | "yarn" | "bun" => {
                            "Inspect package lifecycle scripts (preinstall/install/postinstall). Run with --ignore-scripts if verified safe."
                        }
                        "pypi" | "pip" | "python" => {
                            "Inspect setup.py / pyproject.toml build hooks and prefer installing pre-built wheels (--only-binary=:all:)."
                        }
                        "cargo" | "crates.io" | "rust" => {
                            "Inspect build.rs and procedural macros in the crate source before adding to Cargo.toml."
                        }
                        "go" | "golang" => {
                            "Inspect package init() functions and go:generate directives before adding to go.mod."
                        }
                        _ => "Inspect package install/build hooks before allowing installation.",
                    };
                    Some(advice.to_string())
                }
                "CompoundPhantomGate" => Some(
                    "Verify dependency name; package matches hallucination/phantom watchlist with recent 404 records."
                        .to_string(),
                ),
                "CompoundProvenanceGate" => Some(
                    "Verify author source repository, commits, and SLSA provenance before allowing install."
                        .to_string(),
                ),
                _ => Some("Review package safety and registry provenance before proceeding.".to_string()),
            },
        }
    }
}

pub struct CompoundAntiSlopsquatEngine {
    popular_packages: Vec<String>,
    custom_popular_packages: Vec<String>,
}

const POPULAR_NPM: &[&str] = &[
    "react",
    "react-dom",
    "lodash",
    "express",
    "axios",
    "request",
    "next",
    "vue",
    "angular",
    "typescript",
    "chalk",
    "commander",
    "webpack",
    "babel",
    "eslint",
    "prettier",
    "jest",
    "mocha",
    "socket.io",
    "async",
    "zod",
    "vite",
    "vitest",
    "fastify",
    "koa",
    "hono",
    "prisma",
    "drizzle-orm",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "esbuild",
    "rollup",
    "turbo",
    "nx",
    "dotenv",
    "cors",
    "helmet",
    "jsonwebtoken",
    "bcrypt",
    "bcryptjs",
    "uuid",
    "nanoid",
    "dayjs",
    "moment",
    "date-fns",
    "luxon",
    "rxjs",
    "redux",
    "zustand",
    "svelte",
    "nuxt",
    "astro",
    "remix",
    "gatsby",
    "graphql",
    "apollo-server",
    "mongoose",
    "sequelize",
    "typeorm",
    "knex",
    "pg",
    "mysql2",
    "ioredis",
    "redis",
    "kafkajs",
    "bullmq",
    "winston",
    "pino",
    "debug",
    "yargs",
    "inquirer",
    "ora",
    "execa",
    "glob",
    "chokidar",
    "fs-extra",
    "semver",
    "minimatch",
    "yaml",
    "js-yaml",
    "toml",
    "cheerio",
    "puppeteer",
    "playwright",
    "sharp",
    "multer",
    "nodemailer",
    "stripe",
    "openai",
    "anthropic",
    "langchain",
];

const POPULAR_PYPI: &[&str] = &[
    "requests",
    "numpy",
    "pandas",
    "scipy",
    "flask",
    "django",
    "urllib3",
    "cryptography",
    "pytest",
    "boto3",
    "botocore",
    "torch",
    "tensorflow",
    "pydantic",
    "pydantic-core",
    "fastapi",
    "uvicorn",
    "starlette",
    "httpx",
    "aiohttp",
    "celery",
    "sqlalchemy",
    "alembic",
    "psycopg2",
    "pymongo",
    "redis",
    "pillow",
    "matplotlib",
    "scikit-learn",
    "transformers",
    "huggingface-hub",
    "openai",
    "anthropic",
    "langchain",
    "langchain-core",
    "click",
    "typer",
    "rich",
    "tqdm",
    "pyyaml",
    "toml",
    "python-dotenv",
    "jinja2",
    "markupsafe",
    "werkzeug",
    "gunicorn",
    "beautifulsoup4",
    "lxml",
    "selenium",
    "playwright",
    "paramiko",
    "pyjwt",
    "passlib",
    "attrs",
    "certifi",
    "charset-normalizer",
    "idna",
    "packaging",
    "setuptools",
    "wheel",
    "pip",
    "black",
    "ruff",
    "mypy",
    "grpcio",
    "protobuf",
];

const POPULAR_CARGO: &[&str] = &[
    "serde",
    "serde_json",
    "tokio",
    "syn",
    "quote",
    "proc-macro2",
    "rand",
    "regex",
    "clap",
    "anyhow",
    "thiserror",
    "reqwest",
    "hyper",
    "axum",
    "actix-web",
    "rocket",
    "warp",
    "tonic",
    "tower",
    "tracing",
    "tracing-subscriber",
    "log",
    "env_logger",
    "chrono",
    "time",
    "uuid",
    "url",
    "bytes",
    "futures",
    "async-trait",
    "sqlx",
    "diesel",
    "sea-orm",
    "rusqlite",
    "ring",
    "rustls",
    "sha2",
    "hex",
    "base64",
    "toml",
    "serde_yaml",
    "walkdir",
    "ignore",
    "rayon",
    "crossbeam",
    "dashmap",
    "parking_lot",
    "itertools",
    "once_cell",
    "lazy_static",
    "tempfile",
    "semver",
];

const POPULAR_GO: &[&str] = &[
    "github.com/gin-gonic/gin",
    "github.com/gorilla/mux",
    "github.com/labstack/echo",
    "github.com/gofiber/fiber",
    "github.com/spf13/cobra",
    "github.com/spf13/viper",
    "github.com/stretchr/testify",
    "github.com/sirupsen/logrus",
    "go.uber.org/zap",
    "github.com/google/uuid",
    "github.com/jackc/pgx",
    "gorm.io/gorm",
    "github.com/redis/go-redis",
    "github.com/aws/aws-sdk-go-v2",
    "google.golang.org/grpc",
    "google.golang.org/protobuf",
    "golang.org/x/crypto",
    "golang.org/x/net",
    "golang.org/x/sync",
    "golang.org/x/sys",
    "golang.org/x/text",
    "golang.org/x/oauth2",
    "k8s.io/client-go",
    "github.com/prometheus/client_golang",
    "go.opentelemetry.io/otel",
    "gopkg.in/yaml.v3",
    "github.com/golang-jwt/jwt",
    "github.com/hashicorp/hcl",
];

fn popular_list_for_ecosystem(ecosystem: &str) -> &'static [&'static str] {
    match ecosystem.to_ascii_lowercase().as_str() {
        "npm" | "node" | "pnpm" | "yarn" | "bun" => POPULAR_NPM,
        "pypi" | "pip" | "python" => POPULAR_PYPI,
        "cargo" | "crates.io" | "rust" => POPULAR_CARGO,
        "go" | "golang" => POPULAR_GO,
        _ => &[],
    }
}

fn is_combosquat_of(candidate: &str, popular: &str) -> bool {
    if popular.len() < 4 || candidate.len() <= popular.len() + 1 {
        return false;
    }
    const AFFIXES: &[&str] = &[
        "-js",
        "-ts",
        "-py",
        "-rs",
        "-go",
        "-cli",
        "-sdk",
        "-api",
        "-dev",
        "-pkg",
        "-util",
        "-utils",
        "-helper",
        "-core",
        "-plus",
        "-pro",
        "-official",
        "py-",
        "node-",
        "go-",
        "rs-",
    ];
    for affix in AFFIXES {
        if affix.starts_with('-') && candidate == format!("{popular}{affix}") {
            return true;
        }
        if affix.ends_with('-') && candidate == format!("{affix}{popular}") {
            return true;
        }
    }
    false
}

impl Default for CompoundAntiSlopsquatEngine {
    fn default() -> Self {
        let mut popular: Vec<String> = Vec::with_capacity(
            POPULAR_NPM.len() + POPULAR_PYPI.len() + POPULAR_CARGO.len() + POPULAR_GO.len(),
        );
        for list in [POPULAR_NPM, POPULAR_PYPI, POPULAR_CARGO, POPULAR_GO] {
            for &name in list {
                if !popular.iter().any(|p| p.eq_ignore_ascii_case(name)) {
                    popular.push(name.to_string());
                }
            }
        }

        Self {
            popular_packages: popular,
            custom_popular_packages: Vec::new(),
        }
    }
}

impl CompoundAntiSlopsquatEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_popular_packages(packages: Vec<String>) -> Self {
        Self {
            popular_packages: Vec::new(),
            custom_popular_packages: packages,
        }
    }

    /// Checks if a package name is in the known standard popular package baseline
    pub fn is_popular_package(&self, name: &str) -> bool {
        self.popular_packages
            .iter()
            .chain(self.custom_popular_packages.iter())
            .any(|p| p.eq_ignore_ascii_case(name))
    }

    /// Checks the curated baseline within an ecosystem; a popular npm name must not
    /// automatically authorize an unrelated package with the same name on PyPI or Cargo.
    pub fn is_popular_package_for_ecosystem(&self, name: &str, ecosystem: &str) -> bool {
        let ecosystem_packages = popular_list_for_ecosystem(ecosystem);
        self.custom_popular_packages
            .iter()
            .any(|package| package.eq_ignore_ascii_case(name))
            || self.popular_packages.iter().any(|package| {
                package.eq_ignore_ascii_case(name)
                    && ecosystem_packages
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(package))
            })
    }

    /// Evaluates caller-supplied package metadata using the compound anti-slopsquatting heuristic.
    pub fn evaluate(&self, metadata: &PackageRegistryMetadata) -> SlopsquatVerdict {
        // Gate 0: Active OpenSSF Malicious Package (MAL-*) advisory overrides age, downloads, and popularity.
        if let Some(ref mal_id) = metadata.malicious_advisory_id {
            return SlopsquatVerdict::Blocked {
                gate: "CompoundMalwareGate",
                reason: format!(
                    "Package '{}' ({}) is flagged by OpenSSF Malicious Package advisory {}",
                    metadata.name, metadata.ecosystem, mal_id
                ),
            };
        }

        // Lifecycle execution is high risk regardless of package age, downloads, or popularity.
        if metadata.has_dangerous_lifecycle_scripts {
            return SlopsquatVerdict::Blocked {
                gate: "CompoundLifecycleGate",
                reason: format!(
                    "Package '{}' contains dangerous install lifecycle execution signals",
                    metadata.name
                ),
            };
        }

        if metadata.recent_registry_404 {
            return SlopsquatVerdict::Blocked {
                gate: "CompoundPhantomGate",
                reason: format!(
                    "Package '{}' has a caller-reported recent registry 404 signal",
                    metadata.name
                ),
            };
        }

        // This is a curated name baseline, not a registry-authenticated allowlist.
        if self.is_popular_package_for_ecosystem(&metadata.name, &metadata.ecosystem) {
            return SlopsquatVerdict::Permitted {
                reason: "Name appears in the curated popular-package baseline (not a live registry verification)",
            };
        }

        // Established packages with sufficient history and repository evidence pass this heuristic.
        // Note: PyPI JSON API and Go proxy do not expose download counts; do not fabricate numbers.
        let downloads_ok = metadata.monthly_downloads > 1_000
            || matches!(
                metadata.ecosystem.to_ascii_lowercase().as_str(),
                "pypi" | "go"
            );
        if metadata.age_days > 30 && downloads_ok && metadata.has_verified_repository_link {
            return SlopsquatVerdict::Permitted {
                reason: "Established package metadata met age/repository/adoption checks",
            };
        }

        // Typosquat / Hallucination / Combosquatting Gate: any non-established package with low
        // adoption (< 1,000 monthly downloads) that mimics a popular package in the same ecosystem.
        if metadata.monthly_downloads < 1_000 {
            let normalized_name = metadata.name.to_ascii_lowercase();
            for popular in self
                .popular_packages
                .iter()
                .chain(self.custom_popular_packages.iter())
            {
                if self.is_popular_package_for_ecosystem(popular, &metadata.ecosystem) {
                    let normalized_popular = popular.to_ascii_lowercase();
                    if normalized_name == normalized_popular {
                        continue;
                    }
                    let jw = strsim::jaro_winkler(&normalized_name, &normalized_popular);
                    let lev = strsim::levenshtein(&normalized_name, &normalized_popular);
                    // Length-aware edit-distance threshold prevents false positives on 3–4 char names
                    // (e.g. `syn`, `vue`, `rand`, `clap`) while catching 1-char typos on short names
                    // and 2-char typos or combosquats on longer names.
                    let min_len = normalized_name.len().min(normalized_popular.len());
                    let max_lev = if min_len <= 4 { 1 } else { 2 };
                    let combosquat = is_combosquat_of(&normalized_name, &normalized_popular);
                    if (min_len >= 4 && jw >= 0.92) || lev <= max_lev || combosquat {
                        return SlopsquatVerdict::Blocked {
                            gate: "CompoundTyposquatGate",
                            reason: format!(
                                "Package '{}' is a suspected hallucination/typosquat of '{}' (similarity: {:.2}, edit_distance: {}, combosquat: {}, age: {}d, downloads: {})",
                                metadata.name, popular, jw, lev, combosquat, metadata.age_days, metadata.monthly_downloads
                            ),
                        };
                    }
                }
            }
        }

        // Compound Block Gate: Newly registered package (< 14 days AND < 500 downloads).
        // Note: Go proxy `@latest` reports latest release time rather than module creation date,
        // so do not treat a recently-patched Go module as a brand-new slopsquat registration.
        let is_go = metadata.ecosystem.eq_ignore_ascii_case("go")
            || metadata.ecosystem.eq_ignore_ascii_case("golang");
        if !is_go && metadata.age_days < 14 && metadata.monthly_downloads < 500 {
            // Indicator 2: Missing repository link. (Do not hard-block solely on `stars == 0 &&
            // commits == 0` when a repository link IS present, because live registry APIs do not
            // query GitHub/GitLab star/commit counts — route those to SLSA/manual Review below.)
            if !metadata.has_verified_repository_link {
                return SlopsquatVerdict::Blocked {
                    gate: "CompoundProvenanceGate",
                    reason: format!(
                        "New package '{}' lacks a verified source repository link (age: {}d, downloads: {})",
                        metadata.name, metadata.age_days, metadata.monthly_downloads
                    ),
                };
            }

            // Indicator 3: Registry/repository presence alone is not an attestation. Missing SLSA
            // provenance requires human review rather than an automatic green verdict.
            if !metadata.has_slsa_provenance {
                return SlopsquatVerdict::Review {
                    gate: "CompoundProvenanceGate",
                    reason: format!(
                        "New package '{}' has no verified SLSA provenance attestation",
                        metadata.name
                    ),
                    containment_recommendation:
                        "Require a signed provenance attestation or an explicit security review before installation."
                            .to_string(),
                };
            }
        }

        // Zero-adoption, zero-provenance packages >= 14d old on download-reporting ecosystems
        // should require review rather than silently passing as green.
        let reports_downloads = matches!(
            metadata.ecosystem.to_ascii_lowercase().as_str(),
            "npm" | "node" | "cargo" | "crates.io" | "rust"
        );
        if reports_downloads
            && metadata.monthly_downloads == 0
            && !metadata.has_verified_repository_link
            && !metadata.has_slsa_provenance
        {
            return SlopsquatVerdict::Review {
                gate: "CompoundProvenanceGate",
                reason: format!(
                    "Package '{}' has zero monthly downloads, no repository link, and no SLSA provenance",
                    metadata.name
                ),
                containment_recommendation:
                    "Verify package authenticity and source repository before installing."
                        .to_string(),
            };
        }

        SlopsquatVerdict::Permitted {
            reason: "Passed all anti-slopsquatting compound security gates",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_established_package_fast_path() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let meta = PackageRegistryMetadata {
            name: "react".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 3000,
            monthly_downloads: 50_000_000,
            has_verified_repository_link: true,
            repository_stars: 200_000,
            repository_commits: 15_000,
            has_slsa_provenance: true,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: false,
            malicious_advisory_id: None,
        };

        let verdict = engine.evaluate(&meta);
        assert!(!verdict.is_blocked());
    }

    #[test]
    fn malicious_advisory_blocks_even_established_popular_package() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let meta = PackageRegistryMetadata {
            name: "react".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 3000,
            monthly_downloads: 50_000_000,
            has_verified_repository_link: true,
            repository_stars: 200_000,
            repository_commits: 15_000,
            has_slsa_provenance: true,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: false,
            malicious_advisory_id: Some("MAL-2026-0001".to_string()),
        };
        assert!(matches!(
            engine.evaluate(&meta),
            SlopsquatVerdict::Blocked {
                gate: "CompoundMalwareGate",
                ..
            }
        ));
    }

    #[test]
    fn dangerous_lifecycle_signal_blocks_even_established_popular_package() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let meta = PackageRegistryMetadata {
            name: "react".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 3000,
            monthly_downloads: 50_000_000,
            has_verified_repository_link: true,
            repository_stars: 200_000,
            repository_commits: 15_000,
            has_slsa_provenance: true,
            has_dangerous_lifecycle_scripts: true,
            recent_registry_404: false,
            malicious_advisory_id: None,
        };
        assert!(matches!(
            engine.evaluate(&meta),
            SlopsquatVerdict::Blocked {
                gate: "CompoundLifecycleGate",
                ..
            }
        ));
    }

    #[test]
    fn recent_404_signal_blocks_even_a_popular_package_name() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let meta = PackageRegistryMetadata {
            name: "express".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 3000,
            monthly_downloads: 50_000_000,
            has_verified_repository_link: true,
            repository_stars: 100_000,
            repository_commits: 10_000,
            has_slsa_provenance: true,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: true,
            malicious_advisory_id: None,
        };
        assert!(matches!(
            engine.evaluate(&meta),
            SlopsquatVerdict::Blocked {
                gate: "CompoundPhantomGate",
                ..
            }
        ));
    }

    #[test]
    fn test_slopsquat_typosquat_blocked() {
        let engine = CompoundAntiSlopsquatEngine::new();
        // Candidate: 'reactt' (Levenshtein 1 from 'react')
        let meta = PackageRegistryMetadata {
            name: "reactt".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 2,
            monthly_downloads: 12,
            has_verified_repository_link: true,
            repository_stars: 1,
            repository_commits: 1,
            has_slsa_provenance: false,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: false,
            malicious_advisory_id: None,
        };

        let verdict = engine.evaluate(&meta);
        assert!(verdict.is_blocked());
        if let SlopsquatVerdict::Blocked { gate, reason } = verdict {
            assert_eq!(gate, "CompoundTyposquatGate");
            assert!(reason.contains("reactt"));
            assert!(reason.contains("react"));
        }
    }

    #[test]
    fn typosquat_comparison_is_case_insensitive_and_ecosystem_scoped() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let mut candidate = PackageRegistryMetadata {
            name: "ReAcTt".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 2,
            monthly_downloads: 12,
            has_verified_repository_link: true,
            repository_stars: 1,
            repository_commits: 1,
            has_slsa_provenance: true,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: false,
            malicious_advisory_id: None,
        };
        assert!(matches!(
            engine.evaluate(&candidate),
            SlopsquatVerdict::Blocked {
                gate: "CompoundTyposquatGate",
                ..
            }
        ));

        candidate.name = "react".to_string();
        candidate.ecosystem = "pypi".to_string();
        candidate.has_verified_repository_link = false;
        candidate.repository_stars = 0;
        candidate.repository_commits = 0;
        assert!(matches!(
            engine.evaluate(&candidate),
            SlopsquatVerdict::Blocked {
                gate: "CompoundProvenanceGate",
                ..
            }
        ));
    }

    #[test]
    fn new_package_without_slsa_attestation_requires_review() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let meta = PackageRegistryMetadata {
            name: "new-but-documented-lib".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 4,
            monthly_downloads: 40,
            has_verified_repository_link: true,
            repository_stars: 3,
            repository_commits: 8,
            has_slsa_provenance: false,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: false,
            malicious_advisory_id: None,
        };
        assert!(matches!(
            engine.evaluate(&meta),
            SlopsquatVerdict::Review {
                gate: "CompoundProvenanceGate",
                ..
            }
        ));
    }

    #[test]
    fn test_slopsquat_lifecycle_blocked() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let meta = PackageRegistryMetadata {
            name: "super-niche-unique-lib".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 3,
            monthly_downloads: 5,
            has_verified_repository_link: true,
            repository_stars: 10,
            repository_commits: 5,
            has_slsa_provenance: false,
            has_dangerous_lifecycle_scripts: true,
            recent_registry_404: false,
            malicious_advisory_id: None,
        };

        let verdict = engine.evaluate(&meta);
        assert!(verdict.is_blocked());
        if let SlopsquatVerdict::Blocked { gate, .. } = verdict {
            assert_eq!(gate, "CompoundLifecycleGate");
        }
    }

    #[test]
    fn test_slopsquat_phantom_404_blocked() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let meta = PackageRegistryMetadata {
            name: "color-diff-ts".to_string(),
            ecosystem: "npm".to_string(),
            age_days: 1,
            monthly_downloads: 2,
            has_verified_repository_link: true,
            repository_stars: 10,
            repository_commits: 5,
            has_slsa_provenance: false,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: true,
            malicious_advisory_id: None,
        };

        let verdict = engine.evaluate(&meta);
        assert!(verdict.is_blocked());
        if let SlopsquatVerdict::Blocked { gate, .. } = verdict {
            assert_eq!(gate, "CompoundPhantomGate");
        }
    }

    #[test]
    fn test_suggested_action_typosquat_and_lifecycle() {
        let typo = SlopsquatVerdict::Blocked {
            gate: "CompoundTyposquatGate",
            reason: "Package 'reactt' is a suspected hallucination/typosquat of 'react' (similarity: 0.97, edit_distance: 1, age: 2d, downloads: 12)".to_string(),
        };
        let act = typo.suggested_action("npm");
        assert!(act.is_some());
        assert!(act.unwrap().contains("npm install react"));

        let lifecycle = SlopsquatVerdict::Blocked {
            gate: "CompoundLifecycleGate",
            reason: "New package 'evil-pkg' attempts arbitrary shell/network execution".to_string(),
        };
        let act_life_npm = lifecycle.suggested_action("npm").unwrap();
        assert!(act_life_npm.contains("--ignore-scripts"));

        let act_life_pypi = lifecycle.suggested_action("pypi").unwrap();
        assert!(act_life_pypi.contains("setup.py"));
        assert!(!act_life_pypi.contains("--ignore-scripts"));

        let permitted = SlopsquatVerdict::Permitted { reason: "Passed" };
        assert!(permitted.suggested_action("npm").is_none());
    }

    #[test]
    fn test_combosquatting_and_go_recent_patch_accuracy() {
        let engine = CompoundAntiSlopsquatEngine::new();
        let combo = PackageRegistryMetadata {
            name: "fastapi-sdk".to_string(),
            ecosystem: "pypi".to_string(),
            age_days: 5,
            monthly_downloads: 10,
            has_verified_repository_link: true,
            repository_stars: 0,
            repository_commits: 0,
            has_slsa_provenance: false,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: false,
            malicious_advisory_id: None,
        };
        assert!(engine.evaluate(&combo).is_blocked());

        // Recently patched Go module must not be hard-blocked just because @latest Time is 2d old.
        let go_mod = PackageRegistryMetadata {
            name: "github.com/acme/internal-util".to_string(),
            ecosystem: "go".to_string(),
            age_days: 2,
            monthly_downloads: 0,
            has_verified_repository_link: true,
            repository_stars: 0,
            repository_commits: 0,
            has_slsa_provenance: false,
            has_dangerous_lifecycle_scripts: false,
            recent_registry_404: false,
            malicious_advisory_id: None,
        };
        assert!(!engine.evaluate(&go_mod).is_blocked());
    }
}
