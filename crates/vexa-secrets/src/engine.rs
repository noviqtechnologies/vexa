use aho_corasick::{AhoCorasick, MatchKind};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::entropy::shannon_entropy;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub detector: &'static str,
    pub start: usize,
    pub end: usize,
    pub confidence: u8, // 0 - 100
    pub snippet: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretRuleMeta {
    pub detector: &'static str,
    pub cwe: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub sink_symbol: &'static str,
    pub remediation: &'static str,
}

/// Masks any raw secret value (`abc...xyz` -> `abc***REDACTED***xyz`) so raw credentials
/// are never persisted in reports or facts payloads.
pub fn mask_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 8 {
        "***REDACTED_SECRET***".to_string()
    } else {
        let prefix: String = trimmed.chars().take(4).collect();
        let suffix: String = trimmed
            .chars()
            .rev()
            .take(3)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{prefix}***REDACTED***{suffix}")
    }
}

/// Canonical metadata for every built-in `SecretScanEngine` detector ID.
pub fn detector_metadata(detector: &str) -> SecretRuleMeta {
    match detector {
        "SEC-AWS-001" => SecretRuleMeta {
            detector: "SEC-AWS-001",
            cwe: "CWE-798",
            title: "Hardcoded AWS Access Key ID",
            severity: "CRITICAL",
            sink_symbol: "AWS_ACCESS_KEY_ID",
            remediation: "Revoke this AWS key in IAM immediately and load credentials from IAM roles or environment variables.",
        },
        "SEC-AWS-002" => SecretRuleMeta {
            detector: "SEC-AWS-002",
            cwe: "CWE-798",
            title: "Hardcoded AWS Secret Access Key",
            severity: "CRITICAL",
            sink_symbol: "AWS_SECRET_ACCESS_KEY",
            remediation: "Revoke this AWS secret in IAM immediately and load credentials from IAM roles or a secret manager.",
        },
        "SEC-AWS-003" => SecretRuleMeta {
            detector: "SEC-AWS-003",
            cwe: "CWE-798",
            title: "Hardcoded AWS Session Key ID",
            severity: "CRITICAL",
            sink_symbol: "AWS_SESSION_KEY_ID",
            remediation: "Rotate the temporary AWS session credentials immediately and never commit credentials to source.",
        },
        "SEC-GTH-001" => SecretRuleMeta {
            detector: "SEC-GTH-001",
            cwe: "CWE-798",
            title: "Hardcoded GitHub Personal Access Token",
            severity: "CRITICAL",
            sink_symbol: "GITHUB_TOKEN",
            remediation: "Revoke this GitHub token in Developer Settings and use GitHub Actions secrets instead.",
        },
        "SEC-GTH-002" => SecretRuleMeta {
            detector: "SEC-GTH-002",
            cwe: "CWE-798",
            title: "Hardcoded GitHub Fine-Grained Token",
            severity: "CRITICAL",
            sink_symbol: "GITHUB_TOKEN",
            remediation: "Revoke this fine-grained GitHub token immediately and inject it via a secret manager.",
        },
        "SEC-ANT-001" => SecretRuleMeta {
            detector: "SEC-ANT-001",
            cwe: "CWE-798",
            title: "Hardcoded Anthropic API Key",
            severity: "CRITICAL",
            sink_symbol: "ANTHROPIC_API_KEY",
            remediation: "Rotate this Anthropic API key immediately and inject it via runtime secret management.",
        },
        "SEC-OAI-001" => SecretRuleMeta {
            detector: "SEC-OAI-001",
            cwe: "CWE-798",
            title: "Hardcoded OpenAI API Key",
            severity: "CRITICAL",
            sink_symbol: "OPENAI_API_KEY",
            remediation: "Rotate this OpenAI API key immediately and inject it via runtime secret management.",
        },
        "SEC-SLK-001" => SecretRuleMeta {
            detector: "SEC-SLK-001",
            cwe: "CWE-798",
            title: "Hardcoded Slack Bot Token",
            severity: "CRITICAL",
            sink_symbol: "SLACK_BOT_TOKEN",
            remediation: "Revoke this Slack token in your workspace app settings and load it from environment secrets.",
        },
        "SEC-PRV-001" => SecretRuleMeta {
            detector: "SEC-PRV-001",
            cwe: "CWE-798",
            title: "Hardcoded Cryptographic Private Key",
            severity: "CRITICAL",
            sink_symbol: "PRIVATE_KEY_HEADER",
            remediation: "Remove the private key from version control, rotate the keypair, and load keys from a secure vault.",
        },
        "SEC-JWT-001" => SecretRuleMeta {
            detector: "SEC-JWT-001",
            cwe: "CWE-798",
            title: "Hardcoded JSON Web Token (JWT)",
            severity: "HIGH",
            sink_symbol: "JWT_TOKEN",
            remediation: "Remove hardcoded JWT tokens from source code and mint short-lived tokens dynamically at runtime.",
        },
        "SEC-STP-001" => SecretRuleMeta {
            detector: "SEC-STP-001",
            cwe: "CWE-798",
            title: "Hardcoded Live Stripe Secret Key",
            severity: "CRITICAL",
            sink_symbol: "STRIPE_SECRET_KEY",
            remediation: "Roll this live Stripe key immediately and inject it via runtime secret management.",
        },
        "SEC-GCP-001" => SecretRuleMeta {
            detector: "SEC-GCP-001",
            cwe: "CWE-798",
            title: "Hardcoded Google Cloud API Key",
            severity: "HIGH",
            sink_symbol: "GCP_API_KEY",
            remediation: "Restrict or rotate this Google Cloud API key in IAM and inject it via environment secrets.",
        },
        "SEC-PYP-001" => SecretRuleMeta {
            detector: "SEC-PYP-001",
            cwe: "CWE-798",
            title: "Hardcoded PyPI Upload Token",
            severity: "CRITICAL",
            sink_symbol: "PYPI_TOKEN",
            remediation: "Revoke this PyPI token immediately and switch to OIDC Trusted Publishing.",
        },
        "SEC-NPM-001" => SecretRuleMeta {
            detector: "SEC-NPM-001",
            cwe: "CWE-798",
            title: "Hardcoded npm Access Token",
            severity: "CRITICAL",
            sink_symbol: "NPM_TOKEN",
            remediation: "Revoke this npm token immediately and switch to OIDC Trusted Publishing or CI secrets.",
        },
        "SEC-URI-001" => SecretRuleMeta {
            detector: "SEC-URI-001",
            cwe: "CWE-798",
            title: "Hardcoded Database URI with Embedded Credentials",
            severity: "CRITICAL",
            sink_symbol: "DATABASE_URL",
            remediation: "Rotate the database credentials and inject DATABASE_URL via environment variables or a secret manager.",
        },
        "SEC-VXA-001" => SecretRuleMeta {
            detector: "SEC-VXA-001",
            cwe: "CWE-798",
            title: "Hardcoded Security Scanner API Token",
            severity: "HIGH",
            sink_symbol: "SECURITY_API_TOKEN",
            remediation: "Revoke this scanner API token immediately and inject it via CI secrets.",
        },
        "SEC-VXA-002" => SecretRuleMeta {
            detector: "SEC-VXA-002",
            cwe: "CWE-798",
            title: "Hardcoded Vexa Virtual Key",
            severity: "HIGH",
            sink_symbol: "VEXA_VIRTUAL_KEY",
            remediation: "Rotate this Vexa virtual key immediately and inject it via runtime secret management.",
        },
        _ => SecretRuleMeta {
            detector: "SEC-UNK-001",
            cwe: "CWE-798",
            title: "Hardcoded Credential or Secret",
            severity: "HIGH",
            sink_symbol: "HARDCODED_SECRET",
            remediation: "Revoke the credential and load secrets from environment variables or a secret vault.",
        },
    }
}

pub struct SecretScanEngine {
    ac: AhoCorasick,
    ac_ci: AhoCorasick,
    regex_aws_key: Regex,
    regex_aws_secret: Regex,
    regex_github_pat: Regex,
    regex_github_fine: Regex,
    regex_anthropic: Regex,
    regex_openai: Regex,
    regex_slack: Regex,
    regex_private_key: Regex,
    regex_jwt: Regex,
    regex_aws_session: Regex,
    regex_stripe: Regex,
    regex_gcp: Regex,
    regex_pypi: Regex,
    regex_npm: Regex,
    regex_db_uri: Regex,
    regex_vexa_token: Regex,
    regex_gitlab_pat: Regex,
    regex_hf_token: Regex,
    regex_sendgrid: Regex,
    regex_slack_webhook: Regex,
}

impl Default for SecretScanEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretScanEngine {
    pub fn new() -> Self {
        let patterns = vec![
            "AKIA",
            "ASIA",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "glpat-",
            "hf_",
            "SG.",
            "hooks.slack.com/services/",
            "sk-ant-api",
            "sk-proj-",
            "sk-svcacct-",
            "sk-",
            "xoxb-",
            "xoxp-",
            "xoxa-",
            "xoxr-",
            "xoxs-",
            "-----BEGIN ",
            "eyJ",
            "sk_live_",
            "rk_live_",
            "AIza",
            "pypi-",
            "npm_",
            "postgres://",
            "postgresql://",
            "mysql://",
            "mongodb://",
            "mongodb+srv://",
            "redis://",
            "rediss://",
            "amqp://",
            "amqps://",
            "mssql://",
            "vexasec_",
            "vexa_pat_",
            "sktsec_",
        ];

        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(&patterns)
            .expect("Failed to build Aho-Corasick automaton");

        let ac_ci = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(["aws_secret", "secret_key"])
            .expect("Failed to build case-insensitive Aho-Corasick automaton");

        Self {
            ac,
            ac_ci,
            regex_aws_key: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
            regex_aws_secret: Regex::new(r#"(?i)(?:aws_secret_access_key|secret_key|aws_secret)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"#).unwrap(),
            regex_github_pat: Regex::new(r"\bgh[pousr]_[0-9a-zA-Z]{36}\b").unwrap(),
            regex_github_fine: Regex::new(r"\bgithub_pat_[0-9a-zA-Z_]{82}\b").unwrap(),
            regex_anthropic: Regex::new(r"\bsk-ant-api[0-9a-zA-Z_-]{40,}\b").unwrap(),
            regex_openai: Regex::new(r"\bsk-(?:proj-|svcacct-)?[0-9a-zA-Z_-]{40,}\b").unwrap(),
            regex_slack: Regex::new(r"\bxox[baprs]-[0-9]{10,13}-[0-9a-zA-Z-]{16,}\b").unwrap(),
            regex_private_key: Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap(),
            regex_jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(),
            regex_aws_session: Regex::new(r"\bASIA[0-9A-Z]{16}\b").unwrap(),
            regex_stripe: Regex::new(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b").unwrap(),
            regex_gcp: Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").unwrap(),
            regex_pypi: Regex::new(r"\bpypi-[A-Za-z0-9_-]{50,}\b").unwrap(),
            regex_npm: Regex::new(r"\bnpm_[A-Za-z0-9]{36}\b").unwrap(),
            regex_db_uri: Regex::new(r#"\b(?:postgres|postgresql|mysql|mongodb\+srv|mongodb|rediss|redis|amqps|amqp|mssql)://[A-Za-z0-9_.-]+:[^@\s"']+@[A-Za-z0-9_.-]+"#).unwrap(),
            regex_vexa_token: Regex::new(r"\b(?:vexasec_[A-Za-z0-9_\-]{16,}|vexa_pat_[A-Za-z0-9_\-]{16,}|sktsec_[A-Za-z0-9_\-]{16,})\b").unwrap(),
            regex_gitlab_pat: Regex::new(r"\bglpat-[0-9a-zA-Z_\-]{20,}\b").unwrap(),
            regex_hf_token: Regex::new(r"\bhf_[A-Za-z0-9]{30,}\b").unwrap(),
            regex_sendgrid: Regex::new(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b").unwrap(),
            regex_slack_webhook: Regex::new(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+").unwrap(),
        }
    }

    /// Scans a byte buffer and returns all confirmed secret findings.
    /// Fast-path uses Aho-Corasick prefiltering before invoking anchored regex and entropy checks.
    pub fn scan(&self, data: &[u8]) -> Vec<SecretFinding> {
        let text = match std::str::from_utf8(data) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let mut findings = Vec::new();

        // Stage 1: Zero-allocation Aho-Corasick prefilter (exact prefixes + case-insensitive env-var names)
        if self.ac.find(data).is_none() && self.ac_ci.find(data).is_none() {
            return findings;
        }

        // AWS Access Key ID
        for mat in self.regex_aws_key.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-AWS-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!("AKIA...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // AWS Secret Key
        for cap in self.regex_aws_secret.captures_iter(text) {
            if let Some(mat) = cap.get(1) {
                let secret_cand = mat.as_str();
                if shannon_entropy(secret_cand.as_bytes()) >= 4.2 {
                    findings.push(SecretFinding {
                        detector: "SEC-AWS-002",
                        start: mat.start(),
                        end: mat.end(),
                        confidence: 90,
                        snippet: format!(
                            "{}...{}",
                            &secret_cand[..4],
                            &secret_cand[secret_cand.len() - 4..]
                        ),
                    });
                }
            }
        }

        // AWS Temporary Session Key
        for mat in self.regex_aws_session.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-AWS-003",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!("ASIA...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // GitHub PAT
        for mat in self.regex_github_pat.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-GTH-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 98,
                snippet: format!("ghp_...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // GitHub Fine-grained PAT
        for mat in self.regex_github_fine.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-GTH-002",
                start: mat.start(),
                end: mat.end(),
                confidence: 99,
                snippet: format!("github_pat_...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // Anthropic Key
        for mat in self.regex_anthropic.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-ANT-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!("sk-ant-...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // OpenAI Key (exclude Anthropic `sk-ant-` and Vexa virtual `sk-vex-` keys)
        for mat in self.regex_openai.find_iter(text) {
            let raw = mat.as_str();
            if raw.starts_with("sk-ant-") {
                continue;
            }
            let prefix = &raw[..raw.len().min(7)];
            let detector = if raw.starts_with("sk-vex-") {
                "SEC-VXA-002"
            } else {
                "SEC-OAI-001"
            };
            findings.push(SecretFinding {
                detector,
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!("{prefix}...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // Slack Key
        for mat in self.regex_slack.find_iter(text) {
            let raw = mat.as_str();
            let prefix = &raw[..raw.len().min(5)];
            findings.push(SecretFinding {
                detector: "SEC-SLK-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!("{prefix}...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // Private Keys
        for mat in self.regex_private_key.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-PRV-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 100,
                snippet: concat!("-----BEGIN ", "PRIVATE KEY-----...").to_string(),
            });
        }

        // JWT
        for mat in self.regex_jwt.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-JWT-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 85,
                snippet: format!("eyJ...{}", &text[mat.end() - 6..mat.end()]),
            });
        }

        // Stripe API Key
        for mat in self.regex_stripe.find_iter(text) {
            let secret_cand = mat.as_str();
            findings.push(SecretFinding {
                detector: "SEC-STP-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!(
                    "{}...{}",
                    &secret_cand[..7],
                    &secret_cand[secret_cand.len() - 4..]
                ),
            });
        }

        // Google Cloud API Key
        for mat in self.regex_gcp.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-GCP-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!("AIza...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // PyPI Token
        for mat in self.regex_pypi.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-PYP-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!("pypi-...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // npm Token
        for mat in self.regex_npm.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-NPM-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: format!("npm_...{}", &text[mat.end() - 4..mat.end()]),
            });
        }

        // Database Connection String / URI
        for mat in self.regex_db_uri.find_iter(text) {
            let uri = mat.as_str();
            let scheme = uri.split("://").next().unwrap_or("db");
            findings.push(SecretFinding {
                detector: "SEC-URI-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 90,
                snippet: format!("{scheme}://***:***@..."),
            });
        }

        // Security Scanner API Tokens (Vexa / Socket)
        for mat in self.regex_vexa_token.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-VXA-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: mask_secret(mat.as_str()),
            });
        }

        // GitLab Personal Access Token
        for mat in self.regex_gitlab_pat.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-GLB-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: mask_secret(mat.as_str()),
            });
        }

        // Hugging Face Access Token
        for mat in self.regex_hf_token.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-HF-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: mask_secret(mat.as_str()),
            });
        }

        // SendGrid API Key
        for mat in self.regex_sendgrid.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-SGD-001",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: mask_secret(mat.as_str()),
            });
        }

        // Slack Incoming Webhook URL
        for mat in self.regex_slack_webhook.find_iter(text) {
            findings.push(SecretFinding {
                detector: "SEC-SLK-002",
                start: mat.start(),
                end: mat.end(),
                confidence: 95,
                snippet: "https://hooks.slack.com/services/***".to_string(),
            });
        }

        // Sort by start position
        findings.sort_by_key(|f| f.start);
        findings
    }

    /// Scans `text` and, when the `ast-context` feature is enabled and `ext` identifies a
    /// supported language (`js`, `jsx`, `ts`, `tsx`, `mjs`, `cjs`, `py`, `pyw`), suppresses
    /// matches that occur purely inside comments or docstrings.
    pub fn scan_with_context(&self, text: &str, ext: Option<&str>) -> Vec<SecretFinding> {
        let findings = self.scan(text.as_bytes());
        #[cfg(feature = "ast-context")]
        {
            let lang = ext.and_then(|e| match e.to_ascii_lowercase().as_str() {
                "py" | "pyw" => Some(vexa_ast::context::AstContextLang::Python),
                "ts" | "tsx" | "mts" | "cts" => Some(vexa_ast::context::AstContextLang::TypeScript),
                "js" | "jsx" | "mjs" | "cjs" => Some(vexa_ast::context::AstContextLang::JavaScript),
                _ => None,
            });
            if let Some(lang) = lang {
                return findings
                    .into_iter()
                    .filter(|f| vexa_ast::context::offset_allows_match(lang, text, f.start, 4))
                    .collect();
            }
        }
        #[cfg(not(feature = "ast-context"))]
        let _ = ext;
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_detector_matches() {
        let engine = SecretScanEngine::new();

        let sample = concat!(
            "Here is an AWS key: ",
            "AKIA",
            "IOSFODNN7EXAMPLE and GitHub ",
            "ghp_",
            "111122223333444455556666777788889999."
        );
        let findings = engine.scan(sample.as_bytes());

        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].detector, "SEC-AWS-001");
        assert_eq!(findings[1].detector, "SEC-GTH-001");
    }

    #[test]
    fn test_secret_detector_extended_types() {
        let engine = SecretScanEngine::new();

        let stripe_dummy = format!("{}_{}_{}", "sk", "live", "51AbcdefghijklmnopQRST123456");
        let sample = format!(
            "Stripe: {stripe_dummy}\nGCP: AIzaSyD98765432101234567890123456789012\nDB: postgres://admin:super_secret_pw@db.internal:5432\nnpm: npm_abcd1234efgh5678ijkl9012mnop3456qrst\nPyPI: pypi-AgEIcHlwaS5vcmcCJDIzYjA0MzI4LWQwMzItNDIxZS1iZDYzLTVlODAyMTlmNzBhMAACKls"
        );
        let findings = engine.scan(sample.as_bytes());

        let detectors: Vec<&str> = findings.iter().map(|f| f.detector).collect();
        assert!(
            detectors.contains(&"SEC-STP-001"),
            "Stripe key must be detected"
        );
        assert!(
            detectors.contains(&"SEC-GCP-001"),
            "GCP API key must be detected"
        );
        assert!(
            detectors.contains(&"SEC-URI-001"),
            "Database URI must be detected"
        );
        assert!(
            detectors.contains(&"SEC-NPM-001"),
            "npm token must be detected"
        );
        assert!(
            detectors.contains(&"SEC-PYP-001"),
            "PyPI token must be detected"
        );
    }

    #[test]
    fn test_secret_detector_clean_text() {
        let engine = SecretScanEngine::new();
        let sample = "This is a clean developer prompt with no credentials or secrets.";
        let findings = engine.scan(sample.as_bytes());
        assert!(findings.is_empty());
    }

    #[test]
    fn test_secret_detector_catches_uppercase_aws_secret_without_akia() {
        let engine = SecretScanEngine::new();
        let sample = "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let findings = engine.scan(sample.as_bytes());
        assert!(
            findings.iter().any(|f| f.detector == "SEC-AWS-002"),
            "Uppercase AWS_SECRET_ACCESS_KEY must be detected even without AKIA prefix"
        );
    }

    #[test]
    fn test_vexa_token_detector_metadata_and_crlf_ast_suppression() {
        let engine = SecretScanEngine::new();
        let token = concat!("vexa_pat_", "AbCdEfGhIjKlMnOpQrStUvWx");
        let code = format!("// {token}\r\nconst live = \"{token}\";\r\n");

        let raw_findings = engine.scan(code.as_bytes());
        assert_eq!(raw_findings.len(), 2);
        assert_eq!(raw_findings[0].detector, "SEC-VXA-001");
        assert_eq!(
            detector_metadata("SEC-VXA-001").title,
            "Hardcoded Security Scanner API Token"
        );
        assert!(mask_secret(token).contains("***REDACTED***"));

        let ctx_findings = engine.scan_with_context(&code, Some("ts"));
        assert_eq!(
            ctx_findings.len(),
            1,
            "commented token must be suppressed by AST context while live token is kept"
        );
    }

    #[test]
    fn test_vexa_virtual_key_not_mislabeled_as_openai() {
        let engine = SecretScanEngine::new();
        let vkey = concat!("sk-vex-", "0123456789abcdef0123456789abcdef73d1");
        let findings = engine.scan(vkey.as_bytes());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "SEC-VXA-002");
        assert_eq!(
            detector_metadata("SEC-VXA-002").title,
            "Hardcoded Vexa Virtual Key"
        );
    }
}
