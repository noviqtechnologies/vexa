//! Active secret verification against provider APIs.
//!
//! `build_verification_spec` is sans-I/O and always available.
//! `verify_secret` requires the `verify` feature (enabled with `reqwest`).

use serde::{Deserialize, Serialize};

/// Verification outcome for a detected secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    /// Provider API confirmed the credential is active.
    Active,
    /// Provider API rejected the credential (revoked, expired, or invalid).
    Inactive,
    /// Verification could not be completed (rate-limited, network error, or unsupported provider).
    Unknown,
    /// Verification was not attempted (disabled by configuration).
    Unverified,
}

/// Result of verifying a detected secret. Never contains the raw secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub status: VerificationStatus,
    pub provider: String,
    pub detail: String,
}

/// HTTP method for a verification probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMethod {
    Get,
    Post,
}

/// Sans-I/O specification for an HTTP verification probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationSpec {
    pub provider: &'static str,
    pub method: ProbeMethod,
    pub url: &'static str,
    pub headers: Vec<(String, String)>,
}

/// Builds a provider verification probe for a supported secret detector.
/// Returns `None` if `raw_secret` is empty/whitespace or the detector is not supported for live verification.
pub fn build_verification_spec(detector: &str, raw_secret: &str) -> Option<VerificationSpec> {
    let token = raw_secret.trim();
    if token.is_empty() {
        return None;
    }

    match detector {
        "SEC-GTH-001" | "SEC-GTH-002" => Some(VerificationSpec {
            provider: "github",
            method: ProbeMethod::Get,
            url: "https://api.github.com/user",
            headers: vec![
                ("Authorization".to_string(), format!("Bearer {token}")),
                (
                    "User-Agent".to_string(),
                    "vexa-secrets-verifier/1.0".to_string(),
                ),
                (
                    "Accept".to_string(),
                    "application/vnd.github+json".to_string(),
                ),
            ],
        }),
        "SEC-OAI-001" => Some(VerificationSpec {
            provider: "openai",
            method: ProbeMethod::Get,
            url: "https://api.openai.com/v1/models",
            headers: vec![("Authorization".to_string(), format!("Bearer {token}"))],
        }),
        "SEC-ANT-001" => Some(VerificationSpec {
            provider: "anthropic",
            method: ProbeMethod::Get,
            url: "https://api.anthropic.com/v1/models",
            headers: vec![
                ("x-api-key".to_string(), token.to_string()),
                ("anthropic-version".to_string(), "2023-06-01".to_string()),
            ],
        }),
        "SEC-SLK-001" => Some(VerificationSpec {
            provider: "slack",
            method: ProbeMethod::Post,
            url: "https://slack.com/api/auth.test",
            headers: vec![("Authorization".to_string(), format!("Bearer {token}"))],
        }),
        "SEC-STP-001" => Some(VerificationSpec {
            provider: "stripe",
            method: ProbeMethod::Get,
            url: "https://api.stripe.com/v1/account",
            headers: vec![("Authorization".to_string(), format!("Bearer {token}"))],
        }),
        "SEC-NPM-001" => Some(VerificationSpec {
            provider: "npm",
            method: ProbeMethod::Get,
            url: "https://registry.npmjs.org/-/whoami",
            headers: vec![("Authorization".to_string(), format!("Bearer {token}"))],
        }),
        _ => None,
    }
}

/// Actively verifies a detected secret against its provider API.
/// Uses a 5-second timeout and disables redirects to prevent SSRF/credential leakage.
#[cfg(feature = "verify")]
pub async fn verify_secret(detector: &str, raw_secret: &str) -> VerificationResult {
    let Some(spec) = build_verification_spec(detector, raw_secret) else {
        return VerificationResult {
            status: VerificationStatus::Unknown,
            provider: "unsupported".to_string(),
            detail: format!("Active verification is not supported for detector {detector}"),
        };
    };

    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            return VerificationResult {
                status: VerificationStatus::Unknown,
                provider: spec.provider.to_string(),
                detail: format!("Failed to initialize HTTP client: {err}"),
            };
        }
    };

    let mut req = match spec.method {
        ProbeMethod::Get => client.get(spec.url),
        ProbeMethod::Post => client.post(spec.url),
    };
    for (k, v) in &spec.headers {
        req = req.header(k, v);
    }

    match req.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            match code {
                200..=299 => {
                    if spec.provider == "slack" {
                        // Slack Web API returns HTTP 200 even for invalid/revoked tokens with {"ok": false}.
                        match resp.json::<serde_json::Value>().await {
                            Ok(val) if val.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                                VerificationResult {
                                    status: VerificationStatus::Active,
                                    provider: spec.provider.to_string(),
                                    detail: "Slack auth.test returned ok=true (credential active)"
                                        .to_string(),
                                }
                            }
                            Ok(val) => {
                                let err = val
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("invalid_auth");
                                VerificationResult {
                                    status: VerificationStatus::Inactive,
                                    provider: spec.provider.to_string(),
                                    detail: format!("Slack auth.test returned ok=false ({err})"),
                                }
                            }
                            Err(_) => VerificationResult {
                                status: VerificationStatus::Unknown,
                                provider: spec.provider.to_string(),
                                detail: "Slack auth.test returned non-JSON HTTP 200 response"
                                    .to_string(),
                            },
                        }
                    } else {
                        VerificationResult {
                            status: VerificationStatus::Active,
                            provider: spec.provider.to_string(),
                            detail: format!("Provider returned HTTP {code} (credential active)"),
                        }
                    }
                }
                401 | 403 => VerificationResult {
                    status: VerificationStatus::Inactive,
                    provider: spec.provider.to_string(),
                    detail: format!("Provider returned HTTP {code} (credential rejected)"),
                },
                429 => VerificationResult {
                    status: VerificationStatus::Unknown,
                    provider: spec.provider.to_string(),
                    detail: "Provider rate-limited verification request (HTTP 429)".to_string(),
                },
                _ => VerificationResult {
                    status: VerificationStatus::Unknown,
                    provider: spec.provider.to_string(),
                    detail: format!("Provider returned HTTP {code}"),
                },
            }
        }
        Err(err) => VerificationResult {
            status: VerificationStatus::Unknown,
            provider: spec.provider.to_string(),
            detail: format!("Verification request failed: {err}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_specs_for_supported_providers() {
        let gh = build_verification_spec("SEC-GTH-001", "ghp_test123").expect("github spec");
        assert_eq!(gh.provider, "github");
        assert_eq!(gh.method, ProbeMethod::Get);
        assert_eq!(gh.url, "https://api.github.com/user");

        let oai = build_verification_spec("SEC-OAI-001", "sk-test123").expect("openai spec");
        assert_eq!(oai.provider, "openai");

        let ant = build_verification_spec("SEC-ANT-001", "sk-ant-test").expect("anthropic spec");
        assert_eq!(ant.provider, "anthropic");

        let slk = build_verification_spec("SEC-SLK-001", "xoxb-test").expect("slack spec");
        assert_eq!(slk.provider, "slack");
        assert_eq!(slk.method, ProbeMethod::Post);

        let stp = build_verification_spec("SEC-STP-001", "sk_live_test").expect("stripe spec");
        assert_eq!(stp.provider, "stripe");

        let npm = build_verification_spec("SEC-NPM-001", "npm_test").expect("npm spec");
        assert_eq!(npm.provider, "npm");
    }

    #[test]
    fn rejects_empty_or_unsupported_detectors() {
        assert!(build_verification_spec("SEC-GTH-001", "").is_none());
        assert!(build_verification_spec("SEC-GTH-001", "   \n\t  ").is_none());
        assert!(build_verification_spec("SEC-UNKNOWN-999", "secret").is_none());
    }
}
