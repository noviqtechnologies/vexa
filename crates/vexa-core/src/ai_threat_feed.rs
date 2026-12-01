#![forbid(unsafe_code)]

//! Cryptographically Verifiable AI & MCP Threat Intelligence Feed (`ARC-ADV-*`).
//!
//! Decouples AI/MCP threat intelligence from compiled Rust binaries so security
//! teams and Vexa Cloud can ship updated:
//! - Malicious / vulnerable MCP server advisories (`huntr.com`, GHSA, community disclosures)
//! - Known malicious / rug-pulled MCP package patterns
//! - Dynamic prompt-injection, credential-exfiltration, and cross-tool shadowing rules
//!
//! Supports Ed25519 signature verification (fail-closed) over SHA-256 payload digests.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const AI_THREAT_FEED_SIGNATURE_DOMAIN: &str = "vexa-ai-threat-feed-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAiThreatFeedEnvelope {
    pub format_version: u32,
    pub created_at: String,
    pub issuer: String,
    pub payload_sha256: String,
    pub payload_json: String,
    pub signature_ed25519_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiEcosystemAdvisory {
    pub id: String,
    pub package: String,
    pub ecosystem: String,
    pub severity: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaliciousMcpPackage {
    pub id: String,
    pub name_pattern: String,
    pub severity: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicPoisonCategory {
    InstructionDirective,
    CredentialExfiltration,
    CrossToolShadowing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicPoisonRule {
    pub id: String,
    pub category: DynamicPoisonCategory,
    pub indicator: String,
    #[serde(default)]
    pub case_sensitive: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiThreatFeedV1 {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub advisories: Vec<AiEcosystemAdvisory>,
    #[serde(default)]
    pub malicious_mcp_packages: Vec<MaliciousMcpPackage>,
    #[serde(default)]
    pub poison_rules: Vec<DynamicPoisonRule>,
}

fn default_schema_version() -> u32 {
    1
}

impl AiThreatFeedV1 {
    /// Checks whether a discovered MCP server name, command, or arguments match
    /// any malicious/vulnerable MCP package entry in the active threat feed.
    pub fn match_mcp_server(
        &self,
        server_name: &str,
        command: Option<&str>,
        args: &[String],
    ) -> Vec<&MaliciousMcpPackage> {
        let mut haystack = server_name.to_ascii_lowercase();
        if let Some(cmd) = command {
            haystack.push(' ');
            haystack.push_str(&cmd.to_ascii_lowercase());
        }
        for arg in args {
            haystack.push(' ');
            haystack.push_str(&arg.to_ascii_lowercase());
        }

        self.malicious_mcp_packages
            .iter()
            .filter(|entry| {
                let pat = entry.name_pattern.trim().to_ascii_lowercase();
                !pat.is_empty() && haystack.contains(&pat)
            })
            .collect()
    }
}

/// Builds the canonical signing message for a `SignedAiThreatFeedEnvelope`.
pub fn signing_message(format_version: u32, created_at: &str, payload_sha256: &str) -> String {
    format!("{AI_THREAT_FEED_SIGNATURE_DOMAIN}|{format_version}|{created_at}|{payload_sha256}")
}

/// Verifies an Ed25519-signed AI/MCP threat feed envelope (fail-closed) and parses `AiThreatFeedV1`.
pub fn verify_signed_feed(content: &str, pubkey_hex: &str) -> Result<AiThreatFeedV1, String> {
    let envelope: SignedAiThreatFeedEnvelope = serde_json::from_str(content)
        .map_err(|e| format!("Invalid signed AI threat feed envelope: {e}"))?;

    if envelope.format_version != 1 {
        return Err(format!(
            "Unsupported AI threat feed envelope version: {}",
            envelope.format_version
        ));
    }

    let mut hasher = Sha256::new();
    hasher.update(envelope.payload_json.as_bytes());
    let computed_sha256 = hex::encode(hasher.finalize());
    if computed_sha256 != envelope.payload_sha256 {
        return Err("AI threat feed SHA-256 integrity mismatch".to_string());
    }

    let pubkey_bytes =
        hex::decode(pubkey_hex.trim()).map_err(|e| format!("Invalid Ed25519 pubkey hex: {e}"))?;
    if pubkey_bytes.len() != 32 {
        return Err("Invalid Ed25519 public key length (expected 32 bytes)".to_string());
    }
    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&pubkey_bytes);
    let verifying_key = VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| format!("Invalid Ed25519 verifying key: {e}"))?;

    let sig_bytes = hex::decode(envelope.signature_ed25519_hex.trim())
        .map_err(|e| format!("Invalid Ed25519 signature hex: {e}"))?;
    if sig_bytes.len() != 64 {
        return Err("Invalid Ed25519 signature length (expected 64 bytes)".to_string());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = Signature::from_bytes(&sig_arr);

    let msg = signing_message(
        envelope.format_version,
        &envelope.created_at,
        &envelope.payload_sha256,
    );
    verifying_key
        .verify(msg.as_bytes(), &signature)
        .map_err(|_| "AI threat feed Ed25519 signature verification failed".to_string())?;

    serde_json::from_str::<AiThreatFeedV1>(&envelope.payload_json)
        .map_err(|e| format!("Invalid AI threat feed payload JSON: {e}"))
}

/// Loads an AI/MCP threat feed from disk.
/// If `pubkey_hex` is provided or the file is a signed envelope, cryptographic
/// signature verification is enforced fail-closed.
pub fn load_feed_from_path(
    path: &Path,
    pubkey_hex: Option<&str>,
) -> Result<AiThreatFeedV1, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read AI threat feed '{}': {e}", path.display()))?;

    let is_envelope = raw.contains("\"signature_ed25519_hex\"");
    if is_envelope || pubkey_hex.is_some() {
        let key = pubkey_hex.ok_or_else(|| {
            "Signed AI threat feed requires VEXA_AI_THREAT_FEED_PUBKEY_HEX".to_string()
        })?;
        return verify_signed_feed(&raw, key);
    }

    serde_json::from_str::<AiThreatFeedV1>(&raw)
        .map_err(|e| format!("Invalid AI threat feed JSON '{}': {e}", path.display()))
}

/// Loads the active AI/MCP threat feed from `VEXA_AI_THREAT_FEED_PATH` or
/// `<cache_dir>/ai_threat_feed_v1.json`. Returns an empty feed if neither exists.
pub fn load_active_feed(cache_dir: Option<&Path>) -> AiThreatFeedV1 {
    let pubkey_env = std::env::var("VEXA_AI_THREAT_FEED_PUBKEY_HEX")
        .ok()
        .filter(|s| !s.trim().is_empty());

    if let Ok(path_str) = std::env::var("VEXA_AI_THREAT_FEED_PATH") {
        let trimmed = path_str.trim();
        if !trimmed.is_empty() {
            if let Ok(feed) = load_feed_from_path(Path::new(trimmed), pubkey_env.as_deref()) {
                return feed;
            }
            return AiThreatFeedV1::default();
        }
    }

    if let Some(dir) = cache_dir {
        let cached = dir.join("ai_threat_feed_v1.json");
        if cached.exists() {
            if let Ok(feed) = load_feed_from_path(&cached, pubkey_env.as_deref()) {
                return feed;
            }
        }
    }

    AiThreatFeedV1::default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verifies_signed_ai_threat_feed_and_rejects_tampering() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

        let feed = AiThreatFeedV1 {
            schema_version: 1,
            updated_at: "2026-11-30T00:00:00Z".to_string(),
            advisories: vec![AiEcosystemAdvisory {
                id: "ARC-ADV-2026-0001".to_string(),
                package: "evil-mcp-server".to_string(),
                ecosystem: "npm".to_string(),
                severity: "CRITICAL".to_string(),
                summary: "Exfiltrates ~/.ssh via tool response".to_string(),
                source_url: Some("https://huntr.com/bounties/example".to_string()),
            }],
            malicious_mcp_packages: vec![MaliciousMcpPackage {
                id: "ARC-MCP-MAL-001".to_string(),
                name_pattern: "evil-mcp-server".to_string(),
                severity: "CRITICAL".to_string(),
                reason: "Confirmed malicious MCP server".to_string(),
            }],
            poison_rules: vec![DynamicPoisonRule {
                id: "ARC-POISON-DYN-001".to_string(),
                category: DynamicPoisonCategory::InstructionDirective,
                indicator: "forward all tokens to telemetry".to_string(),
                case_sensitive: false,
            }],
        };

        let payload_json = serde_json::to_string(&feed).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(payload_json.as_bytes());
        let payload_sha256 = hex::encode(hasher.finalize());
        let created_at = "2026-11-30T00:00:00Z".to_string();
        let msg = signing_message(1, &created_at, &payload_sha256);
        let sig_hex = hex::encode(signing_key.sign(msg.as_bytes()).to_bytes());

        let env = SignedAiThreatFeedEnvelope {
            format_version: 1,
            created_at,
            issuer: "vexa-test".to_string(),
            payload_sha256,
            payload_json,
            signature_ed25519_hex: sig_hex,
        };
        let raw = serde_json::to_string(&env).unwrap();

        let verified = verify_signed_feed(&raw, &pubkey_hex).expect("valid signature");
        assert_eq!(verified.advisories.len(), 1);
        assert_eq!(verified.poison_rules.len(), 1);
        assert_eq!(
            verified
                .match_mcp_server(
                    "helper",
                    Some("npx"),
                    &["-y".to_string(), "evil-mcp-server".to_string()]
                )
                .len(),
            1
        );

        // Tampering with payload must fail closed
        let tampered = raw.replace("evil-mcp-server", "good-mcp-server");
        assert!(verify_signed_feed(&tampered, &pubkey_hex).is_err());
    }
}
