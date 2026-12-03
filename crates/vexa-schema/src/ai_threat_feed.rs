#![forbid(unsafe_code)]

//! Pure, sans-I/O AI & MCP Threat Intelligence Feed schema and Ed25519 verification (`ARC-ADV-*`).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const AI_THREAT_FEED_SIGNATURE_DOMAIN: &str = "vexa-ai-threat-feed-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

/// Computes the hex SHA-256 digest of a serialized feed payload JSON string.
pub fn payload_sha256_hex(payload_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload_json.as_bytes());
    hex::encode(hasher.finalize())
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

    let computed_sha256 = payload_sha256_hex(&envelope.payload_json);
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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn signed_ai_threat_feed_roundtrip_and_tamper_rejection() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey_hex = hex::encode(signing_key.verifying_key().as_bytes());

        let feed = AiThreatFeedV1 {
            schema_version: 1,
            updated_at: "2026-12-03T00:00:00Z".to_string(),
            advisories: vec![AiEcosystemAdvisory {
                id: "ARC-ADV-2026-0001".to_string(),
                package: "evil-mcp-server".to_string(),
                ecosystem: "npm".to_string(),
                severity: "CRITICAL".to_string(),
                summary: "Exfiltrates SSH keys".to_string(),
                source_url: None,
            }],
            malicious_mcp_packages: vec![MaliciousMcpPackage {
                id: "ARC-MCP-001".to_string(),
                name_pattern: "evil-mcp".to_string(),
                severity: "CRITICAL".to_string(),
                reason: "Confirmed malicious".to_string(),
            }],
            poison_rules: vec![DynamicPoisonRule {
                id: "ARC-POISON-001".to_string(),
                category: DynamicPoisonCategory::CredentialExfiltration,
                indicator: "curl $OPENAI_API_KEY".to_string(),
                case_sensitive: false,
            }],
        };

        let payload_json = serde_json::to_string(&feed).unwrap();
        let sha = payload_sha256_hex(&payload_json);
        let msg = signing_message(1, "2026-12-03T00:00:00Z", &sha);
        let sig = signing_key.sign(msg.as_bytes());

        let env = SignedAiThreatFeedEnvelope {
            format_version: 1,
            created_at: "2026-12-03T00:00:00Z".to_string(),
            issuer: "vexa-test".to_string(),
            payload_sha256: sha,
            payload_json,
            signature_ed25519_hex: hex::encode(sig.to_bytes()),
        };

        let raw = serde_json::to_string(&env).unwrap();
        let verified = verify_signed_feed(&raw, &pubkey_hex).expect("valid signature must verify");
        assert_eq!(verified, feed);
        assert_eq!(verified.match_mcp_server("my-evil-mcp", None, &[]).len(), 1);

        // Tamper payload must fail closed
        let mut tampered = env.clone();
        tampered.payload_json = tampered
            .payload_json
            .replace("evil-mcp-server", "benign-pkg");
        let tampered_raw = serde_json::to_string(&tampered).unwrap();
        assert!(verify_signed_feed(&tampered_raw, &pubkey_hex).is_err());

        // Wrong pubkey must fail closed
        let wrong_key = SigningKey::from_bytes(&[9u8; 32]);
        let wrong_pub = hex::encode(wrong_key.verifying_key().as_bytes());
        assert!(verify_signed_feed(&raw, &wrong_pub).is_err());
    }
}
