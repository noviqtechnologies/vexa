#![forbid(unsafe_code)]

//! Local filesystem & environment loader for the Ed25519-verifiable AI & MCP Threat
//! Intelligence Feed (`ARC-ADV-*`).
//!
//! Pure schema types and Ed25519 verification live in `vexa_schema::ai_threat_feed`
//! and are re-exported here.

pub use vexa_schema::ai_threat_feed::*;

use std::fs;
use std::path::Path;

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
