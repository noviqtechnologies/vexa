#![forbid(unsafe_code)]

//! Canonical Ed25519 + RFC 8785 JCS signing domain constants and helpers for Vexa Arc policies.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub const POLICY_SIGNATURE_DOMAIN: &[u8] = b"VEXA-ARC-POLICY-V1\0";
pub const POLICY_REV_DOMAIN: &[u8] = b"VEXA-ARC-POLICY-REV-V1\0";
pub const KEY_ROTATION_SIGNATURE_DOMAIN: &[u8] = b"VEXA-ARC-KEY-ROTATION-V1\0";

/// Builds the canonical domain-separated RFC 8785 JCS signing payload for an Arc policy bundle.
pub fn build_policy_signing_message(
    format_version: u32,
    algorithm: &str,
    key_id: &str,
    sequence: u64,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    payload: &serde_json::Value,
) -> Result<Vec<u8>, String> {
    let canonical = serde_jcs::to_vec(&serde_json::json!({
        "format_version": format_version,
        "algorithm": algorithm,
        "key_id": key_id,
        "sequence": sequence,
        "issued_at_unix_ms": issued_at_unix_ms,
        "expires_at_unix_ms": expires_at_unix_ms,
        "payload": payload,
    }))
    .map_err(|e| format!("failed to canonicalize Arc policy payload via RFC 8785 JCS: {e}"))?;

    let mut msg = Vec::with_capacity(POLICY_SIGNATURE_DOMAIN.len() + canonical.len());
    msg.extend_from_slice(POLICY_SIGNATURE_DOMAIN);
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

/// Verifies an Ed25519 signature over a domain-separated Arc policy signing message.
pub fn verify_policy_signature(
    message: &[u8],
    public_key_bytes: &[u8],
    signature_hex: &str,
) -> Result<(), String> {
    let key_arr: [u8; 32] = public_key_bytes
        .try_into()
        .map_err(|_| "Ed25519 public key must be exactly 32 bytes".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))?;
    let sig_bytes = hex::decode(signature_hex.trim())
        .map_err(|e| format!("invalid Ed25519 signature hex: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Ed25519 signature must be exactly 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify(message, &signature)
        .map_err(|_| "Arc policy Ed25519 signature verification failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn policy_jcs_signing_roundtrip_and_domain_separation() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let payload = serde_json::json!({ "b": 2, "a": 1 });

        let msg1 =
            build_policy_signing_message(1, "ed25519", "k1", 7, 1000, 2000, &payload).unwrap();
        // JCS must produce identical bytes regardless of JSON key order
        let payload_reordered = serde_json::json!({ "a": 1, "b": 2 });
        let msg2 =
            build_policy_signing_message(1, "ed25519", "k1", 7, 1000, 2000, &payload_reordered)
                .unwrap();
        assert_eq!(msg1, msg2);
        assert!(msg1.starts_with(POLICY_SIGNATURE_DOMAIN));

        let sig_hex = hex::encode(sk.sign(&msg1).to_bytes());
        assert!(verify_policy_signature(&msg1, &pk, &sig_hex).is_ok());

        // Tampered sequence must fail closed
        let tampered =
            build_policy_signing_message(1, "ed25519", "k1", 8, 1000, 2000, &payload).unwrap();
        assert!(verify_policy_signature(&tampered, &pk, &sig_hex).is_err());
    }
}
