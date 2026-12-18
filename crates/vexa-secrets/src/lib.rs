#![forbid(unsafe_code)]

//! Unified pure-Rust, sans-I/O secret detection, Shannon entropy, credential masking,
//! rich rule metadata, and optional AST comment/docstring suppression.

pub mod engine;
pub mod entropy;
pub mod verify;

pub use engine::{detector_metadata, mask_secret, SecretFinding, SecretRuleMeta, SecretScanEngine};
pub use entropy::{normalized_entropy, shannon_entropy};
#[cfg(feature = "verify")]
pub use verify::verify_secret;
pub use verify::{
    build_verification_spec, ProbeMethod, VerificationResult, VerificationSpec, VerificationStatus,
};
