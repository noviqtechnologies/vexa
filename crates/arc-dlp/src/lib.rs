#![forbid(unsafe_code)]

pub mod ast_pattern;
pub mod detector {
    pub use vexa_core::secret_engine::*;
}
pub mod entropy {
    pub use vexa_core::entropy::*;
}
pub mod mcp_poison;
pub mod sanitizer;
pub mod vault;

pub use ast_pattern::{AstPatternCategory, AstPatternEngine, AstPatternFinding};
pub use detector::{SecretFinding, SecretScanEngine};
pub use entropy::{normalized_entropy, shannon_entropy};
pub use mcp_poison::{
    scan_mcp_tools_json, scan_mcp_tools_value, McpPoisonCategory, McpPoisonFinding,
};
pub use sanitizer::{sanitize_inbound_text, spotlight_untrusted_content};
pub use vault::{LocalPseudonymizationVault, VaultSecretToken};
