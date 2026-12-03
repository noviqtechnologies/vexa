#![forbid(unsafe_code)]

//! Thin backwards-compatibility facade re-exporting Vexa's modular shared crates:
//! - `vexa-schema`: sans-I/O wire DTOs, OpenVEX/PURL, CVSS, CNA v5, `MAL-*`, AI taxonomy, Ed25519/JCS signing
//! - `vexa-ast`: feature-gated JS/TS, Python, Go AST analyzers + AST context suppression
//! - `vexa-secrets`: unified secret detection, Shannon entropy, masking, rule metadata
//! - `vexa-sca-engine`: sans-I/O lockfile/manifest parsers, licenses, streaming zero-retention analyzer
//! - `vexa-fs`: workstation-only cross-OS filesystem guards, MCP discovery, paths, local feed loader

pub use vexa_ast::{context as ast_context, go_ast, js_ast, py_ast};
pub use vexa_fs::{ai_bom, ai_threat_feed, fs_guard, paths};
pub use vexa_sca_engine::{budget, licenses, parsers, python_lock, streaming};
pub use vexa_schema::{
    ai_taxonomy, arc_policy, cna_v5, cvss, facts, malware, model_policy, openvex,
};
pub use vexa_secrets::{engine as secret_engine, entropy};
