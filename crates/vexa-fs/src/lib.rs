#![forbid(unsafe_code)]

//! Workstation-only, cross-OS (Linux/macOS/Windows) filesystem guards, MCP config
//! discovery, local threat-feed loading, and cache/credentials path resolution.
//!
//! Never imported by `vexa-sca-cloud` zero-retention cloud services.

pub mod ai_bom;
pub mod ai_threat_feed;
pub mod fs_guard;
pub mod paths;
