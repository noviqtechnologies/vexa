#![forbid(unsafe_code)]

//! Contract-first, sans-I/O schemas, wire DTOs, OpenVEX/PURL builders, CVSS/CNA/MAL
//! scoring primitives, AI taxonomy, and cryptographic signing envelopes shared across
//! `vexa-sca`, `vexa-arc`, `vexa-cloud-api`, and `vexa-indexer-jobs`.
//!
//! Invariant: this crate must never depend on AST parsers, `std::fs`, `std::process`,
//! or HTTP clients.

pub mod ai_taxonomy;
pub mod ai_threat_feed;
pub mod arc_policy;
pub mod cna_v5;
pub mod cvss;
pub mod facts;
pub mod malware;
pub mod model_policy;
pub mod openvex;
