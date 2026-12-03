#![forbid(unsafe_code)]

//! Sans-I/O, streaming pure-Rust Software Composition Analysis engine shared across
//! `vexa-sca` CLI, `vexa-arc`, and `vexa-sca-cloud` (GitHub App).
//!
//! Strict architectural invariants:
//! - Zero `std::fs`, zero `std::process::Command`, zero `reqwest`.
//! - Cross-OS path normalization (POSIX `/`) and LF/CRLF line-ending parity.
//! - Streaming zero-retention analysis: `analyze_source_file` extracts stripped metadata
//!   facts so raw source bytes can be dropped immediately after each file.

pub mod budget;
pub mod licenses;
pub mod parsers;
pub mod python_lock;
pub mod streaming;
