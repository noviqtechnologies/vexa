#![forbid(unsafe_code)]

//! Feature-gated, pure-Rust, sans-I/O AST analyzers and AST context suppression
//! shared across `vexa-sca`, `vexa-arc`, and `vexa-sca-cloud`.

#[cfg(feature = "context")]
pub mod context;

#[cfg(feature = "go")]
pub mod go_ast;

#[cfg(feature = "js")]
pub mod js_ast;

#[cfg(feature = "python")]
pub mod py_ast;
