//! OpenAEVC Extension Contract (spec/extensions.md): wire messages and framing, the reference
//! process host used by the runtime, and a helper for writing extensions in Rust.
#![forbid(unsafe_code)]

pub mod adapter;
pub mod artifact;
pub mod host;
pub mod replay;
pub mod server;
#[cfg(feature = "wasm")]
mod wasm;
pub mod wire;
