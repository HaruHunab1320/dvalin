//! Versioned wire protocol, capability tokens, and CLI JSON/NDJSON schemas for Dvalin.

pub mod v1;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current canonical wire protocol version (`v1`).
pub const PROTOCOL_VERSION: u32 = 1;

/// Supported protocol wire versions.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireVersion {
    /// Initial stable Dvalin wire protocol (`v1`).
    V1 = 1,
}

/// Errors produced while validating or framing `dvalin-proto` messages.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtoError {
    /// Protocol framing or encoding failed.
    #[error("protocol framing error: {0}")]
    InvalidFrame(String),

    /// Unsupported wire protocol version.
    #[error("unsupported wire protocol version: {0}")]
    UnsupportedVersion(u32),

    /// Cryptographic key or signature encoding was malformed.
    #[error("invalid cryptographic encoding: {0}")]
    InvalidCryptoEncoding(String),
}
