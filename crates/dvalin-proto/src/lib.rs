//! Versioned wire protocol and CLI schema definitions for Dvalin.

use thiserror::Error;

/// Wire protocol version identifier.
pub const PROTOCOL_VERSION: u32 = 1;

/// Placeholder error type for initial workspace bootstrap.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Protocol framing failure.
    #[error("protocol error: {0}")]
    InvalidFrame(String),
}
