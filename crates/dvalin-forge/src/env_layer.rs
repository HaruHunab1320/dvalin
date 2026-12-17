//! Shared, trust-tier-isolated host environment layer cache (`EnvLayerCache`) hydrated via `CoW`.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use dvalin_core::{BlobId, DvalinError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

const DIGEST_LEN: usize = 32;
const HEX_LEN: usize = 64;

/// Default maximum disk budget (`16 GiB`) enforced by [`EnvLayerCache`](crate::env_layer).
pub const DEFAULT_MAX_ENV_LAYER_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Domain separation prefix mixed into deterministic [`EnvLayerKey`] digests.
pub const ENV_LAYER_DOMAIN_PREFIX: &[u8] = b"dvalin:forge:env-layer:v1\0";

/// Structured errors returned by environment layer key computation, installation, and hydration.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EnvLayerError {
    /// Invalid environment layer specification, mount pattern, or key format.
    #[error("invalid environment layer configuration: {0}")]
    InvalidConfig(String),

    /// Filesystem I/O failure managing cached environment layers.
    #[error("env layer I/O error during {operation} on `{path}`: {source}")]
    Io {
        /// Human-readable operation description.
        operation: &'static str,
        /// Filesystem path involved in the failure.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON metadata serialization or deserialization failure.
    #[error("env layer metadata serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Propagated `dvalin-core` CAS or domain error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Propagated `CoW` workspace or symlink validation error.
    #[error(transparent)]
    Workspace(#[from] dvalin_workspace::WorkspaceError),

    /// Sandboxed installation command runner error.
    #[error(transparent)]
    Worker(#[from] crate::sandbox::WorkerError),

    /// Layer `install_command` failed, timed out, or failed to produce expected mount paths.
    #[error("env layer `{layer}` install failed: {reason}")]
    InstallFailed {
        /// Layer name from `[env_layers.<name>]`.
        layer: String,
        /// Process exit code if available.
        exit_code: Option<i32>,
        /// `true` if terminated due to timeout.
        timed_out: bool,
        /// Failure summary.
        reason: String,
    },

    /// A symlink inside a captured or hydrated mount path points outside the workspace root.
    #[error("env layer `{layer}` rejected escaping symlink `{path}`: {reason}")]
    SymlinkEscape {
        /// Layer name.
        layer: String,
        /// Rejecting symlink path.
        path: String,
        /// Violation detail.
        reason: String,
    },

    /// Single layer exceeds configured `max_env_layer_bytes` disk quota.
    #[error("env layer `{layer}` exceeds disk quota ({layer_bytes} > {max_bytes} bytes)")]
    QuotaExceeded {
        /// Layer name.
        layer: String,
        /// Realized uncompressed size in bytes.
        layer_bytes: u64,
        /// Configured quota ceiling.
        max_bytes: u64,
    },

    /// Blocking background task panicked or failed to join.
    #[error("env layer background task failed: {0}")]
    TaskJoin(String),
}

/// Deterministic 32-byte `BLAKE3` digest identifying a cached environment layer build.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvLayerKey([u8; DIGEST_LEN]);

impl EnvLayerKey {
    /// Wraps a raw 32-byte digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    /// Converts this key into a [`BlobId`] representation for [`ActionKey`](crate::action_cache::ActionKey) binding.
    #[must_use]
    pub const fn as_blob_id(&self) -> BlobId {
        BlobId::from_bytes(self.0)
    }

    /// Formats this key as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(HEX_LEN);
        for &byte in &self.0 {
            out.push(char::from(LUT[usize::from(byte >> 4)]));
            out.push(char::from(LUT[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// Parses a 64-character hexadecimal string into an [`EnvLayerKey`].
    ///
    /// # Errors
    ///
    /// Returns [`EnvLayerError::InvalidConfig`] if `hex` is not valid 64-char hex.
    pub fn from_hex(hex: &str) -> Result<Self, EnvLayerError> {
        if hex.len() != HEX_LEN {
            return Err(EnvLayerError::InvalidConfig(format!(
                "invalid env layer key hex length: expected {HEX_LEN}, got {}",
                hex.len()
            )));
        }
        let raw = hex.as_bytes();
        let mut out = [0u8; DIGEST_LEN];
        let (pairs, _) = raw.as_chunks::<2>();
        for (i, pair) in pairs.iter().enumerate() {
            let hi = decode_nibble(pair[0]).ok_or_else(|| {
                EnvLayerError::InvalidConfig(format!("invalid hex digit in env layer key `{hex}`"))
            })?;
            let lo = decode_nibble(pair[1]).ok_or_else(|| {
                EnvLayerError::InvalidConfig(format!("invalid hex digit in env layer key `{hex}`"))
            })?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl From<[u8; DIGEST_LEN]> for EnvLayerKey {
    fn from(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for EnvLayerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnvLayerKey({})", self.to_hex())
    }
}

impl fmt::Display for EnvLayerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for EnvLayerKey {
    type Err = EnvLayerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for EnvLayerKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for EnvLayerKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex = String::deserialize(deserializer)?;
        Self::from_hex(&hex).map_err(serde::de::Error::custom)
    }
}
