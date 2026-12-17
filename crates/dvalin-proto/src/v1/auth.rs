//! `Ed25519` public key, signature, and scoped capability token wire types.

use core::fmt;

use dvalin_core::{ActorId, CapabilityScope};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ProtoError;

fn encode_hex_slice(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(LUT[usize::from(byte >> 4)]));
        out.push(char::from(LUT[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex_nibble(byte: u8) -> Result<u8, ProtoError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ProtoError::InvalidCryptoEncoding(format!(
            "invalid hex byte 0x{byte:02x}"
        ))),
    }
}

fn decode_fixed_hex<const N: usize>(hex: &str) -> Result<[u8; N], ProtoError> {
    let expected_chars = N * 2;
    if hex.len() != expected_chars {
        return Err(ProtoError::InvalidCryptoEncoding(format!(
            "expected {expected_chars} hex characters, got {}",
            hex.len()
        )));
    }
    let raw = hex.as_bytes();
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(raw[idx * 2])?;
        let lo = decode_hex_nibble(raw[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// 32-byte `Ed25519` verifying public key serialized as 64-char lowercase hex.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ed25519PublicKey([u8; 32]);

impl Ed25519PublicKey {
    /// Wraps raw 32-byte `Ed25519` public key material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the public key as lowercase hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex_slice(&self.0)
    }

    /// Parses a 64-character hex public key.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCryptoEncoding`] on invalid length or non-hex input.
    pub fn from_hex(hex: &str) -> Result<Self, ProtoError> {
        decode_fixed_hex::<32>(hex).map(Self)
    }
}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519PublicKey({})", self.to_hex())
    }
}

impl Serialize for Ed25519PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Ed25519PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex = String::deserialize(deserializer)?;
        Self::from_hex(&hex).map_err(serde::de::Error::custom)
    }
}

/// 64-byte `Ed25519` signature serialized as 128-char lowercase hex.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ed25519Signature([u8; 64]);

impl Ed25519Signature {
    /// Wraps raw 64-byte `Ed25519` signature material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 64-byte signature.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Formats the signature as lowercase hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex_slice(&self.0)
    }

    /// Parses a 128-character hex signature.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCryptoEncoding`] on invalid length or non-hex input.
    pub fn from_hex(hex: &str) -> Result<Self, ProtoError> {
        decode_fixed_hex::<64>(hex).map(Self)
    }
}

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Signature({}..)", &self.to_hex()[..16])
    }
}

impl Serialize for Ed25519Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Ed25519Signature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex = String::deserialize(deserializer)?;
        Self::from_hex(&hex).map_err(serde::de::Error::custom)
    }
}

/// Unsigned capability token claims issued to a human engineer or coding agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityTokenPayload {
    /// Unique token identifier (for audit correlation and revocation).
    pub token_id: String,
    /// Issuing authority identity.
    pub issuer: ActorId,
    /// Authenticated client or sub-agent subject identity.
    pub subject: ActorId,
    /// Subject's `Ed25519` public key authorized to present proof-of-possession.
    pub subject_public_key: Ed25519PublicKey,
    /// Least-privilege repository, permission, and subtree prefix scope.
    pub scope: CapabilityScope,
    /// Token issuance timestamp in milliseconds since Unix epoch.
    pub issued_at_ms: i64,
    /// Optional earliest valid timestamp (`nbf`) in milliseconds since Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_ms: Option<i64>,
    /// Token expiration timestamp in milliseconds since Unix epoch.
    pub expires_at_ms: i64,
}

/// Header carrying the client proof-of-possession Unix epoch millisecond timestamp.
pub const POP_TIMESTAMP_HEADER: &str = "x-dvalin-pop-timestamp";

/// Header carrying the hex-encoded 64-byte `Ed25519` proof-of-possession signature.
pub const POP_SIGNATURE_HEADER: &str = "x-dvalin-pop-signature";

/// Maximum allowed clock skew in milliseconds for `Ed25519` proof-of-possession timestamps.
pub const MAX_POP_CLOCK_SKEW_MS: i64 = 60_000;

/// Constructs the canonical byte payload signed for HTTP `Ed25519` proof-of-possession.
#[must_use]
pub fn canonical_pop_signing_bytes(
    method: &str,
    path: &str,
    token_id: &str,
    timestamp_ms: i64,
) -> Vec<u8> {
    format!(
        "dvalin:pop:v1\0{}\0{path}\0{token_id}\0{timestamp_ms}",
        method.to_ascii_uppercase()
    )
    .into_bytes()
}

/// Signed capability token envelope transmitted in `Authorization` headers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCapabilityToken {
    /// Protocol wire version (`1`).
    pub version: u32,
    /// Token claims signed by the issuer's `Ed25519` private key.
    pub payload: CapabilityTokenPayload,
    /// Issuer `Ed25519` signature over canonical serialized `payload`.
    pub signature: Ed25519Signature,
}
