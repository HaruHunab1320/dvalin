//! Domain-separated BLAKE3 object identifiers and incremental blob hashing.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{DvalinError, Result};

/// BLAKE3 domain separation prefix for file blob payloads (`v1`).
pub const BLOB_DOMAIN_PREFIX: &[u8] = b"dvalin:blob:v1\0";

/// BLAKE3 domain separation prefix for canonical directory tree encodings (`v1`).
pub const TREE_DOMAIN_PREFIX: &[u8] = b"dvalin:tree:v1\0";

/// BLAKE3 domain separation prefix for canonical changeset encodings (`v1`).
pub const CHANGESET_DOMAIN_PREFIX: &[u8] = b"dvalin:changeset:v1\0";

/// BLAKE3 domain separation prefix reserved for CI Action Cache keys (`v1`).
pub const ACTION_DOMAIN_PREFIX: &[u8] = b"dvalin:action:v1\0";

const DIGEST_LEN: usize = 32;
const HEX_LEN: usize = 64;

fn hash_with_domain(domain_prefix: &[u8], payload: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain_prefix);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn encode_hex(bytes: &[u8; DIGEST_LEN]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(HEX_LEN);
    for &byte in bytes {
        out.push(char::from(LUT[usize::from(byte >> 4)]));
        out.push(char::from(LUT[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex_nibble(byte: u8) -> core::result::Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{byte:02x}")),
    }
}

fn decode_hex(input: &str) -> Result<[u8; DIGEST_LEN]> {
    if input.len() != HEX_LEN {
        return Err(DvalinError::InvalidHexDigest {
            input: input.to_owned(),
            reason: format!("expected {HEX_LEN} hex characters, got {}", input.len()),
        });
    }

    let raw = input.as_bytes();
    let mut out = [0u8; DIGEST_LEN];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi_byte = raw[idx * 2];
        let lo_byte = raw[idx * 2 + 1];
        let hi = decode_hex_nibble(hi_byte).map_err(|reason| DvalinError::InvalidHexDigest {
            input: input.to_owned(),
            reason,
        })?;
        let lo = decode_hex_nibble(lo_byte).map_err(|reason| DvalinError::InvalidHexDigest {
            input: input.to_owned(),
            reason,
        })?;
        *slot = (hi << 4) | lo;
    }

    Ok(out)
}

macro_rules! define_digest_id {
    (
        $(#[$meta:meta])*
        $name:ident
    ) => {
        $(#[$meta])*
        #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; DIGEST_LEN]);

        impl $name {
            /// Wraps a raw 32-byte digest.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
                Self(bytes)
            }

            /// Returns the underlying 32-byte digest slice.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
                &self.0
            }

            /// Formats this digest as a 64-character lowercase hex string.
            #[must_use]
            pub fn to_hex(&self) -> String {
                encode_hex(&self.0)
            }

            /// Parses a 64-character hexadecimal string into a digest identifier.
            ///
            /// # Errors
            ///
            /// Returns [`DvalinError::InvalidHexDigest`] if `hex` is not 64 valid hex characters.
            pub fn from_hex(hex: &str) -> Result<Self> {
                decode_hex(hex).map(Self)
            }

            /// Wraps an arbitrary byte slice after checking its length equals 32 bytes.
            ///
            /// # Errors
            ///
            /// Returns [`DvalinError::InvalidDigest`] if `slice.len() != 32`.
            pub fn try_from_slice(slice: &[u8]) -> Result<Self> {
                let bytes: [u8; DIGEST_LEN] = slice
                    .try_into()
                    .map_err(|_| DvalinError::InvalidDigest { actual: slice.len() })?;
                Ok(Self(bytes))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl FromStr for $name {
            type Err = DvalinError;

            fn from_str(s: &str) -> Result<Self> {
                Self::from_hex(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let hex = String::deserialize(deserializer)?;
                Self::from_hex(&hex).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_digest_id! {
    /// Content-addressed identifier of an immutable file blob (`dvalin:blob:v1\0`).
    ///
    /// # Examples
    ///
    /// ```
    /// use dvalin_core::BlobId;
    ///
    /// let id = BlobId::hash_bytes(b"hello dvalin");
    /// let parsed: BlobId = id.to_hex().parse()?;
    /// assert_eq!(id, parsed);
    /// # Ok::<(), dvalin_core::DvalinError>(())
    /// ```
    BlobId
}

define_digest_id! {
    /// Content-addressed identifier of a canonical directory [`Tree`](crate::Tree) (`dvalin:tree:v1\0`).
    ///
    /// # Examples
    ///
    /// ```
    /// use dvalin_core::TreeId;
    ///
    /// let id = TreeId::hash_canonical(b"DVTR\x00\x01\x00\x00\x00\x00");
    /// assert_eq!(id.to_hex().len(), 64);
    /// ```
    TreeId
}

define_digest_id! {
    /// Content-addressed identifier of an immutable [`Changeset`](crate::Changeset) (`dvalin:changeset:v1\0`).
    ///
    /// # Examples
    ///
    /// ```
    /// use dvalin_core::ChangesetId;
    ///
    /// let id = ChangesetId::hash_canonical(b"canonical-changeset-body");
    /// let round_trip = ChangesetId::from_hex(&id.to_string())?;
    /// assert_eq!(id, round_trip);
    /// # Ok::<(), dvalin_core::DvalinError>(())
    /// ```
    ChangesetId
}

impl BlobId {
    /// Computes the domain-separated BLAKE3 identifier for a raw file payload.
    #[must_use]
    pub fn hash_bytes(bytes: &[u8]) -> Self {
        Self(hash_with_domain(BLOB_DOMAIN_PREFIX, bytes))
    }
}

impl TreeId {
    /// Computes the domain-separated BLAKE3 identifier for canonical tree bytes.
    #[must_use]
    pub fn hash_canonical(canonical_tree_bytes: &[u8]) -> Self {
        Self(hash_with_domain(TREE_DOMAIN_PREFIX, canonical_tree_bytes))
    }
}

impl ChangesetId {
    /// Computes the domain-separated BLAKE3 identifier for canonical changeset bytes.
    #[must_use]
    pub fn hash_canonical(canonical_changeset_bytes: &[u8]) -> Self {
        Self(hash_with_domain(
            CHANGESET_DOMAIN_PREFIX,
            canonical_changeset_bytes,
        ))
    }
}

/// Streaming incremental BLAKE3 hasher pre-seeded with [`BLOB_DOMAIN_PREFIX`].
///
/// Allows storage and workspace callers to hash large payloads chunk-by-chunk
/// without holding entire files in memory.
#[derive(Clone, Debug)]
pub struct BlobHasher {
    inner: blake3::Hasher,
}

impl BlobHasher {
    /// Creates a new streaming blob hasher initialized with [`BLOB_DOMAIN_PREFIX`].
    #[must_use]
    pub fn new() -> Self {
        let mut inner = blake3::Hasher::new();
        inner.update(BLOB_DOMAIN_PREFIX);
        Self { inner }
    }

    /// Feeds the next chunk of raw file bytes into the digest state.
    pub fn update(&mut self, chunk: &[u8]) {
        self.inner.update(chunk);
    }

    /// Finalizes the incremental digest into a [`BlobId`].
    #[must_use]
    pub fn finalize(&self) -> BlobId {
        BlobId(*self.inner.finalize().as_bytes())
    }
}

impl Default for BlobHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Tagged CAS object identifier covering both blobs and canonical directory trees.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum ObjectId {
    /// Immutable file payload or symlink target blob.
    Blob(BlobId),
    /// Immutable canonical directory Merkle node.
    Tree(TreeId),
}

impl ObjectId {
    /// Returns the raw 32-byte digest regardless of object kind.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        match self {
            Self::Blob(id) => id.as_bytes(),
            Self::Tree(id) => id.as_bytes(),
        }
    }

    /// Formats the underlying 32-byte digest as a 64-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        match self {
            Self::Blob(id) => id.to_hex(),
            Self::Tree(id) => id.to_hex(),
        }
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blob(id) => write!(f, "blob:{id}"),
            Self::Tree(id) => write!(f, "tree:{id}"),
        }
    }
}
