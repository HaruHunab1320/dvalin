//! Canonical directory Merkle tree structures and deterministic binary encoding.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{DvalinError, Result};
use crate::hash::{BlobId, TreeId};
use crate::path::validate_segment;

const TREE_CANONICAL_MAGIC: &[u8; 6] = b"DVTR\x00\x01";
const KIND_BLOB: u8 = 0x01;
const KIND_TREE: u8 = 0x02;
const KIND_SYMLINK: u8 = 0x03;

/// Canonical POSIX-compatible entry permission mode stored in [`TreeEntry`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
#[serde(rename_all = "snake_case")]
pub enum FileMode {
    /// Standard non-executable file (`0o100_644`).
    Regular = 0o100_644,
    /// Executable file (`0o100_755`).
    Executable = 0o100_755,
    /// Subdirectory tree node (`0o040_000`).
    Directory = 0o040_000,
    /// Symbolic link whose target path is stored in a blob (`0o120_000`).
    Symlink = 0o120_000,
}

impl FileMode {
    /// Encodes the mode as its canonical 32-bit unsigned integer value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Parses a canonical 32-bit mode value.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Serialization`] if `raw` is not one of the 4 canonical modes.
    pub const fn from_u32(raw: u32) -> Result<Self> {
        match raw {
            0o100_644 => Ok(Self::Regular),
            0o100_755 => Ok(Self::Executable),
            0o040_000 => Ok(Self::Directory),
            0o120_000 => Ok(Self::Symlink),
            _ => Err(DvalinError::Serialization(String::new())),
        }
    }
}

/// Content pointer stored inside a [`TreeEntry`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntryKind {
    /// File blob digest and uncompressed byte size.
    Blob {
        /// Content digest of the file payload.
        id: BlobId,
        /// Uncompressed byte length of the file payload.
        size: u64,
    },
    /// Subdirectory [`Tree`] digest.
    Tree {
        /// Content digest of the child directory tree.
        id: TreeId,
    },
    /// Symlink target stored as a UTF-8 blob digest.
    Symlink {
        /// Content digest of the symlink target string blob.
        target: BlobId,
    },
}

/// Single named entry inside a canonical [`Tree`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TreeEntry {
    /// Single path segment name (validated via [`validate_segment`]).
    pub name: String,
    /// Object kind and content hash.
    pub kind: EntryKind,
    /// Canonical permission mode matching `kind`.
    pub mode: FileMode,
}

impl TreeEntry {
    /// Constructs a validated [`TreeEntry`], checking segment safety and `mode` compatibility.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidPath`] for invalid entry names or
    /// [`DvalinError::InvalidTree`] when `mode` does not match `kind`.
    pub fn new(name: impl Into<String>, kind: EntryKind, mode: FileMode) -> Result<Self> {
        let name = name.into();
        validate_segment(&name)?;

        let valid_mode = match kind {
            EntryKind::Blob { .. } => matches!(mode, FileMode::Regular | FileMode::Executable),
            EntryKind::Tree { .. } => matches!(mode, FileMode::Directory),
            EntryKind::Symlink { .. } => matches!(mode, FileMode::Symlink),
        };
        if !valid_mode {
            return Err(DvalinError::InvalidTree(format!(
                "entry `{name}` has incompatible mode {mode:?} for kind {kind:?}"
            )));
        }

        Ok(Self { name, kind, mode })
    }
}

/// Canonical directory Merkle node keyed by strictly sorted UTF-8 entry names.
///
/// Two trees with identical entries always produce identical [`Tree::canonical_bytes`]
/// and [`Tree::compute_id`] regardless of insertion order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tree {
    entries: BTreeMap<String, TreeEntry>,
}

impl Tree {
    /// Creates an empty canonical directory tree.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Inserts or replaces a validated [`TreeEntry`] in canonical UTF-8 sorted order.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidPath`] or [`DvalinError::InvalidTree`] if `entry` is invalid.
    pub fn insert(&mut self, entry: TreeEntry) -> Result<()> {
        let validated = TreeEntry::new(entry.name, entry.kind, entry.mode)?;
        self.entries.insert(validated.name.clone(), validated);
        Ok(())
    }

    /// Looks up a child entry by exact segment name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&TreeEntry> {
        self.entries.get(name)
    }

    /// Iterates over child entries in deterministic UTF-8 byte order.
    pub fn entries(&self) -> impl Iterator<Item = &TreeEntry> {
        self.entries.values()
    }

    /// Returns the number of direct entries in this directory tree.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this directory tree contains zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Serializes this directory tree into its deterministic canonical binary representation.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Serialization`] if entry counts or entry names exceed canonical
    /// integer bounds.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let count = u32::try_from(self.entries.len()).map_err(|_| {
            DvalinError::Serialization("tree entry count exceeds u32::MAX".to_owned())
        })?;

        let mut out = Vec::with_capacity(TREE_CANONICAL_MAGIC.len() + 4 + self.entries.len() * 64);
        out.extend_from_slice(TREE_CANONICAL_MAGIC);
        out.extend_from_slice(&count.to_be_bytes());

        for entry in self.entries.values() {
            let name_bytes = entry.name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
                DvalinError::Serialization("tree entry name exceeds u16::MAX".to_owned())
            })?;
            out.extend_from_slice(&name_len.to_be_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&entry.mode.as_u32().to_be_bytes());

            match entry.kind {
                EntryKind::Blob { id, size } => {
                    out.push(KIND_BLOB);
                    out.extend_from_slice(id.as_bytes());
                    out.extend_from_slice(&size.to_be_bytes());
                }
                EntryKind::Tree { id } => {
                    out.push(KIND_TREE);
                    out.extend_from_slice(id.as_bytes());
                }
                EntryKind::Symlink { target } => {
                    out.push(KIND_SYMLINK);
                    out.extend_from_slice(target.as_bytes());
                }
            }
        }

        Ok(out)
    }

    /// Decodes a canonical binary [`Tree`] produced by [`Tree::canonical_bytes`].
    ///
    /// Enforces strictly ascending entry names, zero trailing bytes, and valid entry modes.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::Serialization`], [`DvalinError::InvalidPath`], or
    /// [`DvalinError::InvalidTree`] on malformed input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let mut cursor = ByteCursor::new(bytes);
        let magic = cursor.take(TREE_CANONICAL_MAGIC.len())?;
        if magic != TREE_CANONICAL_MAGIC {
            return Err(DvalinError::Serialization(
                "invalid canonical tree magic header".to_owned(),
            ));
        }

        let count = cursor.take_u32_be()?;
        let mut tree = Self::new();
        let mut prev_name: Option<String> = None;

        for _ in 0..count {
            let name_len = usize::from(cursor.take_u16_be()?);
            let name_raw = cursor.take(name_len)?;
            let name = core::str::from_utf8(name_raw)
                .map_err(|err| DvalinError::Serialization(format!("invalid UTF-8 name: {err}")))?
                .to_owned();

            if let Some(ref prev) = prev_name
                && &name <= prev
            {
                return Err(DvalinError::InvalidTree(format!(
                    "canonical tree entries are unsorted or duplicated at `{name}`"
                )));
            }
            prev_name = Some(name.clone());

            let raw_mode = cursor.take_u32_be()?;
            let mode = FileMode::from_u32(raw_mode).map_err(|_| {
                DvalinError::Serialization(format!("unknown file mode 0o{raw_mode:o}"))
            })?;

            let kind = match cursor.take_u8()? {
                KIND_BLOB => {
                    let id = BlobId::try_from_slice(cursor.take(32)?)?;
                    let size = cursor.take_u64_be()?;
                    EntryKind::Blob { id, size }
                }
                KIND_TREE => {
                    let id = TreeId::try_from_slice(cursor.take(32)?)?;
                    EntryKind::Tree { id }
                }
                KIND_SYMLINK => {
                    let target = BlobId::try_from_slice(cursor.take(32)?)?;
                    EntryKind::Symlink { target }
                }
                other => {
                    return Err(DvalinError::Serialization(format!(
                        "unknown tree entry kind tag 0x{other:02x}"
                    )));
                }
            };

            tree.insert(TreeEntry::new(name, kind, mode)?)?;
        }

        if cursor.remaining() != 0 {
            return Err(DvalinError::Serialization(format!(
                "trailing {} bytes after canonical tree",
                cursor.remaining()
            )));
        }

        Ok(tree)
    }

    /// Computes the deterministic domain-separated [`TreeId`] of this directory tree.
    ///
    /// # Errors
    ///
    /// Propagates [`DvalinError::Serialization`] if [`Tree::canonical_bytes`] fails.
    pub fn compute_id(&self) -> Result<TreeId> {
        let bytes = self.canonical_bytes()?;
        Ok(TreeId::hash_canonical(&bytes))
    }
}

struct ByteCursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| DvalinError::Serialization("canonical tree offset overflow".into()))?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or_else(|| DvalinError::Serialization("unexpected EOF in canonical tree".into()))?;
        self.offset = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8> {
        let slice = self.take(1)?;
        Ok(slice[0])
    }

    fn take_u16_be(&mut self) -> Result<u16> {
        let bytes: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| DvalinError::Serialization("short u16".into()))?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn take_u32_be(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DvalinError::Serialization("short u32".into()))?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn take_u64_be(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| DvalinError::Serialization("short u64".into()))?;
        Ok(u64::from_be_bytes(bytes))
    }
}
