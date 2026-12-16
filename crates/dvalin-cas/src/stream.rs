//! Bounded-memory chunked CAS streaming transfer and missing-hash negotiation.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};

use dvalin_core::{BLOB_DOMAIN_PREFIX, BlobHasher, BlobId, CasStore, ObjectId, TREE_DOMAIN_PREFIX};
use tempfile::NamedTempFile;

use crate::error::{CasError, Result};
use crate::local::{LocalNvmeCas, map_zstd_stream_err, not_found_error};

/// Default chunk payload size (`64 KiB`) for bounded-memory CAS streaming.
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Single bounded chunk of an immutable CAS object stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectChunk {
    /// Content identifier of the object being streamed.
    pub id: ObjectId,
    /// Zero-based sequential chunk index within the object stream.
    pub chunk_index: u32,
    /// Whether this chunk is the final chunk of the object stream.
    pub is_last: bool,
    /// Bounded payload bytes for this chunk.
    pub data: Vec<u8>,
}

/// Output mode selected when opening a [`StreamingBlobReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamReadMode {
    /// Decompress the on-disk `zstd` payload incrementally while verifying its `BLAKE3` digest.
    Decompressed,
    /// Stream raw `zstd`-compressed bytes directly from the sharded `NVMe` file.
    RawCompressed,
}

/// Negotiates which candidate [`ObjectId`] digests are missing from `cas` using
/// [`CasStore::has_many`], preserving first-seen order and deduplicating repeated requests.
///
/// # Errors
///
/// Propagates storage failures from [`CasStore::has_many`] or returns [`CasError::InvalidStream`]
/// if the backend returns a mismatched presence vector length.
pub async fn negotiate_missing(cas: &dyn CasStore, ids: &[ObjectId]) -> Result<Vec<ObjectId>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }

    let present = cas.has_many(ids).await?;
    if present.len() != ids.len() {
        return Err(CasError::InvalidStream(format!(
            "has_many length mismatch: requested {}, got {}",
            ids.len(),
            present.len()
        )));
    }

    let mut seen = HashSet::new();
    let mut missing = Vec::new();
    for (id, is_present) in ids.iter().zip(present) {
        if !is_present && seen.insert(*id) {
            missing.push(*id);
        }
    }

    Ok(missing)
}

/// Bounded-memory streaming blob writer that compresses incoming chunks directly through
/// `zstd::Encoder` to a staging [`NamedTempFile`] while computing `BLAKE3` incrementally.
pub struct StreamingBlobWriter {
    cas: LocalNvmeCas,
    expected_id: BlobId,
    encoder: zstd::Encoder<'static, NamedTempFile>,
    hasher: BlobHasher,
    next_chunk_index: u32,
    bytes_written: u64,
    used_chunk_framing: bool,
    saw_last_chunk: bool,
}

impl std::fmt::Debug for StreamingBlobWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingBlobWriter")
            .field("expected_id", &self.expected_id)
            .field("next_chunk_index", &self.next_chunk_index)
            .field("bytes_written", &self.bytes_written)
            .field("saw_last_chunk", &self.saw_last_chunk)
            .finish_non_exhaustive()
    }
}

impl StreamingBlobWriter {
    /// Starts a new streaming blob upload targeting `cas` for `expected_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] or [`CasError::Compression`] if staging temp-file or `zstd`
    /// encoder initialization fails.
    pub fn new(cas: LocalNvmeCas, expected_id: BlobId) -> Result<Self> {
        let tmp_file = NamedTempFile::new_in(cas.tmp_dir())?;
        let encoder = zstd::Encoder::new(tmp_file, cas.config().zstd_level)
            .map_err(|err| CasError::Compression(err.to_string()))?;

        Ok(Self {
            cas,
            expected_id,
            encoder,
            hasher: BlobHasher::new(),
            next_chunk_index: 0,
            bytes_written: 0,
            used_chunk_framing: false,
            saw_last_chunk: false,
        })
    }

    /// Returns the expected [`BlobId`] verified upon [`StreamingBlobWriter::finish`].
    #[must_use]
    pub const fn expected_id(&self) -> BlobId {
        self.expected_id
    }

    /// Returns total uncompressed payload bytes written to this stream so far.
    #[must_use]
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Feeds an ordered [`ObjectChunk`] into the incremental `BLAKE3` hasher and `zstd` encoder.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidStream`] if the chunk ID mismatches, arrives out of order,
    /// overflows sequence numbering, or arrives after a final chunk; or [`CasError::Compression`]
    /// if `zstd` encoding fails.
    pub fn write_chunk(&mut self, chunk: &ObjectChunk) -> Result<()> {
        let expected_obj = ObjectId::Blob(self.expected_id);
        if chunk.id != expected_obj {
            return Err(CasError::InvalidStream(format!(
                "chunk object mismatch: expected {expected_obj}, got {}",
                chunk.id
            )));
        }
        if self.saw_last_chunk {
            return Err(CasError::InvalidStream(
                "received chunk after `is_last = true`".to_owned(),
            ));
        }
        if chunk.chunk_index != self.next_chunk_index {
            return Err(CasError::InvalidStream(format!(
                "out-of-order chunk: expected index {}, got {}",
                self.next_chunk_index, chunk.chunk_index
            )));
        }

        self.next_chunk_index = self
            .next_chunk_index
            .checked_add(1)
            .ok_or_else(|| CasError::InvalidStream("chunk index overflow".to_owned()))?;
        self.used_chunk_framing = true;
        self.push_payload(&chunk.data)?;
        if chunk.is_last {
            self.saw_last_chunk = true;
        }
        Ok(())
    }

    /// Appends raw uncompressed payload bytes into the incremental `BLAKE3` hasher and `zstd`
    /// encoder without chunk-frame headers.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidStream`] if mixed with [`StreamingBlobWriter::write_chunk`] or
    /// [`CasError::Compression`] if `zstd` encoding fails.
    pub fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        if self.used_chunk_framing {
            return Err(CasError::InvalidStream(
                "cannot mix `write_bytes` with framed `write_chunk` calls".to_owned(),
            ));
        }
        self.push_payload(data)
    }

    /// Finalizes `zstd` encoding, verifies the incremental `BLAKE3` digest against `expected_id`,
    /// `fsync`s the staged file, and atomically persists it into [`LocalNvmeCas`].
    ///
    /// # Errors
    ///
    /// Returns [`CasError::HashMismatch`] for tampered or truncated streams,
    /// [`CasError::InvalidStream`] if framed chunk input ended without `is_last = true`, or
    /// [`CasError::Compression`] / [`CasError::Io`] on encoder or filesystem failure.
    pub async fn finish(self) -> Result<BlobId> {
        let actual_id = self.hasher.finalize();
        if actual_id != self.expected_id {
            drop(self.encoder);
            return Err(CasError::HashMismatch {
                expected: self.expected_id.to_hex(),
                actual: actual_id.to_hex(),
            });
        }

        if self.used_chunk_framing && !self.saw_last_chunk {
            drop(self.encoder);
            return Err(CasError::InvalidStream(
                "chunked stream finished without final chunk (`is_last = true`)".to_owned(),
            ));
        }

        let obj_id = ObjectId::Blob(self.expected_id);
        self.cas
            .finish_and_persist_encoder(&obj_id, self.encoder)
            .await?;
        Ok(self.expected_id)
    }

    fn push_payload(&mut self, data: &[u8]) -> Result<()> {
        self.hasher.update(data);
        self.encoder
            .write_all(data)
            .map_err(|err| CasError::Compression(err.to_string()))?;
        let chunk_len = u64::try_from(data.len())
            .map_err(|err| CasError::InvalidStream(format!("chunk size overflow: {err}")))?;
        self.bytes_written = self
            .bytes_written
            .checked_add(chunk_len)
            .ok_or_else(|| CasError::InvalidStream("stream byte count overflow".to_owned()))?;
        Ok(())
    }
}

enum ReaderSource {
    Decompressed(zstd::Decoder<'static, BufReader<File>>),
    RawCompressed(BufReader<File>),
}

/// Bounded-memory streaming reader yielding [`ObjectChunk`]s directly from sharded `NVMe` files.
pub struct StreamingBlobReader {
    id: ObjectId,
    mode: StreamReadMode,
    chunk_size: usize,
    strict_verify: bool,
    source: ReaderSource,
    hasher: Option<blake3::Hasher>,
    next_chunk_index: u32,
    lookahead: Option<u8>,
    done: bool,
}

impl std::fmt::Debug for StreamingBlobReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingBlobReader")
            .field("id", &self.id)
            .field("mode", &self.mode)
            .field("chunk_size", &self.chunk_size)
            .field("next_chunk_index", &self.next_chunk_index)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl StreamingBlobReader {
    /// Opens a streaming reader for `id` from `cas` using the specified `mode` and `chunk_size`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidStream`] if `chunk_size == 0`, [`CasError::NotFound`] if the
    /// object does not exist on disk, [`CasError::HashMismatch`] if strict verification detects an
    /// empty/corrupt `zstd` header, or [`CasError::Io`] on filesystem failure.
    pub fn open(
        cas: &LocalNvmeCas,
        id: ObjectId,
        mode: StreamReadMode,
        chunk_size: usize,
    ) -> Result<Self> {
        if chunk_size == 0 {
            return Err(CasError::InvalidStream(
                "chunk_size must be greater than zero".to_owned(),
            ));
        }

        let path = cas.shard_path(&id);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(not_found_error(&id));
            }
            Err(err) => return Err(CasError::Io(err)),
        };

        let strict_verify = cas.config().strict_read_verify;
        let len = file.metadata()?.len();
        if len == 0 && (strict_verify || mode == StreamReadMode::Decompressed) {
            return Err(CasError::HashMismatch {
                expected: id.to_hex(),
                actual: "empty-zstd-file".to_owned(),
            });
        }

        let (source, hasher) = match mode {
            StreamReadMode::Decompressed => {
                let decoder = zstd::Decoder::new(file).map_err(|err| {
                    if strict_verify && err.kind() != io::ErrorKind::OutOfMemory {
                        CasError::HashMismatch {
                            expected: id.to_hex(),
                            actual: format!("corrupt-zstd-header:{err}"),
                        }
                    } else {
                        CasError::Decompression(err.to_string())
                    }
                })?;
                let hasher = if strict_verify {
                    let mut h = blake3::Hasher::new();
                    let domain = match id {
                        ObjectId::Blob(_) => BLOB_DOMAIN_PREFIX,
                        ObjectId::Tree(_) => TREE_DOMAIN_PREFIX,
                    };
                    h.update(domain);
                    Some(h)
                } else {
                    None
                };
                (ReaderSource::Decompressed(decoder), hasher)
            }
            StreamReadMode::RawCompressed => (
                ReaderSource::RawCompressed(BufReader::with_capacity(
                    chunk_size.min(DEFAULT_CHUNK_SIZE),
                    file,
                )),
                None,
            ),
        };

        Ok(Self {
            id,
            mode,
            chunk_size,
            strict_verify,
            source,
            hasher,
            next_chunk_index: 0,
            lookahead: None,
            done: false,
        })
    }

    /// Opens a streaming reader using [`DEFAULT_CHUNK_SIZE`] (`64 KiB`).
    ///
    /// # Errors
    ///
    /// Propagates all errors from [`StreamingBlobReader::open`].
    pub fn open_default(cas: &LocalNvmeCas, id: ObjectId, mode: StreamReadMode) -> Result<Self> {
        Self::open(cas, id, mode, DEFAULT_CHUNK_SIZE)
    }

    /// Returns the object identifier being streamed.
    #[must_use]
    pub const fn id(&self) -> ObjectId {
        self.id
    }

    /// Returns the read mode (`Decompressed` or `RawCompressed`).
    #[must_use]
    pub const fn mode(&self) -> StreamReadMode {
        self.mode
    }

    /// Returns the configured maximum chunk payload size in bytes.
    #[must_use]
    pub const fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Reads the next bounded [`ObjectChunk`] from disk, or `Ok(None)` after the final chunk.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::HashMismatch`] if strict `BLAKE3` or `zstd` verification detects
    /// corruption, [`CasError::Decompression`] if `zstd` fails when strict verification is off,
    /// [`CasError::InvalidStream`] on chunk index overflow, or [`CasError::Io`] on read failure.
    pub fn next_chunk(&mut self) -> Result<Option<ObjectChunk>> {
        if self.done {
            return Ok(None);
        }

        let mut data = vec![0u8; self.chunk_size];
        let mut filled = 0usize;
        if let Some(byte) = self.lookahead.take() {
            data[0] = byte;
            filled = 1;
        }

        let mut hit_eof = false;
        while filled < self.chunk_size {
            match self.read_inner(&mut data[filled..])? {
                0 => {
                    hit_eof = true;
                    break;
                }
                n => filled += n,
            }
        }
        data.truncate(filled);

        let is_last = if hit_eof {
            true
        } else {
            let mut probe = [0u8; 1];
            if self.read_inner(&mut probe)? == 0 {
                true
            } else {
                self.lookahead = Some(probe[0]);
                false
            }
        };

        if let Some(hasher) = &mut self.hasher {
            hasher.update(&data);
            if is_last {
                let actual = *hasher.finalize().as_bytes();
                if &actual != self.id.as_bytes() {
                    self.done = true;
                    return Err(CasError::HashMismatch {
                        expected: self.id.to_hex(),
                        actual: hex::encode(actual),
                    });
                }
            }
        }

        let chunk_index = self.next_chunk_index;
        self.next_chunk_index = self
            .next_chunk_index
            .checked_add(1)
            .ok_or_else(|| CasError::InvalidStream("chunk index overflow".to_owned()))?;
        if is_last {
            self.done = true;
        }

        Ok(Some(ObjectChunk {
            id: self.id,
            chunk_index,
            is_last,
            data,
        }))
    }

    fn read_inner(&mut self, buf: &mut [u8]) -> Result<usize> {
        loop {
            let res = match &mut self.source {
                ReaderSource::Decompressed(decoder) => decoder.read(buf),
                ReaderSource::RawCompressed(reader) => reader.read(buf),
            };
            match res {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    return match self.mode {
                        StreamReadMode::Decompressed => {
                            if self.strict_verify {
                                Err(map_zstd_stream_err(&self.id, &err))
                            } else {
                                Err(CasError::Decompression(err.to_string()))
                            }
                        }
                        StreamReadMode::RawCompressed => Err(CasError::Io(err)),
                    };
                }
            }
        }
    }
}
