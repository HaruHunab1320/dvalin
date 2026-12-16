//! Chunked streaming CAS transfer and missing-hash negotiation messages (`v1`).

use dvalin_core::{ObjectId, RepoId};
use serde::{Deserialize, Serialize};

/// Payload encoding inside CAS transfer frames.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectEncoding {
    /// Uncompressed raw blob or canonical tree bytes.
    Raw,
    /// Zstandard-compressed object bytes.
    Zstd,
}

/// Client/worker missing-hash negotiation request (`POST /v1/cas/has-many`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HasManyRequest {
    /// Target repository for authorization checks.
    pub repo: RepoId,
    /// Candidate object digests to check for presence.
    pub ids: Vec<ObjectId>,
}

/// Response listing object digests present vs missing on the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HasManyResponse {
    /// Subset of requested `ObjectId`s already present in CAS.
    pub present: Vec<ObjectId>,
    /// Subset of requested `ObjectId`s missing from CAS.
    pub missing: Vec<ObjectId>,
}

/// Request to stream a batch of objects (`POST /v1/cas/get-batch`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetBatchRequest {
    /// Target repository for authorization checks.
    pub repo: RepoId,
    /// Requested object digests.
    pub ids: Vec<ObjectId>,
    /// Preferred transfer encoding (`Raw` or `Zstd`).
    pub preferred_encoding: ObjectEncoding,
}

/// Summary returned after `POST /v1/cas/put-batch` finishes reading streamed frames.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutBatchResponse {
    /// Objects newly stored during this batch upload.
    pub stored: Vec<ObjectId>,
    /// Objects that already existed in CAS (deduplicated).
    pub deduplicated: Vec<ObjectId>,
    /// Total compressed/raw bytes received over the stream.
    pub bytes_received: u64,
}

/// Multiplexed bounded-memory streaming frame for CAS batch upload/download.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum CasStreamFrame {
    /// Announces the next object and its total uncompressed byte length.
    Header {
        /// Content digest of the object being streamed.
        id: ObjectId,
        /// Uncompressed byte length of the object.
        uncompressed_size: u64,
        /// Frame chunk encoding.
        encoding: ObjectEncoding,
    },
    /// Carries a bounded chunk of object bytes.
    Chunk {
        /// Content digest of the object this chunk belongs to.
        id: ObjectId,
        /// Zero-based chunk sequence index within this object.
        chunk_index: u32,
        /// Chunk payload bytes.
        data: Vec<u8>,
    },
    /// Marks completion of all chunks for `id`.
    EndOfObject {
        /// Completed object digest.
        id: ObjectId,
    },
    /// Marks clean termination of the entire batch stream.
    Done {
        /// Total objects transferred in the stream.
        object_count: u64,
    },
}
