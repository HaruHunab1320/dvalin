//! Version 1 (`v1`) HTTP/2 RPC, CAS streaming, capability token, and CLI schemas.

pub mod auth;
pub mod cas;
pub mod cli;
pub mod error;
pub mod query;
pub mod vcs;

pub use auth::{CapabilityTokenPayload, Ed25519PublicKey, Ed25519Signature, SignedCapabilityToken};
pub use cas::{
    CasStreamFrame, GetBatchRequest, HasManyRequest, HasManyResponse, ObjectEncoding,
    PutBatchResponse,
};
pub use cli::{CliExitCode, CliJsonEnvelope, NdjsonEvent};
pub use error::{ApiError, ApiErrorCode};
pub use query::{
    AffectedPathsRequest, AffectedPathsResponse, AffectedSubtree, BlamePathRequest,
    BlamePathResponse, DiffChangesetsRequest, DiffChangesetsResponse, ListTreeRequest,
    ListTreeResponse, LogHistoryRequest, LogHistoryResponse, ReadFileRequest, ReadFileResponse,
    TreeListingItem,
};
pub use vcs::{
    CommitRequest, CommitResponse, LandRequest, LandResponse, MergeConflictHunk, MergeRequest,
    MergeResponse, PathConflict, PathConflictKind, RebaseRequest,
};
