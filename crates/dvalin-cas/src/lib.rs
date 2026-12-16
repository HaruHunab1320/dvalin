//! Content-addressed `BLAKE3` + `zstd` object storage engine for Dvalin.
//!
//! # Examples
//!
//! ```
//! use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
//! use dvalin_core::CasStore;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let dir = tempfile::tempdir()?;
//! let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;
//! let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
//! rt.block_on(async {
//!     let id = cas.put_blob(b"hello dvalin").await?;
//!     assert_eq!(cas.get_blob(&id).await?, b"hello dvalin");
//!     Ok::<(), Box<dyn std::error::Error>>(())
//! })?;
//! # Ok(())
//! # }
//! ```

pub mod cold;
pub mod error;
pub mod gc;
pub mod local;
pub mod stream;

pub use cold::{
    ColdWritePolicy, FsColdStore, MemoryColdStore, S3ColdStore, S3ColdStoreConfig, SignedS3Headers,
    TieredCas, TieredCasConfig,
};
pub use error::{CasError, Result};
pub use gc::{GcConfig, GcReport, GcRoots, collect_garbage};
pub use local::{CasCacheStats, LocalCasConfig, LocalNvmeCas};
pub use stream::{
    DEFAULT_CHUNK_SIZE, ObjectChunk, StreamReadMode, StreamingBlobReader, StreamingBlobWriter,
    negotiate_missing,
};
