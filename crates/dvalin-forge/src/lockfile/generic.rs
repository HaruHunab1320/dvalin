//! Fail-closed whole-file `BLAKE3` fallback [`LockfileAnalyzer`](crate::lockfile::LockfileAnalyzer).

use crate::graph::LockfileKind;
use crate::lockfile::{LockfileAnalyzer, LockfileDigestMap, LockfileError, digest_bytes};

/// Whole-file `BLAKE3` analyzer used for [`LockfileKind::Generic`].
#[derive(Copy, Clone, Debug, Default)]
pub struct GenericLockfileAnalyzer;

impl LockfileAnalyzer for GenericLockfileAnalyzer {
    fn kind(&self) -> LockfileKind {
        LockfileKind::Generic
    }

    fn analyze_importers(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<LockfileDigestMap, LockfileError> {
        Ok(LockfileDigestMap::whole_file(digest_bytes(bytes)))
    }
}
