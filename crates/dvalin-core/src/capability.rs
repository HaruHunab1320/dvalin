//! Least-privilege scoped capability permissions for clients and sub-agents.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::id::RepoId;
use crate::path::CanonicalPath;

/// Coarse capability permission granted inside a repository.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Read objects, trees, history, diffs, blame, and affected paths.
    Read,
    /// Upload CAS objects and create uncommitted/branch changesets.
    Write,
    /// Optimistically land changesets onto protected/target refs.
    Land,
    /// Claim and report Forge CI worker jobs and Action Cache entries.
    Worker,
    /// Full repository administrative access (implies all other permissions and paths).
    Admin,
}

/// Least-privilege capability scope carried inside signed `Ed25519` tokens.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeSet;
/// use dvalin_core::{CanonicalPath, CapabilityScope, Permission, RepoId};
///
/// let repo = RepoId::parse("dvalin")?;
/// let scope = CapabilityScope::new(
///     repo.clone(),
///     vec![CanonicalPath::parse("crates/dvalin-cas")?],
///     BTreeSet::from([Permission::Read, Permission::Write]),
/// );
///
/// let allowed_file = CanonicalPath::parse("crates/dvalin-cas/src/lib.rs")?;
/// let denied_file = CanonicalPath::parse("crates/dvalin-store/src/lib.rs")?;
///
/// assert!(scope.allows(&repo, Permission::Write, Some(&allowed_file)));
/// assert!(!scope.allows(&repo, Permission::Write, Some(&denied_file)));
/// assert!(!scope.allows(&repo, Permission::Land, Some(&allowed_file)));
/// # Ok::<(), dvalin_core::DvalinError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityScope {
    /// Target repository covered by this capability.
    pub repo: RepoId,
    /// Optional path prefixes restricting access (`empty` permits any path in `repo`).
    pub path_prefixes: Vec<CanonicalPath>,
    /// Allowed permissions within `repo` and `path_prefixes`.
    pub permissions: BTreeSet<Permission>,
}

impl CapabilityScope {
    /// Constructs a new [`CapabilityScope`].
    #[must_use]
    pub const fn new(
        repo: RepoId,
        path_prefixes: Vec<CanonicalPath>,
        permissions: BTreeSet<Permission>,
    ) -> Self {
        Self {
            repo,
            path_prefixes,
            permissions,
        }
    }

    /// Returns `true` if this scope authorizes `permission` on `repo` (and optional `path`).
    ///
    /// - Repository must match `self.repo`.
    /// - [`Permission::Admin`] authorizes any permission and any path within `self.repo`.
    /// - If `self.path_prefixes` is non-empty, `path` must be `Some(p)` matching at least one
    ///   prefix via [`CanonicalPath::starts_with_prefix`].
    #[must_use]
    pub fn allows(
        &self,
        repo: &RepoId,
        permission: Permission,
        path: Option<&CanonicalPath>,
    ) -> bool {
        if &self.repo != repo {
            return false;
        }
        if self.permissions.contains(&Permission::Admin) {
            return true;
        }
        if !self.permissions.contains(&permission) {
            return false;
        }
        if self.path_prefixes.is_empty() {
            return true;
        }

        path.is_some_and(|candidate| {
            self.path_prefixes
                .iter()
                .any(|prefix| candidate.starts_with_prefix(prefix))
        })
    }
}
