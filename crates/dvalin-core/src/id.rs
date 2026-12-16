//! Validated repository, branch/ref, actor, workspace, and WAL sequence identifiers.

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{DvalinError, Result};

const MAX_REPO_ID_LEN: usize = 128;
const MAX_REF_NAME_LEN: usize = 256;
const MAX_ACTOR_ID_LEN: usize = 256;
const MAX_WORKSPACE_ID_LEN: usize = 128;

fn is_slug_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')
}

/// Validated repository identifier (e.g., `dvalin`, `core-platform`).
///
/// # Examples
///
/// ```
/// use dvalin_core::RepoId;
///
/// let repo = RepoId::parse("dvalin-mono")?;
/// assert_eq!(repo.as_str(), "dvalin-mono");
/// assert!(RepoId::parse("../bad").is_err());
/// # Ok::<(), dvalin_core::DvalinError>(())
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoId(String);

impl RepoId {
    /// Parses and validates a repository identifier.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidRepoId`] if `raw` is empty, longer than 128 bytes,
    /// starts with `.` or `-`, contains `..`, or uses characters outside `[A-Za-z0-9._-]`.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_REPO_ID_LEN {
            return Err(DvalinError::InvalidRepoId {
                id: raw.to_owned(),
                reason: format!("length must be 1..={MAX_REPO_ID_LEN} bytes"),
            });
        }
        if raw.starts_with('.') || raw.starts_with('-') || raw.contains("..") {
            return Err(DvalinError::InvalidRepoId {
                id: raw.to_owned(),
                reason: "must not start with `.` or `-`, or contain `..`".to_owned(),
            });
        }
        if !raw.chars().all(is_slug_char) {
            return Err(DvalinError::InvalidRepoId {
                id: raw.to_owned(),
                reason: "must contain only ASCII alphanumeric characters, `.`, `_`, or `-`"
                    .to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated repository identifier slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RepoId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RepoId({:?})", self.0)
    }
}

impl fmt::Display for RepoId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RepoId {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RepoId {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated mutable branch/ref name (e.g., `refs/heads/main`, `main`, `agents/lane-a`).
///
/// # Examples
///
/// ```
/// use dvalin_core::RefName;
///
/// let branch = RefName::parse("refs/heads/main")?;
/// assert_eq!(branch.as_str(), "refs/heads/main");
/// assert!(RefName::parse("heads/../main").is_err());
/// assert!(RefName::parse("branch.lock").is_err());
/// # Ok::<(), dvalin_core::DvalinError>(())
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefName(String);

impl RefName {
    /// Parses and validates a canonical reference name.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidRefName`] if `raw` is empty, exceeds 256 bytes, contains
    /// forbidden Git/VCS ref tokens (`..`, `@{`, whitespace, control chars, `*`, `?`, `[`, `\`,
    /// `^`, `~`, `:`), leading/trailing `/`, `//`, `.`/`..` segments, or ends with `.lock`.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_REF_NAME_LEN {
            return Err(DvalinError::InvalidRefName {
                name: raw.to_owned(),
                reason: format!("length must be 1..={MAX_REF_NAME_LEN} bytes"),
            });
        }
        if raw.starts_with('/') || raw.ends_with('/') || raw.ends_with('.') {
            return Err(DvalinError::InvalidRefName {
                name: raw.to_owned(),
                reason: "must not start with `/` or end with `/` or `.`".to_owned(),
            });
        }
        if raw.len() >= 5 && raw.as_bytes()[raw.len() - 5..].eq_ignore_ascii_case(b".lock") {
            return Err(DvalinError::InvalidRefName {
                name: raw.to_owned(),
                reason: "must not end with `.lock`".to_owned(),
            });
        }
        if raw.contains("..") || raw.contains("@{") {
            return Err(DvalinError::InvalidRefName {
                name: raw.to_owned(),
                reason: "must not contain `..` or `@{`".to_owned(),
            });
        }
        if raw.chars().any(|ch| {
            ch.is_ascii_control()
                || ch.is_whitespace()
                || matches!(ch, '\\' | '*' | '?' | '[' | '^' | '~' | ':')
        }) {
            return Err(DvalinError::InvalidRefName {
                name: raw.to_owned(),
                reason: "contains forbidden whitespace, control, or ref meta-characters".to_owned(),
            });
        }

        for segment in raw.split('/') {
            if segment.is_empty() || segment == "." || segment.starts_with('.') {
                return Err(DvalinError::InvalidRefName {
                    name: raw.to_owned(),
                    reason: "ref segments must be non-empty and must not start with `.`".to_owned(),
                });
            }
        }

        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated reference name slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RefName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RefName({:?})", self.0)
    }
}

impl fmt::Display for RefName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RefName {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RefName {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated human or agent identity string (e.g., `agent:worker-1`, `alice@example.org`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActorId(String);

impl ActorId {
    /// Parses and validates an actor identity.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidActorId`] if `raw` is empty, exceeds 256 bytes, has
    /// leading/trailing whitespace, or contains NUL or ASCII control characters.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_ACTOR_ID_LEN {
            return Err(DvalinError::InvalidActorId {
                id: raw.to_owned(),
                reason: format!("length must be 1..={MAX_ACTOR_ID_LEN} bytes"),
            });
        }
        if raw.trim() != raw {
            return Err(DvalinError::InvalidActorId {
                id: raw.to_owned(),
                reason: "must not have leading or trailing whitespace".to_owned(),
            });
        }
        if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(DvalinError::InvalidActorId {
                id: raw.to_owned(),
                reason: "must not contain NUL or ASCII control characters".to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated actor identifier slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ActorId({:?})", self.0)
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ActorId {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ActorId {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated ephemeral or persistent workspace identifier.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// Parses and validates a workspace identifier.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidWorkspaceId`] if `raw` is empty, longer than 128 bytes,
    /// starts with `.` or `-`, contains `..`, or uses characters outside `[A-Za-z0-9._-]`.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_WORKSPACE_ID_LEN {
            return Err(DvalinError::InvalidWorkspaceId {
                id: raw.to_owned(),
                reason: format!("length must be 1..={MAX_WORKSPACE_ID_LEN} bytes"),
            });
        }
        if raw.starts_with('.') || raw.starts_with('-') || raw.contains("..") {
            return Err(DvalinError::InvalidWorkspaceId {
                id: raw.to_owned(),
                reason: "must not start with `.` or `-`, or contain `..`".to_owned(),
            });
        }
        if !raw.chars().all(is_slug_char) {
            return Err(DvalinError::InvalidWorkspaceId {
                id: raw.to_owned(),
                reason: "must contain only ASCII alphanumeric characters, `.`, `_`, or `-`"
                    .to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated workspace identifier slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WorkspaceId({:?})", self.0)
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for WorkspaceId {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for WorkspaceId {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Monotonically increasing write-ahead log sequence number assigned by `MetadataStore`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WalSeq(pub u64);

impl fmt::Display for WalSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
