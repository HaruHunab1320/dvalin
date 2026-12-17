//! Canonical repository-relative path validation and traversal prevention.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{DvalinError, Result};

/// Maximum UTF-8 byte length of a single path segment.
pub const MAX_SEGMENT_BYTES: usize = 255;

/// Maximum UTF-8 byte length of a complete canonical relative path.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum number of symlink hops expanded when validating chained symlinks in a tree.
pub const MAX_SYMLINK_HOPS: usize = 32;

const MAX_SYMLINK_QUEUE_STEPS: usize = 4096;

/// Validates a single directory entry name or path segment.
///
/// Rejects empty strings, `.`, `..`, `/`, `\`, NUL bytes, ASCII control bytes,
/// and segments exceeding [`MAX_SEGMENT_BYTES`].
///
/// # Errors
///
/// Returns [`DvalinError::InvalidPath`] if the segment violates any invariant.
pub fn validate_segment(segment: &str) -> Result<()> {
    if segment.is_empty() {
        return Err(DvalinError::InvalidPath {
            path: segment.to_owned(),
            reason: "path segment must not be empty".to_owned(),
        });
    }
    if segment.len() > MAX_SEGMENT_BYTES {
        return Err(DvalinError::InvalidPath {
            path: segment.to_owned(),
            reason: format!(
                "path segment exceeds {MAX_SEGMENT_BYTES} bytes ({})",
                segment.len()
            ),
        });
    }
    if segment == "." || segment == ".." {
        return Err(DvalinError::InvalidPath {
            path: segment.to_owned(),
            reason: "dot segments (`.` and `..`) are forbidden".to_owned(),
        });
    }
    if segment.contains('/') || segment.contains('\\') {
        return Err(DvalinError::InvalidPath {
            path: segment.to_owned(),
            reason: "path segment must not contain `/` or `\\` separators".to_owned(),
        });
    }
    if segment.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(DvalinError::InvalidPath {
            path: segment.to_owned(),
            reason: "path segment contains NUL or ASCII control characters".to_owned(),
        });
    }

    Ok(())
}

/// Validated, canonical `/` -delimited repository-relative path.
///
/// # Examples
///
/// ```
/// use dvalin_core::CanonicalPath;
///
/// let p = CanonicalPath::parse("crates/dvalin-core/src/lib.rs")?;
/// assert_eq!(p.file_name(), "lib.rs");
/// assert!(CanonicalPath::parse("../etc/passwd").is_err());
/// assert!(CanonicalPath::parse("/abs/path").is_err());
/// assert!(CanonicalPath::parse("bad\0byte").is_err());
/// # Ok::<(), dvalin_core::DvalinError>(())
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalPath(String);

impl CanonicalPath {
    /// Parses and validates a raw repository-relative path string.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidPath`] if the input is empty, exceeds [`MAX_PATH_BYTES`],
    /// starts or ends with `/`, contains `//`, `\`, `.`, `..`, NUL, or ASCII control bytes.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() {
            return Err(DvalinError::InvalidPath {
                path: raw.to_owned(),
                reason: "canonical path must not be empty".to_owned(),
            });
        }
        if raw.len() > MAX_PATH_BYTES {
            return Err(DvalinError::InvalidPath {
                path: raw.to_owned(),
                reason: format!(
                    "canonical path exceeds {MAX_PATH_BYTES} bytes ({})",
                    raw.len()
                ),
            });
        }
        if raw.starts_with('/') || raw.ends_with('/') {
            return Err(DvalinError::InvalidPath {
                path: raw.to_owned(),
                reason: "canonical path must not start or end with `/`".to_owned(),
            });
        }
        if raw.contains('\\') {
            return Err(DvalinError::InvalidPath {
                path: raw.to_owned(),
                reason: "backslashes (`\\`) are forbidden in canonical paths".to_owned(),
            });
        }
        if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(DvalinError::InvalidPath {
                path: raw.to_owned(),
                reason: "canonical path contains NUL or ASCII control characters".to_owned(),
            });
        }

        for segment in raw.split('/') {
            validate_segment(segment)?;
        }

        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated path string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterates over `/` -separated segments in order.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    /// Returns the parent directory path, or `None` if this is a top-level entry.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.0
            .rsplit_once('/')
            .map(|(parent, _)| Self(parent.to_owned()))
    }

    /// Returns the final segment (file or directory name) of this path.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.0
            .rsplit_once('/')
            .map_or(self.0.as_str(), |(_, name)| name)
    }

    /// Returns `true` if `self` equals `prefix` or is nested strictly beneath `prefix/`.
    #[must_use]
    pub fn starts_with_prefix(&self, prefix: &Self) -> bool {
        if self.0 == prefix.0 {
            return true;
        }
        self.0
            .strip_prefix(&prefix.0)
            .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Returns a lowercased collision key for detecting case-insensitive filesystem clashes.
    #[must_use]
    pub fn case_folded_key(&self) -> String {
        self.0.to_lowercase()
    }

    /// Appends a validated child segment to `self`.
    ///
    /// # Errors
    ///
    /// Returns [`DvalinError::InvalidPath`] if `segment` is invalid or the joined path exceeds
    /// [`MAX_PATH_BYTES`].
    pub fn join_segment(&self, segment: &str) -> Result<Self> {
        validate_segment(segment)?;
        let joined = format!("{}/{segment}", self.0);
        if joined.len() > MAX_PATH_BYTES {
            return Err(DvalinError::InvalidPath {
                path: joined,
                reason: format!("canonical path exceeds {MAX_PATH_BYTES} bytes"),
            });
        }
        Ok(Self(joined))
    }
}

/// Validates a raw symlink target string resolved relative to `link_path.parent()`.
///
/// Rejects empty targets, targets exceeding [`MAX_PATH_BYTES`], NUL or ASCII control bytes,
/// absolute paths (`/`, `\`, and Windows drive prefixes such as `C:`), segments exceeding
/// [`MAX_SEGMENT_BYTES`], and relative `..` traversals that escape above the repository root.
///
/// # Examples
///
/// ```
/// use dvalin_core::{CanonicalPath, validate_symlink_target};
///
/// let link = CanonicalPath::parse("crates/dvalin-core/CURRENT")?;
/// validate_symlink_target(&link, "../README.md")?;
/// assert!(validate_symlink_target(&link, "/etc/passwd").is_err());
/// assert!(validate_symlink_target(&link, "../../../outside").is_err());
/// assert!(validate_symlink_target(&link, "C:\\Windows\\win.ini").is_err());
/// # Ok::<(), dvalin_core::DvalinError>(())
/// ```
///
/// # Errors
///
/// Returns [`DvalinError::InvalidPath`] if `raw_target` is empty, malformed, absolute,
/// or escapes above the repository root.
pub fn validate_symlink_target(link_path: &CanonicalPath, raw_target: &str) -> Result<()> {
    if raw_target.is_empty() {
        return Err(DvalinError::InvalidPath {
            path: raw_target.to_owned(),
            reason: "symlink target must not be empty".to_owned(),
        });
    }
    if raw_target.len() > MAX_PATH_BYTES {
        return Err(DvalinError::InvalidPath {
            path: raw_target.to_owned(),
            reason: format!(
                "symlink target exceeds {MAX_PATH_BYTES} bytes ({})",
                raw_target.len()
            ),
        });
    }
    if raw_target.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(DvalinError::InvalidPath {
            path: raw_target.to_owned(),
            reason: "symlink target contains NUL or ASCII control characters".to_owned(),
        });
    }
    if raw_target.starts_with('/') {
        return Err(DvalinError::InvalidPath {
            path: raw_target.to_owned(),
            reason: "symlink target must not be an absolute `/` path".to_owned(),
        });
    }
    if raw_target.contains('\\') {
        return Err(DvalinError::InvalidPath {
            path: raw_target.to_owned(),
            reason: "symlink target must not contain backslashes (`\\`)".to_owned(),
        });
    }

    let bytes = raw_target.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(DvalinError::InvalidPath {
            path: raw_target.to_owned(),
            reason: "symlink target must not contain a Windows drive prefix".to_owned(),
        });
    }

    let mut depth = link_path
        .parent()
        .map_or(0usize, |parent| parent.segments().count());
    for segment in raw_target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| DvalinError::InvalidPath {
                        path: raw_target.to_owned(),
                        reason: format!(
                            "symlink target from `{link_path}` escapes above repository root"
                        ),
                    })?;
            }
            _ => {
                if segment.len() > MAX_SEGMENT_BYTES {
                    return Err(DvalinError::InvalidPath {
                        path: raw_target.to_owned(),
                        reason: format!(
                            "symlink target segment exceeds {MAX_SEGMENT_BYTES} bytes ({})",
                            segment.len()
                        ),
                    });
                }
                depth = depth
                    .checked_add(1)
                    .ok_or_else(|| DvalinError::InvalidPath {
                        path: raw_target.to_owned(),
                        reason: "symlink target depth overflow".to_owned(),
                    })?;
            }
        }
    }

    Ok(())
}

/// Verifies that no two entries in `paths` collide under case-insensitive path folding
/// ([`CanonicalPath::case_folded_key`]).
///
/// # Errors
///
/// Returns [`DvalinError::InvalidPath`] if any two distinct paths fold to the same key.
pub fn validate_tree_case_collisions<'a, I>(paths: I) -> Result<()>
where
    I: IntoIterator<Item = &'a CanonicalPath>,
{
    let mut seen: BTreeMap<String, &'a CanonicalPath> = BTreeMap::new();
    for path in paths {
        let key = path.case_folded_key();
        if let Some(existing) = seen.insert(key, path)
            && existing != path
        {
            return Err(DvalinError::InvalidPath {
                path: path.to_string(),
                reason: format!(
                    "path `{path}` collides case-insensitively with existing entry `{existing}`"
                ),
            });
        }
    }
    Ok(())
}

/// Validates every symlink and resolves multi-symlink chains across an entire tree manifest.
///
/// Rejects symlinks whose lexical or resolved multi-hop path traverses above the repository root,
/// traverses another symlink exceeding [`MAX_SYMLINK_HOPS`] (including cycles), or escapes via
/// `..` after traversing an intermediate symlink.
///
/// # Errors
///
/// Returns [`DvalinError::InvalidPath`] on malformed targets, case-folded symlink collisions,
/// symlink loops, or multi-hop repository root escapes.
pub fn validate_symlink_chains<'a, I>(symlinks: I) -> Result<()>
where
    I: IntoIterator<Item = (&'a CanonicalPath, &'a str)>,
{
    let mut by_folded: BTreeMap<String, (&'a CanonicalPath, &'a str)> = BTreeMap::new();
    let mut list: Vec<(&'a CanonicalPath, &'a str)> = Vec::new();
    for (path, target) in symlinks {
        validate_symlink_target(path, target)?;
        let key = path.case_folded_key();
        if let Some((existing, _)) = by_folded.insert(key, (path, target))
            && existing != path
        {
            return Err(DvalinError::InvalidPath {
                path: path.to_string(),
                reason: format!("symlink `{path}` collides case-insensitively with `{existing}`"),
            });
        }
        list.push((path, target));
    }

    for (link_path, raw_target) in list {
        resolve_symlink_chain(link_path, raw_target, &by_folded)?;
    }
    Ok(())
}

fn push_target_segments_front(queue: &mut VecDeque<String>, raw_target: &str) {
    let segments: Vec<&str> = raw_target
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    for seg in segments.into_iter().rev() {
        queue.push_front(seg.to_owned());
    }
}

fn resolve_symlink_chain(
    link_path: &CanonicalPath,
    raw_target: &str,
    by_folded: &BTreeMap<String, (&CanonicalPath, &str)>,
) -> Result<()> {
    let mut resolved: Vec<String> = link_path
        .parent()
        .map_or_default(|parent| parent.segments().map(str::to_owned).collect());

    let mut queue = VecDeque::new();
    push_target_segments_front(&mut queue, raw_target);

    let mut hops: usize = 0;
    let mut steps: usize = 0;

    while let Some(seg) = queue.pop_front() {
        steps += 1;
        if steps > MAX_SYMLINK_QUEUE_STEPS {
            return Err(DvalinError::InvalidPath {
                path: link_path.to_string(),
                reason: format!(
                    "symlink chain from `{link_path}` exceeded {MAX_SYMLINK_QUEUE_STEPS} resolution steps"
                ),
            });
        }

        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if resolved.pop().is_none() {
                return Err(DvalinError::InvalidPath {
                    path: raw_target.to_owned(),
                    reason: format!(
                        "symlink chain from `{link_path}` escapes above repository root"
                    ),
                });
            }
            continue;
        }

        if seg.len() > MAX_SEGMENT_BYTES {
            return Err(DvalinError::InvalidPath {
                path: raw_target.to_owned(),
                reason: format!("symlink target segment exceeds {MAX_SEGMENT_BYTES} bytes"),
            });
        }

        resolved.push(seg);
        let folded_prefix = resolved.join("/").to_lowercase();
        if let Some((_matched_path, next_target)) = by_folded.get(&folded_prefix) {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(DvalinError::InvalidPath {
                    path: link_path.to_string(),
                    reason: format!(
                        "symlink chain from `{link_path}` exceeded {MAX_SYMLINK_HOPS} hops (possible cycle)"
                    ),
                });
            }
            let _ = resolved.pop();
            push_target_segments_front(&mut queue, next_target);
        }
    }

    Ok(())
}

impl fmt::Debug for CanonicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CanonicalPath({:?})", self.0)
    }
}

impl fmt::Display for CanonicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for CanonicalPath {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CanonicalPath {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_target_accepts_safe_relative_paths() -> Result<()> {
        let top_link = CanonicalPath::parse("latest")?;
        validate_symlink_target(&top_link, "v1/bin/tool")?;
        validate_symlink_target(&top_link, "./README.md")?;
        validate_symlink_target(&top_link, "sub/dir/../file.txt")?;

        let nested_link = CanonicalPath::parse("crates/dvalin-core/src/link")?;
        validate_symlink_target(&nested_link, "../../../README.md")?;
        validate_symlink_target(&nested_link, "../../dvalin-proto/src/lib.rs")?;
        validate_symlink_target(&nested_link, "../../../")?;
        Ok(())
    }

    #[test]
    fn symlink_target_rejects_empty_control_absolute_and_escape() -> Result<()> {
        let top_link = CanonicalPath::parse("link")?;
        let nested_link = CanonicalPath::parse("a/b/link")?;

        for bad in [
            "",
            "/etc/passwd",
            "//server/share",
            "\\Windows\\System32",
            "sub\\..\\..\\secret",
            "C:",
            "C:/Users/root",
            "d:relative",
            "bad\0byte",
            "bad\nline",
            "bad\x7fdel",
        ] {
            assert!(
                validate_symlink_target(&nested_link, bad).is_err(),
                "expected `{bad:?}` to fail symlink validation"
            );
        }

        assert!(validate_symlink_target(&top_link, "..").is_err());
        assert!(validate_symlink_target(&top_link, "./../file").is_err());
        assert!(validate_symlink_target(&top_link, "sub/../../file").is_err());
        assert!(validate_symlink_target(&nested_link, "../../../escape").is_err());
        assert!(validate_symlink_target(&nested_link, "../../../a/b/bounce_back").is_err());
        Ok(())
    }

    #[test]
    fn symlink_chain_and_case_collision_validation_reject_escapes() -> Result<()> {
        let up = CanonicalPath::parse("a/b/c/d/up")?;
        let escape = CanonicalPath::parse("escape")?;
        // Each individual target is lexically inside the repository, yet chaining them escapes!
        validate_symlink_target(&up, "../../../..")?;
        validate_symlink_target(&escape, "a/b/c/d/up/../../../../etc/passwd")?;
        assert!(
            validate_symlink_chains([
                (&up, "../../../.."),
                (&escape, "a/b/c/d/up/../../../../etc/passwd"),
            ])
            .is_err()
        );

        // Symlink loop detection.
        let s1 = CanonicalPath::parse("dir/s1")?;
        let s2 = CanonicalPath::parse("dir/s2")?;
        assert!(validate_symlink_chains([(&s1, "s2"), (&s2, "s1")]).is_err());

        // Safe multi-hop symlink chain inside workspace passes.
        let link_a = CanonicalPath::parse("bin/tool")?;
        let link_b = CanonicalPath::parse("bin/real")?;
        validate_symlink_chains([(&link_a, "real"), (&link_b, "../src/lib.rs")])?;

        // Case-folded collision detection.
        let p1 = CanonicalPath::parse("src/Lib.rs")?;
        let p2 = CanonicalPath::parse("src/lib.rs")?;
        assert!(validate_tree_case_collisions([&p1, &p2]).is_err());
        Ok(())
    }
}
