//! Baseline metadata indexing, `DirtyJournal`, parallel stat-only dirty scanning,
//! and edited-file diffing.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use dvalin_core::{
    BlobHasher, BlobId, CanonicalPath, DirtyEntry, DirtyEntryKind, FileMode, validate_segment,
};
use serde::{Deserialize, Serialize};

use crate::error::WorkspaceError;
use crate::projection::ProjectionManifest;

const BASELINE_IDX_MAGIC: &str = "DVWSIDX";
const BASELINE_IDX_VERSION_V1: &str = "1";
const BASELINE_IDX_VERSION_V2: &str = "2";
const HASH_READ_BUF_BYTES: usize = 64 * 1024;
const NANOS_PER_SEC: i128 = 1_000_000_000;
const NANOS_PER_MS: i128 = 1_000_000;
const COARSE_MS_RACY_WINDOW_NS: i128 = 20_000_000;

static IDX_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Baseline filesystem stat snapshot recorded at workspace checkout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Validated repository-relative file or symlink path.
    pub path: CanonicalPath,
    /// File byte size (or symlink target byte length) at checkout.
    pub size: u64,
    /// Modification timestamp in nanoseconds since the Unix epoch.
    pub mtime_ns: i128,
    /// `true` when the entry is a symbolic link rather than a regular file.
    pub is_symlink: bool,
    /// Optional Unix inode number captured from the live workspace (`None` on shared projections).
    #[serde(default)]
    pub ino: Option<u64>,
    /// Optional status-change timestamp (`ctime`) in nanoseconds since the Unix epoch
    /// (`None` on shared projections).
    #[serde(default)]
    pub ctime_ns: Option<i128>,
    /// `true` when a regular file carries the Unix owner-executable permission bit (`0o100`).
    #[serde(default)]
    pub mode_exec: bool,
    /// Optional expected [`BlobId`] content digest used for racy-stat verification.
    #[serde(default)]
    pub blob_id: Option<BlobId>,
}

/// In-memory and TSV-persisted baseline metadata index for a workspace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselineIndex {
    entries: Vec<BaselineEntry>,
    index_by_path: HashMap<String, usize>,
    /// Optional wall-clock nanosecond timestamp recorded when the baseline was captured.
    pub racy_cutoff_ns: Option<i128>,
}

impl BaselineIndex {
    /// Builds a [`BaselineIndex`] from `entries`, sorting deterministically by [`CanonicalPath`]
    /// and deduplicating by keeping the latest entry if duplicate paths are passed.
    #[must_use]
    pub fn new(entries: Vec<BaselineEntry>) -> Self {
        Self::with_racy_cutoff(entries, None)
    }

    /// Builds a [`BaselineIndex`] from `entries` with an explicit `racy_cutoff_ns` timestamp.
    #[must_use]
    pub fn with_racy_cutoff(mut entries: Vec<BaselineEntry>, racy_cutoff_ns: Option<i128>) -> Self {
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        entries.dedup_by(|later, earlier| {
            if later.path == earlier.path {
                *earlier = later.clone();
                true
            } else {
                false
            }
        });
        let index_by_path = build_index_map(&entries);
        Self {
            entries,
            index_by_path,
            racy_cutoff_ns,
        }
    }

    /// Converts this index into a shared projection baseline by clearing per-inode fields
    /// (`ino`, `ctime_ns`) and attaching expected `blob_id` / `mode_exec` values from `manifest`.
    #[must_use]
    pub fn into_projection_baseline(mut self, manifest: &ProjectionManifest) -> Self {
        for entry in &mut self.entries {
            entry.ino = None;
            entry.ctime_ns = None;
            if let Some((_, blob_id, _, mode)) = manifest.entry(&entry.path) {
                entry.blob_id = Some(*blob_id);
                entry.mode_exec = *mode == FileMode::Executable;
            }
        }
        self
    }

    /// Populates missing `blob_id` (and `mode_exec` when absent) from `manifest`.
    pub fn populate_blob_ids_from_manifest(&mut self, manifest: &ProjectionManifest) {
        for entry in &mut self.entries {
            if let Some((_, blob_id, _, mode)) = manifest.entry(&entry.path) {
                entry.blob_id = Some(*blob_id);
                if cfg!(not(unix)) {
                    entry.mode_exec = *mode == FileMode::Executable;
                }
            }
        }
    }

    /// Returns the sorted baseline entries.
    #[must_use]
    pub fn entries(&self) -> &[BaselineEntry] {
        &self.entries
    }

    /// Returns the number of tracked baseline entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if zero baseline entries are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a baseline entry by [`CanonicalPath`].
    #[must_use]
    pub fn get(&self, path: &CanonicalPath) -> Option<&BaselineEntry> {
        self.get_str(path.as_str())
    }

    /// Looks up a baseline entry by raw relative path string without allocating.
    #[must_use]
    pub fn get_str(&self, path: &str) -> Option<&BaselineEntry> {
        self.index_by_path.get(path).map(|&idx| &self.entries[idx])
    }

    /// Collects the set of all tracked [`CanonicalPath`] entries in this baseline.
    #[must_use]
    pub fn tracked_paths(&self) -> BTreeSet<CanonicalPath> {
        self.entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect()
    }

    /// Atomically persists this baseline index to `path` in compact TSV format.
    ///
    /// Format (`v2`):
    /// - Line 1: `DVWSIDX\t2\t<count>\t<racy_cutoff_ns_or_->`
    /// - Subsequent lines: `<size>\t<mtime_ns>\t<0|1 sym>\t<0|1 exec>\t<ino_or_->\t<ctime_ns_or_->\t<blob_hex_or_->\t<canonical_path>`
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::IoPath`] on parent directory creation, write, or rename failure.
    pub fn save_to_path(&self, path: &Path) -> Result<(), WorkspaceError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| WorkspaceError::io_path("create index parent dir", parent, err))?;
        }

        let seq = IDX_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = path.with_extension(format!("idx.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> Result<(), WorkspaceError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|err| WorkspaceError::io_path("create temp index", &tmp_path, err))?;

            let mut buf = Vec::with_capacity(self.entries.len() * 128 + 64);
            buf.extend_from_slice(BASELINE_IDX_MAGIC.as_bytes());
            buf.push(b'\t');
            buf.extend_from_slice(BASELINE_IDX_VERSION_V2.as_bytes());
            buf.push(b'\t');
            push_usize_ascii(&mut buf, self.entries.len());
            buf.push(b'\t');
            push_opt_i128(&mut buf, self.racy_cutoff_ns);
            buf.push(b'\n');

            for entry in &self.entries {
                push_index_entry_v2(&mut buf, entry);
            }

            file.write_all(&buf)
                .map_err(|err| WorkspaceError::io_path("write baseline index", &tmp_path, err))?;
            fs::rename(&tmp_path, path)
                .map_err(|err| WorkspaceError::io_path("rename baseline index", path, err))?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    /// Loads and validates a compact TSV baseline index (`v1` or `v2`) from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::IoPath`] if `path` cannot be opened, or
    /// [`WorkspaceError::ManifestCorrupted`] if the header, count, fields, or paths are invalid.
    pub fn load_from_path(path: &Path) -> Result<Self, WorkspaceError> {
        let raw = fs::read_to_string(path)
            .map_err(|err| WorkspaceError::io_path("read baseline index", path, err))?;
        let mut lines = raw.lines();

        let header = lines.next().ok_or_else(|| {
            WorkspaceError::ManifestCorrupted(format!(
                "baseline index `{}` is empty",
                path.display()
            ))
        })?;
        let (version, expected_count, racy_cutoff_ns) = parse_index_header(header, path)?;

        let mut entries = Vec::with_capacity(expected_count);
        for (line_idx, line) in lines.enumerate() {
            if line.is_empty() {
                return Err(WorkspaceError::ManifestCorrupted(format!(
                    "unexpected empty line {} in baseline index `{}`",
                    line_idx + 2,
                    path.display()
                )));
            }
            entries.push(parse_index_line(version, line, line_idx + 2, path)?);
        }

        if entries.len() != expected_count {
            return Err(WorkspaceError::ManifestCorrupted(format!(
                "baseline index `{}` entry count mismatch: header declared {expected_count}, found {}",
                path.display(),
                entries.len()
            )));
        }

        entries.sort_by(|a, b| a.path.cmp(&b.path));
        for pair in entries.windows(2) {
            if pair[0].path == pair[1].path {
                return Err(WorkspaceError::ManifestCorrupted(format!(
                    "duplicate path `{}` in baseline index `{}`",
                    pair[0].path,
                    path.display()
                )));
            }
        }

        let index_by_path = build_index_map(&entries);
        Ok(Self {
            entries,
            index_by_path,
            racy_cutoff_ns,
        })
    }
}

fn push_usize_ascii(buf: &mut Vec<u8>, n: usize) {
    push_u128_ascii(buf, u128::try_from(n).unwrap_or(0));
}

fn push_u64_ascii(buf: &mut Vec<u8>, n: u64) {
    push_u128_ascii(buf, u128::from(n));
}

fn push_i128_ascii(buf: &mut Vec<u8>, n: i128) {
    if n < 0 {
        buf.push(b'-');
    }
    push_u128_ascii(buf, n.unsigned_abs());
}

fn push_u128_ascii(buf: &mut Vec<u8>, mut mag: u128) {
    let mut tmp = [0u8; 40];
    let mut pos = tmp.len();
    loop {
        pos -= 1;
        let digit = u8::try_from(mag % 10).unwrap_or(0);
        tmp[pos] = b'0' + digit;
        mag /= 10;
        if mag == 0 {
            break;
        }
    }
    buf.extend_from_slice(&tmp[pos..]);
}

fn push_opt_i128(buf: &mut Vec<u8>, val: Option<i128>) {
    match val {
        Some(n) => push_i128_ascii(buf, n),
        None => buf.push(b'-'),
    }
}

fn push_opt_u64(buf: &mut Vec<u8>, val: Option<u64>) {
    match val {
        Some(n) => push_u64_ascii(buf, n),
        None => buf.push(b'-'),
    }
}

fn push_blob_hex_or_dash(buf: &mut Vec<u8>, blob_id: Option<BlobId>) {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    match blob_id {
        Some(id) => {
            let mut hex = [0u8; 64];
            for (idx, &byte) in id.as_bytes().iter().enumerate() {
                hex[idx * 2] = LUT[usize::from(byte >> 4)];
                hex[idx * 2 + 1] = LUT[usize::from(byte & 0x0f)];
            }
            buf.extend_from_slice(&hex);
        }
        None => buf.push(b'-'),
    }
}

fn push_index_entry_v2(buf: &mut Vec<u8>, entry: &BaselineEntry) {
    push_u64_ascii(buf, entry.size);
    buf.push(b'\t');
    push_i128_ascii(buf, entry.mtime_ns);
    buf.push(b'\t');
    buf.push(if entry.is_symlink { b'1' } else { b'0' });
    buf.push(b'\t');
    buf.push(if entry.mode_exec { b'1' } else { b'0' });
    buf.push(b'\t');
    push_opt_u64(buf, entry.ino);
    buf.push(b'\t');
    push_opt_i128(buf, entry.ctime_ns);
    buf.push(b'\t');
    push_blob_hex_or_dash(buf, entry.blob_id);
    buf.push(b'\t');
    buf.extend_from_slice(entry.path.as_str().as_bytes());
    buf.push(b'\n');
}

fn build_index_map(entries: &[BaselineEntry]) -> HashMap<String, usize> {
    let mut map = HashMap::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        map.insert(entry.path.as_str().to_owned(), idx);
    }
    map
}

#[derive(Copy, Clone)]
enum IndexFormatVersion {
    V1,
    V2,
}

fn parse_index_header(
    header: &str,
    path: &Path,
) -> Result<(IndexFormatVersion, usize, Option<i128>), WorkspaceError> {
    let mut parts = header.split('\t');
    let magic = parts.next();
    let version = parts.next();
    let count_raw = parts.next();
    if magic != Some(BASELINE_IDX_MAGIC) {
        return Err(WorkspaceError::ManifestCorrupted(format!(
            "invalid header in baseline index `{}`",
            path.display()
        )));
    }
    let count_str = count_raw.ok_or_else(|| {
        WorkspaceError::ManifestCorrupted(format!(
            "missing entry count in baseline index `{}`",
            path.display()
        ))
    })?;
    let count = count_str.parse::<usize>().map_err(|err| {
        WorkspaceError::ManifestCorrupted(format!(
            "invalid count `{count_str}` in baseline index `{}`: {err}",
            path.display()
        ))
    })?;

    match version {
        Some(BASELINE_IDX_VERSION_V1) => {
            if parts.next().is_some() {
                return Err(WorkspaceError::ManifestCorrupted(format!(
                    "invalid header in baseline index `{}`",
                    path.display()
                )));
            }
            Ok((IndexFormatVersion::V1, count, None))
        }
        Some(BASELINE_IDX_VERSION_V2) => {
            let cutoff_raw = parts.next().ok_or_else(|| {
                WorkspaceError::ManifestCorrupted(format!(
                    "missing racy cutoff in baseline index `{}`",
                    path.display()
                ))
            })?;
            if parts.next().is_some() {
                return Err(WorkspaceError::ManifestCorrupted(format!(
                    "invalid header in baseline index `{}`",
                    path.display()
                )));
            }
            let cutoff = parse_opt_i128(cutoff_raw, 1, "racy cutoff", path)?;
            Ok((IndexFormatVersion::V2, count, cutoff))
        }
        _ => Err(WorkspaceError::ManifestCorrupted(format!(
            "invalid header version in baseline index `{}`",
            path.display()
        ))),
    }
}

fn parse_opt_i128(
    raw: &str,
    line_num: usize,
    field: &str,
    path: &Path,
) -> Result<Option<i128>, WorkspaceError> {
    if raw == "-" {
        return Ok(None);
    }
    raw.parse::<i128>().map(Some).map_err(|err| {
        WorkspaceError::ManifestCorrupted(format!(
            "invalid {field} `{raw}` on line {line_num} of `{}`: {err}",
            path.display()
        ))
    })
}

fn parse_opt_u64(
    raw: &str,
    line_num: usize,
    field: &str,
    path: &Path,
) -> Result<Option<u64>, WorkspaceError> {
    if raw == "-" {
        return Ok(None);
    }
    raw.parse::<u64>().map(Some).map_err(|err| {
        WorkspaceError::ManifestCorrupted(format!(
            "invalid {field} `{raw}` on line {line_num} of `{}`: {err}",
            path.display()
        ))
    })
}

fn parse_bool_flag(
    raw: &str,
    line_num: usize,
    field: &str,
    path: &Path,
) -> Result<bool, WorkspaceError> {
    match raw {
        "0" => Ok(false),
        "1" => Ok(true),
        other => Err(WorkspaceError::ManifestCorrupted(format!(
            "invalid {field} `{other}` on line {line_num} of `{}`",
            path.display()
        ))),
    }
}

fn parse_index_line(
    version: IndexFormatVersion,
    line: &str,
    line_num: usize,
    path: &Path,
) -> Result<BaselineEntry, WorkspaceError> {
    let mut parts = line.split('\t');
    let (Some(size_str), Some(mtime_str), Some(sym_str)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(WorkspaceError::ManifestCorrupted(format!(
            "truncated TSV row on line {line_num} of `{}`",
            path.display()
        )));
    };

    let size = size_str.parse::<u64>().map_err(|err| {
        WorkspaceError::ManifestCorrupted(format!(
            "invalid size `{size_str}` on line {line_num} of `{}`: {err}",
            path.display()
        ))
    })?;
    let mtime_ns = mtime_str.parse::<i128>().map_err(|err| {
        WorkspaceError::ManifestCorrupted(format!(
            "invalid mtime `{mtime_str}` on line {line_num} of `{}`: {err}",
            path.display()
        ))
    })?;
    let is_symlink = parse_bool_flag(sym_str, line_num, "symlink flag", path)?;

    match version {
        IndexFormatVersion::V1 => {
            parse_index_tail_v1(&mut parts, size, mtime_ns, is_symlink, line_num, path)
        }
        IndexFormatVersion::V2 => {
            parse_index_tail_v2(&mut parts, size, mtime_ns, is_symlink, line_num, path)
        }
    }
}

fn parse_index_tail_v1<'a>(
    parts: &mut impl Iterator<Item = &'a str>,
    size: u64,
    mtime_ns: i128,
    is_symlink: bool,
    line_num: usize,
    path: &Path,
) -> Result<BaselineEntry, WorkspaceError> {
    let Some(rel_str) = parts.next() else {
        return Err(WorkspaceError::ManifestCorrupted(format!(
            "truncated TSV row on line {line_num} of `{}`",
            path.display()
        )));
    };
    if parts.next().is_some() {
        return Err(WorkspaceError::ManifestCorrupted(format!(
            "extra TSV column on line {line_num} of `{}`",
            path.display()
        )));
    }
    let canonical = CanonicalPath::parse(rel_str).map_err(|err| {
        WorkspaceError::ManifestCorrupted(format!(
            "invalid path `{rel_str}` on line {line_num} of `{}`: {err}",
            path.display()
        ))
    })?;
    Ok(BaselineEntry {
        path: canonical,
        size,
        mtime_ns,
        is_symlink,
        ino: None,
        ctime_ns: None,
        mode_exec: false,
        blob_id: None,
    })
}

fn parse_index_tail_v2<'a>(
    parts: &mut impl Iterator<Item = &'a str>,
    size: u64,
    mtime_ns: i128,
    is_symlink: bool,
    line_num: usize,
    path: &Path,
) -> Result<BaselineEntry, WorkspaceError> {
    let (Some(exec_str), Some(ino_str), Some(ctime_str), Some(blob_str), Some(rel_str)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(WorkspaceError::ManifestCorrupted(format!(
            "truncated TSV row on line {line_num} of `{}`",
            path.display()
        )));
    };
    if parts.next().is_some() {
        return Err(WorkspaceError::ManifestCorrupted(format!(
            "extra TSV column on line {line_num} of `{}`",
            path.display()
        )));
    }
    let mode_exec = parse_bool_flag(exec_str, line_num, "exec flag", path)?;
    let ino = parse_opt_u64(ino_str, line_num, "ino", path)?;
    let ctime_ns = parse_opt_i128(ctime_str, line_num, "ctime_ns", path)?;
    let blob_id = if blob_str == "-" {
        None
    } else {
        Some(BlobId::from_hex(blob_str).map_err(|err| {
            WorkspaceError::ManifestCorrupted(format!(
                "invalid blob_id `{blob_str}` on line {line_num} of `{}`: {err}",
                path.display()
            ))
        })?)
    };
    let canonical = CanonicalPath::parse(rel_str).map_err(|err| {
        WorkspaceError::ManifestCorrupted(format!(
            "invalid path `{rel_str}` on line {line_num} of `{}`: {err}",
            path.display()
        ))
    })?;
    Ok(BaselineEntry {
        path: canonical,
        size,
        mtime_ns,
        is_symlink,
        ino,
        ctime_ns,
        mode_exec,
        blob_id,
    })
}

#[derive(Clone, Debug)]
struct DirtyJournalState {
    edits: BTreeMap<CanonicalPath, DirtyEntryKind>,
    authoritative: bool,
}

/// Optional thread-safe fast-path journal recording explicit agent writes (`Added`, `Modified`,
/// `Deleted`) against a workspace without requiring a filesystem walk.
///
/// # Examples
///
/// ```
/// use dvalin_core::{CanonicalPath, DirtyEntryKind};
/// use dvalin_workspace::DirtyJournal;
///
/// let journal = DirtyJournal::new();
/// let path = CanonicalPath::parse("src/lib.rs")?;
/// journal.record_edit(path.clone(), DirtyEntryKind::Added);
/// journal.record_edit(path.clone(), DirtyEntryKind::Modified);
/// assert_eq!(journal.entries()[0].kind, DirtyEntryKind::Added);
/// journal.record_edit(path, DirtyEntryKind::Deleted);
/// assert!(journal.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct DirtyJournal {
    state: Arc<Mutex<DirtyJournalState>>,
}

impl Default for DirtyJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl DirtyJournal {
    /// Creates an empty, authoritative [`DirtyJournal`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(DirtyJournalState {
                edits: BTreeMap::new(),
                authoritative: true,
            })),
        }
    }

    /// Creates an empty, non-authoritative [`DirtyJournal`] (for example after provider restart
    /// prior to explicit edit recording or disk reconciliation).
    #[must_use]
    pub fn unauthoritative() -> Self {
        Self {
            state: Arc::new(Mutex::new(DirtyJournalState {
                edits: BTreeMap::new(),
                authoritative: false,
            })),
        }
    }

    /// Returns `true` if this journal reflects authoritative tracked writes for the session.
    #[must_use]
    pub fn is_authoritative(&self) -> bool {
        let guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.authoritative
    }

    /// Explicitly marks this journal as authoritative (`true`) or stale (`false`).
    pub fn set_authoritative(&self, authoritative: bool) {
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.authoritative = authoritative;
    }

    /// Records an explicit edit operation for `path` and marks the journal authoritative.
    ///
    /// Normalizes sequential state transitions within the same uncommitted session:
    /// - `Added` followed by `Modified` remains `Added`.
    /// - `Added` followed by `Deleted` cancels out and removes `path` from the journal.
    /// - `Deleted` followed by `Added` or `Modified` becomes `Modified`.
    pub fn record_edit(&self, path: CanonicalPath, kind: DirtyEntryKind) {
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.authoritative = true;
        match (guard.edits.get(&path).copied(), kind) {
            (Some(DirtyEntryKind::Added), DirtyEntryKind::Modified | DirtyEntryKind::Added) => {
                guard.edits.insert(path, DirtyEntryKind::Added);
            }
            (Some(DirtyEntryKind::Added), DirtyEntryKind::Deleted) => {
                guard.edits.remove(&path);
            }
            (Some(DirtyEntryKind::Deleted), DirtyEntryKind::Added | DirtyEntryKind::Modified) => {
                guard.edits.insert(path, DirtyEntryKind::Modified);
            }
            _ => {
                guard.edits.insert(path, kind);
            }
        }
    }

    /// Clears all recorded edits from this journal (for example after committing a changeset)
    /// and marks the journal authoritative.
    pub fn clear(&self) {
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.edits.clear();
        guard.authoritative = true;
    }

    /// Returns a deterministic sorted snapshot of all recorded dirty entries.
    #[must_use]
    pub fn entries(&self) -> Vec<DirtyEntry> {
        let guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .edits
            .iter()
            .map(|(path, &kind)| DirtyEntry {
                path: path.clone(),
                kind,
            })
            .collect()
    }

    /// Returns the number of distinct dirty paths recorded in this journal.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.edits.len()
    }

    /// Returns `true` if no dirty paths are currently recorded in this journal.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Captures a [`BaselineIndex`] by stat-walking `root_dir` in parallel across top-level entries
/// using [`std::thread::scope`] without reading file contents.
///
/// # Errors
///
/// Returns [`WorkspaceError::IoPath`] on filesystem errors or [`WorkspaceError::Core`] if any
/// entry path violates [`CanonicalPath`] rules.
pub fn capture_baseline_from_dir(root_dir: &Path) -> Result<BaselineIndex, WorkspaceError> {
    let meta = fs::symlink_metadata(root_dir)
        .map_err(|err| WorkspaceError::io_path("stat workspace root", root_dir, err))?;
    if !meta.is_dir() {
        return Err(WorkspaceError::IoPath {
            operation: "capture baseline",
            path: root_dir.to_path_buf(),
            source: std::io::Error::new(
                ErrorKind::InvalidInput,
                "workspace root is not a directory",
            ),
        });
    }

    let racy_cutoff_ns = Some(current_unix_ns());
    let mut top_entries = Vec::new();
    let mut root_files = Vec::new();

    for entry_res in fs::read_dir(root_dir)
        .map_err(|err| WorkspaceError::io_path("read workspace root", root_dir, err))?
    {
        let entry = entry_res
            .map_err(|err| WorkspaceError::io_path("read workspace dir entry", root_dir, err))?;
        let ft = entry
            .file_type()
            .map_err(|err| WorkspaceError::io_path("stat dir entry type", entry.path(), err))?;
        let os_name = entry.file_name();
        let name = os_name_str(&os_name, &entry.path())?;
        validate_segment(name)?;

        if ft.is_dir() {
            top_entries.push((entry.path(), name.to_owned()));
        } else if ft.is_file() || ft.is_symlink() {
            let entry_meta = entry.metadata().map_err(|err| {
                WorkspaceError::io_path("stat workspace entry", entry.path(), err)
            })?;
            let is_symlink = ft.is_symlink();
            let stat = extract_entry_stat(&entry_meta, &entry.path(), is_symlink)?;
            root_files.push(BaselineEntry {
                path: CanonicalPath::parse(name)?,
                size: stat.size,
                mtime_ns: stat.mtime_ns,
                is_symlink,
                ino: stat.ino,
                ctime_ns: stat.ctime_ns,
                mode_exec: stat.mode_exec,
                blob_id: None,
            });
        }
    }

    if top_entries.is_empty() {
        return Ok(BaselineIndex::with_racy_cutoff(root_files, racy_cutoff_ns));
    }

    let worker_count = worker_thread_count(top_entries.len());
    let next_idx = AtomicUsize::new(0);

    let per_worker: Vec<Result<Vec<BaselineEntry>, WorkspaceError>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| {
                let mut collected = Vec::new();
                let mut rel_buf = String::with_capacity(256);
                while let Some((dir_path, dir_name)) = next_item(&top_entries, &next_idx) {
                    collect_baseline_subtree(dir_path, dir_name, &mut rel_buf, &mut collected)?;
                }
                Ok(collected)
            }));
        }

        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            match handle.join() {
                Ok(res) => results.push(res),
                Err(_) => results.push(Err(WorkspaceError::Unsupported(
                    "baseline capture worker thread panicked".to_owned(),
                ))),
            }
        }
        results
    });

    let mut all_entries = root_files;
    for worker_res in per_worker {
        all_entries.extend(worker_res?);
    }

    Ok(BaselineIndex::with_racy_cutoff(all_entries, racy_cutoff_ns))
}

/// Scans `workspace_root` using parallel `read_dir` + stat-only `metadata()` (`lstat` /
/// `fstatat(AT_SYMLINK_NOFOLLOW)`) comparisons against `baseline`.
///
/// Only hashes files whose timestamps fall inside a coarse-granularity or same-tick racy-stat
/// window when `blob_id` is recorded; returns deterministic [`DirtyEntry`] results sorted by
/// [`CanonicalPath`].
///
/// # Errors
///
/// Returns [`WorkspaceError::IoPath`] on filesystem errors or [`WorkspaceError::Core`] if newly
/// added files violate [`CanonicalPath`] invariants.
pub fn scan_dirty_entries(
    workspace_root: &Path,
    baseline: &BaselineIndex,
) -> Result<Vec<DirtyEntry>, WorkspaceError> {
    let meta = fs::symlink_metadata(workspace_root)
        .map_err(|err| WorkspaceError::io_path("stat workspace root", workspace_root, err))?;
    if !meta.is_dir() {
        return Err(WorkspaceError::IoPath {
            operation: "scan dirty entries",
            path: workspace_root.to_path_buf(),
            source: std::io::Error::new(
                ErrorKind::InvalidInput,
                "workspace root is not a directory",
            ),
        });
    }

    let seen: Vec<AtomicBool> = (0..baseline.len())
        .map(|_| AtomicBool::new(false))
        .collect();
    let mut dirty = Vec::new();
    let mut top_dirs = Vec::new();
    let mut hash_buf = Vec::new();

    for entry_res in fs::read_dir(workspace_root)
        .map_err(|err| WorkspaceError::io_path("read workspace root", workspace_root, err))?
    {
        let entry = entry_res.map_err(|err| {
            WorkspaceError::io_path("read workspace root entry", workspace_root, err)
        })?;
        let ft = entry.file_type().map_err(|err| {
            WorkspaceError::io_path("stat workspace entry type", entry.path(), err)
        })?;
        let os_name = entry.file_name();
        let name = os_name_str(&os_name, &entry.path())?;

        if ft.is_dir() {
            validate_segment(name)?;
            top_dirs.push((entry.path(), name.to_owned()));
        } else if ft.is_file() || ft.is_symlink() {
            check_stat_against_baseline(
                &entry,
                name,
                ft.is_symlink(),
                baseline,
                &seen,
                &mut hash_buf,
                &mut dirty,
            )?;
        }
    }

    if !top_dirs.is_empty() {
        let worker_count = worker_thread_count(top_dirs.len());
        let next_idx = AtomicUsize::new(0);

        let worker_results: Vec<Result<Vec<DirtyEntry>, WorkspaceError>> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(worker_count);
                for _ in 0..worker_count {
                    handles.push(scope.spawn(|| {
                        let mut local_dirty = Vec::new();
                        let mut rel_buf = String::with_capacity(256);
                        let mut local_hash_buf = Vec::new();
                        while let Some((dir_path, dir_name)) = next_item(&top_dirs, &next_idx) {
                            scan_subtree_against_baseline(
                                dir_path,
                                dir_name,
                                baseline,
                                &seen,
                                &mut rel_buf,
                                &mut local_hash_buf,
                                &mut local_dirty,
                            )?;
                        }
                        Ok(local_dirty)
                    }));
                }

                let mut results = Vec::with_capacity(handles.len());
                for handle in handles {
                    match handle.join() {
                        Ok(res) => results.push(res),
                        Err(_) => results.push(Err(WorkspaceError::Unsupported(
                            "dirty scan worker thread panicked".to_owned(),
                        ))),
                    }
                }
                results
            });

        for worker_res in worker_results {
            dirty.extend(worker_res?);
        }
    }

    for (idx, flag) in seen.iter().enumerate() {
        if !flag.load(Ordering::Relaxed) {
            dirty.push(DirtyEntry {
                path: baseline.entries[idx].path.clone(),
                kind: DirtyEntryKind::Deleted,
            });
        }
    }

    dirty.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(dirty)
}

/// Detailed size and content-digest summary for an edited workspace file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffEntry {
    /// Validated repository-relative path.
    pub path: CanonicalPath,
    /// Edit classification (`Added`, `Modified`, or `Deleted`).
    pub kind: DirtyEntryKind,
    /// Byte length in the baseline checkout, if previously tracked.
    pub before_size: Option<u64>,
    /// Current byte length on disk, if present.
    pub after_size: Option<u64>,
    /// Base [`BlobId`] from [`ProjectionManifest`], if available.
    pub before_blob_id: Option<BlobId>,
    /// Current on-disk [`BlobId`] computed by hashing only this edited file.
    pub after_blob_id: Option<BlobId>,
}

/// Computes before/after sizes and [`BlobId`] digests ONLY for files listed in `dirty`.
///
/// Untouched workspace files are never opened or hashed.
///
/// # Errors
///
/// Returns [`WorkspaceError::IoPath`] if an `Added` or `Modified` file cannot be read or
/// [`WorkspaceError::Core`] if path/hash validation fails.
pub fn diff_workspace_files(
    workspace_root: &Path,
    baseline: &BaselineIndex,
    dirty: &[DirtyEntry],
    manifest: Option<&ProjectionManifest>,
) -> Result<Vec<FileDiffEntry>, WorkspaceError> {
    let mut diffs = Vec::with_capacity(dirty.len());
    let mut buf = vec![0u8; HASH_READ_BUF_BYTES];

    for entry in dirty {
        let before_size = baseline.get(&entry.path).map(|base| base.size);
        let before_blob_id = manifest.and_then(|m| m.blob_id(&entry.path));

        let (after_size, after_blob_id) = match entry.kind {
            DirtyEntryKind::Deleted => (None, None),
            DirtyEntryKind::Added | DirtyEntryKind::Modified => {
                let full_path = workspace_root.join(entry.path.as_str());
                let meta = fs::symlink_metadata(&full_path).map_err(|err| {
                    WorkspaceError::io_path("stat edited workspace file", &full_path, err)
                })?;

                if meta.file_type().is_symlink() {
                    let target = fs::read_link(&full_path).map_err(|err| {
                        WorkspaceError::io_path("read edited symlink", &full_path, err)
                    })?;
                    let target_str = target.to_string_lossy();
                    let raw = target_str.as_bytes();
                    let size = u64::try_from(raw.len()).map_err(|_| {
                        WorkspaceError::ManifestCorrupted("symlink length overflow".to_owned())
                    })?;
                    (Some(size), Some(BlobId::hash_bytes(raw)))
                } else {
                    let (size, blob_id) = stream_hash_file(&full_path, &mut buf)?;
                    (Some(size), Some(blob_id))
                }
            }
        };

        diffs.push(FileDiffEntry {
            path: entry.path.clone(),
            kind: entry.kind,
            before_size,
            after_size,
            before_blob_id,
            after_blob_id,
        });
    }

    diffs.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(diffs)
}

fn stream_hash_file(path: &Path, buf: &mut [u8]) -> Result<(u64, BlobId), WorkspaceError> {
    let mut file =
        File::open(path).map_err(|err| WorkspaceError::io_path("open edited file", path, err))?;
    let mut hasher = BlobHasher::new();
    let mut total = 0u64;

    loop {
        let read = file
            .read(buf)
            .map_err(|err| WorkspaceError::io_path("read edited file", path, err))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }

    Ok((total, hasher.finalize()))
}

fn worker_thread_count(task_count: usize) -> usize {
    if task_count <= 1 {
        return 1;
    }
    let cpus = std::thread::available_parallelism().map_or(4, NonZeroUsize::get);
    cpus.min(task_count).max(1)
}

fn next_item<'a, T>(items: &'a [T], cursor: &AtomicUsize) -> Option<&'a T> {
    let idx = cursor.fetch_add(1, Ordering::Relaxed);
    items.get(idx)
}

fn collect_baseline_subtree(
    root_sub_path: &Path,
    root_sub_name: &str,
    rel_buf: &mut String,
    out: &mut Vec<BaselineEntry>,
) -> Result<(), WorkspaceError> {
    let mut dir_stack = vec![(root_sub_path.to_path_buf(), root_sub_name.to_owned())];

    while let Some((dir_path, dir_rel)) = dir_stack.pop() {
        for entry_res in fs::read_dir(&dir_path)
            .map_err(|err| WorkspaceError::io_path("read directory", &dir_path, err))?
        {
            let entry = entry_res
                .map_err(|err| WorkspaceError::io_path("read directory entry", &dir_path, err))?;
            let ft = entry
                .file_type()
                .map_err(|err| WorkspaceError::io_path("stat entry type", entry.path(), err))?;
            let os_name = entry.file_name();
            let name = os_name_str(&os_name, &entry.path())?;
            validate_segment(name)?;

            rel_buf.clear();
            rel_buf.push_str(&dir_rel);
            rel_buf.push('/');
            rel_buf.push_str(name);

            if ft.is_dir() {
                dir_stack.push((entry.path(), rel_buf.clone()));
            } else if ft.is_file() || ft.is_symlink() {
                let meta = entry
                    .metadata()
                    .map_err(|err| WorkspaceError::io_path("stat entry", entry.path(), err))?;
                let is_symlink = ft.is_symlink();
                let stat = extract_entry_stat(&meta, &entry.path(), is_symlink)?;
                out.push(BaselineEntry {
                    path: CanonicalPath::parse(rel_buf)?,
                    size: stat.size,
                    mtime_ns: stat.mtime_ns,
                    is_symlink,
                    ino: stat.ino,
                    ctime_ns: stat.ctime_ns,
                    mode_exec: stat.mode_exec,
                    blob_id: None,
                });
            }
        }
    }

    Ok(())
}

fn scan_subtree_against_baseline(
    root_sub_path: &Path,
    root_sub_name: &str,
    baseline: &BaselineIndex,
    seen: &[AtomicBool],
    rel_buf: &mut String,
    hash_buf: &mut Vec<u8>,
    local_dirty: &mut Vec<DirtyEntry>,
) -> Result<(), WorkspaceError> {
    let mut dir_stack = vec![(root_sub_path.to_path_buf(), root_sub_name.to_owned())];

    while let Some((dir_path, dir_rel)) = dir_stack.pop() {
        for entry_res in fs::read_dir(&dir_path)
            .map_err(|err| WorkspaceError::io_path("read directory", &dir_path, err))?
        {
            let entry = entry_res
                .map_err(|err| WorkspaceError::io_path("read directory entry", &dir_path, err))?;
            let ft = entry
                .file_type()
                .map_err(|err| WorkspaceError::io_path("stat entry type", entry.path(), err))?;
            let os_name = entry.file_name();
            let name = os_name_str(&os_name, &entry.path())?;

            rel_buf.clear();
            rel_buf.push_str(&dir_rel);
            rel_buf.push('/');
            rel_buf.push_str(name);

            if ft.is_dir() {
                validate_segment(name)?;
                dir_stack.push((entry.path(), rel_buf.clone()));
            } else if ft.is_file() || ft.is_symlink() {
                check_stat_against_baseline(
                    &entry,
                    rel_buf,
                    ft.is_symlink(),
                    baseline,
                    seen,
                    hash_buf,
                    local_dirty,
                )?;
            }
        }
    }

    Ok(())
}

fn check_stat_against_baseline(
    entry: &fs::DirEntry,
    rel_path: &str,
    is_symlink: bool,
    baseline: &BaselineIndex,
    seen: &[AtomicBool],
    hash_buf: &mut Vec<u8>,
    dirty: &mut Vec<DirtyEntry>,
) -> Result<(), WorkspaceError> {
    let meta = entry
        .metadata()
        .map_err(|err| WorkspaceError::io_path("stat workspace file", entry.path(), err))?;
    let stat = extract_entry_stat(&meta, &entry.path(), is_symlink)?;

    if let Some(&idx) = baseline.index_by_path.get(rel_path) {
        seen[idx].store(true, Ordering::Relaxed);
        let base = &baseline.entries[idx];
        let stat_changed = base.size != stat.size
            || base.mtime_ns != stat.mtime_ns
            || base.is_symlink != is_symlink
            || (!is_symlink && base.mode_exec != stat.mode_exec)
            || base.ino.zip(stat.ino).is_some_and(|(b, a)| b != a)
            || base
                .ctime_ns
                .zip(stat.ctime_ns)
                .is_some_and(|(b, a)| b != a);

        if stat_changed {
            dirty.push(DirtyEntry {
                path: base.path.clone(),
                kind: DirtyEntryKind::Modified,
            });
        } else if should_racy_rehash(stat.mtime_ns, baseline.racy_cutoff_ns)
            && let Some(expected_blob) = base.blob_id
        {
            let actual_blob = hash_entry_for_racy_check(&entry.path(), is_symlink, hash_buf)?;
            if actual_blob != expected_blob {
                dirty.push(DirtyEntry {
                    path: base.path.clone(),
                    kind: DirtyEntryKind::Modified,
                });
            }
        }
    } else {
        dirty.push(DirtyEntry {
            path: CanonicalPath::parse(rel_path)?,
            kind: DirtyEntryKind::Added,
        });
    }

    Ok(())
}

fn should_racy_rehash(actual_mtime_ns: i128, racy_cutoff_ns: Option<i128>) -> bool {
    if actual_mtime_ns.rem_euclid(NANOS_PER_SEC) == 0 {
        return true;
    }
    racy_cutoff_ns.is_some_and(|cutoff| {
        actual_mtime_ns >= cutoff
            || (actual_mtime_ns.rem_euclid(NANOS_PER_MS) == 0
                && actual_mtime_ns >= cutoff.saturating_sub(COARSE_MS_RACY_WINDOW_NS))
    })
}

fn hash_entry_for_racy_check(
    path: &Path,
    is_symlink: bool,
    hash_buf: &mut Vec<u8>,
) -> Result<BlobId, WorkspaceError> {
    if is_symlink {
        let target = fs::read_link(path)
            .map_err(|err| WorkspaceError::io_path("read symlink", path, err))?;
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            return Ok(BlobId::hash_bytes(target.as_os_str().as_bytes()));
        }
        #[cfg(not(unix))]
        {
            let raw = target.to_string_lossy();
            return Ok(BlobId::hash_bytes(raw.as_bytes()));
        }
    }
    if hash_buf.is_empty() {
        hash_buf.resize(HASH_READ_BUF_BYTES, 0);
    }
    let (_, blob_id) = stream_hash_file(path, hash_buf)?;
    Ok(blob_id)
}

pub(crate) struct EntryStat {
    pub size: u64,
    pub mtime_ns: i128,
    pub ino: Option<u64>,
    pub ctime_ns: Option<i128>,
    pub mode_exec: bool,
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "Matches fallible non-Unix signature"
)]
pub(crate) fn extract_entry_stat(
    meta: &fs::Metadata,
    _path: &Path,
    is_symlink: bool,
) -> Result<EntryStat, WorkspaceError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mtime_ns = i128::from(meta.mtime()) * NANOS_PER_SEC + i128::from(meta.mtime_nsec());
    let ctime_ns = i128::from(meta.ctime()) * NANOS_PER_SEC + i128::from(meta.ctime_nsec());
    let mode_exec = !is_symlink && (meta.permissions().mode() & 0o100) != 0;
    Ok(EntryStat {
        size: meta.len(),
        mtime_ns,
        ino: Some(meta.ino()),
        ctime_ns: Some(ctime_ns),
        mode_exec,
    })
}

#[cfg(not(unix))]
pub(crate) fn extract_entry_stat(
    meta: &fs::Metadata,
    path: &Path,
    _is_symlink: bool,
) -> Result<EntryStat, WorkspaceError> {
    Ok(EntryStat {
        size: meta.len(),
        mtime_ns: metadata_mtime_ns(meta, path)?,
        ino: None,
        ctime_ns: None,
        mode_exec: false,
    })
}

#[must_use]
pub(crate) fn current_unix_ns() -> i128 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(dur) => i128::try_from(dur.as_nanos()).unwrap_or(i128::MAX),
        Err(err) => -i128::try_from(err.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

fn os_name_str<'a>(os_name: &'a std::ffi::OsStr, path: &Path) -> Result<&'a str, WorkspaceError> {
    os_name
        .to_str()
        .ok_or_else(|| dvalin_core::DvalinError::InvalidPath {
            path: path.to_string_lossy().into_owned(),
            reason: "non-UTF-8 entry name in workspace".to_owned(),
        })
        .map_err(WorkspaceError::from)
}

/// Extracts nanosecond modification timestamp from [`std::fs::Metadata`].
///
/// # Errors
///
/// Returns [`WorkspaceError::IoPath`] on non-Unix platforms if `modified()` fails.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "Matches fallible non-Unix signature"
)]
pub(crate) fn metadata_mtime_ns(meta: &fs::Metadata, _path: &Path) -> Result<i128, WorkspaceError> {
    use std::os::unix::fs::MetadataExt;
    Ok(i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()))
}

#[cfg(not(unix))]
pub(crate) fn metadata_mtime_ns(meta: &fs::Metadata, path: &Path) -> Result<i128, WorkspaceError> {
    let modified = meta
        .modified()
        .map_err(|err| WorkspaceError::io_path("read file mtime", path, err))?;
    match modified.duration_since(std::time::UNIX_EPOCH) {
        Ok(dur) => Ok(i128::try_from(dur.as_nanos()).unwrap_or(i128::MAX)),
        Err(err) => Ok(-i128::try_from(err.duration().as_nanos()).unwrap_or(i128::MAX)),
    }
}
