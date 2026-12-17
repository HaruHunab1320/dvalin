//! Cross-platform Copy-on-Write (`CoW`) cloning and portable `OverlayFS` whiteout scanning.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::ops::Bound;
use std::path::{Component, Path, PathBuf};

use dvalin_core::{
    CanonicalPath, DirtyEntry, DirtyEntryKind, WorkspaceBackendKind, validate_segment,
};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::WorkspaceError;

/// Caller preference for selecting a Copy-on-Write workspace materialization backend.
///
/// # Examples
///
/// ```
/// use dvalin_workspace::CowBackendPreference;
///
/// let pref = CowBackendPreference::default();
/// assert_eq!(pref, CowBackendPreference::Auto);
/// ```
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CowBackendPreference {
    /// Automatically choose the best native `CoW` mechanism on the host OS, falling back cleanly.
    #[default]
    Auto,
    /// Prefer `macOS` APFS `clonefile()` whole-directory reflinks (with recursive/copy fallback).
    MacOsClonefile,
    /// Prefer Linux `FICLONE` ioctl file reflinks (with `FallbackCopy` fallback).
    LinuxFiclone,
    /// Prefer Linux `OverlayFS` (`lowerdir`/`upperdir`/`workdir`/`merged`), falling back cleanly
    /// to `LinuxFiclone` or `FallbackCopy` on unprivileged or unsupported hosts.
    LinuxOverlayFs,
    /// Always use portable recursive file copying instead of OS-specific `CoW` primitives.
    FallbackCopy,
}

/// Directory paths forming a Linux `OverlayFS` mount instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayLayout {
    /// Shared immutable lower directory (CAS projection).
    pub lower_dir: PathBuf,
    /// Writable upper layer capturing added/modified files and whiteouts.
    pub upper_dir: PathBuf,
    /// Kernel scratch work directory required on the same filesystem as `upper_dir`.
    pub work_dir: PathBuf,
    /// Merged writable mountpoint exposed as the workspace root.
    pub merged_dir: PathBuf,
}

impl OverlayLayout {
    /// Creates an [`OverlayLayout`] from its four constituent directories.
    #[must_use]
    pub const fn new(
        lower_dir: PathBuf,
        upper_dir: PathBuf,
        work_dir: PathBuf,
        merged_dir: PathBuf,
    ) -> Self {
        Self {
            lower_dir,
            upper_dir,
            work_dir,
            merged_dir,
        }
    }
}

pub(crate) struct CloneOutcome {
    pub backend: WorkspaceBackendKind,
    pub preserved_timestamps: bool,
}

/// Clones `src_dir` into `dst_dir` using the requested Copy-on-Write backend preference.
///
/// On `macOS`, `Auto` and `MacOsClonefile` first attempt a whole-directory APFS `clonefile()`
/// via [`reflink_copy::reflink`] when `dst_dir` does not exist, falling back cleanly to recursive
/// [`reflink_copy::reflink_or_copy`] / [`std::fs::copy`] on cross-device (`EXDEV`) or
/// unsupported (`ENOTSUP`) filesystems.
///
/// On Linux, `LinuxOverlayFs` prepares `lowerdir`/`upperdir`/`workdir`/`merged` and attempts an
/// `OverlayFS` mount, falling back cleanly to `LinuxFiclone` / `FallbackCopy` on unprivileged or
/// unsupported (`tmpfs`) hosts.
///
/// # Errors
///
/// Returns [`WorkspaceError::Unsupported`] when a platform-specific backend from another OS is
/// explicitly requested, [`WorkspaceError::WorkspaceExists`] if `dst_dir` already exists and is
/// non-empty, or [`WorkspaceError::IoPath`] on filesystem errors.
pub fn clone_dir_cow(
    src_dir: &Path,
    dst_dir: &Path,
    pref: CowBackendPreference,
) -> Result<WorkspaceBackendKind, WorkspaceError> {
    clone_dir_cow_detailed(src_dir, dst_dir, pref).map(|outcome| outcome.backend)
}

pub(crate) fn clone_dir_cow_detailed(
    src_dir: &Path,
    dst_dir: &Path,
    pref: CowBackendPreference,
) -> Result<CloneOutcome, WorkspaceError> {
    let src_meta = fs::symlink_metadata(src_dir)
        .map_err(|err| WorkspaceError::io_path("stat source projection", src_dir, err))?;
    if !src_meta.is_dir() {
        return Err(WorkspaceError::Unsupported(format!(
            "source path `{}` is not a directory",
            src_dir.display()
        )));
    }

    prepare_empty_or_absent_destination(dst_dir)?;

    match pref {
        CowBackendPreference::FallbackCopy => {
            let backend = clone_dir_recursive(src_dir, dst_dir, false)?;
            Ok(CloneOutcome {
                backend,
                preserved_timestamps: false,
            })
        }
        CowBackendPreference::MacOsClonefile => clone_macos(src_dir, dst_dir),
        CowBackendPreference::LinuxFiclone => {
            clone_linux_ficlone(src_dir, dst_dir).map(|b| CloneOutcome {
                backend: b,
                preserved_timestamps: false,
            })
        }
        CowBackendPreference::LinuxOverlayFs => {
            clone_linux_overlay(src_dir, dst_dir).map(|b| CloneOutcome {
                backend: b,
                preserved_timestamps: false,
            })
        }
        CowBackendPreference::Auto => clone_auto(src_dir, dst_dir),
    }
}

/// Clones a single file or symlink from `src_file` to `dst_file` using `reflink_or_copy` when
/// `try_reflink` is enabled, preserving Unix symlinks without dereferencing.
///
/// Returns `Ok(true)` if a fallback byte copy was used, or `Ok(false)` if reflink/symlink
/// succeeded without copying file contents.
///
/// # Errors
///
/// Returns [`WorkspaceError::IoPath`] or [`WorkspaceError::Unsupported`] if cloning fails.
pub(crate) fn clone_entry_file(
    src_file: &Path,
    dst_file: &Path,
    is_symlink: bool,
    try_reflink: bool,
) -> Result<bool, WorkspaceError> {
    if is_symlink {
        let target = fs::read_link(src_file)
            .map_err(|err| WorkspaceError::io_path("read symlink", src_file, err))?;
        create_symlink(&target, dst_file)?;
        return Ok(false);
    }

    if try_reflink {
        match reflink_copy::reflink_or_copy(src_file, dst_file) {
            Ok(None) => Ok(false),
            Ok(Some(_written)) => Ok(true),
            Err(err) => Err(WorkspaceError::io_path("reflink_or_copy", dst_file, err)),
        }
    } else {
        fs::copy(src_file, dst_file)
            .map_err(|err| WorkspaceError::io_path("copy file", dst_file, err))?;
        Ok(true)
    }
}

/// Creates a platform symbolic link at `dst` pointing to `target`.
///
/// # Errors
///
/// Returns [`WorkspaceError::IoPath`] on Unix symlink creation failure or
/// [`WorkspaceError::Unsupported`] on platforms without Unix symlink support.
#[cfg(unix)]
pub(crate) fn create_symlink(target: &Path, dst: &Path) -> Result<(), WorkspaceError> {
    std::os::unix::fs::symlink(target, dst)
        .map_err(|err| WorkspaceError::io_path("create symlink", dst, err))
}

#[cfg(not(unix))]
pub(crate) fn create_symlink(_target: &Path, dst: &Path) -> Result<(), WorkspaceError> {
    Err(WorkspaceError::Unsupported(format!(
        "symbolic links are unsupported on this platform for `{}`",
        dst.display()
    )))
}

/// Attempts to mount an `OverlayFS` filesystem using `layout` on Linux.
///
/// # Errors
///
/// Returns [`WorkspaceError::OverlayMountFailed`] if the `mount` invocation fails, or
/// [`WorkspaceError::Unsupported`] on non-Linux hosts.
#[cfg(target_os = "linux")]
pub fn mount_overlay(layout: &OverlayLayout) -> Result<(), WorkspaceError> {
    fs::create_dir_all(&layout.upper_dir)
        .map_err(|err| WorkspaceError::io_path("create upperdir", &layout.upper_dir, err))?;
    fs::create_dir_all(&layout.work_dir)
        .map_err(|err| WorkspaceError::io_path("create workdir", &layout.work_dir, err))?;
    fs::create_dir_all(&layout.merged_dir)
        .map_err(|err| WorkspaceError::io_path("create merged dir", &layout.merged_dir, err))?;

    let options = format!(
        "lowerdir={},upperdir={},workdir={}",
        escape_overlay_opt(&layout.lower_dir),
        escape_overlay_opt(&layout.upper_dir),
        escape_overlay_opt(&layout.work_dir),
    );
    let output = std::process::Command::new("mount")
        .args(["-t", "overlay", "overlay", "-o", &options])
        .arg(&layout.merged_dir)
        .output()
        .map_err(|err| {
            WorkspaceError::OverlayMountFailed(format!("failed to execute `mount`: {err}"))
        })?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(WorkspaceError::OverlayMountFailed(format!(
            "`mount -t overlay` failed with {}: {}",
            output.status,
            stderr.trim()
        )))
    }
}

/// Attempts to mount an `OverlayFS` filesystem using `layout` on Linux.
///
/// # Errors
///
/// Always returns [`WorkspaceError::Unsupported`] on non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn mount_overlay(_layout: &OverlayLayout) -> Result<(), WorkspaceError> {
    Err(WorkspaceError::Unsupported(
        "`OverlayFS` mounts are only supported on Linux".to_owned(),
    ))
}

/// Unmounts an `OverlayFS` `merged_dir` on Linux if mounted.
///
/// # Errors
///
/// Returns [`WorkspaceError::OverlayMountFailed`] if `umount` fails for a mounted directory,
/// or [`WorkspaceError::Unsupported`] on non-Linux platforms.
#[cfg(target_os = "linux")]
pub fn unmount_overlay(merged_dir: &Path) -> Result<(), WorkspaceError> {
    if !merged_dir.exists() {
        return Ok(());
    }
    let output = std::process::Command::new("umount")
        .arg(merged_dir)
        .output()
        .map_err(|err| {
            WorkspaceError::OverlayMountFailed(format!("failed to execute `umount`: {err}"))
        })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("not mounted") || lower.contains("no mount point specified") {
        return Ok(());
    }
    Err(WorkspaceError::OverlayMountFailed(format!(
        "`umount` failed with {}: {}",
        output.status,
        stderr.trim()
    )))
}

/// Unmounts an `OverlayFS` `merged_dir` on Linux.
///
/// # Errors
///
/// Always returns [`WorkspaceError::Unsupported`] on non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn unmount_overlay(_merged_dir: &Path) -> Result<(), WorkspaceError> {
    Err(WorkspaceError::Unsupported(
        "`OverlayFS` unmounts are only supported on Linux".to_owned(),
    ))
}

/// Parses Linux `/proc/mounts` (or `/proc/self/mounts`) content and returns `true` if `target`
/// appears as an active mount point, decoding octal escapes (`\040`, `\011`, `\012`, `\134`).
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use dvalin_workspace::parse_proc_mounts_is_mounted;
///
/// let mounts = "overlay /var/ws\\040one overlay rw,relatime 0 0\n";
/// assert!(parse_proc_mounts_is_mounted(mounts, Path::new("/var/ws one")));
/// assert!(!parse_proc_mounts_is_mounted(mounts, Path::new("/var/other")));
/// ```
#[must_use]
pub fn parse_proc_mounts_is_mounted(mounts_content: &str, target: &Path) -> bool {
    for line in mounts_content.lines() {
        let mut fields = line.split_ascii_whitespace();
        let _source = fields.next();
        let Some(mount_raw) = fields.next() else {
            continue;
        };
        if decode_proc_mount_path(mount_raw) == target {
            return true;
        }
    }
    false
}

fn decode_proc_mount_path(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && is_octal_digit(bytes[i + 1])
            && is_octal_digit(bytes[i + 2])
            && is_octal_digit(bytes[i + 3])
        {
            let decoded =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(decoded);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(out))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&out).into_owned())
    }
}

const fn is_octal_digit(byte: u8) -> bool {
    matches!(byte, b'0'..=b'7')
}

#[cfg(target_os = "linux")]
pub(crate) fn is_path_mounted_in_proc(target: &Path) -> bool {
    let Ok(content) =
        fs::read_to_string("/proc/self/mounts").or_else(|_| fs::read_to_string("/proc/mounts"))
    else {
        return false;
    };
    if parse_proc_mounts_is_mounted(&content, target) {
        return true;
    }
    fs::canonicalize(target).is_ok_and(|canon| parse_proc_mounts_is_mounted(&content, &canon))
}

/// Scans a Linux `OverlayFS` `upperdir` (or portable whiteout directory tree) in
/// `O(edited files)` time without walking `lowerdir`.
///
/// Compiles and runs identically across all platforms (including `macOS`), detecting:
/// - `Added`: files/symlinks in `upperdir` absent from `tracked_base_paths`
/// - `Modified`: files/symlinks in `upperdir` present in `tracked_base_paths`
/// - `Deleted`: `.wh.<filename>` whiteout marker files, `.wh..wh..opq` opaque directory markers,
///   Linux `trusted.overlay.opaque` / `user.overlay.opaque` xattrs (`"y"`), Unix `(0, 0)`
///   character-device whiteout nodes (`FileTypeExt::is_char_device` with
///   `MetadataExt::rdev() == 0`), and tracked paths replaced by file/directory type changes.
///
/// Returns deterministic entries sorted by [`CanonicalPath`].
///
/// # Errors
///
/// Returns [`WorkspaceError::IoPath`] if `upperdir` cannot be read or [`WorkspaceError::Core`]
/// if an entry path violates [`CanonicalPath`] invariants.
pub fn scan_overlay_upperdir(
    upperdir: &Path,
    tracked_base_paths: &BTreeSet<CanonicalPath>,
) -> Result<Vec<DirtyEntry>, WorkspaceError> {
    let meta = fs::symlink_metadata(upperdir)
        .map_err(|err| WorkspaceError::io_path("stat overlay upperdir", upperdir, err))?;
    if !meta.is_dir() {
        return Err(WorkspaceError::IoPath {
            operation: "scan overlay upperdir",
            path: upperdir.to_path_buf(),
            source: std::io::Error::new(ErrorKind::InvalidInput, "upperdir is not a directory"),
        });
    }

    let mut state = UpperdirScanState::default();
    if has_overlay_opaque_xattr(upperdir)? {
        state.root_opaque = true;
    }

    for entry_res in WalkDir::new(upperdir).follow_links(false).min_depth(1) {
        let entry = entry_res.map_err(|err| {
            let path = err.path().unwrap_or(upperdir).to_path_buf();
            WorkspaceError::io_path("walk overlay upperdir", path, err.into())
        })?;

        process_upperdir_entry(upperdir, &entry, tracked_base_paths, &mut state)?;
    }

    Ok(state.into_dirty_entries(tracked_base_paths))
}

#[derive(Default)]
struct UpperdirScanState {
    present_files: BTreeMap<CanonicalPath, DirtyEntryKind>,
    whiteouts: Vec<CanonicalPath>,
    opaque_dirs: Vec<CanonicalPath>,
    root_opaque: bool,
    replaced_dirs: Vec<CanonicalPath>,
}

impl UpperdirScanState {
    fn into_dirty_entries(self, tracked_base_paths: &BTreeSet<CanonicalPath>) -> Vec<DirtyEntry> {
        let mut dirty_map: BTreeMap<CanonicalPath, DirtyEntryKind> = BTreeMap::new();

        if self.root_opaque {
            for tracked in tracked_base_paths {
                dirty_map.insert(tracked.clone(), DirtyEntryKind::Deleted);
            }
        }

        for dir_path in &self.opaque_dirs {
            for tracked in tracked_base_paths {
                if tracked.starts_with_prefix(dir_path) {
                    dirty_map.insert(tracked.clone(), DirtyEntryKind::Deleted);
                }
            }
        }

        for whiteout_path in &self.whiteouts {
            for tracked in tracked_base_paths {
                if tracked == whiteout_path || tracked.starts_with_prefix(whiteout_path) {
                    dirty_map.insert(tracked.clone(), DirtyEntryKind::Deleted);
                }
            }
        }

        for replaced_file in self.replaced_dirs {
            dirty_map.insert(replaced_file, DirtyEntryKind::Deleted);
        }

        for (path, kind) in self.present_files {
            // If a regular file or symlink in upperdir replaced a tracked directory, mark all
            // tracked descendants strictly beneath `path/` as Deleted.
            if kind == DirtyEntryKind::Added {
                for tracked in tracked_base_paths.range((Bound::Excluded(&path), Bound::Unbounded))
                {
                    if !tracked.as_str().starts_with(path.as_str()) {
                        break;
                    }
                    let next_byte = tracked
                        .as_str()
                        .as_bytes()
                        .get(path.as_str().len())
                        .copied();
                    match next_byte {
                        Some(b'/') => {
                            dirty_map.insert(tracked.clone(), DirtyEntryKind::Deleted);
                        }
                        Some(b) if b > b'/' => break,
                        _ => {}
                    }
                }
            }
            dirty_map.insert(path, kind);
        }

        dirty_map
            .into_iter()
            .map(|(path, kind)| DirtyEntry { path, kind })
            .collect()
    }
}

fn process_upperdir_entry(
    upperdir: &Path,
    entry: &walkdir::DirEntry,
    tracked_base_paths: &BTreeSet<CanonicalPath>,
    state: &mut UpperdirScanState,
) -> Result<(), WorkspaceError> {
    let rel = entry
        .path()
        .strip_prefix(upperdir)
        .map_err(|_| WorkspaceError::IoPath {
            operation: "strip upperdir prefix",
            path: entry.path().to_path_buf(),
            source: std::io::Error::new(
                ErrorKind::InvalidInput,
                "entry is not under upperdir root",
            ),
        })?;

    let ft = entry.file_type();
    if is_char_zero_whiteout(entry, ft)? {
        let target = relative_path_to_canonical(rel)?;
        state.whiteouts.push(target);
        return Ok(());
    }

    if ft.is_dir() {
        let dir_name = entry.file_name().to_str().unwrap_or_default();
        if dir_name.starts_with(".wh..wh.") {
            return Ok(());
        }
        let dir_rel = relative_path_to_canonical(rel)?;
        if has_overlay_opaque_xattr(entry.path())? {
            state.opaque_dirs.push(dir_rel.clone());
        }
        if tracked_base_paths.contains(&dir_rel) {
            state.replaced_dirs.push(dir_rel);
        }
        return Ok(());
    }

    if !ft.is_file() && !ft.is_symlink() {
        return Ok(());
    }

    let file_name =
        entry
            .file_name()
            .to_str()
            .ok_or_else(|| dvalin_core::DvalinError::InvalidPath {
                path: entry.path().to_string_lossy().into_owned(),
                reason: "non-UTF-8 path segment in overlay upperdir".to_owned(),
            })?;

    if file_name == ".wh..wh..opq" {
        if let Some(parent_rel) = rel.parent()
            && !parent_rel.as_os_str().is_empty()
        {
            state
                .opaque_dirs
                .push(relative_path_to_canonical(parent_rel)?);
        } else {
            state.root_opaque = true;
        }
        return Ok(());
    }

    if let Some(target_name) = file_name.strip_prefix(".wh.") {
        if target_name.is_empty() || target_name.starts_with(".wh.") {
            return Ok(());
        }
        validate_segment(target_name)?;
        let target_path = match rel.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                relative_path_to_canonical(parent)?.join_segment(target_name)?
            }
            _ => CanonicalPath::parse(target_name)?,
        };
        state.whiteouts.push(target_path);
        return Ok(());
    }

    let canonical = relative_path_to_canonical(rel)?;
    let kind = if tracked_base_paths.contains(&canonical) {
        DirtyEntryKind::Modified
    } else {
        DirtyEntryKind::Added
    };
    state.present_files.insert(canonical, kind);
    Ok(())
}

#[cfg(target_os = "linux")]
fn has_overlay_opaque_xattr(path: &Path) -> Result<bool, WorkspaceError> {
    use rustix::io::Errno;

    let mut buf = [0u8; 8];
    for attr in ["trusted.overlay.opaque", "user.overlay.opaque"] {
        match rustix::fs::lgetxattr(path, attr, &mut buf[..]) {
            Ok(len) => {
                if buf.get(..len) == Some(b"y".as_slice()) {
                    return Ok(true);
                }
            }
            Err(Errno::NODATA | Errno::OPNOTSUPP | Errno::RANGE | Errno::PERM | Errno::ACCES) => {}
            Err(err) => {
                return Err(WorkspaceError::io_path(
                    "read overlay opaque xattr",
                    path,
                    std::io::Error::from_raw_os_error(err.raw_os_error()),
                ));
            }
        }
    }
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "Matches fallible Linux xattr check signature"
)]
fn has_overlay_opaque_xattr(_path: &Path) -> Result<bool, WorkspaceError> {
    Ok(false)
}

#[cfg(unix)]
fn is_char_zero_whiteout(
    entry: &walkdir::DirEntry,
    ft: walkdir::FileType,
) -> Result<bool, WorkspaceError> {
    use walkdir::os::unix::{FileTypeExt, MetadataExt};

    if !ft.is_char_device() {
        return Ok(false);
    }
    let meta = entry.metadata().map_err(|err| {
        WorkspaceError::io_path("stat char device node", entry.path(), err.into())
    })?;
    Ok(meta.rdev() == 0)
}

#[cfg(not(unix))]
fn is_char_zero_whiteout(
    _entry: &walkdir::DirEntry,
    _ft: walkdir::FileType,
) -> Result<bool, WorkspaceError> {
    Ok(false)
}

fn relative_path_to_canonical(rel: &Path) -> Result<CanonicalPath, WorkspaceError> {
    let mut joined = String::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                let seg = part
                    .to_str()
                    .ok_or_else(|| dvalin_core::DvalinError::InvalidPath {
                        path: rel.to_string_lossy().into_owned(),
                        reason: "non-UTF-8 path segment".to_owned(),
                    })?;
                validate_segment(seg)?;
                if !joined.is_empty() {
                    joined.push('/');
                }
                joined.push_str(seg);
            }
            other => {
                return Err(dvalin_core::DvalinError::InvalidPath {
                    path: rel.to_string_lossy().into_owned(),
                    reason: format!("unexpected path component {other:?}"),
                }
                .into());
            }
        }
    }
    Ok(CanonicalPath::parse(&joined)?)
}

fn prepare_empty_or_absent_destination(dst_dir: &Path) -> Result<(), WorkspaceError> {
    if let Some(parent) = dst_dir.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| WorkspaceError::io_path("create workspace parent", parent, err))?;
    }

    match fs::symlink_metadata(dst_dir) {
        Ok(meta) => {
            if meta.is_dir()
                && fs::read_dir(dst_dir)
                    .map_err(|err| WorkspaceError::io_path("read destination dir", dst_dir, err))?
                    .next()
                    .is_none()
            {
                fs::remove_dir(dst_dir).map_err(|err| {
                    WorkspaceError::io_path("remove empty destination dir", dst_dir, err)
                })?;
                Ok(())
            } else {
                Err(WorkspaceError::WorkspaceExists(
                    dst_dir.display().to_string(),
                ))
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(WorkspaceError::io_path(
            "stat destination dir",
            dst_dir,
            err,
        )),
    }
}

#[cfg(target_os = "macos")]
fn clone_auto(src_dir: &Path, dst_dir: &Path) -> Result<CloneOutcome, WorkspaceError> {
    clone_macos(src_dir, dst_dir)
}

#[cfg(target_os = "linux")]
fn clone_auto(src_dir: &Path, dst_dir: &Path) -> Result<CloneOutcome, WorkspaceError> {
    clone_linux_ficlone(src_dir, dst_dir).map(|backend| CloneOutcome {
        backend,
        preserved_timestamps: false,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn clone_auto(src_dir: &Path, dst_dir: &Path) -> Result<CloneOutcome, WorkspaceError> {
    clone_dir_recursive(src_dir, dst_dir, false).map(|backend| CloneOutcome {
        backend,
        preserved_timestamps: false,
    })
}

#[cfg(target_os = "macos")]
fn clone_macos(src_dir: &Path, dst_dir: &Path) -> Result<CloneOutcome, WorkspaceError> {
    match reflink_copy::reflink(src_dir, dst_dir) {
        Ok(()) => Ok(CloneOutcome {
            backend: WorkspaceBackendKind::MacOsClonefile,
            preserved_timestamps: true,
        }),
        Err(err) if is_cow_fallback_error(&err) => {
            let _ = fs::remove_dir_all(dst_dir);
            clone_dir_recursive(src_dir, dst_dir, true).map(|backend| CloneOutcome {
                backend,
                preserved_timestamps: false,
            })
        }
        Err(err) => Err(WorkspaceError::io_path("clonefile directory", dst_dir, err)),
    }
}

#[cfg(not(target_os = "macos"))]
fn clone_macos(_src_dir: &Path, _dst_dir: &Path) -> Result<CloneOutcome, WorkspaceError> {
    Err(WorkspaceError::Unsupported(
        "`macOS` clonefile() is only supported on `macOS`".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn clone_linux_ficlone(
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<WorkspaceBackendKind, WorkspaceError> {
    clone_dir_recursive(src_dir, dst_dir, true)
}

#[cfg(not(target_os = "linux"))]
fn clone_linux_ficlone(
    _src_dir: &Path,
    _dst_dir: &Path,
) -> Result<WorkspaceBackendKind, WorkspaceError> {
    Err(WorkspaceError::Unsupported(
        "Linux `FICLONE` is only supported on Linux".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn clone_linux_overlay(
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<WorkspaceBackendKind, WorkspaceError> {
    let Some(name) = dst_dir.file_name().and_then(|s| s.to_str()) else {
        return clone_linux_ficlone(src_dir, dst_dir);
    };
    let overlay_root = dst_dir.with_file_name(format!(".{name}.overlay"));
    let layout = OverlayLayout::new(
        src_dir.to_path_buf(),
        overlay_root.join("upper"),
        overlay_root.join("work"),
        dst_dir.to_path_buf(),
    );

    if mount_overlay(&layout).is_ok() {
        return Ok(WorkspaceBackendKind::LinuxOverlayFs);
    }

    let _ = fs::remove_dir_all(&overlay_root);
    let _ = fs::remove_dir_all(dst_dir);
    clone_linux_ficlone(src_dir, dst_dir)
}

#[cfg(not(target_os = "linux"))]
fn clone_linux_overlay(
    _src_dir: &Path,
    _dst_dir: &Path,
) -> Result<WorkspaceBackendKind, WorkspaceError> {
    Err(WorkspaceError::Unsupported(
        "Linux `OverlayFS` is only supported on Linux".to_owned(),
    ))
}

#[cfg(target_os = "macos")]
fn is_cow_fallback_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::Unsupported | ErrorKind::CrossesDevices | ErrorKind::InvalidInput
    ) {
        return true;
    }
    matches!(err.raw_os_error(), Some(18 | 45 | 78 | 22))
}

fn clone_dir_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    try_reflink: bool,
) -> Result<WorkspaceBackendKind, WorkspaceError> {
    let result = clone_dir_recursive_inner(src_dir, dst_dir, try_reflink);
    if result.is_err() {
        let _ = fs::remove_dir_all(dst_dir);
    }
    result
}

fn clone_dir_recursive_inner(
    src_dir: &Path,
    dst_dir: &Path,
    try_reflink: bool,
) -> Result<WorkspaceBackendKind, WorkspaceError> {
    fs::create_dir_all(dst_dir)
        .map_err(|err| WorkspaceError::io_path("create workspace directory", dst_dir, err))?;

    let mut used_fallback_copy = !try_reflink;
    let mut saw_regular_file = false;

    for entry_res in WalkDir::new(src_dir).follow_links(false).min_depth(1) {
        let entry = entry_res.map_err(|err| {
            let path = err.path().unwrap_or(src_dir).to_path_buf();
            WorkspaceError::io_path("walk source projection", path, err.into())
        })?;
        let rel = entry
            .path()
            .strip_prefix(src_dir)
            .map_err(|_| WorkspaceError::IoPath {
                operation: "strip source prefix",
                path: entry.path().to_path_buf(),
                source: std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "entry is not under source root",
                ),
            })?;
        let dst_entry = dst_dir.join(rel);
        let ft = entry.file_type();

        if ft.is_dir() {
            fs::create_dir_all(&dst_entry)
                .map_err(|err| WorkspaceError::io_path("create cloned dir", &dst_entry, err))?;
        } else if ft.is_symlink() {
            if let Some(parent) = dst_entry.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| WorkspaceError::io_path("create symlink parent", parent, err))?;
            }
            clone_entry_file(entry.path(), &dst_entry, true, try_reflink)?;
        } else if ft.is_file() {
            if let Some(parent) = dst_entry.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| WorkspaceError::io_path("create file parent", parent, err))?;
            }
            saw_regular_file = true;
            if clone_entry_file(entry.path(), &dst_entry, false, try_reflink)? {
                used_fallback_copy = true;
            }
        }
    }

    if !try_reflink || used_fallback_copy || !saw_regular_file {
        if !try_reflink || used_fallback_copy {
            return Ok(WorkspaceBackendKind::FallbackCopy);
        }
        if cfg!(target_os = "macos") {
            return Ok(WorkspaceBackendKind::MacOsClonefile);
        }
        if cfg!(target_os = "linux") {
            return Ok(WorkspaceBackendKind::LinuxFiclone);
        }
        return Ok(WorkspaceBackendKind::FallbackCopy);
    }

    if cfg!(target_os = "macos") {
        Ok(WorkspaceBackendKind::MacOsClonefile)
    } else if cfg!(target_os = "linux") {
        Ok(WorkspaceBackendKind::LinuxFiclone)
    } else {
        Ok(WorkspaceBackendKind::FallbackCopy)
    }
}

#[cfg(target_os = "linux")]
fn escape_overlay_opt(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, ',' | ':' | '\\') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}
