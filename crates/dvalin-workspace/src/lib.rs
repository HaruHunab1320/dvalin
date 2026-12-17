//! Cross-platform Copy-on-Write (`CoW`) workspace materializer and `O(edited)` dirty scanner
//! for Dvalin.
//!
//! # Architecture
//!
//! - [`ProjectionCache`] materializes immutable CAS trees once into
//!   `<cache_root>/projections/<tree_id>/` via per-tree locking and atomic staging renames,
//!   validating path segments and rejecting symlink root escapes.
//! - [`clone_dir_cow`] clones cached projections into writable workspaces using APFS
//!   `clonefile()` on `macOS`, `OverlayFS` or `FICLONE` on Linux, or portable recursive copying.
//! - [`BaselineIndex`], [`DirtyJournal`], [`scan_dirty_entries`], and [`scan_overlay_upperdir`]
//!   detect `Added`, `Modified`, and `Deleted` workspace paths in `O(edited)` / parallel stat time
//!   without reading untouched file bytes.
//! - [`LocalWorkspaceProvider`] implements [`dvalin_core::WorkspaceProvider`].

pub mod cow;
pub mod error;
pub mod projection;
pub mod provider;
pub mod status;

pub use cow::{
    CowBackendPreference, OverlayLayout, clone_dir_cow, make_dir_tree_writable, mount_overlay,
    parse_proc_mounts_is_mounted, scan_overlay_upperdir, unmount_overlay,
    validate_dir_symlink_containment, validate_dir_symlink_containment_with_prefix,
};
pub use error::WorkspaceError;
pub use projection::{ProjectionCache, ProjectionManifest, validate_symlink_target};
pub use provider::{LocalWorkspaceConfig, LocalWorkspaceProvider};
pub use status::{
    BaselineEntry, BaselineIndex, DirtyJournal, FileDiffEntry, capture_baseline_from_dir,
    diff_workspace_files, scan_dirty_entries,
};
