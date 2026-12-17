//! Pure domain model, canonical Merkle encodings, capability rules, and storage/workspace
//! trait contracts for Dvalin.
//!
//! `dvalin-core` is strictly free of filesystem I/O, network libraries, and async runtimes
//! (mechanically enforced by `tests/architecture_dag.rs`).

pub mod capability;
pub mod changeset;
pub mod diff;
pub mod error;
pub mod hash;
pub mod id;
pub mod merge;
pub mod merkle;
pub mod path;
pub mod traits;
pub mod tree;

pub use capability::{CapabilityScope, Permission};
pub use changeset::{
    AuditEvent, BlameEntry, CasRefOutcome, Changeset, ChangesetBody, DeltaKind, NewAuditEvent,
    PathDelta, RefRecord, StoredChangeset, WorkspaceLease,
};
pub use diff::{
    MAX_MERKLE_WALK_DEPTH, MAX_MERKLE_WALK_ENTRIES, MAX_MERKLE_WALK_NODES, SubtreeHashDelta,
    TreeLookup, TreePatch, TreePatchOp, affected_subtrees, apply_patch, diff_snapshots, diff_trees,
};
pub use error::{DvalinError, Result};
pub use hash::{
    ACTION_DOMAIN_PREFIX, BLOB_DOMAIN_PREFIX, BlobHasher, BlobId, CHANGESET_DOMAIN_PREFIX,
    ChangesetId, ObjectId, TREE_DOMAIN_PREFIX, TreeId,
};
pub use id::{ActorId, RefName, RepoId, WalSeq, WorkspaceId};
pub use merge::{
    BlobLookup, LineConflictHunk, TextMergeOutcome, TreeMergeConflict, TreeMergeConflictKind,
    TreeMergeOutcome, is_binary, merge_text_3way, merge_trees,
};
pub use merkle::{LeafEntry, LeafKind, MerkleTreeSnapshot, build_merkle_tree};
pub use path::{
    CanonicalPath, MAX_PATH_BYTES, MAX_SEGMENT_BYTES, MAX_SYMLINK_HOPS, validate_segment,
    validate_symlink_chains, validate_symlink_target, validate_tree_case_collisions,
};
pub use traits::{
    CasStore, ColdStore, DirtyEntry, DirtyEntryKind, MaterializeRequest, MetadataStore,
    WorkspaceBackendKind, WorkspaceHandle, WorkspaceProvider, WorkspaceStatus,
};
pub use tree::{EntryKind, FileMode, Tree, TreeEntry};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    type BoxError = Box<dyn std::error::Error>;

    #[test]
    fn domain_separation_prevents_cross_type_collisions() {
        let raw = b"identical-bytes";
        let blob = BlobId::hash_bytes(raw);
        let tree = TreeId::hash_canonical(raw);
        let cs = ChangesetId::hash_canonical(raw);

        assert_ne!(blob.as_bytes(), tree.as_bytes());
        assert_ne!(blob.as_bytes(), cs.as_bytes());
        assert_ne!(tree.as_bytes(), cs.as_bytes());

        let mut hasher = BlobHasher::new();
        hasher.update(b"identical-");
        hasher.update(b"bytes");
        assert_eq!(hasher.finalize(), blob);
    }

    #[test]
    fn digest_ids_round_trip_hex_and_json() -> std::result::Result<(), BoxError> {
        let blob = BlobId::hash_bytes(b"payload");
        let hex = blob.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(BlobId::from_hex(&hex)?, blob);

        let obj = ObjectId::Blob(blob);
        let encoded = serde_json::to_string(&obj)?;
        let decoded: ObjectId = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, obj);

        assert!(BlobId::from_hex("abcd").is_err());
        assert!(TreeId::from_hex(&"z".repeat(64)).is_err());
        Ok(())
    }

    #[test]
    fn canonical_path_rejects_traversal_and_malformed_json() -> std::result::Result<(), BoxError> {
        let valid = CanonicalPath::parse("crates/dvalin-core/src/lib.rs")?;
        assert_eq!(valid.file_name(), "lib.rs");
        assert_eq!(
            valid.parent(),
            Some(CanonicalPath::parse("crates/dvalin-core/src")?)
        );
        assert!(valid.starts_with_prefix(&CanonicalPath::parse("crates/dvalin-core")?));
        assert!(!valid.starts_with_prefix(&CanonicalPath::parse("crates/dvalin-co")?));
        assert_eq!(
            CanonicalPath::parse("SRC/Lib.rs")?.case_folded_key(),
            "src/lib.rs"
        );

        let invalid_cases = [
            "",
            "/",
            "/abs/path",
            "trailing/",
            "a//b",
            "a/./b",
            "../secret",
            "a/../b",
            "back\\slash",
            "nul\0byte",
            "ctrl\nchar",
        ];
        for bad in invalid_cases {
            assert!(
                CanonicalPath::parse(bad).is_err(),
                "expected `{bad:?}` to fail validation"
            );
            let json_bad = serde_json::to_string(bad)?;
            assert!(
                serde_json::from_str::<CanonicalPath>(&json_bad).is_err(),
                "expected JSON `{json_bad}` to fail CanonicalPath deserialization"
            );
        }

        let joined = CanonicalPath::parse("crates")?.join_segment("dvalin-core")?;
        assert_eq!(joined.as_str(), "crates/dvalin-core");
        Ok(())
    }

    #[test]
    fn tree_canonical_encoding_is_insertion_order_independent() -> Result<()> {
        let blob_a = BlobId::hash_bytes(b"alpha");
        let blob_b = BlobId::hash_bytes(b"beta");
        let sub_tree = TreeId::hash_canonical(b"subtree");

        let mut tree_one = Tree::new();
        tree_one.insert(TreeEntry::new(
            "z_exec.sh",
            EntryKind::Blob {
                id: blob_b,
                size: 4,
            },
            FileMode::Executable,
        )?)?;
        tree_one.insert(TreeEntry::new(
            "a_file.txt",
            EntryKind::Blob {
                id: blob_a,
                size: 5,
            },
            FileMode::Regular,
        )?)?;
        tree_one.insert(TreeEntry::new(
            "m_dir",
            EntryKind::Tree { id: sub_tree },
            FileMode::Directory,
        )?)?;

        let mut tree_two = Tree::new();
        tree_two.insert(TreeEntry::new(
            "m_dir",
            EntryKind::Tree { id: sub_tree },
            FileMode::Directory,
        )?)?;
        tree_two.insert(TreeEntry::new(
            "a_file.txt",
            EntryKind::Blob {
                id: blob_a,
                size: 5,
            },
            FileMode::Regular,
        )?)?;
        tree_two.insert(TreeEntry::new(
            "z_exec.sh",
            EntryKind::Blob {
                id: blob_b,
                size: 4,
            },
            FileMode::Executable,
        )?)?;

        let bytes_one = tree_one.canonical_bytes()?;
        let bytes_two = tree_two.canonical_bytes()?;
        assert_eq!(bytes_one, bytes_two);
        assert_eq!(tree_one.compute_id()?, tree_two.compute_id()?);

        let decoded = Tree::from_canonical_bytes(&bytes_one)?;
        assert_eq!(decoded, tree_one);
        assert!(
            TreeEntry::new("bad", EntryKind::Tree { id: sub_tree }, FileMode::Regular).is_err()
        );
        Ok(())
    }

    #[test]
    fn changeset_canonical_id_and_verification() -> Result<()> {
        let repo = RepoId::parse("dvalin")?;
        let author = ActorId::parse("agent:lane-a")?;
        let tree = Tree::new().compute_id()?;

        let mut metadata = BTreeMap::new();
        metadata.insert("lane".to_owned(), "m0".to_owned());

        let cs_one = Changeset::from_body(ChangesetBody {
            repo: repo.clone(),
            parents: Vec::new(),
            tree,
            author: author.clone(),
            timestamp_ms: 1_700_000_000_000,
            message: "initial root".to_owned(),
            deltas: vec![
                PathDelta {
                    path: CanonicalPath::parse("src/z.rs")?,
                    kind: DeltaKind::Added,
                },
                PathDelta {
                    path: CanonicalPath::parse("src/a.rs")?,
                    kind: DeltaKind::Added,
                },
            ],
            metadata: metadata.clone(),
        })?;

        let cs_two = Changeset::from_body(ChangesetBody {
            repo,
            parents: Vec::new(),
            tree,
            author,
            timestamp_ms: 1_700_000_000_000,
            message: "initial root".to_owned(),
            deltas: vec![
                PathDelta {
                    path: CanonicalPath::parse("src/a.rs")?,
                    kind: DeltaKind::Added,
                },
                PathDelta {
                    path: CanonicalPath::parse("src/z.rs")?,
                    kind: DeltaKind::Added,
                },
            ],
            metadata,
        })?;

        assert_eq!(cs_one.id, cs_two.id);
        cs_one.verify_id()?;

        let mut tampered = cs_one;
        tampered.message.push('!');
        assert!(matches!(
            tampered.verify_id(),
            Err(DvalinError::HashMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn capability_scope_enforces_repo_permission_and_prefix() -> Result<()> {
        let repo_a = RepoId::parse("repo-a")?;
        let repo_b = RepoId::parse("repo-b")?;
        let cas_prefix = CanonicalPath::parse("crates/dvalin-cas")?;
        let cas_file = CanonicalPath::parse("crates/dvalin-cas/src/lib.rs")?;
        let store_file = CanonicalPath::parse("crates/dvalin-store/src/lib.rs")?;

        let scoped = CapabilityScope::new(
            repo_a.clone(),
            vec![cas_prefix],
            BTreeSet::from([Permission::Read, Permission::Write]),
        );

        assert!(scoped.allows(&repo_a, Permission::Write, Some(&cas_file)));
        assert!(!scoped.allows(&repo_a, Permission::Write, Some(&store_file)));
        assert!(!scoped.allows(&repo_a, Permission::Write, None));
        assert!(!scoped.allows(&repo_a, Permission::Land, Some(&cas_file)));
        assert!(!scoped.allows(&repo_b, Permission::Read, Some(&cas_file)));

        let admin = CapabilityScope::new(
            repo_a.clone(),
            Vec::new(),
            BTreeSet::from([Permission::Admin]),
        );
        assert!(admin.allows(&repo_a, Permission::Land, Some(&store_file)));
        assert!(!admin.allows(&repo_b, Permission::Admin, None));
        Ok(())
    }

    #[test]
    fn core_traits_are_dyn_compatible() {
        fn _assert_dyn_safe(
            _: &dyn CasStore,
            _: &dyn ColdStore,
            _: &dyn MetadataStore,
            _: &dyn WorkspaceProvider,
        ) {
        }
    }
}
