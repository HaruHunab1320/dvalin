//! Property-based tests (`proptest`) and fuzz-smoke suites for `dvalin-core`.

use std::collections::BTreeMap;

use dvalin_core::{
    BlobId, CanonicalPath, EntryKind, FileMode, LeafEntry, LeafKind, MerkleTreeSnapshot,
    TextMergeOutcome, Tree, TreeEntry, TreeId, TreeMergeOutcome, affected_subtrees, apply_patch,
    build_merkle_tree, diff_snapshots, diff_trees, is_binary, merge_text_3way, merge_trees,
    validate_symlink_target,
};
use proptest::prelude::*;

type BoxError = Box<dyn std::error::Error>;

fn segment_strategy() -> impl Strategy<Value = String> {
    "[a-z]{1,6}".prop_map(|s| s)
}

fn canonical_path_strategy() -> impl Strategy<Value = CanonicalPath> {
    prop::collection::vec(segment_strategy(), 1..=4).prop_filter_map("valid path", |segs| {
        CanonicalPath::parse(&segs.join("/")).ok()
    })
}

fn leaf_kind_and_mode_strategy() -> impl Strategy<Value = (FileMode, LeafKind, Vec<u8>)> {
    (
        prop_oneof![Just(0u8), Just(1u8), Just(2u8)],
        prop::collection::vec(any::<u8>(), 0..=64),
    )
        .prop_map(|(variant, payload)| {
            let id = BlobId::hash_bytes(&payload);
            let size = u64::try_from(payload.len()).unwrap_or(0);
            match variant {
                0 => (FileMode::Regular, LeafKind::Blob { id, size }, payload),
                1 => (FileMode::Executable, LeafKind::Blob { id, size }, payload),
                _ => (FileMode::Symlink, LeafKind::Symlink { target: id }, payload),
            }
        })
}

fn valid_leaf_set_strategy() -> impl Strategy<Value = (Vec<LeafEntry>, BTreeMap<BlobId, Vec<u8>>)> {
    prop::collection::vec(
        (canonical_path_strategy(), leaf_kind_and_mode_strategy()),
        0..=16,
    )
    .prop_map(|raw_items| {
        let mut candidate: BTreeMap<CanonicalPath, (LeafEntry, Vec<u8>)> = BTreeMap::new();
        for (path, (mode, kind, bytes)) in raw_items {
            // Keep paths prefix-free so no file-vs-directory conflicts occur in valid sets.
            let clashes = candidate.keys().any(|existing| {
                existing.starts_with_prefix(&path) || path.starts_with_prefix(existing)
            });
            if !clashes {
                candidate.insert(path.clone(), (LeafEntry { path, mode, kind }, bytes));
            }
        }

        let mut entries = Vec::with_capacity(candidate.len());
        let mut blobs = BTreeMap::new();
        for (entry, bytes) in candidate.into_values() {
            match entry.kind {
                LeafKind::Blob { id, .. } => {
                    blobs.insert(id, bytes);
                }
                LeafKind::Symlink { target } => {
                    blobs.insert(target, bytes);
                }
            }
            entries.push(entry);
        }
        (entries, blobs)
    })
}

fn text_document_strategy() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::collection::vec(
            prop_oneof!["a", "b", "c", "d", "e", "x", "y", "z", ""],
            0..=16,
        ),
        any::<bool>(),
    )
        .prop_map(|(lines, trailing_nl)| {
            if lines.is_empty() {
                return Vec::new();
            }
            let mut out = lines.join("\n");
            if trailing_nl {
                out.push('\n');
            }
            out.into_bytes()
        })
}

fn tree_with_entries_strategy() -> impl Strategy<Value = Tree> {
    prop::collection::vec(
        (
            segment_strategy(),
            prop_oneof![Just(0u8), Just(1u8), Just(2u8), Just(3u8)],
            any::<[u8; 32]>(),
            any::<u64>(),
        ),
        0..=12,
    )
    .prop_filter_map("valid tree", |items| {
        let mut tree = Tree::new();
        for (name, variant, digest, size) in items {
            let (kind, mode) = match variant {
                0 => (
                    EntryKind::Blob {
                        id: BlobId::from_bytes(digest),
                        size,
                    },
                    FileMode::Regular,
                ),
                1 => (
                    EntryKind::Blob {
                        id: BlobId::from_bytes(digest),
                        size,
                    },
                    FileMode::Executable,
                ),
                2 => (
                    EntryKind::Tree {
                        id: TreeId::from_bytes(digest),
                    },
                    FileMode::Directory,
                ),
                _ => (
                    EntryKind::Symlink {
                        target: BlobId::from_bytes(digest),
                    },
                    FileMode::Symlink,
                ),
            };
            let entry = TreeEntry::new(name, kind, mode).ok()?;
            tree.insert(entry).ok()?;
        }
        Some(tree)
    })
}

fn text_leaf_snapshot_strategy()
-> impl Strategy<Value = (MerkleTreeSnapshot, BTreeMap<BlobId, Vec<u8>>)> {
    prop::collection::vec(
        (
            canonical_path_strategy(),
            prop_oneof![Just(FileMode::Regular), Just(FileMode::Executable)],
            text_document_strategy(),
        ),
        0..=12,
    )
    .prop_filter_map("valid text snapshot", |items| {
        let mut chosen: BTreeMap<CanonicalPath, (LeafEntry, Vec<u8>)> = BTreeMap::new();
        for (path, mode, bytes) in items {
            let clashes = chosen.keys().any(|existing| {
                existing.starts_with_prefix(&path) || path.starts_with_prefix(existing)
            });
            if !clashes {
                let id = BlobId::hash_bytes(&bytes);
                let size = u64::try_from(bytes.len()).ok()?;
                let entry = LeafEntry::new(path.clone(), mode, LeafKind::Blob { id, size }).ok()?;
                chosen.insert(path, (entry, bytes));
            }
        }
        let mut blobs = BTreeMap::new();
        let mut entries = Vec::with_capacity(chosen.len());
        for (entry, bytes) in chosen.into_values() {
            if let LeafKind::Blob { id, .. } = entry.kind {
                blobs.insert(id, bytes);
            }
            entries.push(entry);
        }
        let snapshot = build_merkle_tree(entries).ok()?;
        Some((snapshot, blobs))
    })
}

fn deterministic_rng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xff) as u8);
    }
    out
}

proptest! {
    #[test]
    fn prop_merkle_insertion_order_independence(
        (entries, _blobs) in valid_leaf_set_strategy(),
        seed in any::<u64>(),
    ) {
        let mut shuffled = entries.clone();
        // Deterministic Fisher-Yates shuffle driven by `seed`
        let mut state = seed;
        for idx in (1..shuffled.len()).rev() {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let swap_idx = usize::try_from(state % u64::try_from(idx + 1).unwrap_or(1)).unwrap_or(0);
            shuffled.swap(idx, swap_idx);
        }

        let snap_a = build_merkle_tree(entries.clone())?;
        let snap_b = build_merkle_tree(shuffled)?;

        prop_assert_eq!(&snap_a.root, &snap_b.root);
        prop_assert_eq!(&snap_a.trees, &snap_b.trees);
        prop_assert_eq!(&snap_a.directory_hashes, &snap_b.directory_hashes);
        prop_assert_eq!(snap_a.flatten()?.len(), entries.len());
    }

    #[test]
    fn prop_tree_binary_encode_decode_roundtrip(tree in tree_with_entries_strategy()) {
        let encoded = tree.canonical_bytes()?;
        let decoded = Tree::from_canonical_bytes(&encoded)?;
        prop_assert_eq!(&decoded, &tree);
        prop_assert_eq!(decoded.compute_id()?, tree.compute_id()?);
    }

    #[test]
    fn prop_diff_and_apply_patch_roundtrip(
        (old_entries, _) in valid_leaf_set_strategy(),
        (new_entries, _) in valid_leaf_set_strategy(),
    ) {
        let old_snap = build_merkle_tree(old_entries)?;
        let new_snap = build_merkle_tree(new_entries)?;

        let patch = diff_snapshots(&old_snap, &new_snap)?;
        let patched = apply_patch(&old_snap, &patch)?;
        prop_assert_eq!(&patched, &new_snap);

        let deltas = diff_trees(Some(&old_snap.root), Some(&new_snap.root), &old_snap, &new_snap)?;
        prop_assert_eq!(deltas, patch.path_deltas());
    }

    #[test]
    fn prop_text_merge_invariants_and_symmetry(
        base in text_document_strategy(),
        ours in text_document_strategy(),
        theirs in text_document_strategy(),
    ) {
        prop_assert_eq!(
            merge_text_3way(&base, &ours, &ours),
            TextMergeOutcome::Clean(ours.clone())
        );
        prop_assert_eq!(
            merge_text_3way(&base, &base, &theirs),
            TextMergeOutcome::Clean(theirs.clone())
        );
        prop_assert_eq!(
            merge_text_3way(&base, &ours, &base),
            TextMergeOutcome::Clean(ours.clone())
        );

        let forward = merge_text_3way(&base, &ours, &theirs);
        let reverse = merge_text_3way(&base, &theirs, &ours);

        match (&forward, &reverse) {
            (TextMergeOutcome::Clean(a), TextMergeOutcome::Clean(b)) => {
                prop_assert_eq!(a, b);
            }
            (
                TextMergeOutcome::Conflict { hunks: h1, rendered: r1 },
                TextMergeOutcome::Conflict { hunks: h2, rendered: r2 },
            ) => {
                prop_assert_eq!(h1.len(), h2.len());
                prop_assert!(!h1.is_empty());
                let r1_str = core::str::from_utf8(r1).map_err(|e| TestCaseError::fail(e.to_string()))?;
                let r2_str = core::str::from_utf8(r2).map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert!(r1_str.contains("<<<<<<< ours\n"));
                prop_assert!(r1_str.contains("||||||| base\n"));
                prop_assert!(r1_str.contains("=======\n"));
                prop_assert!(r1_str.contains(">>>>>>> theirs\n"));
                prop_assert!(r2_str.contains("<<<<<<< ours\n"));
                for (left, right) in h1.iter().zip(h2.iter()) {
                    prop_assert_eq!(left.base_start_line, right.base_start_line);
                    prop_assert_eq!(&left.base_lines, &right.base_lines);
                    prop_assert_eq!(&left.ours_lines, &right.theirs_lines);
                    prop_assert_eq!(&left.theirs_lines, &right.ours_lines);
                }
            }
            (TextMergeOutcome::BinaryConflict, TextMergeOutcome::BinaryConflict) => {}
            _ => prop_assert!(false, "asymmetric text merge outcome: {:?} vs {:?}", forward, reverse),
        }
    }

    #[test]
    fn prop_tree_merge_invariants_and_conflict_order(
        (base, base_blobs) in text_leaf_snapshot_strategy(),
        (ours, ours_blobs) in text_leaf_snapshot_strategy(),
        (theirs, theirs_blobs) in text_leaf_snapshot_strategy(),
    ) {
        let mut blobs = BTreeMap::new();
        blobs.extend(base_blobs);
        blobs.extend(ours_blobs);
        blobs.extend(theirs_blobs);

        match merge_trees(&base, &ours, &ours, &blobs)? {
            TreeMergeOutcome::Clean { snapshot, .. } => prop_assert_eq!(&snapshot, &ours),
            TreeMergeOutcome::Conflicts(c) => prop_assert!(false, "expected clean merge(base, x, x), got {c:?}"),
        }
        match merge_trees(&base, &base, &theirs, &blobs)? {
            TreeMergeOutcome::Clean { snapshot, .. } => prop_assert_eq!(&snapshot, &theirs),
            TreeMergeOutcome::Conflicts(c) => prop_assert!(false, "expected clean merge(base, base, x), got {c:?}"),
        }
        match merge_trees(&base, &ours, &base, &blobs)? {
            TreeMergeOutcome::Clean { snapshot, .. } => prop_assert_eq!(&snapshot, &ours),
            TreeMergeOutcome::Conflicts(c) => prop_assert!(false, "expected clean merge(base, x, base), got {c:?}"),
        }

        let forward = merge_trees(&base, &ours, &theirs, &blobs)?;
        let reverse = merge_trees(&base, &theirs, &ours, &blobs)?;

        match (forward, reverse) {
            (
                TreeMergeOutcome::Clean { snapshot: s1, .. },
                TreeMergeOutcome::Clean { snapshot: s2, .. },
            ) => {
                prop_assert_eq!(s1, s2);
            }
            (TreeMergeOutcome::Conflicts(c1), TreeMergeOutcome::Conflicts(c2)) => {
                prop_assert!(c1.windows(2).all(|w| w[0].path < w[1].path));
                prop_assert!(c2.windows(2).all(|w| w[0].path < w[1].path));
                let keys1: Vec<_> = c1.iter().map(|c| (&c.path, c.kind)).collect();
                let keys2: Vec<_> = c2.iter().map(|c| (&c.path, c.kind)).collect();
                prop_assert_eq!(keys1, keys2);
            }
            (f, r) => prop_assert!(false, "asymmetric tree merge outcome: {f:?} vs {r:?}"),
        }
    }

    #[test]
    fn prop_fuzz_smoke_random_inputs_never_panic(
        raw_path in "\\PC{0,128}",
        raw_tree_bytes in prop::collection::vec(any::<u8>(), 0..=256),
        raw_base in prop::collection::vec(any::<u8>(), 0..=128),
        raw_ours in prop::collection::vec(any::<u8>(), 0..=128),
        raw_theirs in prop::collection::vec(any::<u8>(), 0..=128),
    ) {
        if let Ok(parsed) = CanonicalPath::parse(&raw_path) {
            prop_assert_eq!(CanonicalPath::parse(parsed.as_str())?, parsed.clone());
            let _ = validate_symlink_target(&parsed, &raw_path);
        }
        let anchor = CanonicalPath::parse("a/b/link")?;
        if raw_path.is_empty()
            || raw_path.starts_with('/')
            || raw_path.contains('\\')
            || raw_path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        {
            prop_assert!(validate_symlink_target(&anchor, &raw_path).is_err());
        }
        if let Ok(tree) = Tree::from_canonical_bytes(&raw_tree_bytes) {
            let reencoded = tree.canonical_bytes()?;
            prop_assert_eq!(Tree::from_canonical_bytes(&reencoded)?, tree);
        }
        let outcome = merge_text_3way(&raw_base, &raw_ours, &raw_theirs);
        if raw_ours != raw_theirs
            && raw_base != raw_ours
            && raw_base != raw_theirs
            && (is_binary(&raw_base) || is_binary(&raw_ours) || is_binary(&raw_theirs))
        {
            prop_assert_eq!(outcome, TextMergeOutcome::BinaryConflict);
        }
    }

    #[test]
    fn prop_affected_subtrees_matches_directory_hash_changes(
        (old_entries, _) in valid_leaf_set_strategy(),
        (new_entries, _) in valid_leaf_set_strategy(),
    ) {
        let old_snap = build_merkle_tree(old_entries)?;
        let new_snap = build_merkle_tree(new_entries)?;

        let subtrees = affected_subtrees(
            Some(&old_snap.root),
            Some(&new_snap.root),
            &old_snap,
            &new_snap,
        )?;
        prop_assert!(subtrees.windows(2).all(|w| w[0].directory < w[1].directory));
        for delta in &subtrees {
            prop_assert_ne!(delta.old_tree, delta.new_tree);
            prop_assert_eq!(
                old_snap.subtree_hash(delta.directory.as_ref()),
                delta.old_tree
            );
            prop_assert_eq!(
                new_snap.subtree_hash(delta.directory.as_ref()),
                delta.new_tree
            );
        }
    }
}

#[test]
fn fuzz_smoke_deterministic_corpus_sweep() -> Result<(), BoxError> {
    let weird_paths = [
        "",
        "/",
        "\\",
        "..",
        ".",
        "a/./b",
        "a/../b",
        "a//b",
        "trailing/",
        "nul\0byte",
        "ctrl\x1f",
        "del\x7f",
        "C:\\Windows",
        &"x".repeat(300),
        &format!("{}/file", "seg/".repeat(1024)),
        "valid/path/file.rs",
    ];
    for candidate in weird_paths {
        if let Ok(parsed) = CanonicalPath::parse(candidate) {
            assert_eq!(CanonicalPath::parse(parsed.as_str())?, parsed);
        }
    }

    for seed in 0u64..256 {
        let len = usize::try_from(seed % 192)?;
        let bytes = deterministic_rng_bytes(seed, len);
        if let Ok(tree) = Tree::from_canonical_bytes(&bytes) {
            let round = Tree::from_canonical_bytes(&tree.canonical_bytes()?)?;
            assert_eq!(round, tree);
        }

        let b = deterministic_rng_bytes(seed.wrapping_mul(3), 64);
        let o = deterministic_rng_bytes(seed.wrapping_mul(5), 64);
        let t = deterministic_rng_bytes(seed.wrapping_mul(7), 64);
        let _ = merge_text_3way(&b, &o, &t);
    }

    Ok(())
}
