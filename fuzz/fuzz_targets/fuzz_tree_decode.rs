#![no_main]

use dvalin_core::Tree;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tree) = Tree::from_canonical_bytes(data) {
        let _ = tree.compute_id();
        if let Ok(encoded) = tree.canonical_bytes() {
            assert_eq!(Tree::from_canonical_bytes(&encoded), Ok(tree));
        }
    }
});
