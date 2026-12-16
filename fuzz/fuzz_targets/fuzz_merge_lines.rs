#![no_main]

use dvalin_core::{TextMergeOutcome, is_binary, merge_text_3way};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let len_a = usize::from(data[0]).min(data.len().saturating_sub(2));
    let rem = &data[2..];
    let (base, rest) = rem.split_at(len_a.min(rem.len()));
    let len_b = usize::from(data[1]).min(rest.len());
    let (ours, theirs) = rest.split_at(len_b);

    assert_eq!(
        merge_text_3way(base, ours, ours),
        TextMergeOutcome::Clean(ours.to_vec())
    );
    let outcome = merge_text_3way(base, ours, theirs);
    if ours != theirs
        && base != ours
        && base != theirs
        && (is_binary(base) || is_binary(ours) || is_binary(theirs))
    {
        assert_eq!(outcome, TextMergeOutcome::BinaryConflict);
    }
});
