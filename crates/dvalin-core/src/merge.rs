//! Deterministic 3-way text (LCS diff3) and Merkle tree merge engine.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{DvalinError, Result};
use crate::hash::BlobId;
use crate::merkle::{LeafEntry, LeafKind, MerkleTreeSnapshot, build_merkle_tree};
use crate::path::CanonicalPath;
use crate::tree::FileMode;

const BINARY_SNIFF_BYTES: usize = 8192;
const MAX_MYERS_EDIT_DISTANCE: usize = 512;

/// Returns `true` if `bytes` appears to be binary (contains a NUL byte in its first 8 KiB
/// or is not valid UTF-8).
#[must_use]
pub fn is_binary(bytes: &[u8]) -> bool {
    let prefix_len = bytes.len().min(BINARY_SNIFF_BYTES);
    if bytes[..prefix_len].contains(&0) {
        return true;
    }
    core::str::from_utf8(bytes).is_err()
}

/// Line-level 3-way conflict hunk suitable for both human markers and agent resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineConflictHunk {
    /// Inclusive 1-based starting line in common ancestor (`None` if added on both sides).
    pub base_start_line: Option<u32>,
    /// Common ancestor lines (without trailing `\n`).
    pub base_lines: Vec<String>,
    /// Lines from the target (`ours`) side (without trailing `\n`).
    pub ours_lines: Vec<String>,
    /// Lines from the incoming (`theirs`) side (without trailing `\n`).
    pub theirs_lines: Vec<String>,
}

/// Outcome of a deterministic 3-way byte/line merge via [`merge_text_3way`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TextMergeOutcome {
    /// Clean conflict-free merge yielding exact merged file bytes.
    Clean(Vec<u8>),
    /// Line-level conflicts occurred; includes structured hunks and diff3-marked output.
    Conflict {
        /// Structured conflict hunks in source order.
        hunks: Vec<LineConflictHunk>,
        /// Full merged text containing `<<<<<<< ours`, `||||||| base`, `=======`, `>>>>>>> theirs`.
        rendered: Vec<u8>,
    },
    /// At least one distinct side was binary (non-UTF-8 or NUL within first 8 KiB).
    BinaryConflict,
}

fn split_lines_inclusive(text: &str) -> Vec<&str> {
    if text.is_empty() {
        Vec::new()
    } else {
        text.split_inclusive('\n').collect()
    }
}

fn strip_trailing_nl(line: &str) -> &str {
    line.strip_suffix('\n').unwrap_or(line)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Edit {
    base_start: usize,
    base_end: usize,
    side_start: usize,
    side_end: usize,
}

fn intern_lines<'a>(left: &[&'a str], right: &[&'a str]) -> (Vec<u32>, Vec<u32>) {
    let mut table: BTreeMap<&'a str, u32> = BTreeMap::new();
    let mut next_id = 0u32;

    let mut intern = |line: &'a str| -> u32 {
        if let Some(&id) = table.get(line) {
            id
        } else {
            let id = next_id;
            next_id = next_id.saturating_add(1);
            table.insert(line, id);
            id
        }
    };

    let left_ids = left.iter().map(|&line| intern(line)).collect();
    let right_ids = right.iter().map(|&line| intern(line)).collect();
    (left_ids, right_ids)
}

fn backtrack_myers(
    trace: &[Vec<isize>],
    final_d: usize,
    base_len: isize,
    side_len: isize,
    offset: isize,
) -> Option<Vec<(usize, usize)>> {
    let to_idx = |diag: isize| -> Option<usize> { usize::try_from(diag + offset).ok() };
    let mut matches = Vec::new();
    let mut cur_x = base_len;
    let mut cur_y = side_len;

    for step in (1..=final_d).rev() {
        let step_isize = isize::try_from(step).ok()?;
        let snapshot = &trace[step];
        let cur_diag = cur_x - cur_y;
        let prev_diag = if cur_diag == -step_isize
            || (cur_diag != step_isize
                && snapshot[to_idx(cur_diag - 1)?] < snapshot[to_idx(cur_diag + 1)?])
        {
            cur_diag + 1
        } else {
            cur_diag - 1
        };
        let prev_x = snapshot[to_idx(prev_diag)?];
        let prev_y = prev_x - prev_diag;
        let snake_start_x = if prev_diag == cur_diag + 1 {
            prev_x
        } else {
            prev_x + 1
        };
        let snake_start_y = snake_start_x - cur_diag;

        while cur_x > snake_start_x && cur_y > snake_start_y {
            cur_x -= 1;
            cur_y -= 1;
            matches.push((usize::try_from(cur_x).ok()?, usize::try_from(cur_y).ok()?));
        }

        cur_x = prev_x;
        cur_y = prev_y;
    }

    while cur_x > 0 && cur_y > 0 {
        cur_x -= 1;
        cur_y -= 1;
        matches.push((usize::try_from(cur_x).ok()?, usize::try_from(cur_y).ok()?));
    }

    matches.reverse();
    Some(matches)
}

fn myers_lcs(base_ids: &[u32], side_ids: &[u32], max_d: usize) -> Option<Vec<(usize, usize)>> {
    let base_len = base_ids.len();
    let side_len = side_ids.len();
    let max_d = max_d.min(base_len + side_len);
    let offset = isize::try_from(max_d).ok()?;
    let width = 2 * max_d + 1;

    let mut diag_x = vec![0isize; width];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let base_isize = isize::try_from(base_len).ok()?;
    let side_isize = isize::try_from(side_len).ok()?;

    let to_idx = |diag: isize| -> Option<usize> { usize::try_from(diag + offset).ok() };

    for edit_dist in 0..=max_d {
        let dist_isize = isize::try_from(edit_dist).ok()?;
        let prev_diag_x = diag_x.clone();

        for diag in (-dist_isize..=dist_isize).step_by(2) {
            let mut pos_x = if edit_dist == 0 {
                0
            } else {
                let go_down = if diag == -dist_isize {
                    true
                } else if diag == dist_isize {
                    false
                } else {
                    prev_diag_x[to_idx(diag - 1)?] < prev_diag_x[to_idx(diag + 1)?]
                };
                if go_down {
                    prev_diag_x[to_idx(diag + 1)?]
                } else {
                    prev_diag_x[to_idx(diag - 1)?] + 1
                }
            };

            let mut pos_y = pos_x - diag;
            while pos_x >= 0 && pos_y >= 0 {
                let ux = usize::try_from(pos_x).ok()?;
                let uy = usize::try_from(pos_y).ok()?;
                if ux < base_len && uy < side_len && base_ids[ux] == side_ids[uy] {
                    pos_x += 1;
                    pos_y += 1;
                } else {
                    break;
                }
            }

            diag_x[to_idx(diag)?] = pos_x;

            if pos_x >= base_isize && pos_y >= side_isize {
                trace.push(prev_diag_x);
                return backtrack_myers(&trace, edit_dist, base_isize, side_isize, offset);
            }
        }

        trace.push(prev_diag_x);
    }

    None
}

fn lcs_row_forward(left: &[u32], right: &[u32]) -> Vec<usize> {
    let mut prev = vec![0usize; right.len() + 1];
    let mut curr = vec![0usize; right.len() + 1];
    for &left_id in left {
        for (idx, &right_id) in right.iter().enumerate() {
            curr[idx + 1] = if left_id == right_id {
                prev[idx] + 1
            } else {
                prev[idx + 1].max(curr[idx])
            };
        }
        core::mem::swap(&mut prev, &mut curr);
    }
    prev
}

fn lcs_row_backward(left: &[u32], right: &[u32]) -> Vec<usize> {
    let mut prev = vec![0usize; right.len() + 1];
    let mut curr = vec![0usize; right.len() + 1];
    for &left_id in left.iter().rev() {
        for (idx, &right_id) in right.iter().enumerate().rev() {
            curr[idx] = if left_id == right_id {
                prev[idx + 1] + 1
            } else {
                prev[idx].max(curr[idx + 1])
            };
        }
        core::mem::swap(&mut prev, &mut curr);
    }
    prev
}

fn hirschberg_rec(
    left: &[u32],
    right: &[u32],
    left_off: usize,
    right_off: usize,
    out: &mut Vec<(usize, usize)>,
) {
    if left.is_empty() || right.is_empty() {
        return;
    }
    if left.len() == 1 {
        if let Some(pos) = right.iter().position(|&right_id| right_id == left[0]) {
            out.push((left_off, right_off + pos));
        }
        return;
    }
    if right.len() == 1 {
        if let Some(pos) = left.iter().position(|&left_id| left_id == right[0]) {
            out.push((left_off + pos, right_off));
        }
        return;
    }

    let mid = left.len() / 2;
    let fwd = lcs_row_forward(&left[..mid], right);
    let bwd = lcs_row_backward(&left[mid..], right);

    let mut best_split = 0usize;
    let mut best_score = 0usize;
    for split in 0..=right.len() {
        let score = fwd[split] + bwd[split];
        if score > best_score {
            best_score = score;
            best_split = split;
        }
    }

    hirschberg_rec(&left[..mid], &right[..best_split], left_off, right_off, out);
    hirschberg_rec(
        &left[mid..],
        &right[best_split..],
        left_off + mid,
        right_off + best_split,
        out,
    );
}

fn compute_lcs_matches(base: &[&str], side: &[&str]) -> Vec<(usize, usize)> {
    let mut prefix = 0usize;
    while prefix < base.len() && prefix < side.len() && base[prefix] == side[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (base.len() - prefix)
        && suffix < (side.len() - prefix)
        && base[base.len() - 1 - suffix] == side[side.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut matches = Vec::with_capacity(prefix + suffix);
    for idx in 0..prefix {
        matches.push((idx, idx));
    }

    let base_mid = &base[prefix..base.len() - suffix];
    let side_mid = &side[prefix..side.len() - suffix];
    if !base_mid.is_empty() && !side_mid.is_empty() {
        let (base_ids, side_ids) = intern_lines(base_mid, side_mid);
        let mid_matches =
            if let Some(found) = myers_lcs(&base_ids, &side_ids, MAX_MYERS_EDIT_DISTANCE) {
                found
            } else {
                let mut fallback = Vec::new();
                hirschberg_rec(&base_ids, &side_ids, 0, 0, &mut fallback);
                fallback
            };
        for (base_idx, side_idx) in mid_matches {
            matches.push((prefix + base_idx, prefix + side_idx));
        }
    }

    let base_tail_start = base.len() - suffix;
    let side_tail_start = side.len() - suffix;
    for offset in 0..suffix {
        matches.push((base_tail_start + offset, side_tail_start + offset));
    }

    matches
}

fn edits_from_lcs(base_len: usize, side_len: usize, matches: &[(usize, usize)]) -> Vec<Edit> {
    let mut edits = Vec::new();
    let mut prev_b = 0usize;
    let mut prev_s = 0usize;

    for &(base_idx, side_idx) in matches {
        if prev_b < base_idx || prev_s < side_idx {
            edits.push(Edit {
                base_start: prev_b,
                base_end: base_idx,
                side_start: prev_s,
                side_end: side_idx,
            });
        }
        prev_b = base_idx + 1;
        prev_s = side_idx + 1;
    }

    if prev_b < base_len || prev_s < side_len {
        edits.push(Edit {
            base_start: prev_b,
            base_end: base_len,
            side_start: prev_s,
            side_end: side_len,
        });
    }

    edits
}

fn edit_lacks_trailing_nl(edit: &Edit, side: &[&str]) -> bool {
    edit.side_end > edit.side_start && !side[edit.side_end - 1].ends_with('\n')
}

fn edit_strictly_before(first: &Edit, first_side: &[&str], second: &Edit) -> bool {
    let disjoint = first.base_end < second.base_start
        || (first.base_end == second.base_start
            && (first.base_start < first.base_end || second.base_start < second.base_end));
    if !disjoint {
        return false;
    }
    if first.base_end == second.base_start
        && edit_lacks_trailing_nl(first, first_side)
        && second.side_end > second.side_start
    {
        return false;
    }
    true
}

fn overlaps_cluster(candidate: &Edit, cb0: usize, cb1: usize, other_lacks_nl_at_cb1: bool) -> bool {
    if cb0 == cb1 {
        return candidate.base_start == cb0;
    }
    if candidate.base_start < cb1 {
        return true;
    }
    candidate.base_start == cb1
        && other_lacks_nl_at_cb1
        && candidate.side_end > candidate.side_start
}

fn push_lines(out: &mut Vec<u8>, lines: &[&str]) {
    for &line in lines {
        out.extend_from_slice(line.as_bytes());
    }
}

fn render_conflict(out: &mut Vec<u8>, hunk: &LineConflictHunk) {
    out.extend_from_slice(b"<<<<<<< ours\n");
    for line in &hunk.ours_lines {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b"||||||| base\n");
    for line in &hunk.base_lines {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b"=======\n");
    for line in &hunk.theirs_lines {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b">>>>>>> theirs\n");
}

struct Diff3Input<'a> {
    base: &'a [&'a str],
    ours: &'a [&'a str],
    theirs: &'a [&'a str],
    ours_edits: &'a [Edit],
    theirs_edits: &'a [Edit],
}

fn expand_conflict_cluster(
    input: &Diff3Input<'_>,
    oi: &mut usize,
    ti: &mut usize,
) -> (usize, usize) {
    let oe0 = &input.ours_edits[*oi];
    let te0 = &input.theirs_edits[*ti];
    let cb0 = oe0.base_start.min(te0.base_start);
    let mut cb1 = oe0.base_end.max(te0.base_end);
    let mut ours_eof_nl_missing = oe0.base_end == cb1 && edit_lacks_trailing_nl(oe0, input.ours);
    let mut theirs_eof_nl_missing =
        te0.base_end == cb1 && edit_lacks_trailing_nl(te0, input.theirs);
    *oi += 1;
    *ti += 1;

    loop {
        let mut expanded = false;
        while *oi < input.ours_edits.len()
            && overlaps_cluster(&input.ours_edits[*oi], cb0, cb1, theirs_eof_nl_missing)
        {
            let edit = &input.ours_edits[*oi];
            if edit.base_end > cb1 {
                cb1 = edit.base_end;
                theirs_eof_nl_missing = false;
            }
            ours_eof_nl_missing = edit.base_end == cb1 && edit_lacks_trailing_nl(edit, input.ours);
            *oi += 1;
            expanded = true;
        }
        while *ti < input.theirs_edits.len()
            && overlaps_cluster(&input.theirs_edits[*ti], cb0, cb1, ours_eof_nl_missing)
        {
            let edit = &input.theirs_edits[*ti];
            if edit.base_end > cb1 {
                cb1 = edit.base_end;
                ours_eof_nl_missing = false;
            }
            theirs_eof_nl_missing =
                edit.base_end == cb1 && edit_lacks_trailing_nl(edit, input.theirs);
            *ti += 1;
            expanded = true;
        }
        if !expanded {
            break;
        }
    }

    (cb0, cb1)
}

struct ClusterRanges {
    base: core::ops::Range<usize>,
    ours: core::ops::Range<usize>,
    theirs: core::ops::Range<usize>,
}

fn emit_cluster(
    input: &Diff3Input<'_>,
    ranges: ClusterRanges,
    out: &mut Vec<u8>,
    hunks: &mut Vec<LineConflictHunk>,
) {
    let cb0 = ranges.base.start;
    let cb1 = ranges.base.end;
    let base_slice = &input.base[cb0..cb1];
    let ours_slice = &input.ours[ranges.ours];
    let theirs_slice = &input.theirs[ranges.theirs];

    if ours_slice == theirs_slice || theirs_slice == base_slice {
        push_lines(out, ours_slice);
    } else if ours_slice == base_slice {
        push_lines(out, theirs_slice);
    } else {
        let hunk = LineConflictHunk {
            base_start_line: if cb0 == cb1 {
                None
            } else {
                u32::try_from(cb0 + 1).ok()
            },
            base_lines: base_slice
                .iter()
                .map(|line| strip_trailing_nl(line).to_owned())
                .collect(),
            ours_lines: ours_slice
                .iter()
                .map(|line| strip_trailing_nl(line).to_owned())
                .collect(),
            theirs_lines: theirs_slice
                .iter()
                .map(|line| strip_trailing_nl(line).to_owned())
                .collect(),
        };
        render_conflict(out, &hunk);
        hunks.push(hunk);
    }
}

fn merge_edit_streams(input: &Diff3Input<'_>) -> TextMergeOutcome {
    let mut out = Vec::new();
    let mut hunks = Vec::new();
    let mut oi = 0usize;
    let mut ti = 0usize;
    let mut cur_base = 0usize;
    let mut cur_o = 0usize;
    let mut cur_t = 0usize;

    while oi < input.ours_edits.len() || ti < input.theirs_edits.len() {
        let take_ours_only = ti == input.theirs_edits.len()
            || (oi < input.ours_edits.len()
                && edit_strictly_before(
                    &input.ours_edits[oi],
                    input.ours,
                    &input.theirs_edits[ti],
                ));
        if take_ours_only {
            let edit = &input.ours_edits[oi];
            let gap = edit.base_start - cur_base;
            push_lines(&mut out, &input.base[cur_base..edit.base_start]);
            push_lines(&mut out, &input.ours[edit.side_start..edit.side_end]);
            cur_base = edit.base_end;
            cur_o = edit.side_end;
            cur_t += gap + (edit.base_end - edit.base_start);
            oi += 1;
            continue;
        }

        let take_theirs_only = oi == input.ours_edits.len()
            || edit_strictly_before(&input.theirs_edits[ti], input.theirs, &input.ours_edits[oi]);
        if take_theirs_only {
            let edit = &input.theirs_edits[ti];
            let gap = edit.base_start - cur_base;
            push_lines(&mut out, &input.base[cur_base..edit.base_start]);
            push_lines(&mut out, &input.theirs[edit.side_start..edit.side_end]);
            cur_base = edit.base_end;
            cur_t = edit.side_end;
            cur_o += gap + (edit.base_end - edit.base_start);
            ti += 1;
            continue;
        }

        let (cb0, cb1) = expand_conflict_cluster(input, &mut oi, &mut ti);
        let gap = cb0 - cur_base;
        push_lines(&mut out, &input.base[cur_base..cb0]);

        let os0 = cur_o + gap;
        let ts0 = cur_t + gap;
        let last_o = &input.ours_edits[oi - 1];
        let last_t = &input.theirs_edits[ti - 1];
        let os1 = last_o.side_end + (cb1 - last_o.base_end);
        let ts1 = last_t.side_end + (cb1 - last_t.base_end);

        emit_cluster(
            input,
            ClusterRanges {
                base: cb0..cb1,
                ours: os0..os1,
                theirs: ts0..ts1,
            },
            &mut out,
            &mut hunks,
        );

        cur_base = cb1;
        cur_o = os1;
        cur_t = ts1;
    }

    push_lines(&mut out, &input.base[cur_base..]);

    if hunks.is_empty() {
        TextMergeOutcome::Clean(out)
    } else {
        TextMergeOutcome::Conflict {
            hunks,
            rendered: out,
        }
    }
}

/// Performs a deterministic 3-way line merge using LCS-based diff3.
///
/// Handles:
/// - identity fast paths (`ours == theirs`, `base == ours`, `base == theirs`),
/// - binary detection via [`is_binary`],
/// - clean merging of non-overlapping edits while preserving trailing newline semantics,
/// - deterministic diff3 conflict hunks and markers (`<<<<<<< ours`, `||||||| base`,
///   `=======`, `>>>>>>> theirs`).
///
/// # Examples
///
/// ```
/// use dvalin_core::{TextMergeOutcome, merge_text_3way};
///
/// let base = b"alpha\nbeta\ngamma\n";
/// let ours = b"alpha-mod\nbeta\ngamma\n";
/// let theirs = b"alpha\nbeta\ngamma-mod\n";
/// assert_eq!(
///     merge_text_3way(base, ours, theirs),
///     TextMergeOutcome::Clean(b"alpha-mod\nbeta\ngamma-mod\n".to_vec())
/// );
/// ```
#[must_use]
pub fn merge_text_3way(base: &[u8], ours: &[u8], theirs: &[u8]) -> TextMergeOutcome {
    if ours == theirs {
        return TextMergeOutcome::Clean(ours.to_vec());
    }
    if base == ours {
        return TextMergeOutcome::Clean(theirs.to_vec());
    }
    if base == theirs {
        return TextMergeOutcome::Clean(ours.to_vec());
    }

    let (Ok(base_str), Ok(ours_str), Ok(theirs_str)) = (
        core::str::from_utf8(base),
        core::str::from_utf8(ours),
        core::str::from_utf8(theirs),
    ) else {
        return TextMergeOutcome::BinaryConflict;
    };

    if is_binary(base) || is_binary(ours) || is_binary(theirs) {
        return TextMergeOutcome::BinaryConflict;
    }

    let base_lines = split_lines_inclusive(base_str);
    let ours_lines = split_lines_inclusive(ours_str);
    let theirs_lines = split_lines_inclusive(theirs_str);

    let ours_matches = compute_lcs_matches(&base_lines, &ours_lines);
    let theirs_matches = compute_lcs_matches(&base_lines, &theirs_lines);

    let ours_edits = edits_from_lcs(base_lines.len(), ours_lines.len(), &ours_matches);
    let theirs_edits = edits_from_lcs(base_lines.len(), theirs_lines.len(), &theirs_matches);

    let input = Diff3Input {
        base: &base_lines,
        ours: &ours_lines,
        theirs: &theirs_lines,
        ours_edits: &ours_edits,
        theirs_edits: &theirs_edits,
    };
    merge_edit_streams(&input)
}

/// Synchronous read-only lookup interface for raw file blobs during tree merges.
pub trait BlobLookup {
    /// Looks up raw file bytes by [`BlobId`], returning `None` if absent.
    fn get_blob(&self, id: &BlobId) -> Option<&[u8]>;
}

impl BlobLookup for BTreeMap<BlobId, Vec<u8>> {
    fn get_blob(&self, id: &BlobId) -> Option<&[u8]> {
        self.get(id).map(Vec::as_slice)
    }
}

/// Classification of a tree/file-level 3-way merge conflict.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeMergeConflictKind {
    /// Both sides modified overlapping lines in a text file.
    TextContent,
    /// Both sides modified a binary or non-text entry incompatibly.
    BinaryContent,
    /// Both sides added incompatible entries at the same path.
    AddAdd,
    /// One side modified a path that the other side deleted.
    ModifyDelete,
    /// One side created or kept a file/symlink where the other side has a directory (`a` vs `a/b`).
    FileDirectory,
}

/// Structured per-path merge conflict reported by [`merge_trees`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeMergeConflict {
    /// Conflicting repository-relative path.
    pub path: CanonicalPath,
    /// Conflict classification.
    pub kind: TreeMergeConflictKind,
    /// Line-level hunks (`empty` for binary or structural path conflicts).
    pub hunks: Vec<LineConflictHunk>,
}

/// Outcome of a deterministic 3-way Merkle tree merge via [`merge_trees`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TreeMergeOutcome {
    /// Merge completed without conflicts, producing a canonical snapshot and any newly created blobs.
    Clean {
        /// Resulting merged canonical [`MerkleTreeSnapshot`].
        snapshot: MerkleTreeSnapshot,
        /// Newly synthesized blobs produced by clean 3-way text merges.
        merged_blobs: BTreeMap<BlobId, Vec<u8>>,
    },
    /// One or more conflicts occurred, sorted deterministically by [`CanonicalPath`].
    Conflicts(Vec<TreeMergeConflict>),
}

fn fetch_blob<'a>(blobs: &'a dyn BlobLookup, id: &BlobId) -> Result<&'a [u8]> {
    blobs.get_blob(id).ok_or_else(|| DvalinError::NotFound {
        entity: "blob".to_owned(),
        key: id.to_hex(),
    })
}

fn resolve_blob_mode(base: FileMode, ours: FileMode, theirs: FileMode) -> FileMode {
    if ours == theirs || base == theirs {
        ours
    } else {
        theirs
    }
}

#[derive(Default)]
struct TreeMergeState {
    surviving: BTreeMap<CanonicalPath, LeafEntry>,
    merged_blobs: BTreeMap<BlobId, Vec<u8>>,
    conflicts: BTreeMap<CanonicalPath, TreeMergeConflict>,
}

impl TreeMergeState {
    fn record_conflict(
        &mut self,
        path: &CanonicalPath,
        kind: TreeMergeConflictKind,
        hunks: Vec<LineConflictHunk>,
    ) {
        self.conflicts.insert(
            path.clone(),
            TreeMergeConflict {
                path: path.clone(),
                kind,
                hunks,
            },
        );
    }

    fn merge_existing_entries(
        &mut self,
        path: &CanonicalPath,
        be: &LeafEntry,
        oe: &LeafEntry,
        te: &LeafEntry,
        blobs: &dyn BlobLookup,
    ) -> Result<()> {
        match (be.kind, oe.kind, te.kind) {
            (
                LeafKind::Blob { id: bid, .. },
                LeafKind::Blob { id: oid, .. },
                LeafKind::Blob { id: tid, .. },
            ) => {
                let mode = resolve_blob_mode(be.mode, oe.mode, te.mode);
                if oid == tid || bid == tid {
                    self.surviving
                        .insert(path.clone(), LeafEntry::new(path.clone(), mode, oe.kind)?);
                    return Ok(());
                }
                if bid == oid {
                    self.surviving
                        .insert(path.clone(), LeafEntry::new(path.clone(), mode, te.kind)?);
                    return Ok(());
                }

                let base_bytes = fetch_blob(blobs, &bid)?;
                let ours_bytes = fetch_blob(blobs, &oid)?;
                let theirs_bytes = fetch_blob(blobs, &tid)?;

                match merge_text_3way(base_bytes, ours_bytes, theirs_bytes) {
                    TextMergeOutcome::Clean(bytes) => {
                        let id = BlobId::hash_bytes(&bytes);
                        let size = u64::try_from(bytes.len()).map_err(|_| {
                            DvalinError::Serialization(
                                "merged blob exceeds u64::MAX bytes".to_owned(),
                            )
                        })?;
                        self.merged_blobs.insert(id, bytes);
                        self.surviving.insert(
                            path.clone(),
                            LeafEntry::new(path.clone(), mode, LeafKind::Blob { id, size })?,
                        );
                    }
                    TextMergeOutcome::Conflict { hunks, .. } => {
                        self.record_conflict(path, TreeMergeConflictKind::TextContent, hunks);
                    }
                    TextMergeOutcome::BinaryConflict => {
                        self.record_conflict(
                            path,
                            TreeMergeConflictKind::BinaryContent,
                            Vec::new(),
                        );
                    }
                }
                Ok(())
            }
            (LeafKind::Symlink { .. }, LeafKind::Symlink { .. }, LeafKind::Symlink { .. }) => {
                self.record_conflict(path, TreeMergeConflictKind::BinaryContent, Vec::new());
                Ok(())
            }
            _ => {
                self.record_conflict(path, TreeMergeConflictKind::AddAdd, Vec::new());
                Ok(())
            }
        }
    }

    fn resolve_file_directory_conflicts(&mut self) {
        let all_paths: Vec<CanonicalPath> = self
            .surviving
            .keys()
            .chain(self.conflicts.keys())
            .cloned()
            .collect();

        let mut file_dir_roots: Vec<CanonicalPath> = Vec::new();
        for path in &all_paths {
            let mut anc_opt = path.parent();
            while let Some(anc) = anc_opt {
                if self.surviving.contains_key(&anc) || self.conflicts.contains_key(&anc) {
                    file_dir_roots.push(anc.clone());
                }
                anc_opt = anc.parent();
            }
        }

        for root in file_dir_roots {
            self.record_conflict(&root, TreeMergeConflictKind::FileDirectory, Vec::new());
            let subsumed_children: Vec<CanonicalPath> = self
                .conflicts
                .keys()
                .filter(|candidate| *candidate != &root && candidate.starts_with_prefix(&root))
                .cloned()
                .collect();
            for child in subsumed_children {
                if matches!(
                    self.conflicts.get(&child).map(|c| c.kind),
                    Some(TreeMergeConflictKind::ModifyDelete)
                ) {
                    self.conflicts.remove(&child);
                }
            }
        }
    }
}

/// Performs a deterministic 3-way Merkle tree merge across `base`, `ours`, and `theirs`.
///
/// Handles:
/// - root fast paths (`ours == theirs`, `base == ours`, `base == theirs`),
/// - clean non-overlapping text merges (synthesizing new blobs in `merged_blobs`),
/// - orthogonal file mode and content merges,
/// - `AddAdd`, `ModifyDelete`, `FileDirectory`, `TextContent`, and `BinaryContent` conflicts,
/// - deterministic [`CanonicalPath`]-sorted conflict output.
///
/// # Errors
///
/// Returns [`DvalinError::NotFound`] if a required tree node or file blob is missing, or
/// [`DvalinError::InvalidTree`] if the resulting merged leaves violate canonical tree invariants
/// (such as case-collision ambiguity between branches).
pub fn merge_trees(
    base: &MerkleTreeSnapshot,
    ours: &MerkleTreeSnapshot,
    theirs: &MerkleTreeSnapshot,
    blobs: &dyn BlobLookup,
) -> Result<TreeMergeOutcome> {
    if ours.root == theirs.root {
        return Ok(TreeMergeOutcome::Clean {
            snapshot: ours.clone(),
            merged_blobs: BTreeMap::new(),
        });
    }
    if base.root == ours.root {
        return Ok(TreeMergeOutcome::Clean {
            snapshot: theirs.clone(),
            merged_blobs: BTreeMap::new(),
        });
    }
    if base.root == theirs.root {
        return Ok(TreeMergeOutcome::Clean {
            snapshot: ours.clone(),
            merged_blobs: BTreeMap::new(),
        });
    }

    let base_leaves = base.flatten()?;
    let ours_leaves = ours.flatten()?;
    let theirs_leaves = theirs.flatten()?;

    let mut all_paths = BTreeSet::new();
    for path in base_leaves
        .keys()
        .chain(ours_leaves.keys())
        .chain(theirs_leaves.keys())
    {
        all_paths.insert(path.clone());
    }

    let mut state = TreeMergeState::default();

    for path in &all_paths {
        let b_opt = base_leaves.get(path);
        let o_opt = ours_leaves.get(path);
        let t_opt = theirs_leaves.get(path);

        if o_opt == t_opt {
            if let Some(entry) = o_opt {
                state.surviving.insert(path.clone(), entry.clone());
            }
            continue;
        }
        if b_opt == o_opt {
            if let Some(entry) = t_opt {
                state.surviving.insert(path.clone(), entry.clone());
            }
            continue;
        }
        if b_opt == t_opt {
            if let Some(entry) = o_opt {
                state.surviving.insert(path.clone(), entry.clone());
            }
            continue;
        }

        match (b_opt, o_opt, t_opt) {
            (None, Some(_), Some(_)) => {
                state.record_conflict(path, TreeMergeConflictKind::AddAdd, Vec::new());
            }
            (Some(_), Some(_), None) | (Some(_), None, Some(_)) => {
                state.record_conflict(path, TreeMergeConflictKind::ModifyDelete, Vec::new());
            }
            (Some(be), Some(oe), Some(te)) => {
                state.merge_existing_entries(path, be, oe, te, blobs)?;
            }
            _ => {}
        }
    }

    state.resolve_file_directory_conflicts();

    if !state.conflicts.is_empty() {
        return Ok(TreeMergeOutcome::Conflicts(
            state.conflicts.into_values().collect(),
        ));
    }

    let snapshot = build_merkle_tree(state.surviving.into_values())?;
    Ok(TreeMergeOutcome::Clean {
        snapshot,
        merged_blobs: state.merged_blobs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type BoxError = Box<dyn std::error::Error>;

    fn add_blob(blobs: &mut BTreeMap<BlobId, Vec<u8>>, bytes: &[u8]) -> Result<LeafKind> {
        let id = BlobId::hash_bytes(bytes);
        blobs.insert(id, bytes.to_vec());
        Ok(LeafKind::Blob {
            id,
            size: u64::try_from(bytes.len())
                .map_err(|_| DvalinError::Internal("len overflow".to_owned()))?,
        })
    }

    #[test]
    fn binary_guard_detects_nul_in_prefix_and_invalid_utf8() {
        assert!(!is_binary(b"hello\nworld\n"));
        assert!(!is_binary(b""));
        assert!(is_binary(b"abc\0def"));
        assert!(is_binary(&[0xff, 0xfe, 0xfd]));

        // NUL beyond 8 KiB with valid UTF-8 should not trigger prefix NUL guard.
        let mut long_valid = vec![b'a'; 9000];
        long_valid[8500] = 0;
        assert!(!is_binary(&long_valid));
    }

    #[test]
    fn text_merge_handles_fast_paths_multi_hunk_clean_and_conflicts()
    -> core::result::Result<(), BoxError> {
        let bin_base = b"\x00base";
        let bin_a = b"\x00ours";
        let bin_b = b"\x00theirs";
        assert_eq!(
            merge_text_3way(bin_base, bin_a, bin_a),
            TextMergeOutcome::Clean(bin_a.to_vec())
        );
        assert_eq!(
            merge_text_3way(bin_base, bin_a, bin_b),
            TextMergeOutcome::BinaryConflict
        );

        let base = b"l1\nl2\nl3\nl4\nl5";
        let ours = b"l1-ours\nl2\nl3\nl4\nl5";
        let theirs = b"l1\nl2\nl3-theirs\nl4\nl5-theirs";
        assert_eq!(
            merge_text_3way(base, ours, theirs),
            TextMergeOutcome::Clean(b"l1-ours\nl2\nl3-theirs\nl4\nl5-theirs".to_vec())
        );

        let c_base = b"h\nmid\nf1\nf2\nend\n";
        let c_ours = b"h\nmid-ours\nf1\nf2-ours\nend\n";
        let c_theirs = b"h\nmid-theirs\nf1\nf2-theirs\nend\n";
        match merge_text_3way(c_base, c_ours, c_theirs) {
            TextMergeOutcome::Conflict { hunks, rendered } => {
                assert_eq!(hunks.len(), 2);
                assert_eq!(hunks[0].base_start_line, Some(2));
                assert_eq!(hunks[0].base_lines, vec!["mid"]);
                assert_eq!(hunks[0].ours_lines, vec!["mid-ours"]);
                assert_eq!(hunks[0].theirs_lines, vec!["mid-theirs"]);
                assert_eq!(hunks[1].base_start_line, Some(4));
                let rendered_str = core::str::from_utf8(&rendered)?;
                assert!(rendered_str.contains(
                    "<<<<<<< ours\nmid-ours\n||||||| base\nmid\n=======\nmid-theirs\n>>>>>>> theirs\n"
                ));
            }
            other => return Err(format!("unexpected merge outcome: {other:?}").into()),
        }

        match merge_text_3way(b"a\nc\n", b"a\nours\nc\n", b"a\ntheirs\nc\n") {
            TextMergeOutcome::Conflict { hunks, .. } => {
                assert_eq!(hunks.len(), 1);
                assert_eq!(hunks[0].base_start_line, None);
                assert_eq!(hunks[0].base_lines, Vec::<String>::new());
            }
            other => return Err(format!("unexpected outcome: {other:?}").into()),
        }

        // Removing trailing newline on last line while other side appends a line conflicts
        // rather than silently concatenating two lines without a newline.
        assert!(matches!(
            merge_text_3way(b"a\nb\n", b"a\nb", b"a\nb\nc\n"),
            TextMergeOutcome::Conflict { .. }
        ));

        // Large edit distance (> MAX_MYERS_EDIT_DISTANCE) exercises Hirschberg linear-space LCS.
        let mut large_ancestor = String::new();
        let mut large_left = String::new();
        let mut large_right = String::new();
        for idx in 0..600 {
            use core::fmt::Write;
            let _ = writeln!(large_ancestor, "base-line-{idx}");
            let _ = writeln!(large_left, "ours-line-{idx}");
            let _ = writeln!(large_right, "base-line-{idx}");
        }
        large_right.push_str("tail-theirs\n");
        assert!(matches!(
            merge_text_3way(
                large_ancestor.as_bytes(),
                large_left.as_bytes(),
                large_right.as_bytes(),
            ),
            TextMergeOutcome::Clean(_)
        ));
        Ok(())
    }

    #[test]
    fn tree_merge_combines_orthogonal_content_and_mode_changes()
    -> core::result::Result<(), BoxError> {
        let mut blobs = BTreeMap::new();
        let base_txt = add_blob(&mut blobs, b"a\nb\nc\n")?;
        let ours_txt = add_blob(&mut blobs, b"a-ours\nb\nc\n")?;
        let theirs_txt = add_blob(&mut blobs, b"a\nb\nc-theirs\n")?;

        let base = build_merkle_tree([LeafEntry::new(
            CanonicalPath::parse("clean.txt")?,
            FileMode::Regular,
            base_txt,
        )?])?;
        let ours = build_merkle_tree([LeafEntry::new(
            CanonicalPath::parse("clean.txt")?,
            FileMode::Executable,
            ours_txt,
        )?])?;
        let theirs = build_merkle_tree([LeafEntry::new(
            CanonicalPath::parse("clean.txt")?,
            FileMode::Regular,
            theirs_txt,
        )?])?;

        match merge_trees(&base, &ours, &theirs, &blobs)? {
            TreeMergeOutcome::Clean {
                snapshot,
                merged_blobs,
            } => {
                let leaves = snapshot.flatten()?;
                let merged_entry = leaves
                    .get(&CanonicalPath::parse("clean.txt")?)
                    .ok_or("missing merged leaf")?;
                assert_eq!(merged_entry.mode, FileMode::Executable);
                if let LeafKind::Blob { id, .. } = merged_entry.kind {
                    assert_eq!(
                        merged_blobs.get(&id).map(Vec::as_slice),
                        Some(b"a-ours\nb\nc-theirs\n".as_slice())
                    );
                }
            }
            TreeMergeOutcome::Conflicts(c) => {
                return Err(format!("unexpected conflicts: {c:?}").into());
            }
        }
        Ok(())
    }

    #[test]
    fn tree_merge_reports_all_five_conflict_kinds_sorted() -> core::result::Result<(), BoxError> {
        let mut blobs = BTreeMap::new();
        let conflict_base = add_blob(&mut blobs, b"x\n")?;
        let conflict_ours = add_blob(&mut blobs, b"x1\n")?;
        let conflict_theirs = add_blob(&mut blobs, b"x2\n")?;

        let bin_base = add_blob(&mut blobs, b"\x00\x01")?;
        let bin_ours = add_blob(&mut blobs, b"\x00\x02")?;
        let bin_theirs = add_blob(&mut blobs, b"\x00\x03")?;

        let md_base = add_blob(&mut blobs, b"keep-or-del")?;
        let md_mod = add_blob(&mut blobs, b"modified")?;

        let add_o = add_blob(&mut blobs, b"added-o")?;
        let add_t = add_blob(&mut blobs, b"added-t")?;

        let fd_file = add_blob(&mut blobs, b"file-at-a")?;
        let fd_nested = add_blob(&mut blobs, b"nested-under-a")?;

        let base_c = build_merkle_tree([
            LeafEntry::new(CanonicalPath::parse("b_bin")?, FileMode::Regular, bin_base)?,
            LeafEntry::new(
                CanonicalPath::parse("d_moddel")?,
                FileMode::Regular,
                md_base,
            )?,
            LeafEntry::new(
                CanonicalPath::parse("e_text")?,
                FileMode::Regular,
                conflict_base,
            )?,
        ])?;
        let ours_c = build_merkle_tree([
            LeafEntry::new(CanonicalPath::parse("a_fd")?, FileMode::Regular, fd_file)?,
            LeafEntry::new(CanonicalPath::parse("b_bin")?, FileMode::Regular, bin_ours)?,
            LeafEntry::new(CanonicalPath::parse("c_add")?, FileMode::Regular, add_o)?,
            LeafEntry::new(CanonicalPath::parse("d_moddel")?, FileMode::Regular, md_mod)?,
            LeafEntry::new(
                CanonicalPath::parse("e_text")?,
                FileMode::Regular,
                conflict_ours,
            )?,
        ])?;
        let theirs_c = build_merkle_tree([
            LeafEntry::new(
                CanonicalPath::parse("a_fd/sub")?,
                FileMode::Regular,
                fd_nested,
            )?,
            LeafEntry::new(
                CanonicalPath::parse("b_bin")?,
                FileMode::Regular,
                bin_theirs,
            )?,
            LeafEntry::new(CanonicalPath::parse("c_add")?, FileMode::Regular, add_t)?,
            LeafEntry::new(
                CanonicalPath::parse("e_text")?,
                FileMode::Regular,
                conflict_theirs,
            )?,
        ])?;

        match merge_trees(&base_c, &ours_c, &theirs_c, &blobs)? {
            TreeMergeOutcome::Conflicts(conflicts) => {
                let kinds: Vec<(&str, TreeMergeConflictKind)> = conflicts
                    .iter()
                    .map(|c| (c.path.as_str(), c.kind))
                    .collect();
                assert_eq!(
                    kinds,
                    vec![
                        ("a_fd", TreeMergeConflictKind::FileDirectory),
                        ("b_bin", TreeMergeConflictKind::BinaryContent),
                        ("c_add", TreeMergeConflictKind::AddAdd),
                        ("d_moddel", TreeMergeConflictKind::ModifyDelete),
                        ("e_text", TreeMergeConflictKind::TextContent),
                    ]
                );
                assert_eq!(conflicts[4].hunks.len(), 1);
            }
            TreeMergeOutcome::Clean { .. } => {
                return Err("expected conflicts".into());
            }
        }
        Ok(())
    }
}
