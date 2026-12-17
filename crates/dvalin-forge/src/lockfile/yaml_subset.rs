//! Bounded, panic-free, pure-Rust YAML subset parser for `pnpm-lock.yaml` analysis.
//!
//! Supports the structural YAML 1.2 subset used by `pnpm` lockfiles (`v6` and `v9`):
//! block mappings (including unquoted keys with `/`, `@`, `.`, `:`, `(`, `)`, `-`, single-quoted
//! keys with `''` escapes, and double-quoted keys with standard JSON/YAML escapes), block sequences
//! (`- item`), flow mappings (`{k: v, ...}`), flow sequences (`[a, b]`), empty `{}` / `[]`, inline
//! comments (`# ...` outside quotes), and optional `---` / `...` document markers.
//!
//! Fails closed with [`LockfileError::Parse`] on invalid UTF-8, NUL/bare-CR control characters,
//! tabs used for indentation, unclosed quotes or flow delimiters, duplicate mapping keys, or
//! exceeding [`MAX_YAML_DEPTH`] / [`MAX_YAML_NODES`].

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::graph::LockfileKind;
use crate::lockfile::LockfileError;

/// Maximum nesting depth permitted by [`YamlDocument::parse`].
pub const MAX_YAML_DEPTH: usize = 128;

/// Maximum AST nodes permitted by [`YamlDocument::parse`].
pub const MAX_YAML_NODES: usize = 1_000_000;

/// Value node produced by the bounded pure-Rust YAML subset parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YamlValue {
    /// YAML null (`null`, `~`, or empty scalar).
    Null,
    /// YAML boolean (`true` or `false`).
    Bool(bool),
    /// Signed 64-bit integer scalar.
    Int(i64),
    /// UTF-8 string scalar.
    String(String),
    /// Ordered sequence of YAML values.
    Seq(Vec<YamlValue>),
    /// Deterministically sorted key-value mapping.
    Map(BTreeMap<String, YamlValue>),
}

impl YamlValue {
    /// Returns `true` if this value is [`YamlValue::Null`].
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns the underlying string if this value is [`YamlValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the underlying boolean if this value is [`YamlValue::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the underlying signed integer if this value is [`YamlValue::Int`].
    #[must_use]
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the underlying slice if this value is [`YamlValue::Seq`].
    #[must_use]
    pub fn as_seq(&self) -> Option<&[Self]> {
        match self {
            Self::Seq(seq) => Some(seq.as_slice()),
            _ => None,
        }
    }

    /// Returns the underlying map if this value is [`YamlValue::Map`].
    #[must_use]
    pub const fn as_map(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    /// Looks up `key` when this value is [`YamlValue::Map`].
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.as_map().and_then(|map| map.get(key))
    }
}

/// Parsed single-document YAML tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlDocument {
    /// Root value of the parsed YAML document.
    pub root: YamlValue,
}

impl YamlDocument {
    /// Parses a bounded YAML subset document from raw UTF-8 `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`LockfileError::Parse`] if `bytes` is invalid UTF-8, uses tabs for indentation,
    /// contains unclosed quotes/flows or duplicate keys, or exceeds [`MAX_YAML_DEPTH`] /
    /// [`MAX_YAML_NODES`].
    pub fn parse(bytes: &[u8]) -> Result<Self, LockfileError> {
        Self::parse_for_kind(LockfileKind::Pnpm, bytes)
    }

    /// Parses a bounded YAML subset document attributing parse errors to `kind`.
    ///
    /// # Errors
    ///
    /// Returns [`LockfileError::Parse`] if `bytes` fails subset validation or bounds checks.
    pub fn parse_for_kind(kind: LockfileKind, bytes: &[u8]) -> Result<Self, LockfileError> {
        let normalized = preprocess_utf8(kind, bytes)?;
        let mut parser = YamlParser::new(kind, normalized.as_ref());
        let root = parser.parse_document()?;
        Ok(Self { root })
    }

    /// Returns a reference to the root [`YamlValue`].
    #[must_use]
    pub const fn root(&self) -> &YamlValue {
        &self.root
    }

    /// Consumes the document and returns the root [`YamlValue`].
    #[must_use]
    pub fn into_root(self) -> YamlValue {
        self.root
    }
}

fn preprocess_utf8(kind: LockfileKind, bytes: &[u8]) -> Result<Cow<'_, str>, LockfileError> {
    let raw = std::str::from_utf8(bytes).map_err(|err| LockfileError::Parse {
        kind,
        reason: format!("invalid UTF-8 in YAML payload: {err}"),
    })?;

    let stripped = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let raw_bytes = stripped.as_bytes();
    let mut has_crlf = false;

    for (idx, &b) in raw_bytes.iter().enumerate() {
        if b == 0 {
            return Err(LockfileError::Parse {
                kind,
                reason: "NUL byte is not allowed in YAML".to_owned(),
            });
        }
        if b == b'\r' {
            if raw_bytes.get(idx + 1) == Some(&b'\n') {
                has_crlf = true;
            } else {
                return Err(LockfileError::Parse {
                    kind,
                    reason: "bare carriage return is not allowed in YAML".to_owned(),
                });
            }
        }
    }

    if !has_crlf {
        return Ok(Cow::Borrowed(stripped));
    }

    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    Ok(Cow::Owned(out))
}

struct YamlParser<'a> {
    kind: LockfileKind,
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    depth: usize,
}

impl<'a> YamlParser<'a> {
    const fn new(kind: LockfileKind, src: &'a str) -> Self {
        Self {
            kind,
            src,
            bytes: src.as_bytes(),
            pos: 0,
            nodes: 0,
            depth: 0,
        }
    }

    fn err(&self, msg: impl Into<String>) -> LockfileError {
        LockfileError::Parse {
            kind: self.kind,
            reason: msg.into(),
        }
    }

    fn alloc_node(&mut self) -> Result<(), LockfileError> {
        self.nodes += 1;
        if self.nodes > MAX_YAML_NODES {
            return Err(self.err(format!(
                "YAML node count exceeded limit of {MAX_YAML_NODES}"
            )));
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), LockfileError> {
        self.depth += 1;
        if self.depth > MAX_YAML_DEPTH {
            return Err(self.err(format!(
                "YAML nesting depth exceeded limit of {MAX_YAML_DEPTH}"
            )));
        }
        Ok(())
    }

    const fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, idx: usize) -> Option<u8> {
        self.bytes.get(idx).copied()
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn skip_spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    fn skip_hspace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    /// Scans the indentation of the line starting at `self.pos`.
    ///
    /// Returns `(space_count, first_content_pos)`, rejecting tabs in indentation before content.
    fn scan_line_indent(&self, line_start: usize) -> Result<(usize, usize), LockfileError> {
        let mut idx = line_start;
        let mut saw_tab = false;
        while let Some(b) = self.peek_at(idx) {
            match b {
                b' ' => idx += 1,
                b'\t' => {
                    saw_tab = true;
                    idx += 1;
                }
                b'\n' => return Ok((idx - line_start, idx)),
                _ => {
                    if saw_tab {
                        return Err(self.err("tabs are not permitted for YAML indentation"));
                    }
                    return Ok((idx - line_start, idx));
                }
            }
        }
        Ok((idx - line_start, idx))
    }

    /// Skips blank lines and `#` comment lines, leaving `self.pos` at the start of the next
    /// non-empty, non-comment line (or at EOF).
    fn skip_blank_and_comment_lines(&mut self) -> Result<(), LockfileError> {
        loop {
            let line_start = self.pos;
            let (_, content_pos) = self.scan_line_indent(line_start)?;
            match self.peek_at(content_pos) {
                None => {
                    self.pos = content_pos;
                    return Ok(());
                }
                Some(b'\n') => {
                    self.pos = content_pos + 1;
                }
                Some(b'#') => {
                    self.pos = content_pos;
                    self.consume_to_eol();
                    if self.peek() == Some(b'\n') {
                        self.pos += 1;
                    }
                }
                Some(_) => {
                    self.pos = line_start;
                    return Ok(());
                }
            }
        }
    }

    fn consume_to_eol(&mut self) {
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            self.pos += 1;
        }
    }

    fn consume_trailing_line_end(&mut self) -> Result<(), LockfileError> {
        self.skip_hspace();
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.pos += 1;
                Ok(())
            }
            Some(b'#') => {
                self.consume_to_eol();
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
                Ok(())
            }
            Some(other) => Err(self.err(format!(
                "unexpected trailing character `{}` after YAML value",
                char::from(other)
            ))),
        }
    }

    fn is_doc_marker_at(&self, pos: usize, marker: [u8; 3]) -> bool {
        self.bytes.get(pos..pos + 3) == Some(marker.as_slice())
            && matches!(
                self.peek_at(pos + 3),
                None | Some(b' ' | b'\t' | b'\n' | b'#')
            )
    }

    fn is_seq_indicator_at(&self, pos: usize) -> bool {
        self.peek_at(pos) == Some(b'-')
            && matches!(self.peek_at(pos + 1), None | Some(b'\n' | b' ' | b'\t'))
    }

    fn parse_document(&mut self) -> Result<YamlValue, LockfileError> {
        self.skip_blank_and_comment_lines()?;
        if self.is_eof() {
            self.alloc_node()?;
            return Ok(YamlValue::Null);
        }

        let first_line_start = self.pos;
        let (indent, content_pos) = self.scan_line_indent(first_line_start)?;

        let root = if indent == 0 && self.is_doc_marker_at(content_pos, *b"---") {
            self.pos = content_pos + 3;
            self.skip_hspace();
            match self.peek() {
                None | Some(b'\n' | b'#') => {
                    if self.peek() == Some(b'#') {
                        self.consume_to_eol();
                    }
                    if self.peek() == Some(b'\n') {
                        self.pos += 1;
                    }
                    self.skip_blank_and_comment_lines()?;
                    if self.is_eof() {
                        self.alloc_node()?;
                        YamlValue::Null
                    } else {
                        let (_, next_content) = self.scan_line_indent(self.pos)?;
                        if self.pos == next_content && self.is_doc_marker_at(next_content, *b"...")
                        {
                            self.alloc_node()?;
                            YamlValue::Null
                        } else {
                            let (block_indent, _) = self.scan_line_indent(self.pos)?;
                            self.parse_block_value(block_indent)?
                        }
                    }
                }
                Some(_) => {
                    let val = self.parse_inline_value()?;
                    self.consume_trailing_line_end()?;
                    val
                }
            }
        } else if indent == 0 && self.is_doc_marker_at(content_pos, *b"...") {
            self.alloc_node()?;
            YamlValue::Null
        } else {
            self.parse_block_value(indent)?
        };

        self.skip_blank_and_comment_lines()?;
        if !self.is_eof() {
            let (end_indent, end_content) = self.scan_line_indent(self.pos)?;
            if end_indent == 0 && self.is_doc_marker_at(end_content, *b"...") {
                self.pos = end_content + 3;
                self.consume_trailing_line_end()?;
                self.skip_blank_and_comment_lines()?;
            }
        }

        if !self.is_eof() {
            return Err(self.err("unexpected trailing content or multiple YAML documents"));
        }

        Ok(root)
    }

    fn parse_block_value(&mut self, block_indent: usize) -> Result<YamlValue, LockfileError> {
        let line_start = self.pos;
        let (indent, content_pos) = self.scan_line_indent(line_start)?;
        if indent != block_indent {
            return Err(self.err("inconsistent YAML block indentation"));
        }
        if indent == 0
            && (self.is_doc_marker_at(content_pos, *b"---")
                || self.is_doc_marker_at(content_pos, *b"..."))
        {
            return Err(self.err("unexpected document marker inside block value"));
        }

        self.pos = content_pos;
        match self.peek() {
            Some(b'{') => {
                let val = self.parse_flow_map()?;
                self.consume_trailing_line_end()?;
                Ok(val)
            }
            Some(b'[') => {
                let val = self.parse_flow_seq()?;
                self.consume_trailing_line_end()?;
                Ok(val)
            }
            Some(b'-') if self.is_seq_indicator_at(self.pos) => self.parse_block_seq(block_indent),
            Some(_) => {
                if self.is_block_mapping_line(content_pos)? {
                    self.pos = line_start;
                    self.parse_block_map(block_indent)
                } else {
                    let val = self.parse_inline_value()?;
                    self.consume_trailing_line_end()?;
                    Ok(val)
                }
            }
            None => {
                self.alloc_node()?;
                Ok(YamlValue::Null)
            }
        }
    }

    fn is_block_mapping_line(&self, start: usize) -> Result<bool, LockfileError> {
        match self.peek_at(start) {
            None
            | Some(
                b'\n' | b'#' | b'{' | b'[' | b'*' | b'&' | b'!' | b'|' | b'>' | b'%' | b'`' | b'?',
            ) => Ok(false),
            Some(b'\'') => {
                let end = self.find_single_quoted_end_on_line(start)?;
                let mut idx = end + 1;
                while self.peek_at(idx) == Some(b' ') {
                    idx += 1;
                }
                Ok(self.peek_at(idx) == Some(b':')
                    && matches!(
                        self.peek_at(idx + 1),
                        None | Some(b'\n' | b' ' | b'\t' | b'{' | b'[' | b'"' | b'\'')
                    ))
            }
            Some(b'"') => {
                let end = self.find_double_quoted_end_on_line(start)?;
                let mut idx = end + 1;
                while self.peek_at(idx) == Some(b' ') {
                    idx += 1;
                }
                Ok(self.peek_at(idx) == Some(b':')
                    && matches!(
                        self.peek_at(idx + 1),
                        None | Some(b'\n' | b' ' | b'\t' | b'{' | b'[' | b'"' | b'\'')
                    ))
            }
            Some(b'-') if self.is_seq_indicator_at(start) => Ok(false),
            Some(_) => {
                let mut idx = start;
                while let Some(b) = self.peek_at(idx) {
                    if b == b'\n' {
                        return Ok(false);
                    }
                    if matches!(b, b' ' | b'\t') && self.peek_at(idx + 1) == Some(b'#') {
                        return Ok(false);
                    }
                    if b == b':'
                        && matches!(self.peek_at(idx + 1), None | Some(b'\n' | b' ' | b'\t'))
                    {
                        if idx == start {
                            return Err(self.err("empty unquoted YAML mapping key"));
                        }
                        return Ok(true);
                    }
                    idx += 1;
                }
                Ok(false)
            }
        }
    }

    fn find_single_quoted_end_on_line(&self, start: usize) -> Result<usize, LockfileError> {
        let mut idx = start + 1;
        while let Some(b) = self.peek_at(idx) {
            if b == b'\n' {
                return Err(self.err("multiline or unclosed single-quoted YAML key"));
            }
            if b == b'\'' {
                if self.peek_at(idx + 1) == Some(b'\'') {
                    idx += 2;
                    continue;
                }
                return Ok(idx);
            }
            idx += 1;
        }
        Err(self.err("unclosed single-quoted YAML string"))
    }

    fn find_double_quoted_end_on_line(&self, start: usize) -> Result<usize, LockfileError> {
        let mut idx = start + 1;
        while let Some(b) = self.peek_at(idx) {
            if b == b'\n' {
                return Err(self.err("multiline or unclosed double-quoted YAML key"));
            }
            if b == b'\\' {
                idx += 1;
                if self.peek_at(idx).is_none() {
                    return Err(self.err("unclosed escape in double-quoted YAML string"));
                }
                idx += 1;
                continue;
            }
            if b == b'"' {
                return Ok(idx);
            }
            idx += 1;
        }
        Err(self.err("unclosed double-quoted YAML string"))
    }

    fn parse_block_map(&mut self, map_indent: usize) -> Result<YamlValue, LockfileError> {
        self.enter_depth()?;
        self.alloc_node()?;
        let res = self.parse_block_map_loop(map_indent, BTreeMap::new());
        self.exit_depth();
        res
    }

    fn parse_block_map_starting_inline(
        &mut self,
        map_indent: usize,
    ) -> Result<YamlValue, LockfileError> {
        self.enter_depth()?;
        self.alloc_node()?;
        let mut map = BTreeMap::new();
        let entry_res = self.parse_block_map_entry(map_indent, &mut map);
        let res = match entry_res {
            Ok(()) => self.parse_block_map_loop(map_indent, map),
            Err(err) => Err(err),
        };
        self.exit_depth();
        res
    }

    fn parse_block_map_loop(
        &mut self,
        map_indent: usize,
        mut map: BTreeMap<String, YamlValue>,
    ) -> Result<YamlValue, LockfileError> {
        loop {
            self.skip_blank_and_comment_lines()?;
            if self.is_eof() {
                break;
            }
            let line_start = self.pos;
            let (indent, content_pos) = self.scan_line_indent(line_start)?;

            if indent == 0
                && (self.is_doc_marker_at(content_pos, *b"---")
                    || self.is_doc_marker_at(content_pos, *b"..."))
            {
                self.pos = line_start;
                break;
            }
            if indent < map_indent {
                self.pos = line_start;
                break;
            }
            if indent > map_indent {
                return Err(self.err("unexpected over-indented line in YAML block mapping"));
            }
            if self.is_seq_indicator_at(content_pos) {
                self.pos = line_start;
                break;
            }
            if !self.is_block_mapping_line(content_pos)? {
                return Err(self.err("expected `key: value` entry in YAML block mapping"));
            }

            self.pos = content_pos;
            self.parse_block_map_entry(map_indent, &mut map)?;
        }
        Ok(YamlValue::Map(map))
    }

    fn parse_block_map_entry(
        &mut self,
        map_indent: usize,
        map: &mut BTreeMap<String, YamlValue>,
    ) -> Result<(), LockfileError> {
        let key = self.parse_block_map_key()?;
        if map.contains_key(&key) {
            return Err(self.err(format!("duplicate YAML mapping key `{key}`")));
        }

        self.skip_hspace();
        let val = match self.peek() {
            None | Some(b'\n' | b'#') => {
                if self.peek() == Some(b'#') {
                    self.consume_to_eol();
                }
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
                self.parse_block_child_value(map_indent)?
            }
            Some(_) => {
                let inline = self.parse_inline_value()?;
                self.consume_trailing_line_end()?;
                inline
            }
        };

        map.insert(key, val);
        Ok(())
    }

    fn parse_block_child_value(
        &mut self,
        parent_indent: usize,
    ) -> Result<YamlValue, LockfileError> {
        self.skip_blank_and_comment_lines()?;
        if self.is_eof() {
            self.alloc_node()?;
            return Ok(YamlValue::Null);
        }

        let child_line_start = self.pos;
        let (child_indent, child_content) = self.scan_line_indent(child_line_start)?;

        if child_indent == 0
            && (self.is_doc_marker_at(child_content, *b"---")
                || self.is_doc_marker_at(child_content, *b"..."))
        {
            self.pos = child_line_start;
            self.alloc_node()?;
            return Ok(YamlValue::Null);
        }

        if child_indent > parent_indent {
            return self.parse_block_value(child_indent);
        }

        if child_indent == parent_indent && self.is_seq_indicator_at(child_content) {
            self.pos = child_content;
            return self.parse_block_seq(child_indent);
        }

        self.pos = child_line_start;
        self.alloc_node()?;
        Ok(YamlValue::Null)
    }

    fn parse_block_map_key(&mut self) -> Result<String, LockfileError> {
        let key = match self.peek() {
            Some(b'\'') => {
                let s = self.parse_single_quoted()?;
                self.skip_spaces();
                if self.peek() != Some(b':') {
                    return Err(self.err("expected `:` after single-quoted mapping key"));
                }
                self.pos += 1;
                s
            }
            Some(b'"') => {
                let s = self.parse_double_quoted()?;
                self.skip_spaces();
                if self.peek() != Some(b':') {
                    return Err(self.err("expected `:` after double-quoted mapping key"));
                }
                self.pos += 1;
                s
            }
            Some(_) => {
                let start = self.pos;
                let mut colon_pos = None;
                while let Some(b) = self.peek() {
                    if b == b'\n' {
                        break;
                    }
                    if matches!(b, b' ' | b'\t') && self.peek_at(self.pos + 1) == Some(b'#') {
                        break;
                    }
                    if b == b':'
                        && matches!(
                            self.peek_at(self.pos + 1),
                            None | Some(b'\n' | b' ' | b'\t')
                        )
                    {
                        colon_pos = Some(self.pos);
                        self.pos += 1;
                        break;
                    }
                    self.pos += 1;
                }
                let Some(end) = colon_pos else {
                    return Err(self.err("expected `:` terminating YAML mapping key"));
                };
                let raw = self
                    .src
                    .get(start..end)
                    .ok_or_else(|| self.err("invalid UTF-8 boundary in YAML key"))?;
                let trimmed = raw.trim_end_matches([' ', '\t']);
                if trimmed.is_empty() {
                    return Err(self.err("empty unquoted YAML mapping key"));
                }
                trimmed.to_owned()
            }
            None => return Err(self.err("unexpected EOF while parsing YAML mapping key")),
        };
        Ok(key)
    }

    fn parse_block_seq(&mut self, seq_indent: usize) -> Result<YamlValue, LockfileError> {
        self.enter_depth()?;
        self.alloc_node()?;
        let res = self.parse_block_seq_loop(seq_indent);
        self.exit_depth();
        res
    }

    fn parse_block_seq_loop(&mut self, seq_indent: usize) -> Result<YamlValue, LockfileError> {
        let mut items = Vec::new();
        loop {
            if !self.is_seq_indicator_at(self.pos) {
                return Err(self.err("expected `-` in YAML block sequence"));
            }
            self.pos += 1; // consume `-`

            let mut spaces_after = 0usize;
            let mut saw_tab = false;
            while let Some(b) = self.peek() {
                match b {
                    b' ' => {
                        spaces_after += 1;
                        self.pos += 1;
                    }
                    b'\t' => {
                        saw_tab = true;
                        spaces_after += 1;
                        self.pos += 1;
                    }
                    _ => break,
                }
            }

            let item = match self.peek() {
                None | Some(b'\n' | b'#') => {
                    if self.peek() == Some(b'#') {
                        self.consume_to_eol();
                    }
                    if self.peek() == Some(b'\n') {
                        self.pos += 1;
                    }
                    self.parse_block_seq_indented_child(seq_indent)?
                }
                Some(_) => {
                    if saw_tab {
                        return Err(
                            self.err("tabs are not permitted for YAML indentation after `-`")
                        );
                    }
                    let item_col = seq_indent + 1 + spaces_after;
                    if self.is_seq_indicator_at(self.pos) {
                        self.parse_block_seq(item_col)?
                    } else if self.is_block_mapping_line(self.pos)? {
                        self.parse_block_map_starting_inline(item_col)?
                    } else {
                        let val = self.parse_inline_value()?;
                        self.consume_trailing_line_end()?;
                        val
                    }
                }
            };
            items.push(item);

            self.skip_blank_and_comment_lines()?;
            if self.is_eof() {
                break;
            }
            let next_line_start = self.pos;
            let (next_indent, next_content) = self.scan_line_indent(next_line_start)?;

            if next_indent == 0
                && (self.is_doc_marker_at(next_content, *b"---")
                    || self.is_doc_marker_at(next_content, *b"..."))
            {
                self.pos = next_line_start;
                break;
            }
            if next_indent < seq_indent {
                self.pos = next_line_start;
                break;
            }
            if next_indent > seq_indent {
                return Err(self.err("unexpected over-indented line in YAML block sequence"));
            }
            if !self.is_seq_indicator_at(next_content) {
                self.pos = next_line_start;
                break;
            }
            self.pos = next_content;
        }
        Ok(YamlValue::Seq(items))
    }

    fn parse_block_seq_indented_child(
        &mut self,
        seq_indent: usize,
    ) -> Result<YamlValue, LockfileError> {
        self.skip_blank_and_comment_lines()?;
        if self.is_eof() {
            self.alloc_node()?;
            return Ok(YamlValue::Null);
        }
        let child_line_start = self.pos;
        let (child_indent, child_content) = self.scan_line_indent(child_line_start)?;
        if child_indent == 0
            && (self.is_doc_marker_at(child_content, *b"---")
                || self.is_doc_marker_at(child_content, *b"..."))
        {
            self.pos = child_line_start;
            self.alloc_node()?;
            return Ok(YamlValue::Null);
        }
        if child_indent > seq_indent {
            self.parse_block_value(child_indent)
        } else {
            self.pos = child_line_start;
            self.alloc_node()?;
            Ok(YamlValue::Null)
        }
    }

    fn parse_inline_value(&mut self) -> Result<YamlValue, LockfileError> {
        match self.peek() {
            Some(b'{') => self.parse_flow_map(),
            Some(b'[') => self.parse_flow_seq(),
            Some(b'\'') => {
                let s = self.parse_single_quoted()?;
                self.alloc_node()?;
                Ok(YamlValue::String(s))
            }
            Some(b'"') => {
                let s = self.parse_double_quoted()?;
                self.alloc_node()?;
                Ok(YamlValue::String(s))
            }
            Some(b'&' | b'*' | b'!' | b'|' | b'>' | b'%' | b'`') => {
                let ch = self.peek().map_or('?', char::from);
                Err(self.err(format!(
                    "unsupported YAML indicator `{ch}` at start of unquoted scalar"
                )))
            }
            Some(_) => {
                let s = self.parse_block_plain_scalar()?;
                self.alloc_node()?;
                Ok(classify_plain_scalar(&s))
            }
            None => {
                self.alloc_node()?;
                Ok(YamlValue::Null)
            }
        }
    }

    fn parse_block_plain_scalar(&mut self) -> Result<String, LockfileError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            if matches!(b, b' ' | b'\t') && self.peek_at(self.pos + 1) == Some(b'#') {
                break;
            }
            self.pos += 1;
        }
        let raw = self
            .src
            .get(start..self.pos)
            .ok_or_else(|| self.err("invalid UTF-8 boundary in plain scalar"))?;
        Ok(raw.trim_end_matches([' ', '\t']).to_owned())
    }

    fn skip_flow_ws_and_comments(&mut self) -> Result<(), LockfileError> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t') => self.pos += 1,
                Some(b'\n') => {
                    self.pos += 1;
                    let (_, _) = self.scan_line_indent(self.pos)?;
                }
                Some(b'#') => {
                    self.consume_to_eol();
                }
                _ => return Ok(()),
            }
        }
    }

    fn parse_flow_seq(&mut self) -> Result<YamlValue, LockfileError> {
        self.enter_depth()?;
        self.alloc_node()?;
        let res = self.parse_flow_seq_inner();
        self.exit_depth();
        res
    }

    fn parse_flow_seq_inner(&mut self) -> Result<YamlValue, LockfileError> {
        if self.peek() != Some(b'[') {
            return Err(self.err("expected `[` starting flow sequence"));
        }
        self.pos += 1;
        self.skip_flow_ws_and_comments()?;

        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(YamlValue::Seq(items));
        }

        loop {
            self.skip_flow_ws_and_comments()?;
            if matches!(self.peek(), None | Some(b',' | b']')) {
                return Err(self.err("empty element or unclosed flow sequence"));
            }
            let item = self.parse_flow_value(false)?;
            items.push(item);

            self.skip_flow_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_flow_ws_and_comments()?;
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(YamlValue::Seq(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(YamlValue::Seq(items));
                }
                Some(other) => {
                    return Err(self.err(format!(
                        "expected `,` or `]` in flow sequence, got `{}`",
                        char::from(other)
                    )));
                }
                None => return Err(self.err("unclosed `[` in YAML flow sequence")),
            }
        }
    }

    fn parse_flow_map(&mut self) -> Result<YamlValue, LockfileError> {
        self.enter_depth()?;
        self.alloc_node()?;
        let res = self.parse_flow_map_inner();
        self.exit_depth();
        res
    }

    fn parse_flow_map_inner(&mut self) -> Result<YamlValue, LockfileError> {
        if self.peek() != Some(b'{') {
            return Err(self.err("expected `{` starting flow mapping"));
        }
        self.pos += 1;
        self.skip_flow_ws_and_comments()?;

        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(YamlValue::Map(map));
        }

        loop {
            self.skip_flow_ws_and_comments()?;
            if matches!(self.peek(), None | Some(b',' | b'}')) {
                return Err(self.err("empty entry or unclosed flow mapping"));
            }

            let key = self.parse_flow_map_key()?;
            if map.contains_key(&key) {
                return Err(self.err(format!("duplicate YAML mapping key `{key}`")));
            }

            self.skip_flow_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(self.err("expected `:` after flow mapping key"));
            }
            self.pos += 1;

            self.skip_flow_ws_and_comments()?;
            let val = if matches!(self.peek(), Some(b',' | b'}')) {
                self.alloc_node()?;
                YamlValue::Null
            } else {
                self.parse_flow_value(true)?
            };

            map.insert(key, val);

            self.skip_flow_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_flow_ws_and_comments()?;
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Ok(YamlValue::Map(map));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(YamlValue::Map(map));
                }
                Some(other) => {
                    return Err(self.err(format!(
                        "expected `,` or `}}` in flow mapping, got `{}`",
                        char::from(other)
                    )));
                }
                None => return Err(self.err("unclosed `{` in YAML flow mapping")),
            }
        }
    }

    fn parse_flow_map_key(&mut self) -> Result<String, LockfileError> {
        match self.peek() {
            Some(b'\'') => self.parse_single_quoted(),
            Some(b'"') => self.parse_double_quoted(),
            Some(b'{' | b'[' | b'}' | b']' | b',' | b'&' | b'*' | b'!' | b'|' | b'>' | b'%') => {
                let ch = self.peek().map_or('?', char::from);
                Err(self.err(format!(
                    "invalid character `{ch}` starting flow mapping key"
                )))
            }
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if matches!(b, b'\n' | b',' | b'}' | b']' | b'{' | b'[') {
                        break;
                    }
                    if matches!(b, b' ' | b'\t') && self.peek_at(self.pos + 1) == Some(b'#') {
                        break;
                    }
                    if b == b':'
                        && matches!(
                            self.peek_at(self.pos + 1),
                            None | Some(b' ' | b'\t' | b'\n' | b',' | b'}')
                        )
                    {
                        break;
                    }
                    self.pos += 1;
                }
                let raw = self
                    .src
                    .get(start..self.pos)
                    .ok_or_else(|| self.err("invalid UTF-8 boundary in flow mapping key"))?;
                let trimmed = raw.trim_end_matches([' ', '\t']);
                if trimmed.is_empty() {
                    return Err(self.err("empty unquoted flow mapping key"));
                }
                Ok(trimmed.to_owned())
            }
            None => Err(self.err("unclosed `{` while parsing flow mapping key")),
        }
    }

    fn parse_flow_value(&mut self, in_map: bool) -> Result<YamlValue, LockfileError> {
        match self.peek() {
            Some(b'{') => self.parse_flow_map(),
            Some(b'[') => self.parse_flow_seq(),
            Some(b'\'') => {
                let s = self.parse_single_quoted()?;
                self.alloc_node()?;
                Ok(YamlValue::String(s))
            }
            Some(b'"') => {
                let s = self.parse_double_quoted()?;
                self.alloc_node()?;
                Ok(YamlValue::String(s))
            }
            Some(b'&' | b'*' | b'!' | b'|' | b'>' | b'%' | b'`') => {
                let ch = self.peek().map_or('?', char::from);
                Err(self.err(format!(
                    "unsupported YAML indicator `{ch}` in flow collection"
                )))
            }
            Some(_) => {
                let s = self.parse_flow_plain_scalar(in_map)?;
                self.alloc_node()?;
                Ok(classify_plain_scalar(&s))
            }
            None => Err(self.err("unexpected EOF in YAML flow collection")),
        }
    }

    fn parse_flow_plain_scalar(&mut self, in_map: bool) -> Result<String, LockfileError> {
        let mut out = String::new();
        let mut segment_start = self.pos;

        loop {
            match self.peek() {
                None | Some(b',') => break,
                Some(b'}') if in_map => break,
                Some(b']') if !in_map => break,
                Some(b'{' | b'[' | b'}' | b']') => {
                    return Err(self.err("unexpected flow delimiter inside unquoted flow scalar"));
                }
                Some(b' ' | b'\t') if self.peek_at(self.pos + 1) == Some(b'#') => break,
                Some(b'\n') => {
                    let seg = self
                        .src
                        .get(segment_start..self.pos)
                        .ok_or_else(|| self.err("invalid UTF-8 boundary in flow scalar"))?
                        .trim_end_matches([' ', '\t']);
                    out.push_str(seg);
                    self.pos += 1;
                    self.skip_flow_ws_and_comments()?;
                    let stops_here = match self.peek() {
                        None | Some(b',') => true,
                        Some(b'}') if in_map => true,
                        Some(b']') if !in_map => true,
                        _ => false,
                    };
                    if stops_here {
                        segment_start = self.pos;
                        break;
                    }
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    segment_start = self.pos;
                }
                Some(_) => {
                    self.pos += 1;
                }
            }
        }

        let tail = self
            .src
            .get(segment_start..self.pos)
            .ok_or_else(|| self.err("invalid UTF-8 boundary in flow scalar"))?
            .trim_end_matches([' ', '\t']);
        out.push_str(tail);
        Ok(out)
    }

    fn parse_single_quoted(&mut self) -> Result<String, LockfileError> {
        if self.peek() != Some(b'\'') {
            return Err(self.err("expected opening `'`"));
        }
        self.pos += 1;
        let mut out = String::new();

        loop {
            let chunk_start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'\'' || b == b'\n' {
                    break;
                }
                self.pos += 1;
            }
            let chunk = self
                .src
                .get(chunk_start..self.pos)
                .ok_or_else(|| self.err("invalid UTF-8 boundary in single-quoted string"))?;
            out.push_str(chunk);

            match self.peek() {
                Some(b'\'') => {
                    if self.peek_at(self.pos + 1) == Some(b'\'') {
                        out.push('\'');
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                        return Ok(out);
                    }
                }
                Some(b'\n') => {
                    self.pos += 1;
                    let (_, content_pos) = self.scan_line_indent(self.pos)?;
                    self.pos = content_pos;
                    if !out.ends_with([' ', '\n']) {
                        out.push(' ');
                    }
                }
                None => return Err(self.err("unclosed single-quoted YAML string")),
                Some(_) => return Err(self.err("unexpected byte in single-quoted YAML string")),
            }
        }
    }

    fn parse_double_quoted(&mut self) -> Result<String, LockfileError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected opening `\"`"));
        }
        self.pos += 1;
        let mut out = String::new();

        loop {
            let chunk_start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b == b'\n' {
                    break;
                }
                self.pos += 1;
            }
            let chunk = self
                .src
                .get(chunk_start..self.pos)
                .ok_or_else(|| self.err("invalid UTF-8 boundary in double-quoted string"))?;
            out.push_str(chunk);

            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    self.parse_double_quoted_escape(&mut out)?;
                }
                Some(b'\n') => {
                    self.pos += 1;
                    let (_, content_pos) = self.scan_line_indent(self.pos)?;
                    self.pos = content_pos;
                    if !out.ends_with([' ', '\n']) {
                        out.push(' ');
                    }
                }
                None => return Err(self.err("unclosed double-quoted YAML string")),
                Some(_) => return Err(self.err("unexpected byte in double-quoted YAML string")),
            }
        }
    }

    fn parse_double_quoted_escape(&mut self, out: &mut String) -> Result<(), LockfileError> {
        let Some(esc) = self.peek() else {
            return Err(self.err("unclosed escape sequence in double-quoted YAML string"));
        };
        self.pos += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'0' => out.push('\0'),
            b'a' => out.push('\x07'),
            b'b' => out.push('\x08'),
            b't' => out.push('\t'),
            b'n' => out.push('\n'),
            b'v' => out.push('\x0b'),
            b'f' => out.push('\x0c'),
            b'r' => out.push('\r'),
            b'e' => out.push('\x1b'),
            b' ' => out.push(' '),
            b'N' => out.push('\u{0085}'),
            b'_' => out.push('\u{00A0}'),
            b'L' => out.push('\u{2028}'),
            b'P' => out.push('\u{2029}'),
            b'\n' => {
                let (_, content_pos) = self.scan_line_indent(self.pos)?;
                self.pos = content_pos;
            }
            b'x' => {
                let code = self.parse_hex_u32(2)?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| self.err("invalid Unicode scalar in `\\x` YAML escape"))?;
                out.push(ch);
            }
            b'u' => {
                let code = self.parse_hex_u32(4)?;
                if (0xD800..=0xDBFF).contains(&code) {
                    if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                        return Err(self.err("lone high surrogate in `\\u` YAML escape"));
                    }
                    self.pos += 2;
                    let low = self.parse_hex_u32(4)?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(self.err("invalid low surrogate in `\\u` YAML escape"));
                    }
                    let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                    let ch = char::from_u32(combined)
                        .ok_or_else(|| self.err("invalid surrogate pair in `\\u` YAML escape"))?;
                    out.push(ch);
                } else {
                    let ch = char::from_u32(code)
                        .ok_or_else(|| self.err("invalid Unicode scalar in `\\u` YAML escape"))?;
                    out.push(ch);
                }
            }
            b'U' => {
                let code = self.parse_hex_u32(8)?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| self.err("invalid Unicode scalar in `\\U` YAML escape"))?;
                out.push(ch);
            }
            other => {
                return Err(self.err(format!(
                    "unsupported escape `\\{}` in double-quoted YAML string",
                    char::from(other)
                )));
            }
        }
        Ok(())
    }

    fn parse_hex_u32(&mut self, digits: usize) -> Result<u32, LockfileError> {
        let end = self.pos + digits;
        let hex = self
            .src
            .get(self.pos..end)
            .ok_or_else(|| self.err("truncated hex escape in double-quoted YAML string"))?;
        self.pos = end;
        u32::from_str_radix(hex, 16)
            .map_err(|_| self.err(format!("invalid hex escape `{hex}` in YAML string")))
    }
}

fn classify_plain_scalar(raw: &str) -> YamlValue {
    match raw {
        "" | "~" | "null" | "Null" | "NULL" => YamlValue::Null,
        "true" | "True" | "TRUE" => YamlValue::Bool(true),
        "false" | "False" | "FALSE" => YamlValue::Bool(false),
        _ => {
            if let Some(int_val) = parse_plain_i64(raw) {
                YamlValue::Int(int_val)
            } else {
                YamlValue::String(raw.to_owned())
            }
        }
    }
}

fn parse_plain_i64(raw: &str) -> Option<i64> {
    let digits = raw.strip_prefix(['-', '+']).unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn parses_pnpm_style_block_and_flow_structures() -> TestResult {
        let yaml = br"---
# comment at top
lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
  peersSuffixMaxLength: 1000
importers:
  .:
    dependencies:
      '@acme/ui':
        specifier: workspace:*
        version: link:packages/ui
  packages/web:
    dependencies:
      react:
        specifier: ^18.2.0
        version: 18.2.0
packages:
  '@acme/pkg@1.0.0':
    resolution: {integrity: sha512-abc==, tarball: https://registry.example.org/pkg-1.0.0.tgz}
    engines: {node: '>=18'}
  react@18.2.0:
    resolution: {integrity: sha512-react==}
snapshots:
  '@acme/pkg@1.0.0(react@18.2.0)':
    dependencies:
      react: 18.2.0
    transitivePeerDependencies:
    - supports-color
  react@18.2.0: {}
...
";

        let doc = YamlDocument::parse(yaml)?;
        let root = doc.root();
        assert_eq!(
            root.get("lockfileVersion").and_then(YamlValue::as_str),
            Some("9.0")
        );
        assert_eq!(
            root.get("settings")
                .and_then(|s| s.get("autoInstallPeers"))
                .and_then(YamlValue::as_bool),
            Some(true)
        );
        assert_eq!(
            root.get("settings")
                .and_then(|s| s.get("peersSuffixMaxLength"))
                .and_then(YamlValue::as_i64),
            Some(1000)
        );
        assert_eq!(
            root.get("snapshots")
                .and_then(|s| s.get("@acme/pkg@1.0.0(react@18.2.0)"))
                .and_then(|s| s.get("transitivePeerDependencies"))
                .and_then(YamlValue::as_seq),
            Some(&[YamlValue::String("supports-color".to_owned())][..])
        );
        assert_eq!(
            root.get("snapshots")
                .and_then(|s| s.get("react@18.2.0"))
                .and_then(YamlValue::as_map)
                .map(BTreeMap::len),
            Some(0)
        );
        Ok(())
    }

    #[test]
    fn parses_unquoted_special_keys_escaped_quotes_and_compact_seq_maps() -> TestResult {
        let yaml = br#"
/react-dom@18.2.0(react@18.2.0):
  resolution: {integrity: "sha512-\"quoted\"\\ok\n"}
'it''s-a-key': [1, true, null, ~, "hello\u0020world"]
items:
  - name: first
    tags: [a, b,]
  - name: second
"#;
        let doc = YamlDocument::parse(yaml)?;
        let root = doc.root();
        assert!(root.get("/react-dom@18.2.0(react@18.2.0)").is_some());
        assert_eq!(
            root.get("it's-a-key")
                .and_then(YamlValue::as_seq)
                .and_then(|s| s.get(4))
                .and_then(YamlValue::as_str),
            Some("hello world")
        );
        let items = root
            .get("items")
            .and_then(YamlValue::as_seq)
            .ok_or("missing items seq")?;
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].get("name").and_then(YamlValue::as_str),
            Some("first")
        );
        assert_eq!(
            items[1].get("name").and_then(YamlValue::as_str),
            Some("second")
        );
        Ok(())
    }

    #[test]
    fn fails_closed_on_invalid_inputs_tabs_duplicates_and_limits() {
        // Invalid UTF-8
        assert!(matches!(
            YamlDocument::parse(&[0xff, 0xfe]),
            Err(LockfileError::Parse { .. })
        ));
        // Tab indentation
        assert!(matches!(
            YamlDocument::parse(b"a:\n\tb: 1\n"),
            Err(LockfileError::Parse { .. })
        ));
        // Unclosed quotes / flows
        assert!(matches!(
            YamlDocument::parse(b"a: 'unclosed"),
            Err(LockfileError::Parse { .. })
        ));
        assert!(matches!(
            YamlDocument::parse(b"a: \"unclosed"),
            Err(LockfileError::Parse { .. })
        ));
        assert!(matches!(
            YamlDocument::parse(b"a: {k: 1"),
            Err(LockfileError::Parse { .. })
        ));
        assert!(matches!(
            YamlDocument::parse(b"a: [1, 2"),
            Err(LockfileError::Parse { .. })
        ));
        // Duplicate keys
        assert!(matches!(
            YamlDocument::parse(b"a: 1\na: 2\n"),
            Err(LockfileError::Parse { .. })
        ));
        assert!(matches!(
            YamlDocument::parse(b"a: {x: 1, x: 2}\n"),
            Err(LockfileError::Parse { .. })
        ));
        // Depth limit exceeded (> MAX_YAML_DEPTH)
        let mut deep = String::new();
        for _ in 0..=MAX_YAML_DEPTH {
            deep.push('[');
        }
        for _ in 0..=MAX_YAML_DEPTH {
            deep.push(']');
        }
        assert!(matches!(
            YamlDocument::parse(deep.as_bytes()),
            Err(LockfileError::Parse { .. })
        ));
    }
}
