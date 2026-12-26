//! Stateful single-pass line sanitizer (`Cow`-backed zero-allocation fast path) and brace/block
//! structure helpers for the polyglot extractor.

use std::borrow::Cow;

use super::SourceLanguage;

/// Result of sanitizing a single source line.
///
/// - `no_comments` strips line comments, block comments, and hash comments (outside strings)
///   while retaining string literal contents (needed for ARNs, SQL keywords, and route/topic URIs).
/// - `no_strings` additionally replaces string literal interiors with `"_"` (and omits lines
///   inside multiline Python triple-quoted docstrings) so code-level matchers never trigger on
///   comments or strings and attackers cannot spoof auth barriers via comments/strings.
pub(crate) struct SanitizedLine<'a> {
    pub(crate) no_comments: Cow<'a, str>,
    pub(crate) no_strings: Cow<'a, str>,
    pub(crate) started_in_py_triple: bool,
}

/// Stateful per-language sanitizer producing [`SanitizedLine`] values for each line.
pub(crate) struct LineSanitizer {
    lang: SourceLanguage,
    in_block_comment: bool,
    in_py_triple: Option<u8>,
}

impl LineSanitizer {
    pub(crate) fn new(lang: SourceLanguage) -> Self {
        Self {
            lang,
            in_block_comment: false,
            in_py_triple: None,
        }
    }

    pub(crate) fn sanitize_line<'a>(&mut self, line: &'a str) -> SanitizedLine<'a> {
        let started_in_py_triple = self.in_py_triple.is_some();

        let supports_c_comments = matches!(
            self.lang,
            SourceLanguage::TypeScriptJavaScript
                | SourceLanguage::Rust
                | SourceLanguage::Go
                | SourceLanguage::Terraform
                | SourceLanguage::JavaKotlin
                | SourceLanguage::CCpp
        );
        let supports_hash_comments = matches!(
            self.lang,
            SourceLanguage::Python | SourceLanguage::Terraform
        );

        let bytes = line.as_bytes();
        // Zero-allocation fast path: untouched lines borrow `&'a str` directly.
        if !self.in_block_comment
            && !started_in_py_triple
            && !line_needs_sanitization(bytes, supports_c_comments, supports_hash_comments)
        {
            return SanitizedLine {
                no_comments: Cow::Borrowed(line),
                no_strings: Cow::Borrowed(line),
                started_in_py_triple: false,
            };
        }

        let len = bytes.len();
        let mut no_comments = String::with_capacity(len);
        let mut no_strings = String::with_capacity(len);
        let mut i = 0;

        let is_python = self.lang == SourceLanguage::Python;
        let is_rust = self.lang == SourceLanguage::Rust;
        let is_go = self.lang == SourceLanguage::Go;

        while i < len {
            let b = bytes[i];

            if self.in_block_comment {
                if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    self.in_block_comment = false;
                    no_comments.push(' ');
                    no_strings.push(' ');
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }

            if let Some(q) = self.in_py_triple {
                if b == b'\\' && i + 1 < len {
                    if let Some(ch) = line[i..].chars().next() {
                        no_comments.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < len {
                        if let Some(ch) = line[i..].chars().next() {
                            no_comments.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    continue;
                }
                if b == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                    self.in_py_triple = None;
                    no_comments.push(q as char);
                    no_comments.push(q as char);
                    no_comments.push(q as char);
                    no_strings.push(' ');
                    i += 3;
                    continue;
                }
                if let Some(ch) = line[i..].chars().next() {
                    no_comments.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
                continue;
            }

            // Python triple-quoted string / docstring
            if is_python
                && (b == b'"' || b == b'\'')
                && i + 2 < len
                && bytes[i + 1] == b
                && bytes[i + 2] == b
            {
                let q = b;
                no_comments.push(q as char);
                no_comments.push(q as char);
                no_comments.push(q as char);
                i += 3;
                let mut closed_same_line = false;
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        if let Some(ch) = line[i..].chars().next() {
                            no_comments.push(ch);
                            i += ch.len_utf8();
                        }
                        if i < len {
                            if let Some(ch) = line[i..].chars().next() {
                                no_comments.push(ch);
                                i += ch.len_utf8();
                            }
                        }
                        continue;
                    }
                    if c == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                        no_comments.push(q as char);
                        no_comments.push(q as char);
                        no_comments.push(q as char);
                        i += 3;
                        closed_same_line = true;
                        break;
                    }
                    if let Some(ch) = line[i..].chars().next() {
                        no_comments.push(ch);
                        i += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if !closed_same_line {
                    self.in_py_triple = Some(q);
                } else if !no_strings.trim().is_empty() {
                    no_strings.push(q as char);
                    no_strings.push('_');
                    no_strings.push(q as char);
                }
                continue;
            }

            // Line comment `//`
            if supports_c_comments && b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                break;
            }

            // Block comment `/*`
            if supports_c_comments && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                self.in_block_comment = true;
                no_comments.push(' ');
                no_strings.push(' ');
                i += 2;
                continue;
            }

            // Hash comment `#`
            if supports_hash_comments && b == b'#' {
                break;
            }

            // Rust single-quote: char literal vs lifetime (`'a`, `'static`)
            if is_rust && b == b'\'' {
                if let Some(char_end) = rust_char_literal_end(line, i) {
                    no_comments.push_str(&line[i..char_end]);
                    no_strings.push_str("'_'");
                    i = char_end;
                } else {
                    no_comments.push('\'');
                    no_strings.push('\'');
                    i += 1;
                }
                continue;
            }

            // Single/double/backtick string literals
            if b == b'"' || b == b'\'' || b == b'`' {
                let q = b;
                let allow_escape = !(is_go && q == b'`');
                no_comments.push(q as char);
                no_strings.push(q as char);
                i += 1;
                let mut had_inner = false;
                while i < len {
                    let c = bytes[i];
                    if allow_escape && c == b'\\' && i + 1 < len {
                        had_inner = true;
                        if let Some(ch) = line[i..].chars().next() {
                            no_comments.push(ch);
                            i += ch.len_utf8();
                        }
                        if i < len {
                            if let Some(ch) = line[i..].chars().next() {
                                no_comments.push(ch);
                                i += ch.len_utf8();
                            }
                        }
                        continue;
                    }
                    if let Some(ch) = line[i..].chars().next() {
                        no_comments.push(ch);
                        i += ch.len_utf8();
                        if c == q {
                            break;
                        }
                        had_inner = true;
                    } else {
                        break;
                    }
                }
                if had_inner {
                    no_strings.push('_');
                }
                no_strings.push(q as char);
                continue;
            }

            if let Some(ch) = line[i..].chars().next() {
                no_comments.push(ch);
                no_strings.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }

        SanitizedLine {
            no_comments: Cow::Owned(no_comments),
            no_strings: Cow::Owned(no_strings),
            started_in_py_triple,
        }
    }
}

#[inline]
fn line_needs_sanitization(
    bytes: &[u8],
    supports_c_comments: bool,
    supports_hash_comments: bool,
) -> bool {
    if memchr::memchr3(b'"', b'\'', b'`', bytes).is_some() {
        return true;
    }
    if supports_hash_comments && memchr::memchr(b'#', bytes).is_some() {
        return true;
    }
    if supports_c_comments {
        for pos in memchr::memchr_iter(b'/', bytes) {
            if let Some(&next) = bytes.get(pos + 1) {
                if next == b'/' || next == b'*' {
                    return true;
                }
            }
        }
    }
    false
}

/// Precomputed line slices alongside exact byte offsets into the source buffer so block
/// extraction slices `&content[start_byte..end_byte]` directly on LF files with zero `join("\n")`
/// reallocation.
pub(crate) struct LineView<'a> {
    pub(crate) lines: Vec<&'a str>,
    pub(crate) spans: Vec<(usize, usize)>,
    pub(crate) has_cr: bool,
}

/// Splits `content` into lines identically to `str::lines()` while recording each line's
/// `(start_byte, end_byte)` span in `content`.
pub(crate) fn split_lines_with_spans(content: &str) -> LineView<'_> {
    if content.is_empty() {
        return LineView {
            lines: Vec::new(),
            spans: Vec::new(),
            has_cr: false,
        };
    }
    let bytes = content.as_bytes();
    let has_cr = memchr::memchr(b'\r', bytes).is_some();
    let est_lines = (bytes.len() / 32).max(8);
    let mut lines = Vec::with_capacity(est_lines);
    let mut spans = Vec::with_capacity(est_lines);

    let mut line_start = 0usize;
    for nl_pos in memchr::memchr_iter(b'\n', bytes) {
        let line_end = if nl_pos > line_start && bytes[nl_pos - 1] == b'\r' {
            nl_pos - 1
        } else {
            nl_pos
        };
        lines.push(&content[line_start..line_end]);
        spans.push((line_start, line_end));
        line_start = nl_pos + 1;
    }
    if line_start < bytes.len() {
        let line_end = bytes.len();
        lines.push(&content[line_start..line_end]);
        spans.push((line_start, line_end));
    }

    LineView {
        lines,
        spans,
        has_cr,
    }
}

/// Returns the exact equivalent of `view.lines[start..end].join("\n")` using a zero-copy byte
/// slice into `content` whenever the source file uses LF line endings.
#[inline]
pub(crate) fn slice_line_range<'a>(
    content: &'a str,
    view: &LineView<'a>,
    start: usize,
    end: usize,
) -> Cow<'a, str> {
    if start >= end || start >= view.spans.len() {
        return Cow::Borrowed("");
    }
    let clamped_end = end.min(view.spans.len());
    if !view.has_cr {
        let s_byte = view.spans[start].0;
        let e_byte = view.spans[clamped_end - 1].1;
        if s_byte <= e_byte && e_byte <= content.len() {
            return Cow::Borrowed(&content[s_byte..e_byte]);
        }
    }
    Cow::Owned(view.lines[start..clamped_end].join("\n"))
}

/// Pre-sanitizes every line of a file in a single pass, borrowing untouched lines with zero
/// heap allocations so language scanners and function-body analysis never re-sanitize lines.
pub(crate) fn sanitize_all_lines<'a>(
    lines: &[&'a str],
    lang: SourceLanguage,
) -> Vec<SanitizedLine<'a>> {
    let mut sanitizer = LineSanitizer::new(lang);
    let mut out = Vec::with_capacity(lines.len());
    for &line in lines {
        out.push(sanitizer.sanitize_line(line));
    }
    out
}

/// If `line[quote_pos..]` begins a valid Rust char literal (`'x'`, `'\n'`, `'\x7f'`, `'\u{1f600}'`),
/// returns the byte index immediately after the closing `'`. Returns `None` for lifetimes (`'a`, `'static`).
pub(crate) fn rust_char_literal_end(line: &str, quote_pos: usize) -> Option<usize> {
    let rest = line.get(quote_pos + 1..)?;
    if let Some(after_esc) = rest.strip_prefix('\\') {
        let mut chars = after_esc.chars();
        let esc = chars.next()?;
        let consumed = match esc {
            'x' => {
                let h1 = chars.next()?;
                let h2 = chars.next()?;
                if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                    return None;
                }
                if chars.next() != Some('\'') {
                    return None;
                }
                1 + 1 + 2 + 1
            }
            'u' => {
                if chars.next() != Some('{') {
                    return None;
                }
                let mut len = 3; // \u{
                let mut closed = false;
                for ch in chars.by_ref() {
                    len += ch.len_utf8();
                    if ch == '}' {
                        closed = true;
                        break;
                    }
                    if !(ch.is_ascii_hexdigit() || ch == '_') {
                        return None;
                    }
                }
                if !closed || chars.next() != Some('\'') {
                    return None;
                }
                len + 1
            }
            other => {
                if chars.next() != Some('\'') {
                    return None;
                }
                1 + other.len_utf8() + 1
            }
        };
        Some(quote_pos + 1 + consumed)
    } else {
        let mut chars = rest.chars();
        let ch = chars.next()?;
        if ch == '\'' || ch == '\n' || ch == '\r' {
            return None;
        }
        if chars.next() == Some('\'') {
            Some(quote_pos + 1 + ch.len_utf8() + 1)
        } else {
            None
        }
    }
}

pub(crate) fn find_brace_block_end(lines: &[&str], start: usize, is_rust: bool) -> usize {
    let mut depth: i32 = 0;
    let mut seen_open = false;
    let mut in_block_comment = false;
    let mut end = start;

    while end < lines.len() {
        let line = lines[end];
        let mut in_str: Option<u8> = None;
        let bytes = line.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            let b = bytes[idx];
            if in_block_comment {
                if b == b'*' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                    in_block_comment = false;
                    idx += 2;
                } else {
                    idx += 1;
                }
                continue;
            }
            if let Some(q) = in_str {
                if b == b'\\' && q != b'`' {
                    idx += 1;
                    if idx < bytes.len() {
                        if let Some(ch) = line[idx..].chars().next() {
                            idx += ch.len_utf8();
                        } else {
                            idx += 1;
                        }
                    }
                    continue;
                }
                if b == q {
                    in_str = None;
                }
                idx += 1;
                continue;
            }
            if b == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                break;
            }
            if b == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'*' {
                in_block_comment = true;
                idx += 2;
                continue;
            }
            if b == b'\'' {
                if is_rust {
                    if let Some(char_end) = rust_char_literal_end(line, idx) {
                        idx = char_end;
                        continue;
                    }
                    idx += 1;
                    continue;
                }
                in_str = Some(b);
            } else if b == b'"' || b == b'`' {
                in_str = Some(b);
            } else if b == b'{' {
                depth = depth.saturating_add(1);
                seen_open = true;
            } else if b == b'}' && seen_open {
                depth = depth.saturating_sub(1);
            }
            idx += 1;
        }
        end += 1;
        if seen_open && depth <= 0 {
            break;
        }
    }

    end
}

pub(crate) fn extract_brace_block_slice<'a>(
    content: &'a str,
    view: &LineView<'a>,
    start: usize,
    is_rust: bool,
) -> (Cow<'a, str>, usize) {
    let end = find_brace_block_end(&view.lines, start, is_rust);
    (slice_line_range(content, view, start, end), end)
}

pub(crate) fn paren_delta(code_no_strings: &str) -> i32 {
    let mut delta: i32 = 0;
    for b in code_no_strings.bytes() {
        match b {
            b'(' => delta = delta.saturating_add(1),
            b')' => delta = delta.saturating_sub(1),
            _ => {}
        }
    }
    delta
}

/// Returns `true` if a declaration starting at `start` opens a `{` body before hitting a
/// top-level `;` (preventing trait signatures, `#[cfg(test)] use ...;`, or brace-less calls
/// from swallowing subsequent functions).
pub(crate) fn has_opening_brace_before_semicolon(
    sanitized: &[SanitizedLine<'_>],
    start: usize,
) -> bool {
    let mut paren_depth: usize = 0;
    let limit = (start + 24).min(sanitized.len());
    for sline in &sanitized[start..limit] {
        for b in sline.no_strings.bytes() {
            match b {
                b'(' => paren_depth = paren_depth.saturating_add(1),
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'{' if paren_depth == 0 => return true,
                b';' if paren_depth == 0 => return false,
                _ => {}
            }
        }
    }
    false
}

/// Returns `true` if a call expression starting at `start` (e.g., `server.tool("x", async () => {`
/// or `http.HandleFunc("/x", func(...) {`) contains an inline `{` block before the outer call closes.
pub(crate) fn has_inline_brace_in_call(sanitized: &[SanitizedLine<'_>], start: usize) -> bool {
    let mut seen_paren = false;
    let mut paren_depth: usize = 0;
    let limit = (start + 8).min(sanitized.len());
    for sline in &sanitized[start..limit] {
        for b in sline.no_strings.bytes() {
            match b {
                b'(' => {
                    seen_paren = true;
                    paren_depth = paren_depth.saturating_add(1);
                }
                b')' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    if seen_paren && paren_depth == 0 {
                        return false;
                    }
                }
                b'{' => return true,
                b';' if paren_depth == 0 => return false,
                _ => {}
            }
        }
    }
    false
}

/// Checks whether an inline Express/Fastify handler (`=>` or `function(...)`) opens a `{` block
/// (vs a single-line brace-less expression arrow like `(req, res) => res.send("ok");`).
pub(crate) fn inline_handler_opens_brace(
    trimmed_no_str: &str,
    lines: &[&str],
    sanitized: &[SanitizedLine<'_>],
    start: usize,
) -> bool {
    if let Some((_, after_arrow)) = trimmed_no_str.split_once("=>") {
        let tail = after_arrow.trim();
        if tail.starts_with('{') {
            return true;
        }
        if !tail.is_empty() {
            return false;
        }
        if let Some(next_line) = lines.get(start + 1) {
            return next_line.trim_start().starts_with('{');
        }
        return false;
    }
    has_inline_brace_in_call(sanitized, start)
}

/// Skips a `#[cfg(test)]` item cleanly: consumes a `{ ... }` block for `mod tests { ... }` or
/// stops at the `;` line for `#[cfg(test)] use ...;` / `#[cfg(test)] mod tests;`.
pub(crate) fn skip_rust_cfg_test_item(
    lines: &[&str],
    sanitized: &[SanitizedLine<'_>],
    start: usize,
) -> usize {
    if has_opening_brace_before_semicolon(sanitized, start) {
        let end_idx = find_brace_block_end(lines, start, true);
        return end_idx.max(start + 1);
    }
    let mut idx = start;
    while idx < sanitized.len() {
        let has_semi = sanitized[idx].no_strings.contains(';');
        idx += 1;
        if has_semi {
            break;
        }
    }
    idx.max(start + 1)
}
