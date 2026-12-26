//! Shared internal unified-diff code extraction helpers for Gate 3 auditors.
//!
//! Used by both [`crate::magic_audit`] and [`crate::spec_authority`] to strip C-style
//! `/* ... */` block comments across diff lines while preserving double-quoted string
//! literals and `//` line comments (without misclassifying URI schemes like `https://`).

/// Extracts the active (non-block-commented) code from `line` given the incoming
/// multi-line `/* ... */` block-comment state, returning `(active_code, next_in_block)`.
///
/// - `/*` inside double-quoted strings (respecting `\"` / `\\` escapes) does not start a
///   block comment.
/// - `//` (when not immediately preceded by `:`, preserving URI schemes like `http://`)
///   copies the remainder of the line as-is so `// /*` does not open a block comment.
/// - Block-comment spans are replaced with a single ASCII space to preserve token boundaries.
pub(crate) fn extract_active_code_in_block_state(mut in_block: bool, line: &str) -> (String, bool) {
    // Fast paths avoiding byte-by-byte UTF-8 decoding when no block-comment delimiter exists.
    if !in_block && !line.contains("/*") {
        return (line.to_string(), false);
    }
    if in_block && !line.contains("*/") {
        return (String::new(), true);
    }

    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_block {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block = false;
                out.push(' ');
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_str {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_str = false;
            }
            if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'/'
            && (i == 0 || bytes[i - 1] != b':')
        {
            if let Some(rest) = line.get(i..) {
                out.push_str(rest);
            }
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block = true;
            out.push(' ');
            i += 2;
            continue;
        }
        if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, in_block)
}

#[cfg(test)]
mod tests {
    use super::extract_active_code_in_block_state;

    #[test]
    fn diff_util_block_comment_edge_cases() {
        // 1. Plain code without block comments uses fast path verbatim.
        assert_eq!(
            extract_active_code_in_block_state(false, "let ok = verify(x);"),
            ("let ok = verify(x);".to_string(), false)
        );
        assert_eq!(
            extract_active_code_in_block_state(false, ""),
            (String::new(), false)
        );
        assert_eq!(
            extract_active_code_in_block_state(true, ""),
            (String::new(), true)
        );

        // 2. Inline single-line and multiple block comments preserve token boundaries with space.
        assert_eq!(
            extract_active_code_in_block_state(false, "if /* a */ x /* b */ == 1 {}"),
            ("if    x    == 1 {}".to_string(), false)
        );

        // 3. Multi-line block comment state transitions across lines.
        let (code1, state1) = extract_active_code_in_block_state(false, "let a = 1; /* start");
        assert_eq!(code1, "let a = 1;  ");
        assert!(state1);

        let (code2, state2) = extract_active_code_in_block_state(state1, "assert!(auth_ok);");
        assert_eq!(code2, "");
        assert!(state2);

        let (code3, state3) = extract_active_code_in_block_state(state2, "end */ let b = 2;");
        assert_eq!(code3, "  let b = 2;");
        assert!(!state3);

        // 4. `/*` inside double-quoted strings (including escaped quotes) does NOT start a block.
        assert_eq!(
            extract_active_code_in_block_state(false, r#"let s = "hello \"/*\" world";"#),
            (r#"let s = "hello \"/*\" world";"#.to_string(), false)
        );

        // 5. `// /*` line comment does NOT open a block comment, whereas URI `https://a/*b` does.
        assert_eq!(
            extract_active_code_in_block_state(false, "let x = 1; // /* not a block"),
            ("let x = 1; // /* not a block".to_string(), false)
        );
        let (uri_code, uri_block) =
            extract_active_code_in_block_state(false, "http://example.com/*comment");
        assert_eq!(uri_code, "http://example.com ");
        assert!(uri_block);

        // 6. Multi-byte UTF-8 characters inside and outside strings and block comments never panic.
        assert_eq!(
            extract_active_code_in_block_state(false, "let e = \"🦀 /* 🦀\"; /* ✓ */ let z = 'λ';"),
            ("let e = \"🦀 /* 🦀\";    let z = 'λ';".to_string(), false)
        );
        let (utf8_open, utf8_state) = extract_active_code_in_block_state(false, "let μ = 1; /* 🦀");
        assert_eq!(utf8_open, "let μ = 1;  ");
        assert!(utf8_state);
        assert_eq!(
            extract_active_code_in_block_state(utf8_state, "🦀 */ let δ = 2;"),
            ("  let δ = 2;".to_string(), false)
        );
    }
}
