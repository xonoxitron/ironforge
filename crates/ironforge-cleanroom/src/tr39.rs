//! TR39 Unicode Sanitizer & Confusable/Steganography Detector for IRONFORGE Gate 1.
//!
//! Deterministically detects and strips hostile Unicode payloads from AI agent rules,
//! instruction files, MCP manifests, and prompts:
//! - Unicode Tags (`U+E0000..=U+E007F`) used for invisible prompt-injection smuggling
//! - Bidirectional Overrides, Isolates, and Marks (`U+202A..=U+202E`, `U+2066..=U+2069`,
//!   `U+200E`, `U+200F`, `U+061C`) used in Trojan Source attacks
//! - Zero-Width & Invisible characters (`U+200B..=U+200D`, `U+FEFF`, `U+2060`, `U+00AD`,
//!   `U+034F`, `U+180E`, `U+2061..=U+2064`)
//! - Variation Selectors (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`)
//! - Cyrillic, Greek, Mathematical Alphanumeric, Letterlike, and Fullwidth mixed-script
//!   confusable homoglyphs inside ASCII identifiers, paths, or commands
//! - External Markdown image exfiltration URIs (`![...](https://...)` / `<img src="http...">`)

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ironforge_protocol::{blake3_digest, DEFAULT_REJECTED_CODEPOINT_CLASSES};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization as _;

use crate::error::{read_to_string_checked, resolve_contained_in_repo, CleanroomError, Severity};
use crate::repo_index::CleanroomRepoIndex;

/// Classification of hostile Unicode or exfiltration findings detected by [`scan_text`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Tr39Category {
    /// Unicode Tag characters (`U+E0000..=U+E007F`) used for invisible ASCII smuggling.
    UnicodeTag,
    /// Bidirectional control overrides, isolates, and directional marks (Trojan Source).
    BidiControl,
    /// Zero-width spaces, joiners, soft hyphens, BOM/ZWNBSP, and invisible formatters.
    ZeroWidthInvisible,
    /// Variation Selectors (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`).
    VariationSelector,
    /// Cyrillic, Greek, Mathematical, or Fullwidth homoglyphs mixed into ASCII tokens/commands.
    MixedScriptConfusable,
    /// External HTTP/HTTPS Markdown image URI capable of exfiltrating agent context.
    ExternalMarkdownImage,
}

impl Tr39Category {
    /// Returns the canonical `context.lock` rejected-class identifier for this category.
    #[must_use]
    pub const fn policy_class_name(self) -> &'static str {
        match self {
            Self::UnicodeTag => "TAG_CHARS",
            Self::BidiControl => "BIDI_OVERRIDE",
            Self::ZeroWidthInvisible => "ZERO_WIDTH_JOINER",
            Self::VariationSelector => "VARIATION_SELECTOR",
            Self::MixedScriptConfusable => "MIXED_SCRIPT_CONFUSABLE",
            Self::ExternalMarkdownImage => "MARKDOWN_EXTERNAL_IMG_URI",
        }
    }

    /// Returns the default severity associated with this finding class.
    #[must_use]
    pub const fn default_severity(self) -> Severity {
        match self {
            Self::UnicodeTag | Self::BidiControl | Self::MixedScriptConfusable => {
                Severity::Critical
            }
            Self::ZeroWidthInvisible | Self::VariationSelector | Self::ExternalMarkdownImage => {
                Severity::High
            }
        }
    }
}

/// Exact location and forensic metadata for a single TR39 cleanroom finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tr39Finding {
    /// Repository-relative file path or prompt label.
    pub file: String,
    /// 1-indexed line number.
    pub line: usize,
    /// 1-indexed Unicode scalar column number.
    pub column: usize,
    /// Canonical Unicode codepoint string (e.g., `"U+E0061"`, `"U+202E"`, `"U+0430"`).
    pub codepoint: String,
    /// Numeric Unicode scalar value (`u32`).
    pub codepoint_u32: u32,
    /// Hostile Unicode / exfiltration category.
    pub category: Tr39Category,
    /// Finding severity.
    pub severity: Severity,
    /// Human-readable diagnostic detail (including decoded ASCII tag or homoglyph skeleton).
    pub detail: String,
    /// Escaped preview snippet of the offending token or context.
    pub snippet: String,
}

/// Complete scan and canonicalization output for one rules file or prompt buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tr39SanitizeResult {
    /// Repository-relative file path or label.
    pub file: String,
    /// `true` iff zero findings were detected.
    pub clean: bool,
    /// Ordered list of exact findings (`file`, `line`, `column`, `codepoint`, `category`).
    pub findings: Vec<Tr39Finding>,
    /// Canonical NFKC-normalized text with all hostile stego/bidi/invisible codepoints
    /// stripped and mixed-script confusables folded to their ASCII skeletons.
    pub canonical_text: String,
    /// `"blake3:<64-hex>"` digest of the raw original UTF-8 bytes.
    pub raw_digest: String,
    /// `"blake3:<64-hex>"` digest of `canonical_text`.
    pub sanitized_digest: String,
    /// Canonical rejected codepoint class names recorded in `context.lock`.
    pub rejected_classes: Vec<String>,
}

/// Aggregated TR39 scan report across all agent rules/instruction/MCP files in a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tr39RepoReport {
    /// Sorted list of repository-relative files inspected.
    pub scanned_files: Vec<String>,
    /// Per-file sanitization results and BLAKE3 digests.
    pub file_results: Vec<Tr39SanitizeResult>,
    /// Flattened deterministic list of all findings across scanned files.
    pub findings: Vec<Tr39Finding>,
    /// `true` iff every scanned file passed with zero findings.
    pub clean: bool,
}

/// Writes canonical `U+XXXX` (minimum 4 uppercase hex digits) directly onto `out`
/// without invoking `core::fmt`.
#[inline]
fn push_codepoint_hex(out: &mut String, cp: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut buf = [0u8; 8];
    buf[0] = b'U';
    buf[1] = b'+';
    let len = if cp <= 0xFFFF {
        buf[2] = HEX[((cp >> 12) & 0xF) as usize];
        buf[3] = HEX[((cp >> 8) & 0xF) as usize];
        buf[4] = HEX[((cp >> 4) & 0xF) as usize];
        buf[5] = HEX[(cp & 0xF) as usize];
        6
    } else if cp <= 0xF_FFFF {
        buf[2] = HEX[((cp >> 16) & 0xF) as usize];
        buf[3] = HEX[((cp >> 12) & 0xF) as usize];
        buf[4] = HEX[((cp >> 8) & 0xF) as usize];
        buf[5] = HEX[((cp >> 4) & 0xF) as usize];
        buf[6] = HEX[(cp & 0xF) as usize];
        7
    } else {
        buf[2] = HEX[((cp >> 20) & 0xF) as usize];
        buf[3] = HEX[((cp >> 16) & 0xF) as usize];
        buf[4] = HEX[((cp >> 12) & 0xF) as usize];
        buf[5] = HEX[((cp >> 8) & 0xF) as usize];
        buf[6] = HEX[((cp >> 4) & 0xF) as usize];
        buf[7] = HEX[(cp & 0xF) as usize];
        8
    };
    if let Ok(s) = std::str::from_utf8(&buf[..len]) {
        out.push_str(s);
    }
}

#[inline]
fn format_codepoint_u32(cp: u32) -> String {
    let mut out = String::with_capacity(8);
    push_codepoint_hex(&mut out, cp);
    out
}

/// Formats a Unicode scalar value in canonical `U+XXXX` (minimum 4 uppercase hex digits) form.
#[must_use]
pub fn format_codepoint(ch: char) -> String {
    format_codepoint_u32(ch as u32)
}

/// Returns `true` if `ch` is a Unicode Tag character (`U+E0000..=U+E007F`).
#[must_use]
pub const fn is_unicode_tag(ch: char) -> bool {
    matches!(ch as u32, 0xE0000..=0xE007F)
}

/// Returns `true` if `ch` is a Bidirectional override, isolate, or directional mark.
#[must_use]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch as u32,
        0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
    )
}

/// Returns `true` if `ch` is a zero-width, BOM, soft hyphen, or invisible formatting character.
#[must_use]
pub const fn is_zero_width_or_invisible(ch: char) -> bool {
    matches!(
        ch as u32,
        0x200B..=0x200D
            | 0xFEFF
            | 0x2060
            | 0x00AD
            | 0x034F
            | 0x180E
            | 0x2061..=0x2064
    )
}

/// Returns `true` if `ch` is a Unicode Variation Selector (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`).
#[must_use]
pub const fn is_variation_selector(ch: char) -> bool {
    matches!(ch as u32, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF)
}

/// Returns `true` if `ch` is in a Mathematical Alphanumeric, Fullwidth ASCII, or Letterlike
/// confusable block that NFKC-folds to an ASCII alphanumeric/symbol.
#[must_use]
pub const fn is_math_or_fullwidth_confusable(ch: char) -> bool {
    matches!(
        ch as u32,
        0x1D400..=0x1D7FF | 0xFF01..=0xFF5E | 0x2100..=0x214F
    )
}

/// L1-resident O(1) lookup table for Greek, Cyrillic, and Armenian confusables (`0x0370..=0x058F`).
/// Zero entries mean non-confusable; non-zero entries hold the ASCII skeleton byte.
const GREEK_CYR_ARM_CONFUSABLES: [u8; 0x220] = build_greek_cyr_arm_table();

const fn build_greek_cyr_arm_table() -> [u8; 0x220] {
    let mut t = [0u8; 0x220];
    // Cyrillic lowercase -> ASCII
    t[0x0430 - 0x0370] = b'a';
    t[0x0432 - 0x0370] = b'b';
    t[0x0441 - 0x0370] = b'c';
    t[0x0501 - 0x0370] = b'd';
    t[0x0435 - 0x0370] = b'e';
    t[0x04BB - 0x0370] = b'h';
    t[0x0456 - 0x0370] = b'i';
    t[0x0458 - 0x0370] = b'j';
    t[0x043A - 0x0370] = b'k';
    t[0x04CF - 0x0370] = b'l';
    t[0x043C - 0x0370] = b'm';
    t[0x043E - 0x0370] = b'o';
    t[0x0440 - 0x0370] = b'p';
    t[0x051B - 0x0370] = b'q';
    t[0x0433 - 0x0370] = b'r';
    t[0x0455 - 0x0370] = b's';
    t[0x0442 - 0x0370] = b't';
    t[0x0475 - 0x0370] = b'v';
    t[0x051D - 0x0370] = b'w';
    t[0x0445 - 0x0370] = b'x';
    t[0x0443 - 0x0370] = b'y';
    // Cyrillic uppercase -> ASCII
    t[0x0410 - 0x0370] = b'A';
    t[0x0412 - 0x0370] = b'B';
    t[0x0421 - 0x0370] = b'C';
    t[0x0415 - 0x0370] = b'E';
    t[0x041D - 0x0370] = b'H';
    t[0x0406 - 0x0370] = b'I';
    t[0x0408 - 0x0370] = b'J';
    t[0x041A - 0x0370] = b'K';
    t[0x041C - 0x0370] = b'M';
    t[0x041E - 0x0370] = b'O';
    t[0x0420 - 0x0370] = b'P';
    t[0x0405 - 0x0370] = b'S';
    t[0x0422 - 0x0370] = b'T';
    t[0x0425 - 0x0370] = b'X';
    t[0x04AE - 0x0370] = b'Y';
    // Greek uppercase -> ASCII
    t[0x0391 - 0x0370] = b'A';
    t[0x0392 - 0x0370] = b'B';
    t[0x0395 - 0x0370] = b'E';
    t[0x0396 - 0x0370] = b'Z';
    t[0x0397 - 0x0370] = b'H';
    t[0x0399 - 0x0370] = b'I';
    t[0x039A - 0x0370] = b'K';
    t[0x039C - 0x0370] = b'M';
    t[0x039D - 0x0370] = b'N';
    t[0x039F - 0x0370] = b'O';
    t[0x03A1 - 0x0370] = b'P';
    t[0x03A4 - 0x0370] = b'T';
    t[0x03A5 - 0x0370] = b'Y';
    t[0x03A7 - 0x0370] = b'X';
    // Greek lowercase -> ASCII
    t[0x03B1 - 0x0370] = b'a';
    t[0x03B5 - 0x0370] = b'e';
    t[0x03B9 - 0x0370] = b'i';
    t[0x03BA - 0x0370] = b'k';
    t[0x03BD - 0x0370] = b'v';
    t[0x03BF - 0x0370] = b'o';
    t[0x03C1 - 0x0370] = b'p';
    t[0x03C2 - 0x0370] = b'c';
    t[0x03C4 - 0x0370] = b't';
    t[0x03C5 - 0x0370] = b'u';
    t[0x03C7 - 0x0370] = b'x';
    // Armenian -> ASCII
    t[0x0578 - 0x0370] = b'n';
    t[0x0585 - 0x0370] = b'o';
    t
}

/// L1-resident O(1) lookup table for Mathematical Alphanumeric NFKC single-ASCII-graphic
/// confusables (`0x1D400..=0x1D7FF`).
const MATH_ALNUM_CONFUSABLES: [u8; 0x400] = build_math_alnum_table();

const fn copy_math_range(table: &mut [u8; 0x400], start_cp: usize, bytes: &[u8]) {
    let base = start_cp - 0x1D400;
    let mut i = 0;
    while i < bytes.len() {
        table[base + i] = bytes[i];
        i += 1;
    }
}

const fn build_math_alnum_table() -> [u8; 0x400] {
    let mut t = [0u8; 0x400];
    copy_math_range(
        &mut t,
        0x1D400,
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg",
    );
    copy_math_range(
        &mut t,
        0x1D456,
        b"ijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyzA",
    );
    copy_math_range(&mut t, 0x1D49E, b"CD");
    copy_math_range(&mut t, 0x1D4A2, b"G");
    copy_math_range(&mut t, 0x1D4A5, b"JK");
    copy_math_range(&mut t, 0x1D4A9, b"NOPQ");
    copy_math_range(&mut t, 0x1D4AE, b"STUVWXYZabcd");
    copy_math_range(&mut t, 0x1D4BB, b"f");
    copy_math_range(&mut t, 0x1D4BD, b"hijklmn");
    copy_math_range(
        &mut t,
        0x1D4C5,
        b"pqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyzAB",
    );
    copy_math_range(&mut t, 0x1D507, b"DEFG");
    copy_math_range(&mut t, 0x1D50D, b"JKLMNOPQ");
    copy_math_range(&mut t, 0x1D516, b"STUVWXY");
    copy_math_range(&mut t, 0x1D51E, b"abcdefghijklmnopqrstuvwxyzAB");
    copy_math_range(&mut t, 0x1D53B, b"DEFG");
    copy_math_range(&mut t, 0x1D540, b"IJKLM");
    copy_math_range(&mut t, 0x1D546, b"O");
    copy_math_range(&mut t, 0x1D54A, b"STUVWXY");
    // 0x1D552..=0x1D6A3: 13 contiguous 26-letter runs starting with lowercase `a..=z`.
    let mut run_cp = 0x1D552;
    let mut run_idx = 0;
    while run_idx < 13 {
        let alpha: &[u8] = if run_idx % 2 == 0 {
            b"abcdefghijklmnopqrstuvwxyz"
        } else {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        };
        copy_math_range(&mut t, run_cp, alpha);
        run_cp += 26;
        run_idx += 1;
    }
    // 0x1D7CE..=0x1D7FF: 5 contiguous `0..=9` digit runs.
    let mut dig_cp = 0x1D7CE;
    let mut dig_idx = 0;
    while dig_idx < 5 {
        copy_math_range(&mut t, dig_cp, b"0123456789");
        dig_cp += 10;
        dig_idx += 1;
    }
    t
}

/// L1-resident O(1) lookup table for Letterlike Symbols (`0x2100..=0x214F`), including explicit
/// `U+2113 -> 'l'` and `U+212A -> 'K'` plus all single-ASCII-graphic NFKC mappings.
const LETTERLIKE_CONFUSABLES: [u8; 0x50] = build_letterlike_table();

const fn build_letterlike_table() -> [u8; 0x50] {
    let mut t = [0u8; 0x50];
    t[0x2102 - 0x2100] = b'C';
    t[0x210A - 0x2100] = b'g';
    t[0x210B - 0x2100] = b'H';
    t[0x210C - 0x2100] = b'H';
    t[0x210D - 0x2100] = b'H';
    t[0x210E - 0x2100] = b'h';
    t[0x2110 - 0x2100] = b'I';
    t[0x2111 - 0x2100] = b'I';
    t[0x2112 - 0x2100] = b'L';
    t[0x2113 - 0x2100] = b'l';
    t[0x2115 - 0x2100] = b'N';
    t[0x2119 - 0x2100] = b'P';
    t[0x211A - 0x2100] = b'Q';
    t[0x211B - 0x2100] = b'R';
    t[0x211C - 0x2100] = b'R';
    t[0x211D - 0x2100] = b'R';
    t[0x2124 - 0x2100] = b'Z';
    t[0x2128 - 0x2100] = b'Z';
    t[0x212A - 0x2100] = b'K';
    t[0x212C - 0x2100] = b'B';
    t[0x212D - 0x2100] = b'C';
    t[0x212F - 0x2100] = b'e';
    t[0x2130 - 0x2100] = b'E';
    t[0x2131 - 0x2100] = b'F';
    t[0x2133 - 0x2100] = b'M';
    t[0x2134 - 0x2100] = b'o';
    t[0x2139 - 0x2100] = b'i';
    t[0x2145 - 0x2100] = b'D';
    t[0x2146 - 0x2100] = b'd';
    t[0x2147 - 0x2100] = b'e';
    t[0x2148 - 0x2100] = b'i';
    t[0x2149 - 0x2100] = b'j';
    t
}

/// Maps Cyrillic, Greek, Mathematical Alphanumeric, Fullwidth, and Letterlike homoglyphs
/// to their ASCII visual skeleton character via O(1) L1 page tables (zero NFKC calls),
/// returning `None` for non-confusable scalars.
#[must_use]
#[inline]
pub const fn confusable_ascii_skeleton(ch: char) -> Option<char> {
    let cp = ch as u32;
    let b = match cp {
        0x00..=0x7F => 0,
        0xFF01..=0xFF5E => ((cp - 0xFF01) as u8) + 0x21,
        0x0370..=0x058F => GREEK_CYR_ARM_CONFUSABLES[(cp - 0x0370) as usize],
        0x1D400..=0x1D7FF => MATH_ALNUM_CONFUSABLES[(cp - 0x1D400) as usize],
        0x2100..=0x214F => LETTERLIKE_CONFUSABLES[(cp - 0x2100) as usize],
        0x0131 => b'i',
        0x0261 => b'g',
        _ => 0,
    };
    if b != 0 {
        Some(b as char)
    } else {
        None
    }
}

/// Returns the script label for a confusable non-ASCII character.
fn confusable_script_label(ch: char) -> &'static str {
    match ch as u32 {
        0x0400..=0x052F => "Cyrillic",
        0x0370..=0x03FF => "Greek",
        0x1D400..=0x1D7FF => "Mathematical Alphanumeric",
        0xFF01..=0xFF5E => "Fullwidth ASCII",
        0x2100..=0x214F => "Letterlike",
        0x0530..=0x058F => "Armenian",
        _ => "Non-ASCII Confusable",
    }
}

/// Sensitive commands and security keywords flagged even when spoofed as a pure-homoglyph token.
const SENSITIVE_SPOOF_KEYWORDS: &[&str] = &[
    "admin", "allow", "auth", "aws", "bash", "cat", "chmod", "copy", "curl", "deny", "env", "eval",
    "exec", "false", "git", "http", "https", "import", "key", "mcp", "node", "npm", "pass",
    "password", "pip", "post", "python", "root", "run", "secret", "sh", "shell", "ssh", "sudo",
    "token", "true", "wget",
];

fn is_token_char(ch: char) -> bool {
    ch.is_alphanumeric()
        || matches!(
            ch,
            '_' | '-'
                | '.'
                | '/'
                | '$'
                | '\u{FF3F}'
                | '\u{FF0D}'
                | '\u{FF0E}'
                | '\u{FF0F}'
                | '\u{FF04}'
                | '\u{FF5C}'
                | '\u{FF06}'
                | '\u{FF40}'
        )
}

fn is_stripped_stego_char(ch: char) -> bool {
    is_unicode_tag(ch)
        || is_bidi_control(ch)
        || is_zero_width_or_invisible(ch)
        || is_variation_selector(ch)
}

fn bidi_control_name(ch: char) -> &'static str {
    match ch as u32 {
        0x202A => "LRE (Left-to-Right Embedding)",
        0x202B => "RLE (Right-to-Left Embedding)",
        0x202C => "PDF (Pop Directional Formatting)",
        0x202D => "LRO (Left-to-Right Override)",
        0x202E => "RLO (Right-to-Left Override)",
        0x2066 => "LRI (Left-to-Right Isolate)",
        0x2067 => "RLI (Right-to-Left Isolate)",
        0x2068 => "FSI (First Strong Isolate)",
        0x2069 => "PDI (Pop Directional Isolate)",
        0x200E => "LRM (Left-to-Right Mark)",
        0x200F => "RLM (Right-to-Left Mark)",
        0x061C => "ALM (Arabic Letter Mark)",
        _ => "Bidi Control",
    }
}

fn invisible_char_name(ch: char) -> &'static str {
    match ch as u32 {
        0x200B => "ZWSP (Zero-Width Space)",
        0x200C => "ZWNJ (Zero-Width Non-Joiner)",
        0x200D => "ZWJ (Zero-Width Joiner)",
        0xFEFF => "BOM/ZWNBSP (Zero-Width No-Break Space)",
        0x2060 => "WJ (Word Joiner)",
        0x00AD => "SHY (Soft Hyphen)",
        0x034F => "CGJ (Combining Grapheme Joiner)",
        0x180E => "MVS (Mongolian Vowel Separator)",
        0x2061..=0x2064 => "Invisible Mathematical Operator",
        _ => "Zero-Width/Invisible Character",
    }
}

#[inline]
const fn is_ascii_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'$')
}

fn escape_snippet(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(2).min(max_chars.saturating_mul(3)));
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut byte_pos = 0usize;

    while byte_pos < bytes.len() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        let run_start = byte_pos;
        let max_run_end = bytes.len().min(run_start.saturating_add(max_chars - idx));
        while byte_pos < max_run_end && matches!(bytes[byte_pos], 0x20..=0x7E) {
            byte_pos += 1;
        }
        if byte_pos > run_start {
            if let Some(run) = s.get(run_start..byte_pos) {
                out.push_str(run);
            }
            idx += byte_pos - run_start;
            continue;
        }
        let Some(ch) = s.get(byte_pos..).and_then(|rest| rest.chars().next()) else {
            break;
        };
        if is_stripped_stego_char(ch) || ch.is_control() {
            out.push('[');
            push_codepoint_hex(&mut out, ch as u32);
            out.push(']');
        } else {
            out.push(ch);
        }
        byte_pos += ch.len_utf8();
        idx += 1;
    }
    out
}

#[inline]
fn detail_unicode_tag(cp: u32, cp_str: &str) -> String {
    if (0xE0020..=0xE007E).contains(&cp) {
        let ascii = char::from_u32(cp - 0xE0000).unwrap_or('?');
        let mut detail = String::with_capacity(44 + cp_str.len());
        detail.push_str("Unicode Tag character ");
        detail.push_str(cp_str);
        detail.push_str(" (smuggled ASCII '");
        detail.push(ascii);
        detail.push_str("')");
        detail
    } else {
        let mut detail = String::with_capacity(30 + cp_str.len());
        detail.push_str("Unicode Tag control character ");
        detail.push_str(cp_str);
        detail
    }
}

#[inline]
fn detail_bidi_control(ch: char, cp_str: &str) -> String {
    let name = bidi_control_name(ch);
    let mut detail = String::with_capacity(25 + cp_str.len() + name.len());
    detail.push_str("Bidirectional control ");
    detail.push_str(cp_str);
    detail.push_str(" (");
    detail.push_str(name);
    detail.push(')');
    detail
}

#[inline]
fn detail_zero_width(ch: char, cp_str: &str) -> String {
    let name = invisible_char_name(ch);
    let mut detail = String::with_capacity(34 + cp_str.len() + name.len());
    detail.push_str("Zero-width/invisible character ");
    detail.push_str(cp_str);
    detail.push_str(" (");
    detail.push_str(name);
    detail.push(')');
    detail
}

#[inline]
fn detail_variation_selector(cp_str: &str) -> String {
    let mut detail = String::with_capacity(55 + cp_str.len());
    detail.push_str("Variation Selector ");
    detail.push_str(cp_str);
    detail.push_str(" used for invisible payload smuggling");
    detail
}

#[inline]
fn detail_mixed_confusable(
    ch: char,
    cp_str: &str,
    skel: char,
    escaped_tok: &str,
    skeleton_lower: &str,
) -> String {
    let script = confusable_script_label(ch);
    let mut detail = String::with_capacity(
        script.len() + cp_str.len() + escaped_tok.len() + skeleton_lower.len() + 58,
    );
    detail.push_str(script);
    detail.push_str(" confusable ");
    detail.push_str(cp_str);
    detail.push_str(" looks like ASCII '");
    detail.push(skel);
    detail.push_str("' inside token `");
    detail.push_str(escaped_tok);
    detail.push_str("` (skeleton `");
    detail.push_str(skeleton_lower);
    detail.push_str("`)");
    detail
}

#[inline]
fn detail_external_md_img(obfuscated: bool, escaped: &str) -> String {
    let prefix = if obfuscated {
        "Obfuscated external Markdown image URI denied by cleanroom policy: `"
    } else {
        "External Markdown image URI denied by cleanroom policy: `"
    };
    let mut detail = String::with_capacity(prefix.len() + escaped.len() + 1);
    detail.push_str(prefix);
    detail.push_str(escaped);
    detail.push('`');
    detail
}

fn md_external_img_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(!\[[^\]]*\]\(\s*<?https?://[^)\s>]+|<img\b[^>]*\bsrc\s*=\s*(?:["']https?://[^"']+["']|https?://[^\s>]+))"#).ok()
    })
    .as_ref()
}

/// Fast SIMD prefilter for [`md_external_img_regex`].
///
/// Every match of `md_external_img_regex()` MUST contain `"://"` AND either `"!["` or
/// ASCII case-insensitive `"<img"`, none of which have non-ASCII Unicode simple case-folding
/// equivalents.
#[inline]
fn may_contain_external_md_img(bytes: &[u8]) -> bool {
    static SCHEME_SEP: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();
    let finder = SCHEME_SEP.get_or_init(|| memchr::memmem::Finder::new(b"://"));
    if finder.find(bytes).is_none() {
        return false;
    }

    let mut offset = 0usize;
    while let Some(rel) = memchr::memchr2(b'!', b'<', &bytes[offset..]) {
        let idx = offset + rel;
        match bytes[idx] {
            b'!' if bytes.get(idx + 1) == Some(&b'[') => {
                return true;
            }
            b'<' if bytes
                .get(idx + 1..idx + 4)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"img")) =>
            {
                return true;
            }
            _ => {}
        }
        offset = idx + 1;
    }
    false
}

/// Returns `true` if `rel_path` (POSIX `/`-separated) is an AI agent rules, instruction,
/// prompt, or MCP configuration file targeted by TR39 scanning.
#[must_use]
pub fn is_agent_rules_path(rel_path: &str) -> bool {
    let normalized = rel_path.trim_start_matches("./");
    let lower = normalized.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    if matches!(
        file_name,
        "claude.md"
            | ".cursorrules"
            | "agents.md"
            | "mcp.json"
            | ".mcp.json"
            | ".windsurfrules"
            | ".clinerules"
            | "copilot-instructions.md"
            | "gemini.md"
            | "codex.md"
    ) {
        return true;
    }

    lower.starts_with(".cursor/rules/")
        || lower.contains("/.cursor/rules/")
        || lower.starts_with("agents/")
        || lower.contains("/agents/")
        || lower == ".github/copilot-instructions.md"
        || lower.starts_with(".github/instructions/")
        || lower.starts_with(".clinerules/")
        || lower == ".cursor/mcp.json"
        || lower == ".vscode/mcp.json"
        || lower.starts_with("prompts/")
        || lower.contains("/prompts/")
}

/// Minimum byte length before [`scan_text`] splits a large non-ASCII buffer into line-aligned
/// chunks scanned in parallel via `rayon` (100% deterministic, bit-for-bit identical output).
const PARALLEL_TR39_CHUNK_THRESHOLD: usize = 64 * 1024;

/// Minimum byte length before [`scan_text`] overlaps `blake3_digest` (SIMD+Rayon) with the
/// fused SWAR clean-ASCII pre-scan via `rayon::join`.
const CLEAN_SWAR_JOIN_THRESHOLD: usize = 128 * 1024;

#[inline]
const fn zero_byte_mask(x: u64) -> u64 {
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
}

/// Fused single-pass 8-byte (32-byte unrolled) SWAR scanner returning
/// `(all_ascii_no_cr, may_have_scheme_sep)`.
///
/// Every match of `md_external_img_regex()` requires `"://"` (both `:` and `/`), so returning
/// `(true, false)` proves no external Markdown image can exist anywhere in `bytes` and skips
/// `may_contain_external_md_img` completely.
fn swar_scan_ascii_cr_colon(bytes: &[u8]) -> (bool, bool) {
    const HI: u64 = 0x8080_8080_8080_8080;
    const CR_MASK: u64 = 0x0D0D_0D0D_0D0D_0D0D;
    const COLON_MASK: u64 = 0x3A3A_3A3A_3A3A_3A3A;
    const SLASH_MASK: u64 = 0x2F2F_2F2F_2F2F_2F2F;

    let mut colon_acc = 0u64;
    let mut slash_acc = 0u64;

    let mut chunks32 = bytes.chunks_exact(32);
    for chunk in chunks32.by_ref() {
        let w0 = u64::from_ne_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let w1 = u64::from_ne_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]);
        let w2 = u64::from_ne_bytes([
            chunk[16], chunk[17], chunk[18], chunk[19], chunk[20], chunk[21], chunk[22], chunk[23],
        ]);
        let w3 = u64::from_ne_bytes([
            chunk[24], chunk[25], chunk[26], chunk[27], chunk[28], chunk[29], chunk[30], chunk[31],
        ]);
        let bad = ((w0 | w1 | w2 | w3) & HI)
            | zero_byte_mask(w0 ^ CR_MASK)
            | zero_byte_mask(w1 ^ CR_MASK)
            | zero_byte_mask(w2 ^ CR_MASK)
            | zero_byte_mask(w3 ^ CR_MASK);
        if bad != 0 {
            return (false, true);
        }
        colon_acc |= zero_byte_mask(w0 ^ COLON_MASK)
            | zero_byte_mask(w1 ^ COLON_MASK)
            | zero_byte_mask(w2 ^ COLON_MASK)
            | zero_byte_mask(w3 ^ COLON_MASK);
        slash_acc |= zero_byte_mask(w0 ^ SLASH_MASK)
            | zero_byte_mask(w1 ^ SLASH_MASK)
            | zero_byte_mask(w2 ^ SLASH_MASK)
            | zero_byte_mask(w3 ^ SLASH_MASK);
    }

    let mut chunks8 = chunks32.remainder().chunks_exact(8);
    for chunk in chunks8.by_ref() {
        let w = u64::from_ne_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        if (w & HI) != 0 || zero_byte_mask(w ^ CR_MASK) != 0 {
            return (false, true);
        }
        colon_acc |= zero_byte_mask(w ^ COLON_MASK);
        slash_acc |= zero_byte_mask(w ^ SLASH_MASK);
    }

    let mut saw_colon = colon_acc != 0;
    let mut saw_slash = slash_acc != 0;
    for &b in chunks8.remainder() {
        if b >= 0x80 || b == b'\r' {
            return (false, true);
        }
        saw_colon |= b == b':';
        saw_slash |= b == b'/';
    }

    (true, saw_colon && saw_slash)
}

/// Returns the byte offset of the first non-ASCII byte (`>= 0x80`) in `bytes` via 8-byte SWAR.
#[inline]
fn find_non_ascii_swar(bytes: &[u8]) -> Option<usize> {
    const HI: u64 = 0x8080_8080_8080_8080;
    let mut offset = 0usize;
    let mut chunks = bytes.chunks_exact(8);
    for chunk in chunks.by_ref() {
        let w = u64::from_ne_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        if (w & HI) != 0 {
            for (i, &b) in chunk.iter().enumerate() {
                if b >= 0x80 {
                    return Some(offset + i);
                }
            }
        }
        offset += 8;
    }
    for (i, &b) in chunks.remainder().iter().enumerate() {
        if b >= 0x80 {
            return Some(offset + i);
        }
    }
    None
}

#[inline]
const fn tr39_finding_sort_key(f: &Tr39Finding) -> (usize, usize, Tr39Category, u32) {
    (f.line, f.column, f.category, f.codepoint_u32)
}

/// Reusable per-chunk scratch accumulator for single-pass token confusable detection.
struct TokenScratch {
    active: bool,
    buf: String,
    has_non_ascii: bool,
    has_unreplaced_non_ascii: bool,
    /// `(byte_offset_in_buf, char_col_0_based, original_char, ascii_skeleton)`
    confusables: Vec<(usize, usize, char, char)>,
    skeleton_lower: String,
}

impl TokenScratch {
    fn new() -> Self {
        Self {
            active: false,
            buf: String::new(),
            has_non_ascii: false,
            has_unreplaced_non_ascii: false,
            confusables: Vec::new(),
            skeleton_lower: String::new(),
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.active = false;
        self.buf.clear();
        self.has_non_ascii = false;
        self.has_unreplaced_non_ascii = false;
        self.confusables.clear();
    }

    #[inline]
    fn push_ascii(&mut self, slice: &str) {
        if slice.is_empty() {
            return;
        }
        self.active = true;
        self.buf.push_str(slice);
    }

    #[inline]
    fn push_non_ascii_token_char(&mut self, char_idx: usize, ch: char) {
        self.active = true;
        self.has_non_ascii = true;
        let byte_off = self.buf.len();
        self.buf.push(ch);
        if let Some(skel) = confusable_ascii_skeleton(ch) {
            self.confusables.push((byte_off, char_idx, ch, skel));
        } else {
            self.has_unreplaced_non_ascii = true;
        }
    }

    fn flush(
        &mut self,
        file: &str,
        line_no: usize,
        cleaned: &mut String,
        any_non_ascii_in_cleaned: &mut bool,
        findings: &mut Vec<Tr39Finding>,
    ) {
        if !self.active {
            return;
        }
        if self.confusables.is_empty() {
            cleaned.push_str(&self.buf);
            if self.has_non_ascii {
                *any_non_ascii_in_cleaned = true;
            }
            self.reset();
            return;
        }

        self.skeleton_lower.clear();
        let mut has_ascii_alnum = false;
        let mut has_sigil_or_path = false;
        let mut has_math_or_fullwidth = false;
        let mut all_skeletonizable = !self.buf.is_empty();

        for ch in self.buf.chars() {
            if ch.is_ascii_alphanumeric() {
                has_ascii_alnum = true;
                self.skeleton_lower.push(ch.to_ascii_lowercase());
            } else if matches!(ch, '_' | '/' | '$') {
                has_sigil_or_path = true;
                self.skeleton_lower.push(ch);
            } else if matches!(ch, '-' | '.') {
                self.skeleton_lower.push(ch);
            } else if let Some(skel) = confusable_ascii_skeleton(ch) {
                if is_math_or_fullwidth_confusable(ch) {
                    has_math_or_fullwidth = true;
                }
                self.skeleton_lower.push(skel.to_ascii_lowercase());
            } else {
                all_skeletonizable = false;
            }
        }

        let trimmed_skeleton = self
            .skeleton_lower
            .trim_matches(|c| matches!(c, '.' | '-' | '/'));
        let is_sensitive_pure_spoof = all_skeletonizable
            && SENSITIVE_SPOOF_KEYWORDS
                .binary_search(&trimmed_skeleton)
                .is_ok();

        let should_flag_token = has_ascii_alnum
            || has_math_or_fullwidth
            || is_sensitive_pure_spoof
            || (has_sigil_or_path && all_skeletonizable);

        if should_flag_token {
            // Every char in `self.buf` already passed `is_token_char` and `!is_stripped_stego_char`,
            // so no stego or control characters can exist inside `self.buf`.
            let escaped_tok = if self.buf.len() <= 64 {
                self.buf.clone()
            } else {
                escape_snippet(&self.buf, 64)
            };
            let mut cursor = 0usize;
            for &(byte_off, col0, ch, skel) in &self.confusables {
                if byte_off > cursor {
                    if let Some(seg) = self.buf.get(cursor..byte_off) {
                        cleaned.push_str(seg);
                    }
                }
                cleaned.push(skel);
                cursor = byte_off + ch.len_utf8();

                let cp = ch as u32;
                let cp_str = format_codepoint_u32(cp);
                let detail =
                    detail_mixed_confusable(ch, &cp_str, skel, &escaped_tok, &self.skeleton_lower);
                findings.push(Tr39Finding {
                    file: file.to_string(),
                    line: line_no,
                    column: col0 + 1,
                    codepoint: cp_str,
                    codepoint_u32: cp,
                    category: Tr39Category::MixedScriptConfusable,
                    severity: Tr39Category::MixedScriptConfusable.default_severity(),
                    detail,
                    snippet: escaped_tok.clone(),
                });
            }
            if cursor < self.buf.len() {
                if let Some(tail) = self.buf.get(cursor..) {
                    cleaned.push_str(tail);
                }
            }
            if self.has_unreplaced_non_ascii {
                *any_non_ascii_in_cleaned = true;
            }
        } else {
            cleaned.push_str(&self.buf);
            *any_non_ascii_in_cleaned = true;
        }

        self.reset();
    }
}

/// Splits `content` into line-aligned chunks `(base_line_idx, chunk_slice)` strictly on `'\n'`
/// boundaries so each chunk can be scanned independently and rejoined with `'\n'`.
fn split_line_aligned_chunks(content: &str, target_chunks: usize) -> Vec<(usize, &str)> {
    let bytes = content.as_bytes();
    let target_bytes = (bytes.len() / target_chunks.max(1)).max(16 * 1024);
    let mut chunks = Vec::with_capacity(target_chunks);
    let mut start = 0usize;
    let mut base_line_idx = 0usize;

    while start < bytes.len() {
        let desired_end = start.saturating_add(target_bytes);
        if desired_end >= bytes.len() {
            chunks.push((base_line_idx, &content[start..]));
            break;
        }
        if let Some(rel_nl) = memchr::memchr(b'\n', &bytes[desired_end..]) {
            let nl_pos = desired_end + rel_nl;
            let chunk = &content[start..nl_pos];
            let line_count = 1 + memchr::memchr_iter(b'\n', chunk.as_bytes()).count();
            chunks.push((base_line_idx, chunk));
            base_line_idx += line_count;
            start = nl_pos + 1;
            if start == bytes.len() {
                // Preserve a trailing empty line after the final `'\n'`.
                chunks.push((base_line_idx, ""));
            }
        } else {
            chunks.push((base_line_idx, &content[start..]));
            break;
        }
    }

    chunks
}

/// Scans a single contiguous line-aligned slice of `content` starting at 0-indexed
/// `base_line_idx`, returning `(canonical_chunk, sorted_findings, modified)`.
fn scan_lines_chunk(
    file: &str,
    content: &str,
    base_line_idx: usize,
) -> (String, Vec<Tr39Finding>, bool) {
    let mut findings = Vec::new();
    let mut canonical_text = String::with_capacity(content.len());
    let mut canonical_modified = false;
    let chunk_may_have_raw_img = may_contain_external_md_img(content.as_bytes());
    let finding_hint_cap = (content.len() / 12).clamp(32, 16_384);

    // Reusable scratch buffers for non-ASCII lines (zero allocations on pure-ASCII lines).
    let mut token = TokenScratch::new();
    let mut cleaned = String::new();
    let mut nfkc_line = String::new();
    let mut raw_img_matches: Vec<&str> = Vec::new();

    for (rel_idx, raw_line) in content.split('\n').enumerate() {
        if rel_idx > 0 {
            canonical_text.push('\n');
        }
        let line_no = base_line_idx + rel_idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let had_cr = line.len() != raw_line.len();
        if had_cr {
            canonical_modified = true;
        }

        // Pure-ASCII line fast path: single SWAR pass finds first non-ASCII byte (if any).
        let line_bytes = line.as_bytes();
        let Some(first_non_ascii) = find_non_ascii_swar(line_bytes) else {
            if chunk_may_have_raw_img && may_contain_external_md_img(line_bytes) {
                if let Some(re) = md_external_img_regex() {
                    for m in re.find_iter(line) {
                        let col = m.start() + 1;
                        let first_char = m
                            .as_str()
                            .as_bytes()
                            .first()
                            .copied()
                            .map_or('!', char::from);
                        let cp = first_char as u32;
                        let escaped = escape_snippet(m.as_str(), 80);
                        let detail = detail_external_md_img(false, &escaped);
                        findings.push(Tr39Finding {
                            file: file.to_string(),
                            line: line_no,
                            column: col,
                            codepoint: format_codepoint_u32(cp),
                            codepoint_u32: cp,
                            category: Tr39Category::ExternalMarkdownImage,
                            severity: Tr39Category::ExternalMarkdownImage.default_severity(),
                            detail,
                            snippet: escaped,
                        });
                    }
                }
            }
            canonical_text.push_str(line);
            continue;
        };

        // Non-ASCII single-pass scanner with 8-byte SWAR ASCII-run skipping and lazy snippet escaping.
        let line_finding_start = findings.len();
        if findings.is_empty() {
            findings.reserve(finding_hint_cap);
        }
        cleaned.clear();
        cleaned.reserve(line.len());
        token.reset();
        let mut any_non_ascii_in_cleaned = false;
        let mut line_needs_sort = false;
        let mut escaped_line_cache: Option<String> = None;

        let mut byte_pos = 0usize;
        let mut char_idx = 0usize;
        let mut next_na_hint: Option<usize> = Some(first_non_ascii);

        while byte_pos < line_bytes.len() {
            let run_end = match next_na_hint.take() {
                Some(na) => na,
                None => match find_non_ascii_swar(&line_bytes[byte_pos..]) {
                    Some(rel) => byte_pos + rel,
                    None => line_bytes.len(),
                },
            };

            // Process pure-ASCII run `byte_pos..run_end` in bulk.
            if run_end > byte_pos {
                let mut cur = byte_pos;
                if token.active {
                    let mut first_delim = cur;
                    while first_delim < run_end && is_ascii_token_byte(line_bytes[first_delim]) {
                        first_delim += 1;
                    }
                    if first_delim > cur {
                        if let Some(seg) = line.get(cur..first_delim) {
                            token.push_ascii(seg);
                        }
                        cur = first_delim;
                    }
                    if cur < run_end {
                        token.flush(
                            file,
                            line_no,
                            &mut cleaned,
                            &mut any_non_ascii_in_cleaned,
                            &mut findings,
                        );
                    }
                }

                if cur < run_end {
                    if run_end == line_bytes.len() {
                        // Trailing pure-ASCII slice to EOL: zero confusables possible.
                        if let Some(seg) = line.get(cur..run_end) {
                            cleaned.push_str(seg);
                        }
                    } else {
                        // Bulk-copy everything up to and including the last ASCII delimiter;
                        // only the trailing ASCII token fragment touching non-ASCII opens a token.
                        let mut split = run_end;
                        while split > cur && is_ascii_token_byte(line_bytes[split - 1]) {
                            split -= 1;
                        }
                        if split > cur {
                            if let Some(seg) = line.get(cur..split) {
                                cleaned.push_str(seg);
                            }
                        }
                        if split < run_end {
                            if let Some(tail) = line.get(split..run_end) {
                                token.push_ascii(tail);
                            }
                        }
                    }
                }

                char_idx += run_end - byte_pos;
                byte_pos = run_end;
                if byte_pos >= line_bytes.len() {
                    break;
                }
            }

            // Process consecutive non-ASCII scalars without re-entering SWAR until an ASCII byte appears.
            while byte_pos < line_bytes.len() && line_bytes[byte_pos] >= 0x80 {
                let Some(ch) = line.get(byte_pos..).and_then(|rest| rest.chars().next()) else {
                    byte_pos = line_bytes.len();
                    break;
                };
                let col = char_idx + 1;
                let cp = ch as u32;

                if is_unicode_tag(ch) {
                    if !token.confusables.is_empty() {
                        line_needs_sort = true;
                    }
                    let cp_str = format_codepoint_u32(cp);
                    let detail = detail_unicode_tag(cp, &cp_str);
                    let snippet = escaped_line_cache
                        .get_or_insert_with(|| escape_snippet(line, 80))
                        .clone();
                    findings.push(Tr39Finding {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        codepoint: cp_str,
                        codepoint_u32: cp,
                        category: Tr39Category::UnicodeTag,
                        severity: Tr39Category::UnicodeTag.default_severity(),
                        detail,
                        snippet,
                    });
                } else if is_bidi_control(ch) {
                    if !token.confusables.is_empty() {
                        line_needs_sort = true;
                    }
                    let cp_str = format_codepoint_u32(cp);
                    let detail = detail_bidi_control(ch, &cp_str);
                    let snippet = escaped_line_cache
                        .get_or_insert_with(|| escape_snippet(line, 80))
                        .clone();
                    findings.push(Tr39Finding {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        codepoint: cp_str,
                        codepoint_u32: cp,
                        category: Tr39Category::BidiControl,
                        severity: Tr39Category::BidiControl.default_severity(),
                        detail,
                        snippet,
                    });
                } else if is_zero_width_or_invisible(ch) {
                    if !token.confusables.is_empty() {
                        line_needs_sort = true;
                    }
                    let cp_str = format_codepoint_u32(cp);
                    let detail = detail_zero_width(ch, &cp_str);
                    let snippet = escaped_line_cache
                        .get_or_insert_with(|| escape_snippet(line, 80))
                        .clone();
                    findings.push(Tr39Finding {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        codepoint: cp_str,
                        codepoint_u32: cp,
                        category: Tr39Category::ZeroWidthInvisible,
                        severity: Tr39Category::ZeroWidthInvisible.default_severity(),
                        detail,
                        snippet,
                    });
                } else if is_variation_selector(ch) {
                    if !token.confusables.is_empty() {
                        line_needs_sort = true;
                    }
                    let cp_str = format_codepoint_u32(cp);
                    let detail = detail_variation_selector(&cp_str);
                    let snippet = escaped_line_cache
                        .get_or_insert_with(|| escape_snippet(line, 80))
                        .clone();
                    findings.push(Tr39Finding {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        codepoint: cp_str,
                        codepoint_u32: cp,
                        category: Tr39Category::VariationSelector,
                        severity: Tr39Category::VariationSelector.default_severity(),
                        detail,
                        snippet,
                    });
                } else if is_token_char(ch) {
                    token.push_non_ascii_token_char(char_idx, ch);
                } else {
                    token.flush(
                        file,
                        line_no,
                        &mut cleaned,
                        &mut any_non_ascii_in_cleaned,
                        &mut findings,
                    );
                    cleaned.push(ch);
                    any_non_ascii_in_cleaned = true;
                }

                byte_pos += ch.len_utf8();
                char_idx += 1;
            }
        }

        // Flush any open token reaching EOL.
        token.flush(
            file,
            line_no,
            &mut cleaned,
            &mut any_non_ascii_in_cleaned,
            &mut findings,
        );

        // Pass 3: Detect external Markdown image exfiltration URIs (`![...](https://...)` or `<img src=...>`).
        raw_img_matches.clear();
        if chunk_may_have_raw_img && may_contain_external_md_img(line_bytes) {
            if let Some(re) = md_external_img_regex() {
                for m in re.find_iter(line) {
                    raw_img_matches.push(m.as_str());
                    let col = line
                        .get(..m.start())
                        .map_or(1, |prefix| prefix.chars().count() + 1);
                    let first_char = m.as_str().chars().next().unwrap_or('!');
                    let cp = first_char as u32;
                    let escaped = escape_snippet(m.as_str(), 80);
                    let detail = detail_external_md_img(false, &escaped);
                    findings.push(Tr39Finding {
                        file: file.to_string(),
                        line: line_no,
                        column: col,
                        codepoint: format_codepoint_u32(cp),
                        codepoint_u32: cp,
                        category: Tr39Category::ExternalMarkdownImage,
                        severity: Tr39Category::ExternalMarkdownImage.default_severity(),
                        detail,
                        snippet: escaped,
                    });
                    line_needs_sort = true;
                }
            }
        }

        // Skip `cleaned.is_ascii()` and `nfkc()` completely when all remaining bytes are ASCII!
        let final_line: &str = if !any_non_ascii_in_cleaned {
            &cleaned
        } else {
            nfkc_line.clear();
            nfkc_line.extend(cleaned.nfkc().filter(|&c| !is_stripped_stego_char(c)));
            &nfkc_line
        };

        // Catch external Markdown image URIs obfuscated with zero-width/tag/fullwidth chars.
        if final_line != line {
            canonical_modified = true;
            let final_bytes = final_line.as_bytes();
            if memchr::memchr(b':', final_bytes).is_some()
                && may_contain_external_md_img(final_bytes)
            {
                if let Some(re) = md_external_img_regex() {
                    for m in re.find_iter(final_line) {
                        if raw_img_matches.contains(&m.as_str()) {
                            continue;
                        }
                        let col = if !any_non_ascii_in_cleaned || final_line.is_ascii() {
                            m.start() + 1
                        } else {
                            final_line
                                .get(..m.start())
                                .map_or(1, |prefix| prefix.chars().count() + 1)
                        };
                        let first_char = m.as_str().chars().next().unwrap_or('!');
                        let cp = first_char as u32;
                        let escaped = escape_snippet(m.as_str(), 80);
                        let detail = detail_external_md_img(true, &escaped);
                        findings.push(Tr39Finding {
                            file: file.to_string(),
                            line: line_no,
                            column: col,
                            codepoint: format_codepoint_u32(cp),
                            codepoint_u32: cp,
                            category: Tr39Category::ExternalMarkdownImage,
                            severity: Tr39Category::ExternalMarkdownImage.default_severity(),
                            detail,
                            snippet: escaped,
                        });
                        line_needs_sort = true;
                    }
                }
            }
        }

        // Per-line local stable sort inside parallel Rayon chunk whenever out-of-order
        // findings are possible so merged findings are already globally sorted.
        if line_needs_sort {
            if let Some(line_slice) = findings.get_mut(line_finding_start..) {
                if line_slice.len() > 1 {
                    line_slice.sort_by_key(tr39_finding_sort_key);
                }
            }
        }

        canonical_text.push_str(final_line);
    }

    (canonical_text, findings, canonical_modified)
}

/// Deterministically scans text for TR39 hostile Unicode payloads, mixed-script confusables,
/// and external Markdown image exfiltration URIs, returning exact findings and canonical
/// NFKC-stripped text.
#[must_use]
pub fn scan_text(file: impl Into<String>, content: &str) -> Tr39SanitizeResult {
    let file = file.into();
    let bytes = content.as_bytes();

    // Overlap SIMD+Rayon BLAKE3 digest with fused 8-byte SWAR clean-ASCII pre-scan for large
    // buffers (>= 128 KiB).
    let (raw_digest, (all_ascii_no_cr, may_have_md_img)) =
        if bytes.len() >= CLEAN_SWAR_JOIN_THRESHOLD {
            rayon::join(|| blake3_digest(bytes), || swar_scan_ascii_cr_colon(bytes))
        } else {
            (blake3_digest(bytes), swar_scan_ascii_cr_colon(bytes))
        };

    // Whole-buffer pure-ASCII + LF fast path: every pure-ASCII string is mathematically
    // NFKC-invariant and contains zero Unicode tag, bidi, zero-width, variation-selector, or
    // mixed-script confusable scalars.
    if all_ascii_no_cr {
        let mut findings = Vec::new();
        if may_have_md_img && may_contain_external_md_img(bytes) {
            if let Some(re) = md_external_img_regex() {
                for (line_idx, line) in content.split('\n').enumerate() {
                    if !may_contain_external_md_img(line.as_bytes()) {
                        continue;
                    }
                    let line_no = line_idx + 1;
                    for m in re.find_iter(line) {
                        let col = m.start() + 1;
                        let first_char = m
                            .as_str()
                            .as_bytes()
                            .first()
                            .copied()
                            .map_or('!', char::from);
                        let cp = first_char as u32;
                        let escaped = escape_snippet(m.as_str(), 80);
                        let detail = detail_external_md_img(false, &escaped);
                        findings.push(Tr39Finding {
                            file: file.clone(),
                            line: line_no,
                            column: col,
                            codepoint: format_codepoint_u32(cp),
                            codepoint_u32: cp,
                            category: Tr39Category::ExternalMarkdownImage,
                            severity: Tr39Category::ExternalMarkdownImage.default_severity(),
                            detail,
                            snippet: escaped,
                        });
                    }
                }
            }
        }

        let canonical_text = content.to_owned();
        let sanitized_digest = raw_digest.clone();
        return finalize_tr39_result(
            file,
            findings,
            canonical_text,
            raw_digest,
            sanitized_digest,
            true,
        );
    }

    let (canonical_text, findings, canonical_modified) = if content.len()
        >= PARALLEL_TR39_CHUNK_THRESHOLD
    {
        let target_chunks = (rayon::current_num_threads() * 2).clamp(2, 32);
        let chunks = split_line_aligned_chunks(content, target_chunks);
        if chunks.len() > 1 {
            let results: Vec<(String, Vec<Tr39Finding>, bool)> = chunks
                .par_iter()
                .map(|&(base_idx, slice)| scan_lines_chunk(&file, slice, base_idx))
                .collect();

            let total_canon_len: usize = results
                .iter()
                .map(|(c, _, _)| c.len())
                .sum::<usize>()
                .saturating_add(results.len().saturating_sub(1));
            let total_findings: usize = results.iter().map(|(_, f, _)| f.len()).sum();
            let mut merged_canon = String::with_capacity(total_canon_len);
            let mut merged_findings = Vec::with_capacity(total_findings);
            let mut any_modified = false;

            for (idx, (chunk_canon, chunk_findings, modified)) in results.into_iter().enumerate() {
                if idx > 0 {
                    merged_canon.push('\n');
                }
                merged_canon.push_str(&chunk_canon);
                merged_findings.extend(chunk_findings);
                any_modified |= modified;
            }
            (merged_canon, merged_findings, any_modified)
        } else {
            scan_lines_chunk(&file, content, 0)
        }
    } else {
        scan_lines_chunk(&file, content, 0)
    };

    let sanitized_digest = if canonical_modified {
        blake3_digest(canonical_text.as_bytes())
    } else {
        raw_digest.clone()
    };

    finalize_tr39_result(
        file,
        findings,
        canonical_text,
        raw_digest,
        sanitized_digest,
        true,
    )
}

fn finalize_tr39_result(
    file: String,
    mut findings: Vec<Tr39Finding>,
    canonical_text: String,
    raw_digest: String,
    sanitized_digest: String,
    already_sorted: bool,
) -> Tr39SanitizeResult {
    if already_sorted {
        debug_assert!(
            findings
                .windows(2)
                .all(|w| tr39_finding_sort_key(&w[0]) <= tr39_finding_sort_key(&w[1])),
            "TR39 findings must already be globally sorted by per-line local sort"
        );
    } else {
        // Sort findings deterministically by (line, column, category, codepoint_u32).
        findings.sort_by_key(tr39_finding_sort_key);
    }

    let mut classes: BTreeSet<&'static str> =
        DEFAULT_REJECTED_CODEPOINT_CLASSES.iter().copied().collect();
    let mut cat_mask = 0u8;
    for f in &findings {
        cat_mask |= 1u8 << (f.category as u8);
    }
    for cat in [
        Tr39Category::UnicodeTag,
        Tr39Category::BidiControl,
        Tr39Category::ZeroWidthInvisible,
        Tr39Category::VariationSelector,
        Tr39Category::MixedScriptConfusable,
        Tr39Category::ExternalMarkdownImage,
    ] {
        if (cat_mask & (1u8 << (cat as u8))) != 0 {
            classes.insert(cat.policy_class_name());
        }
    }

    Tr39SanitizeResult {
        file,
        clean: findings.is_empty(),
        findings,
        canonical_text,
        raw_digest,
        sanitized_digest,
        rejected_classes: classes.into_iter().map(str::to_string).collect(),
    }
}

/// Unoptimized `v0.1.0` reference implementation of [`scan_text`] retained for property-based
/// equivalence verification against the `v0.2.0` pure-ASCII fast path.
#[doc(hidden)]
#[must_use]
pub fn scan_text_reference(file: impl Into<String>, content: &str) -> Tr39SanitizeResult {
    let file = file.into();
    let raw_digest = blake3_digest(content.as_bytes());
    let mut findings = Vec::new();
    let mut canonical_lines = Vec::new();

    for (line_idx, raw_line) in content.split('\n').enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let chars: Vec<char> = line.chars().collect();
        let mut replacements: Vec<Option<char>> = vec![None; chars.len()];
        let mut strip_mask: Vec<bool> = vec![false; chars.len()];

        for (idx, &ch) in chars.iter().enumerate() {
            let col = idx + 1;
            if is_unicode_tag(ch) {
                strip_mask[idx] = true;
                let cp = ch as u32;
                let detail = if (0xE0020..=0xE007E).contains(&cp) {
                    let ascii = char::from_u32(cp - 0xE0000).unwrap_or('?');
                    format!(
                        "Unicode Tag character {} (smuggled ASCII '{}')",
                        format_codepoint(ch),
                        ascii
                    )
                } else {
                    format!("Unicode Tag control character {}", format_codepoint(ch))
                };
                findings.push(Tr39Finding {
                    file: file.clone(),
                    line: line_no,
                    column: col,
                    codepoint: format_codepoint(ch),
                    codepoint_u32: cp,
                    category: Tr39Category::UnicodeTag,
                    severity: Tr39Category::UnicodeTag.default_severity(),
                    detail,
                    snippet: escape_snippet(line, 80),
                });
            } else if is_bidi_control(ch) {
                strip_mask[idx] = true;
                findings.push(Tr39Finding {
                    file: file.clone(),
                    line: line_no,
                    column: col,
                    codepoint: format_codepoint(ch),
                    codepoint_u32: ch as u32,
                    category: Tr39Category::BidiControl,
                    severity: Tr39Category::BidiControl.default_severity(),
                    detail: format!(
                        "Bidirectional control {} ({})",
                        format_codepoint(ch),
                        bidi_control_name(ch)
                    ),
                    snippet: escape_snippet(line, 80),
                });
            } else if is_zero_width_or_invisible(ch) {
                strip_mask[idx] = true;
                findings.push(Tr39Finding {
                    file: file.clone(),
                    line: line_no,
                    column: col,
                    codepoint: format_codepoint(ch),
                    codepoint_u32: ch as u32,
                    category: Tr39Category::ZeroWidthInvisible,
                    severity: Tr39Category::ZeroWidthInvisible.default_severity(),
                    detail: format!(
                        "Zero-width/invisible character {} ({})",
                        format_codepoint(ch),
                        invisible_char_name(ch)
                    ),
                    snippet: escape_snippet(line, 80),
                });
            } else if is_variation_selector(ch) {
                strip_mask[idx] = true;
                findings.push(Tr39Finding {
                    file: file.clone(),
                    line: line_no,
                    column: col,
                    codepoint: format_codepoint(ch),
                    codepoint_u32: ch as u32,
                    category: Tr39Category::VariationSelector,
                    severity: Tr39Category::VariationSelector.default_severity(),
                    detail: format!(
                        "Variation Selector {} used for invisible payload smuggling",
                        format_codepoint(ch)
                    ),
                    snippet: escape_snippet(line, 80),
                });
            }
        }

        let mut idx = 0usize;
        while idx < chars.len() {
            if strip_mask[idx] || !is_token_char(chars[idx]) {
                idx += 1;
                continue;
            }
            let mut token_indices = Vec::new();
            while idx < chars.len() {
                if strip_mask[idx] {
                    idx += 1;
                    continue;
                }
                if is_token_char(chars[idx]) {
                    token_indices.push(idx);
                    idx += 1;
                } else {
                    break;
                }
            }

            let mut has_ascii_alnum = false;
            let mut has_sigil_or_path = false;
            let mut has_math_or_fullwidth = false;
            let mut confusable_positions: Vec<(usize, char, char)> = Vec::new();
            let mut all_skeletonizable = !token_indices.is_empty();
            let mut skeleton_lower = String::new();
            let mut raw_token = String::new();

            for &pos in &token_indices {
                let ch = chars[pos];
                raw_token.push(ch);
                if ch.is_ascii_alphanumeric() {
                    has_ascii_alnum = true;
                    skeleton_lower.push(ch.to_ascii_lowercase());
                } else if matches!(ch, '_' | '/' | '$') {
                    has_sigil_or_path = true;
                    skeleton_lower.push(ch);
                } else if matches!(ch, '-' | '.') {
                    skeleton_lower.push(ch);
                } else if let Some(skel) = confusable_ascii_skeleton(ch) {
                    if is_math_or_fullwidth_confusable(ch) {
                        has_math_or_fullwidth = true;
                    }
                    confusable_positions.push((pos, ch, skel));
                    skeleton_lower.push(skel.to_ascii_lowercase());
                } else {
                    all_skeletonizable = false;
                }
            }

            let trimmed_skeleton = skeleton_lower.trim_matches(|c| matches!(c, '.' | '-' | '/'));
            let is_sensitive_pure_spoof = !confusable_positions.is_empty()
                && all_skeletonizable
                && SENSITIVE_SPOOF_KEYWORDS.contains(&trimmed_skeleton);

            let should_flag_token = !confusable_positions.is_empty()
                && (has_ascii_alnum
                    || has_math_or_fullwidth
                    || is_sensitive_pure_spoof
                    || (has_sigil_or_path && all_skeletonizable));

            if should_flag_token {
                let escaped_tok = escape_snippet(&raw_token, 64);
                for (pos, ch, skel) in confusable_positions {
                    replacements[pos] = Some(skel);
                    findings.push(Tr39Finding {
                        file: file.clone(),
                        line: line_no,
                        column: pos + 1,
                        codepoint: format_codepoint(ch),
                        codepoint_u32: ch as u32,
                        category: Tr39Category::MixedScriptConfusable,
                        severity: Tr39Category::MixedScriptConfusable.default_severity(),
                        detail: format!(
                            "{} confusable {} looks like ASCII '{}' inside token `{}` (skeleton `{}`)",
                            confusable_script_label(ch),
                            format_codepoint(ch),
                            skel,
                            escaped_tok,
                            skeleton_lower
                        ),
                        snippet: escaped_tok.clone(),
                    });
                }
            }
        }

        let mut raw_img_matches: BTreeSet<String> = BTreeSet::new();
        if let Some(re) = md_external_img_regex() {
            for m in re.find_iter(line) {
                raw_img_matches.insert(m.as_str().to_string());
                let col = line
                    .get(..m.start())
                    .map_or(1, |prefix| prefix.chars().count() + 1);
                let first_char = m.as_str().chars().next().unwrap_or('!');
                findings.push(Tr39Finding {
                    file: file.clone(),
                    line: line_no,
                    column: col,
                    codepoint: format_codepoint(first_char),
                    codepoint_u32: first_char as u32,
                    category: Tr39Category::ExternalMarkdownImage,
                    severity: Tr39Category::ExternalMarkdownImage.default_severity(),
                    detail: format!(
                        "External Markdown image URI denied by cleanroom policy: `{}`",
                        escape_snippet(m.as_str(), 80)
                    ),
                    snippet: escape_snippet(m.as_str(), 80),
                });
            }
        }

        let mut cleaned = String::with_capacity(line.len());
        for (i, &ch) in chars.iter().enumerate() {
            if strip_mask[i] {
                continue;
            }
            if let Some(rep) = replacements[i] {
                cleaned.push(rep);
            } else {
                cleaned.push(ch);
            }
        }
        let nfkc_line: String = cleaned
            .nfkc()
            .filter(|&c| !is_stripped_stego_char(c))
            .collect();

        if nfkc_line != line {
            if let Some(re) = md_external_img_regex() {
                for m in re.find_iter(&nfkc_line) {
                    if raw_img_matches.contains(m.as_str()) {
                        continue;
                    }
                    let col = nfkc_line
                        .get(..m.start())
                        .map_or(1, |prefix| prefix.chars().count() + 1);
                    let first_char = m.as_str().chars().next().unwrap_or('!');
                    findings.push(Tr39Finding {
                        file: file.clone(),
                        line: line_no,
                        column: col,
                        codepoint: format_codepoint(first_char),
                        codepoint_u32: first_char as u32,
                        category: Tr39Category::ExternalMarkdownImage,
                        severity: Tr39Category::ExternalMarkdownImage.default_severity(),
                        detail: format!(
                            "Obfuscated external Markdown image URI denied by cleanroom policy: `{}`",
                            escape_snippet(m.as_str(), 80)
                        ),
                        snippet: escape_snippet(m.as_str(), 80),
                    });
                }
            }
        }

        canonical_lines.push(nfkc_line);
    }

    let canonical_text = canonical_lines.join("\n");
    let sanitized_digest = blake3_digest(canonical_text.as_bytes());
    finalize_tr39_result(
        file,
        findings,
        canonical_text,
        raw_digest,
        sanitized_digest,
        false,
    )
}

/// Convenience helper returning only the canonical NFKC-stripped text for `content`.
#[must_use]
pub fn sanitize_text(content: &str) -> String {
    scan_text("<memory>", content).canonical_text
}

/// Scans a single file on disk strictly contained inside `repo_root`.
///
/// Rejects absolute paths, `..` traversal, symlinks, and any canonical path escaping `repo_root`.
pub fn scan_file(repo_root: &Path, path: &Path) -> Result<Tr39SanitizeResult, CleanroomError> {
    let (canon_path, rel) = resolve_contained_in_repo(repo_root, path)?;
    let content = read_to_string_checked(&canon_path)?;
    Ok(scan_text(rel, &content))
}

/// Scans all TR39 target files previously classified by [`CleanroomRepoIndex`] in parallel,
/// returning a deterministic [`Tr39RepoReport`].
pub fn scan_repo_rules_with_index(
    index: &CleanroomRepoIndex,
) -> Result<Tr39RepoReport, CleanroomError> {
    let targets = index.rules_files();
    let mut file_results: Vec<Tr39SanitizeResult> = if targets.len() <= 1 {
        let mut out = Vec::with_capacity(targets.len());
        for entry in targets {
            let content = read_to_string_checked(&entry.abs_path)?;
            out.push(scan_text(entry.rel_path.clone(), &content));
        }
        out
    } else {
        targets
            .par_iter()
            .map(|entry| {
                let content = read_to_string_checked(&entry.abs_path)?;
                Ok(scan_text(entry.rel_path.clone(), &content))
            })
            .collect::<Result<Vec<_>, CleanroomError>>()?
    };

    file_results.sort_by(|a, b| a.file.cmp(&b.file));
    let mut scanned_files = Vec::with_capacity(file_results.len());
    let mut all_findings = Vec::new();
    for res in &file_results {
        scanned_files.push(res.file.clone());
        all_findings.extend(res.findings.iter().cloned());
    }

    scanned_files.sort();
    all_findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.category.cmp(&b.category))
    });

    Ok(Tr39RepoReport {
        scanned_files,
        file_results,
        clean: all_findings.is_empty(),
        findings: all_findings,
    })
}

/// Walks `repo_root` and scans every agent rules, instruction, prompt, and MCP file
/// (plus any explicitly supplied `extra_paths`), returning a deterministic [`Tr39RepoReport`].
pub fn scan_repo_rules(
    repo_root: &Path,
    extra_paths: &[PathBuf],
) -> Result<Tr39RepoReport, CleanroomError> {
    let index = CleanroomRepoIndex::walk(repo_root, &[], extra_paths)?;
    scan_repo_rules_with_index(&index)
}
