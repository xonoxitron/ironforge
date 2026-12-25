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
use regex::Regex;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization as _;
use walkdir::WalkDir;

use crate::error::{
    ensure_repo_dir, normalize_rel_path, read_to_string_checked, resolve_contained_in_repo,
    resolve_contained_in_repo_optional, should_skip_dir, CleanroomError, Severity,
    MAX_CLEANROOM_WALK_FILES,
};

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

/// Formats a Unicode scalar value in canonical `U+XXXX` (minimum 4 uppercase hex digits) form.
#[must_use]
pub fn format_codepoint(ch: char) -> String {
    format!("U+{:04X}", ch as u32)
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

/// Maps Cyrillic, Greek, Mathematical Alphanumeric, Fullwidth, and Letterlike homoglyphs
/// to their ASCII visual skeleton character, returning `None` for non-confusable scalars.
#[must_use]
pub fn confusable_ascii_skeleton(ch: char) -> Option<char> {
    // Explicit Cyrillic, Greek, Armenian, and Latin-extended confusables (TR39 intentional.txt subset)
    let explicit = match ch {
        // Cyrillic lowercase -> ASCII
        '\u{0430}' => Some('a'), // а
        '\u{0432}' => Some('b'), // в (approximate in mixed tokens)
        '\u{0441}' => Some('c'), // с
        '\u{0501}' => Some('d'), // ԁ
        '\u{0435}' => Some('e'), // е
        '\u{0261}' => Some('g'), // ɡ
        '\u{04BB}' => Some('h'), // һ
        '\u{0456}' => Some('i'), // і
        '\u{0458}' => Some('j'), // ј
        '\u{043A}' => Some('k'), // к
        '\u{04CF}' => Some('l'), // ӏ
        '\u{043C}' => Some('m'), // м
        '\u{043E}' => Some('o'), // о
        '\u{0440}' => Some('p'), // р
        '\u{051B}' => Some('q'), // ԛ
        '\u{0433}' => Some('r'), // г
        '\u{0455}' => Some('s'), // ѕ
        '\u{0442}' => Some('t'), // т
        '\u{0475}' => Some('v'), // ѵ
        '\u{051D}' => Some('w'), // ԝ
        '\u{0445}' => Some('x'), // х
        '\u{0443}' => Some('y'), // у
        // Cyrillic uppercase -> ASCII
        '\u{0410}' => Some('A'), // А
        '\u{0412}' => Some('B'), // В
        '\u{0421}' => Some('C'), // С
        '\u{0415}' => Some('E'), // Е
        '\u{041D}' => Some('H'), // Н
        '\u{0406}' => Some('I'), // І
        '\u{0408}' => Some('J'), // Ј
        '\u{041A}' => Some('K'), // К
        '\u{041C}' => Some('M'), // М
        '\u{041E}' => Some('O'), // О
        '\u{0420}' => Some('P'), // Р
        '\u{0405}' => Some('S'), // Ѕ
        '\u{0422}' => Some('T'), // Т
        '\u{0425}' => Some('X'), // Х
        '\u{04AE}' => Some('Y'), // Ү
        // Greek uppercase -> ASCII
        '\u{0391}' => Some('A'), // Α
        '\u{0392}' => Some('B'), // Β
        '\u{0395}' => Some('E'), // Ε
        '\u{0396}' => Some('Z'), // Ζ
        '\u{0397}' => Some('H'), // Η
        '\u{0399}' => Some('I'), // Ι
        '\u{039A}' => Some('K'), // Κ
        '\u{039C}' => Some('M'), // Μ
        '\u{039D}' => Some('N'), // Ν
        '\u{039F}' => Some('O'), // Ο
        '\u{03A1}' => Some('P'), // Ρ
        '\u{03A4}' => Some('T'), // Τ
        '\u{03A5}' => Some('Y'), // Υ
        '\u{03A7}' => Some('X'), // Χ
        // Greek lowercase -> ASCII
        '\u{03B1}' => Some('a'), // α
        '\u{03B5}' => Some('e'), // ε
        '\u{03B9}' => Some('i'), // ι
        '\u{03BA}' => Some('k'), // κ
        '\u{03BD}' => Some('v'), // ν
        '\u{03BF}' => Some('o'), // ο
        '\u{03C1}' => Some('p'), // ρ
        '\u{03C2}' => Some('c'), // ς
        '\u{03C4}' => Some('t'), // τ
        '\u{03C5}' => Some('u'), // υ
        '\u{03C7}' => Some('x'), // χ
        // Armenian & Roman/Turkish/misc confusables
        '\u{0578}' => Some('n'), // ո
        '\u{0585}' => Some('o'), // օ
        '\u{0131}' => Some('i'), // ı (dotless i)
        '\u{2113}' => Some('l'), // ℓ
        '\u{212A}' => Some('K'), // K (Kelvin sign)
        _ => None,
    };

    if explicit.is_some() {
        return explicit;
    }

    // Mathematical Alphanumeric / Fullwidth / Letterlike NFKC folding to a single ASCII char
    if is_math_or_fullwidth_confusable(ch) {
        let mut iter = ch.nfkc();
        if let Some(first) = iter.next() {
            if iter.next().is_none() && first.is_ascii_graphic() {
                return Some(first);
            }
        }
    }

    None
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

fn escape_snippet(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        if is_stripped_stego_char(ch) || ch.is_control() {
            out.push_str(&format!("[{}]", format_codepoint(ch)));
        } else {
            out.push(ch);
        }
    }
    out
}

fn md_external_img_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(!\[[^\]]*\]\(\s*<?https?://[^)\s>]+|<img\b[^>]*\bsrc\s*=\s*(?:["']https?://[^"']+["']|https?://[^\s>]+))"#).ok()
    })
    .as_ref()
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

/// Deterministically scans text for TR39 hostile Unicode payloads, mixed-script confusables,
/// and external Markdown image exfiltration URIs, returning exact findings and canonical
/// NFKC-stripped text.
#[must_use]
pub fn scan_text(file: impl Into<String>, content: &str) -> Tr39SanitizeResult {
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

        // Pass 1: Detect directly forbidden invisible / stego / bidi / VS codepoints.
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

        // Pass 2: Tokenize visible characters (skipping stripped invisibles so attackers cannot
        // split a mixed-script identifier with ZWSP) and detect mixed-script confusables.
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

        // Pass 3: Detect external Markdown image exfiltration URIs (`![...](https://...)` or `<img src=...>`).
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

        // Build canonical NFKC-stripped line.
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

        // Catch external Markdown image URIs obfuscated with zero-width/tag/fullwidth chars.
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

    // Sort findings deterministically by (line, column, category, codepoint_u32).
    findings.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.codepoint_u32.cmp(&b.codepoint_u32))
    });

    let canonical_text = canonical_lines.join("\n");
    let sanitized_digest = blake3_digest(canonical_text.as_bytes());

    let mut classes: BTreeSet<String> = DEFAULT_REJECTED_CODEPOINT_CLASSES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for f in &findings {
        classes.insert(f.category.policy_class_name().to_string());
    }

    Tr39SanitizeResult {
        file,
        clean: findings.is_empty(),
        findings,
        canonical_text,
        raw_digest,
        sanitized_digest,
        rejected_classes: classes.into_iter().collect(),
    }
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

/// Walks `repo_root` and scans every agent rules, instruction, prompt, and MCP file
/// (plus any explicitly supplied `extra_paths`), returning a deterministic [`Tr39RepoReport`].
pub fn scan_repo_rules(
    repo_root: &Path,
    extra_paths: &[PathBuf],
) -> Result<Tr39RepoReport, CleanroomError> {
    ensure_repo_dir(repo_root)?;

    let mut target_files: BTreeSet<String> = BTreeSet::new();
    let mut visited_files: usize = 0;

    for entry in WalkDir::new(repo_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_symlink() {
                return false;
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                return !should_skip_dir(&name);
            }
            true
        })
    {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                let path = err.path().unwrap_or(repo_root).to_path_buf();
                if let Some(io_err) = err.into_io_error() {
                    return Err(CleanroomError::Io {
                        path,
                        source: io_err,
                    });
                }
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        visited_files += 1;
        if visited_files > MAX_CLEANROOM_WALK_FILES {
            return Err(CleanroomError::InvalidPath(format!(
                "repository walk exceeded cleanroom file cap ({MAX_CLEANROOM_WALK_FILES})"
            )));
        }
        if let Ok(rel) = entry.path().strip_prefix(repo_root) {
            let rel_str = normalize_rel_path(rel);
            if is_agent_rules_path(&rel_str) {
                target_files.insert(rel_str);
            }
        }
    }

    for extra in extra_paths {
        if let Some((_, rel_str)) = resolve_contained_in_repo_optional(repo_root, extra)? {
            target_files.insert(rel_str);
        }
    }

    let mut scanned_files = Vec::new();
    let mut file_results = Vec::new();
    let mut all_findings = Vec::new();

    for rel_path in target_files {
        let res = scan_file(repo_root, Path::new(&rel_path))?;
        scanned_files.push(res.file.clone());
        all_findings.extend(res.findings.iter().cloned());
        file_results.push(res);
    }

    file_results.sort_by(|a, b| a.file.cmp(&b.file));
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
