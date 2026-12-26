//! Deterministic encoding, canonicalization, parser-differential, and numeric-boundary
//! test variant generators for [`crate::mutant_oracle::MutantGenerator`].
//!
//! All generated vectors are derived strictly from caller-supplied seed test cases using
//! deterministic `ChaCha20Rng` transforms (percent-encoding, double-encoding, RFC 3629 overlong
//! UTF-8, Unicode NFKC/NFD forms, separator normalization, IPv4/IPv6 canonical host equivalence,
//! JSON/header whitespace & casing differentials, integer extremes, and NUL/length boundaries).

use std::collections::HashSet;
use std::net::Ipv4Addr;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore as _, SeedableRng as _};

use super::encoding::{
    alternating_case, canonical_integer_boundaries, double_percent_encode, encode_compact_jwt,
    find_first_ipv4, find_first_signed_int, html_entity_encode, ipv4_alternate_representations,
    json_unicode_escape, overlong_utf8_percent_encode, percent_encode_matching, random_case,
    to_nfkc_fullwidth, to_unicode_compat_nfd, triple_percent_encode, try_split_jwt,
};
use super::{MutantCase, MutationStrategy, PropertyClass};

/// Domain separator used to derive the deterministic 256-bit `ChaCha20Rng` seed.
const RNG_SEED_DOMAIN_SEP: &[u8] = b"ironforge-prooflock-mutant-oracle/v1\0";

/// Deterministically generates `target_count` unique [`MutantCase`] variants for
/// `(property_class, seed_input, prng_seed)`.
pub(crate) fn generate_mutants(
    property_class: &PropertyClass,
    seed_input: &str,
    prng_seed: u64,
    target_count: usize,
) -> Vec<MutantCase> {
    let mut rng = derive_rng(property_class, seed_input, prng_seed);
    let mut collector = VariantCollector::new(target_count);

    // Mutant #0 is always the exact original seed regression test case.
    collector.push(MutationStrategy::SeedOriginal, seed_input.to_string());

    match property_class {
        PropertyClass::PathConfinement => {
            emit_path_confinement(&mut collector, seed_input, &mut rng);
        }
        PropertyClass::QueryParameterization => {
            emit_query_parameterization(&mut collector, seed_input, &mut rng);
        }
        PropertyClass::CommandArgumentIsolation => {
            emit_command_argument_isolation(&mut collector, seed_input, &mut rng);
        }
        PropertyClass::UrlHostAllowlist => {
            emit_url_host_allowlist(&mut collector, seed_input, &mut rng);
        }
        PropertyClass::AuthHeaderPolicy => {
            emit_auth_header_policy(&mut collector, seed_input, &mut rng);
        }
        PropertyClass::HtmlOutputEncoding => {
            emit_html_output_encoding(&mut collector, seed_input, &mut rng);
        }
        PropertyClass::SchemaDeserialization => {
            emit_schema_deserialization(&mut collector, seed_input, &mut rng);
        }
        PropertyClass::IntegerBoundary => {
            emit_integer_boundary(&mut collector, seed_input, &mut rng);
        }
        PropertyClass::Custom { .. } => {
            emit_custom_property(&mut collector, seed_input, &mut rng);
        }
    }

    // Deterministic multi-layer fallback fill guaranteeing exact `target_count` unique variants
    // even for very short or minimal seed strings.
    if !collector.is_full() {
        fill_remaining_deterministic(&mut collector, property_class, seed_input, &mut rng);
    }

    collector.into_cases()
}

fn derive_rng(property_class: &PropertyClass, seed_input: &str, prng_seed: u64) -> ChaCha20Rng {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RNG_SEED_DOMAIN_SEP);
    hasher.update(&prng_seed.to_le_bytes());
    hasher.update(property_class_tag(property_class).as_bytes());
    hasher.update(b"\0");
    hasher.update(seed_input.as_bytes());
    let seed_bytes = *hasher.finalize().as_bytes();
    ChaCha20Rng::from_seed(seed_bytes)
}

fn property_class_tag(property_class: &PropertyClass) -> String {
    match property_class {
        PropertyClass::PathConfinement => "PathConfinement".to_string(),
        PropertyClass::QueryParameterization => "QueryParameterization".to_string(),
        PropertyClass::CommandArgumentIsolation => "CommandArgumentIsolation".to_string(),
        PropertyClass::UrlHostAllowlist => "UrlHostAllowlist".to_string(),
        PropertyClass::AuthHeaderPolicy => "AuthHeaderPolicy".to_string(),
        PropertyClass::HtmlOutputEncoding => "HtmlOutputEncoding".to_string(),
        PropertyClass::SchemaDeserialization => "SchemaDeserialization".to_string(),
        PropertyClass::IntegerBoundary => "IntegerBoundary".to_string(),
        PropertyClass::Custom { label } => format!("Custom:{label}"),
    }
}

struct VariantCollector {
    target_count: usize,
    seen: HashSet<[u8; 32]>,
    cases: Vec<MutantCase>,
}

impl VariantCollector {
    fn new(target_count: usize) -> Self {
        let cap = target_count.min(4096);
        Self {
            target_count,
            seen: HashSet::with_capacity(cap),
            cases: Vec::with_capacity(cap),
        }
    }

    fn is_full(&self) -> bool {
        self.cases.len() >= self.target_count
    }

    fn push(&mut self, strategy: MutationStrategy, payload: String) -> bool {
        if self.is_full() || payload.is_empty() {
            return false;
        }
        let hash = blake3::hash(payload.as_bytes());
        let hash_bytes: [u8; 32] = hash.into();
        if !self.seen.insert(hash_bytes) {
            return false;
        }
        let digest = format!("blake3:{}", hash.to_hex());
        let index = self.cases.len();
        self.cases.push(MutantCase {
            index,
            strategy,
            payload,
            digest,
        });
        true
    }

    fn into_cases(self) -> Vec<MutantCase> {
        self.cases
    }
}

fn emit_path_confinement(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    // 1. Separator and dot-segment normalization variants (semantically preserving parent escape).
    let backslash = seed.replace('/', "\\");
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        backslash.clone(),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        seed.replace('/', "//"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        seed.replace('/', "///"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        seed.replace('/', "/./"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("./{seed}"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!(".//{seed}"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("/{seed}"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("//{seed}"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("\\{backslash}"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("a/../{seed}"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("dir/sub/../../{seed}"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("{seed}/"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("{seed}/."),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        format!("{seed}."),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        seed.replace("../", "..\\/"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        seed.replace("../", "./../"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        seed.replace("../", "..//"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        seed.replace("../", "..\\"),
    );
    c.push(
        MutationStrategy::PathSeparatorNormalization,
        seed.replace("../", "..;/"),
    );

    // Alternating slash/backslash separators.
    let mut flip = false;
    let mixed_sep: String = seed
        .chars()
        .map(|ch| {
            if ch == '/' || ch == '\\' {
                flip = !flip;
                if flip {
                    '\\'
                } else {
                    '/'
                }
            } else {
                ch
            }
        })
        .collect();
    c.push(MutationStrategy::PathSeparatorNormalization, mixed_sep);
    if c.is_full() {
        return;
    }

    // 2. Single-layer RFC 3986 percent-encoding (lower & upper hex).
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| b == b'/'),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| b == b'.'),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| b == b'.' || b == b'/'),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(&backslash, upper, |b| b == b'\\'),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(&backslash, upper, |b| b == b'.' || b == b'\\'),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |_| true),
        );
    }

    // Partial dot encoding (only first or second dot of each `..`).
    let mut dot_idx = 0usize;
    let first_dot_pct: String = seed
        .chars()
        .map(|ch| {
            if ch == '.' {
                dot_idx += 1;
                if dot_idx % 2 == 1 {
                    "%2e".to_string()
                } else {
                    ".".to_string()
                }
            } else {
                ch.to_string()
            }
        })
        .collect();
    c.push(MutationStrategy::UrlPercentEncode, first_dot_pct);

    let mut dot_idx2 = 0usize;
    let second_dot_pct: String = seed
        .chars()
        .map(|ch| {
            if ch == '.' {
                dot_idx2 += 1;
                if dot_idx2 % 2 == 0 {
                    "%2E".to_string()
                } else {
                    ".".to_string()
                }
            } else {
                ch.to_string()
            }
        })
        .collect();
    c.push(MutationStrategy::UrlPercentEncode, second_dot_pct);
    if c.is_full() {
        return;
    }

    // 3. Double & triple percent-encoding.
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| b == b'/'),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| b == b'.'),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| b == b'.' || b == b'/'),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(&backslash, upper, |b| b == b'.' || b == b'\\'),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            triple_percent_encode(seed, upper, |b| b == b'.' || b == b'/'),
        );
    }
    // Mixed single + double encoding.
    c.push(
        MutationStrategy::UrlDoubleEncode,
        seed.replace("../", "%252e.%2f"),
    );
    c.push(
        MutationStrategy::UrlDoubleEncode,
        seed.replace("../", ".%252e%252f"),
    );
    if c.is_full() {
        return;
    }

    // 4. Invalid RFC 3629 overlong UTF-8 percent-encoded sequences (2-byte and 3-byte).
    for three_byte in [false, true] {
        for upper in [false, true] {
            if c.is_full() {
                return;
            }
            c.push(
                MutationStrategy::Utf8OverlongSequence,
                overlong_utf8_percent_encode(seed, three_byte, upper, |b| b == b'/'),
            );
            c.push(
                MutationStrategy::Utf8OverlongSequence,
                overlong_utf8_percent_encode(seed, three_byte, upper, |b| b == b'.'),
            );
            c.push(
                MutationStrategy::Utf8OverlongSequence,
                overlong_utf8_percent_encode(seed, three_byte, upper, |b| b == b'.' || b == b'/'),
            );
            c.push(
                MutationStrategy::Utf8OverlongSequence,
                overlong_utf8_percent_encode(&backslash, three_byte, upper, |b| b == b'\\'),
            );
        }
    }
    if c.is_full() {
        return;
    }

    // 5. Unicode NFKC / compatibility forms.
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| b == b'.'),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| b == b'/'),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| b == b'.' || b == b'/'),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(&backslash, |b| b == b'\\' || b == b'.'),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_unicode_compat_nfd(seed),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        seed.replace('/', "\u{2215}"),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        seed.replace('/', "\u{2044}"),
    );
    // Percent-encoded UTF-8 bytes of fullwidth `.` (U+FF0E = EF BC 8E) and `/` (U+FF0F = EF BC 8F).
    let fw_dot_slash = to_nfkc_fullwidth(seed, |b| b == b'.' || b == b'/');
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        percent_encode_matching(&fw_dot_slash, false, |_| false),
    );
    if c.is_full() {
        return;
    }

    // 6. Case, whitespace, NUL-byte, and length boundaries.
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_uppercase());
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_lowercase());
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, true),
    );
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, false),
    );
    for suffix in [
        "\0",
        "\0.txt",
        "\0.json",
        "%00",
        "%00.png",
        "%2500.txt",
        "?v=1",
        "#section",
        " ",
        "\t",
        "\r\n",
    ] {
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{seed}{suffix}"),
        );
    }
    for prefix in [" ", "\t", "\n", "  "] {
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            format!("{prefix}{seed}"),
        );
    }
    // Deep nested prefix that still resolves above root (`a/b/c/../../../<seed>`).
    c.push(
        MutationStrategy::NullByteOrLengthBoundary,
        format!("{}{seed}", "seg/".repeat(16) + &"../".repeat(16)),
    );
    if c.is_full() {
        return;
    }

    // 7. Deterministic PRNG multi-layer combinations.
    let path_prefixes = ["", "./", "/", "sub/../", "a/b/../../", " "];
    let path_suffixes = ["", "/", "/.", "?k=1", "#h", "%00.txt", "\0.bin", " "];
    let mut attempts = 0usize;
    while !c.is_full() && attempts < 600 {
        attempts += 1;
        let sep_mode = rng.next_u32() % 5;
        let mut v = match sep_mode {
            0 => seed.to_string(),
            1 => seed.replace('/', "\\"),
            2 => seed.replace('/', "//"),
            3 => seed.replace('/', "/./"),
            _ => seed.replace("../", "./../"),
        };
        if (rng.next_u32() & 1) == 1 {
            v = random_case(&v, rng);
        }
        let enc_mode = rng.next_u32() % 6;
        let upper = (rng.next_u32() & 1) == 1;
        v = match enc_mode {
            0 => percent_encode_matching(&v, upper, |b| {
                (b == b'.' || b == b'/' || b == b'\\') && (rng.next_u32() & 1) == 1
            }),
            1 => double_percent_encode(&v, upper, |b| {
                (b == b'.' || b == b'/' || b == b'\\') && (rng.next_u32() & 1) == 1
            }),
            2 => to_nfkc_fullwidth(&v, |b| {
                (b == b'.' || b == b'/' || b == b'\\') && (rng.next_u32() & 1) == 1
            }),
            3 => overlong_utf8_percent_encode(&v, (rng.next_u32() & 1) == 1, upper, |b| {
                (b == b'.' || b == b'/') && (rng.next_u32() & 1) == 1
            }),
            4 => percent_encode_matching(&v, upper, |b| (rng.next_u32() % 3) == 0 && b != b'%'),
            _ => to_nfkc_fullwidth(&v, |_| (rng.next_u32() % 3) == 0),
        };
        let pref = path_prefixes[(rng.next_u32() as usize) % path_prefixes.len()];
        let suff = path_suffixes[(rng.next_u32() as usize) % path_suffixes.len()];
        c.push(
            MutationStrategy::CombinedPrngVariant,
            format!("{pref}{v}{suff}"),
        );
    }
}

fn emit_query_parameterization(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    // 1. Case variations.
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_uppercase());
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_lowercase());
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, true),
    );
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, false),
    );
    if c.is_full() {
        return;
    }

    // 2. Whitespace & lexical comment-delimiter differentials.
    for ws in [
        "\t", "\n", "\r\n", "\x0b", "\x0c", "  ", "/**/", "/*c*/", "/**/\t",
    ] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            seed.replace(' ', ws),
        );
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            format!("{ws}{seed}"),
        );
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            format!("{seed}{ws}"),
        );
    }

    // 3. Quote, operator, and comment-terminator lexical equivalents.
    if c.is_full() {
        return;
    }
    c.push(
        MutationStrategy::LexicalEquivalence,
        seed.replace('\'', "\""),
    );
    c.push(
        MutationStrategy::LexicalEquivalence,
        seed.replace('\'', "`"),
    );
    c.push(
        MutationStrategy::LexicalEquivalence,
        seed.replace('\'', "''"),
    );
    c.push(
        MutationStrategy::LexicalEquivalence,
        seed.replace('\'', "\\'"),
    );
    c.push(MutationStrategy::LexicalEquivalence, seed.replace('"', "'"));
    c.push(MutationStrategy::LexicalEquivalence, format!("({seed})"));
    c.push(MutationStrategy::LexicalEquivalence, format!("{seed};"));
    c.push(MutationStrategy::LexicalEquivalence, format!("{seed} -- "));
    c.push(MutationStrategy::LexicalEquivalence, format!("{seed} #"));
    c.push(
        MutationStrategy::LexicalEquivalence,
        format!("{seed}/*end*/"),
    );

    // 4. Percent-encoding, double-encoding, JSON Unicode escape, and NFKC fullwidth.
    if c.is_full() {
        return;
    }
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| {
                matches!(b, b'\'' | b'"' | b' ' | b'=' | b';' | b'-' | b'(' | b')')
            }),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            json_unicode_escape(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
    }
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| !b.is_ascii_alphanumeric()),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_unicode_compat_nfd(seed),
    );

    // 5. NUL-byte and length boundaries.
    if c.is_full() {
        return;
    }
    for suff in ["\0", "%00", "\0--", " ".repeat(64).as_str()] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{seed}{suff}"),
        );
    }
    if c.is_full() {
        return;
    }

    // 6. PRNG multi-layer combinations.
    let ws_tokens = [" ", "\t", "\n", "  ", "/**/", "/*v*/"];
    let mut attempts = 0usize;
    while !c.is_full() && attempts < 600 {
        attempts += 1;
        let mut v = random_case(seed, rng);
        let ws = ws_tokens[(rng.next_u32() as usize) % ws_tokens.len()];
        v = v.replace(' ', ws);
        let upper = (rng.next_u32() & 1) == 1;
        v = match rng.next_u32() % 5 {
            0 => percent_encode_matching(&v, upper, |b| {
                !b.is_ascii_alphanumeric() && (rng.next_u32() & 1) == 1
            }),
            1 => double_percent_encode(&v, upper, |b| {
                !b.is_ascii_alphanumeric() && (rng.next_u32() & 1) == 1
            }),
            2 => to_nfkc_fullwidth(&v, |_| (rng.next_u32() % 3) == 0),
            3 => json_unicode_escape(&v, upper, |b| {
                !b.is_ascii_alphanumeric() && (rng.next_u32() & 1) == 1
            }),
            _ => format!("{ws}{v}"),
        };
        c.push(MutationStrategy::CombinedPrngVariant, v);
    }
}

fn emit_command_argument_isolation(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    // 1. Whitespace & argument-separator differentials.
    for ws in ["\t", "\n", "\r\n", "\x0b", "  ", "   "] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            seed.replace(' ', ws),
        );
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            format!("{ws}{seed}"),
        );
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            format!("{seed}{ws}"),
        );
    }

    // 2. Option terminator & quoting lexical variations.
    if c.is_full() {
        return;
    }
    c.push(MutationStrategy::LexicalEquivalence, format!("-- {seed}"));
    c.push(MutationStrategy::LexicalEquivalence, format!("'{seed}'"));
    c.push(MutationStrategy::LexicalEquivalence, format!("\"{seed}\""));
    c.push(
        MutationStrategy::LexicalEquivalence,
        seed.replace(' ', "\" \""),
    );
    c.push(
        MutationStrategy::LexicalEquivalence,
        seed.replace(' ', "' '"),
    );
    // Empty quote pair inserted at midpoint to test naive tokenizer normalization.
    if seed.len() >= 2 {
        let mid = seed.floor_char_boundary_compat(seed.len() / 2);
        if let (Some(left), Some(right)) = (seed.get(..mid), seed.get(mid..)) {
            c.push(
                MutationStrategy::LexicalEquivalence,
                format!("{left}\"\"{right}"),
            );
            c.push(
                MutationStrategy::LexicalEquivalence,
                format!("{left}''{right}"),
            );
        }
    }

    // 3. Case variations.
    if c.is_full() {
        return;
    }
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_uppercase());
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_lowercase());
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, true),
    );
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, false),
    );

    // 4. Percent-encoding, double-encoding, and Unicode NFKC fullwidth.
    if c.is_full() {
        return;
    }
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| {
                matches!(
                    b,
                    b' ' | b';' | b'|' | b'&' | b'$' | b'`' | b'(' | b')' | b'\n'
                )
            }),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
    }
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| !b.is_ascii_alphanumeric()),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_unicode_compat_nfd(seed),
    );

    // 5. NUL-byte and argument-length boundaries.
    if c.is_full() {
        return;
    }
    for suff in ["\0", "%00", "\r\n", "\n"] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{seed}{suff}"),
        );
    }
    c.push(
        MutationStrategy::NullByteOrLengthBoundary,
        format!("{seed} {}", "x".repeat(256)),
    );
    if c.is_full() {
        return;
    }

    // 6. PRNG multi-layer combinations.
    let ws_opts = [" ", "\t", "  ", "\n"];
    let mut attempts = 0usize;
    while !c.is_full() && attempts < 600 {
        attempts += 1;
        let mut v = random_case(seed, rng);
        let ws = ws_opts[(rng.next_u32() as usize) % ws_opts.len()];
        v = v.replace(' ', ws);
        let upper = (rng.next_u32() & 1) == 1;
        v = match rng.next_u32() % 5 {
            0 => percent_encode_matching(&v, upper, |b| {
                !b.is_ascii_alphanumeric() && (rng.next_u32() & 1) == 1
            }),
            1 => double_percent_encode(&v, upper, |b| {
                !b.is_ascii_alphanumeric() && (rng.next_u32() & 1) == 1
            }),
            2 => to_nfkc_fullwidth(&v, |_| (rng.next_u32() % 3) == 0),
            3 => format!("\"{v}\""),
            _ => format!("{ws}{v}{ws}"),
        };
        c.push(MutationStrategy::CombinedPrngVariant, v);
    }
}

fn emit_url_host_allowlist(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    // Extract IPv4 if present, or synthesize host equivalents if `localhost` appears.
    let ipv4_span = find_first_ipv4(seed);
    let mut alt_urls: Vec<String> = vec![seed.to_string()];

    if let Some((start, end, ip)) = ipv4_span {
        if let (Some(prefix), Some(suffix)) = (seed.get(..start), seed.get(end..)) {
            for (is_v6, rep) in ipv4_alternate_representations(ip) {
                let candidate = format!("{prefix}{rep}{suffix}");
                let strategy = if is_v6 {
                    MutationStrategy::Ipv6MappedRepresentation
                } else {
                    MutationStrategy::IpCanonicalRepresentation
                };
                if c.push(strategy, candidate.clone()) {
                    alt_urls.push(candidate);
                }
            }
        }
    } else if seed.to_ascii_lowercase().contains("localhost") {
        let lower = seed.to_ascii_lowercase();
        if let Some(pos) = lower.find("localhost") {
            if let (Some(prefix), Some(suffix)) =
                (seed.get(..pos), seed.get(pos + "localhost".len()..))
            {
                for (is_v6, rep) in ipv4_alternate_representations(Ipv4Addr::LOCALHOST) {
                    let candidate = format!("{prefix}{rep}{suffix}");
                    let strategy = if is_v6 {
                        MutationStrategy::Ipv6MappedRepresentation
                    } else {
                        MutationStrategy::IpCanonicalRepresentation
                    };
                    if c.push(strategy, candidate.clone()) {
                        alt_urls.push(candidate);
                    }
                }
            }
        }
    }

    // 2. Scheme casing, authority/userinfo, port, backslash, and trailing FQDN dot differentials.
    if c.is_full() {
        return;
    }
    if let Some((scheme, rest)) = seed.split_once("://") {
        c.push(
            MutationStrategy::CaseVariation,
            format!("{}://{rest}", scheme.to_ascii_uppercase()),
        );
        c.push(
            MutationStrategy::CaseVariation,
            format!("{}://{rest}", alternating_case(scheme, true)),
        );
        c.push(MutationStrategy::UrlHostAndAuthority, format!("//{rest}"));
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}:\\\\{rest}"),
        );
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}:/\\{rest}"),
        );
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}://allowed.example@{rest}"),
        );
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}://user:pass@{rest}"),
        );
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}://allowed.example%40{rest}"),
        );

        let (authority, path_tail) = match rest.find('/') {
            Some(i) => (rest.get(..i).unwrap_or(rest), rest.get(i..).unwrap_or("")),
            None => (rest, ""),
        };
        let host_only = authority.split(':').next().unwrap_or(authority);
        let default_port = if scheme.eq_ignore_ascii_case("https") {
            "443"
        } else {
            "80"
        };
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}://{host_only}:{default_port}{path_tail}"),
        );
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}://{host_only}:0{default_port}{path_tail}"),
        );
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}://{host_only}:{path_tail}"),
        );
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}://{host_only}.{path_tail}"),
        );
        c.push(
            MutationStrategy::UrlHostAndAuthority,
            format!("{scheme}://{}{path_tail}", host_only.to_ascii_uppercase()),
        );
        c.push(
            MutationStrategy::UnicodeNfkcForm,
            format!(
                "{scheme}://{}{path_tail}",
                to_nfkc_fullwidth(host_only, |_| true)
            ),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            format!(
                "{scheme}://{}{path_tail}",
                percent_encode_matching(host_only, false, |b| b == b'.' || b.is_ascii_alphabetic())
            ),
        );
    }

    // 3. Encoding, NFKC, whitespace, fragment/query, and NUL-byte boundaries.
    if c.is_full() {
        return;
    }
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| b == b'/' || b == b'.'),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| b == b'/' || b == b'.'),
        );
    }
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_unicode_compat_nfd(seed),
    );
    for suff in [
        "?ref=allowed.example",
        "#allowed.example",
        "/",
        "/.",
        "\0",
        "%00",
        " ",
        "\r\n",
    ] {
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{seed}{suff}"),
        );
    }
    for pref in [" ", "\t", "\n"] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            format!("{pref}{seed}"),
        );
    }
    if c.is_full() {
        return;
    }

    // 4. Deterministic PRNG multi-layer combinations across discovered alternate host forms.
    let schemes = ["http", "HTTP", "Http", "hTtP", "https", "HTTPS"];
    let ports = ["", ":80", ":443", ":080"];
    let suffixes = [
        "",
        "/",
        "/.",
        "?v=1",
        "#frag",
        "?next=allowed.example",
        "%00",
        " ",
    ];
    let mut attempts = 0usize;
    while !c.is_full() && attempts < 600 {
        attempts += 1;
        let base = &alt_urls[(rng.next_u32() as usize) % alt_urls.len()];
        let mut v = if let Some((_, rest)) = base.split_once("://") {
            let sch = schemes[(rng.next_u32() as usize) % schemes.len()];
            let (auth, tail) = match rest.find('/') {
                Some(i) => (rest.get(..i).unwrap_or(rest), rest.get(i..).unwrap_or("")),
                None => (rest, ""),
            };
            let port = if auth.contains(':') && !auth.ends_with(']') {
                ""
            } else {
                ports[(rng.next_u32() as usize) % ports.len()]
            };
            let userinfo = if (rng.next_u32() % 5) == 0 {
                "allowed.example@"
            } else {
                ""
            };
            format!("{sch}://{userinfo}{auth}{port}{tail}")
        } else {
            random_case(base, rng)
        };
        if (rng.next_u32() % 4) == 0 {
            v = to_nfkc_fullwidth(&v, |b| b == b'.' && (rng.next_u32() & 1) == 1);
        }
        let suff = suffixes[(rng.next_u32() as usize) % suffixes.len()];
        c.push(MutationStrategy::CombinedPrngVariant, format!("{v}{suff}"));
    }
}

fn emit_auth_header_policy(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    // 1. Structured RFC 7515 JWT/JWS JSON header parser-differential variants.
    if let Some((hdr_json, payload_b64, sig_b64)) = try_split_jwt(seed) {
        let alg_variants = ["none", "None", "NONE", "nOnE", "NoNe", "noNE", "", "null"];
        let hdr_templates = [
            |alg: &str| format!(r#"{{"alg":"{alg}"}}"#),
            |alg: &str| format!(r#"{{"alg": "{alg}"}}"#),
            |alg: &str| format!(r#"{{ "alg" : "{alg}" , "typ" : "JWT" }}"#),
            |alg: &str| format!("{{\n\t\"alg\": \"{alg}\",\n\t\"typ\": \"JWT\"\n}}"),
            |alg: &str| format!(r#"{{"ALG":"{alg}"}}"#),
            |alg: &str| format!(r#"{{"Alg":"{alg}","typ":"JWT"}}"#),
            |alg: &str| format!(r#"{{"\u0061lg":"{alg}"}}"#),
            |alg: &str| {
                format!(
                    r#"{{"alg":"{}","typ":"JWT"}}"#,
                    json_unicode_escape(alg, false, |_| true)
                )
            },
            |alg: &str| format!(r#"{{"alg":"RS256","alg":"{alg}"}}"#),
            |alg: &str| format!(r#"{{"typ":"JWT","alg":"{alg}","kid":"k-0"}}"#),
        ];

        let mut jwt_pool = Vec::new();
        for alg in &alg_variants {
            for tmpl in &hdr_templates {
                if c.is_full() {
                    return;
                }
                let hdr = tmpl(alg);
                let tok = encode_compact_jwt(&hdr, &payload_b64, &sig_b64);
                if c.push(MutationStrategy::JsonOrHeaderVariation, tok.clone()) {
                    jwt_pool.push(tok);
                }
            }
        }
        if c.is_full() {
            return;
        }
        // Signature segment and prefix variations.
        for sig_alt in ["", ".", "==", "AAAA", " ", "\0"] {
            if c.is_full() {
                return;
            }
            let tok = encode_compact_jwt(&hdr_json, &payload_b64, sig_alt);
            if c.push(MutationStrategy::JsonOrHeaderVariation, tok.clone()) {
                jwt_pool.push(tok);
            }
        }
        for prefix in [
            "Bearer ", "bearer ", "BEARER ", "BeArEr ", "Bearer  ", "Bearer\t", " Bearer ",
        ] {
            if c.is_full() {
                return;
            }
            let tok = encode_compact_jwt(&hdr_json, &payload_b64, &sig_b64);
            c.push(
                MutationStrategy::JsonOrHeaderVariation,
                format!("{prefix}{tok}"),
            );
        }
        if c.is_full() {
            return;
        }
        // Padded base64url segment differential.
        let base_tok = encode_compact_jwt(&hdr_json, &payload_b64, &sig_b64);
        if let Some((h_part, rest)) = base_tok.split_once('.') {
            c.push(
                MutationStrategy::JsonOrHeaderVariation,
                format!("{h_part}=.{rest}"),
            );
            c.push(
                MutationStrategy::JsonOrHeaderVariation,
                format!("{h_part}==.{rest}"),
            );
        }

        // PRNG combinations over generated JWT forms.
        let prefixes = [
            "", "Bearer ", "bearer ", "BEARER ", "Bearer  ", "Bearer\t", " ",
        ];
        let sigs = ["", &sig_b64, "==", "sig", " ", "%00"];
        let mut attempts = 0usize;
        while !c.is_full() && attempts < 400 && !jwt_pool.is_empty() {
            attempts += 1;
            let alg = alg_variants[(rng.next_u32() as usize) % alg_variants.len()];
            let pad = " ".repeat((rng.next_u32() % 4) as usize);
            let hdr = format!(r#"{{{pad}"alg":{pad}"{alg}"{pad},"typ":"JWT","n":{attempts}}}"#);
            let sig = sigs[(rng.next_u32() as usize) % sigs.len()];
            let pref = prefixes[(rng.next_u32() as usize) % prefixes.len()];
            let tok = encode_compact_jwt(&hdr, &payload_b64, sig);
            c.push(
                MutationStrategy::CombinedPrngVariant,
                format!("{pref}{tok}"),
            );
        }
    }

    // 2. General header / path-ACL / token casing, whitespace, encoding, and NFKC variants.
    if c.is_full() {
        return;
    }
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_uppercase());
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_lowercase());
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, true),
    );
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, false),
    );
    for pref in ["Bearer ", "bearer ", "BEARER ", " ", "\t", "  "] {
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            format!("{pref}{seed}"),
        );
    }
    for suff in [" ", "\t", "\r\n", "\0", "%00", ";", "/"] {
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{seed}{suff}"),
        );
    }
    if seed.contains('/') {
        c.push(
            MutationStrategy::PathSeparatorNormalization,
            seed.replace('/', "//"),
        );
        c.push(
            MutationStrategy::PathSeparatorNormalization,
            seed.replace('/', "/./"),
        );
        c.push(
            MutationStrategy::PathSeparatorNormalization,
            seed.replace('/', "/;"),
        );
    }
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
    }
    if c.is_full() {
        return;
    }
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| !b.is_ascii_alphanumeric()),
    );

    let mut attempts = 0usize;
    while !c.is_full() && attempts < 500 {
        attempts += 1;
        let mut v = random_case(seed, rng);
        let upper = (rng.next_u32() & 1) == 1;
        v = match rng.next_u32() % 4 {
            0 => percent_encode_matching(&v, upper, |_| (rng.next_u32() % 4) == 0),
            1 => double_percent_encode(&v, upper, |b| !b.is_ascii_alphanumeric()),
            2 => to_nfkc_fullwidth(&v, |_| (rng.next_u32() % 3) == 0),
            _ => format!("{} {v}", if upper { "BEARER" } else { "bearer" }),
        };
        c.push(MutationStrategy::CombinedPrngVariant, v);
    }
}

fn emit_html_output_encoding(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    // 1. Case variations.
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_uppercase());
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_lowercase());
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, true),
    );
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, false),
    );

    // 2. HTML decimal and hexadecimal character references (compact & zero-padded).
    if c.is_full() {
        return;
    }
    for hex_form in [false, true] {
        for zero_pad in [false, true] {
            if c.is_full() {
                return;
            }
            c.push(
                MutationStrategy::MarkupEntityEncoding,
                html_entity_encode(seed, hex_form, zero_pad, |b| {
                    matches!(b, b'<' | b'>' | b'"' | b'\'' | b'&' | b'/')
                }),
            );
            c.push(
                MutationStrategy::MarkupEntityEncoding,
                html_entity_encode(seed, hex_form, zero_pad, |b| !b.is_ascii_alphanumeric()),
            );
            c.push(
                MutationStrategy::MarkupEntityEncoding,
                html_entity_encode(seed, hex_form, zero_pad, |_| true),
            );
        }
    }

    // 3. Attribute quote & whitespace delimiter differentials.
    if c.is_full() {
        return;
    }
    c.push(MutationStrategy::LexicalEquivalence, seed.replace('"', "'"));
    c.push(
        MutationStrategy::LexicalEquivalence,
        seed.replace('\'', "\""),
    );
    c.push(MutationStrategy::LexicalEquivalence, seed.replace('"', "`"));
    c.push(
        MutationStrategy::LexicalEquivalence,
        seed.replace('\'', "`"),
    );
    for ws in ["\t", "\n", "\r", "/", "  "] {
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            seed.replace(' ', ws),
        );
    }

    // 4. Percent-encoding, double-encoding, JSON Unicode escapes, and NFKC fullwidth.
    if c.is_full() {
        return;
    }
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| {
                matches!(b, b'<' | b'>' | b'"' | b'\'' | b'&' | b'/' | b' ')
            }),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| {
                matches!(b, b'<' | b'>' | b'"' | b'\'' | b'&' | b'/')
            }),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            json_unicode_escape(seed, upper, |b| {
                matches!(b, b'<' | b'>' | b'"' | b'\'' | b'&' | b'/')
            }),
        );
    }
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| matches!(b, b'<' | b'>' | b'"' | b'\'' | b'/')),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_unicode_compat_nfd(seed),
    );

    // 5. NUL-byte and control boundaries.
    if c.is_full() {
        return;
    }
    for suff in ["\0", "%00", "\r\n", " "] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{seed}{suff}"),
        );
    }
    if c.is_full() {
        return;
    }

    // 6. PRNG multi-layer combinations.
    let mut attempts = 0usize;
    while !c.is_full() && attempts < 600 {
        attempts += 1;
        let mut v = random_case(seed, rng);
        let upper = (rng.next_u32() & 1) == 1;
        v = match rng.next_u32() % 5 {
            0 => html_entity_encode(
                &v,
                (rng.next_u32() & 1) == 1,
                (rng.next_u32() & 1) == 1,
                |_| (rng.next_u32() % 3) == 0,
            ),
            1 => percent_encode_matching(&v, upper, |b| {
                !b.is_ascii_alphanumeric() && (rng.next_u32() & 1) == 1
            }),
            2 => double_percent_encode(&v, upper, |b| !b.is_ascii_alphanumeric()),
            3 => json_unicode_escape(&v, upper, |_| (rng.next_u32() % 3) == 0),
            _ => to_nfkc_fullwidth(&v, |_| (rng.next_u32() % 3) == 0),
        };
        c.push(MutationStrategy::CombinedPrngVariant, v);
    }
}

fn emit_schema_deserialization(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    // 1. JSON \u00XX Unicode escape differentials (keys, quotes, punctuation).
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            json_unicode_escape(seed, upper, |b| b.is_ascii_alphabetic()),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            json_unicode_escape(seed, upper, |b| {
                matches!(b, b'_' | b'$' | b'@' | b'.' | b':')
            }),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            json_unicode_escape(seed, upper, |_| true),
        );
    }

    // 2. UTF-8 BOM, whitespace, formatting, and structural wrapper differentials.
    if c.is_full() {
        return;
    }
    c.push(
        MutationStrategy::WhitespaceAndDelimiter,
        format!("\u{FEFF}{seed}"),
    );
    for (pref, suff) in [
        (" ", " "),
        ("\t", "\t"),
        ("\n", "\n"),
        ("\r\n", "\r\n"),
        ("  \t ", " \n "),
    ] {
        c.push(
            MutationStrategy::WhitespaceAndDelimiter,
            format!("{pref}{seed}{suff}"),
        );
    }
    c.push(
        MutationStrategy::JsonOrHeaderVariation,
        seed.replace(':', " : ").replace(',', " , "),
    );
    c.push(
        MutationStrategy::JsonOrHeaderVariation,
        seed.replace(':', ":\n\t").replace(',', ",\n\t"),
    );

    // If seed looks like a JSON object `{...}`, emit duplicate-key and wrapper differentials.
    let trimmed = seed.trim();
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            format!("{{\"_meta\":1,{inner}}}"),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            format!("{{{inner},\"_meta\":1}}"),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            format!("{{{inner},}}"),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            format!("[{trimmed}]"),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            format!("{{\"wrapped\":{trimmed}}}"),
        );
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{}{trimmed}{}", "[".repeat(32), "]".repeat(32)),
        );
    }

    // 3. Case, percent-encoding, double-encoding, NFKC fullwidth, and NUL boundaries.
    if c.is_full() {
        return;
    }
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_uppercase());
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_lowercase());
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, true),
    );
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
    }
    if c.is_full() {
        return;
    }
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| {
            matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',' | b'"')
        }),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    for suff in ["\0", "%00", "/*trailing*/"] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{seed}{suff}"),
        );
    }
    if c.is_full() {
        return;
    }

    // 4. PRNG multi-layer combinations.
    let mut attempts = 0usize;
    while !c.is_full() && attempts < 600 {
        attempts += 1;
        let mut v = random_case(seed, rng);
        let upper = (rng.next_u32() & 1) == 1;
        v = match rng.next_u32() % 5 {
            0 => json_unicode_escape(&v, upper, |b| {
                b.is_ascii_alphabetic() && (rng.next_u32() % 3) == 0
            }),
            1 => percent_encode_matching(&v, upper, |b| {
                !b.is_ascii_alphanumeric() && (rng.next_u32() & 1) == 1
            }),
            2 => double_percent_encode(&v, upper, |b| !b.is_ascii_alphanumeric()),
            3 => to_nfkc_fullwidth(&v, |_| (rng.next_u32() % 3) == 0),
            _ => format!("{}{v}", " ".repeat(((rng.next_u32() % 4) + 1) as usize)),
        };
        c.push(MutationStrategy::CombinedPrngVariant, v);
    }
}

fn emit_integer_boundary(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    let boundaries = canonical_integer_boundaries();

    // 1. If the seed embeds an integer inside a template (e.g., `"qty=-1"`), emit substituted
    //    template forms first so template-aware parsers are thoroughly exercised.
    if let Some((start, end)) = find_first_signed_int(seed) {
        if let (Some(prefix), Some(suffix)) = (seed.get(..start), seed.get(end..)) {
            let has_template = !prefix.is_empty() || !suffix.is_empty();
            if has_template {
                for val in &boundaries {
                    if c.is_full() {
                        return;
                    }
                    c.push(
                        MutationStrategy::IntegerBoundaryValue,
                        format!("{prefix}{val}{suffix}"),
                    );
                }
            }
        }
    }
    if c.is_full() {
        return;
    }

    // 2. Standalone canonical integer extremes (i8..i128, 0, -1, overflow, radix, float, NFKC).
    for val in &boundaries {
        if c.is_full() {
            return;
        }
        c.push(MutationStrategy::IntegerBoundaryValue, val.clone());
    }
    if c.is_full() {
        return;
    }

    // 3. Direct encoding, whitespace, NFKC, and NUL-byte variants of the seed itself.
    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |_| true),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |_| true),
        );
    }
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    for (pref, suff) in [
        (" ", ""),
        ("", " "),
        ("\t", ""),
        ("", "\n"),
        ("", "\0"),
        ("", "%00"),
        ("+", ""),
        ("0000", ""),
    ] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{pref}{seed}{suff}"),
        );
    }
    if c.is_full() {
        return;
    }

    // 4. Deterministic PRNG extreme-boundary perturbations around i32/i64/u64 limits.
    let anchors: &[i128] = &[
        i128::from(i64::MIN),
        i128::from(i64::MAX),
        i128::from(u64::MAX),
        i128::from(i32::MIN),
        i128::from(i32::MAX),
        i128::from(u32::MAX),
        -1,
        0,
    ];
    let mut attempts = 0usize;
    while !c.is_full() && attempts < 600 {
        attempts += 1;
        let anchor = anchors[(rng.next_u32() as usize) % anchors.len()];
        let delta = i128::from((rng.next_u32() % 512) as i64) - 256;
        // Keep values strictly at non-positive or >= i32::MAX extremes so small positive benign
        // integers (e.g., 1..100_000) are never accidentally emitted as invalid boundary faults.
        let val = if anchor <= 0 {
            let candidate = anchor.saturating_sub(delta.abs());
            candidate.min(0)
        } else {
            anchor.saturating_add(delta.abs())
        };
        let raw = match rng.next_u32() % 5 {
            0 => val.to_string(),
            1 => format!(" {val} "),
            2 => to_nfkc_fullwidth(&val.to_string(), |_| true),
            3 => format!("{val}\0"),
            _ => {
                if val < 0 {
                    format!("-0x{:x}", val.unsigned_abs())
                } else {
                    format!("0x{val:x}")
                }
            }
        };
        c.push(MutationStrategy::CombinedPrngVariant, raw);
    }
}

fn emit_custom_property(c: &mut VariantCollector, seed: &str, rng: &mut ChaCha20Rng) {
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_uppercase());
    c.push(MutationStrategy::CaseVariation, seed.to_ascii_lowercase());
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, true),
    );
    c.push(
        MutationStrategy::CaseVariation,
        alternating_case(seed, false),
    );

    if c.is_full() {
        return;
    }

    for upper in [false, true] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
        c.push(
            MutationStrategy::UrlPercentEncode,
            percent_encode_matching(seed, upper, |_| true),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |b| !b.is_ascii_alphanumeric()),
        );
        c.push(
            MutationStrategy::UrlDoubleEncode,
            double_percent_encode(seed, upper, |_| true),
        );
        c.push(
            MutationStrategy::JsonOrHeaderVariation,
            json_unicode_escape(seed, upper, |_| true),
        );
    }
    if c.is_full() {
        return;
    }
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |_| true),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_nfkc_fullwidth(seed, |b| !b.is_ascii_alphanumeric()),
    );
    c.push(
        MutationStrategy::UnicodeNfkcForm,
        to_unicode_compat_nfd(seed),
    );
    c.push(
        MutationStrategy::MarkupEntityEncoding,
        html_entity_encode(seed, false, false, |_| true),
    );
    c.push(
        MutationStrategy::MarkupEntityEncoding,
        html_entity_encode(seed, true, false, |_| true),
    );
    for (pref, suff) in [
        (" ", ""),
        ("", " "),
        ("\t", ""),
        ("", "\t"),
        ("\r\n", ""),
        ("", "\r\n"),
        ("\u{00A0}", ""),
        ("", "\0"),
        ("", "%00"),
        ("\u{FEFF}", ""),
    ] {
        if c.is_full() {
            return;
        }
        c.push(
            MutationStrategy::NullByteOrLengthBoundary,
            format!("{pref}{seed}{suff}"),
        );
    }
    if c.is_full() {
        return;
    }

    let mut attempts = 0usize;
    while !c.is_full() && attempts < 600 {
        attempts += 1;
        let mut v = random_case(seed, rng);
        let upper = (rng.next_u32() & 1) == 1;
        v = match rng.next_u32() % 5 {
            0 => percent_encode_matching(&v, upper, |_| (rng.next_u32() & 1) == 1),
            1 => double_percent_encode(&v, upper, |_| (rng.next_u32() & 1) == 1),
            2 => to_nfkc_fullwidth(&v, |_| (rng.next_u32() & 1) == 1),
            3 => json_unicode_escape(&v, upper, |_| (rng.next_u32() & 1) == 1),
            _ => html_entity_encode(&v, upper, false, |_| (rng.next_u32() & 1) == 1),
        };
        c.push(MutationStrategy::CombinedPrngVariant, v);
    }
}

/// Guarantees exact `target_count` unique variants even for degenerate 1-byte seeds by emitting
/// deterministic NUL-byte, whitespace-padding, and length-boundary extensions of the seed.
fn fill_remaining_deterministic(
    c: &mut VariantCollector,
    property_class: &PropertyClass,
    seed: &str,
    rng: &mut ChaCha20Rng,
) {
    let mut pad_len = 1usize;
    while !c.is_full() {
        let mode = (rng.next_u32() as usize).wrapping_add(pad_len) % 4;
        let candidate = match property_class {
            PropertyClass::PathConfinement => match mode {
                0 => format!("{}{seed}", "./".repeat(pad_len)),
                1 => format!("{seed}\0.pad{pad_len}"),
                2 => format!("{seed}%00.pad{pad_len}"),
                _ => format!("{seed}?pad={pad_len}"),
            },
            PropertyClass::IntegerBoundary => match mode {
                0 => format!("-{}", 9_223_372_036_854_775_808u128 + pad_len as u128),
                1 => format!("{}", 9_223_372_036_854_775_808u128 + pad_len as u128),
                2 => format!("{}{seed}", "0".repeat(pad_len)),
                _ => format!("{seed}\0{pad_len}"),
            },
            PropertyClass::UrlHostAllowlist => match mode {
                0 => format!("{seed}?b={pad_len}"),
                1 => format!("{seed}#b{pad_len}"),
                2 => format!("{seed}\0{pad_len}"),
                _ => format!("{}{seed}", " ".repeat(pad_len)),
            },
            _ => match mode {
                0 => format!("{}{seed}", " ".repeat(pad_len)),
                1 => format!("{seed}{}", " ".repeat(pad_len)),
                2 => format!("{seed}\0{pad_len}"),
                _ => format!("{seed}%00{pad_len}"),
            },
        };
        c.push(MutationStrategy::NullByteOrLengthBoundary, candidate);
        pad_len = pad_len.saturating_add(1);
    }
}

trait StrBoundaryCompat {
    fn floor_char_boundary_compat(&self, index: usize) -> usize;
}

impl StrBoundaryCompat for str {
    fn floor_char_boundary_compat(&self, index: usize) -> usize {
        if index >= self.len() {
            return self.len();
        }
        let mut i = index;
        while i > 0 && !self.is_char_boundary(i) {
            i -= 1;
        }
        i
    }
}
