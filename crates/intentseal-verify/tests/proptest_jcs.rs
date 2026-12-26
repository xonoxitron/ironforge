//! Property-based (`proptest`) tests verifying RFC 8785 JCS invariants for `intentseal-verify`.

use intentseal_verify::{
    canonicalize_jcs, canonicalize_jcs_value, canonicalize_jcs_without_keys, JcsError,
    MAX_JCS_DEPTH,
};
use proptest::prelude::*;
use serde_json::{Map, Number, Value};

fn arb_json_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|i| Value::Number(Number::from(i))),
        any::<u64>().prop_map(|u| Value::Number(Number::from(u))),
        (-1e12_f64..1e12_f64)
            .prop_filter_map("finite f64", |f| { Number::from_f64(f).map(Value::Number) }),
        any::<String>().prop_map(Value::String),
    ]
}

fn arb_json_value() -> impl Strategy<Value = Value> {
    arb_json_leaf().prop_recursive(
        6,  // max nesting depth (safely under MAX_JCS_DEPTH)
        48, // target total nodes
        6,  // max items per container
        |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::btree_map(any::<String>(), inner, 0..6).prop_map(|m| {
                    let mut map = Map::new();
                    for (k, v) in m {
                        map.insert(k, v);
                    }
                    Value::Object(map)
                }),
            ]
        },
    )
}

fn arb_unicode_key() -> impl Strategy<Value = String> {
    let char_strat = prop_oneof![
        // ASCII printable & control
        prop::char::range('\u{0000}', '\u{007F}'),
        // BMP Latin / Cyrillic / Greek
        prop::char::range('\u{0080}', '\u{04FF}'),
        // High BMP (above surrogates 0xE000..=0xFFFF — critical for UTF-16 vs UTF-8 ordering!)
        prop::char::range('\u{E000}', '\u{FFFD}'),
        // Astral plane (encoded as surrogate pairs 0xD800..=0xDFFF in UTF-16, sorts BEFORE 0xE000!)
        prop::char::range('\u{10000}', '\u{10FFFF}'),
    ];
    prop::collection::vec(char_strat, 0..8).prop_map(|cs| cs.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Property #1: RFC 8785 JCS canonicalization is strictly idempotent across arbitrary nested JSON.
    #[test]
    fn jcs_idempotent_roundtrip(val in arb_json_value()) {
        let first = canonicalize_jcs_value(&val).expect("first canonicalization");
        let parsed: Value = serde_json::from_str(&first).expect("valid JSON output");
        let second = canonicalize_jcs_value(&parsed).expect("second canonicalization");
        prop_assert_eq!(first, second);
    }

    /// Property #2: Permuting object key insertion order yields byte-for-byte identical JCS.
    #[test]
    fn jcs_key_permutation_invariant(
        pairs in prop::collection::vec((arb_unicode_key(), arb_json_leaf()), 0..12),
        rot in 0usize..12,
    ) {
        // Deduplicate keys keeping the last value so both maps represent the same JSON object.
        let mut dedup = std::collections::BTreeMap::new();
        for (k, v) in pairs {
            dedup.insert(k, v);
        }
        let items: Vec<(String, Value)> = dedup.into_iter().collect();

        let mut map_a = Map::new();
        for (k, v) in &items {
            map_a.insert(k.clone(), v.clone());
        }

        let mut map_b = Map::new();
        if !items.is_empty() {
            let shift = rot % items.len();
            for (k, v) in items.iter().rev().cycle().skip(shift).take(items.len()) {
                map_b.insert(k.clone(), v.clone());
            }
        }

        let jcs_a = canonicalize_jcs_value(&Value::Object(map_a)).expect("jcs a");
        let jcs_b = canonicalize_jcs_value(&Value::Object(map_b)).expect("jcs b");
        prop_assert_eq!(jcs_a, jcs_b);
    }

    /// Property #3: Object keys sort strictly by UTF-16 code units (RFC 8785 §3.2.3), including
    /// astral plane surrogates vs 0xE000..=0xFFFF BMP scalars, and ASCII fast-path matches UTF-16.
    #[test]
    fn jcs_utf16_code_unit_ordering(a in arb_unicode_key(), b in arb_unicode_key()) {
        prop_assume!(a != b);

        // Verify ASCII fast-path agrees with UTF-16 comparison whenever both keys are ASCII.
        if a.is_ascii() && b.is_ascii() {
            prop_assert_eq!(a.as_bytes().cmp(b.as_bytes()), a.encode_utf16().cmp(b.encode_utf16()));
        }

        let mut map = Map::new();
        map.insert(a.clone(), Value::Number(1.into()));
        map.insert(b.clone(), Value::Number(2.into()));

        let jcs = canonicalize_jcs_value(&Value::Object(map)).expect("jcs");
        let (first_key, second_key) = if a.encode_utf16().cmp(b.encode_utf16()).is_lt() {
            (&a, &b)
        } else {
            (&b, &a)
        };
        let first_val = if first_key == &a { 1 } else { 2 };
        let second_val = if first_key == &a { 2 } else { 1 };
        let expected = format!(
            "{{{}:{},{}:{}}}",
            canonicalize_jcs_value(&Value::String(first_key.clone())).unwrap(),
            first_val,
            canonicalize_jcs_value(&Value::String(second_key.clone())).unwrap(),
            second_val
        );
        prop_assert_eq!(jcs, expected);
    }

    /// Property #4: Finite floats roundtrip to exact IEEE-754 bit patterns, and -0.0 becomes "0".
    #[test]
    fn jcs_negative_zero_and_finite_floats(bits in any::<u64>()) {
        let f = f64::from_bits(bits);
        if f.is_finite() {
            let jcs = canonicalize_jcs(&f).expect("finite float canonicalizes");
            if f == 0.0 {
                prop_assert_eq!(jcs, "0");
            } else {
                let parsed: f64 = serde_json::from_str(&jcs).expect("valid JSON float");
                prop_assert_eq!(parsed.to_bits(), f.to_bits());
            }
        } else {
            prop_assert_eq!(canonicalize_jcs(&f), Err(JcsError::NonFiniteNumber));
        }
    }

    /// Property #5: Arbitrary container nesting depth never panics and enforces MAX_JCS_DEPTH.
    #[test]
    fn jcs_depth_bound_never_panics(depth in 0usize..=180, use_object in any::<bool>()) {
        let mut val = Value::Bool(true);
        for _ in 0..depth {
            if use_object {
                let mut m = Map::new();
                m.insert("k".to_string(), val);
                val = Value::Object(m);
            } else {
                val = Value::Array(vec![val]);
            }
        }
        let res = canonicalize_jcs_value(&val);
        if depth <= MAX_JCS_DEPTH {
            prop_assert!(res.is_ok(), "expected Ok at depth {depth}, got {res:?}");
        } else {
            prop_assert_eq!(
                res,
                Err(JcsError::NestingDepthExceeded {
                    max_depth: MAX_JCS_DEPTH
                })
            );
        }
    }

    /// Property #6: `canonicalize_jcs_without_keys` removes exactly the specified top-level keys.
    #[test]
    fn jcs_without_keys_strips_exactly_excluded(
        entries in prop::collection::btree_map(arb_unicode_key(), arb_json_leaf(), 0..10),
        exclude_mask in prop::collection::vec(any::<bool>(), 10),
    ) {
        let mut full_map = Map::new();
        let mut expected_map = Map::new();
        let mut excluded: Vec<String> = Vec::new();

        for (idx, (k, v)) in entries.into_iter().enumerate() {
            full_map.insert(k.clone(), v.clone());
            if exclude_mask.get(idx).copied().unwrap_or(false) {
                excluded.push(k);
            } else {
                expected_map.insert(k, v);
            }
        }

        let excluded_refs: Vec<&str> = excluded.iter().map(String::as_str).collect();
        let stripped = canonicalize_jcs_without_keys(&Value::Object(full_map), &excluded_refs)
            .expect("without_keys");
        let expected = canonicalize_jcs_value(&Value::Object(expected_map)).expect("expected");
        prop_assert_eq!(stripped, expected);
    }
}

#[test]
fn jcs_explicit_negative_zero_and_non_finite_f32_edge_cases() {
    assert_eq!(canonicalize_jcs(&-0.0_f64).unwrap(), "0");
    assert_eq!(canonicalize_jcs(&-0.0_f32).unwrap(), "0");
    assert_eq!(canonicalize_jcs(&f32::NAN), Err(JcsError::NonFiniteNumber));
    assert_eq!(
        canonicalize_jcs(&f32::INFINITY),
        Err(JcsError::NonFiniteNumber)
    );
    assert_eq!(
        canonicalize_jcs(&f32::NEG_INFINITY),
        Err(JcsError::NonFiniteNumber)
    );
}

#[test]
fn jcs_rfc8785_section_3_2_3_surrogate_before_bmp_private_use() {
    // U+1F600 (😀) encodes in UTF-16 as [0xD83D, 0xDE00]; U+E000 encodes as [0xE000].
    // UTF-8 byte order puts U+E000 (0xEE ...) BEFORE U+1F600 (0xF0 ...),
    // whereas RFC 8785 UTF-16 code-unit order MUST put U+1F600 BEFORE U+E000!
    let mut map = Map::new();
    map.insert("\u{E000}".to_string(), Value::Number(1.into()));
    map.insert("\u{1F600}".to_string(), Value::Number(2.into()));
    map.insert("ascii".to_string(), Value::Number(3.into()));

    let jcs = canonicalize_jcs_value(&Value::Object(map)).unwrap();
    assert_eq!(jcs, "{\"ascii\":3,\"\u{1F600}\":2,\"\u{E000}\":1}");
}

fn reference_jcs_string(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn arb_escape_heavy_string() -> impl Strategy<Value = String> {
    let char_strat = prop_oneof![
        prop::char::range('\u{0000}', '\u{001F}'),
        Just('"'),
        Just('\\'),
        prop::char::range(' ', '~'),
        prop::char::range('\u{0080}', '\u{07FF}'),
        prop::char::range('\u{E000}', '\u{FFFD}'),
        prop::char::range('\u{10000}', '\u{10FFFF}'),
    ];
    prop::collection::vec(char_strat, 0..128).prop_map(|cs| cs.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Property #7 (v0.3.0): Bulk-slice `write_jcs_string` matches char-by-char RFC 8785
    /// reference string escaping on every combination of control bytes, quotes, backslashes,
    /// ASCII spans, BMP, and astral Unicode.
    #[test]
    fn jcs_bulk_string_escape_parity_proptest(s in arb_escape_heavy_string()) {
        let actual = canonicalize_jcs_value(&Value::String(s.clone())).expect("jcs string");
        let expected = reference_jcs_string(&s);
        prop_assert_eq!(&actual, &expected);
        let decoded: String = serde_json::from_str(&actual).expect("valid JSON string");
        prop_assert_eq!(decoded, s);
    }
}

#[test]
fn jcs_all_control_characters_exact_escapes() {
    for byte in 0u8..0x20 {
        let ch = byte as char;
        let s = ch.to_string();
        let actual = canonicalize_jcs(&s).expect("control char JCS");
        let expected = reference_jcs_string(&s);
        assert_eq!(actual, expected, "mismatch on control byte 0x{byte:02x}");
        let roundtrip: String = serde_json::from_str(&actual).expect("roundtrip");
        assert_eq!(roundtrip, s);
    }
    assert_eq!(canonicalize_jcs(&"\"\\").expect("quote+bs"), "\"\\\"\\\\\"");
}

#[test]
fn jcs_large_string_mixed_escape_spans() {
    let mut s = String::new();
    for i in 0..256 {
        s.push_str("plain_ascii_span_0123456789_");
        if i % 4 == 0 {
            s.push('"');
        } else if i % 4 == 1 {
            s.push('\\');
        } else if i % 4 == 2 {
            s.push('\u{0001}');
        } else {
            s.push_str("αβγ😀");
        }
    }
    let actual = canonicalize_jcs(&s).expect("large string JCS");
    assert_eq!(actual, reference_jcs_string(&s));
    let decoded: String = serde_json::from_str(&actual).expect("decode");
    assert_eq!(decoded, s);
}
