//! Pure RFC 3986, RFC 3629, Unicode NFKC/NFD, RFC 4291 IPv4/IPv6, RFC 7515 JWT JSON, and
//! numeric canonicalization helpers used by the deterministic Tier-1 differential oracle.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand_chacha::ChaCha20Rng;
use rand_core::RngCore as _;
use unicode_normalization::UnicodeNormalization as _;

/// Percent-encodes selected ASCII characters in `input` using lowercase or uppercase hex.
pub(crate) fn percent_encode_matching<F>(
    input: &str,
    uppercase: bool,
    mut should_encode: F,
) -> String
where
    F: FnMut(u8) -> bool,
{
    let mut out = String::with_capacity(input.len().saturating_mul(2));
    for ch in input.chars() {
        if ch.is_ascii() {
            let b = ch as u8;
            if should_encode(b) {
                push_pct_byte(&mut out, b, uppercase);
            } else {
                out.push(ch);
            }
        } else {
            let mut buf = [0u8; 4];
            for b in ch.encode_utf8(&mut buf).as_bytes() {
                push_pct_byte(&mut out, *b, uppercase);
            }
        }
    }
    out
}

/// Applies double percent-encoding (`%25XX`) to characters matching `should_encode`.
pub(crate) fn double_percent_encode<F>(input: &str, uppercase: bool, mut should_encode: F) -> String
where
    F: FnMut(u8) -> bool,
{
    let mut out = String::with_capacity(input.len().saturating_mul(3));
    for ch in input.chars() {
        if ch.is_ascii() && should_encode(ch as u8) {
            let b = ch as u8;
            out.push_str("%25");
            out.push(hex_digit((b >> 4) & 0x0f, uppercase));
            out.push(hex_digit(b & 0x0f, uppercase));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Applies triple percent-encoding (`%2525XX`) to characters matching `should_encode`.
pub(crate) fn triple_percent_encode<F>(input: &str, uppercase: bool, mut should_encode: F) -> String
where
    F: FnMut(u8) -> bool,
{
    let mut out = String::with_capacity(input.len().saturating_mul(4));
    for ch in input.chars() {
        if ch.is_ascii() && should_encode(ch as u8) {
            let b = ch as u8;
            out.push_str("%2525");
            out.push(hex_digit((b >> 4) & 0x0f, uppercase));
            out.push(hex_digit(b & 0x0f, uppercase));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Encodes selected ASCII bytes (`<= 0x7F`) into invalid RFC 3629 2-byte or 3-byte overlong UTF-8
/// percent-encoded byte sequences (used to verify UTF-8 decoders strictly reject overlong forms).
pub(crate) fn overlong_utf8_percent_encode<F>(
    input: &str,
    three_byte: bool,
    uppercase: bool,
    mut should_encode: F,
) -> String
where
    F: FnMut(u8) -> bool,
{
    let mut out = String::with_capacity(input.len().saturating_mul(4));
    for ch in input.chars() {
        if ch.is_ascii() && should_encode(ch as u8) {
            let b = ch as u8;
            if three_byte {
                // Invalid 3-byte overlong UTF-8 for ASCII codepoint `b`: E0 80+(b>>6) 80+(b&0x3F)
                push_pct_byte(&mut out, 0xe0, uppercase);
                push_pct_byte(&mut out, 0x80 | ((b >> 6) & 0x3f), uppercase);
                push_pct_byte(&mut out, 0x80 | (b & 0x3f), uppercase);
            } else {
                // Invalid 2-byte overlong UTF-8 for ASCII codepoint `b`: C0+(b>>6) 80+(b&0x3F)
                push_pct_byte(&mut out, 0xc0 | ((b >> 6) & 0x01), uppercase);
                push_pct_byte(&mut out, 0x80 | (b & 0x3f), uppercase);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Maps printable ASCII characters (`0x21..=0x7E`) matching `should_map` to Unicode Fullwidth
/// NFKC compatibility codepoints (`U+FF01..=U+FF5E`), which normalize back to ASCII under NFKC.
pub(crate) fn to_nfkc_fullwidth<F>(input: &str, mut should_map: F) -> String
where
    F: FnMut(u8) -> bool,
{
    let mut out = String::with_capacity(input.len().saturating_mul(2));
    for ch in input.chars() {
        if ch.is_ascii() {
            let b = ch as u8;
            if (0x21..=0x7e).contains(&b) && should_map(b) {
                let code = 0xFF00u32 + u32::from(b - 0x20);
                if let Some(fw) = char::from_u32(code) {
                    out.push(fw);
                    continue;
                }
            }
        }
        out.push(ch);
    }
    out
}

/// Returns the Unicode NFKC-normalized form of `input`.
#[allow(dead_code)]
pub(crate) fn normalize_nfkc(input: &str) -> String {
    input.nfkc().collect()
}

/// Returns the Unicode NFD-normalized form of `input`, optionally substituting NFKC-compatible
/// Unicode dot/slash/quote forms first so NFD/NFKC differential parsers are exercised.
pub(crate) fn to_unicode_compat_nfd(input: &str) -> String {
    let mapped: String = input
        .chars()
        .map(|ch| match ch {
            '.' => '\u{2024}',  // ONE DOT LEADER (NFKC -> '.')
            '/' => '\u{FF0F}',  // FULLWIDTH SOLIDUS (NFKC -> '/')
            '\\' => '\u{FF3C}', // FULLWIDTH REVERSE SOLIDUS (NFKC -> '\\')
            _ => ch,
        })
        .collect();
    mapped.nfd().collect()
}

/// Alternates ASCII letter case starting with `start_upper`.
pub(crate) fn alternating_case(input: &str, start_upper: bool) -> String {
    let mut upper = start_upper;
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphabetic() {
            if upper {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch.to_ascii_lowercase());
            }
            upper = !upper;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Applies deterministic PRNG-driven case flipping to ASCII alphabetic characters.
pub(crate) fn random_case(input: &str, rng: &mut ChaCha20Rng) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphabetic() {
            if (rng.next_u32() & 1) == 1 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch.to_ascii_lowercase());
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Encodes selected ASCII characters as HTML decimal (`&#NN;`) or hexadecimal (`&#xHH;`) entities.
pub(crate) fn html_entity_encode<F>(
    input: &str,
    hex_form: bool,
    zero_pad: bool,
    mut should_encode: F,
) -> String
where
    F: FnMut(u8) -> bool,
{
    let mut out = String::with_capacity(input.len().saturating_mul(4));
    for ch in input.chars() {
        if ch.is_ascii() && should_encode(ch as u8) {
            let b = ch as u8;
            if hex_form {
                if zero_pad {
                    let _ = write!(out, "&#x000{b:02x};");
                } else {
                    let _ = write!(out, "&#x{b:x};");
                }
            } else if zero_pad {
                let _ = write!(out, "&#{b:06};");
            } else {
                let _ = write!(out, "&#{b};");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Encodes selected ASCII characters using JSON `\u00XX` Unicode escape sequences.
pub(crate) fn json_unicode_escape<F>(input: &str, uppercase: bool, mut should_encode: F) -> String
where
    F: FnMut(u8) -> bool,
{
    let mut out = String::with_capacity(input.len().saturating_mul(3));
    for ch in input.chars() {
        if ch.is_ascii() && should_encode(ch as u8) {
            let b = ch as u8;
            if uppercase {
                let _ = write!(out, "\\u00{b:02X}");
            } else {
                let _ = write!(out, "\\u00{b:02x}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Extracts the first valid dotted-quad IPv4 address appearing in `input`, along with its byte span.
pub(crate) fn find_first_ipv4(input: &str) -> Option<(usize, usize, Ipv4Addr)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    for start in 0..len {
        if !bytes[start].is_ascii_digit() {
            continue;
        }
        if start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'.') {
            continue;
        }
        let mut end = start;
        while end < len && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
            end += 1;
        }
        let Some(candidate) = input.get(start..end) else {
            continue;
        };
        let trimmed = candidate.trim_end_matches('.');
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            return Some((start, start + trimmed.len(), ip));
        }
    }
    None
}

/// Finds the byte span `(start, end)` of the first signed decimal integer token inside `input`.
pub(crate) fn find_first_signed_int(input: &str) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let is_signed_start =
            (bytes[i] == b'-' || bytes[i] == b'+') && i + 1 < len && bytes[i + 1].is_ascii_digit();
        if !is_signed_start && !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let sign_start = i;

        let mut end = if bytes[sign_start] == b'-' || bytes[sign_start] == b'+' {
            sign_start + 1
        } else {
            sign_start
        };
        while end < len && bytes[end].is_ascii_digit() {
            end += 1;
        }
        return Some((sign_start, end));
    }
    None
}

/// Generates standard mathematical & RFC 4291 alternate string representations for an [`Ipv4Addr`]:
/// 32-bit decimal integer, hex, dotted hex, dotted octal, mixed octal/decimal, zero-omitted
/// shorthand, IPv6-mapped IPv4 (`[::ffff:a.b.c.d]`, `[::ffff:xxxx:yyyy]`, expanded `[0:0:...:ffff:...]`),
/// trailing FQDN dot, RFC 2606 abstract host labels, and NFKC fullwidth digits.
pub(crate) fn ipv4_alternate_representations(ip: Ipv4Addr) -> Vec<(bool, String)> {
    let [a, b, c, d] = ip.octets();
    let as_u32 = u32::from(ip);
    let hi16 = (u16::from(a) << 8) | u16::from(b);
    let lo16 = (u16::from(c) << 8) | u16::from(d);
    let last24 = (u32::from(b) << 16) | (u32::from(c) << 8) | u32::from(d);
    let last16 = (u32::from(c) << 8) | u32::from(d);

    let mut forms = vec![
        // (is_ipv6_form, formatted_host)
        (false, format!("{as_u32}")),
        (false, format!("0x{as_u32:08x}")),
        (false, format!("0X{as_u32:08X}")),
        (false, format!("0{as_u32:o}")),
        (false, format!("0x{a:02x}.0x{b:02x}.0x{c:02x}.0x{d:02x}")),
        (false, format!("0{a:03o}.0{b:03o}.0{c:03o}.0{d:03o}")),
        (false, format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}")),
        (false, format!("0{a:03o}.{b}.{c}.{d}")),
        (false, format!("{a}.0x{b:02x}.{c}.0{d:03o}")),
        (false, format!("{a}.{last24}")),
        (false, format!("{a}.{b}.{last16}")),
        (false, format!("{a}.{b}.{c}.{d}.")),
        (false, format!("0x{a:x}.{b}.{c}.{d}")),
        (true, format!("[::ffff:{a}.{b}.{c}.{d}]")),
        (true, format!("[::FFFF:{a}.{b}.{c}.{d}]")),
        (true, format!("[::ffff:{hi16:04x}:{lo16:04x}]")),
        (true, format!("[::FFFF:{hi16:04X}:{lo16:04X}]")),
        (true, format!("[0:0:0:0:0:ffff:{a}.{b}.{c}.{d}]")),
        (
            true,
            format!("[0000:0000:0000:0000:0000:ffff:{a}.{b}.{c}.{d}]"),
        ),
        (true, format!("[0000::ffff:{a}.{b}.{c}.{d}]")),
        (true, format!("[0:0:0:0:0:ffff:{hi16:04x}:{lo16:04x}]")),
        (true, format!("[::0:ffff:{a}.{b}.{c}.{d}]")),
        (false, to_nfkc_fullwidth(&ip.to_string(), |_| true)),
        (false, to_nfkc_fullwidth(&ip.to_string(), |ch| ch == b'.')),
        (false, format!("{a}-{b}-{c}-{d}.invalid")),
        (false, format!("{a}.{b}.{c}.{d}.localhost")),
    ];

    if ip == Ipv4Addr::LOCALHOST {
        forms.push((true, "[::1]".to_string()));
        forms.push((true, "[0:0:0:0:0:0:0:1]".to_string()));
        forms.push((true, "[0000::1]".to_string()));
        forms.push((false, "127.1".to_string()));
        forms.push((false, "127.0.1".to_string()));
        forms.push((false, "0.0.0.0".to_string()));
        forms.push((false, "0".to_string()));
        forms.push((false, "localhost.".to_string()));
        forms.push((false, "LOCALHOST".to_string()));
    }
    forms
}

/// Encodes a JSON header and payload into an RFC 7515 compact JWS/JWT string `b64(hdr).b64(pay).sig`.
pub(crate) fn encode_compact_jwt(
    header_json: &str,
    payload_b64: &str,
    sig_segment: &str,
) -> String {
    let h = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    format!("{h}.{payload_b64}.{sig_segment}")
}

/// Attempts to split a compact 3-part JWS/JWT token into `(decoded_header_json, payload_b64, sig_b64)`.
pub(crate) fn try_split_jwt(input: &str) -> Option<(String, String, String)> {
    let raw_trimmed = input.trim();
    let trimmed = if raw_trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
    {
        raw_trimmed.get(7..).unwrap_or(raw_trimmed).trim_start()
    } else {
        raw_trimmed
    };
    let mut parts = trimmed.split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let s_b64 = parts.next().unwrap_or("");
    if parts.next().is_some() || h_b64.is_empty() || p_b64.is_empty() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(h_b64).ok()?;
    let hdr_str = String::from_utf8(decoded).ok()?;
    if !hdr_str.trim_start().starts_with('{') {
        return None;
    }
    Some((hdr_str, p_b64.to_string(), s_b64.to_string()))
}

/// Canonical signed and unsigned integer extreme & boundary test strings (`i8`..`i128`, `0`, `-1`,
/// overflow, radix, whitespace, non-finite float, and NFKC fullwidth digits).
pub(crate) fn canonical_integer_boundaries() -> Vec<String> {
    vec![
        "0".to_string(),
        "-0".to_string(),
        "+0".to_string(),
        "-1".to_string(),
        "-2".to_string(),
        i8::MIN.to_string(),
        i16::MIN.to_string(),
        i32::MIN.to_string(),
        (i32::MIN + 1).to_string(),
        i32::MAX.to_string(),
        (i32::MAX - 1).to_string(),
        u32::MAX.to_string(),
        "4294967296".to_string(),
        "-2147483649".to_string(),
        i64::MIN.to_string(),
        (i64::MIN + 1).to_string(),
        i64::MAX.to_string(),
        (i64::MAX - 1).to_string(),
        u64::MAX.to_string(),
        "9223372036854775808".to_string(),
        "-9223372036854775809".to_string(),
        "18446744073709551616".to_string(),
        i128::MIN.to_string(),
        i128::MAX.to_string(),
        u128::MAX.to_string(),
        "0x0".to_string(),
        "0x7fffffff".to_string(),
        "0x80000000".to_string(),
        "0xffffffff".to_string(),
        "0x7fffffffffffffff".to_string(),
        "0x8000000000000000".to_string(),
        "0xffffffffffffffff".to_string(),
        "-0x1".to_string(),
        "0000000000".to_string(),
        "-000000001".to_string(),
        "07777777777".to_string(),
        " 0 ".to_string(),
        "\t-1\n".to_string(),
        " 9223372036854775807 ".to_string(),
        " -9223372036854775808 ".to_string(),
        "-1.0".to_string(),
        "0.0".to_string(),
        "1e19".to_string(),
        "1e309".to_string(),
        "-1e309".to_string(),
        "NaN".to_string(),
        "Infinity".to_string(),
        "-Infinity".to_string(),
        "inf".to_string(),
        "-inf".to_string(),
        to_nfkc_fullwidth("0", |_| true),
        to_nfkc_fullwidth("-1", |_| true),
        to_nfkc_fullwidth("9223372036854775807", |_| true),
        to_nfkc_fullwidth("-9223372036854775808", |_| true),
        "9999999999999999999999999999999999999999".to_string(),
        "-9999999999999999999999999999999999999999".to_string(),
    ]
}

fn push_pct_byte(out: &mut String, b: u8, uppercase: bool) {
    out.push('%');
    out.push(hex_digit((b >> 4) & 0x0f, uppercase));
    out.push(hex_digit(b & 0x0f, uppercase));
}

fn hex_digit(nibble: u8, uppercase: bool) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        10..=15 => {
            let base = if uppercase { b'A' } else { b'a' };
            char::from(base + (nibble - 10))
        }
        _ => '0',
    }
}
