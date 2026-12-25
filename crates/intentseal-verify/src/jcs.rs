//! Canonical RFC 8785 JSON Canonicalization Scheme (JCS) serializer (`#![no_std]` + `alloc`).
//!
//! Obeys every RFC 8785 wire invariant:
//! - Object keys sorted by **UTF-16 code units** (RFC 8785 §3.2.3).
//! - Zero insignificant whitespace.
//! - Minimal JSON string escaping (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, lowercase `\u00xx`
//!   for control characters `< 0x20`, raw UTF-8 otherwise).
//! - ECMAScript ES6 finite number formatting via [`ryu_js`] (normalizing `-0.0` to `"0"` and
//!   rejecting non-finite numbers).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

/// Errors produced during RFC 8785 JCS canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JcsError {
    /// Underlying `serde_json` conversion failed.
    #[error("failed to serialize value to JSON model for JCS canonicalization")]
    Serialize,
    /// Encountered a `NaN` or `±Infinity` floating-point number (forbidden by RFC 8785).
    #[error("non-finite floating-point number is forbidden by RFC 8785 JCS")]
    NonFiniteNumber,
    /// Encountered a JSON number representation that cannot be represented as i64/u64/f64.
    #[error("unsupported JSON number representation for RFC 8785 JCS")]
    UnsupportedNumber,
    /// Expected a JSON object at the root when stripping excluded top-level keys.
    #[error("expected top-level JSON object when excluding keys for JCS canonicalization")]
    ExpectedObject,
}

/// Serializes any [`Serialize`] value into its canonical RFC 8785 JCS string.
pub fn canonicalize_jcs<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let val = serde_json::to_value(value).map_err(|_| JcsError::Serialize)?;
    canonicalize_jcs_value(&val)
}

/// Serializes a [`serde_json::Value`] into its canonical RFC 8785 JCS string.
pub fn canonicalize_jcs_value(val: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_jcs_value(val, &mut out)?;
    Ok(out)
}

/// Serializes an object value to RFC 8785 JCS after removing the specified top-level keys.
///
/// Used to strip detached signature and transparency-log fields (`"sig"`, `"rekor_log_index"`)
/// before computing canonical signing payloads.
pub fn canonicalize_jcs_without_keys<T: Serialize>(
    value: &T,
    excluded_keys: &[&str],
) -> Result<String, JcsError> {
    let mut val = serde_json::to_value(value).map_err(|_| JcsError::Serialize)?;
    let obj = val.as_object_mut().ok_or(JcsError::ExpectedObject)?;
    for key in excluded_keys {
        obj.remove(*key);
    }
    canonicalize_jcs_value(&val)
}

fn write_jcs_string(s: &str, out: &mut String) {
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
}

fn write_jcs_value(val: &Value, out: &mut String) -> Result<(), JcsError> {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(JcsError::NonFiniteNumber);
                }
                if f == 0.0 {
                    out.push('0'); // normalizes -0.0 -> "0"
                } else {
                    let mut buf = ryu_js::Buffer::new();
                    out.push_str(buf.format_finite(f));
                }
            } else {
                return Err(JcsError::UnsupportedNumber);
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
