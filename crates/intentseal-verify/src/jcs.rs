//! Canonical RFC 8785 JSON Canonicalization Scheme (JCS) serializer (`#![no_std]` + `alloc`).
//!
//! Obeys every RFC 8785 wire invariant:
//! - Object keys sorted by **UTF-16 code units** (RFC 8785 §3.2.3).
//! - Zero insignificant whitespace.
//! - Minimal JSON string escaping (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, lowercase `\u00xx`
//!   for control characters `< 0x20`, raw UTF-8 otherwise).
//! - ECMAScript ES6 finite number formatting via [`ryu_js`] (normalizing `-0.0` to `"0"` and
//!   strictly rejecting non-finite `f32`/`f64` values such as `NaN` or `±Infinity` rather than
//!   silently coercing them to `null`).
//! - Bounded nesting depth ([`MAX_JCS_DEPTH`]) preventing stack exhaustion on deeply nested inputs.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::Serialize;
use serde_json::{Map, Number, Value};
use thiserror::Error;

/// Maximum permitted container (array/object) nesting depth for RFC 8785 JCS canonicalization.
pub const MAX_JCS_DEPTH: usize = 128;

/// Errors produced during RFC 8785 JCS canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JcsError {
    /// Underlying serialization to the JSON data model failed.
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
    /// JSON container nesting exceeded [`MAX_JCS_DEPTH`].
    #[error("JCS container nesting depth exceeded maximum ({max_depth})")]
    NestingDepthExceeded {
        /// Maximum permitted nesting depth.
        max_depth: usize,
    },
}

/// Serializes any [`Serialize`] value into its canonical RFC 8785 JCS string.
///
/// Unlike `serde_json::to_value`, non-finite `f32`/`f64` (`NaN`, `±Infinity`) are strictly
/// rejected with [`JcsError::NonFiniteNumber`] instead of silently becoming `null`.
pub fn canonicalize_jcs<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let val = to_strict_jcs_value(value)?;
    canonicalize_jcs_value(&val)
}

/// Serializes a [`serde_json::Value`] into its canonical RFC 8785 JCS string.
pub fn canonicalize_jcs_value(val: &Value) -> Result<String, JcsError> {
    let mut out = String::with_capacity(256);
    write_jcs_value(val, &mut out, 0)?;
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
    let mut val = to_strict_jcs_value(value)?;
    let obj = val.as_object_mut().ok_or(JcsError::ExpectedObject)?;
    for key in excluded_keys {
        obj.remove(*key);
    }
    canonicalize_jcs_value(&val)
}

fn to_strict_jcs_value<T: Serialize>(value: &T) -> Result<Value, JcsError> {
    value
        .serialize(StrictValueSerializer { depth: 0 })
        .map_err(JcsError::from)
}

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut run_start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        // Every non-ASCII UTF-8 byte is >= 0x80, so slicing at ASCII escape positions
        // always falls strictly on valid UTF-8 scalar boundaries.
        if b >= 0x20 && b != b'"' && b != b'\\' {
            continue;
        }
        if run_start < i {
            out.push_str(&s[run_start..i]);
        }
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0C => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            ctrl => {
                out.push_str("\\u00");
                out.push(LOWER_HEX[(ctrl >> 4) as usize] as char);
                out.push(LOWER_HEX[(ctrl & 0x0F) as usize] as char);
            }
        }
        run_start = i + 1;
    }
    if run_start < bytes.len() {
        out.push_str(&s[run_start..]);
    }
    out.push('"');
}

fn write_jcs_value(val: &Value, out: &mut String, depth: usize) -> Result<(), JcsError> {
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
            if depth >= MAX_JCS_DEPTH {
                return Err(JcsError::NestingDepthExceeded {
                    max_depth: MAX_JCS_DEPTH,
                });
            }
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            if depth >= MAX_JCS_DEPTH {
                return Err(JcsError::NestingDepthExceeded {
                    max_depth: MAX_JCS_DEPTH,
                });
            }
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            // Pure-ASCII keys have identical byte order and UTF-16 code-unit order.
            entries.sort_by(|(a, _), (b, _)| {
                if a.is_ascii() && b.is_ascii() {
                    a.as_bytes().cmp(b.as_bytes())
                } else {
                    a.encode_utf16().cmp(b.encode_utf16())
                }
            });
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs_value(v, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

// ============================================================================
// Strict no_std serde::Serializer -> serde_json::Value (rejects non-finite
// floats and deep nesting instead of silently coercing NaN/Inf to null)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Error)]
enum StrictSerError {
    #[error("non-finite floating-point number")]
    NonFinite,
    #[error("JCS container nesting depth exceeded")]
    DepthExceeded,
    #[error("unsupported JSON number representation")]
    UnsupportedNumber,
    #[error("{0}")]
    Custom(String),
}

impl From<StrictSerError> for JcsError {
    fn from(err: StrictSerError) -> Self {
        match err {
            StrictSerError::NonFinite => Self::NonFiniteNumber,
            StrictSerError::DepthExceeded => Self::NestingDepthExceeded {
                max_depth: MAX_JCS_DEPTH,
            },
            StrictSerError::UnsupportedNumber => Self::UnsupportedNumber,
            StrictSerError::Custom(_) => Self::Serialize,
        }
    }
}

impl ser::Error for StrictSerError {
    fn custom<T: core::fmt::Display>(msg: T) -> Self {
        Self::Custom(msg.to_string())
    }
}

struct StrictValueSerializer {
    depth: usize,
}

impl ser::Serializer for StrictValueSerializer {
    type Ok = Value;
    type Error = StrictSerError;

    type SerializeSeq = StrictSeqSerializer;
    type SerializeTuple = StrictSeqSerializer;
    type SerializeTupleStruct = StrictSeqSerializer;
    type SerializeTupleVariant = StrictTupleVariantSerializer;
    type SerializeMap = StrictMapSerializer;
    type SerializeStruct = StrictStructSerializer;
    type SerializeStructVariant = StrictStructVariantSerializer;

    fn serialize_bool(self, v: bool) -> Result<Value, StrictSerError> {
        Ok(Value::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<Value, StrictSerError> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i16(self, v: i16) -> Result<Value, StrictSerError> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i32(self, v: i32) -> Result<Value, StrictSerError> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i64(self, v: i64) -> Result<Value, StrictSerError> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i128(self, v: i128) -> Result<Value, StrictSerError> {
        let i = i64::try_from(v).map_err(|_| StrictSerError::UnsupportedNumber)?;
        Ok(Value::Number(i.into()))
    }

    fn serialize_u8(self, v: u8) -> Result<Value, StrictSerError> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u16(self, v: u16) -> Result<Value, StrictSerError> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u32(self, v: u32) -> Result<Value, StrictSerError> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u64(self, v: u64) -> Result<Value, StrictSerError> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u128(self, v: u128) -> Result<Value, StrictSerError> {
        let u = u64::try_from(v).map_err(|_| StrictSerError::UnsupportedNumber)?;
        Ok(Value::Number(u.into()))
    }

    fn serialize_f32(self, v: f32) -> Result<Value, StrictSerError> {
        if !v.is_finite() {
            return Err(StrictSerError::NonFinite);
        }
        Number::from_f64(f64::from(v))
            .map(Value::Number)
            .ok_or(StrictSerError::NonFinite)
    }

    fn serialize_f64(self, v: f64) -> Result<Value, StrictSerError> {
        if !v.is_finite() {
            return Err(StrictSerError::NonFinite);
        }
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or(StrictSerError::NonFinite)
    }

    fn serialize_char(self, v: char) -> Result<Value, StrictSerError> {
        let mut s = String::new();
        s.push(v);
        Ok(Value::String(s))
    }

    fn serialize_str(self, v: &str) -> Result<Value, StrictSerError> {
        Ok(Value::String(String::from(v)))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Value, StrictSerError> {
        if self.depth >= MAX_JCS_DEPTH {
            return Err(StrictSerError::DepthExceeded);
        }
        Ok(Value::Array(
            v.iter().map(|b| Value::Number((*b).into())).collect(),
        ))
    }

    fn serialize_none(self) -> Result<Value, StrictSerError> {
        Ok(Value::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Value, StrictSerError> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Value, StrictSerError> {
        Ok(Value::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value, StrictSerError> {
        Ok(Value::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Value, StrictSerError> {
        Ok(Value::String(String::from(variant)))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Value, StrictSerError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Value, StrictSerError> {
        if self.depth >= MAX_JCS_DEPTH {
            return Err(StrictSerError::DepthExceeded);
        }
        let mut map = Map::new();
        map.insert(
            String::from(variant),
            value.serialize(StrictValueSerializer {
                depth: self.depth + 1,
            })?,
        );
        Ok(Value::Object(map))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<StrictSeqSerializer, StrictSerError> {
        if self.depth >= MAX_JCS_DEPTH {
            return Err(StrictSerError::DepthExceeded);
        }
        Ok(StrictSeqSerializer {
            vec: Vec::with_capacity(len.unwrap_or(0).min(1024)),
            child_depth: self.depth + 1,
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<StrictSeqSerializer, StrictSerError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<StrictSeqSerializer, StrictSerError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<StrictTupleVariantSerializer, StrictSerError> {
        if self.depth.saturating_add(1) >= MAX_JCS_DEPTH {
            return Err(StrictSerError::DepthExceeded);
        }
        Ok(StrictTupleVariantSerializer {
            variant: String::from(variant),
            vec: Vec::with_capacity(len.min(1024)),
            child_depth: self.depth + 2,
        })
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<StrictMapSerializer, StrictSerError> {
        if self.depth >= MAX_JCS_DEPTH {
            return Err(StrictSerError::DepthExceeded);
        }
        Ok(StrictMapSerializer {
            map: Map::new(),
            next_key: None,
            child_depth: self.depth + 1,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<StrictStructSerializer, StrictSerError> {
        if self.depth >= MAX_JCS_DEPTH {
            return Err(StrictSerError::DepthExceeded);
        }
        Ok(StrictStructSerializer {
            map: Map::new(),
            child_depth: self.depth + 1,
        })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<StrictStructVariantSerializer, StrictSerError> {
        if self.depth.saturating_add(1) >= MAX_JCS_DEPTH {
            return Err(StrictSerError::DepthExceeded);
        }
        Ok(StrictStructVariantSerializer {
            variant: String::from(variant),
            map: Map::new(),
            child_depth: self.depth + 2,
        })
    }
}

struct StrictSeqSerializer {
    vec: Vec<Value>,
    child_depth: usize,
}

impl SerializeSeq for StrictSeqSerializer {
    type Ok = Value;
    type Error = StrictSerError;

    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> Result<(), StrictSerError> {
        self.vec.push(value.serialize(StrictValueSerializer {
            depth: self.child_depth,
        })?);
        Ok(())
    }

    fn end(self) -> Result<Value, StrictSerError> {
        Ok(Value::Array(self.vec))
    }
}

impl SerializeTuple for StrictSeqSerializer {
    type Ok = Value;
    type Error = StrictSerError;

    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> Result<(), StrictSerError> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, StrictSerError> {
        SerializeSeq::end(self)
    }
}

impl SerializeTupleStruct for StrictSeqSerializer {
    type Ok = Value;
    type Error = StrictSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), StrictSerError> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, StrictSerError> {
        SerializeSeq::end(self)
    }
}

struct StrictTupleVariantSerializer {
    variant: String,
    vec: Vec<Value>,
    child_depth: usize,
}

impl SerializeTupleVariant for StrictTupleVariantSerializer {
    type Ok = Value;
    type Error = StrictSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), StrictSerError> {
        self.vec.push(value.serialize(StrictValueSerializer {
            depth: self.child_depth,
        })?);
        Ok(())
    }

    fn end(self) -> Result<Value, StrictSerError> {
        let mut map = Map::new();
        map.insert(self.variant, Value::Array(self.vec));
        Ok(Value::Object(map))
    }
}

struct StrictMapSerializer {
    map: Map<String, Value>,
    next_key: Option<String>,
    child_depth: usize,
}

impl SerializeMap for StrictMapSerializer {
    type Ok = Value;
    type Error = StrictSerError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), StrictSerError> {
        self.next_key = Some(key.serialize(StrictMapKeySerializer)?);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), StrictSerError> {
        let key = self
            .next_key
            .take()
            .ok_or_else(|| StrictSerError::Custom(String::from("map value without key")))?;
        let val = value.serialize(StrictValueSerializer {
            depth: self.child_depth,
        })?;
        self.map.insert(key, val);
        Ok(())
    }

    fn end(self) -> Result<Value, StrictSerError> {
        Ok(Value::Object(self.map))
    }
}

struct StrictStructSerializer {
    map: Map<String, Value>,
    child_depth: usize,
}

impl SerializeStruct for StrictStructSerializer {
    type Ok = Value;
    type Error = StrictSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), StrictSerError> {
        let val = value.serialize(StrictValueSerializer {
            depth: self.child_depth,
        })?;
        self.map.insert(String::from(key), val);
        Ok(())
    }

    fn end(self) -> Result<Value, StrictSerError> {
        Ok(Value::Object(self.map))
    }
}

struct StrictStructVariantSerializer {
    variant: String,
    map: Map<String, Value>,
    child_depth: usize,
}

impl SerializeStructVariant for StrictStructVariantSerializer {
    type Ok = Value;
    type Error = StrictSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), StrictSerError> {
        let val = value.serialize(StrictValueSerializer {
            depth: self.child_depth,
        })?;
        self.map.insert(String::from(key), val);
        Ok(())
    }

    fn end(self) -> Result<Value, StrictSerError> {
        let mut outer = Map::new();
        outer.insert(self.variant, Value::Object(self.map));
        Ok(Value::Object(outer))
    }
}

struct StrictMapKeySerializer;

impl ser::Serializer for StrictMapKeySerializer {
    type Ok = String;
    type Error = StrictSerError;

    type SerializeSeq = ser::Impossible<String, StrictSerError>;
    type SerializeTuple = ser::Impossible<String, StrictSerError>;
    type SerializeTupleStruct = ser::Impossible<String, StrictSerError>;
    type SerializeTupleVariant = ser::Impossible<String, StrictSerError>;
    type SerializeMap = ser::Impossible<String, StrictSerError>;
    type SerializeStruct = ser::Impossible<String, StrictSerError>;
    type SerializeStructVariant = ser::Impossible<String, StrictSerError>;

    fn serialize_bool(self, v: bool) -> Result<String, StrictSerError> {
        Ok(String::from(if v { "true" } else { "false" }))
    }

    fn serialize_i8(self, v: i8) -> Result<String, StrictSerError> {
        Ok(format!("{v}"))
    }

    fn serialize_i16(self, v: i16) -> Result<String, StrictSerError> {
        Ok(format!("{v}"))
    }

    fn serialize_i32(self, v: i32) -> Result<String, StrictSerError> {
        Ok(format!("{v}"))
    }

    fn serialize_i64(self, v: i64) -> Result<String, StrictSerError> {
        Ok(format!("{v}"))
    }

    fn serialize_i128(self, v: i128) -> Result<String, StrictSerError> {
        let i = i64::try_from(v).map_err(|_| StrictSerError::UnsupportedNumber)?;
        Ok(format!("{i}"))
    }

    fn serialize_u8(self, v: u8) -> Result<String, StrictSerError> {
        Ok(format!("{v}"))
    }

    fn serialize_u16(self, v: u16) -> Result<String, StrictSerError> {
        Ok(format!("{v}"))
    }

    fn serialize_u32(self, v: u32) -> Result<String, StrictSerError> {
        Ok(format!("{v}"))
    }

    fn serialize_u64(self, v: u64) -> Result<String, StrictSerError> {
        Ok(format!("{v}"))
    }

    fn serialize_u128(self, v: u128) -> Result<String, StrictSerError> {
        let u = u64::try_from(v).map_err(|_| StrictSerError::UnsupportedNumber)?;
        Ok(format!("{u}"))
    }

    fn serialize_f32(self, _v: f32) -> Result<String, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_f64(self, _v: f64) -> Result<String, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_char(self, v: char) -> Result<String, StrictSerError> {
        let mut s = String::new();
        s.push(v);
        Ok(s)
    }

    fn serialize_str(self, v: &str) -> Result<String, StrictSerError> {
        Ok(String::from(v))
    }

    fn serialize_bytes(self, _v: &[u8]) -> Result<String, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_none(self) -> Result<String, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<String, StrictSerError> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<String, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<String, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<String, StrictSerError> {
        Ok(String::from(variant))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<String, StrictSerError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<String, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, StrictSerError> {
        Err(StrictSerError::Custom(String::from(
            "JSON object keys must be strings",
        )))
    }
}
