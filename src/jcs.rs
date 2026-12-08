//! Pure-Rust RFC 8785 JSON Canonicalization Scheme (JCS) & Streaming RFC 7493 Strict I-JSON
//! Ingress Firewall (`RT-48`, `SOTA-05`).
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.4.0`)
//! Standard `serde_json` serialization cannot be used directly for cryptographic hashing or
//! detached JWS signing (AP2 mandates, Google A2A v1.0 artifacts, and WebMCP rug-pull pinning)
//! for three protocol-breaking reasons:
//! 1. **Object Key Ordering (RFC 8785 §3.2.3):** `serde_json`'s `BTreeMap` orders keys by UTF-8
//!    bytes (`str::cmp`), whereas RFC 8785 mandates **UTF-16 code-unit lexicographical order**
//!    (`a.encode_utf16().cmp(b.encode_utf16())`). For supplementary-plane characters above
//!    `U+FFFF` (encoded as UTF-16 surrogate pairs `0xD800..=0xDFFF`), UTF-16 sorts them *before*
//!    BMP characters in `U+E000..=U+FFFF`, opposite to UTF-8 byte order.
//! 2. **Number & String Normalization (RFC 8785 §3.2.2):** `serde_json` formats floating-point
//!    integers like `100.0` as `"100.0"` rather than ECMAScript `"100"`, and `-0.0` as `"-0.0"`
//!    rather than `"0"`. Furthermore, `Cargo.toml` enables `serde_json`'s pure-Rust
//!    `float_roundtrip` feature so borderline 1-ULP IEEE-754 inputs (such as RFC 8785 Appendix B's
//!    `333333333.33333329`) parse via Rust `core`'s exact Eisel-Lemire `dec2flt` algorithm. This
//!    module implements exact ECMA-262 §7.1.12.1 number formatting, lowercase `\u00xx`
//!    control-character escaping, and strict `NaN`/`Infinity` rejection in 100% safe Rust
//!    (`#![forbid(unsafe_code)]`).
//! 3. **Bounded Recursion, Duplicate-Key Rejection & RFC 7493 Safe-Integer Mode (`RT-48`, `SOTA-05`):**
//!    - `write_jcs_value` enforces [`MAX_JCS_DEPTH`] (`32`) fail-closed even on programmatically
//!      constructed [`serde_json::Value`] trees.
//!    - [`parse_strict_ijson`] and [`canonicalize_jcs_str`] stream JSON through a custom
//!      `serde::de::Visitor` (`StrictIJsonVisitor`) that rejects duplicate object keys at **any**
//!      nesting level (preventing first-key vs. last-key parser-differential attacks), NUL
//!      (`U+0000`) bytes in object member names, trailing garbage tokens, and container nesting
//!      depth `> max_depth`.
//!    - Two explicit integer-precision contracts are exposed:
//!      * **Exact 64-Bit Rust Mode** ([`canonicalize_jcs`], [`canonicalize_jcs_value`],
//!        [`canonicalize_jcs_str`]): preserves full `i64`/`u64` integer precision for internal
//!        Rust-to-Rust structures (such as `u64` minor-unit ceilings).
//!      * **Strict Cross-Runtime RFC 7493 I-JSON Mode** ([`parse_strict_ijson`],
//!        [`canonicalize_jcs_ijson_strict`], [`canonicalize_jcs_value_ijson_strict`],
//!        [`canonicalize_jcs_str_ijson_strict`]): enforces IEEE-754 binary64 exact-integer parity
//!        within `[-(2^53 - 1), +(2^53 - 1)]` (`±9_007_199_254_740_991`) so Chrome V8
//!        `JSON.stringify` and Rust JCS verifiers never diverge above `2^53`.

use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::WebMcpGateError;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Maximum container nesting depth permitted during RFC 8785 JCS serialization and default
/// raw-string canonicalization (`RT-48`, `SOTA-05`).
pub const MAX_JCS_DEPTH: usize = 32;

/// Maximum exact IEEE-754 binary64 / RFC 7493 §2.2 safe signed integer (`+(2^53 - 1)`).
pub const MAX_IJSON_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Minimum exact IEEE-754 binary64 / RFC 7493 §2.2 safe signed integer (`-(2^53 - 1)`).
pub const MIN_IJSON_SAFE_INT: i64 = -9_007_199_254_740_991;

/// Maximum exact IEEE-754 binary64 / RFC 7493 §2.2 safe unsigned integer (`2^53 - 1`).
pub const MAX_IJSON_SAFE_UINT: u64 = 9_007_199_254_740_991;

/// Maximum exact IEEE-754 binary64 / RFC 7493 §2.2 safe magnitude as `f64` (`2^53 - 1`).
pub const MAX_IJSON_SAFE_F64: f64 = 9_007_199_254_740_991.0;

/// Single-pass lexical JSON number pre-scan enforcing RFC 7493 `±(2^53 - 1)` closure BEFORE
/// `serde_json` coerces `> u64::MAX` / `< i64::MIN` integer tokens to lossy `f64` (`RT2-25`).
fn prescan_strict_ijson_numbers(raw: &str) -> Result<(), WebMcpGateError> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        // Skip JSON string literals while respecting backslash escapes.
        if b == b'"' {
            i += 1;
            while i < len {
                let sb = bytes[i];
                if sb == b'\\' {
                    i = i.saturating_add(2);
                    continue;
                }
                i += 1;
                if sb == b'"' {
                    break;
                }
            }
            continue;
        }

        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            if bytes[i] == b'-' {
                i += 1;
            }
            let mut has_dot_or_exp = false;
            while i < len {
                let nb = bytes[i];
                if nb.is_ascii_digit() {
                    i += 1;
                } else if matches!(nb, b'.' | b'e' | b'E' | b'+' | b'-') {
                    has_dot_or_exp = true;
                    i += 1;
                } else {
                    break;
                }
            }
            let token = &raw[start..i];
            if has_dot_or_exp {
                if let Ok(f) = token.parse::<f64>()
                    && (!f.is_finite() || f.abs() > MAX_IJSON_SAFE_F64)
                {
                    return Err(WebMcpGateError::CanonicalJsonError(format!(
                        "floating-point number '{token}' exceeds RFC 7493 I-JSON safe magnitude ±(2^53 - 1)"
                    )));
                }
            } else if token != "-" {
                match token.parse::<i128>() {
                    Ok(v)
                        if (i128::from(MIN_IJSON_SAFE_INT)..=i128::from(MAX_IJSON_SAFE_INT))
                            .contains(&v) => {}
                    Ok(_) => {
                        return Err(WebMcpGateError::CanonicalJsonError(format!(
                            "integer literal '{token}' exceeds RFC 7493 I-JSON safe range [{MIN_IJSON_SAFE_INT}, {MAX_IJSON_SAFE_INT}]"
                        )));
                    }
                    Err(_) => {
                        // Overflowed i128 (e.g. > 39 digits) or malformed syntax; reject huge
                        // digit runs fail-closed before serde_json float fallback.
                        let digits_only = token.strip_prefix('-').unwrap_or(token);
                        if !digits_only.is_empty()
                            && digits_only.bytes().all(|d| d.is_ascii_digit())
                        {
                            return Err(WebMcpGateError::CanonicalJsonError(format!(
                                "integer literal '{token}' exceeds RFC 7493 I-JSON safe range [{MIN_IJSON_SAFE_INT}, {MAX_IJSON_SAFE_INT}]"
                            )));
                        }
                    }
                }
            }
            continue;
        }

        i += 1;
    }

    Ok(())
}

/// Streaming `serde::de::Visitor` enforcing bounded container depth, duplicate-key rejection at
/// every object level, NUL-free object member names, and optional RFC 7493 `±(2^53 - 1)` safe
/// integer bounds (`RT-48`, `SOTA-05`).
struct StrictIJsonVisitor {
    current_depth: usize,
    max_depth: usize,
    enforce_safe_int: bool,
}

impl<'de> DeserializeSeed<'de> for StrictIJsonVisitor {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictIJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict RFC 7493 I-JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if self.enforce_safe_int && !(MIN_IJSON_SAFE_INT..=MAX_IJSON_SAFE_INT).contains(&v) {
            return Err(E::custom(format!(
                "integer {v} exceeds RFC 7493 I-JSON safe range [{MIN_IJSON_SAFE_INT}, {MAX_IJSON_SAFE_INT}]"
            )));
        }
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if self.enforce_safe_int && v > MAX_IJSON_SAFE_UINT {
            return Err(E::custom(format!(
                "unsigned integer {v} exceeds RFC 7493 I-JSON safe maximum {MAX_IJSON_SAFE_UINT}"
            )));
        }
        Ok(Value::Number(v.into()))
    }

    fn visit_i128<E>(self, v: i128) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(format!(
            "128-bit integer {v} exceeds RFC 7493 / JCS integer bounds"
        )))
    }

    fn visit_u128<E>(self, v: u128) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(format!(
            "128-bit unsigned integer {v} exceeds RFC 7493 / JCS integer bounds"
        )))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !v.is_finite() {
            return Err(E::custom(
                "non-finite floating-point number rejected in I-JSON / JCS",
            ));
        }
        if self.enforce_safe_int && v.abs() > MAX_IJSON_SAFE_F64 {
            return Err(E::custom(format!(
                "floating-point number {v} exceeds RFC 7493 I-JSON safe magnitude ±(2^53 - 1)"
            )));
        }
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number rejected"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.current_depth.saturating_add(1);
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "JSON array nesting depth {next_depth} exceeds maximum allowed depth {}",
                self.max_depth
            )));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictIJsonVisitor {
            current_depth: next_depth,
            max_depth: self.max_depth,
            enforce_safe_int: self.enforce_safe_int,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map_access: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.current_depth.saturating_add(1);
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "JSON object nesting depth {next_depth} exceeds maximum allowed depth {}",
                self.max_depth
            )));
        }
        let mut map = serde_json::Map::new();
        while let Some(key) = map_access.next_key::<String>()? {
            if key.contains('\0') {
                return Err(de::Error::custom(
                    "RFC 7493 I-JSON forbids NUL (U+0000) bytes in object member names",
                ));
            }
            if map.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "RFC 7493 I-JSON duplicate object key '{key}' rejected"
                )));
            }
            let val = map_access.next_value_seed(StrictIJsonVisitor {
                current_depth: next_depth,
                max_depth: self.max_depth,
                enforce_safe_int: self.enforce_safe_int,
            })?;
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }
}

fn parse_json_with_visitor(
    raw: &str,
    max_depth: usize,
    enforce_safe_int: bool,
) -> Result<Value, WebMcpGateError> {
    if enforce_safe_int {
        prescan_strict_ijson_numbers(raw)?;
    }
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let visitor = StrictIJsonVisitor {
        current_depth: 0,
        max_depth,
        enforce_safe_int,
    };
    let value = visitor
        .deserialize(&mut deserializer)
        .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;
    Ok(value)
}

/// Parses raw JSON strictly according to RFC 7493 I-JSON (`SOTA-05`, `RT-48`):
/// - Rejects duplicate object keys at **any** nesting depth (including `\uXXXX`-escaped aliases),
/// - Rejects NUL (`U+0000`) bytes inside object member names,
/// - Rejects container nesting depth `> max_depth` during streaming deserialization,
/// - Rejects integers outside IEEE-754 binary64 safe bounds `[-(2^53 - 1), +(2^53 - 1)]`
///   (`±9_007_199_254_740_991`), and
/// - Rejects trailing non-whitespace tokens or unpaired UTF-16 surrogates.
pub fn parse_strict_ijson(raw: &str, max_depth: usize) -> Result<Value, WebMcpGateError> {
    parse_json_with_visitor(raw, max_depth, true)
}

/// Byte-slice entrypoint for [`parse_strict_ijson`], rejecting non-UTF-8 sequences fail-closed (`SOTA-05`).
pub fn parse_strict_ijson_slice(raw: &[u8], max_depth: usize) -> Result<Value, WebMcpGateError> {
    let text = core::str::from_utf8(raw).map_err(|e| {
        WebMcpGateError::CanonicalJsonError(format!("invalid UTF-8 in I-JSON payload: {e}"))
    })?;
    parse_strict_ijson(text, max_depth)
}

/// Validates an already-parsed [`serde_json::Value`] tree against RFC 7493 I-JSON depth (`<= max_depth`),
/// NUL-free object member names, finite numbers, and `±(2^53 - 1)` safe-integer bounds (`SOTA-05`).
pub fn validate_strict_ijson_value(value: &Value, max_depth: usize) -> Result<(), WebMcpGateError> {
    fn walk(v: &Value, depth: usize, max_depth: usize) -> Result<(), WebMcpGateError> {
        match v {
            Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    if !(MIN_IJSON_SAFE_INT..=MAX_IJSON_SAFE_INT).contains(&i) {
                        return Err(WebMcpGateError::CanonicalJsonError(format!(
                            "integer {i} exceeds RFC 7493 I-JSON safe range [{MIN_IJSON_SAFE_INT}, {MAX_IJSON_SAFE_INT}]"
                        )));
                    }
                    Ok(())
                } else if let Some(u) = n.as_u64() {
                    if u > MAX_IJSON_SAFE_UINT {
                        return Err(WebMcpGateError::CanonicalJsonError(format!(
                            "unsigned integer {u} exceeds RFC 7493 I-JSON safe maximum {MAX_IJSON_SAFE_UINT}"
                        )));
                    }
                    Ok(())
                } else if let Some(f) = n.as_f64() {
                    if !f.is_finite() {
                        return Err(WebMcpGateError::CanonicalJsonError(
                            "non-finite floating-point number rejected in I-JSON".to_string(),
                        ));
                    }
                    if f.abs() > MAX_IJSON_SAFE_F64 {
                        return Err(WebMcpGateError::CanonicalJsonError(format!(
                            "floating-point number {f} exceeds RFC 7493 I-JSON safe magnitude ±(2^53 - 1)"
                        )));
                    }
                    Ok(())
                } else {
                    Err(WebMcpGateError::CanonicalJsonError(
                        "JSON number exceeds RFC 7493 I-JSON bounds".to_string(),
                    ))
                }
            }
            Value::Array(arr) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > max_depth {
                    return Err(WebMcpGateError::CanonicalJsonError(format!(
                        "JSON array nesting depth {next_depth} exceeds maximum allowed depth {max_depth}"
                    )));
                }
                for item in arr {
                    walk(item, next_depth, max_depth)?;
                }
                Ok(())
            }
            Value::Object(map) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > max_depth {
                    return Err(WebMcpGateError::CanonicalJsonError(format!(
                        "JSON object nesting depth {next_depth} exceeds maximum allowed depth {max_depth}"
                    )));
                }
                for (k, child) in map {
                    if k.contains('\0') {
                        return Err(WebMcpGateError::CanonicalJsonError(
                            "RFC 7493 I-JSON forbids NUL (U+0000) bytes in object member names"
                                .to_string(),
                        ));
                    }
                    walk(child, next_depth, max_depth)?;
                }
                Ok(())
            }
        }
    }
    walk(value, 0, max_depth)
}

/// Parses raw JSON with duplicate-key rejection, NUL-key rejection, and `depth <= MAX_JCS_DEPTH`,
/// then serializes deterministic RFC 8785 JCS UTF-8 bytes (exact 64-bit integer mode, `RT-48`).
pub fn canonicalize_jcs_str(raw: &str) -> Result<Vec<u8>, WebMcpGateError> {
    let value = parse_json_with_visitor(raw, MAX_JCS_DEPTH, false)?;
    canonicalize_jcs_value(&value)
}

/// Parses raw JSON via [`parse_strict_ijson`] (`depth <= MAX_JCS_DEPTH`, duplicate-key & NUL-key
/// rejection, RFC 7493 `±(2^53 - 1)` safe integers) and emits RFC 8785 JCS UTF-8 bytes (`SOTA-05`).
pub fn canonicalize_jcs_str_ijson_strict(raw: &str) -> Result<Vec<u8>, WebMcpGateError> {
    let value = parse_strict_ijson(raw, MAX_JCS_DEPTH)?;
    canonicalize_jcs_value_ijson_strict(&value)
}

/// Serializes an arbitrary [`serde_json::Value`] into deterministic RFC 8785 JCS UTF-8 bytes,
/// enforcing [`MAX_JCS_DEPTH`] (`32`) fail-closed (`RT-48`).
pub fn canonicalize_jcs_value(value: &Value) -> Result<Vec<u8>, WebMcpGateError> {
    let mut out = Vec::with_capacity(128);
    write_jcs_value(value, &mut out, 0, false)?;
    Ok(out)
}

/// Serializes a [`serde_json::Value`] into RFC 8785 JCS UTF-8 bytes while enforcing [`MAX_JCS_DEPTH`],
/// NUL-free object keys, and RFC 7493 `±(2^53 - 1)` safe integers for V8/cross-runtime parity (`RT-48`, `SOTA-05`).
pub fn canonicalize_jcs_value_ijson_strict(value: &Value) -> Result<Vec<u8>, WebMcpGateError> {
    let mut out = Vec::with_capacity(128);
    write_jcs_value(value, &mut out, 0, true)?;
    Ok(out)
}

/// Converts any [`serde::Serialize`] type into deterministic RFC 8785 JCS UTF-8 bytes.
pub fn canonicalize_jcs<T: Serialize + ?Sized>(item: &T) -> Result<Vec<u8>, WebMcpGateError> {
    let value = serde_json::to_value(item)
        .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;
    canonicalize_jcs_value(&value)
}

/// Converts any [`serde::Serialize`] type into deterministic RFC 8785 JCS UTF-8 bytes while
/// enforcing [`MAX_JCS_DEPTH`], NUL-free object keys, and RFC 7493 `±(2^53 - 1)` (`±9_007_199_254_740_991`)
/// safe integers for cross-runtime ECMAScript/V8 parity (`RT-48`, `SOTA-05`).
pub fn canonicalize_jcs_ijson_strict<T: Serialize + ?Sized>(
    item: &T,
) -> Result<Vec<u8>, WebMcpGateError> {
    let value = serde_json::to_value(item)
        .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;
    canonicalize_jcs_value_ijson_strict(&value)
}

/// Computes the 64-character lowercase hex BLAKE3 digest over the RFC 8785 JCS canonical bytes of `item`.
pub fn jcs_blake3_hex<T: Serialize + ?Sized>(item: &T) -> Result<String, WebMcpGateError> {
    let bytes = canonicalize_jcs(item)?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

/// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS canonical bytes of `item`.
pub fn jcs_sha256_hex<T: Serialize + ?Sized>(item: &T) -> Result<String, WebMcpGateError> {
    let bytes = canonicalize_jcs(item)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

fn write_jcs_value(
    value: &Value,
    out: &mut Vec<u8>,
    depth: usize,
    enforce_ijson_strict: bool,
) -> Result<(), WebMcpGateError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => write_jcs_number(num, out, enforce_ijson_strict)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_JCS_DEPTH {
                return Err(WebMcpGateError::CanonicalJsonError(format!(
                    "JCS array nesting depth {next_depth} exceeds MAX_JCS_DEPTH ({MAX_JCS_DEPTH})"
                )));
            }
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out, next_depth, enforce_ijson_strict)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_JCS_DEPTH {
                return Err(WebMcpGateError::CanonicalJsonError(format!(
                    "JCS object nesting depth {next_depth} exceeds MAX_JCS_DEPTH ({MAX_JCS_DEPTH})"
                )));
            }
            out.push(b'{');
            if map.len() <= 1 {
                for (idx, (key, val)) in map.iter().enumerate() {
                    write_jcs_object_entry(idx, key, val, out, next_depth, enforce_ijson_strict)?;
                }
            } else {
                // RFC 8785 §3.2.3 fast path: for valid UTF-8 strings containing only BMP scalars
                // (no 4-byte UTF-8 lead byte >= 0xF0), UTF-8 byte order equals UTF-16 code-unit
                // order. Checking `already_sorted` also keeps the fast path sound if downstream
                // feature unification enables `serde_json/preserve_order` (`IndexMap`).
                let mut all_bmp_and_sorted = true;
                let mut prev: Option<&str> = None;
                for k in map.keys() {
                    if k.as_bytes().iter().any(|&b| b >= 0xF0)
                        || prev.is_some_and(|p| p >= k.as_str())
                    {
                        all_bmp_and_sorted = false;
                        break;
                    }
                    prev = Some(k.as_str());
                }

                if all_bmp_and_sorted {
                    for (idx, (key, val)) in map.iter().enumerate() {
                        write_jcs_object_entry(
                            idx,
                            key,
                            val,
                            out,
                            next_depth,
                            enforce_ijson_strict,
                        )?;
                    }
                } else {
                    let mut entries: Vec<(&str, &Value)> =
                        map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                    // RFC 8785 §3.2.3: Sort object member names by UTF-16 code units.
                    entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                    for (idx, (key, val)) in entries.iter().enumerate() {
                        write_jcs_object_entry(
                            idx,
                            key,
                            val,
                            out,
                            next_depth,
                            enforce_ijson_strict,
                        )?;
                    }
                }
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_object_entry(
    idx: usize,
    key: &str,
    val: &Value,
    out: &mut Vec<u8>,
    next_depth: usize,
    enforce_ijson_strict: bool,
) -> Result<(), WebMcpGateError> {
    if enforce_ijson_strict && key.contains('\0') {
        return Err(WebMcpGateError::CanonicalJsonError(
            "RFC 7493 I-JSON forbids NUL (U+0000) bytes in object member names".to_string(),
        ));
    }
    if idx > 0 {
        out.push(b',');
    }
    write_jcs_string(key, out);
    out.push(b':');
    write_jcs_value(val, out, next_depth, enforce_ijson_strict)
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.reserve(s.len() + 2);
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let escaped: Option<&[u8]> = match b {
            0x08 => Some(b"\\b"),
            0x09 => Some(b"\\t"),
            0x0A => Some(b"\\n"),
            0x0C => Some(b"\\f"),
            0x0D => Some(b"\\r"),
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x00..=0x1F => None,
            _ => continue,
        };
        if start < i {
            out.extend_from_slice(&bytes[start..i]);
        }
        if let Some(esc) = escaped {
            out.extend_from_slice(esc);
        } else {
            let hi = HEX_LOWER[usize::from(b >> 4)];
            let lo = HEX_LOWER[usize::from(b & 0x0F)];
            out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
        }
        start = i + 1;
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
    out.push(b'"');
}

fn write_jcs_number(
    num: &serde_json::Number,
    out: &mut Vec<u8>,
    enforce_ijson_strict: bool,
) -> Result<(), WebMcpGateError> {
    if let Some(i) = num.as_i64() {
        if enforce_ijson_strict && !(MIN_IJSON_SAFE_INT..=MAX_IJSON_SAFE_INT).contains(&i) {
            return Err(WebMcpGateError::CanonicalJsonError(format!(
                "integer {i} exceeds RFC 7493 I-JSON safe range [{MIN_IJSON_SAFE_INT}, {MAX_IJSON_SAFE_INT}]"
            )));
        }
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        if enforce_ijson_strict && u > MAX_IJSON_SAFE_UINT {
            return Err(WebMcpGateError::CanonicalJsonError(format!(
                "unsigned integer {u} exceeds RFC 7493 I-JSON safe maximum {MAX_IJSON_SAFE_UINT}"
            )));
        }
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    if let Some(f) = num.as_f64() {
        if enforce_ijson_strict && (!f.is_finite() || f.abs() > MAX_IJSON_SAFE_F64) {
            return Err(WebMcpGateError::CanonicalJsonError(format!(
                "floating-point number {f} exceeds RFC 7493 I-JSON safe magnitude ±(2^53 - 1)"
            )));
        }
        return format_ecmascript_f64(f, out);
    }
    Err(WebMcpGateError::CanonicalJsonError(format!(
        "unsupported or non-finite JSON number '{num}'"
    )))
}

/// Formats an IEEE 754 `f64` according to ECMA-262 §7.1.12.1 (`Number::toString`) as required by
/// RFC 8785 §3.2.2.3.
pub fn format_ecmascript_f64(value: f64, out: &mut Vec<u8>) -> Result<(), WebMcpGateError> {
    if !value.is_finite() {
        return Err(WebMcpGateError::CanonicalJsonError(
            "non-finite number (NaN or Infinity) is forbidden in RFC 8785 JCS".to_string(),
        ));
    }
    if value == 0.0 {
        out.push(b'0');
        return Ok(());
    }

    let abs_val = if value < 0.0 {
        out.push(b'-');
        -value
    } else {
        value
    };

    let sci = format!("{abs_val:e}");
    let Some((mantissa, exp_str)) = sci.split_once('e') else {
        return Err(WebMcpGateError::CanonicalJsonError(format!(
            "unexpected scientific notation '{sci}'"
        )));
    };
    let exp: i32 = exp_str.parse().map_err(|_| {
        WebMcpGateError::CanonicalJsonError(format!("invalid float exponent '{exp_str}'"))
    })?;

    let mut digits: Vec<u8> = mantissa.bytes().filter(|&b| b != b'.').collect();
    while digits.len() > 1 && digits.last() == Some(&b'0') {
        digits.pop();
    }

    let k = i32::try_from(digits.len()).map_err(|_| {
        WebMcpGateError::CanonicalJsonError("float significand length overflow".to_string())
    })?;
    let n = exp + 1;

    if k <= n && n <= 21 {
        out.extend_from_slice(&digits);
        let trailing_zeros = usize::try_from(n - k).unwrap_or(0);
        out.resize(out.len() + trailing_zeros, b'0');
    } else if 0 < n && n <= 21 {
        let split_at = usize::try_from(n).unwrap_or(0);
        if let (Some(int_part), Some(frac_part)) = (digits.get(..split_at), digits.get(split_at..))
        {
            out.extend_from_slice(int_part);
            out.push(b'.');
            out.extend_from_slice(frac_part);
        }
    } else if -6 < n && n <= 0 {
        out.extend_from_slice(b"0.");
        let leading_zeros = usize::try_from(-n).unwrap_or(0);
        out.resize(out.len() + leading_zeros, b'0');
        out.extend_from_slice(&digits);
    } else {
        if let Some((&first, rest)) = digits.split_first() {
            out.push(first);
            if !rest.is_empty() {
                out.push(b'.');
                out.extend_from_slice(rest);
            }
        }
        out.push(b'e');
        if exp >= 0 {
            out.push(b'+');
        }
        out.extend_from_slice(exp.to_string().as_bytes());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn sorts_object_keys_by_utf16_code_units_including_non_bmp_surrogates()
    -> Result<(), WebMcpGateError> {
        // RFC 8785 §3.2.3 normative sorting vector:
        // U+1F600 (UTF-16: 0xD83D 0xDE00) MUST sort BEFORE U+FB33 (UTF-16: 0xFB33) and U+E000,
        // even though in UTF-8 0xF0 (U+1F600) > 0xEF (U+FB33 / U+E000).
        let input = json!({
            "\u{FB33}": "hebrew_dalet_dagesh",
            "\u{1F600}": "emoji_grinning_face",
            "\u{E000}": "private_use_bmp",
            "\u{20AC}": "euro_sign",
            "\u{00F6}": "latin_o_diaeresis",
            "a": "ascii_a",
            "800": "num_800",
            "10": "num_10",
            "1": "num_1",
            "\r": "cr"
        });

        let canonical = canonicalize_jcs_value(&input)?;
        let as_str = std::str::from_utf8(&canonical)
            .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;

        let expected = concat!(
            "{\"\\r\":\"cr\",",
            "\"1\":\"num_1\",",
            "\"10\":\"num_10\",",
            "\"800\":\"num_800\",",
            "\"a\":\"ascii_a\",",
            "\"\u{00F6}\":\"latin_o_diaeresis\",",
            "\"\u{20AC}\":\"euro_sign\",",
            "\"\u{1F600}\":\"emoji_grinning_face\",",
            "\"\u{E000}\":\"private_use_bmp\",",
            "\"\u{FB33}\":\"hebrew_dalet_dagesh\"}"
        );
        assert_eq!(as_str, expected);
        Ok(())
    }

    #[test]
    fn normalizes_ecmascript_numbers_and_rejects_non_finite_floats() -> Result<(), WebMcpGateError>
    {
        let raw: Value = serde_json::from_str(
            r#"[0.0, -0.0, 100.0, 4.50, 2e-3, 0.000001, 0.0000001, 1e20, 1e21, 333333333.33333329, -12.34]"#,
        )
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

        let canonical = canonicalize_jcs_value(&raw)?;
        let as_str = std::str::from_utf8(&canonical)
            .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;

        assert_eq!(
            as_str,
            "[0,0,100,4.5,0.002,0.000001,1e-7,100000000000000000000,1e+21,333333333.3333333,-12.34]"
        );

        let mut buf = Vec::new();
        assert!(matches!(
            format_ecmascript_f64(f64::NAN, &mut buf),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        assert!(matches!(
            format_ecmascript_f64(f64::INFINITY, &mut buf),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        assert!(matches!(
            format_ecmascript_f64(f64::NEG_INFINITY, &mut buf),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        Ok(())
    }

    #[test]
    fn escapes_control_characters_per_rfc8785_and_preserves_solidus() -> Result<(), WebMcpGateError>
    {
        let input = json!({
            "ctrl": "\u{0000}\u{0008}\u{0009}\u{000A}\u{000B}\u{000C}\u{000D}\u{001F}\"/\\"
        });
        let canonical = canonicalize_jcs(&input)?;
        let as_str = std::str::from_utf8(&canonical)
            .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;

        assert_eq!(as_str, r#"{"ctrl":"\u0000\b\t\n\u000b\f\r\u001f\"/\\"}"#);
        Ok(())
    }

    #[test]
    fn produces_identical_blake3_and_sha256_digests_across_key_permutations()
    -> Result<(), WebMcpGateError> {
        let a: Value =
            serde_json::from_str(r#"{"currency":"USD","amountMinor":15000,"items":[1,2]}"#)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let b: Value = serde_json::from_str(
            "{\n  \"items\": [ 1, 2.0 ],\n  \"amountMinor\": 15000.0,\n  \"currency\": \"USD\"\n}",
        )
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

        let b3_a = jcs_blake3_hex(&a)?;
        let b3_b = jcs_blake3_hex(&b)?;
        let s256_a = jcs_sha256_hex(&a)?;
        let s256_b = jcs_sha256_hex(&b)?;

        assert_eq!(b3_a, b3_b);
        assert_eq!(s256_a, s256_b);
        assert_eq!(b3_a.len(), 64);
        assert_eq!(s256_a.len(), 64);
        Ok(())
    }

    #[test]
    fn canonicalizes_64bit_integer_bounds_and_json_literals() -> Result<(), WebMcpGateError> {
        let input = json!({
            "boolFalse": false,
            "boolTrue": true,
            "emptyArr": [],
            "emptyObj": {},
            "i64Min": i64::MIN,
            "nullVal": null,
            "u64Max": u64::MAX
        });
        let bytes = canonicalize_jcs(&input)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;
        assert_eq!(
            text,
            r#"{"boolFalse":false,"boolTrue":true,"emptyArr":[],"emptyObj":{},"i64Min":-9223372036854775808,"nullVal":null,"u64Max":18446744073709551615}"#
        );
        Ok(())
    }

    #[test]
    fn rt48_sota05_rejects_duplicate_keys_nul_keys_trailing_tokens_and_depth_above_32()
    -> Result<(), WebMcpGateError> {
        // 1. Duplicate keys rejected at root, nested object, array-of-objects, and via \uXXXX escapes.
        for dup_payload in [
            r#"{"amount":100,"amount":999999}"#,
            r#"{"outer":{"role":"user","role":"admin"}}"#,
            r#"{"items":[{"id":1},{"k":"v","k":"shadow"}]}"#,
            r#"{"role":"user","\u0072ole":"admin"}"#,
        ] {
            assert!(
                matches!(
                    parse_strict_ijson(dup_payload, MAX_JCS_DEPTH),
                    Err(WebMcpGateError::CanonicalJsonError(_))
                ),
                "expected duplicate-key payload to fail closed: {dup_payload}"
            );
            assert!(
                matches!(
                    canonicalize_jcs_str(dup_payload),
                    Err(WebMcpGateError::CanonicalJsonError(_))
                ),
                "expected canonicalize_jcs_str to reject duplicate keys: {dup_payload}"
            );
        }

        // 2. NUL bytes in object member names rejected in both raw strings and programmatic Value maps.
        let nul_key_raw = r#"{"bad\u0000key": 1}"#;
        assert!(matches!(
            parse_strict_ijson(nul_key_raw, MAX_JCS_DEPTH),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        assert!(matches!(
            canonicalize_jcs_str(nul_key_raw),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        let mut prog_nul_map = serde_json::Map::new();
        prog_nul_map.insert("a\0b".to_string(), Value::from(1));
        assert!(matches!(
            canonicalize_jcs_ijson_strict(&Value::Object(prog_nul_map)),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));

        // 3. Trailing garbage rejected.
        assert!(matches!(
            parse_strict_ijson(r#"{"ok":true} {"smuggled":1}"#, MAX_JCS_DEPTH),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));

        // 4. Container depth 32 passes; depth 33 fails closed on BOTH raw JSON and programmatic Value trees!
        let raw_depth_32 = format!(
            "{}0{}",
            "[".repeat(MAX_JCS_DEPTH),
            "]".repeat(MAX_JCS_DEPTH)
        );
        assert!(parse_strict_ijson(&raw_depth_32, MAX_JCS_DEPTH).is_ok());
        assert!(canonicalize_jcs_str(&raw_depth_32).is_ok());

        let raw_depth_33 = format!(
            "{}0{}",
            "[".repeat(MAX_JCS_DEPTH + 1),
            "]".repeat(MAX_JCS_DEPTH + 1)
        );
        assert!(matches!(
            parse_strict_ijson(&raw_depth_33, MAX_JCS_DEPTH),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        assert!(matches!(
            canonicalize_jcs_str(&raw_depth_33),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));

        // Build programmatic depth-32 and depth-33 `Value` trees directly in memory (bypassing parser).
        let mut tree_32 = Value::Null;
        for _ in 0..MAX_JCS_DEPTH {
            tree_32 = Value::Array(vec![tree_32]);
        }
        assert!(canonicalize_jcs_value(&tree_32).is_ok());

        let tree_33 = Value::Array(vec![tree_32]);
        assert!(matches!(
            canonicalize_jcs_value(&tree_33),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));

        let mut obj_tree_32 = Value::Bool(true);
        for _ in 0..MAX_JCS_DEPTH {
            let mut m = serde_json::Map::new();
            m.insert("n".to_string(), obj_tree_32);
            obj_tree_32 = Value::Object(m);
        }
        assert!(canonicalize_jcs_value(&obj_tree_32).is_ok());
        let mut outer_33 = serde_json::Map::new();
        outer_33.insert("n".to_string(), obj_tree_32);
        assert!(matches!(
            canonicalize_jcs_value(&Value::Object(outer_33)),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));

        Ok(())
    }

    #[test]
    fn rt48_sota05_enforces_rfc7493_ieee754_safe_integer_bounds_for_v8_parity()
    -> Result<(), WebMcpGateError> {
        // Exact ±(2^53 - 1) boundaries succeed in strict I-JSON mode.
        let safe_raw = r#"{"maxSafe":9007199254740991,"minSafe":-9007199254740991,"zero":0}"#;
        let parsed = parse_strict_ijson(safe_raw, MAX_JCS_DEPTH)?;
        assert_eq!(parsed["maxSafe"], json!(MAX_IJSON_SAFE_INT));
        assert_eq!(parsed["minSafe"], json!(MIN_IJSON_SAFE_INT));

        let canonical_safe = canonicalize_jcs_str_ijson_strict(safe_raw)?;
        assert_eq!(
            std::str::from_utf8(&canonical_safe)
                .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?,
            r#"{"maxSafe":9007199254740991,"minSafe":-9007199254740991,"zero":0}"#
        );
        assert_eq!(canonicalize_jcs_ijson_strict(&parsed)?, canonical_safe);

        // ±2^53 (±9_007_199_254_740_992), 2^53 + 1 (9_007_199_254_740_993), i64::MIN, and u64::MAX
        // MUST fail closed in RFC 7493 strict I-JSON mode (preventing V8 vs Rust JCS digest splits)!
        for unsafe_raw in [
            r#"{"n":9007199254740992}"#,
            r#"{"n":9007199254740993}"#,
            r#"{"n":-9007199254740992}"#,
            r#"{"n":18446744073709551615}"#,
            r#"{"n":-9223372036854775808}"#,
        ] {
            assert!(
                matches!(
                    parse_strict_ijson(unsafe_raw, MAX_JCS_DEPTH),
                    Err(WebMcpGateError::CanonicalJsonError(_))
                ),
                "expected parse_strict_ijson to reject >2^53-1 integer: {unsafe_raw}"
            );
            assert!(
                matches!(
                    canonicalize_jcs_str_ijson_strict(unsafe_raw),
                    Err(WebMcpGateError::CanonicalJsonError(_))
                ),
                "expected canonicalize_jcs_str_ijson_strict to reject >2^53-1 integer: {unsafe_raw}"
            );
        }

        assert!(matches!(
            canonicalize_jcs_ijson_strict(&json!({ "unsafePos": 9_007_199_254_740_992_i64 })),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        assert!(matches!(
            canonicalize_jcs_ijson_strict(&json!({ "unsafeNeg": -9_007_199_254_740_992_i64 })),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        assert!(matches!(
            canonicalize_jcs_ijson_strict(&json!({ "u64Max": u64::MAX })),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));

        Ok(())
    }

    #[test]
    fn bmp_fast_path_matches_utf16_sort_and_enforces_strict_nul_key_rejection()
    -> Result<(), WebMcpGateError> {
        let bmp_obj = json!({
            "\u{FB33}": 1,
            "\u{E000}": 2,
            "\u{20AC}": 3,
            "\u{00F6}": 4,
            "z": 5,
            "a": 6,
            "10": 7,
            "1": 8,
            "\r": 9
        });
        let fast = canonicalize_jcs_value(&bmp_obj)?;

        // Reference UTF-16 sort serialization for differential check.
        let Some(map) = bmp_obj.as_object() else {
            return Err(WebMcpGateError::CanonicalJsonError(
                "expected object".to_string(),
            ));
        };
        let mut entries: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
        entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
        let mut ref_out = Vec::new();
        ref_out.push(b'{');
        for (idx, (k, v)) in entries.iter().enumerate() {
            write_jcs_object_entry(idx, k, v, &mut ref_out, 1, false)?;
        }
        ref_out.push(b'}');
        assert_eq!(fast, ref_out);

        // Strict I-JSON NUL key rejection on single-key, BMP multi-key, and non-BMP multi-key paths.
        for bad in [
            json!({ "k\0": 1 }),
            json!({ "a": 1, "k\0": 2 }),
            json!({ "\u{1F600}": 1, "k\0": 2 }),
        ] {
            assert!(matches!(
                canonicalize_jcs_ijson_strict(&bad),
                Err(WebMcpGateError::CanonicalJsonError(_))
            ));
        }

        // Empty object and single-key object fast paths.
        assert_eq!(canonicalize_jcs_value(&json!({}))?, b"{}");
        assert_eq!(
            canonicalize_jcs_value(&json!({"only": true}))?,
            b"{\"only\":true}"
        );
        Ok(())
    }

    #[test]
    fn write_jcs_string_escapes_all_control_chars_quotes_backslashes_and_preserves_utf8() {
        let mut out = Vec::new();
        write_jcs_string("", &mut out);
        assert_eq!(out, b"\"\"");

        out.clear();
        write_jcs_string("plain-ascii-123", &mut out);
        assert_eq!(out, b"\"plain-ascii-123\"");

        out.clear();
        write_jcs_string("€🦀\"\\end", &mut out);
        assert_eq!(out, "\"€🦀\\\"\\\\end\"".as_bytes());

        // Verify every C0 control byte 0x00..=0x1F matches RFC 8785 escaping.
        let mut all_ctrl = String::new();
        for b in 0x00_u8..=0x1F {
            all_ctrl.push(char::from(b));
        }
        out.clear();
        write_jcs_string(&all_ctrl, &mut out);
        let expected = concat!(
            "\"",
            "\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007",
            "\\b\\t\\n\\u000b\\f\\r\\u000e\\u000f",
            "\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017",
            "\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f",
            "\""
        );
        assert_eq!(out, expected.as_bytes());
    }

    #[test]
    fn rt2_25_enforces_strict_ijson_lexical_and_float_safe_closure() -> Result<(), WebMcpGateError>
    {
        // Reject > u64::MAX, < i64::MIN, > 2^53-1 float literals, and scientific exponents > 2^53-1.
        for unsafe_json in [
            r#"{"n":18446744073709551616}"#,
            r#"{"n":18446744073709551617}"#,
            r#"{"n":-9223372036854775809}"#,
            r#"{"n":9999999999999999999999999999999999999999}"#,
            r#"{"n":9007199254740992}"#,
            r#"{"n":-9007199254740992}"#,
            r#"{"n":9007199254740992.0}"#,
            r#"{"n":9007199254740993.0}"#,
            r#"{"n":-9007199254740992.0}"#,
            r#"{"n":9007199254740991.5}"#,
            r#"{"n":1e20}"#,
            r#"{"n":-1e21}"#,
        ] {
            assert!(
                matches!(
                    parse_strict_ijson(unsafe_json, MAX_JCS_DEPTH),
                    Err(WebMcpGateError::CanonicalJsonError(_))
                ),
                "expected parse_strict_ijson to reject {unsafe_json}"
            );
            assert!(
                matches!(
                    parse_strict_ijson_slice(unsafe_json.as_bytes(), MAX_JCS_DEPTH),
                    Err(WebMcpGateError::CanonicalJsonError(_))
                ),
                "expected parse_strict_ijson_slice to reject {unsafe_json}"
            );
            assert!(
                matches!(
                    canonicalize_jcs_str_ijson_strict(unsafe_json),
                    Err(WebMcpGateError::CanonicalJsonError(_))
                ),
                "expected canonicalize_jcs_str_ijson_strict to reject {unsafe_json}"
            );
        }

        // Already-parsed Value trees carrying floats > 2^53-1 must also fail closed.
        let unsafe_float_val = json!({"n": 9_007_199_254_740_992.0_f64});
        assert!(matches!(
            validate_strict_ijson_value(&unsafe_float_val, MAX_JCS_DEPTH),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));
        assert!(matches!(
            canonicalize_jcs_value_ijson_strict(&unsafe_float_val),
            Err(WebMcpGateError::CanonicalJsonError(_))
        ));

        // Exact ±(2^53-1) boundary + floats within safe magnitude satisfy JCS <-> Strict I-JSON closure.
        let safe_json = r#"{"a":9007199254740991,"b":-9007199254740991,"c":9007199254740991.0,"d":1e-7,"s":"99999999999999999999999999"}"#;
        let canonical_once = canonicalize_jcs_str_ijson_strict(safe_json)?;
        let canonical_str = std::str::from_utf8(&canonical_once)
            .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;
        let reparsed = parse_strict_ijson(canonical_str, MAX_JCS_DEPTH)?;
        validate_strict_ijson_value(&reparsed, MAX_JCS_DEPTH)?;
        let canonical_twice = canonicalize_jcs_value_ijson_strict(&reparsed)?;
        assert_eq!(canonical_once, canonical_twice);
        Ok(())
    }
}
