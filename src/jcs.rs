//! Pure-Rust RFC 8785 JSON Canonicalization Scheme (JCS).
//!
//! # Architectural Rationale & Decision Record
//! Standard `serde_json` serialization cannot be used directly for cryptographic hashing or
//! detached JWS signing (AP2 mandates, Google A2A v1.0 artifacts, and WebMCP rug-pull pinning)
//! for two protocol-breaking reasons:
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

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::WebMcpGateError;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Serializes an arbitrary [`serde_json::Value`] into deterministic RFC 8785 JCS UTF-8 bytes.
pub fn canonicalize_jcs_value(value: &Value) -> Result<Vec<u8>, WebMcpGateError> {
    let mut out = Vec::with_capacity(128);
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

/// Converts any [`serde::Serialize`] type into deterministic RFC 8785 JCS UTF-8 bytes.
pub fn canonicalize_jcs<T: Serialize + ?Sized>(item: &T) -> Result<Vec<u8>, WebMcpGateError> {
    let value = serde_json::to_value(item)
        .map_err(|e| WebMcpGateError::CanonicalJsonError(e.to_string()))?;
    canonicalize_jcs_value(&value)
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

fn write_jcs_value(value: &Value, out: &mut Vec<u8>) -> Result<(), WebMcpGateError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => write_jcs_number(num, out)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            // RFC 8785 §3.2.3: Sort object member names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (key, val)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(key, out);
                out.push(b':');
                write_jcs_value(val, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{0009}' => out.extend_from_slice(b"\\t"),
            '\u{000A}' => out.extend_from_slice(b"\\n"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\u{000D}' => out.extend_from_slice(b"\\r"),
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c if (c as u32) <= 0x001F => {
                let code = c as u8;
                let hi = HEX_LOWER[usize::from(code >> 4)];
                let lo = HEX_LOWER[usize::from(code & 0x0F)];
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn write_jcs_number(num: &serde_json::Number, out: &mut Vec<u8>) -> Result<(), WebMcpGateError> {
    if let Some(i) = num.as_i64() {
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    if let Some(f) = num.as_f64() {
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
}
