#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::Deserializer;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::WebMcpGateError;
use crate::policy::WebMcpGatePolicy;
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};
use crate::verified_kernel::{capabilities, mint_sanitized_output_envelope};

use super::markdown_exfil::neutralize_markdown_and_zero_html;
use super::secret_scrub::scrub_secrets_inner;
use super::{
    ADAPTIVE_BASE64_ESCALATION_MIN_BPS, AstSanitizeStats, ERROR_CHANNEL_SCRUB_LOOKAHEAD_BYTES,
    MAX_OUTPUT_JSON_DEPTH, MAX_RAW_OUTPUT_BYTE_CAP, MAX_UNTRUSTED_ERROR_CHANNEL_BYTES,
    MIN_RAW_OUTPUT_BYTE_CAP, SanitizedToolOutput, SanitizedWebMcpOutput, SpotlightingMode,
    SpotlightingNonce, is_invisible_or_bidi_char, score_heuristic_injection_risk_bps,
    strip_invisible_and_control_unicode, validate_value_against_output_schema,
};

// ============================================================================
// Depth-Bounded Parse-First JSON Deserializer & Decoded AST Sanitizer (`RT-09`)
// ============================================================================

/// Single-pass $O(N)$ lexical preflight verifying JSON container nesting depth `<= max_depth`
/// prior to allocating any [`serde_json::Value`] AST nodes.
fn preflight_json_nesting_depth(raw: &str, max_depth: usize) -> Result<usize, WebMcpGateError> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    let mut depth = 0usize;
    let mut peak_depth = 0usize;

    while let Some(&b) = bytes.get(i) {
        if in_string {
            if b == b'\\' {
                i = i.saturating_add(2);
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(WebMcpGateError::InvalidJson(format!(
                        "JSON output nesting depth ({depth}) exceeded maximum ({max_depth})"
                    )));
                }
                if depth > peak_depth {
                    peak_depth = depth;
                }
            }
            b'}' | b']' => {
                if depth == 0 {
                    return Err(WebMcpGateError::InvalidJson(
                        "unbalanced closing bracket in JSON output".to_string(),
                    ));
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }

    Ok(peak_depth)
}

struct DepthBoundedJsonSeed {
    current_depth: usize,
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for DepthBoundedJsonSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DepthBoundedJsonSeed {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a depth-bounded RFC 8259 JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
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
                "JSON array nesting depth ({next_depth}) exceeded maximum ({})",
                self.max_depth
            )));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(DepthBoundedJsonSeed {
            current_depth: next_depth,
            max_depth: self.max_depth,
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
                "JSON object nesting depth ({next_depth}) exceeded maximum ({})",
                self.max_depth
            )));
        }
        let mut map = serde_json::Map::new();
        while let Some(key) = map_access.next_key::<String>()? {
            if map.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key '{key}' rejected"
                )));
            }
            let val = map_access.next_value_seed(DepthBoundedJsonSeed {
                current_depth: next_depth,
                max_depth: self.max_depth,
            })?;
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }
}

/// Parses `raw` into a [`serde_json::Value`] enforcing `nesting_depth <= max_depth`, rejecting
/// duplicate object keys and trailing non-whitespace tokens (`RT-09`).
pub fn parse_depth_bounded_json(raw: &str, max_depth: usize) -> Result<Value, WebMcpGateError> {
    preflight_json_nesting_depth(raw, max_depth)?;
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let seed = DepthBoundedJsonSeed {
        current_depth: 0,
        max_depth,
    };
    let val = seed
        .deserialize(&mut deserializer)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    Ok(val)
}

/// Decodes JSON-style `\uXXXX` (including UTF-16 surrogate pairs `\uDB40\uDC61`) and `\/` escape
/// sequences inside unstructured plain-text / error strings so escape-encoded secrets (`ghp\u005f`)
/// or Plane-14 tags cannot slip through non-JSON text channels (`RT-09`, `RT-11`).
fn decode_json_like_escapes_in_plain_text(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes.get(i) == Some(&b'\\')
            && let Some(&next_b) = bytes.get(i + 1)
        {
            if next_b == b'/' {
                out.push('/');
                i += 2;
                continue;
            }
            // JS `\xXX` 2-hex-digit escape (`RT2-24`, e.g. `ghp\x5f...`).
            if next_b == b'x'
                && let Some(hex_slice) = bytes.get(i + 2..i + 4)
                && let Ok(hex2) = core::str::from_utf8(hex_slice)
                && hex2.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(byte_val) = u8::from_str_radix(hex2, 16)
            {
                out.push(char::from(byte_val));
                i += 4;
                continue;
            }
            // ES6 `\u{...}` braced Unicode codepoint escape (`RT2-24`, e.g. `\u{E0061}`, `\u{5f}`).
            if next_b == b'u'
                && bytes.get(i + 2) == Some(&b'{')
                && let Some(brace_tail) = bytes.get(i + 3..)
                && let Some(close_rel) = brace_tail.iter().take(8).position(|&b| b == b'}')
                && close_rel > 0
                && let Some(hex_bytes) = brace_tail.get(..close_rel)
                && let Ok(hex_str) = core::str::from_utf8(hex_bytes)
                && hex_str.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(cp) = u32::from_str_radix(hex_str, 16)
                && let Some(ch) = char::from_u32(cp)
            {
                out.push(ch);
                i += 3 + close_rel + 1;
                continue;
            }
            if next_b == b'u'
                && let Some(hex_slice) = bytes.get(i + 2..i + 6)
                && let Ok(hex4) = core::str::from_utf8(hex_slice)
                && hex4.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(code1) = u16::from_str_radix(hex4, 16)
            {
                // High UTF-16 surrogate (`0xD800..=0xDBFF`) paired with low surrogate (`0xDC00..=0xDFFF`)
                if (0xD800..=0xDBFF).contains(&code1)
                    && bytes.get(i + 6) == Some(&b'\\')
                    && bytes.get(i + 7) == Some(&b'u')
                    && let Some(hex_lo_slice) = bytes.get(i + 8..i + 12)
                    && let Ok(hex4_lo) = core::str::from_utf8(hex_lo_slice)
                    && hex4_lo.bytes().all(|b| b.is_ascii_hexdigit())
                    && let Ok(code2) = u16::from_str_radix(hex4_lo, 16)
                    && (0xDC00..=0xDFFF).contains(&code2)
                {
                    let combined =
                        0x1_0000 + ((u32::from(code1 - 0xD800)) << 10) + u32::from(code2 - 0xDC00);
                    if let Some(ch) = char::from_u32(combined) {
                        out.push(ch);
                        i += 12;
                        continue;
                    }
                } else if let Some(ch) = char::from_u32(u32::from(code1)) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }

        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn sanitize_decoded_scalar_string(raw: &str, stats: &mut AstSanitizeStats) -> String {
    let (stripped, stripped_count) = strip_invisible_and_control_unicode(raw);
    stats.stripped_invisible_chars = stats
        .stripped_invisible_chars
        .saturating_add(stripped_count);

    // Decoded AST string leaves are never raw JSON containers, so unclosed `-----BEGIN ` PEM
    // blocks always redact unconditionally to end-of-string (`stop_unclosed_pem_at_dquote = false`).
    let (scrubbed, mut spans, _) = scrub_secrets_inner(&stripped, false);
    stats.scrubbed_spans.append(&mut spans);

    let (neutralized, mut hazards) = neutralize_markdown_and_zero_html(&scrubbed);
    stats.neutralized_markdown_hazards.append(&mut hazards);

    neutralized
}

fn sanitize_json_ast_node(
    val: &mut Value,
    depth: usize,
    stats: &mut AstSanitizeStats,
) -> Result<(), WebMcpGateError> {
    if depth > MAX_OUTPUT_JSON_DEPTH {
        return Err(WebMcpGateError::InvalidJson(format!(
            "JSON AST sanitization depth ({depth}) exceeded maximum ({MAX_OUTPUT_JSON_DEPTH})"
        )));
    }
    match val {
        Value::String(s) => {
            *s = sanitize_decoded_scalar_string(s, stats);
        }
        Value::Array(arr) => {
            for item in arr {
                sanitize_json_ast_node(item, depth + 1, stats)?;
            }
        }
        Value::Object(map) => {
            let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            for (k, mut v) in entries {
                let clean_k = sanitize_decoded_scalar_string(&k, stats);
                sanitize_json_ast_node(&mut v, depth + 1, stats)?;
                if map.contains_key(&clean_k) {
                    return Err(WebMcpGateError::InvalidJson(format!(
                        "duplicate JSON object key '{clean_k}' after Unicode/HTML sanitization"
                    )));
                }
                map.insert(clean_k, v);
            }
        }
        _ => {}
    }
    Ok(())
}

/// Walks a decoded [`serde_json::Value`] AST in place (`depth <= MAX_OUTPUT_JSON_DEPTH`), applying
/// invisible/Bidi/control stripping, linear secret scrubbing, and CommonMark + Zero-HTML
/// neutralization to every object key and string leaf (`RT-09`).
///
/// Fails closed with [`WebMcpGateError::InvalidJson`] if `val` exceeds [`MAX_OUTPUT_JSON_DEPTH`]
/// or if stripping invisible characters causes two object keys to collide.
pub fn sanitize_json_ast_recursively(val: &mut Value) -> Result<AstSanitizeStats, WebMcpGateError> {
    let mut stats = AstSanitizeStats::default();
    sanitize_json_ast_node(val, 0, &mut stats)?;
    Ok(stats)
}

#[inline]
fn floor_utf8_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Truncates an already-sanitized UTF-8 string to at most `max_chars` Unicode scalar values without
/// cutting inside a `[REDACTED:...]` placeholder or an `&lt;`/`&gt;`/`&amp;` HTML entity.
fn truncate_sanitized_chars_safely(s: &str, max_chars: usize) -> String {
    let mut byte_end = s.len();
    for (count, (idx, _)) in s.char_indices().enumerate() {
        if count == max_chars {
            byte_end = idx;
            break;
        }
    }
    let slice = &s[..byte_end];

    // Do not slice mid-HTML-entity (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`).
    let entity_safe_end = if let Some(amp_rel) = slice.rfind('&')
        && slice.len().saturating_sub(amp_rel) <= 8
        && !slice[amp_rel..].contains(';')
    {
        amp_rel
    } else {
        slice.len()
    };
    let slice = &slice[..entity_safe_end];

    // Do not slice mid-redaction-tag (`[REDACTED:...]`).
    let tag_safe_end = if let Some(red_rel) = slice.rfind("[REDACTED:")
        && !slice[red_rel..].contains(']')
    {
        red_rel
    } else {
        slice.len()
    };

    let mut out = slice[..tag_safe_end].to_string();
    out.push_str("...[TRUNCATED]");
    out
}

fn truncate_sanitized_bytes_safely(s: &str, max_bytes: usize) -> String {
    const SUFFIX: &str = "...[TRUNCATED]";
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= SUFFIX.len() {
        return SUFFIX[..floor_utf8_char_boundary(SUFFIX, max_bytes)].to_string();
    }
    let budget = max_bytes - SUFFIX.len();
    let mut end = floor_utf8_char_boundary(s, budget);
    let slice = &s[..end];

    if let Some(amp_rel) = slice.rfind('&')
        && slice.len().saturating_sub(amp_rel) <= 8
        && !slice[amp_rel..].contains(';')
    {
        end = amp_rel;
    }
    let slice = &s[..end];
    if let Some(red_rel) = slice.rfind("[REDACTED:")
        && !slice[red_rel..].contains(']')
    {
        end = red_rel;
    }

    let mut out = String::with_capacity(end + SUFFIX.len());
    out.push_str(&s[..end]);
    out.push_str(SUFFIX);
    out
}

fn escape_xml_attr(raw: &str) -> String {
    let (clean, _) = strip_invisible_and_control_unicode(raw);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn apply_datamarking(text: &str, marker: char) -> Result<String, WebMcpGateError> {
    if is_invisible_or_bidi_char(marker)
        || is_any_control_char(marker)
        || marker.is_whitespace()
        || matches!(marker, '<' | '>')
    {
        return Err(WebMcpGateError::InvalidJson(
            "invalid SpotlightingMode::Datamarked marker character".to_string(),
        ));
    }
    let mut out = String::with_capacity(text.len().saturating_add(text.len() / 4));
    let mut at_token_start = true;
    for ch in text.chars() {
        if ch.is_whitespace() {
            out.push(ch);
            at_token_start = true;
        } else {
            if at_token_start {
                out.push(marker);
                at_token_start = false;
            }
            out.push(ch);
        }
    }
    Ok(out)
}

#[inline]
fn compute_max_raw_bytes(max_output_chars: usize) -> usize {
    max_output_chars
        .saturating_mul(6)
        .clamp(MIN_RAW_OUTPUT_BYTE_CAP, MAX_RAW_OUTPUT_BYTE_CAP)
}

/// Nonce-aware parse-first WebMCP output sanitization pipeline (`RT-09`, `SOTA-02`, `RT-32`).
///
/// Pipeline execution order:
/// 1. **Upfront Raw Byte Gate**: Rejects (`oversize_output_reject == true`) or truncates on a UTF-8
///    boundary when `raw_output.len() > max_raw_bytes` (`max_output_chars * 6`, clamped `8..=256 KiB`).
/// 2. **Depth-Bounded Parse-First JSON Decoding (`MAX_OUTPUT_JSON_DEPTH = 32`)**: Parses leading
///    `{`/`[` (and `"..."` JSON string literals or any `outputSchema`-governed output) via
///    [`parse_depth_bounded_json`], failing closed with [`WebMcpGateError::InvalidJson`] on corrupt
///    JSON or nesting depth `> 32`, and validating `output_schema` when provided.
/// 3. **In-Place Decoded AST Walk**: Strips invisible/Bidi/Variation-Selector/Plane-14-Tag/control
///    characters, scrubs secrets, and runs CommonMark + Zero-HTML neutralization on every decoded
///    object key and string leaf.
/// 4. **Re-Serialize, Budget & Spotlight**: Serializes via `serde_json::to_string`, enforces
///    `max_output_chars` without breaking JSON or HTML entities, asserts zero invisible/control
///    characters remain, and wraps `untrusted_content_hint` payloads in static or 128-bit nonce
///    spotlighting tags.
#[allow(clippy::too_many_arguments)]
pub fn sanitize_output_pipeline_with_nonce(
    origin: &str,
    tool_name: &str,
    raw_output: &str,
    output_schema: Option<&Value>,
    untrusted_content_hint: bool,
    spotlighting: SpotlightingMode,
    max_output_chars: usize,
    oversize_output_reject: bool,
    nonce: Option<&SpotlightingNonce>,
) -> Result<SanitizedToolOutput, WebMcpGateError> {
    // Stage 1: Upfront Raw Byte Gate prior to allocation/scanning (`RT-32`).
    let max_raw_bytes = compute_max_raw_bytes(max_output_chars);
    let (gated_input, upfront_byte_truncated) = if raw_output.len() > max_raw_bytes {
        if oversize_output_reject {
            let min_possible_chars = (raw_output.len() / 4).max(max_output_chars.saturating_add(1));
            return Err(WebMcpGateError::OutputBudgetExceeded {
                tool_name: tool_name.to_string(),
                actual_chars: min_possible_chars,
                max_chars: max_output_chars,
            });
        }
        let cut = floor_utf8_char_boundary(raw_output, max_raw_bytes);
        (&raw_output[..cut], true)
    } else {
        (raw_output, false)
    };

    let trimmed = gated_input.trim_matches(|c: char| c.is_ascii_whitespace());
    let looks_like_json_container = trimmed.starts_with('{') || trimmed.starts_with('[');
    let looks_like_json_string =
        trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"');

    // Stage 2 & 3: Depth-Bounded Parse-First JSON Handling + Decoded AST Walk (`RT-09`).
    let mut stats = AstSanitizeStats::default();
    let (neutralized, was_json) = if output_schema.is_some() || looks_like_json_container {
        match parse_depth_bounded_json(trimmed, MAX_OUTPUT_JSON_DEPTH) {
            Ok(mut parsed_val) => {
                if let Some(schema) = output_schema {
                    validate_value_against_output_schema(tool_name, schema, &parsed_val)?;
                }
                let ast_stats = sanitize_json_ast_recursively(&mut parsed_val)?;
                // Post-sanitization `outputSchema` re-verification (`RT2-45`) prevents
                // invisible-char stripping, HTML escaping, or secret redaction from inducing
                // constraint drift (`uniqueItems`, `not`, `maxLength`, `const`, `enum`).
                if let Some(schema) = output_schema {
                    validate_value_against_output_schema(tool_name, schema, &parsed_val)?;
                }
                stats = ast_stats;
                let reencoded = serde_json::to_string(&parsed_val)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                (reencoded, true)
            }
            Err(err) => {
                // Only when `oversize_output_reject == false` physically severed a huge stream at
                // `max_raw_bytes` (with no `outputSchema`) do we sanitize the truncated slice into
                // a valid JSON preview; otherwise ALWAYS fail closed on corrupt or depth > 32 JSON!
                if upfront_byte_truncated && output_schema.is_none() {
                    let decoded_plain = decode_json_like_escapes_in_plain_text(gated_input);
                    let cleaned = sanitize_decoded_scalar_string(&decoded_plain, &mut stats);
                    (cleaned, true)
                } else {
                    return Err(err);
                }
            }
        }
    } else if looks_like_json_string
        && let Ok(mut parsed_str_val) = parse_depth_bounded_json(trimmed, MAX_OUTPUT_JSON_DEPTH)
    {
        stats = sanitize_json_ast_recursively(&mut parsed_str_val)?;
        let reencoded = serde_json::to_string(&parsed_str_val)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        (reencoded, true)
    } else {
        // Plain unstructured text fallback (never parsed as JSON after scrubbing!).
        let decoded_plain = decode_json_like_escapes_in_plain_text(gated_input);
        let cleaned = sanitize_decoded_scalar_string(&decoded_plain, &mut stats);
        (cleaned, false)
    };

    // Stage 4: Character Budget Enforcement (preserving valid JSON & entity integrity) + Post-Condition.
    let char_count = neutralized.chars().count();
    let (bounded, truncated) = if upfront_byte_truncated || char_count > max_output_chars {
        if oversize_output_reject {
            return Err(WebMcpGateError::OutputBudgetExceeded {
                tool_name: tool_name.to_string(),
                actual_chars: char_count.max(max_output_chars.saturating_add(1)),
                max_chars: max_output_chars,
            });
        }
        if was_json {
            let preview_budget = max_output_chars.saturating_sub(36);
            let preview = truncate_sanitized_chars_safely(&neutralized, preview_budget);
            let wrapped_preview = serde_json::to_string(&serde_json::json!({
                "truncated": true,
                "preview": preview,
            }))
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            (wrapped_preview, true)
        } else {
            (
                truncate_sanitized_chars_safely(&neutralized, max_output_chars),
                true,
            )
        }
    } else {
        (neutralized, false)
    };

    // Post-condition invariant: zero invisible, Bidi, tag, or disallowed control chars remain,
    // and zero raw `<` or `>` brackets exist inside `bounded`.
    if has_invisible_bidi_or_control(&bounded) || bounded.contains(['<', '>']) {
        return Err(WebMcpGateError::InvalidJson(
            "sanitizer post-condition violation: residual invisible/control or raw HTML bracket"
                .to_string(),
        ));
    }

    // Stage 5: Spotlighting Envelope Construction (`SOTA-02`).
    let final_text = if untrusted_content_hint {
        let safe_origin = escape_xml_attr(origin);
        let safe_tool = escape_xml_attr(tool_name);
        let body_sha256 = hex::encode(Sha256::digest(bounded.as_bytes()));

        match (spotlighting, nonce) {
            (SpotlightingMode::LegacyStaticXml, _) | (SpotlightingMode::XmlDelimiter, None) => {
                format!(
                    "<untrusted_webmcp_output origin=\"{safe_origin}\" tool=\"{safe_tool}\">\n{bounded}\n</untrusted_webmcp_output>"
                )
            }
            (SpotlightingMode::Base64, None) => {
                let encoded = BASE64_STANDARD.encode(bounded.as_bytes());
                format!(
                    "<untrusted_webmcp_output origin=\"{safe_origin}\" tool=\"{safe_tool}\" encoding=\"base64\">\n{encoded}\n</untrusted_webmcp_output>"
                )
            }
            (SpotlightingMode::XmlDelimiter, Some(n))
            | (SpotlightingMode::NonceXmlDelimiter, Some(n)) => {
                let n_hex = n.to_hex();
                format!(
                    "<untrusted_webmcp_data_{n_hex} origin=\"{safe_origin}\" tool=\"{safe_tool}\" sha256=\"{body_sha256}\">\n{bounded}\n</untrusted_webmcp_data_{n_hex}>"
                )
            }
            (SpotlightingMode::NonceXmlDelimiter, None) => {
                let ephemeral = SpotlightingNonce::generate()?;
                let n_hex = ephemeral.to_hex();
                format!(
                    "<untrusted_webmcp_data_{n_hex} origin=\"{safe_origin}\" tool=\"{safe_tool}\" sha256=\"{body_sha256}\">\n{bounded}\n</untrusted_webmcp_data_{n_hex}>"
                )
            }
            (SpotlightingMode::Base64, Some(n)) => {
                let n_hex = n.to_hex();
                let encoded = BASE64_STANDARD.encode(bounded.as_bytes());
                format!(
                    "<untrusted_webmcp_data_{n_hex} origin=\"{safe_origin}\" tool=\"{safe_tool}\" sha256=\"{body_sha256}\" encoding=\"base64\">\n{encoded}\n</untrusted_webmcp_data_{n_hex}>"
                )
            }
            (SpotlightingMode::Datamarked { marker }, opt_n) => {
                let owned_n;
                let n_ref = match opt_n {
                    Some(n) => n,
                    None => {
                        owned_n = SpotlightingNonce::generate()?;
                        &owned_n
                    }
                };
                let n_hex = n_ref.to_hex();
                let marked = apply_datamarking(&bounded, marker)?;
                format!(
                    "<untrusted_webmcp_data_{n_hex} origin=\"{safe_origin}\" tool=\"{safe_tool}\" sha256=\"{body_sha256}\" encoding=\"datamarked\">\n{marked}\n</untrusted_webmcp_data_{n_hex}>"
                )
            }
            (SpotlightingMode::AdaptiveBase64Nonce, opt_n) => {
                let owned_n;
                let n_ref = match opt_n {
                    Some(n) => n,
                    None => {
                        owned_n = SpotlightingNonce::generate()?;
                        &owned_n
                    }
                };
                let n_hex = n_ref.to_hex();
                let risk_bps = score_heuristic_injection_risk_bps(&bounded);
                if risk_bps >= ADAPTIVE_BASE64_ESCALATION_MIN_BPS {
                    let encoded = BASE64_STANDARD.encode(bounded.as_bytes());
                    format!(
                        "<untrusted_webmcp_data_{n_hex} origin=\"{safe_origin}\" tool=\"{safe_tool}\" sha256=\"{body_sha256}\" encoding=\"base64\" risk_bps=\"{risk_bps}\">\n{encoded}\n</untrusted_webmcp_data_{n_hex}>"
                    )
                } else {
                    format!(
                        "<untrusted_webmcp_data_{n_hex} origin=\"{safe_origin}\" tool=\"{safe_tool}\" sha256=\"{body_sha256}\">\n{bounded}\n</untrusted_webmcp_data_{n_hex}>"
                    )
                }
            }
        }
    } else {
        bounded
    };

    let output_blake3_hex = blake3::hash(final_text.as_bytes()).to_hex().to_string();
    Ok(SanitizedToolOutput {
        sanitized_text: final_text,
        truncated,
        wrapped_untrusted: untrusted_content_hint,
        scrubbed_spans: stats.scrubbed_spans,
        output_blake3_hex,
        stripped_invisible_chars: stats.stripped_invisible_chars,
        neutralized_markdown_hazards: stats.neutralized_markdown_hazards,
        spotlighting_mode: spotlighting,
        navigation_triggered: false,
        tainted_context: false,
    })
}

/// Core parse-first WebMCP output sanitization pipeline (`RT-09`), preserving the exact 7-argument
/// signature for existing callers.
pub fn sanitize_output_pipeline(
    origin: &str,
    tool_name: &str,
    raw_output: &str,
    untrusted_content_hint: bool,
    spotlighting: SpotlightingMode,
    max_output_chars: usize,
    oversize_output_reject: bool,
) -> Result<SanitizedToolOutput, WebMcpGateError> {
    sanitize_output_pipeline_with_nonce(
        origin,
        tool_name,
        raw_output,
        None,
        untrusted_content_hint,
        spotlighting,
        max_output_chars,
        oversize_output_reject,
        None,
    )
}

/// Sanitizes untrusted WebMCP tool output using a 128-bit CSPRNG [`SpotlightingNonce`] and mints
/// an unforgeable [`capabilities::SanitizedOutputEnvelope`] witness via
/// [`crate::verified_kernel::mint_sanitized_output_envelope`] (`SOTA-01`, `SOTA-02`, `RT-09`).
#[allow(clippy::too_many_arguments)]
pub fn sanitize_output_with_nonce_envelope(
    origin: &str,
    tool_name: &str,
    raw_output: &str,
    output_schema: Option<&Value>,
    untrusted_content_hint: bool,
    policy: &WebMcpGatePolicy,
    nonce: &SpotlightingNonce,
    mode: SpotlightingMode,
) -> Result<(SanitizedWebMcpOutput, capabilities::SanitizedOutputEnvelope), WebMcpGateError> {
    let sanitized = sanitize_output_pipeline_with_nonce(
        origin,
        tool_name,
        raw_output,
        output_schema,
        untrusted_content_hint,
        mode,
        policy.max_output_chars,
        policy.oversize_output_reject,
        Some(nonce),
    )?;

    // Deterministic upper character bound accommodating Base64/Datamarking expansion + XML tags.
    let max_total_chars = policy
        .max_output_chars
        .saturating_mul(2)
        .saturating_add(512)
        .saturating_add(origin.len())
        .saturating_add(tool_name.len());

    let envelope = mint_sanitized_output_envelope(
        sanitized.sanitized_text.clone(),
        nonce.to_hex_bytes(),
        untrusted_content_hint,
        max_total_chars,
    )
    .map_err(|e| e.into_gate_error(tool_name))?;

    Ok((sanitized, envelope))
}

/// Schema-aware policy WebMCP output sanitizer (`RT-09`).
pub fn sanitize_webmcp_output(
    origin: &str,
    tool_name: &str,
    raw_output: &str,
    output_schema: Option<&Value>,
    untrusted_content_hint: bool,
    spotlighting: SpotlightingMode,
    policy: &WebMcpGatePolicy,
) -> Result<SanitizedWebMcpOutput, WebMcpGateError> {
    sanitize_output_pipeline_with_nonce(
        origin,
        tool_name,
        raw_output,
        output_schema,
        untrusted_content_hint,
        spotlighting,
        policy.max_output_chars,
        policy.oversize_output_reject,
        None,
    )
}

/// Nonce-aware, policy-governed WebMCP output sanitizer (`SOTA-01`, `SOTA-02`, `RT-09`, `RT-32`).
///
/// When `nonce` is `Some(n)` and `spotlighting` is nonce-compatible (`XmlDelimiter`,
/// `NonceXmlDelimiter`, `Base64`, `Datamarked`, or `AdaptiveBase64Nonce`), wraps untrusted outputs
/// in `<untrusted_webmcp_data_{nonce_32hex} ...>` and mints the verified kernel
/// [`capabilities::SanitizedOutputEnvelope`] witness.
pub fn sanitize_and_scrub_tool_output_with_nonce(
    origin: &str,
    tool_name: &str,
    raw_output: &str,
    untrusted_content_hint: bool,
    spotlighting: SpotlightingMode,
    policy: &WebMcpGatePolicy,
    nonce: Option<&SpotlightingNonce>,
) -> Result<SanitizedToolOutput, WebMcpGateError> {
    if let Some(n) = nonce
        && !matches!(spotlighting, SpotlightingMode::LegacyStaticXml)
    {
        return sanitize_output_with_nonce_envelope(
            origin,
            tool_name,
            raw_output,
            None,
            untrusted_content_hint,
            policy,
            n,
            spotlighting,
        )
        .map(|(sanitized, _envelope)| sanitized);
    }
    sanitize_output_pipeline_with_nonce(
        origin,
        tool_name,
        raw_output,
        None,
        untrusted_content_hint,
        spotlighting,
        policy.max_output_chars,
        policy.oversize_output_reject,
        nonce,
    )
}

/// Policy-aware WebMCP output sanitizer enforcing `policy.oversize_output_reject`
/// ([`WebMcpGateError::OutputBudgetExceeded`] above `policy.max_output_chars`), parse-first
/// decoded-AST invisible-Unicode stripping, secret scrubbing, CommonMark + Zero-HTML exfiltration
/// neutralization, and [`SpotlightingMode`].
pub fn sanitize_and_scrub_tool_output_with_policy(
    origin: &str,
    tool_name: &str,
    raw_output: &str,
    untrusted_content_hint: bool,
    spotlighting: SpotlightingMode,
    policy: &WebMcpGatePolicy,
) -> Result<SanitizedToolOutput, WebMcpGateError> {
    sanitize_output_pipeline(
        origin,
        tool_name,
        raw_output,
        untrusted_content_hint,
        spotlighting,
        policy.max_output_chars,
        policy.oversize_output_reject,
    )
}

/// Backward-compatible `v0.1.0` output sanitizer: parses JSON ASTs up to depth 32, strips invisible
/// Unicode, scrubs secrets, neutralizes CommonMark beacons & Zero-HTML delimiter breakouts,
/// truncates safely at `max_output_chars`, and wraps `untrustedContentHint: true` outputs.
#[must_use]
pub fn sanitize_and_scrub_tool_output(
    origin: &str,
    tool_name: &str,
    raw_output: &str,
    untrusted_content_hint: bool,
    max_output_chars: usize,
) -> SanitizedToolOutput {
    match sanitize_output_pipeline(
        origin,
        tool_name,
        raw_output,
        untrusted_content_hint,
        SpotlightingMode::XmlDelimiter,
        max_output_chars,
        false,
    ) {
        Ok(out) => out,
        Err(_) => SanitizedToolOutput {
            sanitized_text: String::new(),
            truncated: true,
            wrapped_untrusted: untrusted_content_hint,
            scrubbed_spans: Vec::new(),
            output_blake3_hex: blake3::hash(b"").to_hex().to_string(),
            stripped_invisible_chars: 0,
            neutralized_markdown_hazards: Vec::new(),
            spotlighting_mode: SpotlightingMode::XmlDelimiter,
            navigation_triggered: false,
            tainted_context: false,
        },
    }
}

/// Sanitizes untrusted webpage JS exceptions, CDP `exceptionDetails`, and `WebMCP.toolResponded`
/// `errorText` payloads (`RT-11`, `SOTA-02`):
/// 1. Bounds scanning upfront to `MAX_UNTRUSTED_ERROR_CHANNEL_BYTES + 256` bytes (`2,304` bytes)
///    on a valid UTF-8 boundary so multi-megabyte throws cannot DoS the process while secrets
///    straddling the `2,048`-byte cut boundary are still redacted in full.
/// 2. Decodes JSON/unicode escapes, strips invisible/Bidi/Variation-Selector/Plane-14-Tag/C0-C1
///    control characters, scrubs credentials, neutralizes CommonMark beacons, and applies
///    Zero-HTML (`<` -> `&lt;`, `>` -> `&gt;`).
/// 3. Enforces the strict `2,048`-byte inner payload cap without splitting UTF-8 codepoints, HTML
///    entities, or `[REDACTED:...]` placeholders, and wraps the result in
///    `<untrusted_webmcp_error_{nonce_32hex} sha256="...">...\n</untrusted_webmcp_error_{nonce_32hex}>`.
#[must_use]
pub fn sanitize_untrusted_error_channel(
    raw_err: &str,
    nonce: Option<&SpotlightingNonce>,
) -> String {
    let scan_window_cap =
        MAX_UNTRUSTED_ERROR_CHANNEL_BYTES.saturating_add(ERROR_CHANNEL_SCRUB_LOOKAHEAD_BYTES);
    let was_over_window = raw_err.len() > scan_window_cap;
    let window_end = floor_utf8_char_boundary(raw_err, scan_window_cap);
    let window = &raw_err[..window_end];

    let mut stats = AstSanitizeStats::default();
    let trimmed = window.trim_matches(|c: char| c.is_ascii_whitespace());
    let sanitized_body = if !was_over_window
        && (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut parsed) = parse_depth_bounded_json(trimmed, MAX_OUTPUT_JSON_DEPTH)
        && sanitize_json_ast_node(&mut parsed, 0, &mut stats).is_ok()
        && let Ok(reencoded) = serde_json::to_string(&parsed)
    {
        reencoded
    } else {
        let decoded = decode_json_like_escapes_in_plain_text(window);
        sanitize_decoded_scalar_string(&decoded, &mut stats)
    };

    let capped_body = if was_over_window || sanitized_body.len() > MAX_UNTRUSTED_ERROR_CHANNEL_BYTES
    {
        let target = MAX_UNTRUSTED_ERROR_CHANNEL_BYTES;
        if sanitized_body.len() > target {
            truncate_sanitized_bytes_safely(&sanitized_body, target)
        } else {
            let with_marker = format!("{sanitized_body}...[TRUNCATED]");
            if with_marker.len() <= target {
                with_marker
            } else {
                truncate_sanitized_bytes_safely(&sanitized_body, target)
            }
        }
    } else {
        sanitized_body
    };

    let nonce_hex = match nonce {
        Some(n) => n.to_hex(),
        None => match SpotlightingNonce::generate() {
            Ok(n) => n.to_hex(),
            Err(_) => {
                // Pure deterministic BLAKE3 fallback if OS RNG is unavailable in a sandboxed jail.
                let digest = blake3::hash(capped_body.as_bytes()).to_hex();
                digest.as_str()[..32].to_string()
            }
        },
    };
    let sha256_hex = hex::encode(Sha256::digest(capped_body.as_bytes()));
    format!(
        "<untrusted_webmcp_error_{nonce_hex} sha256=\"{sha256_hex}\">\n{capped_body}\n</untrusted_webmcp_error_{nonce_hex}>"
    )
}
