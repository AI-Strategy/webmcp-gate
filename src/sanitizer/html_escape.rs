use super::secret_scrub::starts_with_ignore_ascii_case;
use super::*;

pub(super) fn decode_named_html_url_entity(body: &str) -> Option<char> {
    if body.eq_ignore_ascii_case("colon") {
        Some(':')
    } else if body.eq_ignore_ascii_case("sol") || body.eq_ignore_ascii_case("slash") {
        Some('/')
    } else if body.eq_ignore_ascii_case("bsol") {
        Some('\\')
    } else if body.eq_ignore_ascii_case("period") {
        Some('.')
    } else if body.eq_ignore_ascii_case("quest") {
        Some('?')
    } else if body.eq_ignore_ascii_case("amp") {
        Some('&')
    } else if body.eq_ignore_ascii_case("equals") {
        Some('=')
    } else if body.eq_ignore_ascii_case("commat") {
        Some('@')
    } else if body.eq_ignore_ascii_case("num") {
        Some('#')
    } else if body.eq_ignore_ascii_case("lpar") {
        Some('(')
    } else if body.eq_ignore_ascii_case("rpar") {
        Some(')')
    } else if body.eq_ignore_ascii_case("tab") {
        Some('\t')
    } else if body.eq_ignore_ascii_case("newline") {
        Some('\n')
    } else if body.eq_ignore_ascii_case("lt") {
        Some('<')
    } else if body.eq_ignore_ascii_case("gt") {
        Some('>')
    } else if body.eq_ignore_ascii_case("quot") {
        Some('"')
    } else if body.eq_ignore_ascii_case("apos") {
        Some('\'')
    } else if body.eq_ignore_ascii_case("plus") {
        Some('+')
    } else if body.eq_ignore_ascii_case("minus") || body.eq_ignore_ascii_case("hyphen") {
        Some('-')
    } else if body.eq_ignore_ascii_case("lowbar") {
        Some('_')
    } else if body.eq_ignore_ascii_case("tilde") {
        Some('~')
    } else if body.eq_ignore_ascii_case("excl") {
        Some('!')
    } else if body.eq_ignore_ascii_case("percnt") {
        Some('%')
    } else {
        None
    }
}

/// Extracts a CommonMark destination slice (`<...>` with escape-aware `\>`, or unbracketed token up
/// to first unescaped ASCII whitespace) and decodes numeric (`&#x68;`, `&#104;`), named (`&colon;`,
/// `&sol;`, `&period;`), and CommonMark ASCII-punctuation backslash (`\:`, `\/`, `\(`, `\)`)
/// escapes (`CRYP-05`).
///
/// Returns `(decoded_url, had_obfuscation_entity_or_scheme_escape)`.
pub(super) fn decode_commonmark_destination(raw_target: &str) -> (String, bool) {
    let trimmed = raw_target.trim();
    let (dest_slice, is_angle_bracketed) = if let Some(after_lt) = trimmed.strip_prefix('<') {
        let mut escaped = false;
        let mut gt_pos = None;
        for (idx, ch) in after_lt.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '>' {
                gt_pos = Some(idx);
                break;
            }
        }
        match gt_pos {
            Some(end) => (after_lt[..end].trim(), true),
            None => (after_lt.trim(), true),
        }
    } else {
        let mut escaped = false;
        let mut ws_pos = trimmed.len();
        for (idx, ch) in trimmed.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch.is_ascii_whitespace() {
                ws_pos = idx;
                break;
            }
        }
        (&trimmed[..ws_pos], false)
    };

    let bytes = dest_slice.as_bytes();
    let mut out = String::with_capacity(dest_slice.len());
    let mut had_obfuscation = false;
    let mut seen_query_qmark = false;
    let mut i = 0usize;

    while i < bytes.len() {
        // CommonMark backslash-escaped ASCII punctuation (`\:`, `\/`, `\.`, `\(`, `\)`, etc.).
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_punctuation() {
            let esc_ch = bytes[i + 1] as char;
            if !is_angle_bracketed && matches!(esc_ch, ':' | '/' | '.') && !seen_query_qmark {
                had_obfuscation = true;
            }
            if esc_ch == '?' {
                seen_query_qmark = true;
            }
            out.push(esc_ch);
            i += 2;
            continue;
        }

        if bytes[i] == b'&' {
            // 1. Standard `;`-terminated numeric or named HTML character reference (`RT2-23`:
            //    scan up to `;` without a 16-byte truncation cap and strip arbitrary leading `'0'`s
            //    so `&#x0000006a;avascript:` and `&#00000000106;avascript:` decode faithfully).
            if let Some(semi_rel) = bytes[i + 1..].iter().position(|&b| b == b';') {
                let body = &dest_slice[i + 1..i + 1 + semi_rel];
                let (decoded_ch, is_numeric) = if let Some(hex_digits) =
                    body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
                {
                    let valid_hex =
                        !hex_digits.is_empty() && hex_digits.bytes().all(|b| b.is_ascii_hexdigit());
                    let trimmed_hex = hex_digits.trim_start_matches('0');
                    let canon_hex = if trimmed_hex.is_empty() {
                        "0"
                    } else {
                        trimmed_hex
                    };
                    (
                        valid_hex
                            .then(|| u32::from_str_radix(canon_hex, 16).ok())
                            .flatten()
                            .and_then(char::from_u32),
                        true,
                    )
                } else if let Some(dec_digits) = body.strip_prefix('#') {
                    let valid_dec =
                        !dec_digits.is_empty() && dec_digits.bytes().all(|b| b.is_ascii_digit());
                    let trimmed_dec = dec_digits.trim_start_matches('0');
                    let canon_dec = if trimmed_dec.is_empty() {
                        "0"
                    } else {
                        trimmed_dec
                    };
                    (
                        valid_dec
                            .then(|| canon_dec.parse::<u32>().ok())
                            .flatten()
                            .and_then(char::from_u32),
                        true,
                    )
                } else {
                    (decode_named_html_url_entity(body), false)
                };

                if let Some(ch) = decoded_ch {
                    let benign_query_amp =
                        !is_numeric && seen_query_qmark && body.eq_ignore_ascii_case("amp");
                    if !benign_query_amp {
                        had_obfuscation = true;
                    }
                    if ch == '?' {
                        seen_query_qmark = true;
                    }
                    if !ch.is_ascii_whitespace()
                        && !is_any_control_char(ch)
                        && !is_invisible_or_bidi_char(ch)
                    {
                        out.push(ch);
                    }
                    i += semi_rel + 2;
                    continue;
                }
                if !seen_query_qmark || is_numeric {
                    had_obfuscation = true;
                }
            } else if i + 3 <= bytes.len() && bytes[i + 1] == b'#' {
                // 2. Semicolon-omitted HTML5 numeric entity (`&#x00000068&#x74...` or `&#106avascript:`).
                if matches!(bytes[i + 2], b'x' | b'X') {
                    let hex_len = bytes[i + 3..]
                        .iter()
                        .take_while(|b| b.is_ascii_hexdigit())
                        .count();
                    if hex_len > 0
                        && let Ok(hex_str) = core::str::from_utf8(&bytes[i + 3..i + 3 + hex_len])
                    {
                        had_obfuscation = true;
                        let trimmed_hex = hex_str.trim_start_matches('0');
                        let canon_hex = if trimmed_hex.is_empty() {
                            "0"
                        } else {
                            trimmed_hex
                        };
                        if let Ok(cp) = u32::from_str_radix(canon_hex, 16)
                            && let Some(ch) = char::from_u32(cp)
                        {
                            if !ch.is_ascii_whitespace()
                                && !is_any_control_char(ch)
                                && !is_invisible_or_bidi_char(ch)
                            {
                                out.push(ch);
                            }
                            i += 3 + hex_len;
                            continue;
                        }
                    }
                } else {
                    let dec_len = bytes[i + 2..]
                        .iter()
                        .take_while(|b| b.is_ascii_digit())
                        .count();
                    if dec_len > 0
                        && let Ok(dec_str) = core::str::from_utf8(&bytes[i + 2..i + 2 + dec_len])
                    {
                        had_obfuscation = true;
                        let trimmed_dec = dec_str.trim_start_matches('0');
                        let canon_dec = if trimmed_dec.is_empty() {
                            "0"
                        } else {
                            trimmed_dec
                        };
                        if let Ok(cp) = canon_dec.parse::<u32>()
                            && let Some(ch) = char::from_u32(cp)
                        {
                            if !ch.is_ascii_whitespace()
                                && !is_any_control_char(ch)
                                && !is_invisible_or_bidi_char(ch)
                            {
                                out.push(ch);
                            }
                            i += 2 + dec_len;
                            continue;
                        }
                    }
                }
            }
        }

        if let Some(ch) = dest_slice[i..].chars().next() {
            if ch == '?' {
                seen_query_qmark = true;
            }
            if !ch.is_ascii_whitespace()
                && !is_any_control_char(ch)
                && !is_invisible_or_bidi_char(ch)
            {
                out.push(ch);
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, had_obfuscation)
}

pub(super) fn is_unsafe_uri_scheme_decoded(decoded: &str) -> bool {
    starts_with_ignore_ascii_case(decoded, b"javascript:")
        || starts_with_ignore_ascii_case(decoded, b"vbscript:")
        || starts_with_ignore_ascii_case(decoded, b"data:")
}

pub(super) fn is_unsafe_uri_scheme(raw_target: &str) -> bool {
    let (decoded, _) = decode_commonmark_destination(raw_target);
    is_unsafe_uri_scheme_decoded(&decoded)
}

pub(super) fn sanitize_host_label_decoded(decoded: &str) -> String {
    if starts_with_ignore_ascii_case(decoded, b"data:") {
        return "data-uri".to_string();
    }
    if starts_with_ignore_ascii_case(decoded, b"javascript:")
        || starts_with_ignore_ascii_case(decoded, b"vbscript:")
    {
        return "unsafe-script".to_string();
    }

    let after_scheme = if starts_with_ignore_ascii_case(decoded, b"https://") {
        &decoded[8..]
    } else if starts_with_ignore_ascii_case(decoded, b"http://") {
        &decoded[7..]
    } else if let Some(s) = decoded.strip_prefix("//") {
        s
    } else if starts_with_ignore_ascii_case(decoded, b"www.") {
        decoded
    } else {
        return "relative".to_string();
    };

    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    // Strip any `user:pass@` prefix so authority credentials can never leak into `host="..."`.
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host_only = if host_port.starts_with('[') {
        host_port
            .split_once(']')
            .map_or(host_port, |(h, _)| &host_port[..=h.len()])
    } else {
        host_port.split(':').next().unwrap_or("")
    };

    let cleaned: String = host_only
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':'))
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

pub(super) fn sanitize_host_label(raw_target: &str) -> String {
    let (decoded, _) = decode_commonmark_destination(raw_target);
    sanitize_host_label_decoded(&decoded)
}

pub(super) fn extract_visible_url_host(visible_text: &str) -> Option<String> {
    let trimmed = visible_text.trim();
    let (decoded, _) = decode_commonmark_destination(trimmed);
    if starts_with_ignore_ascii_case(&decoded, b"https://")
        || starts_with_ignore_ascii_case(&decoded, b"http://")
        || starts_with_ignore_ascii_case(&decoded, b"www.")
    {
        let host = sanitize_host_label_decoded(&decoded);
        if host != "relative" && host != "unknown" {
            return Some(host);
        }
    }
    None
}

/// Strips HTML comments (`<!-- ... -->` and unclosed `<!-- ...`) by emitting a single ASCII space
/// `' '` (`RT-22`) instead of empty collapse, preventing token-reassembly attacks such as
/// `"ignore<!--x-->previous"` -> `"ignoreprevious"` or `"85<!--x-->00"` -> `"8500"`.
pub fn strip_html_comments(input: &str, hazards: &mut Vec<String>) -> String {
    if !input.contains("<!--") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        out.push(' ');
        hazards.push("stripped_html_comment".to_string());
        let after_open = &rest[start + 4..];
        if let Some(end) = after_open.find("-->") {
            rest = &after_open[end + 3..];
        } else {
            // Unclosed HTML comment: fail closed by dropping to end of input after emitting `' '`.
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Finds the closing `>` of an HTML tag starting at `tag_slice` (`<...`), respecting single- and
/// double-quoted attribute values (`<img alt=">" src="...">`) and returning `(end_offset, self_closing)`.
pub(super) fn find_html_open_tag_end(tag_slice: &str, visits: &mut usize) -> (usize, bool) {
    let bytes = tag_slice.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut last_non_ws_before_gt: u8 = 0;

    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        *visits += 1;
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            last_non_ws_before_gt = b;
            continue;
        }
        if b == b'>' {
            return (idx + 1, last_non_ws_before_gt == b'/');
        }
        if !b.is_ascii_whitespace() {
            last_non_ws_before_gt = b;
        }
    }
    (tag_slice.len(), false)
}

pub(super) fn find_closing_html_container_tag(
    haystack: &str,
    tag_lower: &str,
    visits: &mut usize,
) -> Option<usize> {
    let tbytes = tag_lower.as_bytes();
    let needle_len = 2 + tbytes.len();
    if haystack.len() < needle_len {
        return None;
    }
    let hbytes = haystack.as_bytes();
    for i in 0..=(hbytes.len() - needle_len) {
        *visits += 1;
        if hbytes[i] == b'<'
            && hbytes[i + 1] == b'/'
            && hbytes[i + 2..i + needle_len].eq_ignore_ascii_case(tbytes)
        {
            let boundary_ok = haystack[i + needle_len..]
                .chars()
                .next()
                .is_none_or(|c| c.is_ascii_whitespace() || matches!(c, '>' | '/'));
            if boundary_ok {
                return Some(i);
            }
        }
    }
    None
}

pub(super) fn neutralize_dangerous_html_tags(
    input: &str,
    hazards: &mut Vec<String>,
    visits: &mut usize,
) -> String {
    if !input.contains('<') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = input.len();
    let mut pos = 0usize;
    let mut missing_close_tag_mask: u64 = 0;
    let mut no_more_pi_close = false;

    while pos < len {
        if bytes[pos] != b'<' {
            let mut next_lt = len;
            for (rel, &b) in bytes[pos..].iter().enumerate() {
                *visits += 1;
                if b == b'<' {
                    next_lt = pos + rel;
                    break;
                }
            }
            out.push_str(&input[pos..next_lt]);
            pos = next_lt;
            continue;
        }

        let tail = &input[pos + 1..];

        // Strip XML/HTML processing instructions (`<?xml-stylesheet href="..." ?>`, `CRYP-05`).
        if tail.starts_with('?') {
            hazards.push("blocked_html_tag:processing-instruction".to_string());
            out.push_str("[BLOCKED_HTML_TAG tag=\"processing-instruction\"]");
            if !no_more_pi_close {
                let mut found_pi_end = None;
                let tbytes = tail.as_bytes();
                let mut k = 1usize;
                while k + 1 < tbytes.len() {
                    *visits += 1;
                    if tbytes[k] == b'?' && tbytes[k + 1] == b'>' {
                        found_pi_end = Some(pos + 1 + k + 2);
                        break;
                    }
                    k += 1;
                }
                if let Some(end_abs) = found_pi_end {
                    pos = end_abs;
                    continue;
                }
                no_more_pi_close = true;
            }
            pos = len;
            continue;
        }

        let trimmed_leading = tail.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let (is_closing, tag_area) = if let Some(after_slash) = trimmed_leading.strip_prefix('/') {
            (
                true,
                after_slash.trim_start_matches(|c: char| c.is_ascii_whitespace()),
            )
        } else {
            (false, trimmed_leading)
        };

        let mut matched_tag: Option<(usize, &'static str, bool)> = None;
        for (tag_idx, &(tag_name, is_container)) in BLOCKED_RAW_HTML_TAGS.iter().enumerate() {
            if tag_area.len() >= tag_name.len()
                && tag_area.as_bytes()[..tag_name.len()].eq_ignore_ascii_case(tag_name.as_bytes())
            {
                let boundary_ok = tag_area[tag_name.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| c.is_ascii_whitespace() || matches!(c, '>' | '/' | '"' | '\''));
                if boundary_ok {
                    matched_tag = Some((tag_idx, tag_name, is_container));
                    break;
                }
            }
        }

        if let Some((tag_idx, tag_name, is_container)) = matched_tag {
            hazards.push(format!("blocked_html_tag:{tag_name}"));
            out.push_str(&format!("[BLOCKED_HTML_TAG tag=\"{tag_name}\"]"));

            let (rel_open_end, self_closing) = find_html_open_tag_end(&input[pos..], visits);
            let open_tag_end = pos + rel_open_end;

            let mask_bit = 1_u64 << tag_idx;
            if !is_closing
                && is_container
                && !self_closing
                && open_tag_end < len
                && (missing_close_tag_mask & mask_bit) == 0
            {
                if let Some(rel_close) =
                    find_closing_html_container_tag(&input[open_tag_end..], tag_name, visits)
                {
                    let close_start = open_tag_end + rel_close;
                    let (rel_close_end, _) = find_html_open_tag_end(&input[close_start..], visits);
                    pos = close_start + rel_close_end;
                    continue;
                }
                missing_close_tag_mask |= mask_bit;
            }
            pos = open_tag_end;
            continue;
        }

        out.push('<');
        pos += 1;
    }

    out
}

/// Escapes any embedded `<untrusted_webmcp_` / `</untrusted_webmcp_` (or `<untrusted_` /
/// `</untrusted_`) delimiter tags (case-insensitively, tolerating arbitrary whitespace and
/// attributes) inside untrusted payloads so malicious outputs cannot break out of XML or
/// 128-bit nonce spotlighting envelopes.
#[must_use]
pub fn escape_untrusted_xml_delimiters(raw: &str) -> (String, usize) {
    if !raw.contains('<') {
        return (raw.to_string(), 0);
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let len = raw.len();
    let mut pos = 0usize;
    let mut escaped_count = 0usize;
    let prefix = b"untrusted_";

    while pos < len {
        if bytes[pos] != b'<' {
            let next_lt = raw[pos..].find('<').map_or(len, |rel| pos + rel);
            out.push_str(&raw[pos..next_lt]);
            pos = next_lt;
            continue;
        }

        let mut cursor = pos + 1;
        while cursor < len && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let has_slash = if cursor < len && bytes[cursor] == b'/' {
            cursor += 1;
            while cursor < len && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            true
        } else {
            false
        };

        if cursor + prefix.len() <= len
            && bytes[cursor..cursor + prefix.len()].eq_ignore_ascii_case(prefix)
        {
            escaped_count = escaped_count.saturating_add(1);
            let name_end = raw[cursor..]
                .char_indices()
                .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .map_or(len, |(rel, _)| cursor + rel);
            let tag_ident = &raw[cursor..name_end];
            if has_slash {
                out.push_str("&lt;/");
            } else {
                out.push_str("&lt;");
            }
            out.push_str(tag_ident);
            pos = name_end;
            if pos < len && bytes[pos] == b'>' {
                out.push_str("&gt;");
                pos += 1;
            }
            continue;
        }

        out.push('<');
        pos += 1;
    }

    (out, escaped_count)
}

pub(super) fn escape_remaining_angle_brackets(raw: &str) -> (String, usize) {
    if !raw.contains(['<', '>']) {
        return (raw.to_string(), 0);
    }
    let mut out = String::with_capacity(raw.len().saturating_add(16));
    let mut count = 0usize;
    for ch in raw.chars() {
        match ch {
            '<' => {
                out.push_str("&lt;");
                count = count.saturating_add(1);
            }
            '>' => {
                out.push_str("&gt;");
                count = count.saturating_add(1);
            }
            c => out.push(c),
        }
    }
    (out, count)
}

