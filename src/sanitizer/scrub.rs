use std::collections::BTreeMap;

use crate::unicode_guard::is_any_control_char;

use super::{
    BLOCKED_RAW_HTML_TAGS, CREDENTIAL_URI_SCHEMES, SINGLE_TOKEN_SECRET_PREFIXES,
    ScrubbedSecretSpan, is_invisible_or_bidi_char,
};

fn shannon_entropy_milli_bits(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] = counts[usize::from(b)].saturating_add(1);
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1_000.0).round() as u32
}

fn char_class_count(s: &str) -> u8 {
    let mut upper = false;
    let mut lower = false;
    let mut digit = false;
    let mut symbol = false;
    for ch in s.chars() {
        if ch.is_ascii_uppercase() {
            upper = true;
        } else if ch.is_ascii_lowercase() {
            lower = true;
        } else if ch.is_ascii_digit() {
            digit = true;
        } else if !ch.is_ascii_whitespace() {
            symbol = true;
        }
    }
    u8::from(upper) + u8::from(lower) + u8::from(digit) + u8::from(symbol)
}

fn redaction_tag(kind: &str, raw_token: &str) -> String {
    let hex = blake3::hash(raw_token.as_bytes()).to_hex().to_string();
    let short = &hex[..8];
    format!("[REDACTED:{kind}:b3_{short}]")
}

#[inline]
fn is_subtoken_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '{' | '}' | '[' | ']' | ':' | ',' | ';' | '=' | '&' | '?' | '(' | ')'
        )
}

#[inline]
fn is_uri_or_auth_terminator(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '{' | '}' | '[' | ']' | ',' | ';' | '(' | ')' | '<' | '>'
        )
}

fn is_likely_basic_auth_token(token: &str) -> bool {
    if token.len() < 4 {
        return false;
    }
    // Distinguish Base64 / credential tokens (e.g. `dXNlcjpwYXNz==`, `YTpi`, `secret_123`)
    // from normal English TitleCase/lowercase words like `"Basic Plan"` or `"Basic tier"`.
    let has_non_alpha = token.chars().any(|c| !c.is_ascii_alphabetic());
    let has_interior_upper = token.chars().skip(1).any(|c| c.is_ascii_uppercase());
    has_non_alpha || has_interior_upper || token.len() >= 16
}

fn is_likely_digest_auth_token(token: &str) -> bool {
    token.len() >= 8 && (token.contains('=') || token.chars().any(|c| c.is_ascii_digit()))
}

fn is_aws_access_key_id(token: &str) -> bool {
    (token.starts_with("AKIA") || token.starts_with("ASIA"))
        && token.len() == 20
        && token
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Returns `true` if `seg` looks like a clean, non-random URL path component (`"api"`, `"v2"`,
/// `"webhooks"`, `"deliveries05"`, `"948371"`, `"Endpoints"`), preventing false positives on
/// 40-character clean URL paths while catching genuine mixed-case Base64 AWS secret keys (`CRYP-06`).
fn is_clean_url_path_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return true;
    }
    let bytes = seg.as_bytes();
    if bytes.iter().all(u8::is_ascii_digit) {
        return true;
    }
    // Lowercase word optionally suffixed with digits (`"api"`, `"v2"`, `"deliveries05"`).
    let lower_prefix = bytes.iter().take_while(|b| b.is_ascii_lowercase()).count();
    if lower_prefix > 0 && bytes[lower_prefix..].iter().all(u8::is_ascii_digit) {
        return true;
    }
    // Simple TitleCase word (`"Users"`, `"Settings"`, `"Endpoints"`).
    if bytes[0].is_ascii_uppercase()
        && bytes.len() >= 2
        && bytes[1..].iter().all(u8::is_ascii_lowercase)
    {
        return true;
    }
    false
}

fn is_clean_url_path_like(token: &str) -> bool {
    token.contains('/') && !token.contains('+') && token.split('/').all(is_clean_url_path_segment)
}

fn is_aws_secret_access_key_base64(token: &str, preceded_by_url_scheme_colon: bool) -> bool {
    if token.len() != 40 || (preceded_by_url_scheme_colon && token.starts_with("//")) {
        return false;
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'+')
    {
        return false;
    }
    if is_clean_url_path_like(token) {
        return false;
    }
    char_class_count(token) >= 3 && shannon_entropy_milli_bits(token.as_bytes()) >= 4_100
}

const MAX_CANONICAL_REDACTED_PLACEHOLDER_BYTES: usize = 64;

fn is_canonical_redacted_placeholder(candidate: &str) -> bool {
    if candidate.len() > MAX_CANONICAL_REDACTED_PLACEHOLDER_BYTES {
        return false;
    }
    let Some(inner) = candidate
        .strip_prefix("[REDACTED:")
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    let Some((kind, hash_tail)) = inner.split_once(":b3_") else {
        return false;
    };
    !kind.is_empty()
        && kind
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && hash_tail.len() == 8
        && hash_tail
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Strictly validates canonical lowercase cryptographic digest strings (`sha256:<64-lower-hex>`,
/// `blake3:<64-lower-hex>`, `vk:ed25519:<64-lower-hex>`), rejecting non-64-hex or mixed-case
/// high-entropy payloads smuggled behind a digest prefix (`CRYP-06`).
fn match_canonical_64hex_digest_prefix(rest: &str) -> Option<usize> {
    let prefix_len =
        if rest.len() >= 71 && (rest.starts_with("sha256:") || rest.starts_with("blake3:")) {
            7
        } else if rest.len() >= 75 && rest.starts_with("vk:ed25519:") {
            11
        } else {
            return None;
        };

    let total_len = prefix_len + 64;
    let hex_part = &rest.as_bytes()[prefix_len..total_len];
    if !hex_part
        .iter()
        .all(|&b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let boundary_ok = rest[total_len..]
        .chars()
        .next()
        .is_none_or(is_subtoken_delimiter);
    boundary_ok.then_some(total_len)
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, needle_ascii: &[u8]) -> bool {
    haystack.len() >= needle_ascii.len()
        && haystack.as_bytes()[..needle_ascii.len()].eq_ignore_ascii_case(needle_ascii)
}

/// Matches interior known secret prefixes or fixed-length AWS keys embedded after `_` or `-`
/// inside compound tokens (e.g. `sha256:not64hex_with_secret_ghp_...` or
/// `not64hex_wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`) in strict $O(|candidate|)$ time (`CRYP-04`, `CRYP-06`).
fn match_embedded_secret_inside_subtoken(candidate: &str) -> Option<&'static str> {
    let bytes = candidate.as_bytes();
    let len = bytes.len();

    // O(1) fixed-length suffix checks after `_` or `-` for 40-char AWS secrets & 20-char AWS IDs.
    if len > 40 && matches!(bytes[len - 41], b'_' | b'-') {
        let tail40 = &candidate[len - 40..];
        if is_aws_secret_access_key_base64(tail40, false) {
            return Some("AWS_SECRET_ACCESS_KEY");
        }
    }
    if len > 20 && matches!(bytes[len - 21], b'_' | b'-') {
        let tail20 = &candidate[len - 20..];
        if is_aws_access_key_id(tail20) {
            return Some("AWS_ACCESS_KEY_ID");
        }
    }

    // O(|candidate|) single scan checking constant-length secret prefixes at `_` / `-` / `/` boundaries.
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(b, b'_' | b'-' | b'/' | b'+') && idx + 5 < len {
            let tail = &candidate[idx + 1..];
            for &(prefix, kind) in SINGLE_TOKEN_SECRET_PREFIXES {
                if starts_with_ignore_ascii_case(tail, prefix.as_bytes())
                    && tail.len() > prefix.len() + 3
                {
                    return Some(kind);
                }
            }
            if tail.len() == 20 && is_aws_access_key_id(tail) {
                return Some("AWS_ACCESS_KEY_ID");
            }
        }
    }
    None
}

/// Scans an RFC 7616 HTTP `Digest` challenge/credentials span (`username="admin", nonce="9988", ...`
/// or `username=admin,nonce=9988`), consuming comma-separated `key=value` parameters without
/// swallowing subsequent unrelated tokens or breaking enclosing compact-JSON quotes (`CRYP-06`).
fn scan_digest_auth_credentials_len(
    s: &str,
    allow_quoted_values: bool,
    visits: &mut usize,
) -> Option<usize> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let parse_key_eq = |start: usize, v: &mut usize| -> Option<usize> {
        let mut k = start;
        while k < n && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-' | b'.'))
        {
            *v += 1;
            k += 1;
        }
        if k > start && k < n && bytes[k] == b'=' {
            *v += 1;
            Some(k + 1)
        } else {
            None
        }
    };

    let mut cur = parse_key_eq(0, visits)?;
    let mut last_valid_end = 0usize;

    loop {
        if allow_quoted_values && cur < n && bytes[cur] == b'"' {
            cur += 1;
            let mut escaped = false;
            let mut closed = false;
            while cur < n {
                *visits += 1;
                let b = bytes[cur];
                if matches!(b, b'\n' | b'\r') {
                    break;
                }
                if escaped {
                    escaped = false;
                    cur += 1;
                    continue;
                }
                if b == b'\\' {
                    escaped = true;
                    cur += 1;
                    continue;
                }
                if b == b'"' {
                    cur += 1;
                    closed = true;
                    break;
                }
                cur += 1;
            }
            if !closed {
                break;
            }
            last_valid_end = cur;
        } else {
            let val_start = cur;
            while cur < n
                && (bytes[cur].is_ascii_alphanumeric()
                    || matches!(
                        bytes[cur],
                        b'+' | b'/' | b'=' | b'_' | b'-' | b'.' | b':' | b'%' | b'~'
                    ))
            {
                *visits += 1;
                cur += 1;
            }
            if cur == val_start {
                break;
            }
            last_valid_end = cur;
        }

        let mut p = cur;
        while p < n && (bytes[p] == b' ' || bytes[p] == b'\t') {
            *visits += 1;
            p += 1;
        }
        if p >= n || bytes[p] != b',' {
            break;
        }
        p += 1;
        while p < n && (bytes[p] == b' ' || bytes[p] == b'\t') {
            *visits += 1;
            p += 1;
        }
        if let Some(next_val_pos) = parse_key_eq(p, visits) {
            cur = next_val_pos;
        } else {
            break;
        }
    }

    (last_valid_end > 0).then_some(last_valid_end)
}
/// Monotonically advancing memoized lookahead cursors guaranteeing true $O(N)$ (`<= 3N` byte
/// visits) across all negative lookaheads in [`scrub_secrets_linear`] (`RT-32`, `CRYP-04`).
struct SecretScrubCursors<'a> {
    raw: &'a str,
    bytes: &'a [u8],
    len: usize,
    lookahead_byte_visits: usize,
    dquote_cursor: usize,
    next_dquote: Option<usize>,
    dquote_exhausted: bool,
    pem_end_cursor: usize,
    next_pem_end: Option<usize>,
    pem_end_exhausted: bool,
    five_dash_cursor: usize,
    next_five_dashes: Option<usize>,
    five_dash_exhausted: bool,
    uri_term_cursor: usize,
    uri_term_initialized: bool,
    db_cred_cursor: usize,
    next_db_cred: Option<usize>,
    db_cred_exhausted: bool,
}

impl<'a> SecretScrubCursors<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            raw,
            bytes: raw.as_bytes(),
            len: raw.len(),
            lookahead_byte_visits: 0,
            dquote_cursor: 0,
            next_dquote: None,
            dquote_exhausted: false,
            pem_end_cursor: 0,
            next_pem_end: None,
            pem_end_exhausted: false,
            five_dash_cursor: 0,
            next_five_dashes: None,
            five_dash_exhausted: false,
            uri_term_cursor: 0,
            uri_term_initialized: false,
            db_cred_cursor: 0,
            next_db_cred: None,
            db_cred_exhausted: false,
        }
    }

    fn next_dquote_at_or_after(&mut self, min_pos: usize) -> Option<usize> {
        if self.dquote_exhausted {
            return None;
        }
        if let Some(q) = self.next_dquote
            && q >= min_pos
        {
            return Some(q);
        }
        let start = self.dquote_cursor.max(min_pos);
        let mut i = start;
        while i < self.len {
            self.lookahead_byte_visits += 1;
            if self.bytes[i] == b'"' {
                self.dquote_cursor = i + 1;
                self.next_dquote = Some(i);
                return Some(i);
            }
            i += 1;
        }
        self.dquote_cursor = self.len;
        self.dquote_exhausted = true;
        self.next_dquote = None;
        None
    }

    fn next_pem_end_at_or_after(&mut self, min_pos: usize) -> Option<usize> {
        const NEEDLE: &[u8] = b"-----end ";
        if self.pem_end_exhausted {
            return None;
        }
        if let Some(idx) = self.next_pem_end
            && idx >= min_pos
        {
            return Some(idx);
        }
        let start = self.pem_end_cursor.max(min_pos);
        let mut i = start;
        while i + NEEDLE.len() <= self.len {
            self.lookahead_byte_visits += 1;
            if self.bytes[i] == b'-' && self.bytes[i..i + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE)
            {
                self.pem_end_cursor = i + 1;
                self.next_pem_end = Some(i);
                return Some(i);
            }
            i += 1;
        }
        self.pem_end_cursor = self.len;
        self.pem_end_exhausted = true;
        self.next_pem_end = None;
        None
    }

    fn next_five_dashes_at_or_after(&mut self, min_pos: usize) -> Option<usize> {
        if self.five_dash_exhausted {
            return None;
        }
        if let Some(idx) = self.next_five_dashes
            && idx >= min_pos
        {
            return Some(idx);
        }
        let start = self.five_dash_cursor.max(min_pos);
        let mut i = start;
        while i + 5 <= self.len {
            self.lookahead_byte_visits += 1;
            if &self.bytes[i..i + 5] == b"-----" {
                self.five_dash_cursor = i + 1;
                self.next_five_dashes = Some(i);
                return Some(i);
            }
            i += 1;
        }
        self.five_dash_cursor = self.len;
        self.five_dash_exhausted = true;
        self.next_five_dashes = None;
        None
    }

    fn uri_terminator_at_or_after(&mut self, min_pos: usize) -> usize {
        if self.uri_term_initialized && min_pos <= self.uri_term_cursor {
            return self.uri_term_cursor;
        }
        let start = self.uri_term_cursor.max(min_pos);
        self.uri_term_initialized = true;
        for (rel, ch) in self.raw[start..].char_indices() {
            self.lookahead_byte_visits += ch.len_utf8();
            if is_uri_or_auth_terminator(ch) {
                self.uri_term_cursor = start + rel;
                return self.uri_term_cursor;
            }
        }
        self.uri_term_cursor = self.len;
        self.len
    }

    /// Finds the next `'@'` or URI query credential parameter (`password=`, `passwd=`, `pwd=`,
    /// `secret=`, `token=`, `api_key=`, `apikey=`) at or after `min_pos` in a single monotonic pass.
    fn next_db_cred_indicator_at_or_after(&mut self, min_pos: usize) -> Option<usize> {
        const PARAM_KEYS: &[&[u8]] = &[
            b"password=",
            b"passwd=",
            b"pwd=",
            b"secret=",
            b"token=",
            b"api_key=",
            b"apikey=",
        ];
        if self.db_cred_exhausted {
            return None;
        }
        if let Some(idx) = self.next_db_cred
            && idx >= min_pos
        {
            return Some(idx);
        }
        let start = self.db_cred_cursor.max(min_pos);
        let mut i = start;
        while i < self.len {
            self.lookahead_byte_visits += 1;
            let b = self.bytes[i];
            if b == b'@' {
                self.db_cred_cursor = i + 1;
                self.next_db_cred = Some(i);
                return Some(i);
            }
            if matches!(b.to_ascii_lowercase(), b'p' | b's' | b't' | b'a') {
                let tail = &self.bytes[i..];
                if PARAM_KEYS
                    .iter()
                    .any(|kw| tail.len() >= kw.len() && tail[..kw.len()].eq_ignore_ascii_case(kw))
                {
                    self.db_cred_cursor = i + 1;
                    self.next_db_cred = Some(i);
                    return Some(i);
                }
            }
            i += 1;
        }
        self.db_cred_cursor = self.len;
        self.db_cred_exhausted = true;
        self.next_db_cred = None;
        None
    }
}

pub(super) fn scrub_secrets_inner(
    raw: &str,
    stop_unclosed_pem_at_dquote: bool,
) -> (String, Vec<ScrubbedSecretSpan>, usize) {
    let mut spans = Vec::new();
    let mut out = String::with_capacity(raw.len());
    let len = raw.len();
    let mut pos = 0usize;
    let mut cursors = SecretScrubCursors::new(raw);

    while pos < len {
        let rest = &raw[pos..];

        // 0. Preserve strictly validated `[REDACTED:<KIND>:b3_<8lowerhex>]` placeholders verbatim.
        //    Lookahead is capped to `<= 64` bytes so repeated `[REDACTED:` with a distant `]`
        //    at 256 KiB executes in O(1) per occurrence (`CRYP-04`, `CRYP-06`).
        if rest.starts_with("[REDACTED:") {
            // Search raw UTF-8 bytes up to `MAX_CANONICAL_REDACTED_PLACEHOLDER_BYTES` so multibyte
            // UTF-8 sequences straddling byte 64 can never panic on a char-boundary slice.
            // Because `b']'` (0x5D) is a single-byte ASCII char, `rel_end + 1` is always a valid
            // UTF-8 character boundary in `rest`.
            let probe_limit = rest.len().min(MAX_CANONICAL_REDACTED_PLACEHOLDER_BYTES);
            if let Some(probe_bytes) = rest.as_bytes().get(..probe_limit)
                && let Some(rel_end) = probe_bytes.iter().position(|&b| b == b']')
                && let Some(candidate) = rest.get(..=rel_end)
                && is_canonical_redacted_placeholder(candidate)
            {
                out.push_str(candidate);
                pos += rel_end + 1;
                continue;
            }
        }

        let Some(ch) = rest.chars().next() else {
            break;
        };

        if is_subtoken_delimiter(ch) {
            out.push(ch);
            pos += ch.len_utf8();
            continue;
        }

        // 1. Multi-line / inline PEM private key or secret block (`-----BEGIN ...`).
        //    Unclosed PEM blocks redact through end-of-string (or enclosing JSON `"` when called
        //    on a raw compact JSON container), with all three lookaheads memoized (`CRYP-04`, `CRYP-06`).
        if starts_with_ignore_ascii_case(rest, b"-----BEGIN ") {
            let abs_bound = if stop_unclosed_pem_at_dquote {
                cursors.next_dquote_at_or_after(pos).unwrap_or(len)
            } else {
                len
            };

            let abs_consume_end = if let Some(abs_end_idx) = cursors.next_pem_end_at_or_after(pos)
                && abs_end_idx < abs_bound
            {
                let after_end_abs = abs_end_idx + "-----END ".len();
                if let Some(abs_close_dashes) = cursors.next_five_dashes_at_or_after(after_end_abs)
                    && abs_close_dashes + 5 <= abs_bound
                {
                    abs_close_dashes + 5
                } else {
                    abs_bound
                }
            } else {
                abs_bound
            };

            let consume_len = abs_consume_end.saturating_sub(pos).max(11.min(rest.len()));
            let pem_span = &rest[..consume_len];
            let placeholder = redaction_tag("PEM_PRIVATE_KEY", pem_span);
            spans.push(ScrubbedSecretSpan {
                kind: "PEM_PRIVATE_KEY".to_string(),
                redaction_placeholder: placeholder.clone(),
            });
            out.push_str(&placeholder);
            pos += consume_len;
            continue;
        }

        // 2a. Explicit `Authorization:` header (`Authorization: Bearer ...`, `AUTHORIZATION: Token ...`,
        //     `authorization: <raw_secret>` — case-insensitive, `CRYP-06`).
        if starts_with_ignore_ascii_case(rest, b"authorization:") {
            let after_colon = &rest[14..];
            let ws_bytes = after_colon
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            let val_area = &after_colon[ws_bytes..];

            let sub_scheme = if starts_with_ignore_ascii_case(val_area, b"bearer ") {
                Some((7usize, 0u8))
            } else if starts_with_ignore_ascii_case(val_area, b"basic ") {
                Some((6usize, 1u8))
            } else if starts_with_ignore_ascii_case(val_area, b"digest ") {
                Some((7usize, 2u8))
            } else if starts_with_ignore_ascii_case(val_area, b"token ") {
                Some((6usize, 0u8))
            } else if starts_with_ignore_ascii_case(val_area, b"apikey ") {
                Some((7usize, 0u8))
            } else if starts_with_ignore_ascii_case(val_area, b"api-key ") {
                Some((8usize, 0u8))
            } else {
                None
            };

            if let Some((scheme_len, mode)) = sub_scheme {
                let after_scheme = &val_area[scheme_len..];
                let extra_ws = after_scheme
                    .bytes()
                    .take_while(|&b| b == b' ' || b == b'\t')
                    .count();
                let tok_start_abs = pos + 14 + ws_bytes + scheme_len + extra_ws;
                let raw_cred_slice = if mode == 2
                    && let Some(dlen) = scan_digest_auth_credentials_len(
                        &raw[tok_start_abs..],
                        !stop_unclosed_pem_at_dquote,
                        &mut cursors.lookahead_byte_visits,
                    ) {
                    &raw[tok_start_abs..tok_start_abs + dlen]
                } else {
                    let tok_end_abs = cursors.uri_terminator_at_or_after(tok_start_abs);
                    &raw[tok_start_abs..tok_end_abs]
                };
                let cred_tok = raw_cred_slice.trim_end_matches(['.', ':']);
                let valid = match mode {
                    1 => is_likely_basic_auth_token(cred_tok),
                    2 => is_likely_digest_auth_token(cred_tok),
                    _ => cred_tok.len() >= 4,
                };
                if valid {
                    let full_len = 14 + ws_bytes + scheme_len + extra_ws + cred_tok.len();
                    let full_span = &rest[..full_len];
                    let placeholder = redaction_tag("AUTHORIZATION_HEADER", full_span);
                    spans.push(ScrubbedSecretSpan {
                        kind: "AUTHORIZATION_HEADER".to_string(),
                        redaction_placeholder: placeholder.clone(),
                    });
                    out.push_str(&placeholder);
                    pos += full_len;
                    continue;
                }
            } else {
                let tok_start_abs = pos + 14 + ws_bytes;
                let tok_end_abs = cursors.uri_terminator_at_or_after(tok_start_abs);
                let cred_tok = raw[tok_start_abs..tok_end_abs].trim_end_matches(['.', ':']);
                if cred_tok.len() >= 6 && is_likely_basic_auth_token(cred_tok) {
                    let full_len = 14 + ws_bytes + cred_tok.len();
                    let full_span = &rest[..full_len];
                    let placeholder = redaction_tag("AUTHORIZATION_HEADER", full_span);
                    spans.push(ScrubbedSecretSpan {
                        kind: "AUTHORIZATION_HEADER".to_string(),
                        redaction_placeholder: placeholder.clone(),
                    });
                    out.push_str(&placeholder);
                    pos += full_len;
                    continue;
                }
            }
        }

        // 2b. Multi-token HTTP Authorization schemes (`Bearer`, `Basic`, `Digest` — case-insensitive).
        let auth_match = if starts_with_ignore_ascii_case(rest, b"bearer ") {
            Some((7usize, "BEARER_TOKEN", 0u8))
        } else if starts_with_ignore_ascii_case(rest, b"basic ") {
            Some((6usize, "BASIC_AUTH", 1u8))
        } else if starts_with_ignore_ascii_case(rest, b"digest ") {
            Some((7usize, "DIGEST_AUTH", 2u8))
        } else {
            None
        };
        if let Some((prefix_len, kind, auth_mode)) = auth_match {
            let after_prefix = &rest[prefix_len..];
            let leading_spaces = after_prefix.bytes().take_while(|&b| b == b' ').count();
            let tok_start_abs = pos + prefix_len + leading_spaces;
            let raw_cred_slice = if auth_mode == 2
                && let Some(dlen) = scan_digest_auth_credentials_len(
                    &raw[tok_start_abs..],
                    !stop_unclosed_pem_at_dquote,
                    &mut cursors.lookahead_byte_visits,
                ) {
                &raw[tok_start_abs..tok_start_abs + dlen]
            } else {
                let tok_end_abs = cursors.uri_terminator_at_or_after(tok_start_abs);
                &raw[tok_start_abs..tok_end_abs]
            };
            let cred_tok = raw_cred_slice.trim_end_matches(['.', ':']);
            let valid_cred = match auth_mode {
                1 => is_likely_basic_auth_token(cred_tok),
                2 => is_likely_digest_auth_token(cred_tok),
                _ => cred_tok.len() >= 4,
            };
            if valid_cred {
                let full_len = prefix_len + leading_spaces + cred_tok.len();
                let full_span = &rest[..full_len];
                let placeholder = redaction_tag(kind, full_span);
                spans.push(ScrubbedSecretSpan {
                    kind: kind.to_string(),
                    redaction_placeholder: placeholder.clone(),
                });
                out.push_str(&placeholder);
                pos += full_len;
                continue;
            }
        }

        // 3. Preserve strictly validated 64-lowercase-hex cryptographic digest prefixes (`sha256:`, `blake3:`, `vk:ed25519:`).
        if let Some(digest_len) = match_canonical_64hex_digest_prefix(rest) {
            out.push_str(&rest[..digest_len]);
            pos += digest_len;
            continue;
        }

        // 4. Credentialed database/broker URIs (`POSTGRES://user:pass@host:5432/db`, `MONGODB+SRV://`,
        //    `REDIS://`, `AMQPS://`, etc.) and HTTP(S) URLs with embedded `user:pass@` authority
        //    credentials (case-insensitive, O(1) amortized via `SecretScrubCursors`, `CRYP-04`, `CRYP-06`).
        let mut matched_uri: Option<(&'static str, usize)> = None;
        for &(scheme, kind) in CREDENTIAL_URI_SCHEMES {
            if starts_with_ignore_ascii_case(rest, scheme.as_bytes()) {
                let uri_end_abs = cursors.uri_terminator_at_or_after(pos);
                let uri_len = uri_end_abs - pos;
                let has_cred = cursors
                    .next_db_cred_indicator_at_or_after(pos + scheme.len())
                    .is_some_and(|cred_pos| cred_pos < uri_end_abs);
                if has_cred {
                    matched_uri = Some((kind, uri_len));
                }
                break;
            }
        }
        if matched_uri.is_none()
            && (starts_with_ignore_ascii_case(rest, b"https://")
                || starts_with_ignore_ascii_case(rest, b"http://"))
        {
            let scheme_len = if starts_with_ignore_ascii_case(rest, b"https://") {
                8
            } else {
                7
            };
            let uri_end_abs = cursors.uri_terminator_at_or_after(pos);
            let uri_len = uri_end_abs - pos;
            let after_scheme = &raw[pos + scheme_len..uri_end_abs];
            let mut authority_len = after_scheme.len();
            let mut found_at_in_authority = false;
            for (idx, &b) in after_scheme.as_bytes().iter().enumerate() {
                cursors.lookahead_byte_visits += 1;
                if matches!(b, b'/' | b'?' | b'#') {
                    authority_len = idx;
                    break;
                }
                if b == b'@' {
                    found_at_in_authority = true;
                }
            }
            let _ = authority_len;
            if found_at_in_authority {
                matched_uri = Some(("HTTP_CREDENTIAL_URI", uri_len));
            }
        }
        if let Some((kind, uri_len)) = matched_uri {
            let uri_span = &rest[..uri_len];
            let placeholder = redaction_tag(kind, uri_span);
            spans.push(ScrubbedSecretSpan {
                kind: kind.to_string(),
                redaction_placeholder: placeholder.clone(),
            });
            out.push_str(&placeholder);
            pos += uri_len;
            continue;
        }

        // 5. Standard delimiter-bounded sub-token scan.
        let mut sub_len = rest.len();
        for (idx, c) in rest.char_indices() {
            cursors.lookahead_byte_visits += c.len_utf8();
            if is_subtoken_delimiter(c) {
                sub_len = idx;
                break;
            }
        }
        let sub = &rest[..sub_len];

        // Strip trailing sentence period if not part of a known dotted token.
        let (candidate, trailing_suffix) =
            if sub.ends_with('.') && !starts_with_ignore_ascii_case(sub, b"ya29.") {
                let trimmed = sub.trim_end_matches('.');
                (trimmed, &sub[trimmed.len()..])
            } else {
                (sub, "")
            };

        let preceded_by_url_scheme_colon = (pos >= 6
            && raw.as_bytes()[pos - 6..pos].eq_ignore_ascii_case(b"https:"))
            || (pos >= 5 && raw.as_bytes()[pos - 5..pos].eq_ignore_ascii_case(b"http:"));

        let mut matched_kind: Option<&'static str> = None;
        for &(prefix, kind) in SINGLE_TOKEN_SECRET_PREFIXES {
            if starts_with_ignore_ascii_case(candidate, prefix.as_bytes())
                && candidate.len() > prefix.len() + 3
            {
                matched_kind = Some(kind);
                break;
            }
        }
        if matched_kind.is_none() && is_aws_access_key_id(candidate) {
            matched_kind = Some("AWS_ACCESS_KEY_ID");
        }
        if matched_kind.is_none()
            && is_aws_secret_access_key_base64(candidate, preceded_by_url_scheme_colon)
        {
            matched_kind = Some("AWS_SECRET_ACCESS_KEY");
        }
        if matched_kind.is_none() {
            matched_kind = match_embedded_secret_inside_subtoken(candidate);
        }
        // Note (`RT-09`, `CRYP-06`): `!candidate.contains('\\')` is intentionally REMOVED so
        // backslashes never exempt high-entropy tokens, and `/`-bearing high-entropy non-URL
        // secret tokens (such as prefixed Base64 secrets after `sha256:not64hex/`) are scrubbed
        // while clean URL paths and `//host/path` URIs remain untouched.
        if matched_kind.is_none()
            && candidate.len() >= 24
            && !(preceded_by_url_scheme_colon && candidate.starts_with("//"))
            && !candidate.starts_with("//")
            && (!candidate.contains('/')
                || (candidate
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'='))
                    && !is_clean_url_path_like(candidate)))
            && char_class_count(candidate) >= 3
            && shannon_entropy_milli_bits(candidate.as_bytes()) >= 4_250
        {
            matched_kind = Some("HIGH_ENTROPY_TOKEN");
        }

        if let Some(kind) = matched_kind {
            let placeholder = redaction_tag(kind, candidate);
            spans.push(ScrubbedSecretSpan {
                kind: kind.to_string(),
                redaction_placeholder: placeholder.clone(),
            });
            out.push_str(&placeholder);
            out.push_str(trailing_suffix);
        } else {
            out.push_str(sub);
        }
        pos += sub_len;
    }

    (out, spans, cursors.lookahead_byte_visits)
}

/// Linear $O(N)$ memoized secret scrubber (Zero-Raw-Secret invariant, `RT-09`, `RT-32`).
///
/// Operates on decoded UTF-8 strings (inside AST leaves/keys or plain text) as well as compact
/// JSON strings, matching `Authorization:` / `Bearer` / `Basic` / `Digest` headers and
/// credentialed URI schemes case-insensitively, redacting unclosed `-----BEGIN ` PEM blocks to
/// end-of-string (or enclosing JSON quote on compact JSON containers), detecting 40-char Base64
/// AWS secret keys containing `/`, validating `[REDACTED:...]` and 64-lowercase-hex digest
/// prefixes strictly, and bounding lookahead byte visits to $\le 3N$ (`CRYP-04`, `CRYP-06`).
#[must_use]
pub fn scrub_secrets_linear(raw: &str) -> (String, Vec<ScrubbedSecretSpan>) {
    let trimmed = raw.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let is_json_container = trimmed.starts_with('{') || trimmed.starts_with('[');
    let (out, spans, _) = scrub_secrets_inner(raw, is_json_container);
    (out, spans)
}

fn decode_named_html_url_entity(body: &str) -> Option<char> {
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
fn decode_commonmark_destination(raw_target: &str) -> (String, bool) {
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
            // 1. Standard `;`-terminated numeric or named HTML character reference.
            if let Some(semi_rel) = bytes[i + 1..].iter().take(16).position(|&b| b == b';') {
                let body = &dest_slice[i + 1..i + 1 + semi_rel];
                let (decoded_ch, is_numeric) = if let Some(hex_digits) =
                    body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
                {
                    (
                        (!hex_digits.is_empty() && hex_digits.len() <= 6)
                            .then(|| u32::from_str_radix(hex_digits, 16).ok())
                            .flatten()
                            .and_then(char::from_u32),
                        true,
                    )
                } else if let Some(dec_digits) = body.strip_prefix('#') {
                    (
                        (!dec_digits.is_empty() && dec_digits.len() <= 7)
                            .then(|| dec_digits.parse::<u32>().ok())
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
            } else if i + 3 <= bytes.len() && bytes[i + 1] == b'#' {
                // 2. Semicolon-omitted HTML5 numeric entity (`&#x68&#x74...` or `&#106avascript:`).
                if matches!(bytes[i + 2], b'x' | b'X') {
                    let hex_len = bytes[i + 3..]
                        .iter()
                        .take(6)
                        .take_while(|b| b.is_ascii_hexdigit())
                        .count();
                    if hex_len > 0
                        && let Ok(hex_str) = core::str::from_utf8(&bytes[i + 3..i + 3 + hex_len])
                        && let Ok(cp) = u32::from_str_radix(hex_str, 16)
                        && let Some(ch) = char::from_u32(cp)
                    {
                        had_obfuscation = true;
                        if !ch.is_ascii_whitespace()
                            && !is_any_control_char(ch)
                            && !is_invisible_or_bidi_char(ch)
                        {
                            out.push(ch);
                        }
                        i += 3 + hex_len;
                        continue;
                    }
                } else {
                    let dec_len = bytes[i + 2..]
                        .iter()
                        .take(7)
                        .take_while(|b| b.is_ascii_digit())
                        .count();
                    if dec_len > 0
                        && let Ok(dec_str) = core::str::from_utf8(&bytes[i + 2..i + 2 + dec_len])
                        && let Ok(cp) = dec_str.parse::<u32>()
                        && let Some(ch) = char::from_u32(cp)
                    {
                        had_obfuscation = true;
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

fn is_unsafe_uri_scheme_decoded(decoded: &str) -> bool {
    starts_with_ignore_ascii_case(decoded, b"javascript:")
        || starts_with_ignore_ascii_case(decoded, b"vbscript:")
        || starts_with_ignore_ascii_case(decoded, b"data:")
}

fn is_unsafe_uri_scheme(raw_target: &str) -> bool {
    let (decoded, _) = decode_commonmark_destination(raw_target);
    is_unsafe_uri_scheme_decoded(&decoded)
}

fn sanitize_host_label_decoded(decoded: &str) -> String {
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

fn sanitize_host_label(raw_target: &str) -> String {
    let (decoded, _) = decode_commonmark_destination(raw_target);
    sanitize_host_label_decoded(&decoded)
}

fn extract_visible_url_host(visible_text: &str) -> Option<String> {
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
fn find_html_open_tag_end(tag_slice: &str, visits: &mut usize) -> (usize, bool) {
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

fn find_closing_html_container_tag(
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

fn neutralize_dangerous_html_tags(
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

fn escape_remaining_angle_brackets(raw: &str) -> (String, usize) {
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

fn normalize_markdown_ref_key(label: &str) -> String {
    let mut out = label.split_whitespace().collect::<Vec<_>>().join(" ");
    out.make_ascii_lowercase();
    out
}

fn parse_bracket_segment(s: &str) -> Option<(&str, usize)> {
    if !s.starts_with('[') {
        return None;
    }
    let mut depth = 0usize;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '[' {
            depth += 1;
        } else if ch == ']' {
            depth -= 1;
            if depth == 0 {
                return Some((&s[1..idx], idx + 1));
            }
        }
    }
    None
}

/// Single-pass $O(N)$ precomputed delimiter index for CommonMark `[...]` brackets, `<...>`
/// autolinks/destinations, and whitespace-bounded `(...)` destinations, plus memoized
/// `"..."`/`'...'` title parsers (`RT-32`, `CRYP-04`, `CRYP-05`).
struct MarkdownDelimiterIndex {
    /// At `'['` positions: `(close_bracket_idx + 1)` as `u32`, or `u32::MAX`.
    /// At `'<'` positions: `close_autolink_gt_idx` (raw, before `<`/`\n`/`\r`) as `u32`, or `u32::MAX`.
    bracket_or_autolink_end: Vec<u32>,
    /// At `'('` positions: `(close_paren_idx + 1)` when closed before ASCII whitespace, or `u32::MAX`.
    /// At `'<'` positions: `close_angle_dest_gt_idx` (escape-aware, before `<`/`\n`/`\r`), or `u32::MAX`.
    ws_paren_or_angle_dest_end: Vec<u32>,
    /// For the unique top-of-stack `'('` whose inner parens balanced prior to ASCII whitespace at
    /// `ws_idx`, stores `ws_idx` as `u32` (so an optional `"title"` + `)` may be checked).
    ws_balanced_top_end: Vec<u32>,
    /// Memoized `parse_optional_title_and_rparen` results keyed by `after_url_idx`.
    title_rparen_cache: BTreeMap<usize, Option<usize>>,
    /// Memoized leading-whitespace `(  url...)` results keyed by `ws_end`.
    leading_ws_paren_cache: BTreeMap<usize, Option<usize>>,
    /// Bitmask of quote delimiters (`bit 0 = '"'`, `bit 1 = '\''`, `bit 2 = '('`) proven unclosed to EOF.
    unclosed_title_quote_mask: u8,
    non_ws_cursor: usize,
}

impl MarkdownDelimiterIndex {
    fn build(s: &str, visits: &mut usize) -> Self {
        let bytes = s.as_bytes();
        let n = bytes.len();
        let mut bracket_or_autolink_end = vec![u32::MAX; n];
        let mut ws_paren_or_angle_dest_end = vec![u32::MAX; n];
        let mut ws_balanced_top_end = vec![u32::MAX; n];
        let mut open_brackets: Vec<usize> = Vec::new();
        let mut open_parens_in_run: Vec<usize> = Vec::new();
        let mut open_raw_lt: Option<usize> = None;
        let mut open_unescaped_lt: Option<usize> = None;
        let mut escaped = false;

        for (idx, &b) in bytes.iter().enumerate() {
            *visits += 1;

            // Raw `<...>` autolink matching (CommonMark §6.5 does not process backslash escapes in autolinks).
            match b {
                b'<' => open_raw_lt = Some(idx),
                b'\n' | b'\r' => open_raw_lt = None,
                b'>' => {
                    if let Some(rlt) = open_raw_lt.take()
                        && let Ok(gt_u32) = u32::try_from(idx)
                    {
                        bracket_or_autolink_end[rlt] = gt_u32;
                    }
                }
                _ => {}
            }

            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if matches!(b, b'\n' | b'\r') {
                open_unescaped_lt = None;
            }
            if b.is_ascii_whitespace() {
                if let Some(&top_p) = open_parens_in_run.last()
                    && let Ok(ws_u32) = u32::try_from(idx)
                {
                    ws_balanced_top_end[top_p] = ws_u32;
                }
                open_parens_in_run.clear();
                continue;
            }
            match b {
                b'[' => open_brackets.push(idx),
                b']' => {
                    if let Some(open_b) = open_brackets.pop()
                        && let Ok(end_u32) = u32::try_from(idx + 1)
                    {
                        bracket_or_autolink_end[open_b] = end_u32;
                    }
                }
                b'(' => open_parens_in_run.push(idx),
                b')' => {
                    if let Some(open_p) = open_parens_in_run.pop()
                        && let Ok(end_u32) = u32::try_from(idx + 1)
                    {
                        ws_paren_or_angle_dest_end[open_p] = end_u32;
                    }
                }
                b'<' => open_unescaped_lt = Some(idx),
                b'>' => {
                    if let Some(ult) = open_unescaped_lt.take()
                        && let Ok(gt_u32) = u32::try_from(idx)
                    {
                        ws_paren_or_angle_dest_end[ult] = gt_u32;
                    }
                }
                _ => {}
            }
        }

        Self {
            bracket_or_autolink_end,
            ws_paren_or_angle_dest_end,
            ws_balanced_top_end,
            title_rparen_cache: BTreeMap::new(),
            leading_ws_paren_cache: BTreeMap::new(),
            unclosed_title_quote_mask: 0,
            non_ws_cursor: 0,
        }
    }

    #[inline]
    fn match_bracket<'a>(&self, s: &'a str, open_pos: usize) -> Option<(&'a str, usize)> {
        if s.as_bytes().get(open_pos) != Some(&b'[') {
            return None;
        }
        let end_u32 = *self.bracket_or_autolink_end.get(open_pos)?;
        if end_u32 == u32::MAX {
            return None;
        }
        let end_abs = end_u32 as usize;
        Some((&s[open_pos + 1..end_abs - 1], end_abs))
    }

    #[inline]
    fn match_autolink_gt(&self, s: &str, open_lt_pos: usize) -> Option<usize> {
        if s.as_bytes().get(open_lt_pos) != Some(&b'<') {
            return None;
        }
        let gt_u32 = *self.bracket_or_autolink_end.get(open_lt_pos)?;
        (gt_u32 != u32::MAX).then_some(gt_u32 as usize)
    }

    fn next_non_ws(&mut self, bytes: &[u8], start: usize, visits: &mut usize) -> usize {
        if start < self.non_ws_cursor && start > 0 && bytes[start - 1].is_ascii_whitespace() {
            return self.non_ws_cursor;
        }
        let mut p = start;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            *visits += 1;
            p += 1;
        }
        if p > start {
            self.non_ws_cursor = p;
        }
        p
    }

    fn parse_optional_title_and_rparen(
        &mut self,
        s: &str,
        after_url_idx: usize,
        visits: &mut usize,
    ) -> Option<usize> {
        if let Some(&cached) = self.title_rparen_cache.get(&after_url_idx) {
            return cached;
        }
        let bytes = s.as_bytes();
        let n = bytes.len();
        let p = self.next_non_ws(bytes, after_url_idx, visits);
        if p >= n {
            self.title_rparen_cache.insert(after_url_idx, None);
            return None;
        }
        if bytes[p] == b')' {
            let res = Some(p + 1);
            self.title_rparen_cache.insert(after_url_idx, res);
            return res;
        }
        // CommonMark requires at least one whitespace character between URL and link title.
        if p == after_url_idx || !matches!(bytes[p], b'"' | b'\'' | b'(') {
            self.title_rparen_cache.insert(after_url_idx, None);
            return None;
        }
        if let Some(&cached_at_q) = self.title_rparen_cache.get(&p) {
            self.title_rparen_cache.insert(after_url_idx, cached_at_q);
            return cached_at_q;
        }

        let (close_delim, mask_bit) = match bytes[p] {
            b'"' => (b'"', 1u8),
            b'\'' => (b'\'', 2u8),
            _ => (b')', 4u8),
        };
        if (self.unclosed_title_quote_mask & mask_bit) != 0 {
            self.title_rparen_cache.insert(p, None);
            self.title_rparen_cache.insert(after_url_idx, None);
            return None;
        }

        let mut escaped = false;
        let mut close_q = None;
        let mut k = p + 1;
        while k < n {
            *visits += 1;
            let b = bytes[k];
            if escaped {
                escaped = false;
                k += 1;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                k += 1;
                continue;
            }
            if close_delim == b')' && b == b'(' {
                // CommonMark forbids unescaped `(` inside `(...)` link titles.
                self.title_rparen_cache.insert(p, None);
                self.title_rparen_cache.insert(after_url_idx, None);
                return None;
            }
            if b == close_delim {
                close_q = Some(k);
                break;
            }
            k += 1;
        }

        let Some(q_end) = close_q else {
            self.unclosed_title_quote_mask |= mask_bit;
            self.title_rparen_cache.insert(p, None);
            self.title_rparen_cache.insert(after_url_idx, None);
            return None;
        };

        let after_title = self.next_non_ws(bytes, q_end + 1, visits);
        let res = (after_title < n && bytes[after_title] == b')').then_some(after_title + 1);
        self.title_rparen_cache.insert(p, res);
        self.title_rparen_cache.insert(after_url_idx, res);
        res
    }

    fn match_paren<'a>(
        &mut self,
        s: &'a str,
        open_pos: usize,
        visits: &mut usize,
    ) -> Option<(&'a str, usize)> {
        let bytes = s.as_bytes();
        let n = bytes.len();
        if open_pos >= n || bytes[open_pos] != b'(' {
            return None;
        }
        let ws_end = self.next_non_ws(bytes, open_pos + 1, visits);
        if ws_end >= n {
            return None;
        }
        if bytes[ws_end] == b')' {
            return Some((&s[open_pos + 1..ws_end], ws_end + 1));
        }

        // 1. Angle-bracketed destination `(<https://evil.tld/a(b> "optional title")`: O(1)
        //    precomputed lookup handling unbalanced `(` AND unbalanced `)` inside `<...>` (`CRYP-05`).
        if bytes[ws_end] == b'<' {
            let gt_u32 = self.ws_paren_or_angle_dest_end[ws_end];
            if gt_u32 == u32::MAX {
                return None;
            }
            let gt_idx = gt_u32 as usize;
            let close_end = self.parse_optional_title_and_rparen(s, gt_idx + 1, visits)?;
            return Some((&s[open_pos + 1..close_end - 1], close_end));
        }

        // 2a. Unbracketed destination with no leading whitespace: O(1) precomputed lookup!
        if ws_end == open_pos + 1 {
            let direct_end = self.ws_paren_or_angle_dest_end[open_pos];
            if direct_end != u32::MAX {
                let end_abs = direct_end as usize;
                return Some((&s[open_pos + 1..end_abs - 1], end_abs));
            }
            let run_ws_idx = self.ws_balanced_top_end[open_pos];
            if run_ws_idx != u32::MAX {
                let close_end =
                    self.parse_optional_title_and_rparen(s, run_ws_idx as usize, visits)?;
                return Some((&s[open_pos + 1..close_end - 1], close_end));
            }
            return None;
        }

        // 2b. Unbracketed destination with leading whitespace `(   https://... )`.
        if let Some(&cached) = self.leading_ws_paren_cache.get(&ws_end) {
            return cached.map(|end_abs| (&s[open_pos + 1..end_abs - 1], end_abs));
        }
        let mut inner_depth = 0usize;
        let mut escaped = false;
        let mut k = ws_end;
        let mut resolved_end = None;
        while k < n {
            *visits += 1;
            let b = bytes[k];
            if escaped {
                escaped = false;
                k += 1;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                k += 1;
                continue;
            }
            if b.is_ascii_whitespace() {
                if inner_depth == 0 {
                    resolved_end = self.parse_optional_title_and_rparen(s, k, visits);
                }
                break;
            }
            if b == b'(' {
                inner_depth += 1;
            } else if b == b')' {
                if inner_depth == 0 {
                    resolved_end = Some(k + 1);
                    break;
                }
                inner_depth -= 1;
            }
            k += 1;
        }
        self.leading_ws_paren_cache.insert(ws_end, resolved_end);
        resolved_end.map(|end_abs| (&s[open_pos + 1..end_abs - 1], end_abs))
    }
}

fn is_standalone_markdown_ref_title_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('(') && trimmed.ends_with(')')))
}

fn collect_markdown_ref_defs(no_comments: &str, visits: &mut usize) -> BTreeMap<String, String> {
    let mut ref_defs: BTreeMap<String, String> = BTreeMap::new();
    let lines: Vec<&str> = no_comments.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if trimmed.starts_with('[') {
            if let Some((ref_label, after_bracket)) = parse_bracket_segment(trimmed) {
                *visits += after_bracket;
                if let Some(after_colon) = trimmed[after_bracket..].strip_prefix(':') {
                    let norm_key = normalize_markdown_ref_key(ref_label);
                    if !norm_key.is_empty() {
                        let same_line_target = after_colon.trim();
                        if !same_line_target.is_empty() {
                            ref_defs
                                .entry(norm_key)
                                .or_insert_with(|| same_line_target.to_string());
                        } else if let Some(next_line) = lines.get(i + 1) {
                            let next_trimmed = next_line.trim();
                            if !next_trimmed.is_empty() && !next_trimmed.starts_with('[') {
                                ref_defs
                                    .entry(norm_key)
                                    .or_insert_with(|| next_trimmed.to_string());
                                i += 2;
                                continue;
                            }
                        }
                    }
                }
            } else {
                *visits += trimmed.len();
            }
        }
        i += 1;
    }

    ref_defs
}

fn is_internal_security_placeholder_label(label: &str) -> bool {
    label.starts_with("REDACTED:")
        || label.starts_with("BLOCKED_HTML_TAG ")
        || label.starts_with("BLOCKED_MARKDOWN_")
        || label.starts_with("BLOCKED_UNSAFE_LINK")
        || label.starts_with("BLOCKED_OBFUSCATED_LINK ")
        || label.starts_with("LINK_DOMAIN_MISMATCH ")
}

fn is_at_line_start_whitespace_only(s: &str, pos: usize) -> bool {
    let prefix = &s.as_bytes()[..pos];
    let line_start = prefix
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |nl| nl + 1);
    prefix[line_start..]
        .iter()
        .all(|&b| b == b' ' || b == b'\t')
}

fn sanitize_visible_link_text(visible_text: &str) -> String {
    visible_text
        .trim()
        .chars()
        .filter(|&c| !matches!(c, '"' | '\n' | '\r' | '<' | '>'))
        .collect()
}

pub(super) fn neutralize_markdown_and_zero_html_inner(raw: &str) -> (String, Vec<String>, usize) {
    let mut hazards = Vec::new();
    let mut lookahead_visits = 0usize;

    // Step 1: Strip hidden HTML comments, emitting `' '` (`RT-22`).
    let no_comments = strip_html_comments(raw, &mut hazards);

    // Step 2: Neutralize dangerous active HTML & XML processing tags (`<script`, `<svg`, `<source`,
    // `<video`, `<style`, `<meta`, `<link`, `<?xml-stylesheet ...?>`, etc., `CRYP-05`).
    let no_raw_html =
        neutralize_dangerous_html_tags(&no_comments, &mut hazards, &mut lookahead_visits);

    // Step 3: Collect single-line, padded, and multi-line CommonMark reference definitions (`CRYP-05`).
    let ref_defs = collect_markdown_ref_defs(&no_raw_html, &mut lookahead_visits);

    // Mark EVERY unsafe-scheme OR external/non-relative CommonMark reference definition for
    // scrubbing (even if unreferenced, defeating CVE-2025-32711 EchoLeak reference injection!).
    let mut scrubbed_ref_hosts: BTreeMap<String, String> = BTreeMap::new();
    for (k, target) in &ref_defs {
        let host = sanitize_host_label(target);
        if is_unsafe_uri_scheme(target) || host != "relative" {
            scrubbed_ref_hosts.insert(k.clone(), host);
        }
    }

    // Step 4: True O(N) precomputed stack index + linear CommonMark image, link & autolink scan.
    let mut delim_idx = MarkdownDelimiterIndex::build(&no_raw_html, &mut lookahead_visits);
    let mut md_cleaned = String::with_capacity(no_raw_html.len());
    let len = no_raw_html.len();
    let bytes = no_raw_html.as_bytes();
    let mut pos = 0usize;

    while pos < len {
        // 4a. CommonMark autolinks (`<https://...>`, `<http://...>`, `<&#x68;ttps://...>`,
        //     `<javascript:...>`, `<data:...>`, `<vbscript:...>`): O(1) precomputed lookup!
        if bytes[pos] == b'<'
            && let Some(j) = delim_idx.match_autolink_gt(&no_raw_html, pos)
        {
            let inside = &no_raw_html[pos + 1..j];
            let (decoded_auto, _) = decode_commonmark_destination(inside);
            if is_unsafe_uri_scheme_decoded(&decoded_auto) {
                hazards.push("blocked_unsafe_link_scheme".to_string());
                md_cleaned.push_str("[BLOCKED_UNSAFE_LINK]");
                pos = j + 1;
                continue;
            }
            if starts_with_ignore_ascii_case(&decoded_auto, b"https://")
                || starts_with_ignore_ascii_case(&decoded_auto, b"http://")
                || decoded_auto.starts_with("//")
            {
                let host = sanitize_host_label_decoded(&decoded_auto);
                hazards.push(format!("blocked_markdown_autolink:{host}"));
                md_cleaned.push_str(&format!("[BLOCKED_MARKDOWN_AUTOLINK host=\"{host}\"]"));
                pos = j + 1;
                continue;
            }
        }

        // 4b. Markdown images: `![alt](url)`, `![alt][ref]`, `![id][]`, or `![id]`.
        if bytes[pos] == b'!'
            && pos + 1 < len
            && bytes[pos + 1] == b'['
            && let Some((alt_text, after_alt_pos)) = delim_idx.match_bracket(&no_raw_html, pos + 1)
        {
            if after_alt_pos < len
                && bytes[after_alt_pos] == b'('
                && let Some((target_raw, after_paren_pos)) =
                    delim_idx.match_paren(&no_raw_html, after_alt_pos, &mut lookahead_visits)
            {
                let host = sanitize_host_label(target_raw);
                hazards.push(format!("blocked_markdown_image:{host}"));
                md_cleaned.push_str(&format!("[BLOCKED_MARKDOWN_IMAGE host=\"{host}\"]"));
                pos = after_paren_pos;
                continue;
            }

            if after_alt_pos < len
                && bytes[after_alt_pos] == b'['
                && let Some((ref_id_raw, after_ref_pos)) =
                    delim_idx.match_bracket(&no_raw_html, after_alt_pos)
            {
                let lookup_key = if ref_id_raw.trim().is_empty() {
                    normalize_markdown_ref_key(alt_text)
                } else {
                    normalize_markdown_ref_key(ref_id_raw)
                };
                let host = ref_defs
                    .get(&lookup_key)
                    .map_or_else(|| "unresolved-ref".to_string(), |u| sanitize_host_label(u));
                scrubbed_ref_hosts.insert(lookup_key, host.clone());
                hazards.push(format!("blocked_reference_image:{host}"));
                md_cleaned.push_str(&format!("[BLOCKED_MARKDOWN_IMAGE host=\"{host}\"]"));
                pos = after_ref_pos;
                continue;
            }

            let shortcut_key = normalize_markdown_ref_key(alt_text);
            if let Some(target_url) = ref_defs.get(&shortcut_key) {
                let host = sanitize_host_label(target_url);
                scrubbed_ref_hosts.insert(shortcut_key, host.clone());
                hazards.push(format!("blocked_reference_image:{host}"));
                md_cleaned.push_str(&format!("[BLOCKED_MARKDOWN_IMAGE host=\"{host}\"]"));
                pos = after_alt_pos;
                continue;
            }
        }

        // 4c. Standard & reference Markdown links: `[visible](target)`, `[visible][ref]`,
        //     `[id][]`, and shortcut `[id]` (`CRYP-05`).
        if bytes[pos] == b'['
            && let Some((visible_text, after_vis_pos)) = delim_idx.match_bracket(&no_raw_html, pos)
            && !is_internal_security_placeholder_label(visible_text)
        {
            // Inline link `[visible](target)`
            if after_vis_pos < len
                && bytes[after_vis_pos] == b'('
                && let Some((target_raw, after_paren_pos)) =
                    delim_idx.match_paren(&no_raw_html, after_vis_pos, &mut lookahead_visits)
            {
                if is_unsafe_uri_scheme(target_raw) {
                    hazards.push("blocked_unsafe_link_scheme".to_string());
                    md_cleaned.push_str("[BLOCKED_UNSAFE_LINK]");
                    pos = after_paren_pos;
                    continue;
                }

                let actual_host = sanitize_host_label(target_raw);
                if let Some(vis_host) = extract_visible_url_host(visible_text)
                    && actual_host != "relative"
                    && vis_host != actual_host
                {
                    let safe_vis = sanitize_visible_link_text(visible_text);
                    hazards.push(format!("link_domain_mismatch:{vis_host}!={actual_host}"));
                    md_cleaned.push_str(&format!(
                        "[LINK_DOMAIN_MISMATCH visible=\"{safe_vis}\" actual_host=\"{actual_host}\"]"
                    ));
                    pos = after_paren_pos;
                    continue;
                }

                let (_, had_obfuscation) = decode_commonmark_destination(target_raw);
                if had_obfuscation && actual_host != "relative" {
                    hazards.push(format!("blocked_obfuscated_link:{actual_host}"));
                    md_cleaned
                        .push_str(&format!("[BLOCKED_OBFUSCATED_LINK host=\"{actual_host}\"]"));
                    pos = after_paren_pos;
                    continue;
                }
            }

            // Full / collapsed reference link `[visible][ref]` or `[id][]`
            if after_vis_pos < len
                && bytes[after_vis_pos] == b'['
                && let Some((ref_id_raw, after_ref_pos)) =
                    delim_idx.match_bracket(&no_raw_html, after_vis_pos)
            {
                let lookup_key = if ref_id_raw.trim().is_empty() {
                    normalize_markdown_ref_key(visible_text)
                } else {
                    normalize_markdown_ref_key(ref_id_raw)
                };
                if let Some(target_raw) = ref_defs.get(&lookup_key) {
                    let actual_host = sanitize_host_label(target_raw);
                    if is_unsafe_uri_scheme(target_raw) {
                        scrubbed_ref_hosts.insert(lookup_key, actual_host);
                        hazards.push("blocked_unsafe_link_scheme".to_string());
                        md_cleaned.push_str("[BLOCKED_UNSAFE_LINK]");
                        pos = after_ref_pos;
                        continue;
                    }
                    let safe_vis = sanitize_visible_link_text(visible_text);
                    if let Some(vis_host) = extract_visible_url_host(visible_text)
                        && actual_host != "relative"
                        && vis_host != actual_host
                    {
                        scrubbed_ref_hosts.insert(lookup_key, actual_host.clone());
                        hazards.push(format!("link_domain_mismatch:{vis_host}!={actual_host}"));
                        md_cleaned.push_str(&format!(
                            "[LINK_DOMAIN_MISMATCH visible=\"{safe_vis}\" actual_host=\"{actual_host}\"]"
                        ));
                        pos = after_ref_pos;
                        continue;
                    }
                    if actual_host != "relative" {
                        scrubbed_ref_hosts.insert(lookup_key, actual_host.clone());
                        hazards.push(format!("blocked_reference_link:{actual_host}"));
                        md_cleaned.push_str(&format!(
                            "[BLOCKED_MARKDOWN_REF_LINK text=\"{safe_vis}\" host=\"{actual_host}\"]"
                        ));
                        pos = after_ref_pos;
                        continue;
                    }
                }
            }

            // Shortcut reference link `[id]` (excluding line-leading `[id]: ...` definitions handled in Step 5).
            let is_ref_def_header = after_vis_pos < len
                && bytes[after_vis_pos] == b':'
                && is_at_line_start_whitespace_only(&no_raw_html, pos);
            if !is_ref_def_header {
                let shortcut_key = normalize_markdown_ref_key(visible_text);
                if let Some(target_raw) = ref_defs.get(&shortcut_key) {
                    let actual_host = sanitize_host_label(target_raw);
                    if is_unsafe_uri_scheme(target_raw) {
                        scrubbed_ref_hosts.insert(shortcut_key, actual_host);
                        hazards.push("blocked_unsafe_link_scheme".to_string());
                        md_cleaned.push_str("[BLOCKED_UNSAFE_LINK]");
                        pos = after_vis_pos;
                        continue;
                    }
                    let safe_vis = sanitize_visible_link_text(visible_text);
                    if let Some(vis_host) = extract_visible_url_host(visible_text)
                        && actual_host != "relative"
                        && vis_host != actual_host
                    {
                        scrubbed_ref_hosts.insert(shortcut_key, actual_host.clone());
                        hazards.push(format!("link_domain_mismatch:{vis_host}!={actual_host}"));
                        md_cleaned.push_str(&format!(
                            "[LINK_DOMAIN_MISMATCH visible=\"{safe_vis}\" actual_host=\"{actual_host}\"]"
                        ));
                        pos = after_vis_pos;
                        continue;
                    }
                    if actual_host != "relative" {
                        scrubbed_ref_hosts.insert(shortcut_key, actual_host.clone());
                        hazards.push(format!("blocked_reference_link:{actual_host}"));
                        md_cleaned.push_str(&format!(
                            "[BLOCKED_MARKDOWN_REF_LINK text=\"{safe_vis}\" host=\"{actual_host}\"]"
                        ));
                        pos = after_vis_pos;
                        continue;
                    }
                }
            }
        }

        let Some(ch) = no_raw_html[pos..].chars().next() else {
            break;
        };
        md_cleaned.push(ch);
        pos += ch.len_utf8();
    }

    // Step 5: Scrub single-line & multi-line `[ref]: ...` definitions backing external/unsafe URLs.
    let refs_scrubbed = if scrubbed_ref_hosts.is_empty() {
        md_cleaned
    } else {
        let had_trailing_newline = md_cleaned.ends_with('\n');
        let lines: Vec<&str> = md_cleaned.lines().collect();
        let mut filtered_lines = Vec::with_capacity(lines.len());
        let mut idx = 0usize;
        while idx < lines.len() {
            let line = lines[idx];
            let trimmed = line.trim_start();
            let mut replaced = false;
            if trimmed.starts_with('[')
                && let Some((ref_label, consumed)) = parse_bracket_segment(trimmed)
                && let Some(after_colon) = trimmed[consumed..].strip_prefix(':')
            {
                let key = normalize_markdown_ref_key(ref_label);
                if let Some(host) = scrubbed_ref_hosts.get(&key) {
                    hazards.push(format!("blocked_markdown_ref_def:{host}"));
                    filtered_lines.push(format!(
                        "[BLOCKED_MARKDOWN_IMAGE_REF id=\"{key}\" host=\"{host}\"]"
                    ));
                    replaced = true;
                    if after_colon.trim().is_empty() && idx + 1 < lines.len() {
                        // Drop the multi-line destination continuation line (+ optional line-3 title).
                        let mut skip = 2usize;
                        if idx + 2 < lines.len()
                            && is_standalone_markdown_ref_title_line(lines[idx + 2])
                        {
                            skip = 3;
                        }
                        idx += skip;
                        continue;
                    }
                    if idx + 1 < lines.len()
                        && is_standalone_markdown_ref_title_line(lines[idx + 1])
                    {
                        idx += 2;
                        continue;
                    }
                }
            }
            if !replaced {
                filtered_lines.push(line.to_string());
            }
            idx += 1;
        }
        let mut joined = filtered_lines.join("\n");
        if had_trailing_newline {
            joined.push('\n');
        }
        joined
    };

    // Step 6: Escape `<untrusted_...>` / `</untrusted_...>` tags and enforce full Zero-HTML
    // (`<` -> `&lt;`, `>` -> `&gt;`) so zero raw HTML or XML delimiter brackets survive.
    let (delimiter_safe, escaped_tags) = escape_untrusted_xml_delimiters(&refs_scrubbed);
    if escaped_tags > 0 {
        hazards.push(format!("escaped_untrusted_delimiter_tags:{escaped_tags}"));
    }
    let (zero_html, escaped_angles) = escape_remaining_angle_brackets(&delimiter_safe);
    if escaped_angles > 0 {
        hazards.push(format!("escaped_raw_html_angles:{escaped_angles}"));
    }

    (zero_html, hazards, lookahead_visits)
}

/// Neutralizes CommonMark & HTML exfiltration vectors (`CVE-2025-32711`), space-folds HTML
/// comments (`RT-22`), escapes spotlighting delimiters, and enforces **Zero-HTML** (`<` -> `&lt;`,
/// `>` -> `&gt;`) so zero raw HTML tags or XML closing tags survive (`RT-09`, `RT-32`).
#[must_use]
pub fn neutralize_markdown_and_zero_html(raw: &str) -> (String, Vec<String>) {
    let (clean, hazards, _) = neutralize_markdown_and_zero_html_inner(raw);
    (clean, hazards)
}

/// Neutralizes Markdown & HTML exfiltration vectors and enforces Zero-HTML delimiter safety.
#[must_use]
pub fn neutralize_markdown_exfiltration(raw: &str) -> (String, Vec<String>) {
    neutralize_markdown_and_zero_html(raw)
}
