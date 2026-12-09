use super::{CREDENTIAL_URI_SCHEMES, SINGLE_TOKEN_SECRET_PREFIXES, ScrubbedSecretSpan};

pub(super) fn shannon_entropy_milli_bits(bytes: &[u8]) -> u32 {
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

pub(super) fn char_class_count(s: &str) -> u8 {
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

pub(super) fn redaction_tag(kind: &str, raw_token: &str) -> String {
    let hex = blake3::hash(raw_token.as_bytes()).to_hex().to_string();
    let short = &hex[..8];
    format!("[REDACTED:{kind}:b3_{short}]")
}

#[inline]
pub(super) fn is_subtoken_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '{' | '}' | '[' | ']' | ':' | ',' | ';' | '=' | '&' | '?' | '(' | ')'
        )
}

#[inline]
pub(super) fn is_uri_or_auth_terminator(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '{' | '}' | '[' | ']' | ',' | ';' | '(' | ')' | '<' | '>'
        )
}

pub(super) fn is_likely_basic_auth_token(token: &str) -> bool {
    if token.len() < 4 {
        return false;
    }
    // Distinguish Base64 / credential tokens (e.g. `dXNlcjpwYXNz==`, `YTpi`, `secret_123`)
    // from normal English TitleCase/lowercase words like `"Basic Plan"` or `"Basic tier"`.
    let has_non_alpha = token.chars().any(|c| !c.is_ascii_alphabetic());
    let has_interior_upper = token.chars().skip(1).any(|c| c.is_ascii_uppercase());
    has_non_alpha || has_interior_upper || token.len() >= 16
}

pub(super) fn is_likely_digest_auth_token(token: &str) -> bool {
    token.len() >= 8 && (token.contains('=') || token.chars().any(|c| c.is_ascii_digit()))
}

pub(super) fn is_aws_access_key_id(token: &str) -> bool {
    (token.starts_with("AKIA") || token.starts_with("ASIA"))
        && token.len() == 20
        && token
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Returns `true` if `seg` looks like a clean, non-random URL path component (`"api"`, `"v2"`,
/// `"webhooks"`, `"deliveries05"`, `"948371"`, `"Endpoints"`), preventing false positives on
/// 40-character clean URL paths while catching genuine mixed-case Base64 AWS secret keys (`CRYP-06`).
pub(super) fn is_clean_url_path_segment(seg: &str) -> bool {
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

pub(super) fn is_clean_url_path_like(token: &str) -> bool {
    token.contains('/') && !token.contains('+') && token.split('/').all(is_clean_url_path_segment)
}

pub(super) fn is_aws_secret_access_key_base64(
    token: &str,
    preceded_by_url_scheme_colon: bool,
) -> bool {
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

pub(super) const MAX_CANONICAL_REDACTED_PLACEHOLDER_BYTES: usize = 64;

pub(super) fn is_canonical_redacted_placeholder(candidate: &str) -> bool {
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
pub(super) fn match_canonical_64hex_digest_prefix(rest: &str) -> Option<usize> {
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
pub(super) fn starts_with_ignore_ascii_case(haystack: &str, needle_ascii: &[u8]) -> bool {
    haystack.len() >= needle_ascii.len()
        && haystack.as_bytes()[..needle_ascii.len()].eq_ignore_ascii_case(needle_ascii)
}

/// Matches interior known secret prefixes or fixed-length AWS keys embedded after `_` or `-`
/// inside compound tokens (e.g. `sha256:not64hex_with_secret_ghp_...` or
/// `not64hex_wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`) in strict $O(|candidate|)$ time (`CRYP-04`, `CRYP-06`).
pub(super) fn match_embedded_secret_inside_subtoken(candidate: &str) -> Option<&'static str> {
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
pub(super) fn scan_digest_auth_credentials_len(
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
pub(super) struct SecretScrubCursors<'a> {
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
    uri_last_http_query_secret: Option<usize>,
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
            uri_last_http_query_secret: None,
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
        const HTTP_QUERY_SECRET_KEYS: &[&[u8]] = &[
            b"key=",
            b"api_key=",
            b"apikey=",
            b"token=",
            b"access_token=",
            b"secret=",
            b"password=",
            b"passwd=",
            b"pwd=",
            b"x-amz-signature=",
            b"client_secret=",
            b"auth=",
        ];
        if self.uri_term_initialized && min_pos <= self.uri_term_cursor {
            return self.uri_term_cursor;
        }
        let start = self.uri_term_cursor.max(min_pos);
        self.uri_term_initialized = true;
        self.uri_last_http_query_secret = None;
        for (rel, ch) in self.raw[start..].char_indices() {
            self.lookahead_byte_visits += ch.len_utf8();
            if is_uri_or_auth_terminator(ch) {
                self.uri_term_cursor = start + rel;
                return self.uri_term_cursor;
            }
            if matches!(ch, '?' | '&' | '#') {
                let abs = start + rel;
                let tail = &self.bytes[abs + 1..];
                for &kw in HTTP_QUERY_SECRET_KEYS {
                    if tail.len() > kw.len()
                        && tail[..kw.len()].eq_ignore_ascii_case(kw)
                        && !matches!(
                            tail[kw.len()],
                            b'&' | b'#'
                                | b' '
                                | b'\t'
                                | b'\n'
                                | b'\r'
                                | b'"'
                                | b'\''
                                | b')'
                                | b'>'
                                | b']'
                        )
                    {
                        self.uri_last_http_query_secret = Some(abs);
                        break;
                    }
                }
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

/// Validates an ISO/IEC 7812 payment card PAN (`13..=19` ASCII digits, IIN leading digit `2..=6`)
/// using the Luhn mod-10 checksum (`RT2-24`).
fn passes_luhn_pan(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    if !matches!(digits[0], b'2' | b'3' | b'4' | b'5' | b'6') {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        if !d.is_ascii_digit() {
            return false;
        }
        let mut val = u32::from(d - b'0');
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Attempts to match a contiguous, hyphen-, or space-delimited Luhn-validated payment card PAN
/// starting at `pos` in `raw` (`RT2-24`). Runs in $O(1)$ bounded time (at most 28 bytes inspected)
/// with zero heap allocations.
fn scan_luhn_pan_len(raw: &str, pos: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let first = *bytes.get(pos)?;
    if !matches!(first, b'2' | b'3' | b'4' | b'5' | b'6') {
        return None;
    }
    if pos > 0 {
        let prev = bytes[pos - 1];
        if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'.') {
            return None;
        }
    }

    let mut digits = [0u8; 20];
    let mut digit_count = 0usize;
    let mut last_digit_end = pos;
    let mut prev_sep = false;
    let mut i = pos;
    let max_scan = (pos + 28).min(bytes.len());

    while i < max_scan {
        let b = bytes[i];
        if b.is_ascii_digit() {
            if digit_count >= 19 {
                // 20+ digits is not a payment card PAN; reject the entire run.
                return None;
            }
            digits[digit_count] = b;
            digit_count += 1;
            last_digit_end = i + 1;
            prev_sep = false;
            i += 1;
        } else if (b == b'-' || b == b' ') && !prev_sep && digit_count > 0 {
            prev_sep = true;
            i += 1;
        } else {
            break;
        }
    }

    if !(13..=19).contains(&digit_count) {
        return None;
    }
    if let Some(&after) = bytes.get(last_digit_end)
        && (after.is_ascii_alphanumeric() || after == b'_')
    {
        return None;
    }

    if passes_luhn_pan(&digits[..digit_count]) {
        Some(last_digit_end - pos)
    } else {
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
            if found_at_in_authority {
                matched_uri = Some(("HTTP_CREDENTIAL_URI", uri_len));
            } else if cursors
                .uri_last_http_query_secret
                .is_some_and(|secret_pos| {
                    secret_pos >= pos + scheme_len + authority_len && secret_pos < uri_end_abs
                })
            {
                matched_uri = Some(("HTTP_QUERY_SECRET_URI", uri_len));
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

        // 4b. Luhn-validated payment card PANs (`13..=19` digits, contiguous/hyphen/space delimited,
        //     `RT2-24` Zero-Raw-PAN invariant).
        if let Some(pan_len) = scan_luhn_pan_len(raw, pos) {
            let pan_span = &rest[..pan_len];
            let placeholder = redaction_tag("PAYMENT_CARD_PAN", pan_span);
            spans.push(ScrubbedSecretSpan {
                kind: "PAYMENT_CARD_PAN".to_string(),
                redaction_placeholder: placeholder.clone(),
            });
            out.push_str(&placeholder);
            pos += pan_len;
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
            && candidate.len() >= 32
            && candidate.bytes().all(|b| b.is_ascii_hexdigit())
            && shannon_entropy_milli_bits(candidate.as_bytes()) >= 3_500
        {
            matched_kind = Some("HEX_SECRET_TOKEN");
        }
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
