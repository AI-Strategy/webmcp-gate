use std::collections::BTreeMap;

use super::html_escape::*;
use super::secret_scrub::starts_with_ignore_ascii_case;

pub(super) fn normalize_markdown_ref_key(label: &str) -> String {
    let mut out = label.split_whitespace().collect::<Vec<_>>().join(" ");
    out.make_ascii_lowercase();
    out
}

pub(super) fn parse_bracket_segment(s: &str) -> Option<(&str, usize)> {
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
pub(super) struct MarkdownDelimiterIndex {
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

pub(super) fn is_standalone_markdown_ref_title_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('(') && trimmed.ends_with(')')))
}

/// Strips repeatable CommonMark block-container prefixes (leading whitespace, blockquote `>`,
/// unordered list markers `- `, `* `, `+ `, and ordered list markers `1. `, `1) `) so reference
/// definitions hoisted from list items or blockquotes (`- [pixel]: https://...`) are always
/// discovered and scrubbed (`RT2-23`, `CVE-2025-32711`).
pub(super) fn strip_commonmark_block_prefixes(mut line: &str) -> &str {
    loop {
        let trimmed = line.trim_start();
        if let Some(after_bq) = trimmed.strip_prefix('>') {
            line = after_bq;
            continue;
        }
        let bytes = trimmed.as_bytes();
        // Unordered list marker: `-`, `*`, or `+` followed by space/tab (or end of line).
        if let Some(&first) = bytes.first()
            && matches!(first, b'-' | b'*' | b'+')
            && bytes.get(1).is_some_and(|&b| b == b' ' || b == b'\t')
        {
            line = &trimmed[2..];
            continue;
        }
        // Ordered list marker: 1..=9 ASCII digits followed by `.` or `)` and space/tab.
        let digit_count = bytes
            .iter()
            .take(9)
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digit_count > 0
            && bytes
                .get(digit_count)
                .is_some_and(|&b| b == b'.' || b == b')')
            && bytes
                .get(digit_count + 1)
                .is_some_and(|&b| b == b' ' || b == b'\t')
        {
            line = &trimmed[digit_count + 2..];
            continue;
        }
        return trimmed;
    }
}

pub(super) fn collect_markdown_ref_defs(
    no_comments: &str,
    visits: &mut usize,
) -> BTreeMap<String, String> {
    let mut ref_defs: BTreeMap<String, String> = BTreeMap::new();
    let lines: Vec<&str> = no_comments.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = strip_commonmark_block_prefixes(lines[i]);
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
                            let next_trimmed = strip_commonmark_block_prefixes(next_line).trim();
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

pub(super) fn is_internal_security_placeholder_label(label: &str) -> bool {
    label.starts_with("REDACTED:")
        || label.starts_with("BLOCKED_HTML_TAG ")
        || label.starts_with("BLOCKED_MARKDOWN_")
        || label.starts_with("BLOCKED_UNSAFE_LINK")
        || label.starts_with("BLOCKED_OBFUSCATED_LINK ")
        || label.starts_with("LINK_DOMAIN_MISMATCH ")
}

pub(super) fn is_at_line_start_whitespace_only(s: &str, pos: usize) -> bool {
    let prefix = &s.as_bytes()[..pos];
    let line_start = prefix
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |nl| nl + 1);
    strip_commonmark_block_prefixes(&s[line_start..pos]).is_empty()
}

pub(super) fn sanitize_visible_link_text(visible_text: &str) -> String {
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
            let host = if let Some(target_url) = ref_defs.get(&shortcut_key) {
                let h = sanitize_host_label(target_url);
                scrubbed_ref_hosts.insert(shortcut_key, h.clone());
                h
            } else {
                "unresolved-ref".to_string()
            };
            hazards.push(format!("blocked_reference_image:{host}"));
            md_cleaned.push_str(&format!("[BLOCKED_MARKDOWN_IMAGE host=\"{host}\"]"));
            pos = after_alt_pos;
            continue;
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
            let trimmed = strip_commonmark_block_prefixes(line);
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
                            && is_standalone_markdown_ref_title_line(
                                strip_commonmark_block_prefixes(lines[idx + 2]),
                            )
                        {
                            skip = 3;
                        }
                        idx += skip;
                        continue;
                    }
                    if idx + 1 < lines.len()
                        && is_standalone_markdown_ref_title_line(strip_commonmark_block_prefixes(
                            lines[idx + 1],
                        ))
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
