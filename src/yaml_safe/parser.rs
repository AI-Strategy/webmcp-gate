use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) struct YamlLine<'a> {
    line_no: usize,
    indent: usize,
    content: &'a str,
}

/// Strips trailing `# ...` comments that occur outside single or double quotes, while rejecting
/// unclosed quotes on the line.
pub(super) fn strip_unquoted_comment(line: &str, line_no: usize) -> Result<&str, WebMcpGateError> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut iter = line.char_indices().peekable();

    while let Some((idx, ch)) = iter.next() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                if iter.peek().is_some_and(|&(_, next_ch)| next_ch == '\'') {
                    let _ = iter.next();
                } else {
                    in_single = false;
                }
            }
            continue;
        }

        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => {
                return Ok(line[..idx].trim_end());
            }
            _ => {}
        }
    }

    if in_single || in_double || escaped {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "unclosed quoted string on YAML line {line_no}"
        )));
    }

    Ok(line.trim_end())
}

/// Rejects forbidden YAML 1.2 constructs (`&`, `*`, `!`, `{`, `}`, `%`) anywhere outside quotes.
pub(super) fn reject_forbidden_unquoted_constructs(
    segment: &str,
    line_no: usize,
) -> Result<(), WebMcpGateError> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut iter = segment.chars().peekable();

    while let Some(ch) = iter.next() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                if iter.peek() == Some(&'\'') {
                    let _ = iter.next();
                } else {
                    in_single = false;
                }
            }
            continue;
        }

        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '&' => {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "YAML anchor ('&') is forbidden on line {line_no}"
                )));
            }
            '*' => {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "YAML alias ('*') is forbidden on line {line_no}"
                )));
            }
            '!' => {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "YAML custom/explicit tag ('!' / '!!') is forbidden on line {line_no}"
                )));
            }
            '{' | '}' => {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "YAML flow mapping ('{{...}}') is forbidden on line {line_no}"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn parse_scalar_token(
    raw_val: &str,
    field: &str,
    line_no: usize,
) -> Result<SafeYamlScalar, WebMcpGateError> {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return Ok(SafeYamlScalar {
            value: String::new(),
            was_quoted: false,
        });
    }

    if !trimmed.starts_with('"')
        && !trimmed.starts_with('\'')
        && (trimmed.starts_with('|') || trimmed.starts_with('>'))
    {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "multiline block scalar ('{trimmed}') is forbidden in Safe YAML on line {line_no}"
        )));
    }

    reject_forbidden_unquoted_constructs(trimmed, line_no)?;

    let (parsed, was_quoted) = if trimmed.starts_with('"') {
        if !trimmed.ends_with('"') || trimmed.len() < 2 {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "malformed double-quoted scalar on line {line_no}"
            )));
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let Some(esc) = chars.next() else {
                    return Err(WebMcpGateError::SafeYamlError(format!(
                        "dangling escape in double-quoted scalar on line {line_no}"
                    )));
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => {
                        return Err(WebMcpGateError::SafeYamlError(format!(
                            "unsupported escape '\\{other}' in Safe YAML on line {line_no} (use literal UTF-8)"
                        )));
                    }
                }
            } else if ch == '"' {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "unescaped quote inside scalar on line {line_no}"
                )));
            } else {
                out.push(ch);
            }
        }
        (out, true)
    } else if trimmed.starts_with('\'') {
        if !trimmed.ends_with('\'') || trimmed.len() < 2 {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "malformed single-quoted scalar on line {line_no}"
            )));
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                    out.push('\'');
                } else {
                    return Err(WebMcpGateError::SafeYamlError(format!(
                        "unescaped single quote inside single-quoted scalar on line {line_no}"
                    )));
                }
            } else {
                out.push(ch);
            }
        }
        (out, true)
    } else {
        if trimmed.starts_with('%') || trimmed.starts_with('@') || trimmed.starts_with('`') {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "reserved YAML indicator at start of unquoted scalar on line {line_no}"
            )));
        }
        (trimmed.to_string(), false)
    };

    reject_schema_unicode_and_controls(field, &parsed, false)?;
    reject_prompt_injection(field, &parsed)?;
    Ok(SafeYamlScalar {
        value: parsed,
        was_quoted,
    })
}

pub(super) fn parse_inline_flow_list(
    raw_val: &str,
    field: &str,
    line_no: usize,
    depth: usize,
    key_counter: &mut usize,
) -> Result<Vec<SafeYamlScalar>, WebMcpGateError> {
    if depth > MAX_SAFE_YAML_DEPTH {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "YAML flow list nesting depth {depth} exceeds maximum allowed depth {MAX_SAFE_YAML_DEPTH} on line {line_no}"
        )));
    }
    let trimmed = raw_val.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "unclosed YAML flow sequence on line {line_no}"
        )));
    };
    reject_forbidden_unquoted_constructs(inner, line_no)?;

    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }

    // Split on top-level commas outside quotes while rejecting nested `[` / `]`.
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut saw_comma = false;
    let mut iter = inner.char_indices().peekable();

    while let Some((idx, ch)) = iter.next() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                if iter.peek().is_some_and(|&(_, next_ch)| next_ch == '\'') {
                    let _ = iter.next();
                } else {
                    in_single = false;
                }
            }
            continue;
        }

        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '[' | ']' => {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "nested YAML flow sequences are forbidden on line {line_no}"
                )));
            }
            ',' => {
                saw_comma = true;
                *key_counter = key_counter.saturating_add(1);
                if *key_counter > MAX_SAFE_YAML_KEYS {
                    return Err(WebMcpGateError::SafeYamlError(format!(
                        "YAML key/item count exceeded maximum ({MAX_SAFE_YAML_KEYS})"
                    )));
                }
                let elem_raw = inner[start..idx].trim();
                if elem_raw.is_empty() {
                    return Err(WebMcpGateError::SafeYamlError(format!(
                        "empty element in flow sequence on line {line_no}"
                    )));
                }
                if !elem_raw.starts_with('"')
                    && !elem_raw.starts_with('\'')
                    && (elem_raw.contains(": ") || elem_raw.ends_with(':'))
                {
                    return Err(WebMcpGateError::SafeYamlError(format!(
                        "unquoted compact mapping inside YAML flow sequence is forbidden on line {line_no}"
                    )));
                }
                items.push(parse_scalar_token(elem_raw, field, line_no)?);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_single || in_double || escaped {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "unclosed quoted string in YAML flow sequence on line {line_no}"
        )));
    }

    let tail = inner[start..].trim();
    if !tail.is_empty() {
        *key_counter = key_counter.saturating_add(1);
        if *key_counter > MAX_SAFE_YAML_KEYS {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "YAML key/item count exceeded maximum ({MAX_SAFE_YAML_KEYS})"
            )));
        }
        if !tail.starts_with('"')
            && !tail.starts_with('\'')
            && (tail.contains(": ") || tail.ends_with(':'))
        {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "unquoted compact mapping inside YAML flow sequence is forbidden on line {line_no}"
            )));
        }
        items.push(parse_scalar_token(tail, field, line_no)?);
    } else if saw_comma {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "trailing comma / empty element in flow sequence on line {line_no}"
        )));
    }

    Ok(items)
}

pub(super) fn validate_yaml_key(raw_key: &str, line_no: usize) -> Result<String, WebMcpGateError> {
    let key = raw_key.trim();
    if key == "<<" {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "YAML merge key ('<<:') is forbidden on line {line_no}"
        )));
    }
    if key.is_empty() || key.len() > 64 {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "invalid YAML key length on line {line_no}"
        )));
    }
    reject_forbidden_unquoted_constructs(key, line_no)?;
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "invalid characters in YAML key '{key}' on line {line_no}"
        )));
    }
    reject_schema_unicode_and_controls("yaml.key", key, true)?;
    reject_prompt_injection("yaml.key", key)?;
    Ok(key.to_string())
}

pub(super) fn parse_yaml_block(
    lines: &[YamlLine<'_>],
    cursor: &mut usize,
    block_indent: usize,
    depth: usize,
    key_counter: &mut usize,
) -> Result<SafeYamlValue, WebMcpGateError> {
    if depth > MAX_SAFE_YAML_DEPTH {
        let line_no = lines.get(*cursor).map_or(0, |l| l.line_no);
        return Err(WebMcpGateError::SafeYamlError(format!(
            "YAML nesting depth {depth} exceeds maximum allowed depth {MAX_SAFE_YAML_DEPTH} on line {line_no}"
        )));
    }

    let Some(first) = lines.get(*cursor) else {
        return Ok(SafeYamlValue::Map(BTreeMap::new()));
    };

    // Block sequence (`- item`)
    if first.content == "-" || first.content.starts_with("- ") {
        let mut list = Vec::new();
        while let Some(line) = lines.get(*cursor) {
            if line.indent < block_indent {
                break;
            }
            if line.indent > block_indent {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "unexpected indentation inside YAML list on line {}",
                    line.line_no
                )));
            }
            let Some(item_rest) = line.content.strip_prefix('-') else {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "cannot mix YAML list items and mapping keys at same indentation on line {}",
                    line.line_no
                )));
            };
            if !item_rest.is_empty() && !item_rest.starts_with(' ') {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "missing space after '-' list indicator on line {}",
                    line.line_no
                )));
            }
            let item_trimmed = item_rest.trim();
            if item_trimmed.is_empty() || item_trimmed.contains(": ") || item_trimmed.ends_with(':')
            {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "nested mappings inside YAML lists are forbidden in Safe YAML subset on line {}",
                    line.line_no
                )));
            }

            *key_counter = key_counter.saturating_add(1);
            if *key_counter > MAX_SAFE_YAML_KEYS {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "YAML key/item count exceeded maximum ({MAX_SAFE_YAML_KEYS})"
                )));
            }

            let val = parse_scalar_token(item_trimmed, "yaml.list_item", line.line_no)?;
            list.push(val);
            *cursor += 1;
        }
        return Ok(SafeYamlValue::List(list));
    }

    // Block mapping (`key: value` or `key:\n  ...`)
    let mut map = BTreeMap::new();
    while let Some(line) = lines.get(*cursor) {
        if line.indent < block_indent {
            break;
        }
        if line.indent > block_indent {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "inconsistent YAML mapping indentation on line {}",
                line.line_no
            )));
        }
        if line.content == "-" || line.content.starts_with("- ") {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "cannot mix mapping keys and list items at same indentation on line {}",
                line.line_no
            )));
        }

        let Some((raw_key, raw_rest)) = line.content.split_once(':') else {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "expected 'key: value' mapping entry on line {}",
                line.line_no
            )));
        };
        let key = validate_yaml_key(raw_key, line.line_no)?;
        if map.contains_key(&key) {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "duplicate YAML key '{key}' rejected on line {}",
                line.line_no
            )));
        }

        *key_counter = key_counter.saturating_add(1);
        if *key_counter > MAX_SAFE_YAML_KEYS {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "YAML key/item count exceeded maximum ({MAX_SAFE_YAML_KEYS})"
            )));
        }

        if !raw_rest.is_empty() && !raw_rest.starts_with(' ') {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "missing space after ':' for key '{key}' on line {}",
                line.line_no
            )));
        }

        let val_trimmed = raw_rest.trim();
        let current_line_no = line.line_no;
        *cursor += 1;

        let value = if val_trimmed.is_empty() {
            if let Some(next_line) = lines.get(*cursor)
                && next_line.indent > block_indent
            {
                let child_indent = next_line.indent;
                parse_yaml_block(lines, cursor, child_indent, depth + 1, key_counter)?
            } else {
                SafeYamlValue::Scalar {
                    value: String::new(),
                    was_quoted: false,
                }
            }
        } else if val_trimmed.starts_with('[') {
            let field = format!("yaml.{key}");
            let list = parse_inline_flow_list(
                val_trimmed,
                &field,
                current_line_no,
                depth + 1,
                key_counter,
            )?;
            SafeYamlValue::List(list)
        } else {
            let field = format!("yaml.{key}");
            let scalar = parse_scalar_token(val_trimmed, &field, current_line_no)?;
            SafeYamlValue::Scalar {
                value: scalar.value,
                was_quoted: scalar.was_quoted,
            }
        };

        map.insert(key, value);
    }

    Ok(SafeYamlValue::Map(map))
}

/// Parses a strict Safe YAML root mapping (`<= 16 KiB`, `depth <= 3`, `keys <= 64`).
pub fn parse_safe_yaml_mapping(
    raw_yaml: &str,
) -> Result<BTreeMap<String, SafeYamlValue>, WebMcpGateError> {
    if raw_yaml.len() > MAX_SAFE_YAML_BYTES {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "YAML payload size {} bytes exceeds maximum {} bytes",
            raw_yaml.len(),
            MAX_SAFE_YAML_BYTES
        )));
    }

    reject_schema_unicode_and_controls("yaml", raw_yaml, false)?;

    let mut prepared: Vec<YamlLine<'_>> = Vec::new();
    for (idx, raw_line) in raw_yaml.lines().enumerate() {
        let line_no = idx + 1;
        let no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        let indent = no_cr.bytes().take_while(|&b| b == b' ').count();
        if no_cr[indent..].starts_with('\t') || no_cr[..indent].contains('\t') {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "tab indentation is forbidden in Safe YAML on line {line_no}"
            )));
        }

        let stripped = strip_unquoted_comment(&no_cr[indent..], line_no)?;
        if stripped.is_empty() {
            continue;
        }

        if stripped.starts_with('%') {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "YAML directive ('{stripped}') is forbidden on line {line_no}"
            )));
        }
        if stripped == "---"
            || stripped.starts_with("--- ")
            || stripped == "..."
            || stripped.starts_with("... ")
        {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "multi-document YAML marker ('{stripped}') is forbidden on line {line_no}"
            )));
        }

        prepared.push(YamlLine {
            line_no,
            indent,
            content: stripped,
        });
    }

    if prepared.is_empty() {
        return Ok(BTreeMap::new());
    }
    if prepared[0].indent != 0 {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "root YAML key must have zero indentation on line {}",
            prepared[0].line_no
        )));
    }

    let mut cursor = 0usize;
    let mut key_counter = 0usize;
    let root = parse_yaml_block(&prepared, &mut cursor, 0, 1, &mut key_counter)?;
    if cursor < prepared.len() {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "trailing unparsed YAML content on line {}",
            prepared[cursor].line_no
        )));
    }

    match root {
        SafeYamlValue::Map(m) => Ok(m),
        _ => Err(WebMcpGateError::SafeYamlError(
            "Safe YAML root document must be a key-value mapping".to_string(),
        )),
    }
}

pub(super) fn is_valid_skill_slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub(super) fn validate_allowed_tool_name(tool: &str) -> Result<String, WebMcpGateError> {
    let trimmed = tool.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '(' | ')'))
    {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "invalid allowed-tools identifier '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Parses a `SKILL.md` document (`---\n<safe_yaml>\n---\n<markdown_body>`), enforcing the
/// `<= 64 KiB` (`65,536` bytes) total size cap, validating `agentskills.io` / `SEP-2640`
/// frontmatter invariants, rejecting invisible/Bidi/Tag/control Unicode and prompt injection
/// across both frontmatter and the Markdown body (`RT-42`), and returning
/// `(SkillFrontmatter, markdown_body_slice)`.
pub fn parse_safe_skill_markdown(
    raw_md: &str,
) -> Result<(SkillFrontmatter, &str), WebMcpGateError> {
    if raw_md.len() > MAX_SAFE_SKILL_MARKDOWN_BYTES {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "SKILL.md total payload size {} bytes exceeds maximum {} bytes",
            raw_md.len(),
            MAX_SAFE_SKILL_MARKDOWN_BYTES
        )));
    }
    reject_schema_unicode_and_controls("skill.markdown", raw_md, false)?;

    let after_open = raw_md
        .strip_prefix("---\n")
        .or_else(|| raw_md.strip_prefix("---\r\n"))
        .ok_or_else(|| {
            WebMcpGateError::SafeYamlError(
                "SKILL.md must begin with an opening '---' YAML frontmatter fence".to_string(),
            )
        })?;

    // Locate closing `\n---` line boundary.
    let mut close_offset: Option<(usize, usize)> = None;
    let mut search_from = 0usize;
    while let Some(rel) = after_open[search_from..].find("\n---") {
        let idx = search_from + rel;
        let after_fence = &after_open[idx + 4..];
        if after_fence.is_empty() {
            close_offset = Some((idx, idx + 4));
            break;
        }
        if let Some(rest) = after_fence.strip_prefix('\n') {
            let consumed = after_open.len() - rest.len();
            close_offset = Some((idx, consumed));
            break;
        }
        if let Some(rest) = after_fence.strip_prefix("\r\n") {
            let consumed = after_open.len() - rest.len();
            close_offset = Some((idx, consumed));
            break;
        }
        search_from = idx + 4;
    }

    let Some((yaml_end, body_start)) = close_offset else {
        return Err(WebMcpGateError::SafeYamlError(
            "SKILL.md is missing a closing '---' YAML frontmatter fence".to_string(),
        ));
    };

    let actual_yaml_end = if yaml_end > 0 && after_open.as_bytes()[yaml_end - 1] == b'\r' {
        yaml_end - 1
    } else {
        yaml_end
    };
    let yaml_slice = &after_open[..actual_yaml_end];
    let body_slice = &after_open[body_start..];

    // RT-42: Explicitly scan the Markdown body (after frontmatter) for invisible/Bidi/Tag/control
    // Unicode and prompt-injection directives.
    reject_schema_unicode_and_controls("skill.markdown_body", body_slice, false)?;
    reject_prompt_injection("skill.markdown_body", body_slice)?;

    let mut map = parse_safe_yaml_mapping(yaml_slice)?;

    let name = match map.remove("name") {
        Some(SafeYamlValue::Scalar { value: s, .. }) if is_valid_skill_slug(&s) => s,
        Some(SafeYamlValue::Scalar { value: s, .. }) => {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "invalid SKILL.md frontmatter name '{s}': expected 1..=64 lowercase '[a-z0-9-]+'"
            )));
        }
        _ => {
            return Err(WebMcpGateError::SafeYamlError(
                "SKILL.md frontmatter is missing required string key 'name'".to_string(),
            ));
        }
    };

    let description = match map.remove("description") {
        Some(SafeYamlValue::Scalar { value: s, .. }) => {
            let trimmed = s.trim();
            let count = trimmed.chars().count();
            if trimmed.is_empty() || count > 1_024 {
                return Err(WebMcpGateError::SafeYamlError(format!(
                    "SKILL.md description must be 1..=1024 chars (got {count})"
                )));
            }
            trimmed.to_string()
        }
        _ => {
            return Err(WebMcpGateError::SafeYamlError(
                "SKILL.md frontmatter is missing required string key 'description'".to_string(),
            ));
        }
    };

    let license = match map.remove("license") {
        None => None,
        Some(SafeYamlValue::Scalar { value: s, .. })
            if !s.trim().is_empty() && s.chars().count() <= 256 =>
        {
            Some(s)
        }
        _ => {
            return Err(WebMcpGateError::SafeYamlError(
                "SKILL.md 'license' must be a non-empty string <= 256 chars".to_string(),
            ));
        }
    };

    let compatibility = match map.remove("compatibility") {
        None => None,
        Some(SafeYamlValue::Scalar { value: s, .. })
            if !s.trim().is_empty() && s.chars().count() <= 512 =>
        {
            Some(s)
        }
        _ => {
            return Err(WebMcpGateError::SafeYamlError(
                "SKILL.md 'compatibility' must be a non-empty string <= 512 chars".to_string(),
            ));
        }
    };

    if map.contains_key("allowed-tools") && map.contains_key("allowed_tools") {
        return Err(WebMcpGateError::SafeYamlError(
            "duplicate 'allowed-tools' and 'allowed_tools' keys in SKILL.md frontmatter"
                .to_string(),
        ));
    }
    let allowed_tools = match map
        .remove("allowed-tools")
        .or_else(|| map.remove("allowed_tools"))
    {
        None => Vec::new(),
        Some(SafeYamlValue::List(items)) => items
            .iter()
            .map(|t| validate_allowed_tool_name(&t.value))
            .collect::<Result<Vec<_>, _>>()?,
        Some(SafeYamlValue::Scalar { value: s, .. }) if s.trim().is_empty() => Vec::new(),
        Some(SafeYamlValue::Scalar { value: s, .. }) => s
            .split_whitespace()
            .map(validate_allowed_tool_name)
            .collect::<Result<Vec<_>, _>>()?,
        Some(SafeYamlValue::Map(_)) => {
            return Err(WebMcpGateError::SafeYamlError(
                "SKILL.md 'allowed-tools' must be a list or space-delimited string".to_string(),
            ));
        }
    };

    let metadata = match map.remove("metadata") {
        None => BTreeMap::new(),
        Some(SafeYamlValue::Scalar {
            value: s,
            was_quoted: false,
        }) if s.is_empty() => BTreeMap::new(),
        Some(SafeYamlValue::Map(sub)) => {
            let mut meta = BTreeMap::new();
            for (k, v) in sub {
                match v {
                    SafeYamlValue::Scalar { value: sv, .. } => {
                        meta.insert(k, sv);
                    }
                    _ => {
                        return Err(WebMcpGateError::SafeYamlError(format!(
                            "SKILL.md metadata.{k} must be a scalar string"
                        )));
                    }
                }
            }
            meta
        }
        _ => {
            return Err(WebMcpGateError::SafeYamlError(
                "SKILL.md 'metadata' must be a string-to-string mapping".to_string(),
            ));
        }
    };

    if let Some((unknown_key, _)) = map.into_iter().next() {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "unknown SKILL.md frontmatter key '{unknown_key}'"
        )));
    }

    Ok((
        SkillFrontmatter {
            name,
            description,
            license,
            compatibility,
            allowed_tools,
            metadata,
        },
        body_slice,
    ))
}

/// Extracts a strict unquoted YAML 1.2 Core Schema boolean (`true` or `false`), rejecting quoted
/// strings (`"true"`, `'false'`) and YAML 1.1 boolean polyglots (`yes`, `no`, `on`, `off`, `1`, `0`) (`RT-42`).
pub fn parse_strict_yaml_bool(
    field: &str,
    val: Option<&SafeYamlValue>,
) -> Result<bool, WebMcpGateError> {
    let Some(SafeYamlValue::Scalar { value, was_quoted }) = val else {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "field '{field}' is required and must be an unquoted boolean scalar ('true' or 'false')"
        )));
    };
    if *was_quoted {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "field '{field}' must be an unquoted boolean literal, got quoted string \"{value}\" (YAML type confusion blocked)"
        )));
    }
    match value.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(WebMcpGateError::SafeYamlError(format!(
            "field '{field}' must be exact unquoted 'true' or 'false' (got '{other}')"
        ))),
    }
}

/// Extracts a strict unquoted decimal `u64` integer scalar, rejecting quoted strings (`"50000"`,
/// `'50000'`), leading-zero octal polyglots (`01000`, `0777`, `00` — only single `"0"` is allowed),
/// leading/trailing/consecutive underscores (`_100`, `100_`, `10__0`), floats, and negative values (`RT-42`).
pub fn parse_strict_yaml_u64(
    field: &str,
    val: Option<&SafeYamlValue>,
) -> Result<u64, WebMcpGateError> {
    let Some(SafeYamlValue::Scalar {
        value: raw,
        was_quoted,
    }) = val
    else {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "policy field '{field}' is required and must be an unquoted integer scalar"
        )));
    };
    if *was_quoted {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "policy field '{field}' must be an unquoted integer literal, got quoted string \"{raw}\" (YAML type confusion blocked)"
        )));
    }
    if raw.is_empty()
        || raw.starts_with('_')
        || raw.ends_with('_')
        || raw.contains("__")
        || !raw.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "policy field '{field}' must be a valid non-negative decimal integer literal (got '{raw}')"
        )));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "policy field '{field}' rejects leading-zero octal polyglot literal '{raw}' (only single '0' allowed)"
        )));
    }
    let cleaned = raw.replace('_', "");
    cleaned
        .parse::<u64>()
        .map_err(|e| WebMcpGateError::SafeYamlError(format!("integer overflow in '{field}': {e}")))
}

pub(super) fn parse_strict_u64_scalar(
    field: &str,
    val: Option<SafeYamlValue>,
) -> Result<u64, WebMcpGateError> {
    parse_strict_yaml_u64(field, val.as_ref())
}
