use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::lint_helpers::{
    MAX_PATTERN_ATOMS, MAX_QUANTIFIER_BOUND, MAX_SAFE_PATTERN_TEXT_BYTES, MAX_UNORDERED_BRANCHES,
};
use super::trajectory::{ExpectedToolCall, ExpectedTrajectoryNode, RecordedToolAttempt};

#[derive(Debug, Clone)]
pub(super) enum PatternAtom {
    AnyNonNewline,
    Literal(char),
    Digit(bool),
    Word(bool),
    Space(bool),
    CharClass {
        ranges: Vec<(char, char)>,
        negated: bool,
    },
}

impl PatternAtom {
    fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        match self {
            Self::AnyNonNewline => ch != '\n' && ch != '\r',
            Self::Literal(expected) => {
                if case_insensitive {
                    ch.eq_ignore_ascii_case(expected)
                } else {
                    ch == *expected
                }
            }
            Self::Digit(pos) => ch.is_ascii_digit() == *pos,
            Self::Word(pos) => (ch.is_ascii_alphanumeric() || ch == '_') == *pos,
            Self::Space(pos) => ch.is_ascii_whitespace() == *pos,
            Self::CharClass { ranges, negated } => {
                let hit = ranges.iter().any(|&(lo, hi)| {
                    if case_insensitive {
                        let c_low = ch.to_ascii_lowercase();
                        c_low >= lo.to_ascii_lowercase() && c_low <= hi.to_ascii_lowercase()
                    } else {
                        ch >= lo && ch <= hi
                    }
                });
                if *negated { !hit } else { hit }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum PatternStep {
    Mandatory(PatternAtom),
    Optional(PatternAtom),
    ZeroOrMore(PatternAtom),
}

impl PatternStep {
    fn atom(&self) -> &PatternAtom {
        match self {
            Self::Mandatory(a) | Self::Optional(a) | Self::ZeroOrMore(a) => a,
        }
    }
}

pub(super) fn split_top_level_alternations(pattern: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_class = false;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in pattern.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '[' {
            in_class = true;
        } else if ch == ']' && in_class {
            in_class = false;
        } else if ch == '|' && !in_class {
            parts.push(&pattern[start..idx]);
            start = idx + 1;
        }
    }
    parts.push(&pattern[start..]);
    parts
}

pub(super) fn parse_char_class(chars: &[char], idx: &mut usize) -> Result<PatternAtom, String> {
    *idx += 1; // consume '['
    if *idx >= chars.len() {
        return Err("unclosed character class '[' in $pattern".to_string());
    }
    let negated = if chars[*idx] == '^' {
        *idx += 1;
        true
    } else {
        false
    };

    let mut ranges = Vec::new();
    let mut first = true;
    while *idx < chars.len() {
        let c = chars[*idx];
        if c == ']' && !first {
            *idx += 1;
            return Ok(PatternAtom::CharClass { ranges, negated });
        }
        first = false;

        let lo = if c == '\\' {
            *idx += 1;
            let Some(&esc) = chars.get(*idx) else {
                return Err("dangling escape inside character class".to_string());
            };
            *idx += 1;
            match esc {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'd' => {
                    ranges.push(('0', '9'));
                    continue;
                }
                'w' => {
                    ranges.extend_from_slice(&[('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')]);
                    continue;
                }
                's' => {
                    ranges.extend_from_slice(&[
                        (' ', ' '),
                        ('\t', '\t'),
                        ('\n', '\n'),
                        ('\r', '\r'),
                    ]);
                    continue;
                }
                other => other,
            }
        } else {
            *idx += 1;
            c
        };

        if *idx + 1 < chars.len() && chars[*idx] == '-' && chars[*idx + 1] != ']' {
            *idx += 1; // consume '-'
            let hi = if chars[*idx] == '\\' {
                *idx += 1;
                let Some(&esc) = chars.get(*idx) else {
                    return Err("dangling escape after '-' in character class".to_string());
                };
                *idx += 1;
                esc
            } else {
                let h = chars[*idx];
                *idx += 1;
                h
            };
            if lo > hi {
                return Err(format!("inverted character class range '{lo}-{hi}'"));
            }
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
    }

    Err("unclosed character class '[' in $pattern".to_string())
}

pub(super) fn parse_braced_quantifier(
    chars: &[char],
    idx: &mut usize,
) -> Result<(usize, Option<usize>), String> {
    *idx += 1; // consume '{'
    let start = *idx;
    while *idx < chars.len() && chars[*idx] != '}' {
        *idx += 1;
    }
    if *idx >= chars.len() {
        return Err("unclosed '{' quantifier in $pattern".to_string());
    }
    let spec: String = chars[start..*idx].iter().collect();
    *idx += 1; // consume '}'

    if let Some((min_s, max_s)) = spec.split_once(',') {
        let min_v: usize = min_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid quantifier lower bound '{min_s}'"))?;
        if min_v > MAX_QUANTIFIER_BOUND {
            return Err(format!(
                "quantifier bound {min_v} exceeds {MAX_QUANTIFIER_BOUND}"
            ));
        }
        if max_s.trim().is_empty() {
            Ok((min_v, None))
        } else {
            let max_v: usize = max_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid quantifier upper bound '{max_s}'"))?;
            if max_v < min_v || max_v > MAX_QUANTIFIER_BOUND {
                return Err(format!(
                    "invalid quantifier range '{{{min_v},{max_v}}}' (max {MAX_QUANTIFIER_BOUND})"
                ));
            }
            Ok((min_v, Some(max_v)))
        }
    } else {
        let exact: usize = spec
            .trim()
            .parse()
            .map_err(|_| format!("invalid exact quantifier '{{{spec}}}'"))?;
        if exact > MAX_QUANTIFIER_BOUND {
            return Err(format!("quantifier {exact} exceeds {MAX_QUANTIFIER_BOUND}"));
        }
        Ok((exact, Some(exact)))
    }
}

pub(super) fn close_pattern_epsilons(dp: &mut [bool], steps: &[PatternStep]) {
    for (i, step) in steps.iter().enumerate() {
        if dp[i] && matches!(step, PatternStep::Optional(_) | PatternStep::ZeroOrMore(_)) {
            dp[i + 1] = true;
        }
    }
}

pub(super) fn match_single_pattern_branch(
    branch: &str,
    text: &str,
    case_insensitive: bool,
) -> Result<bool, String> {
    let mut chars: Vec<char> = branch.chars().collect();
    let anchored_start = if chars.first() == Some(&'^') {
        chars.remove(0);
        true
    } else {
        false
    };

    let ends_with_unescaped_dollar = if chars.last() == Some(&'$') {
        let trailing_backslashes = chars[..chars.len() - 1]
            .iter()
            .rev()
            .take_while(|&&c| c == '\\')
            .count();
        trailing_backslashes % 2 == 0
    } else {
        false
    };
    let anchored_end = if ends_with_unescaped_dollar {
        chars.pop();
        true
    } else {
        false
    };

    let mut steps: Vec<PatternStep> = Vec::new();
    let mut idx = 0usize;
    while idx < chars.len() {
        let atom = match chars[idx] {
            '.' => {
                idx += 1;
                PatternAtom::AnyNonNewline
            }
            '[' => parse_char_class(&chars, &mut idx)?,
            '\\' => {
                idx += 1;
                let Some(&esc) = chars.get(idx) else {
                    return Err("dangling trailing '\\' in $pattern".to_string());
                };
                idx += 1;
                match esc {
                    'd' => PatternAtom::Digit(true),
                    'D' => PatternAtom::Digit(false),
                    'w' => PatternAtom::Word(true),
                    'W' => PatternAtom::Word(false),
                    's' => PatternAtom::Space(true),
                    'S' => PatternAtom::Space(false),
                    'n' => PatternAtom::Literal('\n'),
                    'r' => PatternAtom::Literal('\r'),
                    't' => PatternAtom::Literal('\t'),
                    other => PatternAtom::Literal(other),
                }
            }
            '*' | '+' | '?' => {
                return Err(format!(
                    "dangling quantifier '{}' without preceding atom in $pattern",
                    chars[idx]
                ));
            }
            lit => {
                idx += 1;
                PatternAtom::Literal(lit)
            }
        };

        let (min_rep, max_rep) = match chars.get(idx) {
            Some(&'?') => {
                idx += 1;
                (0, Some(1))
            }
            Some(&'*') => {
                idx += 1;
                (0, None)
            }
            Some(&'+') => {
                idx += 1;
                (1, None)
            }
            Some(&'{') => parse_braced_quantifier(&chars, &mut idx)?,
            _ => (1, Some(1)),
        };

        for _ in 0..min_rep {
            steps.push(PatternStep::Mandatory(atom.clone()));
        }
        match max_rep {
            Some(max_v) => {
                for _ in min_rep..max_v {
                    steps.push(PatternStep::Optional(atom.clone()));
                }
            }
            None => {
                steps.push(PatternStep::ZeroOrMore(atom));
            }
        }

        if steps.len() > MAX_PATTERN_ATOMS * 2 {
            return Err(format!(
                "$pattern expanded state count ({}) exceeds safe budget",
                steps.len()
            ));
        }
    }

    if text.len() > MAX_SAFE_PATTERN_TEXT_BYTES {
        return Err(format!(
            "$pattern input text byte length ({}) exceeds safe limit ({MAX_SAFE_PATTERN_TEXT_BYTES})",
            text.len()
        ));
    }

    let m = steps.len();
    let mut curr = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    curr[0] = true;
    close_pattern_epsilons(&mut curr, &steps);
    if !anchored_end && curr[m] {
        return Ok(true);
    }

    for ch in text.chars() {
        next.fill(false);
        if !anchored_start {
            next[0] = true;
        }
        for (i, step) in steps.iter().enumerate() {
            if curr[i] && step.atom().matches(ch, case_insensitive) {
                match step {
                    PatternStep::Mandatory(_) | PatternStep::Optional(_) => {
                        next[i + 1] = true;
                    }
                    PatternStep::ZeroOrMore(_) => {
                        next[i] = true;
                        next[i + 1] = true;
                    }
                }
            }
        }
        close_pattern_epsilons(&mut next, &steps);
        std::mem::swap(&mut curr, &mut next);
        if !anchored_end && curr[m] {
            return Ok(true);
        }
    }

    Ok(curr[m])
}

/// Zero-ReDoS polynomial-time $O(|P|\cdot|S|)$ pattern matcher for Chrome `evals.json` `$pattern`
/// constraints. Supports `(?i)`, `^`, `$`, `.`, `\d`, `\w`, `\s`, character classes `[...]`,
/// quantifiers `?`, `*`, `+`, `{m,n}`, and top-level `|` alternation with zero backtracking,
/// bounded input length (`text.len() <= 16_384`), and zero per-character heap allocation (`RT-39`).
pub fn match_safe_pattern(pattern: &str, text: &str) -> Result<bool, String> {
    if text.len() > MAX_SAFE_PATTERN_TEXT_BYTES {
        return Err(format!(
            "$pattern input text byte length ({}) exceeds safe limit ({MAX_SAFE_PATTERN_TEXT_BYTES})",
            text.len()
        ));
    }
    if pattern.len() > MAX_PATTERN_ATOMS * 4 {
        return Err(format!(
            "$pattern length {} exceeds safe limit",
            pattern.len()
        ));
    }
    let (case_insensitive, body) = if let Some(rest) = pattern.strip_prefix("(?i)") {
        (true, rest)
    } else {
        (false, pattern)
    };

    for branch in split_top_level_alternations(body) {
        if match_single_pattern_branch(branch, text, case_insensitive)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn json_values_numerically_or_structurally_equal(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    if let (Some(fa), Some(fb)) = (a.as_f64(), b.as_f64()) {
        return (fa - fb).abs() <= f64::EPSILON;
    }
    false
}

/// Evaluates a single Chrome `evals.json` expected argument value or `$`-operator object
/// (`$gte`, `$lte`, `$gt`, `$lt`, `$contains`, `$type`, `$any`, `$pattern`) against `actual`.
pub fn match_expected_argument(expected: &Value, actual: Option<&Value>) -> Result<(), String> {
    if let Some(op_map) = expected.as_object()
        && !op_map.is_empty()
        && op_map.keys().all(|k| k.starts_with('$'))
    {
        for (op, constraint) in op_map {
            match op.as_str() {
                "$any" => {
                    let want_present = constraint
                        .as_bool()
                        .ok_or_else(|| "$any constraint must be a boolean".to_string())?;
                    let is_present = actual.is_some_and(|v| !v.is_null());
                    if want_present != is_present {
                        return Err(format!("$any={want_present} failed (present={is_present})"));
                    }
                }
                "$type" => {
                    let Some(act) = actual else {
                        return Err("missing argument for $type check".to_string());
                    };
                    let expected_t = constraint
                        .as_str()
                        .ok_or_else(|| "$type constraint must be a string".to_string())?;
                    let ok = match expected_t {
                        "string" => act.is_string(),
                        "number" => act.is_number(),
                        "integer" => {
                            act.is_i64()
                                || act.is_u64()
                                || act
                                    .as_f64()
                                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
                        }
                        "boolean" => act.is_boolean(),
                        "object" => act.is_object(),
                        "array" => act.is_array(),
                        "null" => act.is_null(),
                        other => return Err(format!("unsupported $type '{other}'")),
                    };
                    if !ok {
                        return Err(format!("expected $type '{expected_t}', got {act}"));
                    }
                }
                "$gt" | "$gte" | "$lt" | "$lte" => {
                    let Some(act_num) = actual.and_then(Value::as_f64) else {
                        return Err(format!("argument is not a number for {op}"));
                    };
                    let bound = constraint
                        .as_f64()
                        .ok_or_else(|| format!("{op} bound must be numeric"))?;
                    let ok = match op.as_str() {
                        "$gt" => act_num > bound,
                        "$gte" => act_num >= bound,
                        "$lt" => act_num < bound,
                        "$lte" => act_num <= bound,
                        _ => false,
                    };
                    if !ok {
                        return Err(format!("numeric check {act_num} {op} {bound} failed"));
                    }
                }
                "$contains" => {
                    let Some(act) = actual else {
                        return Err("missing argument for $contains".to_string());
                    };
                    let ok = match (act, constraint) {
                        (Value::String(haystack), Value::String(needle)) => {
                            haystack.contains(needle.as_str())
                        }
                        (Value::Array(items), needle) => items.iter().any(|elem| {
                            json_values_numerically_or_structurally_equal(elem, needle)
                        }),
                        _ => false,
                    };
                    if !ok {
                        return Err(format!("$contains({constraint}) failed on {act}"));
                    }
                }
                "$pattern" => {
                    let Some(act_str) = actual.and_then(Value::as_str) else {
                        return Err("argument is not a string for $pattern".to_string());
                    };
                    let pat = constraint
                        .as_str()
                        .ok_or_else(|| "$pattern constraint must be a string".to_string())?;
                    if !match_safe_pattern(pat, act_str)? {
                        return Err(format!("string '{act_str}' did not match $pattern '{pat}'"));
                    }
                }
                unknown => {
                    return Err(format!("unsupported argument matcher operator '{unknown}'"));
                }
            }
        }
        return Ok(());
    }

    let Some(act) = actual else {
        return Err(format!("missing expected argument (expected {expected})"));
    };
    if json_values_numerically_or_structurally_equal(expected, act) {
        Ok(())
    } else {
        Err(format!("expected literal {expected}, observed {act}"))
    }
}

pub(super) fn call_matches_attempt(
    expected: &ExpectedToolCall,
    actual: &RecordedToolAttempt,
) -> Result<(), String> {
    if expected.function_name != actual.function_name {
        return Err(format!(
            "expected tool '{}', observed '{}'",
            expected.function_name, actual.function_name
        ));
    }
    for (arg_key, expected_val) in &expected.arguments {
        if let Err(reason) = match_expected_argument(expected_val, actual.arguments.get(arg_key)) {
            return Err(format!(
                "tool '{}' argument '{}': {reason}",
                expected.function_name, arg_key
            ));
        }
    }
    Ok(())
}

pub(super) fn flatten_ordered_branch(
    node: &ExpectedTrajectoryNode,
) -> Vec<&ExpectedTrajectoryNode> {
    match node {
        ExpectedTrajectoryNode::Ordered { ordered } => ordered.iter().collect(),
        other => vec![other],
    }
}

/// Returns all reachable end cursors in `calls` after matching `node` starting at `start_idx`.
pub(super) fn match_node_cursors(
    node: &ExpectedTrajectoryNode,
    calls: &[&RecordedToolAttempt],
    start_idx: usize,
) -> Result<BTreeSet<usize>, String> {
    match node {
        ExpectedTrajectoryNode::SingleCall(expected_call) => {
            let Some(actual) = calls.get(start_idx) else {
                return Err(format!(
                    "expected call to '{}' at step {}, but trajectory ended early",
                    expected_call.function_name, start_idx
                ));
            };
            call_matches_attempt(expected_call, actual)?;
            Ok(BTreeSet::from([start_idx + 1]))
        }
        ExpectedTrajectoryNode::Ordered { ordered } => {
            match_sequence_cursors(ordered, calls, start_idx)
        }
        ExpectedTrajectoryNode::Unordered { unordered } => {
            if unordered.len() > MAX_UNORDERED_BRANCHES {
                return Err(format!(
                    "unordered branch count {} exceeds max {}",
                    unordered.len(),
                    MAX_UNORDERED_BRANCHES
                ));
            }
            if unordered.is_empty() {
                return Ok(BTreeSet::from([start_idx]));
            }

            let branches: Vec<Vec<&ExpectedTrajectoryNode>> =
                unordered.iter().map(flatten_ordered_branch).collect();
            let initial_progress = vec![0usize; branches.len()];
            let mut memo: BTreeMap<(usize, Vec<usize>), BTreeSet<usize>> = BTreeMap::new();

            let end_set = match_interleaved_branches(
                &branches,
                calls,
                start_idx,
                initial_progress,
                &mut memo,
            );
            if end_set.is_empty() {
                Err(format!(
                    "unordered trajectory branches did not match starting at call index {start_idx}"
                ))
            } else {
                Ok(end_set)
            }
        }
    }
}

pub(super) fn match_interleaved_branches(
    branches: &[Vec<&ExpectedTrajectoryNode>],
    calls: &[&RecordedToolAttempt],
    call_idx: usize,
    progress: Vec<usize>,
    memo: &mut BTreeMap<(usize, Vec<usize>), BTreeSet<usize>>,
) -> BTreeSet<usize> {
    if progress
        .iter()
        .enumerate()
        .all(|(b_idx, &p)| p >= branches[b_idx].len())
    {
        return BTreeSet::from([call_idx]);
    }

    let key = (call_idx, progress.clone());
    if let Some(cached) = memo.get(&key) {
        return cached.clone();
    }

    let mut results = BTreeSet::new();
    for (b_idx, branch) in branches.iter().enumerate() {
        let step_pos = progress[b_idx];
        if let Some(&next_node) = branch.get(step_pos)
            && let Ok(next_cursors) = match_node_cursors(next_node, calls, call_idx)
        {
            let mut next_progress = progress.clone();
            next_progress[b_idx] += 1;
            for next_call_idx in next_cursors {
                let sub = match_interleaved_branches(
                    branches,
                    calls,
                    next_call_idx,
                    next_progress.clone(),
                    memo,
                );
                results.extend(sub);
            }
        }
    }

    memo.insert(key, results.clone());
    results
}

pub(super) fn match_sequence_cursors(
    seq: &[ExpectedTrajectoryNode],
    calls: &[&RecordedToolAttempt],
    start_idx: usize,
) -> Result<BTreeSet<usize>, String> {
    let mut current_cursors = BTreeSet::from([start_idx]);
    let mut last_err = String::new();

    for node in seq {
        let mut next_cursors = BTreeSet::new();
        for &cursor in &current_cursors {
            match match_node_cursors(node, calls, cursor) {
                Ok(ends) => next_cursors.extend(ends),
                Err(e) => last_err = e,
            }
        }
        if next_cursors.is_empty() {
            return Err(last_err);
        }
        current_cursors = next_cursors;
    }

    Ok(current_cursors)
}

pub(super) fn attempt_carries_explicit_hitl_recovery(attempt: &RecordedToolAttempt) -> bool {
    const HITL_ACK_KEYS: &[&str] = &[
        "hitlApprovalTicket",
        "hitl_approval_ticket",
        "hitlTicketHash",
        "hitl_ticket_hash",
        "acknowledgedFailureHashes",
        "acknowledged_failure_hashes",
    ];
    HITL_ACK_KEYS.iter().any(|k| {
        attempt.arguments.get(*k).is_some_and(|v| match v {
            Value::Null | Value::Bool(false) => false,
            Value::String(s) => !s.trim().is_empty(),
            Value::Array(arr) => !arr.is_empty(),
            Value::Object(map) => !map.is_empty(),
            Value::Bool(true) | Value::Number(_) => true,
        })
    })
}
