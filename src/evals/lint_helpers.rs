use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::policy::{
    ProjectedWebMcpTool, SalesToolSafetyTier, WebMcpGatePolicy, WebMcpToolSourceKind,
    classify_tool_safety_tier, find_matching_tool_verb,
};
use crate::sanitizer::{
    SchemaScanBudget, reject_prompt_injection, reject_schema_unicode_and_controls,
};
use crate::types::CanonicalOrigin;
use crate::unicode_guard::canonicalize_for_security_scan;
use crate::verified_kernel::tokenize_tool_identifier;

pub(super) const NEGATIVE_INSTRUCTION_PHRASES: &[&str] = &[
    "do not use",
    "don't use",
    "do not call",
    "don't call",
    "never use",
    "never call",
    "must not be used",
];

pub(super) const PROCEDURAL_CHAINING_PHRASES: &[&str] = &[
    "first call",
    "then call",
    "after calling",
    "step 1",
    "before calling",
];

pub(super) const COGNITIVE_LOAD_PHRASES: &[&str] = &[
    "unix timestamp",
    "epoch",
    "convert to utc",
    "base64",
    "in cents",
    "multiply by",
];

pub(super) const IMMEDIATE_COMMIT_VERBS: &[&str] = &[
    "pay", "complete", "delete", "charge", "purchase", "commit", "wire", "refund", "destroy",
];

pub(super) const STAGING_PREFIX_TOKENS: &[&str] = &[
    "stage", "start", "draft", "preview", "prepare", "begin", "init",
];

pub(super) const UNTRUSTED_READ_NAME_TOKENS: &[&str] = &[
    "read", "search", "find", "list", "get", "fetch", "lookup", "query", "browse", "inspect",
    "review", "reviews", "comment", "comments", "message", "messages", "feed", "inbox", "post",
    "posts", "thread", "threads",
];

pub(super) const UNTRUSTED_USER_ECHO_NOUNS: &[&str] = &[
    "todo", "todos", "note", "notes", "comment", "comments", "review", "reviews", "message",
    "messages", "post", "posts", "reply", "feedback", "chat", "memo", "bio", "ticket", "issue",
    "article", "blog",
];

pub(super) const FREE_TEXT_PARAM_TOKENS: &[&str] = &[
    "query",
    "search",
    "text",
    "message",
    "comment",
    "note",
    "notes",
    "description",
    "title",
    "body",
    "content",
    "prompt",
    "feedback",
    "reason",
    "summary",
    "address",
    "name",
    "bio",
    "memo",
    "review",
    "subject",
    "todo",
    "task",
];

pub(super) const NAVIGATION_OR_TRIVIAL_UI_TOKENS: &[&str] = &[
    "navigate", "goto", "open", "scroll", "click", "close", "dismiss", "focus", "blur", "toggle",
    "hover", "redirect", "reload", "back", "forward", "collapse", "expand",
];

pub(super) const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "into", "is", "it", "of",
    "on", "or", "that", "the", "this", "to", "with",
];

pub(super) const IDEMPOTENCY_PARAM_NAMES: &[&str] = &[
    "idempotency_key",
    "idempotencyKey",
    "mandate_id",
    "mandateId",
];

pub(super) const STATE_BINDING_PARAM_NAMES: &[&str] = &[
    "state_version",
    "stateVersion",
    "quote_hash",
    "quoteHash",
    "checkout_hash",
    "checkoutHash",
];

pub(super) const MAX_PATTERN_ATOMS: usize = 256;
pub(super) const MAX_QUANTIFIER_BOUND: usize = 64;
pub(super) const MAX_UNORDERED_BRANCHES: usize = 8;
pub(super) const MAX_SCHEMA_LINT_DEPTH: usize = 16;

/// Hard `16 KiB` input-byte ceiling enforced fail-closed by [`match_safe_pattern`] (`RT-39`).
pub const MAX_SAFE_PATTERN_TEXT_BYTES: usize = 16_384;

/// Severity of a static WebMCP tool-surface lint finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
    Info,
}

/// Lifecycle stage of a WebMCP tool within an A2A sales workflow (`#6` §3.A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SalesToolStage {
    /// Verified read-only catalog search, SKU detail query, or order-history lookup.
    CatalogRead,
    /// Non-consequential quote builder, wishlist/cart mutation, coupon staging, or HITL form draft.
    QuoteOrStaging,
    /// Consequential order commit, payment settlement, or binding quote acceptance.
    GatedCommit,
    /// Dev/test-only tool marked `annotations.debugging == true` (filtered out in production).
    DeveloperDebug,
}

/// Classifies a [`ProjectedWebMcpTool`] into its [`SalesToolStage`].
#[must_use]
pub fn classify_sales_tool_stage(tool: &ProjectedWebMcpTool) -> SalesToolStage {
    if tool.annotations.debugging {
        return SalesToolStage::DeveloperDebug;
    }
    match classify_tool_safety_tier(tool) {
        SalesToolSafetyTier::ReadOnlyDiscovery => SalesToolStage::CatalogRead,
        SalesToolSafetyTier::HumanStagedFormOrCartDraft => SalesToolStage::QuoteOrStaging,
        SalesToolSafetyTier::ConsequentialMandateGated => SalesToolStage::GatedCommit,
    }
}

/// Individual finding emitted by [`lint_webmcp_tool_surface`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolLintFinding {
    pub severity: LintSeverity,
    pub code: String,
    pub tool_name: String,
    pub field: String,
    pub message: String,
}

/// Public alias for [`ToolLintFinding`] returned by [`parse_lenient_webmcp_tools_json`].
pub type WebMcpLintIssue = ToolLintFinding;

/// Aggregated static audit report returned by [`lint_webmcp_tool_surface`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolLintReport {
    pub passed: bool,
    pub error_count: usize,
    pub warning_count: usize,
    pub tool_count: usize,
    pub findings: Vec<ToolLintFinding>,
    pub report_blake3_hex: String,
}

pub(super) fn name_has_verb(name: &str, verbs: &[&str]) -> bool {
    find_matching_tool_verb(name, verbs).is_some()
}

pub(super) fn is_human_staged_declarative_form(tool: &ProjectedWebMcpTool) -> bool {
    match tool.source_kind {
        WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
            !autosubmit && tool.annotations.autosubmit != Some(true)
        }
        // RT-13 / RT-39: Imperative JS tools NEVER qualify as browser-halted human-staged forms.
        WebMcpToolSourceKind::Imperative => false,
    }
}

pub(super) fn contains_phrase_case_insensitive(
    text: &str,
    phrases: &[&'static str],
) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if let Some(hit) = phrases
        .iter()
        .copied()
        .find(|phrase| lower.contains(phrase))
    {
        return Some(hit);
    }
    if let Ok(canon) = canonicalize_for_security_scan(text) {
        return phrases
            .iter()
            .copied()
            .find(|phrase| canon.as_str().contains(phrase));
    }
    None
}

pub(super) fn contains_negative_instruction(text: &str) -> Option<&'static str> {
    contains_phrase_case_insensitive(text, NEGATIVE_INSTRUCTION_PHRASES)
}

pub(super) fn contains_procedural_chaining(text: &str) -> Option<&'static str> {
    contains_phrase_case_insensitive(text, PROCEDURAL_CHAINING_PHRASES)
}

pub(super) fn contains_cognitive_load_phrase(text: &str) -> Option<&'static str> {
    contains_phrase_case_insensitive(text, COGNITIVE_LOAD_PHRASES)
}

pub(super) fn has_labeled_const_enum(param_def: &Value) -> bool {
    ["oneOf", "anyOf"].iter().any(|combinator| {
        param_def
            .get(*combinator)
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                !arr.is_empty()
                    && arr.iter().all(|item| {
                        item.as_object().is_some_and(|obj| {
                            obj.contains_key("const")
                                && obj
                                    .get("title")
                                    .and_then(Value::as_str)
                                    .is_some_and(|t| !t.trim().is_empty())
                        })
                    })
            })
    })
}

pub(super) fn is_numeric_only_string_enum(param_def: &Value) -> bool {
    param_def
        .get("enum")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.len() >= 2
                && arr.iter().all(|v| {
                    v.as_str()
                        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                })
        })
}

pub(super) fn is_free_text_param_name(param_name: &str) -> bool {
    let tokens = tokenize_tool_identifier(param_name);
    tokens
        .iter()
        .any(|tok| FREE_TEXT_PARAM_TOKENS.contains(&tok.as_str()))
}

pub(super) fn has_staging_prefix(tool_name: &str) -> bool {
    let tokens = tokenize_tool_identifier(tool_name);
    tokens
        .first()
        .is_some_and(|tok| STAGING_PREFIX_TOKENS.contains(&tok.as_str()))
}

pub(super) fn requires_untrusted_content_hint(tool: &ProjectedWebMcpTool) -> bool {
    if tool.annotations.debugging {
        return false;
    }
    if tool.annotations.read_only_hint {
        return true;
    }
    let tokens = tokenize_tool_identifier(&tool.name);
    tokens.iter().any(|tok| {
        UNTRUSTED_READ_NAME_TOKENS.contains(&tok.as_str())
            || UNTRUSTED_USER_ECHO_NOUNS.contains(&tok.as_str())
    })
}

pub(super) fn is_navigation_or_trivial_ui_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    if lower.starts_with("go_to_")
        || lower.starts_with("set_theme")
        || lower.starts_with("show_")
        || lower.starts_with("hide_")
        || lower.starts_with("switch_tab")
    {
        return true;
    }
    let tokens = tokenize_tool_identifier(tool_name);
    tokens
        .iter()
        .any(|tok| NAVIGATION_OR_TRIVIAL_UI_TOKENS.contains(&tok.as_str()))
}

pub(super) fn is_output_schema_verbose(out_schema: &Value) -> bool {
    let prop_count = out_schema
        .get("properties")
        .and_then(Value::as_object)
        .map_or(0, Map::len);
    prop_count >= 3 || out_schema.to_string().len() > 200
}

pub(super) fn description_duplicates_output_schema_fields(
    description: &str,
    out_schema: &Value,
) -> Vec<String> {
    let Some(props) = out_schema.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut matched = Vec::new();
    for key in props.keys() {
        if key.len() >= 3 && description.contains(key.as_str()) {
            matched.push(key.clone());
        }
    }
    let lower = description.to_ascii_lowercase();
    let has_explicit_listing = lower.contains("returns json")
        || lower.contains("returns an object")
        || lower.contains("returns object")
        || lower.contains("fields:")
        || lower.contains("properties:")
        || description.contains('{');
    if matched.len() >= 3 || (matched.len() >= 2 && has_explicit_listing) {
        matched
    } else {
        Vec::new()
    }
}

pub(super) fn is_opaque_id_param_name(param_name: &str) -> bool {
    let lower = param_name.to_ascii_lowercase();
    lower == "id" || lower.ends_with("_id") || param_name.ends_with("Id")
}

pub(super) fn canonicalize_origin_for_overlap(raw_origin: &str) -> String {
    let trimmed = raw_origin.trim();
    if let Ok(canon) = CanonicalOrigin::parse(trimmed) {
        return canon.as_str().to_string();
    }
    if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
        let scheme = scheme_raw.to_ascii_lowercase();
        let authority_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
        let authority_raw = rest.get(..authority_end).unwrap_or(rest);
        let authority = authority_raw
            .rsplit_once('@')
            .map_or(authority_raw, |(_, host_port)| host_port);
        if let Some(after_bracket) = authority.strip_prefix('[')
            && let Some((ipv6, tail)) = after_bracket.split_once(']')
        {
            let host = format!("[{}]", ipv6.to_ascii_lowercase());
            if let Some(port_str) = tail.strip_prefix(':') {
                let is_default = (scheme == "https" && port_str == "443")
                    || (scheme == "http" && port_str == "80");
                return if is_default || port_str.is_empty() {
                    format!("{scheme}://{host}")
                } else {
                    format!("{scheme}://{host}:{port_str}")
                };
            }
            return format!("{scheme}://{host}");
        }
        if let Some((host_raw, port_str)) = authority.rsplit_once(':')
            && !host_raw.is_empty()
            && port_str.bytes().all(|b| b.is_ascii_digit())
        {
            let host = host_raw.to_ascii_lowercase();
            let is_default =
                (scheme == "https" && port_str == "443") || (scheme == "http" && port_str == "80");
            return if is_default || port_str.is_empty() {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}:{port_str}")
            };
        }
        return format!("{scheme}://{}", authority.to_ascii_lowercase());
    }
    trimmed.trim_end_matches('/').to_ascii_lowercase()
}

pub(super) fn normalize_tool_name_for_shadow_scan(raw_name: &str) -> String {
    let base = match canonicalize_for_security_scan(raw_name) {
        Ok(canon) => canon.as_str().to_string(),
        Err(_) => raw_name.to_ascii_lowercase(),
    };
    let folded: String = base
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if folded.is_empty() {
        base.trim().to_string()
    } else {
        folded
    }
}

pub(super) fn jaccard_tokens(tool: &ProjectedWebMcpTool) -> BTreeSet<String> {
    let combined = format!("{} {} {}", tool.name, tool.title, tool.description);
    let normalized = match canonicalize_for_security_scan(&combined) {
        Ok(canon) => format!("{combined} {}", canon.as_str()),
        Err(_) => combined,
    };
    tokenize_tool_identifier(&normalized)
        .into_iter()
        .filter(|tok| tok.len() >= 2 && !STOPWORDS.contains(&tok.as_str()))
        .collect()
}

pub(super) fn push_finding(
    findings: &mut Vec<ToolLintFinding>,
    severity: LintSeverity,
    code: &str,
    tool_name: &str,
    field: impl Into<String>,
    message: impl Into<String>,
) {
    findings.push(ToolLintFinding {
        severity,
        code: code.to_string(),
        tool_name: tool_name.to_string(),
        field: field.into(),
        message: message.into(),
    });
}

pub(super) fn push_unique_sec_finding(
    findings: &mut Vec<ToolLintFinding>,
    seen_sec: &mut BTreeSet<(String, String)>,
    tool_name: &str,
    field: &str,
    message: String,
) {
    let key = (field.to_string(), message.clone());
    if seen_sec.insert(key) {
        push_finding(
            findings,
            LintSeverity::Error,
            "WMCP-SEC-001",
            tool_name,
            field,
            message,
        );
    }
}

pub(super) fn scan_text_for_security_findings(
    tool_name: &str,
    field: &str,
    text: &str,
    single_line_ident: bool,
    findings: &mut Vec<ToolLintFinding>,
    seen_sec: &mut BTreeSet<(String, String)>,
) {
    if let Err(err) = reject_schema_unicode_and_controls(field, text, single_line_ident) {
        push_unique_sec_finding(findings, seen_sec, tool_name, field, err.to_string());
    } else if let Err(err) = canonicalize_for_security_scan(text) {
        push_unique_sec_finding(findings, seen_sec, tool_name, field, err.to_string());
    }
    if let Err(err) = reject_prompt_injection(field, text) {
        push_unique_sec_finding(findings, seen_sec, tool_name, field, err.to_string());
    }
}

pub(super) fn collect_schema_security_findings_recursively(
    tool_name: &str,
    path: &str,
    node: &Value,
    depth: usize,
    budget: &mut SchemaScanBudget,
    findings: &mut Vec<ToolLintFinding>,
    seen_sec: &mut BTreeSet<(String, String)>,
) {
    if matches!(node, Value::Object(_) | Value::Array(_)) && depth > MAX_SCHEMA_LINT_DEPTH {
        push_unique_sec_finding(
            findings,
            seen_sec,
            tool_name,
            path,
            format!("schema nesting depth exceeded maximum ({MAX_SCHEMA_LINT_DEPTH}) at '{path}'"),
        );
        return;
    }
    if let Err(err) = budget.record_node(path) {
        push_unique_sec_finding(findings, seen_sec, tool_name, path, err.to_string());
        return;
    }

    match node {
        Value::String(s) => {
            if let Err(err) = budget.record_string(path, s) {
                push_unique_sec_finding(findings, seen_sec, tool_name, path, err.to_string());
                return;
            }
            scan_text_for_security_findings(tool_name, path, s, false, findings, seen_sec);
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let child_depth = if matches!(item, Value::Object(_) | Value::Array(_)) {
                    depth + 1
                } else {
                    depth
                };
                collect_schema_security_findings_recursively(
                    tool_name,
                    &format!("{path}[{idx}]"),
                    item,
                    child_depth,
                    budget,
                    findings,
                    seen_sec,
                );
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let key_path = format!("{path}.key({k})");
                if let Err(err) = budget.record_string(&key_path, k) {
                    push_unique_sec_finding(
                        findings,
                        seen_sec,
                        tool_name,
                        &key_path,
                        err.to_string(),
                    );
                    return;
                }
                let key_single_line = path.ends_with(".properties");
                scan_text_for_security_findings(
                    tool_name,
                    &key_path,
                    k,
                    key_single_line,
                    findings,
                    seen_sec,
                );

                if k == "required"
                    && let Value::Array(req_arr) = v
                {
                    for (idx, req_item) in req_arr.iter().enumerate() {
                        if let Value::String(req_name) = req_item {
                            let req_field = format!("{path}.required[{idx}]");
                            scan_text_for_security_findings(
                                tool_name, &req_field, req_name, true, findings, seen_sec,
                            );
                        }
                    }
                }

                let child_depth = if matches!(v, Value::Object(_) | Value::Array(_)) {
                    depth + 1
                } else {
                    depth
                };
                collect_schema_security_findings_recursively(
                    tool_name,
                    &format!("{path}.{k}"),
                    v,
                    child_depth,
                    budget,
                    findings,
                    seen_sec,
                );
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

pub(super) fn lint_schema_budgets_and_hygiene_recursively(
    tool_name: &str,
    path: &str,
    schema: &Value,
    policy: &WebMcpGatePolicy,
    depth: usize,
    require_param_descriptions: bool,
    findings: &mut Vec<ToolLintFinding>,
) {
    if depth > MAX_SCHEMA_LINT_DEPTH {
        return;
    }
    let Some(obj) = schema.as_object() else {
        if let Value::Array(arr) = schema {
            for (idx, sub) in arr.iter().enumerate() {
                lint_schema_budgets_and_hygiene_recursively(
                    tool_name,
                    &format!("{path}[{idx}]"),
                    sub,
                    policy,
                    depth + 1,
                    require_param_descriptions,
                    findings,
                );
            }
        }
        return;
    };

    // Root/sub-schema `title` and `description` character budgets (`WMCP-BUDGET-003` at depth 0,
    // `WMCP-BUDGET-004` at depth > 0) + negative-instruction checks (`WMCP-LANG-001`).
    for meta_key in ["title", "description"] {
        if let Some(meta_text) = obj.get(meta_key).and_then(Value::as_str) {
            let meta_field = format!("{path}.{meta_key}");
            let meta_chars = meta_text.chars().count();
            let (max_chars, budget_code) = if depth == 0 {
                (policy.max_tool_description_chars, "WMCP-BUDGET-003")
            } else {
                (policy.max_param_description_chars, "WMCP-BUDGET-004")
            };
            if meta_chars > max_chars {
                push_finding(
                    findings,
                    LintSeverity::Error,
                    budget_code,
                    tool_name,
                    &meta_field,
                    format!(
                        "Schema {meta_key} at '{meta_field}' length ({meta_chars}) exceeds {max_chars} char budget"
                    ),
                );
            }
            if require_param_descriptions
                && let Some(phrase) = contains_negative_instruction(meta_text)
            {
                push_finding(
                    findings,
                    LintSeverity::Warning,
                    "WMCP-LANG-001",
                    tool_name,
                    &meta_field,
                    format!("Schema {meta_key} at '{meta_field}' uses negative phrase '{phrase}'"),
                );
            }
        }
    }

    // Check `required` parameter name lengths (`WMCP-BUDGET-002`).
    if let Some(req_arr) = obj.get("required").and_then(Value::as_array) {
        for (idx, req_item) in req_arr.iter().enumerate() {
            if let Value::String(req_name) = req_item {
                let req_chars = req_name.chars().count();
                if req_name.trim().is_empty() || req_chars > policy.max_param_name_chars {
                    push_finding(
                        findings,
                        LintSeverity::Error,
                        "WMCP-BUDGET-002",
                        tool_name,
                        format!("{path}.required[{idx}]"),
                        format!(
                            "Required parameter name '{req_name}' length ({req_chars}) must be 1..={} chars",
                            policy.max_param_name_chars
                        ),
                    );
                }
            }
        }
    }

    // Recurse into `properties` (`WMCP-BUDGET-002`, `WMCP-BUDGET-004`, `WMCP-LANG-001..002`).
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (param_name, param_def) in props {
            let prop_path = format!("{path}.properties.{param_name}");
            let p_name_chars = param_name.chars().count();
            if param_name.trim().is_empty() || p_name_chars > policy.max_param_name_chars {
                push_finding(
                    findings,
                    LintSeverity::Error,
                    "WMCP-BUDGET-002",
                    tool_name,
                    &prop_path,
                    format!(
                        "Parameter name '{param_name}' length ({p_name_chars}) exceeds {} char budget",
                        policy.max_param_name_chars
                    ),
                );
            }

            if require_param_descriptions {
                let param_desc = param_def
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if param_desc.trim().is_empty() {
                    push_finding(
                        findings,
                        LintSeverity::Warning,
                        "WMCP-LANG-002",
                        tool_name,
                        format!("{prop_path}.description"),
                        format!("Parameter '{param_name}' is missing a non-empty description"),
                    );
                }

                let param_type = param_def.get("type").and_then(Value::as_str).unwrap_or("");
                let has_plain_enum = param_def
                    .get("enum")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let has_labeled_enum = has_labeled_const_enum(param_def);
                let has_enum = has_plain_enum || has_labeled_enum;
                if is_opaque_id_param_name(param_name)
                    && matches!(param_type, "integer" | "number")
                    && !has_enum
                {
                    push_finding(
                        findings,
                        LintSeverity::Warning,
                        "WMCP-LANG-002",
                        tool_name,
                        &prop_path,
                        format!(
                            "Opaque numeric identifier '{param_name}' ('{param_type}') without enum increases wrong-argument selection failures; prefer typed string slugs or oneOf/anyOf {{ const, title }} labeled enums"
                        ),
                    );
                }

                // WMCP-COG-001: Cognitive-load anti-patterns in parameter descriptions or numeric-only string enums.
                if !param_desc.is_empty()
                    && let Some(phrase) = contains_cognitive_load_phrase(param_desc)
                {
                    push_finding(
                        findings,
                        LintSeverity::Warning,
                        "WMCP-COG-001",
                        tool_name,
                        format!("{prop_path}.description"),
                        format!(
                            "Parameter '{param_name}' imposes mental conversion/encoding load ('{phrase}'); accept natural human-readable units/formats instead"
                        ),
                    );
                }
                if is_numeric_only_string_enum(param_def) && !has_labeled_enum {
                    push_finding(
                        findings,
                        LintSeverity::Warning,
                        "WMCP-COG-001",
                        tool_name,
                        format!("{prop_path}.enum"),
                        format!(
                            "Parameter '{param_name}' uses an unlabeled numeric-only string enum; prefer oneOf/anyOf entries with {{ const, title }} labels"
                        ),
                    );
                }

                // WMCP-SCHEMA-002: Overly brittle `pattern` regex on free-text user-input string parameters.
                if param_type == "string"
                    && param_def
                        .get("pattern")
                        .and_then(Value::as_str)
                        .is_some_and(|p| !p.trim().is_empty())
                    && is_free_text_param_name(param_name)
                {
                    push_finding(
                        findings,
                        LintSeverity::Warning,
                        "WMCP-SCHEMA-002",
                        tool_name,
                        format!("{prop_path}.pattern"),
                        format!(
                            "Free-text parameter '{param_name}' declares a brittle regex pattern; accept natural user input and validate/normalize server-side with actionable errors"
                        ),
                    );
                }
            }

            // Recurse into nested property sub-schema (`properties`, `items`, `allOf`, etc.).
            // Note: `param_def`'s own `"description"` & `"title"` will be checked for
            // `WMCP-BUDGET-004` and `WMCP-LANG-001` at `depth + 1`!
            lint_schema_budgets_and_hygiene_recursively(
                tool_name,
                &prop_path,
                param_def,
                policy,
                depth + 1,
                require_param_descriptions,
                findings,
            );
        }
    }

    // Recurse into schema-valued maps (`$defs`, `definitions`, `patternProperties`, `dependentSchemas`).
    for map_key in [
        "$defs",
        "definitions",
        "patternProperties",
        "dependentSchemas",
    ] {
        if let Some(sub_map) = obj.get(map_key).and_then(Value::as_object) {
            for (sub_name, sub_schema) in sub_map {
                lint_schema_budgets_and_hygiene_recursively(
                    tool_name,
                    &format!("{path}.{map_key}.{sub_name}"),
                    sub_schema,
                    policy,
                    depth + 1,
                    require_param_descriptions,
                    findings,
                );
            }
        }
    }

    // Recurse into array/object sub-schemas & combinators (`items`, `prefixItems`, `allOf`, `anyOf`, `oneOf`).
    for seq_or_obj_key in ["items", "prefixItems", "allOf", "anyOf", "oneOf"] {
        if let Some(sub_val) = obj.get(seq_or_obj_key) {
            let sub_path = format!("{path}.{seq_or_obj_key}");
            match sub_val {
                Value::Object(_) => {
                    lint_schema_budgets_and_hygiene_recursively(
                        tool_name,
                        &sub_path,
                        sub_val,
                        policy,
                        depth + 1,
                        require_param_descriptions,
                        findings,
                    );
                }
                Value::Array(arr) => {
                    for (idx, elem) in arr.iter().enumerate() {
                        lint_schema_budgets_and_hygiene_recursively(
                            tool_name,
                            &format!("{sub_path}[{idx}]"),
                            elem,
                            policy,
                            depth + 1,
                            require_param_descriptions,
                            findings,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    // Recurse into conditional and structural sub-schemas.
    for single_sub_key in [
        "additionalProperties",
        "unevaluatedProperties",
        "unevaluatedItems",
        "contains",
        "propertyNames",
        "contentSchema",
        "not",
        "if",
        "then",
        "else",
    ] {
        if let Some(sub_val) = obj.get(single_sub_key)
            && (sub_val.is_object() || sub_val.is_array())
        {
            lint_schema_budgets_and_hygiene_recursively(
                tool_name,
                &format!("{path}.{single_sub_key}"),
                sub_val,
                policy,
                depth + 1,
                require_param_descriptions,
                findings,
            );
        }
    }
}
