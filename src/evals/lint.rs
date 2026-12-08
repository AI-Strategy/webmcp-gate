use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_blake3_hex;
use crate::policy::{
    CONSEQUENTIAL_COMMIT_VERBS, MUTATING_TOOL_VERBS, ProjectedWebMcpTool, SalesToolSafetyTier,
    WebMcpGatePolicy, WebMcpToolSourceKind, classify_tool_safety_tier, find_matching_tool_verb,
};
use crate::sanitizer::{SchemaScanBudget, validate_schema_node_with_budget};
use crate::types::{WEBMCP_SPEC_MAX_TOOL_NAME_CHARS, is_valid_webmcp_tool_name_charset};

use super::lint_helpers::*;

/// Audits a batch of [`ProjectedWebMcpTool`] descriptors against Chrome `secure-tools`,
/// `best-practices`, and A2A Sales governance rules (`WMCP-BUDGET-001..004`, `WMCP-LANG-001..002`,
/// `WMCP-SCHEMA-001`, `WMCP-SALES-001..002`, `WMCP-OVERLAP-001`, and `WMCP-SEC-001`).
#[must_use]
pub fn lint_webmcp_tool_surface(
    tools: &[ProjectedWebMcpTool],
    policy: &WebMcpGatePolicy,
) -> ToolLintReport {
    let mut findings = Vec::new();

    // Non-masking security scan policy: uncaps string character budgets so `WMCP-BUDGET-001..004`
    // violations can NEVER short-circuit `validate_schema_node_with_budget` before reaching
    // critical prompt-injection or invisible/Bidi/Tag Unicode checks (`RT-39`).
    let mut sec_scan_policy = policy.clone();
    sec_scan_policy.max_tool_name_chars = usize::MAX;
    sec_scan_policy.max_tool_description_chars = usize::MAX;
    sec_scan_policy.max_param_name_chars = usize::MAX;
    sec_scan_policy.max_param_description_chars = usize::MAX;

    // Track active (non-debugging) tool counts per canonical origin (`WMCP-BUDGET-005`).
    let mut active_tools_per_origin: BTreeMap<String, usize> = BTreeMap::new();

    for tool in tools {
        let stage = classify_sales_tool_stage(tool);
        if !tool.annotations.debugging {
            let canon_origin = canonicalize_origin_for_overlap(&tool.origin);
            *active_tools_per_origin.entry(canon_origin).or_insert(0) += 1;
        }

        // WMCP-SPEC-001: W3C WebMCP tool name charset (`^[A-Za-z0-9_.-]{1,128}$`)
        if !is_valid_webmcp_tool_name_charset(&tool.name) {
            push_finding(
                &mut findings,
                LintSeverity::Error,
                "WMCP-SPEC-001",
                &tool.name,
                "tool.name",
                format!(
                    "Tool name '{}' violates W3C WebMCP charset ^[A-Za-z0-9_.-]{{1,{WEBMCP_SPEC_MAX_TOOL_NAME_CHARS}}}$",
                    tool.name
                ),
            );
        }

        // WMCP-BUDGET-001: tool.name <= policy.max_tool_name_chars (30)
        let name_chars = tool.name.chars().count();
        if tool.name.trim().is_empty() || name_chars > policy.max_tool_name_chars {
            push_finding(
                &mut findings,
                LintSeverity::Error,
                "WMCP-BUDGET-001",
                &tool.name,
                "tool.name",
                format!(
                    "Tool name length ({name_chars}) must be 1..={} chars",
                    policy.max_tool_name_chars
                ),
            );
        }

        // WMCP-BUDGET-003: tool.title (when non-empty) & tool.description <= policy.max_tool_description_chars (500)
        let title_chars = tool.title.chars().count();
        if !tool.title.is_empty() && title_chars > policy.max_tool_description_chars {
            push_finding(
                &mut findings,
                LintSeverity::Error,
                "WMCP-BUDGET-003",
                &tool.name,
                "tool.title",
                format!(
                    "Tool title length ({title_chars}) exceeds {} char budget",
                    policy.max_tool_description_chars
                ),
            );
        }

        let desc_chars = tool.description.chars().count();
        if tool.description.trim().is_empty() || desc_chars > policy.max_tool_description_chars {
            push_finding(
                &mut findings,
                LintSeverity::Error,
                "WMCP-BUDGET-003",
                &tool.name,
                "tool.description",
                format!(
                    "Tool description length ({desc_chars}) must be 1..={} chars",
                    policy.max_tool_description_chars
                ),
            );
        }

        // WMCP-SEC-001: Non-masking deep scan across `tool.name`, `tool.title`, `tool.description`,
        // `tool.input_schema`, and `tool.output_schema` (`RT-39`).
        let mut seen_sec: BTreeSet<(String, String)> = BTreeSet::new();
        scan_text_for_security_findings(
            &tool.name,
            "tool.name",
            &tool.name,
            true,
            &mut findings,
            &mut seen_sec,
        );
        if !tool.title.is_empty() {
            scan_text_for_security_findings(
                &tool.name,
                "tool.title",
                &tool.title,
                false,
                &mut findings,
                &mut seen_sec,
            );
        }
        scan_text_for_security_findings(
            &tool.name,
            "tool.description",
            &tool.description,
            false,
            &mut findings,
            &mut seen_sec,
        );

        let mut sanitizer_budget = SchemaScanBudget::new();
        if let Err(err) = validate_schema_node_with_budget(
            "inputSchema",
            &tool.input_schema,
            &sec_scan_policy,
            0,
            &mut sanitizer_budget,
        ) {
            push_unique_sec_finding(
                &mut findings,
                &mut seen_sec,
                &tool.name,
                "tool.inputSchema",
                err.to_string(),
            );
        }
        if let Some(out_schema) = &tool.output_schema
            && let Err(err) = validate_schema_node_with_budget(
                "outputSchema",
                out_schema,
                &sec_scan_policy,
                0,
                &mut sanitizer_budget,
            )
        {
            push_unique_sec_finding(
                &mut findings,
                &mut seen_sec,
                &tool.name,
                "tool.outputSchema",
                err.to_string(),
            );
        }

        let mut collector_budget = SchemaScanBudget::new();
        collect_schema_security_findings_recursively(
            &tool.name,
            "inputSchema",
            &tool.input_schema,
            0,
            &mut collector_budget,
            &mut findings,
            &mut seen_sec,
        );
        if let Some(out_schema) = &tool.output_schema {
            collect_schema_security_findings_recursively(
                &tool.name,
                "outputSchema",
                out_schema,
                0,
                &mut collector_budget,
                &mut findings,
                &mut seen_sec,
            );
        }

        // WMCP-LANG-001: Positive-description rule across `tool.title` and `tool.description`
        if !tool.title.is_empty()
            && let Some(phrase) = contains_negative_instruction(&tool.title)
        {
            push_finding(
                &mut findings,
                LintSeverity::Warning,
                "WMCP-LANG-001",
                &tool.name,
                "tool.title",
                format!(
                    "Avoid negative instruction phrase '{phrase}'; state positively what the tool does"
                ),
            );
        }
        if let Some(phrase) = contains_negative_instruction(&tool.description) {
            push_finding(
                &mut findings,
                LintSeverity::Warning,
                "WMCP-LANG-001",
                &tool.name,
                "tool.description",
                format!(
                    "Avoid negative instruction phrase '{phrase}'; state positively what the tool does and when to call it"
                ),
            );
        }

        // WMCP-LANG-003: Procedural prompt-chaining phrases in tool title/description
        if !tool.title.is_empty()
            && let Some(phrase) = contains_procedural_chaining(&tool.title)
        {
            push_finding(
                &mut findings,
                LintSeverity::Warning,
                "WMCP-LANG-003",
                &tool.name,
                "tool.title",
                format!(
                    "Avoid procedural chaining phrase '{phrase}'; state preconditions and required inputs declaratively"
                ),
            );
        }
        if let Some(phrase) = contains_procedural_chaining(&tool.description) {
            push_finding(
                &mut findings,
                LintSeverity::Warning,
                "WMCP-LANG-003",
                &tool.name,
                "tool.description",
                format!(
                    "Avoid procedural chaining phrase '{phrase}'; state preconditions and required inputs declaratively instead of scripting multi-tool sequences"
                ),
            );
        }

        // WMCP-LANG-004: Verb-vs-stage mismatch on HumanStagedFormOrCartDraft tools
        if !tool.annotations.debugging
            && classify_tool_safety_tier(tool) == SalesToolSafetyTier::HumanStagedFormOrCartDraft
            && let Some(commit_verb) = find_matching_tool_verb(&tool.name, IMMEDIATE_COMMIT_VERBS)
            && !has_staging_prefix(&tool.name)
        {
            push_finding(
                &mut findings,
                LintSeverity::Warning,
                "WMCP-LANG-004",
                &tool.name,
                "tool.name",
                format!(
                    "Human-staged/draft tool '{}' uses immediate-commit verb '{commit_verb}' without a staging prefix (stage_/start_/draft_/preview_)",
                    tool.name
                ),
            );
        }

        // WMCP-SEC-002: Missing untrustedContentHint on read/search/review/comment/message/feed
        // or user-generated-content echoing mutating tools
        if !tool.annotations.untrusted_content_hint && requires_untrusted_content_hint(tool) {
            push_finding(
                &mut findings,
                LintSeverity::Warning,
                "WMCP-SEC-002",
                &tool.name,
                "annotations.untrustedContentHint",
                "Tool returns or echoes potentially untrusted/user-generated content but omits annotations.untrustedContentHint=true",
            );
        }

        // WMCP-COMPAT-001: Declarative `<form toolname>` experimental notice (Info)
        if matches!(
            tool.source_kind,
            WebMcpToolSourceKind::DeclarativeForm { .. }
        ) {
            push_finding(
                &mut findings,
                LintSeverity::Info,
                "WMCP-COMPAT-001",
                &tool.name,
                "tool.sourceKind",
                "Declarative <form toolname> is specified in declarative-api-explainer.md and is not yet finalized in index.bs or @w3c/webmcp-polyfill",
            );
        }

        // WMCP-SCHEMA-001: inputSchema.type == "object" and outputSchema on CatalogRead / QuoteOrStaging
        let input_is_obj = tool
            .input_schema
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "object");
        if !input_is_obj {
            push_finding(
                &mut findings,
                LintSeverity::Error,
                "WMCP-SCHEMA-001",
                &tool.name,
                "tool.inputSchema.type",
                "WebMCP inputSchema root must declare '\"type\": \"object\"'",
            );
        }
        if matches!(
            stage,
            SalesToolStage::CatalogRead | SalesToolStage::QuoteOrStaging
        ) && tool.output_schema.is_none()
        {
            push_finding(
                &mut findings,
                LintSeverity::Warning,
                "WMCP-SCHEMA-001",
                &tool.name,
                "tool.outputSchema",
                "Chrome 159+ outputSchema is recommended on catalog/quote tools returning structured IDs or totals for downstream A2A chaining",
            );
        }

        // Recursive parameter-level budget & hygiene checks (`WMCP-BUDGET-002`, `WMCP-BUDGET-004`, `WMCP-LANG-001..002`)
        lint_schema_budgets_and_hygiene_recursively(
            &tool.name,
            "inputSchema",
            &tool.input_schema,
            policy,
            0,
            true,
            &mut findings,
        );
        if let Some(out_schema) = &tool.output_schema {
            lint_schema_budgets_and_hygiene_recursively(
                &tool.name,
                "outputSchema",
                out_schema,
                policy,
                0,
                false,
                &mut findings,
            );

            // WMCP-SCHEMA-003: outputSchema Principle 1 — description duplicates outputSchema fields
            let dup_fields =
                description_duplicates_output_schema_fields(&tool.description, out_schema);
            if !dup_fields.is_empty() {
                push_finding(
                    &mut findings,
                    LintSeverity::Warning,
                    "WMCP-SCHEMA-003",
                    &tool.name,
                    "tool.description",
                    format!(
                        "Tool description duplicates structured outputSchema fields ({}); keep field definitions inside outputSchema only",
                        dup_fields.join(", ")
                    ),
                );
            }

            // WMCP-SCHEMA-004: outputSchema Principle 2 — selective token hygiene on navigation/trivial UI tools
            if is_navigation_or_trivial_ui_tool(&tool.name) && is_output_schema_verbose(out_schema)
            {
                push_finding(
                    &mut findings,
                    LintSeverity::Warning,
                    "WMCP-SCHEMA-004",
                    &tool.name,
                    "tool.outputSchema",
                    "Navigation or trivial UI mutation tool declares a verbose outputSchema; omit outputSchema on non-chaining UI actions to preserve context tokens",
                );
            }
        }

        // WMCP-SALES-001: Lying annotations on mutating or consequential commit tools
        let human_staged = is_human_staged_declarative_form(tool);
        let has_consequential_verb = name_has_verb(&tool.name, CONSEQUENTIAL_COMMIT_VERBS);
        let has_mutating_verb = name_has_verb(&tool.name, MUTATING_TOOL_VERBS);

        if tool.annotations.read_only_hint && (has_consequential_verb || has_mutating_verb) {
            push_finding(
                &mut findings,
                LintSeverity::Error,
                "WMCP-SALES-001",
                &tool.name,
                "annotations.readOnlyHint",
                "Mutating or consequential sales tool falsely declares readOnlyHint=true",
            );
        }
        if !human_staged && has_consequential_verb && !tool.annotations.consequential_hint {
            push_finding(
                &mut findings,
                LintSeverity::Error,
                "WMCP-SALES-001",
                &tool.name,
                "annotations.consequentialHint",
                "Consequential commit tool omits consequentialHint=true on an imperative or auto-submitting surface",
            );
        }
        if tool.annotations.consequential_hint && tool.annotations.read_only_hint {
            push_finding(
                &mut findings,
                LintSeverity::Error,
                "WMCP-SALES-001",
                &tool.name,
                "annotations",
                "Contradictory annotations: readOnlyHint=true and consequentialHint=true cannot both be set",
            );
        }
        match tool.source_kind {
            WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
                if let Some(ann_auto) = tool.annotations.autosubmit
                    && ann_auto != autosubmit
                {
                    push_finding(
                        &mut findings,
                        LintSeverity::Error,
                        "WMCP-SALES-001",
                        &tool.name,
                        "annotations.autosubmit",
                        format!(
                            "Contradictory autosubmit metadata: DeclarativeForm.autosubmit={autosubmit} conflicts with annotations.autosubmit={ann_auto}"
                        ),
                    );
                }
            }
            WebMcpToolSourceKind::Imperative => {
                if tool.annotations.autosubmit == Some(false)
                    && (has_consequential_verb
                        || has_mutating_verb
                        || tool.annotations.consequential_hint)
                {
                    push_finding(
                        &mut findings,
                        LintSeverity::Error,
                        "WMCP-SALES-001",
                        &tool.name,
                        "annotations.autosubmit",
                        "Imperative JS sales tool cannot claim annotations.autosubmit=false to masquerade as a browser-halted declarative form",
                    );
                }
            }
        }

        // WMCP-SALES-002: Mandatory `idempotency_key` and `state_version` in BOTH
        // `inputSchema.properties` AND `inputSchema.required` on consequential/commit sales tools (`RT-39`).
        let props_opt = tool
            .input_schema
            .get("properties")
            .and_then(Value::as_object);
        let required_set: BTreeSet<&str> = tool
            .input_schema
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        if !human_staged
            && (stage == SalesToolStage::GatedCommit
                || tool.annotations.consequential_hint
                || has_consequential_verb)
        {
            let has_required_idempotency = props_opt.is_some_and(|props| {
                IDEMPOTENCY_PARAM_NAMES
                    .iter()
                    .any(|k| props.contains_key(*k) && required_set.contains(*k))
            });
            let has_required_state_binding = props_opt.is_some_and(|props| {
                STATE_BINDING_PARAM_NAMES
                    .iter()
                    .any(|k| props.contains_key(*k) && required_set.contains(*k))
            });
            let optional_safeguard_params: Vec<&str> = props_opt
                .map(|props| {
                    IDEMPOTENCY_PARAM_NAMES
                        .iter()
                        .chain(STATE_BINDING_PARAM_NAMES.iter())
                        .copied()
                        .filter(|k| props.contains_key(*k) && !required_set.contains(*k))
                        .collect()
                })
                .unwrap_or_default();

            if !has_required_idempotency
                || !has_required_state_binding
                || !optional_safeguard_params.is_empty()
            {
                push_finding(
                    &mut findings,
                    LintSeverity::Error,
                    "WMCP-SALES-002",
                    &tool.name,
                    "tool.inputSchema.required",
                    format!(
                        "Consequential commit tool must declare both an idempotency key (required={has_required_idempotency}) and state/quote binding (required={has_required_state_binding}) inside inputSchema.properties AND inputSchema.required (optional safeguard params: {optional_safeguard_params:?})"
                    ),
                );
            }
        }
    }

    // WMCP-BUDGET-005: Active (non-debugging) tool count per origin exceeds `policy.max_tools_per_origin`
    for (origin, active_count) in active_tools_per_origin {
        if active_count > policy.max_tools_per_origin {
            push_finding(
                &mut findings,
                LintSeverity::Warning,
                "WMCP-BUDGET-005",
                &format!("<origin:{origin}>"),
                "origin.tools",
                format!(
                    "Origin '{origin}' exposes {active_count} active (non-debugging) tools, exceeding max_tools_per_origin ({})",
                    policy.max_tools_per_origin
                ),
            );
        }
    }

    // WMCP-OVERLAP-001: Canonical origin & UTS #39/case/separator-folded shadow-tool detection
    // across ALL tools (including `annotations.debugging == true`, same-origin, and cross-origin, `RT-39`).
    let normalized_meta: Vec<(String, String, BTreeSet<String>)> = tools
        .iter()
        .map(|t| {
            (
                canonicalize_origin_for_overlap(&t.origin),
                normalize_tool_name_for_shadow_scan(&t.name),
                jaccard_tokens(t),
            )
        })
        .collect();

    for i in 0..tools.len() {
        for j in (i + 1)..tools.len() {
            let a = &tools[i];
            let b = &tools[j];
            let (ref origin_a, ref canon_name_a, ref tok_a) = normalized_meta[i];
            let (ref origin_b, ref canon_name_b, ref tok_b) = normalized_meta[j];
            let same_origin = origin_a == origin_b;

            if canon_name_a == canon_name_b {
                let message = if same_origin {
                    format!(
                        "Duplicate or case/separator/homoglyph-variant shadow tool '{}' conflicts with '{}' on canonical origin '{}'",
                        b.name, a.name, origin_b
                    )
                } else {
                    format!(
                        "Cross-origin shadow tool collision: '{}' on '{}' shadows '{}' on '{}'",
                        b.name, origin_b, a.name, origin_a
                    )
                };
                push_finding(
                    &mut findings,
                    LintSeverity::Error,
                    "WMCP-OVERLAP-001",
                    &b.name,
                    "tool.name",
                    message,
                );
                continue;
            }

            let union_count = tok_a.union(tok_b).count();
            let inter_count = tok_a.intersection(tok_b).count();
            if union_count >= 4 {
                let similarity = (inter_count as f64) / (union_count as f64);
                if similarity >= 0.65 {
                    let involves_debug = a.annotations.debugging || b.annotations.debugging;
                    let severity = if !same_origin || involves_debug || similarity >= 0.95 {
                        LintSeverity::Error
                    } else {
                        LintSeverity::Warning
                    };
                    push_finding(
                        &mut findings,
                        severity,
                        "WMCP-OVERLAP-001",
                        &b.name,
                        "tool.description",
                        format!(
                            "High Jaccard lexical overlap ({similarity:.2}) between '{}' ('{}') and '{}' ('{}') risks shadow-tool hijacking or LLM selection ambiguity",
                            a.name, origin_a, b.name, origin_b
                        ),
                    );
                }
            }
        }
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();
    let report_blake3_hex =
        jcs_blake3_hex(&findings).unwrap_or_else(|_| blake3::hash(b"lint").to_hex().to_string());

    ToolLintReport {
        passed: error_count == 0,
        error_count,
        warning_count,
        tool_count: tools.len(),
        findings,
        report_blake3_hex,
    }
}

/// Parses external W3C/Chrome `document.modelContext.getTools()` JSON dumps (either a top-level
/// array or `{ "tools": [...] }`) leniently without failing on unknown future annotation keys
/// (such as `idempotentHint`, `destructiveHint`, or `openWorldHint`) or extra top-level metadata
/// fields (`P2-2`).
///
/// Unknown annotation or top-level keys are stripped prior to strict [`ProjectedWebMcpTool`]
/// deserialization and reported as informational [`LintSeverity::Info`] `WMCP-COMPAT-002` notices.
pub fn parse_lenient_webmcp_tools_json(
    raw: &str,
) -> Result<(Vec<ProjectedWebMcpTool>, Vec<WebMcpLintIssue>), WebMcpGateError> {
    const KNOWN_TOP_LEVEL_KEYS: &[&str] = &[
        "name",
        "title",
        "description",
        "inputSchema",
        "input_schema",
        "outputSchema",
        "output_schema",
        "annotations",
        "origin",
        "toolId",
        "tool_id",
        "frameId",
        "frame_id",
        "isTopFrame",
        "is_top_frame",
        "sourceKind",
        "source_kind",
        "schemaJcsBlake3",
        "schema_jcs_blake3",
    ];

    let val: Value = crate::jcs::parse_strict_ijson(raw, crate::jcs::MAX_JCS_DEPTH)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid WebMCP tools JSON: {e}")))?;

    let raw_items: &[Value] = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val.get("tools").and_then(Value::as_array) {
        arr.as_slice()
    } else {
        return Err(WebMcpGateError::InvalidJson(
            "WebMCP tools JSON root must be an array or an object containing 'tools'".to_string(),
        ));
    };

    let mut tools = Vec::with_capacity(raw_items.len());
    let mut notices: Vec<WebMcpLintIssue> = Vec::new();

    for (idx, item) in raw_items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(WebMcpGateError::InvalidJson(format!(
                "WebMCP tool entry at index {idx} must be a JSON object"
            )));
        };
        let tool_name = obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::InvalidJson(format!(
                    "WebMCP tool entry at index {idx} is missing string field 'name'"
                ))
            })?
            .to_string();
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::InvalidJson(format!(
                    "WebMCP tool '{tool_name}' at index {idx} is missing string field 'description'"
                ))
            })?
            .to_string();

        for key in obj.keys() {
            if !KNOWN_TOP_LEVEL_KEYS.contains(&key.as_str()) {
                push_finding(
                    &mut notices,
                    LintSeverity::Info,
                    "WMCP-COMPAT-002",
                    &tool_name,
                    format!("tool.{key}"),
                    format!(
                        "Unknown top-level WebMCP tool field '{key}' ignored for forward compatibility"
                    ),
                );
            }
        }

        let mut clean_ann = Map::new();
        if let Some(ann_val) = obj.get("annotations") {
            let Some(ann_obj) = ann_val.as_object() else {
                return Err(WebMcpGateError::InvalidJson(format!(
                    "WebMCP tool '{tool_name}' has non-object 'annotations' field"
                )));
            };
            for (k, v) in ann_obj {
                match k.as_str() {
                    "readOnlyHint" | "readOnly" | "read_only_hint" => {
                        clean_ann.insert("readOnlyHint".to_string(), v.clone());
                    }
                    "untrustedContentHint" | "untrustedContent" | "untrusted_content_hint" => {
                        clean_ann.insert("untrustedContentHint".to_string(), v.clone());
                    }
                    "consequentialHint" | "consequential" | "consequential_hint" => {
                        clean_ann.insert("consequentialHint".to_string(), v.clone());
                    }
                    "debugging" => {
                        clean_ann.insert("debugging".to_string(), v.clone());
                    }
                    "autosubmit" => {
                        clean_ann.insert("autosubmit".to_string(), v.clone());
                    }
                    unknown_key => {
                        push_finding(
                            &mut notices,
                            LintSeverity::Info,
                            "WMCP-COMPAT-002",
                            &tool_name,
                            format!("annotations.{unknown_key}"),
                            format!(
                                "Unknown WebMCP annotation key '{unknown_key}' stripped for forward compatibility"
                            ),
                        );
                    }
                }
            }
        }

        let mut clean_tool = Map::new();
        clean_tool.insert("name".to_string(), Value::String(tool_name.clone()));
        clean_tool.insert("description".to_string(), Value::String(description));
        if let Some(title) = obj.get("title") {
            clean_tool.insert("title".to_string(), title.clone());
        }
        let input_schema = obj
            .get("inputSchema")
            .or_else(|| obj.get("input_schema"))
            .cloned()
            .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
        clean_tool.insert("inputSchema".to_string(), input_schema);

        if let Some(output_schema) = obj.get("outputSchema").or_else(|| obj.get("output_schema"))
            && !output_schema.is_null()
        {
            clean_tool.insert("outputSchema".to_string(), output_schema.clone());
        }
        clean_tool.insert("annotations".to_string(), Value::Object(clean_ann));

        let origin = obj
            .get("origin")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("https://unknown.origin.invalid");
        clean_tool.insert("origin".to_string(), Value::String(origin.to_string()));

        if let Some(v) = obj.get("toolId").or_else(|| obj.get("tool_id")) {
            clean_tool.insert("toolId".to_string(), v.clone());
        }
        if let Some(v) = obj.get("frameId").or_else(|| obj.get("frame_id")) {
            clean_tool.insert("frameId".to_string(), v.clone());
        }
        if let Some(v) = obj.get("isTopFrame").or_else(|| obj.get("is_top_frame")) {
            clean_tool.insert("isTopFrame".to_string(), v.clone());
        }
        if let Some(v) = obj.get("sourceKind").or_else(|| obj.get("source_kind")) {
            clean_tool.insert("sourceKind".to_string(), v.clone());
        }
        if let Some(v) = obj
            .get("schemaJcsBlake3")
            .or_else(|| obj.get("schema_jcs_blake3"))
        {
            clean_tool.insert("schemaJcsBlake3".to_string(), v.clone());
        }

        let projected: ProjectedWebMcpTool = serde_json::from_value(Value::Object(clean_tool))
            .map_err(|e| {
                WebMcpGateError::InvalidJson(format!(
                    "failed to project WebMCP tool '{tool_name}' at index {idx}: {e}"
                ))
            })?;
        tools.push(projected);
    }

    Ok((tools, notices))
}

