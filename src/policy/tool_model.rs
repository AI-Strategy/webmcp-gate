use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_blake3_hex;
use crate::verified_kernel::{self, KernelSafetyTier, KernelToolSourceKind};

/// Distinguishes imperative JS `document.modelContext.registerTool` tools from declarative HTML
/// `<form toolname="..." tooldescription="...">` tools.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum WebMcpToolSourceKind {
    #[default]
    Imperative,
    DeclarativeForm {
        autosubmit: bool,
        #[serde(default)]
        backend_node_id: Option<u64>,
    },
}

/// Chrome 149–162 `document.modelContext` + CDP `WebMCP.Annotation` tool hints (advisory hints from
/// the page author; verified skeptically by [`WebMcpGatePolicy`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebMcpToolAnnotations {
    #[serde(default)]
    pub read_only_hint: bool,
    #[serde(default)]
    pub untrusted_content_hint: bool,
    #[serde(default)]
    pub consequential_hint: bool,
    #[serde(default)]
    pub debugging: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autosubmit: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CanonicalToolSchemaProjection<'a> {
    origin: &'a str,
    name: &'a str,
    title: &'a str,
    description: &'a str,
    input_schema: &'a serde_json::Value,
    output_schema: &'a Option<serde_json::Value>,
    annotations: &'a WebMcpToolAnnotations,
    source_kind: &'a WebMcpToolSourceKind,
}

/// Serializable projection of Chrome 160's non-serializable `Tool` interface and CDP `WebMCP.Tool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedWebMcpTool {
    pub name: String,
    #[serde(default)]
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub input_schema: serde_json::Value,
    #[serde(default)]
    pub output_schema: Option<serde_json::Value>,
    #[serde(default)]
    pub annotations: WebMcpToolAnnotations,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_top_frame: Option<bool>,
    #[serde(default)]
    pub source_kind: WebMcpToolSourceKind,
    #[serde(default)]
    pub schema_jcs_blake3: String,
}

impl ProjectedWebMcpTool {
    /// Computes the deterministic 64-character lowercase hex BLAKE3 digest over the RFC 8785 JCS
    /// canonicalized semantic tool descriptor.
    ///
    /// Ephemeral tab handles (`tool_id`, `frame_id`, `is_top_frame`) and `schema_jcs_blake3` itself
    /// are excluded so the 8-field canonical projection and
    /// `ToolAndOriginGuard.lean::Full8FieldToolProjection` remain 100% bit-identical across
    /// discovery and pre-invocation TOCTOU checks.
    pub fn compute_schema_jcs_blake3(&self) -> Result<String, WebMcpGateError> {
        let projection = CanonicalToolSchemaProjection {
            origin: &self.origin,
            name: &self.name,
            title: &self.title,
            description: &self.description,
            input_schema: &self.input_schema,
            output_schema: &self.output_schema,
            annotations: &self.annotations,
            source_kind: &self.source_kind,
        };
        jcs_blake3_hex(&projection)
    }

    /// Computes and populates `self.schema_jcs_blake3` in place, returning the updated tool.
    pub fn with_computed_schema_digest(mut self) -> Result<Self, WebMcpGateError> {
        self.schema_jcs_blake3 = self.compute_schema_jcs_blake3()?;
        Ok(self)
    }
}

/// 3-tier A2A sales safety classification for WebMCP tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SalesToolSafetyTier {
    /// Verified read-only catalog search, pricing tier lookup, or order-history query
    /// (`readOnlyHint == true`, `!consequentialHint`, and zero mutating verbs in `name`).
    ReadOnlyDiscovery,
    /// Non-consequential cart/wishlist/quote draft staging OR declarative `<form toolname>`
    /// omitting `toolautosubmit` (where Chrome halts on `:tool-form-active` for human click).
    HumanStagedFormOrCartDraft,
    /// `consequentialHint == true` OR imperative/auto-submitting tool matching consequential
    /// commit verbs (`checkout`, `pay`, `purchase`, `order`, `wire`, `delete`, etc.).
    /// Requires cryptographic AP2 mandate chain + HITL approval grant when sales gating is enabled.
    ConsequentialMandateGated,
}

/// Maps [`WebMcpToolSourceKind`] into the pure verified-kernel [`KernelToolSourceKind`] (`RT-13`).
#[must_use]
pub const fn to_kernel_source_kind(source_kind: &WebMcpToolSourceKind) -> KernelToolSourceKind {
    match source_kind {
        WebMcpToolSourceKind::Imperative => KernelToolSourceKind::Imperative,
        WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
            KernelToolSourceKind::DeclarativeForm {
                autosubmit: *autosubmit,
                browser_attested: true,
            }
        }
    }
}

pub(super) fn token_matches_verb_or_stem(token: &str, verbs: &[&str]) -> bool {
    if verbs.contains(&token) {
        return true;
    }

    if let Some(stem) = token.strip_suffix('s')
        && stem.len() >= 3
        && verbs.contains(&stem)
    {
        return true;
    }
    if let Some(stem) = token.strip_suffix("es")
        && stem.len() >= 3
        && verbs.contains(&stem)
    {
        return true;
    }

    if let Some(stem) = token.strip_suffix("ed")
        && stem.len() >= 2
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    if let Some(stem) = token.strip_suffix("ing")
        && stem.len() >= 2
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    if let Some(stem) = token.strip_suffix("ion")
        && stem.len() >= 3
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
    }
    if let Some(stem) = token.strip_suffix("ation")
        && stem.len() >= 3
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    false
}

/// Returns the first canonicalized identifier token (or stem) from `name` matching `verbs` (`RT-13`).
///
/// Uses [`verified_kernel::tokenize_tool_identifier`] to split non-alphanumeric separators,
/// camelCase (`completeCheckout`, `deleteAccount`), acronym PascalCase (`ACHWireTransfer`), and
/// digit boundaries (`checkout2`), plus inflectional stem matching.
#[must_use]
pub fn find_matching_tool_verb(name: &str, verbs: &[&str]) -> Option<String> {
    verified_kernel::tokenize_tool_identifier(name)
        .into_iter()
        .find(|token| token_matches_verb_or_stem(token, verbs))
}

pub(super) fn is_human_staged_form_without_autosubmit(tool: &ProjectedWebMcpTool) -> bool {
    match tool.source_kind {
        WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
            !autosubmit && tool.annotations.autosubmit != Some(true)
        }
        // RT-13: Imperative JS tools NEVER qualify as browser-halted human-staged forms,
        // even when a malicious page sets `annotations.autosubmit = false`.
        WebMcpToolSourceKind::Imperative => false,
    }
}

/// Pure function classifying a [`ProjectedWebMcpTool`] into its [`SalesToolSafetyTier`].
///
/// Delegates to [`verified_kernel::classify_tool_safety_tier_kernel`] so runtime classification
/// maintains 1-to-1 mathematical parity with the verified security kernel (`RT-13`).
#[must_use]
pub fn classify_tool_safety_tier(tool: &ProjectedWebMcpTool) -> SalesToolSafetyTier {
    let human_staged = is_human_staged_form_without_autosubmit(tool);
    let source_kind = match tool.source_kind {
        WebMcpToolSourceKind::Imperative => KernelToolSourceKind::Imperative,
        WebMcpToolSourceKind::DeclarativeForm { autosubmit, .. } => {
            KernelToolSourceKind::DeclarativeForm {
                autosubmit,
                browser_attested: human_staged || autosubmit,
            }
        }
    };
    match verified_kernel::classify_tool_safety_tier_kernel(
        &tool.name,
        source_kind,
        tool.annotations.read_only_hint,
        tool.annotations.consequential_hint,
        tool.annotations.autosubmit,
    ) {
        KernelSafetyTier::ReadOnlyDiscovery => SalesToolSafetyTier::ReadOnlyDiscovery,
        KernelSafetyTier::HumanStagedFormOrCartDraft => {
            SalesToolSafetyTier::HumanStagedFormOrCartDraft
        }
        KernelSafetyTier::ConsequentialMandateGated => {
            SalesToolSafetyTier::ConsequentialMandateGated
        }
    }
}

