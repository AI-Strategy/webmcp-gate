use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::WebMcpGateError;
use crate::types::{CanonicalHex64, CanonicalOrigin};

use super::tool_model::{
    ProjectedWebMcpTool, SalesToolSafetyTier, WebMcpToolAnnotations, classify_tool_safety_tier,
};
use super::{MAX_PINNED_TOOLS_TOTAL, WebMcpGatePolicy};

/// Maximum sticky rug-pull tombstones retained in [`PinnedToolRegistry`] before failing closed (`RT2-19`).
pub const MAX_RUGGED_TOMBSTONES: usize = 1_024;

/// Authoritative root-frame identity pinned from CDP `Page.getFrameTree` (`RT2-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FrameTreePin {
    pub root_frame_id: String,
    pub loader_id: String,
    pub document_url: String,
}

/// Browser-attested declarative `<form toolname>` submission target pinned during discovery (`RT2-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclarativeFormAttestation {
    pub autosubmit: bool,
    pub action_origin: String,
    pub action_url: String,
    pub method: String,
}

/// Progressive disclosure detail level for `search_tools` (`code-execution-with-mcp` pattern).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSearchDetailLevel {
    /// Returns only `(origin, name, schema_jcs_blake3)` for minimum context overhead.
    NamesOnly,
    /// Returns `origin`, `name`, `title`, `description`, `safety_tier`, `annotations`, and
    /// `schema_jcs_blake3`, omitting bulky `input_schema` and `output_schema` objects.
    #[default]
    Summary,
    /// Returns the complete tool metadata including `input_schema` and `output_schema`.
    Full,
}

/// Progressive-disclosure summary record emitted by [`PinnedToolRegistry::pin_tools`] and
/// [`PinnedToolRegistry::search_tools`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinnedToolSummary {
    pub origin: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_tier: Option<SalesToolSafetyTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<WebMcpToolAnnotations>,
    pub schema_jcs_blake3: String,
    #[serde(
        rename = "capability_token",
        alias = "capabilityToken",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub capability_token: Option<WebMcpCapabilityToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<serde_json::Value>,
}

impl PinnedToolSummary {
    #[must_use]
    pub fn from_pinned_tool(tool: &ProjectedWebMcpTool, detail: ToolSearchDetailLevel) -> Self {
        match detail {
            ToolSearchDetailLevel::NamesOnly => Self {
                origin: tool.origin.clone(),
                name: tool.name.clone(),
                title: None,
                description: None,
                safety_tier: None,
                annotations: None,
                schema_jcs_blake3: tool.schema_jcs_blake3.clone(),
                capability_token: None,
                input_schema: None,
                output_schema: None,
            },
            ToolSearchDetailLevel::Summary => Self {
                origin: tool.origin.clone(),
                name: tool.name.clone(),
                title: (!tool.title.is_empty()).then(|| tool.title.clone()),
                description: Some(tool.description.clone()),
                safety_tier: Some(classify_tool_safety_tier(tool)),
                annotations: Some(tool.annotations.clone()),
                schema_jcs_blake3: tool.schema_jcs_blake3.clone(),
                capability_token: None,
                input_schema: None,
                output_schema: None,
            },
            ToolSearchDetailLevel::Full => Self {
                origin: tool.origin.clone(),
                name: tool.name.clone(),
                title: (!tool.title.is_empty()).then(|| tool.title.clone()),
                description: Some(tool.description.clone()),
                safety_tier: Some(classify_tool_safety_tier(tool)),
                annotations: Some(tool.annotations.clone()),
                schema_jcs_blake3: tool.schema_jcs_blake3.clone(),
                capability_token: None,
                input_schema: Some(tool.input_schema.clone()),
                output_schema: tool.output_schema.clone(),
            },
        }
    }
}

/// Per-session, navigation-epoch-bound keyed-BLAKE3 capability token authorizing invocation of a
/// pinned WebMCP tool (`SOTA-06`).
///
/// Binds `(origin, tool_name, safety_tier, schema_jcs_blake3, nav_epoch)` under the session's
/// non-exportable 256-bit `PinnedToolRegistry` MAC key so SPA or frame navigation immediately
/// invalidates stale capability tokens even if the same tool name is re-registered afterward.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebMcpCapabilityToken {
    pub origin: String,
    #[serde(alias = "tool_name")]
    pub tool_name: String,
    #[serde(alias = "safety_tier")]
    pub safety_tier: SalesToolSafetyTier,
    #[serde(alias = "schema_jcs_blake3")]
    pub schema_jcs_blake3: String,
    #[serde(alias = "nav_epoch")]
    pub nav_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "loader_id")]
    pub loader_id: Option<String>,
    #[serde(alias = "mac_blake3_hex")]
    pub mac_blake3_hex: String,
}

pub(super) fn generate_session_mac_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0_u8; 32]);
    if getrandom::getrandom(&mut *key).is_ok() && *key != [0_u8; 32] {
        return key;
    }
    panic!("OS CSPRNG unavailable for PinnedToolRegistry session MAC key (fail-closed)");
}

pub(super) fn safety_tier_domain_tag(tier: SalesToolSafetyTier) -> u8 {
    match tier {
        SalesToolSafetyTier::ReadOnlyDiscovery => 0x01,
        SalesToolSafetyTier::HumanStagedFormOrCartDraft => 0x02,
        SalesToolSafetyTier::ConsequentialMandateGated => 0x03,
    }
}

pub(super) fn hash_len_prefixed_field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
}

pub(super) fn compute_capability_token_mac(
    session_mac_key: &[u8; 32],
    origin: &CanonicalOrigin,
    tool_name: &str,
    safety_tier: SalesToolSafetyTier,
    schema_digest_bytes: &[u8; 32],
    nav_epoch: u64,
    loader_id: Option<&str>,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(session_mac_key);
    hash_len_prefixed_field(&mut h, b"webmcp-gate.capability-token.v1");
    hash_len_prefixed_field(&mut h, origin.as_str().as_bytes());
    hash_len_prefixed_field(&mut h, tool_name.as_bytes());
    h.update(&[safety_tier_domain_tag(safety_tier)]);
    h.update(schema_digest_bytes);
    h.update(&nav_epoch.to_be_bytes());
    match loader_id {
        Some(lid) => {
            h.update(&[0x01]);
            hash_len_prefixed_field(&mut h, lid.as_bytes());
        }
        None => {
            h.update(&[0x00]);
        }
    }
    *h.finalize().as_bytes()
}

pub(super) fn constant_time_eq_32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    let mut i = 0;
    while i < 32 {
        diff |= lhs[i] ^ rhs[i];
        i += 1;
    }
    diff == 0
}

pub(super) fn canonicalize_registry_origin(raw: &str) -> Result<String, WebMcpGateError> {
    CanonicalOrigin::parse(raw).map(|c| c.as_str().to_string())
}

/// Deterministic diff emitted by [`PinnedToolRegistry::diff_and_repin_origin`] (`P1-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolSurfaceDiff {
    pub origin: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
    pub previous_epoch: u64,
    pub new_epoch: u64,
}

/// Session-scoped WebMCP tool registry enforcing JCS+BLAKE3 schema pinning against mid-session
/// rug-pulls (CVE-2025-54136 / TOCTOU), progressive tool disclosure, `nav_epoch`-bound
/// [`WebMcpCapabilityToken`] issuance/verification (`SOTA-06`), and untrusted-output taint
/// tracking (`P1-5`).
#[derive(Clone, PartialEq, Eq)]
pub struct PinnedToolRegistry {
    by_origin_and_name: BTreeMap<(String, String), ProjectedWebMcpTool>,
    nav_epochs_by_origin: BTreeMap<String, u64>,
    frame_pins_by_origin: BTreeMap<String, FrameTreePin>,
    form_attestations_by_origin_and_name: BTreeMap<(String, String), DeclarativeFormAttestation>,
    rugged_tool_tombstones: BTreeSet<(String, String)>,
    tainted_origins: BTreeSet<String>,
    session_mac_key: Zeroizing<[u8; 32]>,
}

impl Default for PinnedToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PinnedToolRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedToolRegistry")
            .field("by_origin_and_name", &self.by_origin_and_name)
            .field("nav_epochs_by_origin", &self.nav_epochs_by_origin)
            .field("frame_pins_by_origin", &self.frame_pins_by_origin)
            .field(
                "form_attestations_by_origin_and_name",
                &self.form_attestations_by_origin_and_name,
            )
            .field("rugged_tool_tombstones", &self.rugged_tool_tombstones)
            .field("tainted_origins", &self.tainted_origins)
            .field("session_mac_key", &"[REDACTED]")
            .finish()
    }
}

impl PinnedToolRegistry {
    /// Creates an empty [`PinnedToolRegistry`] with a fresh 256-bit per-session CSPRNG MAC key.
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_origin_and_name: BTreeMap::new(),
            nav_epochs_by_origin: BTreeMap::new(),
            frame_pins_by_origin: BTreeMap::new(),
            form_attestations_by_origin_and_name: BTreeMap::new(),
            rugged_tool_tombstones: BTreeSet::new(),
            tainted_origins: BTreeSet::new(),
            session_mac_key: generate_session_mac_key(),
        }
    }

    /// Fallible CSPRNG constructor failing closed if OS entropy is unavailable.
    pub fn try_new_csprng() -> Result<Self, WebMcpGateError> {
        let mut key = Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(&mut *key).map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "OS CSPRNG failed minting PinnedToolRegistry session MAC key: {e}"
            ))
        })?;
        if *key == [0_u8; 32] {
            return Err(WebMcpGateError::AttestationError(
                "rejected all-zero PinnedToolRegistry session MAC key".to_string(),
            ));
        }
        Ok(Self {
            by_origin_and_name: BTreeMap::new(),
            nav_epochs_by_origin: BTreeMap::new(),
            frame_pins_by_origin: BTreeMap::new(),
            form_attestations_by_origin_and_name: BTreeMap::new(),
            rugged_tool_tombstones: BTreeSet::new(),
            tainted_origins: BTreeSet::new(),
            session_mac_key: key,
        })
    }

    /// Constructs a [`PinnedToolRegistry`] with an explicit non-zero 256-bit session MAC key.
    pub fn with_session_mac_key(mac_key: [u8; 32]) -> Result<Self, WebMcpGateError> {
        if mac_key == [0_u8; 32] {
            return Err(WebMcpGateError::AttestationError(
                "PinnedToolRegistry session MAC key must not be all-zero".to_string(),
            ));
        }
        Ok(Self {
            by_origin_and_name: BTreeMap::new(),
            nav_epochs_by_origin: BTreeMap::new(),
            frame_pins_by_origin: BTreeMap::new(),
            form_attestations_by_origin_and_name: BTreeMap::new(),
            rugged_tool_tombstones: BTreeSet::new(),
            tainted_origins: BTreeSet::new(),
            session_mac_key: Zeroizing::new(mac_key),
        })
    }

    /// Records a sticky rug-pull tombstone for `(origin, tool_name)`, evicting any active pin so
    /// the tool cannot be silently re-registered until an explicit operator
    /// [`Self::diff_and_repin_origin`] (`allow_approved_repin: true`) clears `origin` (`RT2-19`).
    pub fn record_rug_pull_tombstone(
        &mut self,
        origin: &str,
        tool_name: &str,
    ) -> Result<(), WebMcpGateError> {
        let norm_origin = canonicalize_registry_origin(origin)?;
        let key = (norm_origin, tool_name.to_string());
        if !self.rugged_tool_tombstones.contains(&key)
            && self.rugged_tool_tombstones.len() >= MAX_RUGGED_TOMBSTONES
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "PinnedToolRegistry::rugged_tool_tombstones".to_string(),
                limit: MAX_RUGGED_TOMBSTONES,
            });
        }
        self.rugged_tool_tombstones.insert(key);
        Ok(())
    }

    /// Returns `true` if `(origin, tool_name)` is blocked by a sticky rug-pull tombstone (`RT2-19`).
    #[must_use]
    pub fn is_tool_tombstoned(&self, origin: &str, tool_name: &str) -> bool {
        let Ok(norm_origin) = canonicalize_registry_origin(origin) else {
            return false;
        };
        self.rugged_tool_tombstones
            .contains(&(norm_origin, tool_name.to_string()))
    }

    /// Returns all active sticky rug-pull tombstones `(canonical_origin, tool_name)` (`RT2-19`).
    #[must_use]
    pub fn tombstoned_tools(&self) -> &BTreeSet<(String, String)> {
        &self.rugged_tool_tombstones
    }

    /// Pins the authoritative `Page.getFrameTree` `(root_frame_id, loader_id, document_url)` for
    /// `origin` (`RT2-20`).
    pub fn pin_frame_tree(&mut self, origin: &CanonicalOrigin, pin: FrameTreePin) {
        self.frame_pins_by_origin
            .insert(origin.as_str().to_string(), pin);
    }

    /// Returns the currently pinned [`FrameTreePin`] for `origin`, if any (`RT2-20`).
    #[must_use]
    pub fn frame_tree_pin(&self, origin: &CanonicalOrigin) -> Option<&FrameTreePin> {
        self.frame_pins_by_origin.get(origin.as_str())
    }

    /// Verifies that `live_pin` matches the pinned `Page.getFrameTree` identity for `origin`.
    /// On any `root_frame_id`, `loader_id`, or `document_url` drift, automatically bumps
    /// `nav_epoch` (invalidating all prior capability tokens for `origin`), updates the pin, and
    /// fails closed with [`WebMcpGateError::StaleWorkflowStateRejected`] (`RT2-20`).
    pub fn verify_or_bump_frame_tree(
        &mut self,
        origin: &CanonicalOrigin,
        live_pin: &FrameTreePin,
    ) -> Result<(), WebMcpGateError> {
        let key = origin.as_str().to_string();
        if let Some(pinned) = self.frame_pins_by_origin.get(&key).cloned() {
            if &pinned != live_pin {
                let prev_epoch = self.navigation_epoch(origin);
                let new_epoch = self.bump_navigation_epoch(origin);
                self.frame_pins_by_origin.insert(key, live_pin.clone());
                return Err(WebMcpGateError::StaleWorkflowStateRejected {
                    resource_id: origin.as_str().to_string(),
                    expected_version: new_epoch,
                    actual_version: prev_epoch,
                    reason: format!(
                        "Page.getFrameTree drift detected (loaderId '{}' -> '{}'); nav_epoch bumped",
                        pinned.loader_id, live_pin.loader_id
                    ),
                });
            }
        } else {
            self.frame_pins_by_origin.insert(key, live_pin.clone());
        }
        Ok(())
    }

    /// Pins a browser-attested [`DeclarativeFormAttestation`] for `(origin, tool_name)` (`RT2-21`).
    pub fn pin_declarative_form_attestation(
        &mut self,
        origin: &CanonicalOrigin,
        tool_name: &str,
        attestation: DeclarativeFormAttestation,
    ) -> Result<(), WebMcpGateError> {
        let key = (origin.as_str().to_string(), tool_name.to_string());
        if let Some(existing) = self.form_attestations_by_origin_and_name.get(&key).cloned()
            && existing != attestation
        {
            let _ = self.record_rug_pull_tombstone(origin.as_str(), tool_name);
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: format!("form:{}:{}", existing.method, existing.action_url),
                actual_digest: format!("form:{}:{}", attestation.method, attestation.action_url),
            });
        }
        self.form_attestations_by_origin_and_name
            .insert(key, attestation);
        Ok(())
    }

    /// Returns the pinned [`DeclarativeFormAttestation`] for `(origin, tool_name)`, if any (`RT2-21`).
    #[must_use]
    pub fn declarative_form_attestation(
        &self,
        origin: &CanonicalOrigin,
        tool_name: &str,
    ) -> Option<&DeclarativeFormAttestation> {
        self.form_attestations_by_origin_and_name
            .get(&(origin.as_str().to_string(), tool_name.to_string()))
    }

    /// Records that untrusted browser tool output from `origin` has entered the active session
    /// context (`P1-5`).
    pub fn mark_context_tainted(&mut self, origin: &str) {
        let norm =
            canonicalize_registry_origin(origin).unwrap_or_else(|_| origin.trim().to_string());
        if !norm.is_empty() {
            self.tainted_origins.insert(norm);
        }
    }

    /// Returns `true` if any untrusted browser tool output has tainted this session (`P1-5`).
    #[must_use]
    pub fn is_context_tainted(&self) -> bool {
        !self.tainted_origins.is_empty()
    }

    /// Returns the canonical origins whose untrusted tool outputs have tainted this session (`P1-5`).
    #[must_use]
    pub fn tainted_origins(&self) -> &BTreeSet<String> {
        &self.tainted_origins
    }

    /// Explicitly clears the session taint set (e.g., after operator review / context reset, `P1-5`).
    pub fn clear_taint(&mut self) {
        self.tainted_origins.clear();
    }

    /// Number of currently pinned `(origin, tool_name)` entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_origin_and_name.len()
    }

    /// Returns `true` when no tools are currently pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_origin_and_name.is_empty()
    }

    /// Returns the active monotonic navigation epoch for `origin` (starting at `0`, `SOTA-06`).
    #[must_use]
    pub fn navigation_epoch(&self, origin: &CanonicalOrigin) -> u64 {
        self.nav_epochs_by_origin
            .get(origin.as_str())
            .copied()
            .unwrap_or(0)
    }

    /// Advances the navigation epoch for `origin` on SPA or frame navigation and evicts stale
    /// pre-navigation tool pins for `origin`, immediately invalidating all prior
    /// [`WebMcpCapabilityToken`] handles (`SOTA-06`).
    pub fn bump_navigation_epoch(&mut self, origin: &CanonicalOrigin) -> u64 {
        let key = origin.as_str().to_string();
        let next_epoch = self
            .nav_epochs_by_origin
            .get(&key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.nav_epochs_by_origin.insert(key.clone(), next_epoch);
        self.by_origin_and_name.retain(|(o, _), _| o != &key);
        self.form_attestations_by_origin_and_name
            .retain(|(o, _), _| o != &key);
        next_epoch
    }

    /// Clears all pinned tools, frame pins, tombstones, and advances all tracked origin navigation epochs.
    pub fn clear(&mut self) {
        let origins: BTreeSet<String> = self
            .by_origin_and_name
            .keys()
            .map(|(o, _)| o.clone())
            .chain(self.nav_epochs_by_origin.keys().cloned())
            .collect();
        self.by_origin_and_name.clear();
        self.frame_pins_by_origin.clear();
        self.form_attestations_by_origin_and_name.clear();
        self.rugged_tool_tombstones.clear();
        for origin_key in origins {
            let next = self
                .nav_epochs_by_origin
                .get(&origin_key)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            self.nav_epochs_by_origin.insert(origin_key, next);
        }
    }

    /// Clears pinned tools belonging to a specific `origin` and advances its navigation epoch.
    /// Note (`RT2-19`): Sticky rug-pull tombstones are intentionally preserved across `clear_origin`
    /// and can only be cleared via explicit operator [`Self::diff_and_repin_origin`] (`allow_approved_repin: true`).
    pub fn clear_origin(&mut self, origin: &str) {
        let target =
            canonicalize_registry_origin(origin).unwrap_or_else(|_| origin.trim().to_string());
        self.by_origin_and_name.retain(|(o, _), _| o != &target);
        self.form_attestations_by_origin_and_name
            .retain(|(o, _), _| o != &target);
        let next = self
            .nav_epochs_by_origin
            .get(&target)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.nav_epochs_by_origin.insert(target, next);
    }

    /// Issues an epoch-bound keyed-BLAKE3 [`WebMcpCapabilityToken`] for an already-pinned
    /// `(origin, tool_name)` entry (`SOTA-06`).
    pub fn issue_capability_token(
        &self,
        origin: &CanonicalOrigin,
        tool_name: &str,
    ) -> Result<WebMcpCapabilityToken, WebMcpGateError> {
        if tool_name.trim().is_empty() {
            return Err(WebMcpGateError::InvalidJson(
                "issue_capability_token requires a non-empty tool_name".to_string(),
            ));
        }
        let key = (origin.as_str().to_string(), tool_name.to_string());
        if self.rugged_tool_tombstones.contains(&key) {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: "<tombstoned_until_explicit_repin>".to_string(),
                actual_digest: "<rug_pull_tombstone_active>".to_string(),
            });
        }
        let Some(pinned) = self.by_origin_and_name.get(&key) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: "<pinned_tool_required>".to_string(),
                actual_digest: "<unpinned>".to_string(),
            });
        };
        let digest_hex = CanonicalHex64::parse(&pinned.schema_jcs_blake3)?;
        let safety_tier = classify_tool_safety_tier(pinned);
        let nav_epoch = self.navigation_epoch(origin);
        let loader_id = self
            .frame_pins_by_origin
            .get(origin.as_str())
            .map(|p| p.loader_id.clone())
            .filter(|s| !s.is_empty());
        let mac_bytes = compute_capability_token_mac(
            &self.session_mac_key,
            origin,
            tool_name,
            safety_tier,
            &digest_hex.to_bytes(),
            nav_epoch,
            loader_id.as_deref(),
        );
        Ok(WebMcpCapabilityToken {
            origin: origin.as_str().to_string(),
            tool_name: tool_name.to_string(),
            safety_tier,
            schema_jcs_blake3: digest_hex.as_str().to_string(),
            nav_epoch,
            loader_id,
            mac_blake3_hex: CanonicalHex64::from_bytes(&mac_bytes).into_inner(),
        })
    }

    /// Verifies a [`WebMcpCapabilityToken`] in constant time against this registry's session MAC
    /// key, active `nav_epoch`, pinned 8-field `schema_jcs_blake3`, and classified
    /// [`SalesToolSafetyTier`] (`SOTA-06`).
    pub fn verify_capability_token(
        &self,
        token: &WebMcpCapabilityToken,
        expected_origin: &CanonicalOrigin,
        expected_tool_name: &str,
    ) -> Result<&ProjectedWebMcpTool, WebMcpGateError> {
        if token.origin != expected_origin.as_str() {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: expected_origin.as_str().to_string(),
                reason: "WebMcpCapabilityToken origin mismatched requested canonical origin"
                    .to_string(),
            });
        }
        if token.tool_name != expected_tool_name {
            return Err(WebMcpGateError::AttestationError(format!(
                "WebMcpCapabilityToken tool_name '{}' mismatched requested tool '{}'",
                token.tool_name, expected_tool_name
            )));
        }
        let schema_hex = CanonicalHex64::parse(&token.schema_jcs_blake3).map_err(|_| {
            WebMcpGateError::AttestationError(
                "WebMcpCapabilityToken contains malformed schema_jcs_blake3".to_string(),
            )
        })?;
        let provided_mac = CanonicalHex64::parse(&token.mac_blake3_hex).map_err(|_| {
            WebMcpGateError::AttestationError(
                "WebMcpCapabilityToken contains malformed mac_blake3_hex".to_string(),
            )
        })?;

        let expected_mac = compute_capability_token_mac(
            &self.session_mac_key,
            expected_origin,
            &token.tool_name,
            token.safety_tier,
            &schema_hex.to_bytes(),
            token.nav_epoch,
            token.loader_id.as_deref(),
        );
        if !constant_time_eq_32(&expected_mac, &provided_mac.to_bytes()) {
            return Err(WebMcpGateError::AttestationError(
                "invalid or forged WebMcpCapabilityToken keyed-BLAKE3 MAC".to_string(),
            ));
        }

        let current_epoch = self.navigation_epoch(expected_origin);
        if token.nav_epoch != current_epoch {
            return Err(WebMcpGateError::StaleWorkflowStateRejected {
                resource_id: format!("{}#{}", expected_origin.as_str(), expected_tool_name),
                expected_version: current_epoch,
                actual_version: token.nav_epoch,
                reason: "WebMcpCapabilityToken invalidated by SPA/frame navigation epoch bump"
                    .to_string(),
            });
        }

        if let Some(pin) = self.frame_pins_by_origin.get(expected_origin.as_str())
            && !pin.loader_id.is_empty()
            && token.loader_id.as_deref() != Some(pin.loader_id.as_str())
        {
            return Err(WebMcpGateError::StaleWorkflowStateRejected {
                resource_id: format!("{}#{}", expected_origin.as_str(), expected_tool_name),
                expected_version: current_epoch,
                actual_version: token.nav_epoch,
                reason:
                    "WebMcpCapabilityToken loader_id mismatched active Page.getFrameTree loaderId"
                        .to_string(),
            });
        }

        let key = (
            expected_origin.as_str().to_string(),
            expected_tool_name.to_string(),
        );
        if self.rugged_tool_tombstones.contains(&key) {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: schema_hex.as_str().to_string(),
                actual_digest: "<rug_pull_tombstone_active>".to_string(),
            });
        }
        let Some(pinned) = self.by_origin_and_name.get(&key) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: schema_hex.as_str().to_string(),
                actual_digest: "<unpinned>".to_string(),
            });
        };
        if pinned.schema_jcs_blake3 != schema_hex.as_str() {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: schema_hex.as_str().to_string(),
                actual_digest: pinned.schema_jcs_blake3.clone(),
            });
        }
        let actual_tier = classify_tool_safety_tier(pinned);
        if actual_tier != token.safety_tier {
            return Err(WebMcpGateError::AttestationError(
                "WebMcpCapabilityToken safety_tier mismatched pinned tool classification"
                    .to_string(),
            ));
        }

        Ok(pinned)
    }

    /// Validates origins via [`WebMcpGatePolicy::validate_origin`] (`RT-33`), filters out
    /// `annotations.debugging == true` tools (when disabled by `policy`), computes deterministic
    /// RFC 8785 JCS + BLAKE3 digests over canonicalized origins, enforces
    /// [`MAX_PINNED_TOOLS_PER_ORIGIN`] (`64`) and [`MAX_PINNED_TOOLS_TOTAL`] (`256`) capacity caps
    /// (`RT-35`), pins each tool by `(canonical_origin, name)`, and rejects silent mid-session
    /// mutations of already-pinned tools (including mixed-case or `:443` aliases) with
    /// [`WebMcpGateError::ToolRugPullDetected`].
    pub fn pin_tools(
        &mut self,
        tools: &[ProjectedWebMcpTool],
        policy: &WebMcpGatePolicy,
    ) -> Result<Vec<PinnedToolSummary>, WebMcpGateError> {
        let mut summaries = Vec::with_capacity(tools.len());

        for raw_tool in tools {
            let norm_origin = policy.validate_origin(&raw_tool.origin)?;
            if !policy.should_admit_discovered_tool(raw_tool) {
                continue;
            }

            let mut canonical_tool = raw_tool.clone();
            canonical_tool.origin = norm_origin.clone();
            let digest = canonical_tool.compute_schema_jcs_blake3()?;
            let key = (norm_origin.clone(), canonical_tool.name.clone());

            // RT2-19: Sticky rug-pull tombstones cannot be silently re-registered without
            // explicit operator `diff_and_repin_origin(..., allow_approved_repin: true)`.
            if self.rugged_tool_tombstones.contains(&key) {
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: key.0,
                    tool_name: key.1,
                    expected_digest: "<tombstoned_until_explicit_repin>".to_string(),
                    actual_digest: digest,
                });
            }

            if let Some(existing) = self.by_origin_and_name.get(&key) {
                if existing.schema_jcs_blake3 != digest {
                    let expected_digest = existing.schema_jcs_blake3.clone();
                    let _ = self.record_rug_pull_tombstone(&key.0, &key.1);
                    return Err(WebMcpGateError::ToolRugPullDetected {
                        origin: key.0,
                        tool_name: key.1,
                        expected_digest,
                        actual_digest: digest,
                    });
                }
            } else {
                let per_origin_cap = policy.effective_max_tools_per_origin();
                let per_origin_count = self
                    .by_origin_and_name
                    .keys()
                    .filter(|(o, _)| o == &norm_origin)
                    .count();
                if per_origin_count >= per_origin_cap {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: format!("PinnedToolRegistry(origin={norm_origin})"),
                        limit: per_origin_cap,
                    });
                }
                if self.by_origin_and_name.len() >= MAX_PINNED_TOOLS_TOTAL {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: "PinnedToolRegistry(total)".to_string(),
                        limit: MAX_PINNED_TOOLS_TOTAL,
                    });
                }
            }

            canonical_tool.schema_jcs_blake3 = digest;

            let mut summary = PinnedToolSummary::from_pinned_tool(
                &canonical_tool,
                ToolSearchDetailLevel::Summary,
            );
            let tool_name = canonical_tool.name.clone();
            self.by_origin_and_name.insert(key, canonical_tool);
            let canon_origin = CanonicalOrigin::parse(&norm_origin)?;
            let cap_token = self.issue_capability_token(&canon_origin, &tool_name)?;
            summary.capability_token = Some(cap_token);
            summaries.push(summary);
        }

        Ok(summaries)
    }

    /// Computes a deterministic [`ToolSurfaceDiff`] for `origin` against `new_tools` and either
    /// fails closed on unauthorized mutations/removals (`allow_approved_repin == false`) or
    /// atomically replaces `origin`'s pinned tools and bumps `nav_epoch` (`allow_approved_repin ==
    /// true`, invalidating all pre-repin [`WebMcpCapabilityToken`]s per `SOTA-06`, `P1-3`).
    pub fn diff_and_repin_origin(
        &mut self,
        origin: &str,
        new_tools: &[ProjectedWebMcpTool],
        policy: &WebMcpGatePolicy,
        allow_approved_repin: bool,
    ) -> Result<ToolSurfaceDiff, WebMcpGateError> {
        let norm_origin = policy.validate_origin(origin)?;
        let canon_origin = CanonicalOrigin::parse(&norm_origin)?;
        let previous_epoch = self.navigation_epoch(&canon_origin);

        let existing_for_origin: BTreeMap<String, String> = self
            .by_origin_and_name
            .iter()
            .filter(|((o, _), _)| o == &norm_origin)
            .map(|((_, name), tool)| (name.clone(), tool.schema_jcs_blake3.clone()))
            .collect();

        let mut next_for_origin: BTreeMap<String, ProjectedWebMcpTool> = BTreeMap::new();
        for raw_tool in new_tools {
            let tool_origin = policy.validate_origin(&raw_tool.origin)?;
            if tool_origin != norm_origin {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: raw_tool.origin.clone(),
                    reason: format!(
                        "tool '{}' origin '{}' does not match target repin origin '{norm_origin}'",
                        raw_tool.name, tool_origin
                    ),
                });
            }
            if !policy.should_admit_discovered_tool(raw_tool) {
                continue;
            }
            let mut canonical_tool = raw_tool.clone();
            canonical_tool.origin = norm_origin.clone();
            crate::sanitizer::validate_projected_tool(&canonical_tool, policy)?;
            let digest = canonical_tool.compute_schema_jcs_blake3()?;
            if let Some(prev) = next_for_origin.get(&canonical_tool.name)
                && prev.schema_jcs_blake3 != digest
            {
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: norm_origin,
                    tool_name: canonical_tool.name,
                    expected_digest: prev.schema_jcs_blake3.clone(),
                    actual_digest: digest,
                });
            }
            canonical_tool.schema_jcs_blake3 = digest;
            next_for_origin.insert(canonical_tool.name.clone(), canonical_tool);
        }

        let per_origin_cap = policy.effective_max_tools_per_origin();
        if next_for_origin.len() > per_origin_cap {
            return Err(WebMcpGateError::CapacityExceeded {
                container: format!("PinnedToolRegistry(origin={norm_origin})"),
                limit: per_origin_cap,
            });
        }
        let other_origins_count = self
            .by_origin_and_name
            .len()
            .saturating_sub(existing_for_origin.len());
        if other_origins_count.saturating_add(next_for_origin.len()) > MAX_PINNED_TOOLS_TOTAL {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "PinnedToolRegistry(total)".to_string(),
                limit: MAX_PINNED_TOOLS_TOTAL,
            });
        }

        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        for (name, tool) in &next_for_origin {
            match existing_for_origin.get(name) {
                None => added.push(name.clone()),
                Some(old_digest) if old_digest != &tool.schema_jcs_blake3 => {
                    modified.push(name.clone());
                }
                Some(_) => {}
            }
        }
        for name in existing_for_origin.keys() {
            if !next_for_origin.contains_key(name) {
                removed.push(name.clone());
            }
        }

        if !allow_approved_repin {
            if let Some(mod_name) = modified.first() {
                let expected_digest = existing_for_origin
                    .get(mod_name)
                    .cloned()
                    .unwrap_or_default();
                let actual_digest = next_for_origin
                    .get(mod_name)
                    .map(|t| t.schema_jcs_blake3.clone())
                    .unwrap_or_default();
                let _ = self.record_rug_pull_tombstone(&norm_origin, mod_name);
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: norm_origin,
                    tool_name: mod_name.clone(),
                    expected_digest,
                    actual_digest,
                });
            }
            if let Some(rem_name) = removed.first() {
                let expected_digest = existing_for_origin
                    .get(rem_name)
                    .cloned()
                    .unwrap_or_default();
                let _ = self.record_rug_pull_tombstone(&norm_origin, rem_name);
                return Err(WebMcpGateError::ToolRugPullDetected {
                    origin: norm_origin,
                    tool_name: rem_name.clone(),
                    expected_digest,
                    actual_digest: "<removed_without_approved_repin>".to_string(),
                });
            }
            for name in next_for_origin.keys() {
                if self
                    .rugged_tool_tombstones
                    .contains(&(norm_origin.clone(), name.clone()))
                {
                    return Err(WebMcpGateError::ToolRugPullDetected {
                        origin: norm_origin,
                        tool_name: name.clone(),
                        expected_digest: "<tombstoned_until_explicit_repin>".to_string(),
                        actual_digest: next_for_origin
                            .get(name)
                            .map(|t| t.schema_jcs_blake3.clone())
                            .unwrap_or_default(),
                    });
                }
            }
            for (name, tool) in next_for_origin {
                self.by_origin_and_name
                    .entry((norm_origin.clone(), name))
                    .or_insert(tool);
            }
            return Ok(ToolSurfaceDiff {
                origin: norm_origin,
                added,
                removed,
                modified,
                previous_epoch,
                new_epoch: previous_epoch,
            });
        }

        // Explicit operator-approved repin clears sticky rug-pull tombstones for `norm_origin`.
        self.rugged_tool_tombstones
            .retain(|(o, _)| o != &norm_origin);
        let new_epoch = self.bump_navigation_epoch(&canon_origin);
        for (name, tool) in next_for_origin {
            self.by_origin_and_name
                .insert((norm_origin.clone(), name), tool);
        }

        Ok(ToolSurfaceDiff {
            origin: norm_origin,
            added,
            removed,
            modified,
            previous_epoch,
            new_epoch,
        })
    }

    /// Searches pinned tools by case-insensitive whitespace-tokenized keywords across `name`,
    /// `title`, `description`, and `origin`, projecting results at the requested
    /// [`ToolSearchDetailLevel`].
    #[must_use]
    pub fn search_tools(
        &self,
        query: Option<&str>,
        detail: ToolSearchDetailLevel,
    ) -> Vec<PinnedToolSummary> {
        let terms: Vec<String> = query
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .filter(|t| !t.is_empty())
            .collect();

        self.by_origin_and_name
            .values()
            .filter(|tool| {
                !self
                    .rugged_tool_tombstones
                    .contains(&(tool.origin.clone(), tool.name.clone()))
            })
            .filter(|tool| {
                if terms.is_empty() {
                    return true;
                }
                let name_l = tool.name.to_ascii_lowercase();
                let title_l = tool.title.to_ascii_lowercase();
                let desc_l = tool.description.to_ascii_lowercase();
                let origin_l = tool.origin.to_ascii_lowercase();
                terms.iter().all(|term| {
                    name_l.contains(term)
                        || title_l.contains(term)
                        || desc_l.contains(term)
                        || origin_l.contains(term)
                })
            })
            .map(|tool| {
                let mut summary = PinnedToolSummary::from_pinned_tool(tool, detail);
                if matches!(
                    detail,
                    ToolSearchDetailLevel::Summary | ToolSearchDetailLevel::Full
                ) && let Ok(canon_origin) = CanonicalOrigin::parse(&tool.origin)
                    && let Ok(cap_token) = self.issue_capability_token(&canon_origin, &tool.name)
                {
                    summary.capability_token = Some(cap_token);
                }
                summary
            })
            .collect()
    }

    /// Retrieves the full pinned [`ProjectedWebMcpTool`] for `(origin, tool_name)` on demand,
    /// canonicalizing `origin` strictly via [`CanonicalOrigin::parse`] (`RT-33`).
    #[must_use]
    pub fn inspect_tool(&self, origin: &str, tool_name: &str) -> Option<&ProjectedWebMcpTool> {
        let norm_origin = canonicalize_registry_origin(origin).ok()?;
        let key = (norm_origin, tool_name.to_string());
        if self.rugged_tool_tombstones.contains(&key) {
            return None;
        }
        self.by_origin_and_name.get(&key)
    }

    /// Verifies that `(live_tool.origin, live_tool.name)` is pinned in this registry, matches the
    /// caller-supplied `expected_schema_jcs_blake3`, AND that the live webpage's current tool
    /// projection produces the exact same RFC 8785 JCS + BLAKE3 digest.
    ///
    /// Any 1-bit drift in description, input/output schema, annotations, or source kind fails
    /// closed with [`WebMcpGateError::ToolRugPullDetected`].
    pub fn verify_pinned_digest(
        &self,
        live_tool: &ProjectedWebMcpTool,
        expected_schema_jcs_blake3: &str,
    ) -> Result<&ProjectedWebMcpTool, WebMcpGateError> {
        let norm_origin = canonicalize_registry_origin(&live_tool.origin)?;
        let Ok(expected_hex) = CanonicalHex64::parse(expected_schema_jcs_blake3) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: norm_origin,
                tool_name: live_tool.name.clone(),
                expected_digest: expected_schema_jcs_blake3.to_string(),
                actual_digest: "<invalid_expected_digest>".to_string(),
            });
        };

        let key = (norm_origin, live_tool.name.clone());
        if self.rugged_tool_tombstones.contains(&key) {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: expected_hex.as_str().to_string(),
                actual_digest: "<rug_pull_tombstone_active>".to_string(),
            });
        }
        let Some(pinned) = self.by_origin_and_name.get(&key) else {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: expected_hex.as_str().to_string(),
                actual_digest: "<unpinned>".to_string(),
            });
        };

        if pinned.schema_jcs_blake3 != expected_hex.as_str() {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: expected_hex.as_str().to_string(),
                actual_digest: pinned.schema_jcs_blake3.clone(),
            });
        }

        let mut canonical_live = live_tool.clone();
        canonical_live.origin = key.0.clone();
        let live_digest = canonical_live.compute_schema_jcs_blake3()?;
        if live_digest != pinned.schema_jcs_blake3 {
            return Err(WebMcpGateError::ToolRugPullDetected {
                origin: key.0,
                tool_name: key.1,
                expected_digest: pinned.schema_jcs_blake3.clone(),
                actual_digest: live_digest,
            });
        }

        Ok(pinned)
    }
}
