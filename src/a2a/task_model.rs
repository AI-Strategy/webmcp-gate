use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::sales::reject_confused_deputy_metadata;
use crate::types::{CanonicalHex64, CompanyId, PrincipalId};
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};
use crate::verified_kernel::capabilities::AdmittedA2aCompletion;

use super::*;

/// Deterministic 8-state Google A2A v1.0 task lifecycle state.
///
/// Serializes canonical kebab-case (`"input-required"`) while also accepting v1.0 ProtoJSON
/// SCREAMING_SNAKE_CASE variants (`"TASK_STATE_INPUT_REQUIRED"`) on deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Submitted,
    Working,
    InputRequired,
    AuthRequired,
    Completed,
    Failed,
    Rejected,
    Canceled,
}

impl TaskState {
    /// Canonical kebab-case wire representation.
    #[must_use]
    pub const fn as_kebab_str(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Working => "working",
            Self::InputRequired => "input-required",
            Self::AuthRequired => "auth-required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Canceled => "canceled",
        }
    }

    /// Returns `true` for strictly absorbing/irreversible terminal states
    /// (`completed`, `failed`, `rejected`, `canceled`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Rejected | Self::Canceled
        )
    }

    /// Returns `true` when execution is deterministically paused awaiting external HITL or auth input.
    #[must_use]
    pub const fn is_paused(self) -> bool {
        matches!(self, Self::InputRequired | Self::AuthRequired)
    }

    /// Returns `true` iff `self -> next` is a legal transition in the deterministic 8-state machine:
    /// - `submitted -> working`
    /// - `working -> input-required | auth-required`
    /// - `input-required | auth-required -> working`
    /// - `submitted | working | input-required | auth-required -> completed | failed | rejected | canceled`
    /// - Terminal states (`completed | failed | rejected | canceled`) never transition to any state.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        if self.is_terminal() {
            return false;
        }
        matches!(
            (self, next),
            (Self::Submitted, Self::Working)
                | (Self::Working, Self::InputRequired | Self::AuthRequired)
                | (Self::InputRequired | Self::AuthRequired, Self::Working)
                | (
                    Self::Submitted | Self::Working | Self::InputRequired | Self::AuthRequired,
                    Self::Completed | Self::Failed | Self::Rejected | Self::Canceled
                )
        )
    }
}

impl Serialize for TaskState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_kebab_str())
    }
}

impl<'de> Deserialize<'de> for TaskState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        match raw.trim() {
            "submitted" | "TASK_STATE_SUBMITTED" => Ok(Self::Submitted),
            "working" | "TASK_STATE_WORKING" => Ok(Self::Working),
            "input-required" | "input_required" | "TASK_STATE_INPUT_REQUIRED" => {
                Ok(Self::InputRequired)
            }
            "auth-required" | "auth_required" | "TASK_STATE_AUTH_REQUIRED" => {
                Ok(Self::AuthRequired)
            }
            "completed" | "TASK_STATE_COMPLETED" => Ok(Self::Completed),
            "failed" | "TASK_STATE_FAILED" => Ok(Self::Failed),
            "rejected" | "TASK_STATE_REJECTED" => Ok(Self::Rejected),
            "canceled" | "cancelled" | "TASK_STATE_CANCELED" | "TASK_STATE_CANCELLED" => {
                Ok(Self::Canceled)
            }
            other => Err(D::Error::custom(format!("unknown A2A TaskState '{other}'"))),
        }
    }
}

/// Typed content part inside an [`A2aMessage`] or [`A2aArtifact`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum A2aPart {
    Text {
        text: String,
    },
    Data {
        data: Value,
        #[serde(default, rename = "mimeType", skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
    },
    File {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, rename = "mimeType", skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
        #[serde(default, rename = "bytesB64", skip_serializing_if = "Option::is_none")]
        bytes_b64: Option<String>,
    },
}

impl A2aPart {
    /// Validates external HTTPS file URIs on [`A2aPart::File`] (`RT-38`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if let Self::File {
            uri: Some(u),
            name,
            mime_type,
            ..
        } = self
        {
            validate_external_https_url(u)?;
            if let Some(n) = name
                && (has_invisible_bidi_or_control(n) || n.chars().any(is_any_control_char))
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "A2aPart::File 'name' contains forbidden control characters".to_string(),
                ));
            }
            if let Some(m) = mime_type
                && (has_invisible_bidi_or_control(m) || m.chars().any(is_any_control_char))
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "A2aPart::File 'mimeType' contains forbidden control characters".to_string(),
                ));
            }
        }
        Ok(())
    }
}

fn ensure_only_allowed_part_keys<E: serde::de::Error>(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
    ctx_label: &str,
) -> Result<(), E> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(E::custom(format!(
                "{ctx_label} contains unknown or polyglot field '{k}' (RT-38)"
            )));
        }
    }
    if let Some(meta) = obj.get("metadata")
        && !meta.is_null()
    {
        reject_confused_deputy_metadata(meta).map_err(E::custom)?;
    }
    Ok(())
}

fn parse_a2a_file_part_fields<E: serde::de::Error>(
    source: &serde_json::Map<String, Value>,
) -> Result<A2aPart, E> {
    let name = match source.get("name") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| E::custom("A2aPart(file) 'name' must be a string"))?
                .to_string(),
        ),
    };
    let mime_val = source.get("mimeType").or_else(|| source.get("mime_type"));
    let mime_type = match mime_val {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| E::custom("A2aPart(file) 'mimeType' must be a string"))?
                .to_string(),
        ),
    };
    let uri = match source.get("uri") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| E::custom("A2aPart(file) 'uri' must be a string"))?;
            validate_external_https_url(s).map_err(E::custom)?;
            Some(s.to_string())
        }
    };
    let b64_val = source
        .get("bytesB64")
        .or_else(|| source.get("bytes_b64"))
        .or_else(|| source.get("bytes"));
    let bytes_b64 = match b64_val {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| E::custom("A2aPart(file) 'bytesB64' must be a string"))?
                .to_string(),
        ),
    };
    let part = A2aPart::File {
        name,
        mime_type,
        uri,
        bytes_b64,
    };
    part.validate().map_err(E::custom)?;
    Ok(part)
}

impl<'de> Deserialize<'de> for A2aPart {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = Value::deserialize(deserializer)?;
        let Some(obj) = val.as_object() else {
            return Err(D::Error::custom("A2aPart must be a JSON object"));
        };

        let kind = match (obj.get("kind"), obj.get("type")) {
            (Some(k), None) => Some(
                k.as_str()
                    .ok_or_else(|| D::Error::custom("A2aPart 'kind' must be a string"))?,
            ),
            (None, Some(t)) => Some(
                t.as_str()
                    .ok_or_else(|| D::Error::custom("A2aPart 'type' must be a string"))?,
            ),
            (Some(k), Some(t)) => {
                let ks = k
                    .as_str()
                    .ok_or_else(|| D::Error::custom("A2aPart 'kind' must be a string"))?;
                let ts = t
                    .as_str()
                    .ok_or_else(|| D::Error::custom("A2aPart 'type' must be a string"))?;
                if ks != ts {
                    return Err(D::Error::custom(
                        "A2aPart conflicting 'kind' and 'type' discriminators",
                    ));
                }
                Some(ks)
            }
            (None, None) => None,
        };

        match kind {
            Some("text") => {
                ensure_only_allowed_part_keys(
                    obj,
                    &["kind", "type", "text", "metadata"],
                    "A2aPart(text)",
                )?;
                let text = obj
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or_else(|| D::Error::custom("A2aPart(text) missing string field 'text'"))?;
                Ok(Self::Text {
                    text: text.to_string(),
                })
            }
            Some("data") => {
                ensure_only_allowed_part_keys(
                    obj,
                    &["kind", "type", "data", "mimeType", "mime_type", "metadata"],
                    "A2aPart(data)",
                )?;
                let data = obj
                    .get("data")
                    .cloned()
                    .ok_or_else(|| D::Error::custom("A2aPart(data) missing field 'data'"))?;
                let mime_type = match obj.get("mimeType").or_else(|| obj.get("mime_type")) {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(
                        v.as_str()
                            .ok_or_else(|| {
                                D::Error::custom("A2aPart(data) 'mimeType' must be a string")
                            })?
                            .to_string(),
                    ),
                };
                Ok(Self::Data { data, mime_type })
            }
            Some("file") => {
                if let Some(nested_val) = obj.get("file") {
                    ensure_only_allowed_part_keys(
                        obj,
                        &["kind", "type", "file", "metadata"],
                        "A2aPart(file)",
                    )?;
                    let file_obj = nested_val.as_object().ok_or_else(|| {
                        D::Error::custom("A2aPart(file) nested 'file' must be a JSON object")
                    })?;
                    ensure_only_allowed_part_keys(
                        file_obj,
                        &[
                            "name",
                            "mimeType",
                            "mime_type",
                            "uri",
                            "bytesB64",
                            "bytes_b64",
                            "bytes",
                        ],
                        "A2aPart(file.file)",
                    )?;
                    parse_a2a_file_part_fields(file_obj)
                } else {
                    ensure_only_allowed_part_keys(
                        obj,
                        &[
                            "kind",
                            "type",
                            "name",
                            "mimeType",
                            "mime_type",
                            "uri",
                            "bytesB64",
                            "bytes_b64",
                            "bytes",
                            "metadata",
                        ],
                        "A2aPart(file)",
                    )?;
                    parse_a2a_file_part_fields(obj)
                }
            }
            Some(other) => Err(D::Error::custom(format!("unknown A2aPart kind '{other}'"))),
            None => {
                // Google A2A v1.0 ProtoJSON oneof (`{"text": "..."}` | `{"data": {...}}` | `{"file": {...}}`)
                let arm_count = usize::from(obj.contains_key("text"))
                    + usize::from(obj.contains_key("data"))
                    + usize::from(obj.contains_key("file"));
                if arm_count > 1 {
                    return Err(D::Error::custom(
                        "A2aPart ProtoJSON oneof cannot specify multiple arms ('text'/'data'/'file') simultaneously (RT-38)",
                    ));
                }
                if obj.contains_key("text") {
                    ensure_only_allowed_part_keys(
                        obj,
                        &["text", "metadata"],
                        "A2aPart(oneof text)",
                    )?;
                    let text = obj.get("text").and_then(Value::as_str).ok_or_else(|| {
                        D::Error::custom("A2aPart(oneof text) 'text' must be a string")
                    })?;
                    return Ok(Self::Text {
                        text: text.to_string(),
                    });
                }
                if let Some(data) = obj.get("data") {
                    ensure_only_allowed_part_keys(
                        obj,
                        &["data", "mimeType", "mime_type", "metadata"],
                        "A2aPart(oneof data)",
                    )?;
                    let mime_type = match obj.get("mimeType").or_else(|| obj.get("mime_type")) {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(
                            v.as_str()
                                .ok_or_else(|| {
                                    D::Error::custom(
                                        "A2aPart(oneof data) 'mimeType' must be a string",
                                    )
                                })?
                                .to_string(),
                        ),
                    };
                    return Ok(Self::Data {
                        data: data.clone(),
                        mime_type,
                    });
                }
                if let Some(file_val) = obj.get("file") {
                    ensure_only_allowed_part_keys(
                        obj,
                        &["file", "metadata"],
                        "A2aPart(oneof file)",
                    )?;
                    let file_obj = file_val.as_object().ok_or_else(|| {
                        D::Error::custom("A2aPart(oneof file) 'file' must be a JSON object")
                    })?;
                    ensure_only_allowed_part_keys(
                        file_obj,
                        &[
                            "name",
                            "mimeType",
                            "mime_type",
                            "uri",
                            "bytesB64",
                            "bytes_b64",
                            "bytes",
                        ],
                        "A2aPart(oneof file.file)",
                    )?;
                    return parse_a2a_file_part_fields(file_obj);
                }
                Err(D::Error::custom(
                    "A2aPart object must specify 'kind' ('text' | 'data' | 'file') or ProtoJSON oneof field",
                ))
            }
        }
    }
}

fn normalize_a2a_message_role(raw: &str) -> Result<&'static str, WebMcpGateError> {
    if raw.is_empty()
        || raw != raw.trim()
        || has_invisible_bidi_or_control(raw)
        || raw.chars().any(is_any_control_char)
    {
        return Err(WebMcpGateError::A2aProtocolError(
            "A2aMessage 'role' must be trimmed printable 'user' or 'agent' without control characters (RT-38)"
                .to_string(),
        ));
    }
    match raw {
        "user" | "ROLE_USER" => Ok("user"),
        "agent" | "ROLE_AGENT" => Ok("agent"),
        other => Err(WebMcpGateError::A2aProtocolError(format!(
            "invalid A2aMessage role '{other}': expected strict 'user' or 'agent' (RT-38)"
        ))),
    }
}

/// Conversational or structured M2M message exchanged inside an [`A2aTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aMessage {
    #[serde(default)]
    pub message_id: String,
    pub role: String,
    pub parts: Vec<A2aPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl A2aMessage {
    /// Validates strict `user` / `agent` role membership, non-empty parts, external HTTPS file URIs,
    /// ID control-character hygiene, and confused-deputy metadata guards (`RT-38`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let _ = normalize_a2a_message_role(&self.role)?;
        if self.parts.is_empty() {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aMessage requires at least one part in 'parts'".to_string(),
            ));
        }
        if self.message_id.len() > 256
            || has_invisible_bidi_or_control(&self.message_id)
            || self.message_id.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aMessage 'messageId' exceeds 256 bytes or contains control characters"
                    .to_string(),
            ));
        }
        if let Some(ref tid) = self.task_id
            && (tid.len() > 256
                || has_invisible_bidi_or_control(tid)
                || tid.chars().any(is_any_control_char))
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aMessage 'taskId' exceeds 256 bytes or contains control characters".to_string(),
            ));
        }
        if let Some(ref cid) = self.context_id
            && (cid.len() > 256
                || has_invisible_bidi_or_control(cid)
                || cid.chars().any(is_any_control_char))
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aMessage 'contextId' exceeds 256 bytes or contains control characters"
                    .to_string(),
            ));
        }
        for part in &self.parts {
            part.validate()?;
        }
        if let Some(ref meta) = self.metadata {
            reject_confused_deputy_metadata(meta)?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for A2aMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawA2aMessage {
            #[serde(default, alias = "message_id")]
            message_id: String,
            role: String,
            parts: Vec<A2aPart>,
            #[serde(default, alias = "task_id")]
            task_id: Option<String>,
            #[serde(default, alias = "context_id")]
            context_id: Option<String>,
            #[serde(default)]
            metadata: Option<Value>,
        }

        let raw = RawA2aMessage::deserialize(deserializer)?;
        let canonical_role = normalize_a2a_message_role(&raw.role)
            .map_err(D::Error::custom)?
            .to_string();
        let msg = Self {
            message_id: raw.message_id,
            role: canonical_role,
            parts: raw.parts,
            task_id: raw.task_id,
            context_id: raw.context_id,
            metadata: raw.metadata,
        };
        msg.validate().map_err(D::Error::custom)?;
        Ok(msg)
    }
}

/// Structured artifact emitted by an [`A2aTask`] (quotes, HITL challenges, auth challenges, receipts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct A2aArtifact {
    #[serde(alias = "artifact_id")]
    pub artifact_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub parts: Vec<A2aPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
}

impl A2aArtifact {
    /// Validates non-empty `artifact_id`, part file URLs, extension URIs, and metadata (`RT-38`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.artifact_id.trim().is_empty()
            || self.artifact_id.len() > 256
            || has_invisible_bidi_or_control(&self.artifact_id)
            || self.artifact_id.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aArtifact 'artifactId' must be 1..=256 non-control characters".to_string(),
            ));
        }
        for part in &self.parts {
            part.validate()?;
        }
        if let Some(ref meta) = self.metadata {
            reject_confused_deputy_metadata(meta)?;
        }
        for ext in &self.extensions {
            validate_external_https_url(ext)?;
        }
        Ok(())
    }
}

/// Constructs a canonical `ap2.hitl_challenge` [`A2aArtifact`] pinning `checkout_hash_sha256`,
/// `state_version`, `merchant_origin`, and `tool_name` when pausing a task in [`TaskState::InputRequired`].
#[must_use]
pub fn build_hitl_challenge_artifact(
    artifact_id: &str,
    checkout_hash_sha256: &str,
    state_version: u64,
    merchant_origin: &str,
    tool_name: &str,
    reason: &str,
) -> A2aArtifact {
    A2aArtifact {
        artifact_id: artifact_id.to_string(),
        name: Some("ap2.hitl_challenge".to_string()),
        description: Some(reason.to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "challengeType": "ap2.hitl_approval_required",
                "ucpRegistryId": UCP_REGISTRY_ID_AP2,
                "checkoutHashSha256": checkout_hash_sha256,
                "stateVersion": state_version,
                "merchantOrigin": merchant_origin,
                "toolName": tool_name,
                "reason": reason,
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: Some(json!({
            "checkoutHashSha256": checkout_hash_sha256,
            "stateVersion": state_version,
        })),
        extensions: vec![EXT_UCP_AP2_MANDATE.to_string(), EXT_AP2_A2A_V1.to_string()],
    }
}

/// Constructs a canonical `a2a.auth_challenge` [`A2aArtifact`] for [`TaskState::AuthRequired`]
/// (`x402` `402 Payment Required` or Bearer JWT authentication challenge).
#[must_use]
pub fn build_auth_challenge_artifact(
    artifact_id: &str,
    scheme: &str,
    challenge_payload: Value,
    reason: &str,
) -> A2aArtifact {
    let extensions = if scheme.eq_ignore_ascii_case("x402") {
        vec![EXT_X402_V2.to_string()]
    } else {
        Vec::new()
    };
    A2aArtifact {
        artifact_id: artifact_id.to_string(),
        name: Some("a2a.auth_challenge".to_string()),
        description: Some(reason.to_string()),
        parts: vec![A2aPart::Data {
            data: json!({
                "challengeType": "a2a.auth_required",
                "scheme": scheme,
                "reason": reason,
                "challenge": challenge_payload,
            }),
            mime_type: Some("application/json".to_string()),
        }],
        metadata: None,
        extensions,
    }
}

/// Current lifecycle status snapshot of an [`A2aTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskStatus {
    pub state: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<A2aMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
}

/// Audit record of a validated state transition on an [`A2aTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskStateTransition {
    pub from: TaskState,
    pub to: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Cryptographically pinned mid-chain workflow step failure taint ("Pizza Coupon Guard", `RT-21`).
///
/// Any non-empty failure taint recorded on an [`A2aTask`] or `context_id` permanently forbids
/// autonomous Human-Not-Present (`HNP`) checkout settlement until a human countersigns a
/// [`HitlApprovalTicket`] explicitly acknowledging every `failure_hash_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MidChainFailureTaint {
    #[serde(alias = "failed_step")]
    pub failed_step: String,
    #[serde(alias = "failure_hash_sha256")]
    pub failure_hash_sha256: String,
}

impl MidChainFailureTaint {
    /// Constructs a validated [`MidChainFailureTaint`] with an explicit 64-hex SHA-256 failure digest.
    pub fn new(
        failed_step: impl Into<String>,
        failure_hash_sha256: impl Into<String>,
    ) -> Result<Self, WebMcpGateError> {
        let taint = Self {
            failed_step: failed_step.into(),
            failure_hash_sha256: failure_hash_sha256.into(),
        };
        taint.validate()?;
        Ok(taint)
    }

    /// Computes a canonical RFC 8785 JCS SHA-256 failure digest over `(failed_step, failure_detail)`
    /// and seals a validated [`MidChainFailureTaint`] (`RT-21`).
    pub fn seal(
        failed_step: impl Into<String>,
        failure_detail: &Value,
    ) -> Result<Self, WebMcpGateError> {
        let step_str = failed_step.into();
        let trimmed = step_str.trim();
        if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(WebMcpGateError::A2aProtocolError(
                "MidChainFailureTaint 'failed_step' must be 1..=256 non-control characters"
                    .to_string(),
            ));
        }
        let digest = jcs_sha256_hex(&json!({
            "failedStep": trimmed,
            "detail": failure_detail,
        }))?;
        Ok(Self {
            failed_step: trimmed.to_string(),
            failure_hash_sha256: digest,
        })
    }

    /// Validates `failed_step` syntax and canonical 64-lowercase-hex `failure_hash_sha256`.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let trimmed = self.failed_step.trim();
        if trimmed.is_empty()
            || trimmed != self.failed_step
            || trimmed.len() > 256
            || trimmed.chars().any(char::is_control)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "MidChainFailureTaint 'failed_step' must be 1..=256 trimmed non-control characters"
                    .to_string(),
            ));
        }
        let _ = CanonicalHex64::parse(&self.failure_hash_sha256).map_err(|e| {
            WebMcpGateError::A2aProtocolError(format!(
                "MidChainFailureTaint invalid failure_hash_sha256: {e}"
            ))
        })?;
        Ok(())
    }
}

/// Google A2A v1.0 stateful task object managed by [`A2aTaskStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aTask {
    pub id: String,
    pub context_id: String,
    pub status: TaskStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<A2aArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<A2aMessage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_transitions: Vec<TaskStateTransition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    /// Tenant company bound at task creation / initial authentication (`RT-16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_company_id: Option<CompanyId>,
    /// Caller principal bound at task creation / initial authentication (`RT-16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_caller_id: Option<PrincipalId>,
    /// Monotonic `UCP-E-000006` session security lock (`RT-17`).
    #[serde(default)]
    pub security_locked: bool,
    /// Tracks whether AP2/UCP mandate mode has been activated on this task (`RT-17`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ap2_mandate_active: bool,
    /// Unacknowledged mid-chain workflow failure taints ("Pizza Coupon Guard", `RT-21`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mid_chain_failure_taints: Vec<MidChainFailureTaint>,
}

impl<'de> Deserialize<'de> for A2aTask {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawA2aTask {
            id: String,
            #[serde(alias = "context_id")]
            context_id: String,
            status: TaskStatus,
            #[serde(default)]
            artifacts: Vec<A2aArtifact>,
            #[serde(default)]
            history: Vec<A2aMessage>,
            #[serde(default, alias = "state_transitions")]
            state_transitions: Vec<TaskStateTransition>,
            #[serde(default)]
            metadata: Option<Value>,
            #[serde(default, alias = "owner_company_id")]
            owner_company_id: Option<CompanyId>,
            #[serde(default, alias = "owner_caller_id")]
            owner_caller_id: Option<PrincipalId>,
            #[serde(default, alias = "security_locked")]
            security_locked: bool,
            #[serde(default, alias = "ap2_mandate_active")]
            ap2_mandate_active: bool,
            #[serde(default, alias = "mid_chain_failure_taints")]
            mid_chain_failure_taints: Vec<MidChainFailureTaint>,
        }

        let raw = RawA2aTask::deserialize(deserializer)?;
        let has_ap2_artifact = raw.artifacts.iter().any(|art| {
            art.extensions
                .iter()
                .any(|u| is_ap2_mandate_extension_uri(u))
        });
        let task = Self {
            id: raw.id,
            context_id: raw.context_id,
            status: raw.status,
            artifacts: raw.artifacts,
            history: raw.history,
            state_transitions: raw.state_transitions,
            metadata: raw.metadata,
            owner_company_id: raw.owner_company_id,
            owner_caller_id: raw.owner_caller_id,
            security_locked: raw.security_locked,
            ap2_mandate_active: raw.ap2_mandate_active || has_ap2_artifact,
            mid_chain_failure_taints: raw.mid_chain_failure_taints,
        };
        task.validate_snapshot_invariants()
            .map_err(D::Error::custom)?;
        Ok(task)
    }
}

impl A2aTask {
    /// Creates a new task initialized in [`TaskState::Submitted`].
    #[must_use]
    pub fn new_submitted(id: impl Into<String>, context_id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            context_id: context_id.into(),
            status: TaskStatus {
                state: TaskState::Submitted,
                message: None,
                timestamp: None,
            },
            artifacts: Vec::new(),
            history: Vec::new(),
            state_transitions: Vec::new(),
            metadata: None,
            owner_company_id: None,
            owner_caller_id: None,
            security_locked: false,
            ap2_mandate_active: false,
            mid_chain_failure_taints: Vec::new(),
        }
    }

    /// Creates a new task initialized in [`TaskState::Submitted`] and immediately bound to an
    /// authenticated tenant `(company_id, caller_id)` (`RT-16`).
    #[must_use]
    pub fn new_submitted_for_owner(
        id: impl Into<String>,
        context_id: impl Into<String>,
        company_id: CompanyId,
        caller_id: PrincipalId,
    ) -> Self {
        let mut task = Self::new_submitted(id, context_id);
        task.owner_company_id = Some(company_id);
        task.owner_caller_id = Some(caller_id);
        task
    }

    /// Binds `(company_id, caller_id)` onto an unowned task, rejecting cross-tenant rebinding
    /// fail-closed (`RT-16`).
    pub fn bind_owner(
        &mut self,
        company_id: CompanyId,
        caller_id: PrincipalId,
    ) -> Result<(), WebMcpGateError> {
        match (&self.owner_company_id, &self.owner_caller_id) {
            (Some(existing_co), Some(existing_id)) => {
                if existing_co != &company_id || existing_id != &caller_id {
                    return Err(WebMcpGateError::A2aProtocolError(format!(
                        "A2aTask '{}' owner cannot be rebound across tenants/callers (RT-16)",
                        self.id
                    )));
                }
                Ok(())
            }
            (None, None) => {
                self.owner_company_id = Some(company_id);
                self.owner_caller_id = Some(caller_id);
                Ok(())
            }
            _ => Err(WebMcpGateError::A2aProtocolError(
                "corrupted partial A2aTask owner state".to_string(),
            )),
        }
    }

    /// Monotonically latches `security_locked = true` (and `ap2_mandate_active` when `ap2_active`
    /// is `true`) (`UCP-E-000006`, `RT-17`).
    pub fn latch_security_lock(&mut self, ap2_active: bool) {
        self.security_locked = true;
        if ap2_active {
            self.ap2_mandate_active = true;
        }
    }

    /// Appends a validated [`MidChainFailureTaint`] onto this task, deduplicating by
    /// `failure_hash_sha256` ("Pizza Coupon Guard", `RT-21`).
    pub fn record_mid_chain_failure(
        &mut self,
        taint: MidChainFailureTaint,
    ) -> Result<(), WebMcpGateError> {
        taint.validate()?;
        if !self
            .mid_chain_failure_taints
            .iter()
            .any(|t| t.failure_hash_sha256 == taint.failure_hash_sha256)
        {
            self.mid_chain_failure_taints.push(taint);
        }
        Ok(())
    }

    /// Returns all deduplicated unacknowledged 64-hex failure digests on this task (`RT-21`).
    #[must_use]
    pub fn unacknowledged_failure_hashes(&self) -> Vec<String> {
        self.mid_chain_failure_taints
            .iter()
            .map(|t| t.failure_hash_sha256.clone())
            .collect()
    }

    /// Counts how many times this task has entered a paused state (`InputRequired` or
    /// `AuthRequired`) across its lifecycle (`RT-35`).
    #[must_use]
    pub fn pause_cycle_count(&self) -> usize {
        let recorded = self
            .state_transitions
            .iter()
            .filter(|t| t.to.is_paused())
            .count();
        if recorded == 0 && self.status.state.is_paused() {
            1
        } else {
            recorded
        }
    }

    /// Appends a validated [`A2aArtifact`] onto this task, enforcing [`MAX_A2A_TASK_ARTIFACTS`]
    /// (`32`) fail-closed (`RT-35`, `RT-38`).
    pub fn push_artifact(&mut self, artifact: A2aArtifact) -> Result<(), WebMcpGateError> {
        artifact.validate()?;
        if self.artifacts.len() >= MAX_A2A_TASK_ARTIFACTS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.artifacts".to_string(),
                limit: MAX_A2A_TASK_ARTIFACTS,
            });
        }
        self.artifacts.push(artifact);
        Ok(())
    }

    /// Validates task structural, capacity (`MAX_A2A_TASK_HISTORY`, `MAX_A2A_TASK_ARTIFACTS`,
    /// `MAX_A2A_PAUSE_CYCLES`, `MAX_A2A_STATE_TRANSITIONS`), owner-pairing (`RT-16`), UCP security-lock
    /// (`RT-17`), and confused-deputy metadata (`RT-38`) invariants.
    pub fn validate_snapshot_invariants(&self) -> Result<(), WebMcpGateError> {
        if self.id.trim().is_empty()
            || self.context_id.trim().is_empty()
            || self.id.len() > 256
            || self.context_id.len() > 256
            || has_invisible_bidi_or_control(&self.id)
            || has_invisible_bidi_or_control(&self.context_id)
            || self.id.chars().any(is_any_control_char)
            || self.context_id.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aTask 'id' and 'contextId' must be 1..=256 non-control characters".to_string(),
            ));
        }
        if self.owner_company_id.is_some() != self.owner_caller_id.is_some() {
            return Err(WebMcpGateError::A2aProtocolError(
                "invalid A2aTask snapshot: ownerCompanyId and ownerCallerId must both be present or both absent (RT-16)"
                    .to_string(),
            ));
        }
        let has_ap2_artifact = self.artifacts.iter().any(|art| {
            art.extensions
                .iter()
                .any(|u| is_ap2_mandate_extension_uri(u))
        });
        if (self.ap2_mandate_active || has_ap2_artifact) && !self.security_locked {
            return Err(WebMcpGateError::A2aProtocolError(
                "invalid A2aTask snapshot: ap2MandateActive requires securityLocked=true (UCP-E-000006, RT-17)"
                    .to_string(),
            ));
        }
        if self.history.len() > MAX_A2A_TASK_HISTORY {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.history".to_string(),
                limit: MAX_A2A_TASK_HISTORY,
            });
        }
        if self.artifacts.len() > MAX_A2A_TASK_ARTIFACTS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.artifacts".to_string(),
                limit: MAX_A2A_TASK_ARTIFACTS,
            });
        }
        if self.state_transitions.len() > MAX_A2A_STATE_TRANSITIONS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.state_transitions".to_string(),
                limit: MAX_A2A_STATE_TRANSITIONS,
            });
        }
        if self.pause_cycle_count() > MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        for (idx, tr) in self.state_transitions.iter().enumerate() {
            if !tr.from.can_transition_to(tr.to) {
                return Err(WebMcpGateError::A2aProtocolError(format!(
                    "invalid A2aTask state_transitions[{idx}]: '{}' -> '{}'",
                    tr.from.as_kebab_str(),
                    tr.to.as_kebab_str()
                )));
            }
            if let Some(next_tr) = self.state_transitions.get(idx + 1)
                && tr.to != next_tr.from
            {
                return Err(WebMcpGateError::A2aProtocolError(
                    "discontinuous A2aTask state_transitions chain".to_string(),
                ));
            }
        }
        if let Some(last_tr) = self.state_transitions.last()
            && last_tr.to != self.status.state
        {
            return Err(WebMcpGateError::A2aProtocolError(
                "A2aTask final state_transitions target does not match status.state".to_string(),
            ));
        }
        if let Some(ref status_msg) = self.status.message {
            status_msg.validate()?;
        }
        for msg in &self.history {
            msg.validate()?;
        }
        for art in &self.artifacts {
            art.validate()?;
        }
        if let Some(ref meta) = self.metadata {
            reject_confused_deputy_metadata(meta)?;
        }
        for taint in &self.mid_chain_failure_taints {
            taint.validate()?;
        }
        Ok(())
    }

    /// Transitions the task to a non-`Completed` `next_state`, rejecting illegal, post-terminal,
    /// bounded pause-loop (`> 8` pauses, `RT-35`), or witness-free `TaskState::Completed`
    /// transitions fail-closed (`RT2-34`: use [`A2aTask::complete`] with [`AdmittedA2aCompletion`]).
    pub fn transition_to(
        &mut self,
        next_state: TaskState,
        status_message: Option<A2aMessage>,
        reason: Option<String>,
    ) -> Result<(), WebMcpGateError> {
        if next_state == TaskState::Completed {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "A2A task '{}' cannot transition to 'completed' without consuming an AdmittedA2aCompletion kernel witness via A2aTask::complete (RT2-34)",
                self.id
            )));
        }
        self.transition_to_inner(next_state, status_message, reason)
    }

    /// Consumes a verified [`AdmittedA2aCompletion`] kernel witness by value and transitions this
    /// task into absorbing [`TaskState::Completed`] (`RT2-34`).
    pub fn complete(
        &mut self,
        witness: AdmittedA2aCompletion,
        status_message: Option<A2aMessage>,
        reason: Option<String>,
    ) -> Result<(), WebMcpGateError> {
        if witness.task_id() != self.id {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "AdmittedA2aCompletion witness task_id '{}' does not match target task '{}' (RT2-34)",
                witness.task_id(),
                self.id
            )));
        }
        self.transition_to_inner(TaskState::Completed, status_message, reason)
    }

    fn transition_to_inner(
        &mut self,
        next_state: TaskState,
        status_message: Option<A2aMessage>,
        reason: Option<String>,
    ) -> Result<(), WebMcpGateError> {
        if let Some(ref msg) = status_message {
            msg.validate()?;
        }
        let current = self.status.state;
        if !current.can_transition_to(next_state) {
            return Err(WebMcpGateError::A2aProtocolError(format!(
                "illegal A2A task state transition on '{}': '{}' -> '{}'",
                self.id,
                current.as_kebab_str(),
                next_state.as_kebab_str()
            )));
        }
        if next_state.is_paused() && self.pause_cycle_count() >= MAX_A2A_PAUSE_CYCLES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.pause_cycles".to_string(),
                limit: MAX_A2A_PAUSE_CYCLES,
            });
        }
        if self.state_transitions.len() >= MAX_A2A_STATE_TRANSITIONS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "A2aTask.state_transitions".to_string(),
                limit: MAX_A2A_STATE_TRANSITIONS,
            });
        }
        self.state_transitions.push(TaskStateTransition {
            from: current,
            to: next_state,
            reason,
        });
        self.status.state = next_state;
        self.status.message = status_message;
        Ok(())
    }

    pub(super) fn force_reject_terminal(&mut self, reason: String) {
        if self.status.state.is_terminal() {
            return;
        }
        let current = self.status.state;
        if self.state_transitions.len() < MAX_A2A_STATE_TRANSITIONS
            && current.can_transition_to(TaskState::Rejected)
        {
            self.state_transitions.push(TaskStateTransition {
                from: current,
                to: TaskState::Rejected,
                reason: Some(reason),
            });
        }
        self.status.state = TaskState::Rejected;
    }
}
