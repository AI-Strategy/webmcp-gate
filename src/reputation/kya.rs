use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_blake3_hex;
use crate::types::{CompanyId, PrincipalId};
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};

use super::*;

// ============================================================================
// 1. KYA (`KnowYourAgent`) Principal Binding & ERC-8004 Identity Model
// ============================================================================

/// Know-Your-Agent (`KYA`) cryptographic identity verification tier establishing a deterministic
/// initial prior score before receipt-backed settlement history accumulates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KyaVerificationTier {
    /// Ephemeral or unverified agent identity without domain or enterprise binding (`prior = 35`).
    #[serde(alias = "Unverified")]
    Unverified,
    /// Agent bound to a DNS/HTTPS-verified `did:web` domain (`prior = 50`).
    #[serde(alias = "DomainVerifiedDidWeb", alias = "domainVerifiedDidWeb")]
    DomainVerifiedDidWeb,
    /// Agent bound to a verified enterprise legal entity (`KYB`) (`prior = 60`).
    #[serde(alias = "VerifiedEnterpriseKyb", alias = "verifiedEnterpriseKyb")]
    VerifiedEnterpriseKyb,
    /// Agent backed by an institutional tokenized payment network credential such as Visa TAP or
    /// Mastercard Agent Pay (`prior = 65`).
    #[serde(alias = "NetworkTokenizedTap", alias = "networkTokenizedTap")]
    NetworkTokenizedTap,
}

impl KyaVerificationTier {
    /// Returns the deterministic integer prior score (`0..=100`) assigned to this KYA tier.
    #[must_use]
    pub const fn base_prior_score(self) -> u8 {
        match self {
            Self::Unverified => 35,
            Self::DomainVerifiedDidWeb => 50,
            Self::VerifiedEnterpriseKyb => 60,
            Self::NetworkTokenizedTap => 65,
        }
    }

    /// Returns `true` for any tier above [`KyaVerificationTier::Unverified`].
    #[must_use]
    pub const fn is_verified(self) -> bool {
        !matches!(self, Self::Unverified)
    }

    /// Returns the Dinic super-source (`S -> anchor_company`) trust-flow capacity in micro-USD
    /// assigned to a verified, non-revoked, non-quarantined, non-wash KYA anchor (`SOTA-12`).
    #[must_use]
    pub const fn anchor_flow_capacity_micro_usd(self) -> u128 {
        match self {
            Self::Unverified => 0,
            Self::DomainVerifiedDidWeb => 20 * FLOW_PER_POINT_USD_MICRO,
            Self::VerifiedEnterpriseKyb => 45 * FLOW_PER_POINT_USD_MICRO,
            Self::NetworkTokenizedTap => 65 * FLOW_PER_POINT_USD_MICRO,
        }
    }
}

/// Canonical alias for [`KyaVerificationTier`] (`RT-29`).
pub type KyaAssuranceTier = KyaVerificationTier;

/// ERC-8004-compatible KYA binding linking a canonical [`PrincipalId`] (`agent_id`) to its Ed25519
/// public verifying key, legal [`CompanyId`] (`principal_company_id`), anti-transfer
/// `principal_owner_epoch`, discovery URLs, and kill-switch revocation status (`RT-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPrincipalBinding {
    pub agent_id: String,
    pub verifying_key_hex: String,
    pub principal_company_id: String,
    pub principal_owner_epoch: u64,
    pub kya_tier: KyaVerificationTier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a2a_card_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x402_address: Option<String>,
    pub created_at_unix: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
}

impl AgentPrincipalBinding {
    /// Validates strict canonical [`PrincipalId`] / [`CompanyId`] identifiers and decodes
    /// `verifying_key_hex` as a valid non-weak 32-byte Ed25519 public key (`RT-06`).
    pub fn validate(&self) -> Result<[u8; 32], WebMcpGateError> {
        let _ = PrincipalId::parse(&self.agent_id)?;
        let _ = CompanyId::parse(&self.principal_company_id)?;
        for (field, maybe_val) in [
            ("a2a_card_url", self.a2a_card_url.as_deref()),
            ("mcp_endpoint", self.mcp_endpoint.as_deref()),
            ("x402_address", self.x402_address.as_deref()),
            ("revocation_reason", self.revocation_reason.as_deref()),
        ] {
            if let Some(val) = maybe_val {
                if val.len() > MAX_BINDING_METADATA_BYTES {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: format!("AgentPrincipalBinding::{field}"),
                        limit: MAX_BINDING_METADATA_BYTES,
                    });
                }
                if has_invisible_bidi_or_control(val) || val.chars().any(is_any_control_char) {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "AgentPrincipalBinding {field} must not contain invisible or control characters"
                        ),
                    });
                }
            }
        }
        if let Some(reason) = self.revocation_reason.as_deref()
            && reason.trim().is_empty()
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "AgentPrincipalBinding revocation_reason must be non-empty without invisible/control chars".to_string(),
            });
        }
        let (bytes, _) = decode_ed25519_verifying_key_hex(&self.verifying_key_hex)?;
        Ok(bytes)
    }

    /// Parses and returns the canonical [`PrincipalId`] for this binding.
    pub fn principal_id(&self) -> Result<PrincipalId, WebMcpGateError> {
        PrincipalId::parse(&self.agent_id)
    }

    /// Parses and returns the canonical [`CompanyId`] for this binding.
    pub fn company_id(&self) -> Result<CompanyId, WebMcpGateError> {
        CompanyId::parse(&self.principal_company_id)
    }

    /// Returns the decoded 32-byte Ed25519 verifying key bytes for this agent binding.
    pub fn verifying_key_bytes(&self) -> Result<[u8; 32], WebMcpGateError> {
        let (bytes, _) = decode_ed25519_verifying_key_hex(&self.verifying_key_hex)?;
        Ok(bytes)
    }

    /// Computes the deterministic 64-character hex RFC 8785 JCS BLAKE3 digest of this binding.
    pub fn binding_jcs_blake3(&self) -> Result<String, WebMcpGateError> {
        self.validate()?;
        jcs_blake3_hex(self)
    }
}

impl<'de> Deserialize<'de> for AgentPrincipalBinding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawAgentPrincipalBinding {
            #[serde(alias = "agent_id")]
            agent_id: String,
            #[serde(alias = "verifying_key_hex")]
            verifying_key_hex: String,
            #[serde(alias = "principal_company_id")]
            principal_company_id: String,
            #[serde(alias = "principal_owner_epoch")]
            principal_owner_epoch: u64,
            #[serde(alias = "kya_tier")]
            kya_tier: KyaVerificationTier,
            #[serde(default, alias = "a2a_card_url")]
            a2a_card_url: Option<String>,
            #[serde(default, alias = "mcp_endpoint")]
            mcp_endpoint: Option<String>,
            #[serde(default, alias = "x402_address")]
            x402_address: Option<String>,
            #[serde(alias = "created_at_unix")]
            created_at_unix: u64,
            #[serde(default)]
            revoked: bool,
            #[serde(default, alias = "revocation_reason")]
            revocation_reason: Option<String>,
        }

        let raw = RawAgentPrincipalBinding::deserialize(deserializer)?;
        let (_, normalized_vk_hex) = decode_ed25519_verifying_key_hex(&raw.verifying_key_hex)
            .map_err(serde::de::Error::custom)?;
        let binding = Self {
            agent_id: raw.agent_id,
            verifying_key_hex: normalized_vk_hex,
            principal_company_id: raw.principal_company_id,
            principal_owner_epoch: raw.principal_owner_epoch,
            kya_tier: raw.kya_tier,
            a2a_card_url: raw.a2a_card_url,
            mcp_endpoint: raw.mcp_endpoint,
            x402_address: raw.x402_address,
            created_at_unix: raw.created_at_unix,
            revoked: raw.revoked,
            revocation_reason: raw.revocation_reason,
        };
        binding.validate().map_err(serde::de::Error::custom)?;
        Ok(binding)
    }
}

/// Immediate cryptographic kill-switch registry indexing revocations across
/// `(PrincipalId, [u8; 32] /* verifying_key */, Option<CompanyId>)` with mandatory audit reasons
/// so a revoked key, revoked principal, or sanctioned company cannot re-register under a fresh
/// alias (`RT-06`, `RT-29`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokedAgentRegistry {
    revoked_agents: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    revoked_verifying_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    revoked_companies: BTreeMap<String, String>,
}

pub(super) fn validate_revocation_reason(
    context: &str,
    raw_reason: &str,
) -> Result<String, WebMcpGateError> {
    if raw_reason.len() > MAX_BINDING_METADATA_BYTES {
        return Err(WebMcpGateError::CapacityExceeded {
            container: format!("{context}::reason"),
            limit: MAX_BINDING_METADATA_BYTES,
        });
    }
    let trimmed = raw_reason.trim();
    if trimmed.is_empty()
        || has_invisible_bidi_or_control(raw_reason)
        || raw_reason.chars().any(is_any_control_char)
    {
        return Err(WebMcpGateError::ReputationIntegrityViolation {
            reason: format!(
                "{context} requires non-empty audit reason without invisible/control characters"
            ),
        });
    }
    Ok(trimmed.to_string())
}

impl RevokedAgentRegistry {
    /// Creates an empty [`RevokedAgentRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Permanently revokes canonical `agent_id` (`PrincipalId::parse`) with a mandatory
    /// human-readable audit `reason` (`RT-06`).
    pub fn revoke_agent(
        &mut self,
        agent_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let id_raw = agent_id.into();
        let canonical_id = PrincipalId::parse(&id_raw)?;
        let why = reason.into();
        let trimmed_reason = validate_revocation_reason("revoke_agent", &why)?;
        if !self.revoked_agents.contains_key(canonical_id.as_str())
            && self.revoked_agents.len() >= MAX_REVOKED_ENTRIES
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "RevokedAgentRegistry::revoked_agents".to_string(),
                limit: MAX_REVOKED_ENTRIES,
            });
        }
        self.revoked_agents
            .insert(canonical_id.into_inner(), trimmed_reason);
        Ok(())
    }

    /// Permanently revokes a raw 32-byte Ed25519 verifying key so it can never re-register or
    /// receive an epoch transfer under a fresh principal alias (`RT-29`).
    pub fn revoke_verifying_key(
        &mut self,
        verifying_key: &[u8; 32],
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let vk = VerifyingKey::from_bytes(verifying_key).map_err(|e| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("cannot revoke invalid Ed25519 public key: {e}"),
            }
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "cannot revoke small-order / weak Ed25519 public key".to_string(),
            });
        }
        let why = reason.into();
        let trimmed_reason = validate_revocation_reason("revoke_verifying_key", &why)?;
        let hex_key = hex::encode(verifying_key);
        if !self.revoked_verifying_keys.contains_key(&hex_key)
            && self.revoked_verifying_keys.len() >= MAX_REVOKED_ENTRIES
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "RevokedAgentRegistry::revoked_verifying_keys".to_string(),
                limit: MAX_REVOKED_ENTRIES,
            });
        }
        self.revoked_verifying_keys.insert(hex_key, trimmed_reason);
        Ok(())
    }

    /// Permanently revokes a 64-character hex Ed25519 verifying key so a revoked key cannot be
    /// re-registered under a fresh principal alias (`RT-29`).
    pub fn revoke_verifying_key_hex(
        &mut self,
        verifying_key_hex: &str,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let (bytes, _) = decode_ed25519_verifying_key_hex(verifying_key_hex)?;
        self.revoke_verifying_key(&bytes, reason)
    }

    /// Permanently revokes an entire [`CompanyId`] organization so no principal under that company
    /// can register, transfer in, attest, or transact (`RT-29`).
    pub fn revoke_company(
        &mut self,
        company_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let raw_co = company_id.into();
        let canonical_co = CompanyId::parse(&raw_co)?;
        let why = reason.into();
        let trimmed_reason = validate_revocation_reason("revoke_company", &why)?;
        if !self.revoked_companies.contains_key(canonical_co.as_str())
            && self.revoked_companies.len() >= MAX_REVOKED_ENTRIES
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "RevokedAgentRegistry::revoked_companies".to_string(),
                limit: MAX_REVOKED_ENTRIES,
            });
        }
        self.revoked_companies
            .insert(canonical_co.into_inner(), trimmed_reason);
        Ok(())
    }

    /// Atomically indexes a revocation across `(PrincipalId, [u8; 32] /* verifying_key */, Option<CompanyId>)`
    /// (`RT-29`).
    pub fn revoke_tuple(
        &mut self,
        principal: &PrincipalId,
        verifying_key: &[u8; 32],
        company: Option<&CompanyId>,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let why = reason.into();
        let trimmed = validate_revocation_reason("revoke_tuple", &why)?;
        self.revoke_verifying_key(verifying_key, trimmed.clone())?;
        self.revoked_agents
            .insert(principal.as_str().to_string(), trimmed.clone());
        if let Some(co) = company {
            self.revoked_companies
                .insert(co.as_str().to_string(), trimmed);
        }
        Ok(())
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns `Ok(true)` if revoked (`RT-06`).
    pub fn is_revoked(&self, agent_id: &str) -> Result<bool, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.is_principal_revoked(&pid))
    }

    /// Infallible revocation lookup for an already-validated [`PrincipalId`].
    #[must_use]
    pub fn is_principal_revoked(&self, agent_id: &PrincipalId) -> bool {
        self.revoked_agents.contains_key(agent_id.as_str())
    }

    /// Returns `true` if `verifying_key` (`[u8; 32]`) is revoked (`RT-29`).
    #[must_use]
    pub fn is_verifying_key_revoked(&self, verifying_key: &[u8; 32]) -> bool {
        self.verifying_key_bytes_revocation_reason(verifying_key)
            .is_some()
    }

    /// Returns `true` if `company_id` is revoked (`RT-29`).
    #[must_use]
    pub fn is_company_revoked(&self, company_id: &CompanyId) -> bool {
        self.revoked_companies.contains_key(company_id.as_str())
    }

    /// Returns the revocation reason if `verifying_key_hex` (lowercase 64-hex) is revoked.
    #[must_use]
    pub fn verifying_key_revocation_reason(&self, normalized_vk_hex: &str) -> Option<&str> {
        self.revoked_verifying_keys
            .get(normalized_vk_hex)
            .map(String::as_str)
    }

    /// Returns the revocation reason if `verifying_key` (`[u8; 32]`) is revoked (`RT-29`).
    #[must_use]
    pub fn verifying_key_bytes_revocation_reason(&self, verifying_key: &[u8; 32]) -> Option<&str> {
        let hex_key = hex::encode(verifying_key);
        self.revoked_verifying_keys
            .get(&hex_key)
            .map(String::as_str)
    }

    /// Returns the revocation reason if `company_id` is revoked (`RT-29`).
    #[must_use]
    pub fn company_revocation_reason(&self, company_id: &CompanyId) -> Option<&str> {
        self.revoked_companies
            .get(company_id.as_str())
            .map(String::as_str)
    }

    /// Checks all three revocation indices `(PrincipalId, Option<&[u8; 32]>, Option<&CompanyId>)`
    /// and returns the first matching audit reason (`RT-29`).
    #[must_use]
    pub fn tuple_revocation_reason(
        &self,
        principal: &PrincipalId,
        verifying_key: Option<&[u8; 32]>,
        company: Option<&CompanyId>,
    ) -> Option<String> {
        if let Some(r) = self.principal_revocation_reason(principal) {
            return Some(r.to_string());
        }
        if let Some(vk) = verifying_key
            && let Some(r) = self.verifying_key_bytes_revocation_reason(vk)
        {
            return Some(r.to_string());
        }
        if let Some(co) = company
            && let Some(r) = self.company_revocation_reason(co)
        {
            return Some(r.to_string());
        }
        None
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns the recorded
    /// revocation reason, if revoked (`RT-06`).
    pub fn revocation_reason(&self, agent_id: &str) -> Result<Option<&str>, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.principal_revocation_reason(&pid))
    }

    #[must_use]
    pub fn principal_revocation_reason(&self, agent_id: &PrincipalId) -> Option<&str> {
        self.revoked_agents
            .get(agent_id.as_str())
            .map(String::as_str)
    }

    /// Fail-closed assertion validating `agent_id` via [`PrincipalId::parse`] and returning
    /// [`WebMcpGateError::AgentKeyRevoked`] if `agent_id` is revoked (`RT-06`).
    pub fn ensure_not_revoked(&self, agent_id: &str) -> Result<(), WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        if let Some(reason) = self.principal_revocation_reason(&pid) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: pid.into_inner(),
                reason: reason.to_string(),
            });
        }
        Ok(())
    }

    /// Number of revoked agent identifiers recorded in this registry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.revoked_agents.len()
    }

    /// Returns `true` when no agents, verifying keys, or companies have been revoked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.revoked_agents.is_empty()
            && self.revoked_verifying_keys.is_empty()
            && self.revoked_companies.is_empty()
    }
}

impl<'de> Deserialize<'de> for RevokedAgentRegistry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawRevokedAgentRegistry {
            revoked_agents: BTreeMap<String, String>,
            #[serde(default, alias = "revoked_verifying_keys")]
            revoked_verifying_keys: BTreeMap<String, String>,
            #[serde(default, alias = "revoked_companies")]
            revoked_companies: BTreeMap<String, String>,
        }

        let raw = RawRevokedAgentRegistry::deserialize(deserializer)?;
        let mut reg = Self::new();
        for (agent_id, reason) in raw.revoked_agents {
            reg.revoke_agent(agent_id, reason)
                .map_err(serde::de::Error::custom)?;
        }
        for (vk_hex, reason) in raw.revoked_verifying_keys {
            reg.revoke_verifying_key_hex(&vk_hex, reason)
                .map_err(serde::de::Error::custom)?;
        }
        for (co_id, reason) in raw.revoked_companies {
            reg.revoke_company(co_id, reason)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(reg)
    }
}
