//! KYA (`KnowYourAgent`) Principal Binding, ERC-8004-Compatible Receipt-Backed Buyer & Seller
//! Reputation Ledger, Anti-Sybil Pairwise Dampening, Circular Wash-Trading Cycle Detection, and
//! Dynamic Commerce Policy Gates.
//!
//! # Architectural Rationale & Decision Record (`v0.3.0`)
//! - **Rule #1 — No Verified Settlement Receipt, No Reputation:** Unanchored social reviews are
//!   trivially Sybil-farmed by LLM swarms. Every [`ReputationAttestation`] ingested via
//!   [`ReputationLedger::record_receipt_backed_attestation`] MUST cryptographically bind to a
//!   verified AP2/UCP [`SalesSettlementReceipt`] (`transaction_id`, `checkout_hash_sha256`,
//!   `total_amount_minor`, `currency`, admitted audit receipt, and exact buyer/merchant party
//!   alignment), carry a valid Ed25519 detached JWS signature (`verify_detached_jws`), reject
//!   self-rating, and reject duplicate `(transaction_id, subject_agent_id, attestor_agent_id)`
//!   submissions.
//! - **ERC-8004 Anti-Transfer Lock (`principal_owner_epoch`):** Compromised or sold agent
//!   identities enable "reputation-purchase" rug pulls where a high-trust agent is transferred to
//!   a malicious operator. [`ReputationLedger::transfer_principal_owner`] atomically increments
//!   `principal_owner_epoch` and rotates the Ed25519 verifying key; scoring strictly isolates
//!   positive score gain to attestations matching the active `principal_owner_epoch`, while
//!   retaining security-violation quarantine slashes across epochs so bad actors cannot launder a
//!   rug-pull via ownership transfer.
//! - **Pure-Integer Deterministic Scoring (`0..=100`, Zero Floats):** Every prior, pairwise
//!   diminishing weight (`100% -> 50% -> 25% -> 10% -> 0%` hard Sybil ceiling per pair),
//!   wash-trading amount similarity (`>= 80%`), and asymmetric slash (`-45` security quarantine,
//!   `-25` lost dispute, `-15` SLA breach, `-20` wash-trading penalty) executes in exact checked
//!   integer arithmetic over `BTreeMap`/`BTreeSet` structures so distributed nodes converge on
//!   identical scores bit-for-bit.
//! - **Immediate Kill-Switch & Gate-Issued Slashing:** [`RevokedAgentRegistry`] immediately blocks
//!   revoked agents with [`WebMcpGateError::AgentKeyRevoked`], and
//!   [`ReputationLedger::record_security_incident_slash`] lets `webmcp-gate` quarantine a Seller or
//!   Buyer caught in `ToolRugPullDetected` or prompt/secret injection without waiting for a settled
//!   checkout.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::attestation::{Ed25519Identity, verify_detached_jws};
use crate::error::WebMcpGateError;
use crate::jcs::{jcs_blake3_hex, jcs_sha256_hex};
use crate::sales::{SalesPaymentRail, SalesSettlementReceipt};
use crate::yaml_safe::GovernanceYamlRules;

/// JOSE `typ` header emitted on [`ReputationAttestation`] detached Ed25519 JWS signatures.
pub const REPUTATION_ATTESTATION_JWS_TYP: &str = "erc8004-reputation+jws";

/// Maximum permitted `rating_bps` (`10_000` = `100.00%`).
pub const MAX_RATING_BPS: u16 = 10_000;

/// Neutral `rating_bps` midpoint (`5_000` = `50.00%`); ratings above add score, below subtract.
pub const NEUTRAL_RATING_BPS: u16 = 5_000;

/// Integer scaling denominator converting accumulated `(rating_delta * weight_pct * 2)` to score points.
/// At `rating_bps = 10_000` and `weight_pct = 100`, `(5_000 * 100 * 2) / 100_000 = 10` points.
const SCORE_UNIT_SCALE: i64 = 100_000;

/// Wash-trading 2-node reciprocal amount similarity numerator (`8_000 / 10_000 = 80%`).
const WASH_TRADING_SIMILARITY_MIN_BPS: u128 = 8_000;
const WASH_TRADING_SIMILARITY_DENOM_BPS: u128 = 10_000;

/// Asymmetric integrity penalties (score points deducted in `0..=100` space).
const PENALTY_SECURITY_VIOLATION: i64 = 45;
const PENALTY_DISPUTE_LOST: i64 = 25;
const PENALTY_WASH_TRADING: i64 = 20;
const PENALTY_SLA_BREACH: i64 = 15;

/// Validates and decodes a 64-character hex-encoded 32-byte Ed25519 public verifying key.
fn decode_ed25519_verifying_key_hex(vk_hex: &str) -> Result<([u8; 32], String), WebMcpGateError> {
    let trimmed = vk_hex.trim();
    if trimmed.len() != 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(WebMcpGateError::ReputationIntegrityViolation {
            reason: format!(
                "verifying_key_hex must be exactly 64 hex characters (32-byte Ed25519 public key), found length {}",
                trimmed.len()
            ),
        });
    }
    let decoded =
        hex::decode(trimmed).map_err(|e| WebMcpGateError::ReputationIntegrityViolation {
            reason: format!("invalid hex in verifying_key_hex: {e}"),
        })?;
    let bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        WebMcpGateError::ReputationIntegrityViolation {
            reason: "verifying_key_hex did not decode to 32 bytes".to_string(),
        }
    })?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| {
        WebMcpGateError::ReputationIntegrityViolation {
            reason: format!("verifying_key_hex is not a valid Ed25519 public key: {e}"),
        }
    })?;
    Ok((bytes, trimmed.to_ascii_lowercase()))
}

/// Pairwise anti-Sybil diminishing weight in integer percent for the `occurrence` (1-indexed)
/// trade between the same `(attestor_agent_id, subject_agent_id)` pair.
///
/// 1st trade = `100%`, 2nd = `50%`, 3rd = `25%`, 4th = `10%`, 5th+ = `0%` (hard mathematical ceiling).
#[must_use]
pub const fn pairwise_sybil_weight_pct(occurrence: u64) -> i64 {
    match occurrence {
        1 => 100,
        2 => 50,
        3 => 25,
        4 => 10,
        _ => 0,
    }
}

/// Returns `true` when two positive settlement amounts are within `20%` of each other
/// (`min / max >= 80%`) using exact `u128` integer multiplication.
#[must_use]
const fn amounts_within_wash_tolerance(a: u64, b: u64) -> bool {
    let min_v = if a < b { a } else { b };
    let max_v = if a > b { a } else { b };
    if max_v == 0 {
        return false;
    }
    (min_v as u128) * WASH_TRADING_SIMILARITY_DENOM_BPS
        >= (max_v as u128) * WASH_TRADING_SIMILARITY_MIN_BPS
}

/// Canonicalizes a 2-node or 3-node directed cycle by rotating so the lexicographically smallest
/// agent identifier is first, appending the start node at the end to close the loop.
fn canonicalize_cycle(nodes: &[&str]) -> Vec<String> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let mut min_idx = 0usize;
    for (idx, node) in nodes.iter().enumerate().skip(1) {
        if let Some(current_min) = nodes.get(min_idx)
            && *node < *current_min
        {
            min_idx = idx;
        }
    }
    let mut out = Vec::with_capacity(nodes.len() + 1);
    for offset in 0..nodes.len() {
        if let Some(node) = nodes.get((min_idx + offset) % nodes.len()) {
            out.push((*node).to_string());
        }
    }
    if let Some(first) = out.first().cloned() {
        out.push(first);
    }
    out
}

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
}

/// ERC-8004-compatible KYA binding linking an agent identifier to its Ed25519 public verifying key,
/// legal principal (`principal_company_id`), anti-transfer `principal_owner_epoch`, discovery URLs,
/// and kill-switch revocation status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentPrincipalBinding {
    #[serde(alias = "agent_id")]
    pub agent_id: String,
    #[serde(alias = "verifying_key_hex")]
    pub verifying_key_hex: String,
    #[serde(alias = "principal_company_id")]
    pub principal_company_id: String,
    #[serde(alias = "principal_owner_epoch")]
    pub principal_owner_epoch: u64,
    #[serde(alias = "kya_tier")]
    pub kya_tier: KyaVerificationTier,
    #[serde(
        default,
        alias = "a2a_card_url",
        skip_serializing_if = "Option::is_none"
    )]
    pub a2a_card_url: Option<String>,
    #[serde(
        default,
        alias = "mcp_endpoint",
        skip_serializing_if = "Option::is_none"
    )]
    pub mcp_endpoint: Option<String>,
    #[serde(
        default,
        alias = "x402_address",
        skip_serializing_if = "Option::is_none"
    )]
    pub x402_address: Option<String>,
    #[serde(alias = "created_at_unix")]
    pub created_at_unix: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(
        default,
        alias = "revocation_reason",
        skip_serializing_if = "Option::is_none"
    )]
    pub revocation_reason: Option<String>,
}

impl AgentPrincipalBinding {
    /// Validates required identifiers and decodes `verifying_key_hex` as a valid 32-byte Ed25519
    /// public key.
    pub fn validate(&self) -> Result<[u8; 32], WebMcpGateError> {
        if self.agent_id.trim().is_empty() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "AgentPrincipalBinding agent_id must not be empty".to_string(),
            });
        }
        if self.principal_company_id.trim().is_empty() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "AgentPrincipalBinding '{}' principal_company_id must not be empty",
                    self.agent_id
                ),
            });
        }
        let (bytes, _) = decode_ed25519_verifying_key_hex(&self.verifying_key_hex)?;
        Ok(bytes)
    }

    /// Returns the decoded 32-byte Ed25519 verifying key bytes for this agent binding.
    pub fn verifying_key_bytes(&self) -> Result<[u8; 32], WebMcpGateError> {
        let (bytes, _) = decode_ed25519_verifying_key_hex(&self.verifying_key_hex)?;
        Ok(bytes)
    }

    /// Computes the deterministic 64-character hex RFC 8785 JCS BLAKE3 digest of this binding.
    pub fn binding_jcs_blake3(&self) -> Result<String, WebMcpGateError> {
        jcs_blake3_hex(self)
    }
}

/// Immediate cryptographic kill-switch registry tracking revoked agent identifiers and reasons.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokedAgentRegistry {
    revoked_agents: BTreeMap<String, String>,
}

impl RevokedAgentRegistry {
    /// Creates an empty [`RevokedAgentRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Permanently revokes `agent_id` with a mandatory human-readable audit `reason`.
    pub fn revoke_agent(
        &mut self,
        agent_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let id = agent_id.into();
        let trimmed_id = id.trim();
        let why = reason.into();
        let trimmed_reason = why.trim();
        if trimmed_id.is_empty() || trimmed_reason.is_empty() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "revoke_agent requires non-empty agent_id and reason".to_string(),
            });
        }
        self.revoked_agents
            .insert(trimmed_id.to_string(), trimmed_reason.to_string());
        Ok(())
    }

    /// Returns `true` if `agent_id` has been revoked.
    #[must_use]
    pub fn is_revoked(&self, agent_id: &str) -> bool {
        self.revoked_agents.contains_key(agent_id.trim())
    }

    /// Returns the recorded revocation reason for `agent_id`, if revoked.
    #[must_use]
    pub fn revocation_reason(&self, agent_id: &str) -> Option<&str> {
        self.revoked_agents.get(agent_id.trim()).map(String::as_str)
    }

    /// Fail-closed assertion returning [`WebMcpGateError::AgentKeyRevoked`] if `agent_id` is revoked.
    pub fn ensure_not_revoked(&self, agent_id: &str) -> Result<(), WebMcpGateError> {
        if let Some(reason) = self.revocation_reason(agent_id) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: agent_id.to_string(),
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

    /// Returns `true` when no agents have been revoked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.revoked_agents.is_empty()
    }
}

// ============================================================================
// 2. ERC-8004-Compatible Receipt-Backed `ReputationAttestation`
// ============================================================================

/// Commercial role played by the subject agent in the attested settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationRole {
    #[serde(alias = "Buyer")]
    Buyer,
    #[serde(alias = "Seller")]
    Seller,
}

/// Structured commercial performance or security-violation tag attached to an attestation or slash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationTag {
    #[serde(alias = "FulfillmentOnTime", alias = "fulfillmentOnTime")]
    FulfillmentOnTime,
    #[serde(alias = "PriceIntegrity", alias = "priceIntegrity")]
    PriceIntegrity,
    #[serde(alias = "PaymentSettledOnTime", alias = "paymentSettledOnTime")]
    PaymentSettledOnTime,
    #[serde(alias = "SlaBreach", alias = "slaBreach")]
    SlaBreach,
    #[serde(alias = "DisputeLost", alias = "disputeLost")]
    DisputeLost,
    #[serde(alias = "SecurityViolationRugPull", alias = "securityViolationRugPull")]
    SecurityViolationRugPull,
    #[serde(
        alias = "SecurityViolationInjection",
        alias = "securityViolationInjection"
    )]
    SecurityViolationInjection,
}

impl ReputationTag {
    /// Returns `true` for severe security-violation tags that trigger immediate quarantine.
    #[must_use]
    pub const fn is_security_quarantine_tag(self) -> bool {
        matches!(
            self,
            Self::SecurityViolationRugPull | Self::SecurityViolationInjection
        )
    }

    /// Returns `true` for any negative / slashable tag (`SlaBreach`, `DisputeLost`, or security violations).
    #[must_use]
    pub const fn is_negative(self) -> bool {
        matches!(
            self,
            Self::SlaBreach
                | Self::DisputeLost
                | Self::SecurityViolationRugPull
                | Self::SecurityViolationInjection
        )
    }

    /// Returns the deterministic asymmetric penalty (in `0..=100` score points) for this tag.
    #[must_use]
    pub const fn penalty_points(self) -> i64 {
        match self {
            Self::SecurityViolationRugPull | Self::SecurityViolationInjection => {
                PENALTY_SECURITY_VIOLATION
            }
            Self::DisputeLost => PENALTY_DISPUTE_LOST,
            Self::SlaBreach => PENALTY_SLA_BREACH,
            Self::FulfillmentOnTime | Self::PriceIntegrity | Self::PaymentSettledOnTime => 0,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedReputationAttestationClaims<'a> {
    attestation_id: &'a str,
    subject_agent_id: &'a str,
    subject_role: ReputationRole,
    subject_owner_epoch: u64,
    attestor_agent_id: &'a str,
    transaction_id: &'a str,
    receipt_checkout_hash_sha256: &'a str,
    settlement_amount_minor: u64,
    currency: &'a str,
    rating_bps: u16,
    tags: &'a [ReputationTag],
    issued_at_unix: u64,
    attestor_kid: &'a str,
}

/// ERC-8004-compatible bilateral reputation attestation cryptographically bound to a settled
/// [`SalesSettlementReceipt`] and signed via RFC 7515 Appendix F detached Ed25519 JWS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReputationAttestation {
    #[serde(alias = "attestation_id")]
    pub attestation_id: String,
    #[serde(alias = "subject_agent_id")]
    pub subject_agent_id: String,
    #[serde(alias = "subject_role")]
    pub subject_role: ReputationRole,
    #[serde(alias = "subject_owner_epoch")]
    pub subject_owner_epoch: u64,
    #[serde(alias = "attestor_agent_id")]
    pub attestor_agent_id: String,
    #[serde(alias = "transaction_id")]
    pub transaction_id: String,
    #[serde(alias = "receipt_checkout_hash_sha256")]
    pub receipt_checkout_hash_sha256: String,
    #[serde(alias = "settlement_amount_minor")]
    pub settlement_amount_minor: u64,
    pub currency: String,
    #[serde(alias = "rating_bps")]
    pub rating_bps: u16,
    #[serde(default)]
    pub tags: Vec<ReputationTag>,
    #[serde(alias = "issued_at_unix")]
    pub issued_at_unix: u64,
    #[serde(default, alias = "attestor_kid")]
    pub attestor_kid: String,
    #[serde(default, alias = "attestor_detached_jws")]
    pub attestor_detached_jws: String,
}

impl ReputationAttestation {
    fn unsigned_claims(&self) -> UnsignedReputationAttestationClaims<'_> {
        UnsignedReputationAttestationClaims {
            attestation_id: &self.attestation_id,
            subject_agent_id: &self.subject_agent_id,
            subject_role: self.subject_role,
            subject_owner_epoch: self.subject_owner_epoch,
            attestor_agent_id: &self.attestor_agent_id,
            transaction_id: &self.transaction_id,
            receipt_checkout_hash_sha256: &self.receipt_checkout_hash_sha256,
            settlement_amount_minor: self.settlement_amount_minor,
            currency: &self.currency,
            rating_bps: self.rating_bps,
            tags: &self.tags,
            issued_at_unix: self.issued_at_unix,
            attestor_kid: &self.attestor_kid,
        }
    }

    /// Computes the deterministic 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS
    /// unsigned attestation claims.
    pub fn compute_attestation_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Sets `attestor_kid`, signs the RFC 8785 JCS unsigned claims as a detached Ed25519 JWS, and
    /// returns the 64-hex SHA-256 attestation digest.
    pub fn sign_with(&mut self, identity: &Ed25519Identity) -> Result<String, WebMcpGateError> {
        if self.rating_bps > MAX_RATING_BPS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "rating_bps ({}) exceeds maximum {MAX_RATING_BPS}",
                    self.rating_bps
                ),
            });
        }
        self.attestor_kid = identity.kid().to_string();
        self.attestor_detached_jws = identity
            .sign_detached_jws_with_typ(&self.unsigned_claims(), REPUTATION_ATTESTATION_JWS_TYP)?;
        self.compute_attestation_hash_sha256()
    }

    /// Verifies `rating_bps` bounds, non-empty `attestor_kid`, Ed25519 detached JWS signature
    /// against `attestor_vk`, and exact JOSE header `kid` alignment.
    pub fn verify_signature(&self, attestor_vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
        if self.rating_bps > MAX_RATING_BPS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "rating_bps ({}) exceeds maximum {MAX_RATING_BPS}",
                    self.rating_bps
                ),
            });
        }
        if self.attestor_kid.trim().is_empty() {
            return Err(WebMcpGateError::AttestationError(
                "ReputationAttestation attestor_kid must not be empty".to_string(),
            ));
        }
        let header = verify_detached_jws(
            &self.attestor_detached_jws,
            &self.unsigned_claims(),
            attestor_vk,
        )?;
        if header.kid != self.attestor_kid {
            return Err(WebMcpGateError::AttestationError(format!(
                "ReputationAttestation JWS header kid '{}' != attestor_kid '{}'",
                header.kid, self.attestor_kid
            )));
        }
        Ok(())
    }
}

/// Gate-issued security or compliance slash recorded directly without requiring a settled checkout
/// (e.g., immediate quarantine on `ToolRugPullDetected` or prompt/secret injection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityIncidentSlash {
    #[serde(alias = "subject_agent_id")]
    pub subject_agent_id: String,
    #[serde(alias = "subject_owner_epoch")]
    pub subject_owner_epoch: u64,
    pub tag: ReputationTag,
    #[serde(alias = "evidence_hash")]
    pub evidence_hash: String,
    #[serde(alias = "occurred_at_unix")]
    pub occurred_at_unix: u64,
}

/// Directed settlement trade edge (`buyer_agent_id -> seller_agent_id`) used for deterministic
/// 2-node and 3-node circular wash-trading cycle detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettlementEdge {
    transaction_id: String,
    buyer_agent_id: String,
    seller_agent_id: String,
    buyer_owner_epoch: Option<u64>,
    seller_owner_epoch: Option<u64>,
    amount_minor: u64,
    currency: String,
}

// ============================================================================
// 3. Anti-Sybil Pairwise Dampening, Wash-Trading Detector & `ReputationLedger`
// ============================================================================

/// Complete deterministic reputation score breakdown for an agent, exposing anti-Sybil dampening,
/// circular wash-trading diagnostics, owner-epoch isolation, and quarantine/revocation flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReputationScoreBreakdown {
    #[serde(alias = "agent_id")]
    pub agent_id: String,
    #[serde(alias = "owner_epoch")]
    pub owner_epoch: u64,
    pub score: u8,
    #[serde(alias = "kya_tier")]
    pub kya_tier: KyaVerificationTier,
    #[serde(alias = "verified_receipt_count")]
    pub verified_receipt_count: u64,
    #[serde(alias = "unique_counterparties")]
    pub unique_counterparties: u64,
    #[serde(alias = "pairwise_damped_count")]
    pub pairwise_damped_count: u64,
    #[serde(alias = "wash_trading_flagged")]
    pub wash_trading_flagged: bool,
    #[serde(alias = "wash_trading_cycles")]
    pub wash_trading_cycles: Vec<Vec<String>>,
    #[serde(alias = "security_incidents")]
    pub security_incidents: u64,
    pub quarantined: bool,
    pub revoked: bool,
}

/// Receipt-backed bilateral reputation ledger combining KYA principal bindings, ERC-8004
/// anti-transfer epochs, kill-switch revocations, Ed25519-verified attestations, direct security
/// incident slashes, and circular wash-trading cycle detection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReputationLedger {
    bindings: BTreeMap<String, AgentPrincipalBinding>,
    revoked_registry: RevokedAgentRegistry,
    attestations: Vec<ReputationAttestation>,
    seen_attestation_ids: BTreeSet<String>,
    seen_tx_subject_attestor: BTreeSet<(String, String, String)>,
    settlement_edges: BTreeMap<String, SettlementEdge>,
    security_slashes: Vec<SecurityIncidentSlash>,
    seen_slash_keys: BTreeSet<(String, ReputationTag, String)>,
}

impl ReputationLedger {
    /// Creates an empty [`ReputationLedger`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new KYA [`AgentPrincipalBinding`] after validating its 32-byte Ed25519 verifying
    /// key and non-empty principal identifiers.
    pub fn register_agent(
        &mut self,
        mut binding: AgentPrincipalBinding,
    ) -> Result<(), WebMcpGateError> {
        let (_, normalized_vk_hex) = decode_ed25519_verifying_key_hex(&binding.verifying_key_hex)?;
        binding.validate()?;
        binding.verifying_key_hex = normalized_vk_hex;

        if self.revoked_registry.is_revoked(&binding.agent_id) {
            let reason = self
                .revoked_registry
                .revocation_reason(&binding.agent_id)
                .unwrap_or("agent key revoked")
                .to_string();
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: binding.agent_id,
                reason,
            });
        }
        if self.bindings.contains_key(&binding.agent_id) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "agent '{}' is already registered; use transfer_principal_owner for key or owner rotation",
                    binding.agent_id
                ),
            });
        }

        if binding.revoked {
            let reason = binding
                .revocation_reason
                .clone()
                .unwrap_or_else(|| "registered in revoked state".to_string());
            self.revoked_registry
                .revoke_agent(binding.agent_id.clone(), reason)?;
        }

        self.bindings.insert(binding.agent_id.clone(), binding);
        Ok(())
    }

    /// Looks up the registered [`AgentPrincipalBinding`] for `agent_id`, if present.
    #[must_use]
    pub fn get_binding(&self, agent_id: &str) -> Option<&AgentPrincipalBinding> {
        self.bindings.get(agent_id)
    }

    /// Returns a read-only reference to the embedded [`RevokedAgentRegistry`].
    #[must_use]
    pub fn revoked_registry(&self) -> &RevokedAgentRegistry {
        &self.revoked_registry
    }

    /// Immediately revokes `agent_id` via the kill switch (even if not yet registered) and marks
    /// any registered [`AgentPrincipalBinding`] as revoked.
    pub fn revoke_agent(&mut self, agent_id: &str, reason: &str) -> Result<(), WebMcpGateError> {
        self.revoked_registry.revoke_agent(agent_id, reason)?;
        if let Some(binding) = self.bindings.get_mut(agent_id.trim()) {
            binding.revoked = true;
            binding.revocation_reason = Some(reason.trim().to_string());
        }
        Ok(())
    }

    /// Returns `true` if `agent_id` has been revoked via the kill switch.
    #[must_use]
    pub fn is_revoked(&self, agent_id: &str) -> bool {
        self.revoked_registry.is_revoked(agent_id)
            || self
                .bindings
                .get(agent_id.trim())
                .is_some_and(|b| b.revoked)
    }

    /// Returns the recorded revocation reason for `agent_id`, if revoked.
    #[must_use]
    pub fn revocation_reason(&self, agent_id: &str) -> Option<&str> {
        self.revoked_registry
            .revocation_reason(agent_id)
            .or_else(|| {
                self.bindings
                    .get(agent_id.trim())
                    .filter(|b| b.revoked)
                    .and_then(|b| b.revocation_reason.as_deref())
            })
    }

    /// Atomically transfers principal ownership of `agent_id` to `(new_company_id, new_vk_hex)`,
    /// incrementing `principal_owner_epoch` so all positive attestations accumulated under prior
    /// owners are isolated and discounted (ERC-8004 anti-transfer lock).
    ///
    /// Returns the newly assigned `principal_owner_epoch`.
    pub fn transfer_principal_owner(
        &mut self,
        agent_id: &str,
        new_company_id: &str,
        new_vk_hex: &str,
    ) -> Result<u64, WebMcpGateError> {
        self.ensure_not_revoked(agent_id)?;
        if new_company_id.trim().is_empty() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "transfer_principal_owner requires non-empty new_company_id".to_string(),
            });
        }
        let (_, normalized_vk_hex) = decode_ed25519_verifying_key_hex(new_vk_hex)?;

        let binding = self.bindings.get_mut(agent_id).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("cannot transfer unregistered agent '{agent_id}'"),
            }
        })?;

        let next_epoch = binding
            .principal_owner_epoch
            .checked_add(1)
            .ok_or_else(|| WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("principal_owner_epoch overflow for agent '{agent_id}'"),
            })?;
        binding.principal_owner_epoch = next_epoch;
        binding.principal_company_id = new_company_id.trim().to_string();
        binding.verifying_key_hex = normalized_vk_hex;
        Ok(next_epoch)
    }

    fn ensure_not_revoked(&self, agent_id: &str) -> Result<(), WebMcpGateError> {
        if let Some(reason) = self.revocation_reason(agent_id) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: agent_id.to_string(),
                reason: reason.to_string(),
            });
        }
        if self.is_revoked(agent_id) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: agent_id.to_string(),
                reason: "agent key revoked".to_string(),
            });
        }
        Ok(())
    }

    /// **Rule #1: No Verified Settlement Receipt, No Reputation.**
    ///
    /// Verifies and records a receipt-backed [`ReputationAttestation`] against a settled AP2/UCP
    /// [`SalesSettlementReceipt`], enforcing:
    /// 1. Neither subject nor attestor is revoked (`AgentKeyRevoked`).
    /// 2. Zero self-rating (`subject_agent_id != attestor_agent_id`).
    /// 3. Subject is registered and `subject_owner_epoch` matches its active `principal_owner_epoch`.
    /// 4. Exact binding to `receipt` (`transaction_id`, `checkout_hash_sha256`,
    ///    `total_amount_minor`, `currency`, admitted audit receipt, and buyer/merchant party match).
    /// 5. Zero duplicate `(transaction_id, subject_agent_id, attestor_agent_id)` or `attestation_id`.
    /// 6. Valid Ed25519 detached JWS signature verified against `attestor_vk` (and matching the
    ///    registered KYA public key when the attestor is registered).
    pub fn record_receipt_backed_attestation(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        attestor_vk: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        // 1. Structural & non-empty identifier bounds.
        if attestation.attestation_id.trim().is_empty()
            || attestation.subject_agent_id.trim().is_empty()
            || attestation.attestor_agent_id.trim().is_empty()
            || attestation.transaction_id.trim().is_empty()
            || attestation.receipt_checkout_hash_sha256.trim().is_empty()
            || attestation.currency.trim().is_empty()
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason:
                    "ReputationAttestation missing required identifier, receipt hash, or currency"
                        .to_string(),
            });
        }
        if attestation.rating_bps > MAX_RATING_BPS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "ReputationAttestation rating_bps ({}) exceeds maximum {MAX_RATING_BPS}",
                    attestation.rating_bps
                ),
            });
        }
        if attestation.settlement_amount_minor == 0 || receipt.total_amount_minor == 0 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "zero-value settlement cannot mint reputation".to_string(),
            });
        }

        // 2. Kill-switch check on both subject and attestor.
        self.ensure_not_revoked(&attestation.subject_agent_id)?;
        self.ensure_not_revoked(&attestation.attestor_agent_id)?;

        // 3. Zero self-rating invariant.
        if attestation.subject_agent_id.trim() == attestation.attestor_agent_id.trim() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "self-rating rejected: subject_agent_id '{}' == attestor_agent_id",
                    attestation.subject_agent_id
                ),
            });
        }

        // 4. Subject KYA registration & active ERC-8004 principal_owner_epoch check.
        let subject_binding = self
            .bindings
            .get(&attestation.subject_agent_id)
            .ok_or_else(|| WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "subject agent '{}' is not registered in ReputationLedger",
                    attestation.subject_agent_id
                ),
            })?;
        if attestation.subject_owner_epoch != subject_binding.principal_owner_epoch {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "stale or mismatched subject_owner_epoch for '{}': attestation epoch {}, active epoch {}",
                    attestation.subject_agent_id,
                    attestation.subject_owner_epoch,
                    subject_binding.principal_owner_epoch
                ),
            });
        }

        // If attestor is also registered, enforce key pinning against its KYA verifying key.
        if let Some(attestor_binding) = self.bindings.get(&attestation.attestor_agent_id) {
            let registered_vk = attestor_binding.verifying_key_bytes()?;
            if &registered_vk != attestor_vk {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "attestor '{}' verifying key does not match registered KYA binding",
                        attestation.attestor_agent_id
                    ),
                });
            }
        }

        // 5. Strict receipt binding verification (no receipt match -> no reputation).
        if !receipt.audit_receipt.admitted {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "cannot record reputation against a non-admitted SalesSettlementReceipt"
                    .to_string(),
            });
        }
        if attestation.transaction_id != receipt.transaction_id {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation transaction_id '{}' != receipt transaction_id '{}'",
                    attestation.transaction_id, receipt.transaction_id
                ),
            });
        }
        if attestation.receipt_checkout_hash_sha256 != receipt.checkout_hash_sha256 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation receipt_checkout_hash_sha256 '{}' != receipt checkout_hash_sha256 '{}'",
                    attestation.receipt_checkout_hash_sha256, receipt.checkout_hash_sha256
                ),
            });
        }
        if attestation.settlement_amount_minor != receipt.total_amount_minor {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation settlement_amount_minor ({}) != receipt total_amount_minor ({})",
                    attestation.settlement_amount_minor, receipt.total_amount_minor
                ),
            });
        }
        if attestation.currency != receipt.currency {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation currency '{}' != receipt currency '{}'",
                    attestation.currency, receipt.currency
                ),
            });
        }

        // Party-to-role alignment prevents unrelated third parties from hijacking a receipt.
        match attestation.subject_role {
            ReputationRole::Seller => {
                if attestation.subject_agent_id != receipt.merchant_id
                    || attestation.attestor_agent_id != receipt.buyer_agent_id
                {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "Seller attestation party mismatch: expected subject='{}' attestor='{}', got subject='{}' attestor='{}'",
                            receipt.merchant_id,
                            receipt.buyer_agent_id,
                            attestation.subject_agent_id,
                            attestation.attestor_agent_id
                        ),
                    });
                }
            }
            ReputationRole::Buyer => {
                if attestation.subject_agent_id != receipt.buyer_agent_id
                    || attestation.attestor_agent_id != receipt.merchant_id
                {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "Buyer attestation party mismatch: expected subject='{}' attestor='{}', got subject='{}' attestor='{}'",
                            receipt.buyer_agent_id,
                            receipt.merchant_id,
                            attestation.subject_agent_id,
                            attestation.attestor_agent_id
                        ),
                    });
                }
            }
        }

        // 6. Zero duplicate attestation per `(transaction_id, subject_agent_id, attestor_agent_id)`
        //    and globally unique `attestation_id`.
        if self
            .seen_attestation_ids
            .contains(&attestation.attestation_id)
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate attestation_id '{}' rejected",
                    attestation.attestation_id
                ),
            });
        }
        let dedup_key = (
            attestation.transaction_id.clone(),
            attestation.subject_agent_id.clone(),
            attestation.attestor_agent_id.clone(),
        );
        if self.seen_tx_subject_attestor.contains(&dedup_key) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate reputation attestation for transaction '{}' (subject='{}', attestor='{}')",
                    attestation.transaction_id,
                    attestation.subject_agent_id,
                    attestation.attestor_agent_id
                ),
            });
        }

        // 7. Cryptographic Ed25519 detached JWS verification over unsigned attestation claims.
        attestation.verify_signature(attestor_vk)?;

        // 8. Commit attestation and directed settlement edge `(buyer -> seller)` for cycle analysis.
        self.seen_attestation_ids
            .insert(attestation.attestation_id.clone());
        self.seen_tx_subject_attestor.insert(dedup_key);

        let buyer_owner_epoch = self
            .bindings
            .get(&receipt.buyer_agent_id)
            .map(|b| b.principal_owner_epoch);
        let seller_owner_epoch = self
            .bindings
            .get(&receipt.merchant_id)
            .map(|b| b.principal_owner_epoch);
        self.settlement_edges
            .entry(receipt.transaction_id.clone())
            .or_insert_with(|| SettlementEdge {
                transaction_id: receipt.transaction_id.clone(),
                buyer_agent_id: receipt.buyer_agent_id.clone(),
                seller_agent_id: receipt.merchant_id.clone(),
                buyer_owner_epoch,
                seller_owner_epoch,
                amount_minor: receipt.total_amount_minor,
                currency: receipt.currency.clone(),
            });

        self.attestations.push(attestation);
        Ok(())
    }

    /// Immediately records a gate-issued security or compliance slash against `subject_agent_id`
    /// without requiring a settled checkout (e.g. mid-session `ToolRugPullDetected` or zero-raw-secret /
    /// prompt injection).
    pub fn record_security_incident_slash(
        &mut self,
        subject_agent_id: &str,
        tag: ReputationTag,
        evidence_hash: &str,
        occurred_at_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if subject_agent_id.trim().is_empty() || evidence_hash.trim().is_empty() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "record_security_incident_slash requires non-empty subject_agent_id and evidence_hash"
                    .to_string(),
            });
        }
        if !tag.is_negative() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "record_security_incident_slash requires a negative/slashable tag, got {tag:?}"
                ),
            });
        }

        let dedup_key = (
            subject_agent_id.trim().to_string(),
            tag,
            evidence_hash.trim().to_string(),
        );
        if self.seen_slash_keys.contains(&dedup_key) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate security incident slash for '{}' ({tag:?}, evidence='{}')",
                    subject_agent_id, evidence_hash
                ),
            });
        }

        let subject_owner_epoch = self
            .bindings
            .get(subject_agent_id.trim())
            .map_or(0, |b| b.principal_owner_epoch);

        self.seen_slash_keys.insert(dedup_key);
        self.security_slashes.push(SecurityIncidentSlash {
            subject_agent_id: subject_agent_id.trim().to_string(),
            subject_owner_epoch,
            tag,
            evidence_hash: evidence_hash.trim().to_string(),
            occurred_at_unix,
        });
        Ok(())
    }

    /// Returns all recorded verified attestations in insertion order.
    #[must_use]
    pub fn attestations(&self) -> &[ReputationAttestation] {
        &self.attestations
    }

    /// Returns all recorded gate-issued security slashes.
    #[must_use]
    pub fn security_slashes(&self) -> &[SecurityIncidentSlash] {
        &self.security_slashes
    }

    /// Detects 2-node reciprocal wash-trading loops (`A -> B` and `B -> A` with similar amounts in
    /// the same currency) and 3-node circular rings (`A -> B -> C -> A` in the same currency)
    /// involving `subject_agent_id` in its active `owner_epoch`.
    ///
    /// Returns `(canonical_cycles, circular_transaction_ids)`.
    fn detect_wash_trading_for_agent(
        &self,
        subject_agent_id: &str,
        subject_owner_epoch: u64,
    ) -> (Vec<Vec<String>>, BTreeSet<String>) {
        // Filter edges so any edge directly touching `subject_agent_id` belongs to its current
        // `owner_epoch` (preserving ERC-8004 epoch isolation on ownership transfers).
        let active_edges: Vec<&SettlementEdge> = self
            .settlement_edges
            .values()
            .filter(|edge| {
                let buyer_ok = edge.buyer_agent_id != subject_agent_id
                    || edge.buyer_owner_epoch.unwrap_or(0) == subject_owner_epoch;
                let seller_ok = edge.seller_agent_id != subject_agent_id
                    || edge.seller_owner_epoch.unwrap_or(0) == subject_owner_epoch;
                buyer_ok && seller_ok
            })
            .collect();

        let mut cycles: BTreeSet<Vec<String>> = BTreeSet::new();
        let mut circular_tx_ids: BTreeSet<String> = BTreeSet::new();

        // Index edges by `(currency, buyer, seller)` for deterministic O(E) lookups.
        let mut by_pair: BTreeMap<(&str, &str, &str), Vec<&SettlementEdge>> = BTreeMap::new();
        let mut outgoing_by_currency: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();

        for edge in &active_edges {
            by_pair
                .entry((
                    edge.currency.as_str(),
                    edge.buyer_agent_id.as_str(),
                    edge.seller_agent_id.as_str(),
                ))
                .or_default()
                .push(edge);
            outgoing_by_currency
                .entry((edge.currency.as_str(), edge.buyer_agent_id.as_str()))
                .or_default()
                .insert(edge.seller_agent_id.as_str());
        }

        // 1. Detect 2-node reciprocal loops (`A -> B` and `B -> A` with similar amounts in same currency).
        for (&(currency, a, b), edges_ab) in &by_pair {
            if a == b || (a != subject_agent_id && b != subject_agent_id) {
                continue;
            }
            if let Some(edges_ba) = by_pair.get(&(currency, b, a)) {
                let mut found_similar = false;
                for e_ab in edges_ab {
                    for e_ba in edges_ba {
                        if amounts_within_wash_tolerance(e_ab.amount_minor, e_ba.amount_minor) {
                            found_similar = true;
                            circular_tx_ids.insert(e_ab.transaction_id.clone());
                            circular_tx_ids.insert(e_ba.transaction_id.clone());
                        }
                    }
                }
                if found_similar {
                    cycles.insert(canonicalize_cycle(&[a, b]));
                }
            }
        }

        // 2. Detect 3-node circular rings (`A -> B -> C -> A` in the same currency) involving `subject`.
        for (&(currency, a), b_targets) in &outgoing_by_currency {
            if a != subject_agent_id {
                continue;
            }
            for &b in b_targets {
                if b == a {
                    continue;
                }
                let Some(c_targets) = outgoing_by_currency.get(&(currency, b)) else {
                    continue;
                };
                for &c in c_targets {
                    if c == a || c == b {
                        continue;
                    }
                    let closes_ring = outgoing_by_currency
                        .get(&(currency, c))
                        .is_some_and(|back| back.contains(a));
                    if closes_ring {
                        cycles.insert(canonicalize_cycle(&[a, b, c]));
                        for pair in [(a, b), (b, c), (c, a)] {
                            if let Some(edges) = by_pair.get(&(currency, pair.0, pair.1)) {
                                for edge in edges {
                                    circular_tx_ids.insert(edge.transaction_id.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        (cycles.into_iter().collect(), circular_tx_ids)
    }

    /// Computes the full deterministic [`ReputationScoreBreakdown`] for `agent_id` in pure integer
    /// arithmetic (`0..=100`).
    #[must_use]
    pub fn compute_score_breakdown(&self, agent_id: &str) -> ReputationScoreBreakdown {
        let binding = self.bindings.get(agent_id);
        let owner_epoch = binding.map_or(0, |b| b.principal_owner_epoch);
        let kya_tier = binding.map_or(KyaVerificationTier::Unverified, |b| b.kya_tier);
        let revoked = self.is_revoked(agent_id);

        let (wash_trading_cycles, circular_tx_ids) =
            self.detect_wash_trading_for_agent(agent_id, owner_epoch);
        let wash_trading_flagged = !wash_trading_cycles.is_empty();

        // Collect all attestations targeting `agent_id`, sorted deterministically by
        // `(issued_at_unix, attestation_id)`.
        let mut subject_attestations: Vec<&ReputationAttestation> = self
            .attestations
            .iter()
            .filter(|att| att.subject_agent_id == agent_id)
            .collect();
        subject_attestations.sort_by(|a, b| {
            a.issued_at_unix
                .cmp(&b.issued_at_unix)
                .then_with(|| a.attestation_id.cmp(&b.attestation_id))
        });

        let mut verified_receipt_txs: BTreeSet<&str> = BTreeSet::new();
        let mut unique_counterparties_set: BTreeSet<&str> = BTreeSet::new();
        let mut pair_counts: BTreeMap<&str, u64> = BTreeMap::new();
        let mut pairwise_damped_count: u64 = 0;

        let mut positive_scaled: i64 = 0;
        let mut negative_rating_scaled: i64 = 0;
        let mut penalty_points: i64 = 0;
        let mut security_incidents: u64 = 0;
        let mut quarantined = false;

        for att in subject_attestations {
            let in_current_epoch = att.subject_owner_epoch == owner_epoch;

            // Security violations persist across ownership epochs so bad actors cannot launder
            // rug-pulls or prompt injections via `transfer_principal_owner`.
            for &tag in &att.tags {
                if tag.is_security_quarantine_tag() {
                    quarantined = true;
                    security_incidents = security_incidents.saturating_add(1);
                    penalty_points = penalty_points.saturating_add(tag.penalty_points());
                } else if in_current_epoch && tag.is_negative() {
                    penalty_points = penalty_points.saturating_add(tag.penalty_points());
                }
            }

            if !in_current_epoch {
                continue;
            }

            verified_receipt_txs.insert(att.transaction_id.as_str());

            let is_circular = circular_tx_ids.contains(&att.transaction_id);
            let has_negative_tag = att.tags.iter().any(|t| t.is_negative());

            if att.rating_bps < NEUTRAL_RATING_BPS {
                // Negative ratings always apply at full weight (never damped or skipped).
                let deficit = i64::from(NEUTRAL_RATING_BPS) - i64::from(att.rating_bps);
                negative_rating_scaled =
                    negative_rating_scaled.saturating_add(deficit.saturating_mul(200));
            } else if !is_circular && !has_negative_tag {
                unique_counterparties_set.insert(att.attestor_agent_id.as_str());
                let count_entry = pair_counts
                    .entry(att.attestor_agent_id.as_str())
                    .or_insert(0);
                *count_entry = count_entry.saturating_add(1);
                let occurrence = *count_entry;
                if occurrence >= 2 {
                    pairwise_damped_count = pairwise_damped_count.saturating_add(1);
                }

                if att.rating_bps > NEUTRAL_RATING_BPS {
                    let surplus = i64::from(att.rating_bps) - i64::from(NEUTRAL_RATING_BPS);
                    let weight_pct = pairwise_sybil_weight_pct(occurrence);
                    let contrib = surplus.saturating_mul(weight_pct).saturating_mul(2);
                    positive_scaled = positive_scaled.saturating_add(contrib);
                }
            }
        }

        // Apply direct gate-issued security/compliance slashes.
        for slash in &self.security_slashes {
            if slash.subject_agent_id != agent_id {
                continue;
            }
            if slash.tag.is_security_quarantine_tag() {
                quarantined = true;
                security_incidents = security_incidents.saturating_add(1);
                penalty_points = penalty_points.saturating_add(slash.tag.penalty_points());
            } else if slash.subject_owner_epoch == owner_epoch {
                penalty_points = penalty_points.saturating_add(slash.tag.penalty_points());
            }
        }

        if wash_trading_flagged {
            penalty_points = penalty_points.saturating_add(PENALTY_WASH_TRADING);
        }

        let positive_points = positive_scaled / SCORE_UNIT_SCALE;
        let negative_rating_points = negative_rating_scaled / SCORE_UNIT_SCALE;

        let raw_score = i64::from(kya_tier.base_prior_score())
            .saturating_add(positive_points)
            .saturating_sub(negative_rating_points)
            .saturating_sub(penalty_points);

        let score = if revoked {
            0
        } else {
            u8::try_from(raw_score.clamp(0, 100)).unwrap_or(0)
        };

        ReputationScoreBreakdown {
            agent_id: agent_id.to_string(),
            owner_epoch,
            score,
            kya_tier,
            verified_receipt_count: u64::try_from(verified_receipt_txs.len()).unwrap_or(u64::MAX),
            unique_counterparties: u64::try_from(unique_counterparties_set.len())
                .unwrap_or(u64::MAX),
            pairwise_damped_count,
            wash_trading_flagged,
            wash_trading_cycles,
            security_incidents,
            quarantined,
            revoked,
        }
    }
}

// ============================================================================
// 4. Dynamic Commerce Policy Gates (`ReputationTrustPolicy`)
// ============================================================================

/// Dynamic commerce policy mapping verified buyer and seller [`ReputationScoreBreakdown`] metrics
/// to autonomous HNP authorization, HITL escalation, hard blocks, and `InvoiceNetTerms` credit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReputationTrustPolicy {
    #[serde(alias = "min_seller_score_for_hnp")]
    pub min_seller_score_for_hnp: u8,
    #[serde(alias = "min_seller_unique_buyers_for_hnp")]
    pub min_seller_unique_buyers_for_hnp: u64,
    #[serde(alias = "min_seller_score_for_hitl_allowed")]
    pub min_seller_score_for_hitl_allowed: u8,
    #[serde(alias = "min_buyer_score_for_net_terms")]
    pub min_buyer_score_for_net_terms: u8,
    #[serde(alias = "min_buyer_unique_sellers_for_net_terms")]
    pub min_buyer_unique_sellers_for_net_terms: u64,
    #[serde(alias = "max_autonomous_discount_for_unverified_buyer_bps")]
    pub max_autonomous_discount_for_unverified_buyer_bps: u16,
}

impl Default for ReputationTrustPolicy {
    fn default() -> Self {
        Self {
            min_seller_score_for_hnp: 80,
            min_seller_unique_buyers_for_hnp: 3,
            min_seller_score_for_hitl_allowed: 30,
            min_buyer_score_for_net_terms: 80,
            min_buyer_unique_sellers_for_net_terms: 2,
            max_autonomous_discount_for_unverified_buyer_bps: 300,
        }
    }
}

/// Policy decision returned when evaluating a Seller agent for a Buyer's checkout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum SellerTrustDecision {
    /// Seller meets score, counterparty diversity, and integrity gates for autonomous HNP.
    AllowAutonomousHnp {
        score: u8,
        ceiling_multiplier_bps: u16,
    },
    /// Seller is not blocked, but explicit Human-In-The-Loop approval is required.
    RequireHitlApproval { score: u8, reason: String },
    /// Seller is quarantined or below minimum trust threshold and MUST be blocked.
    BlockSeller { score: u8, reason: String },
}

/// Policy decision returned when evaluating a Buyer agent's payment rail & credit eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum BuyerCreditDecision {
    /// Buyer has sufficient verified settlement history and diversity to unlock `InvoiceNetTerms`
    /// and standard negotiated discount bands.
    UnlockNetTermsAndDiscounts { score: u8, max_net_days: u16 },
    /// Buyer is permitted to transact only via upfront rails (Card / ACH / USDC x402) and cannot
    /// receive net-terms credit.
    RequireUpfrontRailOnly { score: u8, reason: String },
    /// Buyer is quarantined or below minimum trust threshold and MUST be blocked.
    BlockBuyer { score: u8, reason: String },
}

impl ReputationTrustPolicy {
    /// Derives a [`ReputationTrustPolicy`] synchronized with [`GovernanceYamlRules`] thresholds.
    #[must_use]
    pub fn from_governance_yaml(rules: &GovernanceYamlRules) -> Self {
        let defaults = Self::default();
        Self {
            min_seller_score_for_hnp: rules.min_seller_reputation_for_hnp,
            min_seller_unique_buyers_for_hnp: defaults.min_seller_unique_buyers_for_hnp,
            min_seller_score_for_hitl_allowed: defaults.min_seller_score_for_hitl_allowed,
            min_buyer_score_for_net_terms: rules.min_buyer_reputation_for_net_terms,
            min_buyer_unique_sellers_for_net_terms: defaults.min_buyer_unique_sellers_for_net_terms,
            max_autonomous_discount_for_unverified_buyer_bps: rules
                .max_autonomous_discount_bps
                .min(defaults.max_autonomous_discount_for_unverified_buyer_bps),
        }
    }

    /// Evaluates whether a Buyer may transact with `seller_id` autonomously (`proposed_hnp = true`),
    /// must pause for HITL approval, or must block the Seller altogether.
    ///
    /// Fails closed with [`WebMcpGateError::AgentKeyRevoked`] if the Seller's KYA key is revoked.
    pub fn evaluate_seller_for_buyer(
        &self,
        seller_id: &str,
        proposed_hnp: bool,
        ledger: &ReputationLedger,
    ) -> Result<SellerTrustDecision, WebMcpGateError> {
        if seller_id.trim().is_empty() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "seller_id must not be empty".to_string(),
            });
        }
        ledger.ensure_not_revoked(seller_id)?;

        let breakdown = ledger.compute_score_breakdown(seller_id);
        if breakdown.quarantined {
            return Ok(SellerTrustDecision::BlockSeller {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' is quarantined due to {} security violation incident(s)",
                    seller_id, breakdown.security_incidents
                ),
            });
        }
        if breakdown.score < self.min_seller_score_for_hitl_allowed {
            return Ok(SellerTrustDecision::BlockSeller {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' score {} is below minimum HITL-allowed floor {}",
                    seller_id, breakdown.score, self.min_seller_score_for_hitl_allowed
                ),
            });
        }
        if breakdown.wash_trading_flagged {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' flagged for circular wash-trading ({} cycle(s)); autonomous HNP blocked",
                    seller_id,
                    breakdown.wash_trading_cycles.len()
                ),
            });
        }

        if !proposed_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: "human-present checkout requested; HITL confirmation required".to_string(),
            });
        }

        if breakdown.score < self.min_seller_score_for_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' score {} is below autonomous HNP threshold {}",
                    seller_id, breakdown.score, self.min_seller_score_for_hnp
                ),
            });
        }
        if breakdown.unique_counterparties < self.min_seller_unique_buyers_for_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' unique verified buyers ({}) is below minimum {} required for autonomous HNP",
                    seller_id,
                    breakdown.unique_counterparties,
                    self.min_seller_unique_buyers_for_hnp
                ),
            });
        }

        let ceiling_multiplier_bps = if breakdown.score >= 95
            && breakdown.kya_tier >= KyaVerificationTier::VerifiedEnterpriseKyb
        {
            15_000
        } else if breakdown.score >= 90 {
            12_500
        } else {
            10_000
        };

        Ok(SellerTrustDecision::AllowAutonomousHnp {
            score: breakdown.score,
            ceiling_multiplier_bps,
        })
    }

    /// Evaluates whether a Seller may extend `InvoiceNetTerms` / full negotiated discounts to
    /// `buyer_id`, must require an upfront payment rail only, or must block the Buyer altogether.
    ///
    /// Fails closed with [`WebMcpGateError::AgentKeyRevoked`] if the Buyer's KYA key is revoked.
    pub fn evaluate_buyer_for_seller(
        &self,
        buyer_id: &str,
        requested_rail: SalesPaymentRail,
        ledger: &ReputationLedger,
    ) -> Result<BuyerCreditDecision, WebMcpGateError> {
        if buyer_id.trim().is_empty() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "buyer_id must not be empty".to_string(),
            });
        }
        ledger.ensure_not_revoked(buyer_id)?;

        let breakdown = ledger.compute_score_breakdown(buyer_id);
        if breakdown.quarantined {
            return Ok(BuyerCreditDecision::BlockBuyer {
                score: breakdown.score,
                reason: format!(
                    "buyer '{}' is quarantined due to {} security violation incident(s)",
                    buyer_id, breakdown.security_incidents
                ),
            });
        }
        if breakdown.score < self.min_seller_score_for_hitl_allowed {
            return Ok(BuyerCreditDecision::BlockBuyer {
                score: breakdown.score,
                reason: format!(
                    "buyer '{}' score {} is below minimum allowed trust floor {}",
                    buyer_id, breakdown.score, self.min_seller_score_for_hitl_allowed
                ),
            });
        }
        if breakdown.wash_trading_flagged {
            return Ok(BuyerCreditDecision::RequireUpfrontRailOnly {
                score: breakdown.score,
                reason: format!(
                    "buyer '{}' flagged for circular wash-trading ({} cycle(s)); net-terms credit denied",
                    buyer_id,
                    breakdown.wash_trading_cycles.len()
                ),
            });
        }

        let qualifies_for_net_terms = breakdown.score >= self.min_buyer_score_for_net_terms
            && breakdown.unique_counterparties >= self.min_buyer_unique_sellers_for_net_terms;

        if qualifies_for_net_terms {
            let max_net_days = if breakdown.score >= 90
                && breakdown.kya_tier >= KyaVerificationTier::VerifiedEnterpriseKyb
            {
                60
            } else {
                30
            };
            return Ok(BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                score: breakdown.score,
                max_net_days,
            });
        }

        let reason = if breakdown.score < self.min_buyer_score_for_net_terms {
            format!(
                "buyer '{}' score {} is below net-terms threshold {} (requested rail: {:?}); upfront rail required",
                buyer_id, breakdown.score, self.min_buyer_score_for_net_terms, requested_rail
            )
        } else {
            format!(
                "buyer '{}' unique verified sellers ({}) is below minimum {} for net-terms credit (requested rail: {:?}); upfront rail required",
                buyer_id,
                breakdown.unique_counterparties,
                self.min_buyer_unique_sellers_for_net_terms,
                requested_rail
            )
        };

        Ok(BuyerCreditDecision::RequireUpfrontRailOnly {
            score: breakdown.score,
            reason,
        })
    }

    /// Computes the effective autonomous discount ceiling (in bps) for `buyer_id`, clamping
    /// `Unverified` buyers to `max_autonomous_discount_for_unverified_buyer_bps`.
    #[must_use]
    pub fn effective_max_autonomous_discount_bps(
        &self,
        buyer_id: &str,
        default_max_discount_bps: u16,
        ledger: &ReputationLedger,
    ) -> u16 {
        let breakdown = ledger.compute_score_breakdown(buyer_id);
        if breakdown.revoked || breakdown.quarantined {
            return 0;
        }
        if !breakdown.kya_tier.is_verified() {
            return default_max_discount_bps
                .min(self.max_autonomous_discount_for_unverified_buyer_bps);
        }
        default_max_discount_bps
    }

    /// Fail-closed helper asserting that `agent_id` is neither revoked nor quarantined and meets
    /// `min_required`, returning [`WebMcpGateError::ReputationInsufficient`] otherwise.
    pub fn require_minimum_reputation(
        &self,
        agent_id: &str,
        min_required: u8,
        ledger: &ReputationLedger,
    ) -> Result<ReputationScoreBreakdown, WebMcpGateError> {
        ledger.ensure_not_revoked(agent_id)?;
        let breakdown = ledger.compute_score_breakdown(agent_id);
        if breakdown.quarantined {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: agent_id.to_string(),
                score: breakdown.score,
                min_required,
                reason: format!(
                    "agent is quarantined after {} security violation incident(s)",
                    breakdown.security_incidents
                ),
            });
        }
        if breakdown.score < min_required {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: agent_id.to_string(),
                score: breakdown.score,
                min_required,
                reason: format!(
                    "computed score {} < required minimum {}",
                    breakdown.score, min_required
                ),
            });
        }
        Ok(breakdown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{Ed25519Identity, SignedAuditReceipt};
    use serde_json::json;

    fn derive_identity(label: &str) -> Ed25519Identity {
        let seed = [0xA7_u8; 32];
        Ed25519Identity::derive_scoped("webmcp-gate.reputation.test.v1", label, &seed)
    }

    fn make_binding(
        agent_id: &str,
        company_id: &str,
        kya_tier: KyaVerificationTier,
        identity: &Ed25519Identity,
    ) -> AgentPrincipalBinding {
        AgentPrincipalBinding {
            agent_id: agent_id.to_string(),
            verifying_key_hex: identity.verifying_key_hex(),
            principal_company_id: company_id.to_string(),
            principal_owner_epoch: 1,
            kya_tier,
            a2a_card_url: Some(format!(
                "https://{company_id}.example.com/.well-known/agent.json"
            )),
            mcp_endpoint: Some(format!("https://{company_id}.example.com/mcp")),
            x402_address: Some("0x1111111111111111111111111111111111111111".to_string()),
            created_at_unix: 1_700_000_000,
            revoked: false,
            revocation_reason: None,
        }
    }

    fn make_settlement_receipt(
        tx_id: &str,
        buyer_agent_id: &str,
        merchant_id: &str,
        amount_minor: u64,
        currency: &str,
        gate_signer: &Ed25519Identity,
    ) -> Result<SalesSettlementReceipt, WebMcpGateError> {
        let checkout_hash = jcs_sha256_hex(&json!({
            "tx": tx_id,
            "buyer": buyer_agent_id,
            "merchant": merchant_id,
            "amountMinor": amount_minor,
            "currency": currency,
        }))?;
        let intent_hash = jcs_sha256_hex(&json!({ "intentFor": tx_id }))?;
        let payment_hash = jcs_sha256_hex(&json!({ "paymentFor": tx_id }))?;
        let audit_receipt = SignedAuditReceipt::seal_json_and_sign(
            "invoke_gated_sales_tool",
            buyer_agent_id,
            "https://seller.example.com",
            Some("complete_checkout"),
            false,
            true,
            &json!({ "transactionId": tx_id, "amountMinor": amount_minor }),
            None,
            gate_signer,
        )?;
        Ok(SalesSettlementReceipt {
            transaction_id: tx_id.to_string(),
            intent_hash_sha256: intent_hash,
            checkout_hash_sha256: checkout_hash,
            payment_hash_sha256: payment_hash,
            hitl_ticket_hash_sha256: None,
            merchant_id: merchant_id.to_string(),
            merchant_origin: "https://seller.example.com".to_string(),
            buyer_agent_id: buyer_agent_id.to_string(),
            buyer_company_id: "buyer_corp".to_string(),
            state_version: 1,
            total_amount_minor: amount_minor,
            currency: currency.to_string(),
            payment_rail: SalesPaymentRail::CardNetworkAp2,
            idempotency_key: format!("idem-{tx_id}"),
            human_present: false,
            audit_receipt,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_attestation(
        attestation_id: &str,
        subject_agent_id: &str,
        subject_role: ReputationRole,
        subject_owner_epoch: u64,
        attestor_agent_id: &str,
        receipt: &SalesSettlementReceipt,
        rating_bps: u16,
        tags: Vec<ReputationTag>,
        issued_at_unix: u64,
        attestor_identity: &Ed25519Identity,
    ) -> Result<ReputationAttestation, WebMcpGateError> {
        let mut att = ReputationAttestation {
            attestation_id: attestation_id.to_string(),
            subject_agent_id: subject_agent_id.to_string(),
            subject_role,
            subject_owner_epoch,
            attestor_agent_id: attestor_agent_id.to_string(),
            transaction_id: receipt.transaction_id.clone(),
            receipt_checkout_hash_sha256: receipt.checkout_hash_sha256.clone(),
            settlement_amount_minor: receipt.total_amount_minor,
            currency: receipt.currency.clone(),
            rating_bps,
            tags,
            issued_at_unix,
            attestor_kid: String::new(),
            attestor_detached_jws: String::new(),
        };
        att.sign_with(attestor_identity)?;
        Ok(att)
    }

    #[test]
    fn kya_tiers_assign_deterministic_priors_and_kill_switch_revokes_immediately()
    -> Result<(), WebMcpGateError> {
        assert_eq!(KyaVerificationTier::Unverified.base_prior_score(), 35);
        assert_eq!(
            KyaVerificationTier::DomainVerifiedDidWeb.base_prior_score(),
            50
        );
        assert_eq!(
            KyaVerificationTier::VerifiedEnterpriseKyb.base_prior_score(),
            60
        );
        assert_eq!(
            KyaVerificationTier::NetworkTokenizedTap.base_prior_score(),
            65
        );

        let mut ledger = ReputationLedger::new();
        let seller_id = derive_identity("seller-kya-1");
        let binding = make_binding(
            "did:web:seller.example.com",
            "seller_corp",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &seller_id,
        );
        assert_eq!(binding.binding_jcs_blake3()?.len(), 64);
        ledger.register_agent(binding)?;

        let pre = ledger.compute_score_breakdown("did:web:seller.example.com");
        assert_eq!(pre.score, 60);
        assert!(!pre.revoked);
        assert_eq!(pre.owner_epoch, 1);

        // Kill-switch revocation immediately zeroes score and blocks evaluation with AgentKeyRevoked.
        ledger.revoke_agent("did:web:seller.example.com", "compromised Ed25519 key")?;
        assert!(ledger.is_revoked("did:web:seller.example.com"));
        let post = ledger.compute_score_breakdown("did:web:seller.example.com");
        assert_eq!(post.score, 0);
        assert!(post.revoked);

        let policy = ReputationTrustPolicy::default();
        assert!(matches!(
            policy.evaluate_seller_for_buyer("did:web:seller.example.com", true, &ledger),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "did:web:seller.example.com",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            ),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        Ok(())
    }

    #[test]
    fn receipt_backed_attestation_verifies_valid_and_rejects_tampered_self_and_duplicate()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let gate = derive_identity("gate");
        let buyer = derive_identity("buyer-1");
        let seller = derive_identity("seller-1");
        let rogue = derive_identity("rogue-signer");

        ledger.register_agent(make_binding(
            "buyer-1",
            "buyer_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer,
        ))?;
        ledger.register_agent(make_binding(
            "seller-1",
            "seller_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller,
        ))?;

        let receipt =
            make_settlement_receipt("tx-001", "buyer-1", "seller-1", 12_500, "USD", &gate)?;

        // 1. Self-rating rejected.
        let self_att = make_signed_attestation(
            "att-self",
            "seller-1",
            ReputationRole::Seller,
            1,
            "seller-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &seller,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                self_att,
                &receipt,
                &seller.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 2. Mismatched checkout hash rejected.
        let mut bad_hash_att = make_signed_attestation(
            "att-bad-hash",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &buyer,
        )?;
        bad_hash_att.receipt_checkout_hash_sha256 = "0".repeat(64);
        bad_hash_att.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                bad_hash_att,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 3. Mismatched amount rejected.
        let mut bad_amt_att = make_signed_attestation(
            "att-bad-amt",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &buyer,
        )?;
        bad_amt_att.settlement_amount_minor = 99_999;
        bad_amt_att.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                bad_amt_att,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 4. Tampered signature rejected.
        let mut tampered_sig = make_signed_attestation(
            "att-bad-sig",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &rogue,
        )?;
        tampered_sig.attestor_kid = buyer.kid().to_string();
        assert!(
            ledger
                .record_receipt_backed_attestation(
                    tampered_sig,
                    &receipt,
                    &buyer.verifying_key_bytes()
                )
                .is_err()
        );

        // 5. Valid bilateral attestations (Buyer -> Seller AND Seller -> Buyer on same tx) succeed!
        let valid_for_seller = make_signed_attestation(
            "att-tx1-seller",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![
                ReputationTag::FulfillmentOnTime,
                ReputationTag::PriceIntegrity,
            ],
            1_700_000_100,
            &buyer,
        )?;
        ledger.record_receipt_backed_attestation(
            valid_for_seller,
            &receipt,
            &buyer.verifying_key_bytes(),
        )?;

        let valid_for_buyer = make_signed_attestation(
            "att-tx1-buyer",
            "buyer-1",
            ReputationRole::Buyer,
            1,
            "seller-1",
            &receipt,
            10_000,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_000_101,
            &seller,
        )?;
        ledger.record_receipt_backed_attestation(
            valid_for_buyer,
            &receipt,
            &seller.verifying_key_bytes(),
        )?;

        assert_eq!(ledger.compute_score_breakdown("seller-1").score, 60);
        assert_eq!(ledger.compute_score_breakdown("buyer-1").score, 60);

        // 6. Duplicate attestation for `(tx-001, seller-1, buyer-1)` rejected even with fresh ID!
        let dup_att = make_signed_attestation(
            "att-tx1-seller-dup",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_105,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                dup_att,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        Ok(())
    }

    #[test]
    fn erc8004_owner_epoch_transfer_resets_legacy_positive_score_and_blocks_stale_epoch_attestations()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let gate = derive_identity("gate");
        let seller_orig = derive_identity("seller-orig");
        let seller_new_owner = derive_identity("seller-new-owner");

        ledger.register_agent(make_binding(
            "seller-erc8004",
            "honest_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller_orig,
        ))?;

        // Build high score (50 + 3*10 = 80) across 3 unique buyers during epoch 1.
        for idx in 1..=3_u64 {
            let buyer_name = format!("buyer-e1-{idx}");
            let buyer_id = derive_identity(&buyer_name);
            ledger.register_agent(make_binding(
                &buyer_name,
                &format!("corp_{idx}"),
                KyaVerificationTier::DomainVerifiedDidWeb,
                &buyer_id,
            ))?;
            let receipt = make_settlement_receipt(
                &format!("tx-e1-{idx}"),
                &buyer_name,
                "seller-erc8004",
                20_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-e1-{idx}"),
                "seller-erc8004",
                ReputationRole::Seller,
                1,
                &buyer_name,
                &receipt,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_000_100 + idx,
                &buyer_id,
            )?;
            ledger.record_receipt_backed_attestation(
                att,
                &receipt,
                &buyer_id.verifying_key_bytes(),
            )?;
        }

        let before = ledger.compute_score_breakdown("seller-erc8004");
        assert_eq!(before.owner_epoch, 1);
        assert_eq!(before.score, 80);
        assert_eq!(before.unique_counterparties, 3);

        // Transfer ownership to a new principal -> epoch atomically increments to 2.
        let new_epoch = ledger.transfer_principal_owner(
            "seller-erc8004",
            "acquirer_shell_llc",
            &seller_new_owner.verifying_key_hex(),
        )?;
        assert_eq!(new_epoch, 2);

        // Legacy epoch-1 positive attestations are strictly isolated; score resets to base prior (50)!
        let after = ledger.compute_score_breakdown("seller-erc8004");
        assert_eq!(after.owner_epoch, 2);
        assert_eq!(after.score, 50);
        assert_eq!(after.verified_receipt_count, 0);
        assert_eq!(after.unique_counterparties, 0);

        // Stale epoch-1 attestation is rejected immediately.
        let buyer_4 = derive_identity("buyer-e1-4");
        ledger.register_agent(make_binding(
            "buyer-e1-4",
            "corp_4",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer_4,
        ))?;
        let stale_receipt = make_settlement_receipt(
            "tx-stale",
            "buyer-e1-4",
            "seller-erc8004",
            10_000,
            "USD",
            &gate,
        )?;
        let stale_att = make_signed_attestation(
            "att-stale",
            "seller-erc8004",
            ReputationRole::Seller,
            1,
            "buyer-e1-4",
            &stale_receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_500,
            &buyer_4,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                stale_att,
                &stale_receipt,
                &buyer_4.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        Ok(())
    }

    #[test]
    fn pairwise_sybil_dampening_imposes_hard_ceiling_for_repeat_counterparty()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let gate = derive_identity("gate");
        let sybil_buyer = derive_identity("sybil-buyer");
        let seller = derive_identity("sybil-target-seller");

        ledger.register_agent(make_binding(
            "sybil-buyer",
            "sybil_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &sybil_buyer,
        ))?;
        ledger.register_agent(make_binding(
            "sybil-target-seller",
            "target_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller,
        ))?;

        // Spam 8 perfect 10_000-bps trades from the SAME counterparty.
        // Effective weights: 100% + 50% + 25% + 10% + 0% + 0% + 0% + 0% = 185% -> +18 pts max!
        for idx in 1..=8_u64 {
            let receipt = make_settlement_receipt(
                &format!("tx-sybil-{idx}"),
                "sybil-buyer",
                "sybil-target-seller",
                5_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-sybil-{idx}"),
                "sybil-target-seller",
                ReputationRole::Seller,
                1,
                "sybil-buyer",
                &receipt,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_000_100 + idx,
                &sybil_buyer,
            )?;
            ledger.record_receipt_backed_attestation(
                att,
                &receipt,
                &sybil_buyer.verifying_key_bytes(),
            )?;
        }

        let bd = ledger.compute_score_breakdown("sybil-target-seller");
        assert_eq!(bd.verified_receipt_count, 8);
        assert_eq!(bd.unique_counterparties, 1);
        assert_eq!(bd.pairwise_damped_count, 7);
        assert_eq!(bd.score, 50 + 18); // Hard ceiling = 68, cannot reach 80!

        let policy = ReputationTrustPolicy::default();
        assert!(matches!(
            policy.evaluate_seller_for_buyer("sybil-target-seller", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 68, .. }
        ));
        Ok(())
    }

    #[test]
    fn circular_wash_trading_detects_2node_reciprocal_and_3node_rings_while_allowing_asymmetric_trade()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate");

        // --- Case A: 2-node reciprocal wash-trading loop (`A -> B` $100, `B -> A` $95) ---
        let mut ledger_2 = ReputationLedger::new();
        let a_id = derive_identity("wash-a");
        let b_id = derive_identity("wash-b");
        ledger_2.register_agent(make_binding(
            "wash-a",
            "a_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &a_id,
        ))?;
        ledger_2.register_agent(make_binding(
            "wash-b",
            "b_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &b_id,
        ))?;

        let r_ab = make_settlement_receipt("tx-ab", "wash-a", "wash-b", 10_000, "USD", &gate)?;
        let att_b = make_signed_attestation(
            "att-b",
            "wash-b",
            ReputationRole::Seller,
            1,
            "wash-a",
            &r_ab,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &a_id,
        )?;
        ledger_2.record_receipt_backed_attestation(att_b, &r_ab, &a_id.verifying_key_bytes())?;

        let r_ba = make_settlement_receipt("tx-ba", "wash-b", "wash-a", 9_500, "USD", &gate)?;
        let att_a = make_signed_attestation(
            "att-a",
            "wash-a",
            ReputationRole::Seller,
            1,
            "wash-b",
            &r_ba,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_200,
            &b_id,
        )?;
        ledger_2.record_receipt_backed_attestation(att_a, &r_ba, &b_id.verifying_key_bytes())?;

        let bd_a = ledger_2.compute_score_breakdown("wash-a");
        let bd_b = ledger_2.compute_score_breakdown("wash-b");
        assert!(bd_a.wash_trading_flagged);
        assert!(bd_b.wash_trading_flagged);
        assert_eq!(
            bd_a.wash_trading_cycles,
            vec![vec![
                "wash-a".to_string(),
                "wash-b".to_string(),
                "wash-a".to_string()
            ]]
        );
        // Circular edges excluded from positive gain (+0) and -20 integrity penalty applied (50 - 20 = 30).
        assert_eq!(bd_a.score, 30);
        assert_eq!(bd_b.score, 30);
        assert_eq!(bd_a.unique_counterparties, 0);

        // --- Case B: Legitimate asymmetric reciprocal commerce ($100 vs $50,000) NOT flagged ---
        let mut ledger_asym = ReputationLedger::new();
        ledger_asym.register_agent(make_binding(
            "wash-a",
            "a_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &a_id,
        ))?;
        ledger_asym.register_agent(make_binding(
            "wash-b",
            "b_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &b_id,
        ))?;
        let r_small =
            make_settlement_receipt("tx-small", "wash-a", "wash-b", 10_000, "USD", &gate)?;
        let r_large =
            make_settlement_receipt("tx-large", "wash-b", "wash-a", 5_000_000, "USD", &gate)?;
        ledger_asym.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-asym-b",
                "wash-b",
                ReputationRole::Seller,
                1,
                "wash-a",
                &r_small,
                10_000,
                vec![],
                1_700_000_100,
                &a_id,
            )?,
            &r_small,
            &a_id.verifying_key_bytes(),
        )?;
        ledger_asym.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-asym-a",
                "wash-a",
                ReputationRole::Seller,
                1,
                "wash-b",
                &r_large,
                10_000,
                vec![],
                1_700_000_200,
                &b_id,
            )?,
            &r_large,
            &b_id.verifying_key_bytes(),
        )?;
        let bd_asym = ledger_asym.compute_score_breakdown("wash-a");
        assert!(!bd_asym.wash_trading_flagged);
        assert_eq!(bd_asym.score, 60);

        // --- Case C: 3-node circular wash-trading ring (`A -> B -> C -> A`) ---
        let mut ledger_3 = ReputationLedger::new();
        let c_id = derive_identity("wash-c");
        for (name, id) in [("ring-a", &a_id), ("ring-b", &b_id), ("ring-c", &c_id)] {
            ledger_3.register_agent(make_binding(
                name,
                name,
                KyaVerificationTier::VerifiedEnterpriseKyb,
                id,
            ))?;
        }
        let edges = [
            ("tx-3-1", "att-3-1", "ring-a", &a_id, "ring-b", 50_000_u64),
            ("tx-3-2", "att-3-2", "ring-b", &b_id, "ring-c", 49_500_u64),
            ("tx-3-3", "att-3-3", "ring-c", &c_id, "ring-a", 49_000_u64),
        ];
        for (idx, (tx, att_id, buyer, buyer_id, seller, amt)) in edges.iter().enumerate() {
            let r = make_settlement_receipt(tx, buyer, seller, *amt, "USD", &gate)?;
            let att = make_signed_attestation(
                att_id,
                seller,
                ReputationRole::Seller,
                1,
                buyer,
                &r,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_000_100 + u64::try_from(idx).unwrap_or(0),
                buyer_id,
            )?;
            ledger_3.record_receipt_backed_attestation(att, &r, &buyer_id.verifying_key_bytes())?;
        }

        for member in ["ring-a", "ring-b", "ring-c"] {
            let bd = ledger_3.compute_score_breakdown(member);
            assert!(bd.wash_trading_flagged);
            assert_eq!(
                bd.wash_trading_cycles,
                vec![vec![
                    "ring-a".to_string(),
                    "ring-b".to_string(),
                    "ring-c".to_string(),
                    "ring-a".to_string()
                ]]
            );
            // 60 prior + 0 circular gain - 20 wash-trading penalty = 40.
            assert_eq!(bd.score, 40);
        }
        Ok(())
    }

    #[test]
    fn security_incident_rug_pull_slash_quarantines_and_persists_across_owner_transfer()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let seller_id = derive_identity("rugpull-seller");
        let shell_owner = derive_identity("shell-owner");
        ledger.register_agent(make_binding(
            "rugpull-seller",
            "shady_corp",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &seller_id,
        ))?;

        // Immediate gate-issued rug-pull slash without needing any settled checkout!
        ledger.record_security_incident_slash(
            "rugpull-seller",
            ReputationTag::SecurityViolationRugPull,
            "blake3:deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd",
            1_700_000_999,
        )?;

        let bd = ledger.compute_score_breakdown("rugpull-seller");
        assert!(bd.quarantined);
        assert_eq!(bd.security_incidents, 1);
        assert_eq!(bd.score, 15); // 60 - 45 = 15

        let policy = ReputationTrustPolicy::default();
        assert!(matches!(
            policy.evaluate_seller_for_buyer("rugpull-seller", true, &ledger)?,
            SellerTrustDecision::BlockSeller { score: 15, .. }
        ));
        assert!(matches!(
            policy.require_minimum_reputation("rugpull-seller", 50, &ledger),
            Err(WebMcpGateError::ReputationInsufficient { score: 15, .. })
        ));

        // Bad actor attempts to launder quarantine via principal ownership transfer -> still quarantined!
        let next_epoch = ledger.transfer_principal_owner(
            "rugpull-seller",
            "new_shell_co",
            &shell_owner.verifying_key_hex(),
        )?;
        assert_eq!(next_epoch, 2);
        let bd_after = ledger.compute_score_breakdown("rugpull-seller");
        assert!(bd_after.quarantined);
        assert_eq!(bd_after.security_incidents, 1);
        assert!(matches!(
            policy.evaluate_seller_for_buyer("rugpull-seller", false, &ledger)?,
            SellerTrustDecision::BlockSeller { .. }
        ));
        Ok(())
    }

    #[test]
    fn dynamic_commerce_policy_gates_seller_hnp_and_buyer_invoice_net_terms()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let gate = derive_identity("gate");
        let seller = derive_identity("trusted-seller");
        let buyer_kyb = derive_identity("trusted-buyer");
        let buyer_unverified = derive_identity("unverified-buyer");

        ledger.register_agent(make_binding(
            "trusted-seller",
            "seller_ent",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &seller,
        ))?;
        ledger.register_agent(make_binding(
            "trusted-buyer",
            "buyer_ent",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &buyer_kyb,
        ))?;
        ledger.register_agent(make_binding(
            "unverified-buyer",
            "anon_shop",
            KyaVerificationTier::Unverified,
            &buyer_unverified,
        ))?;

        let policy = ReputationTrustPolicy::default();

        // Initially: seller (score 60, 0 buyers) requires HITL; buyer (score 60, 0 sellers) requires upfront rail.
        assert!(matches!(
            policy.evaluate_seller_for_buyer("trusted-seller", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 60, .. }
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "trusted-buyer",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::RequireUpfrontRailOnly { score: 60, .. }
        ));
        // Unverified buyer autonomous discount is capped at 300 bps even when governance permits 1000 bps.
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("unverified-buyer", 1_000, &ledger),
            300
        );
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("trusted-buyer", 1_000, &ledger),
            1_000
        );

        // Give `trusted-seller` 3 unique verified buyers -> score = 60 + 30 = 90 -> AllowAutonomousHnp (1.25x)!
        for idx in 1..=3_u64 {
            let b_name = format!("hnp-buyer-{idx}");
            let b_id = derive_identity(&b_name);
            ledger.register_agent(make_binding(
                &b_name,
                &format!("b_co_{idx}"),
                KyaVerificationTier::DomainVerifiedDidWeb,
                &b_id,
            ))?;
            let r = make_settlement_receipt(
                &format!("tx-hnp-{idx}"),
                &b_name,
                "trusted-seller",
                30_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-hnp-{idx}"),
                "trusted-seller",
                ReputationRole::Seller,
                1,
                &b_name,
                &r,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_000_100 + idx,
                &b_id,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &b_id.verifying_key_bytes())?;
        }
        assert_eq!(
            policy.evaluate_seller_for_buyer("trusted-seller", true, &ledger)?,
            SellerTrustDecision::AllowAutonomousHnp {
                score: 90,
                ceiling_multiplier_bps: 12_500,
            }
        );

        // Give `trusted-buyer` 2 unique verified sellers -> score = 60 + 20 = 80 -> UnlockNetTermsAndDiscounts (30 days)!
        for idx in 1..=2_u64 {
            let s_name = format!("net-seller-{idx}");
            let s_id = derive_identity(&s_name);
            ledger.register_agent(make_binding(
                &s_name,
                &format!("s_co_{idx}"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &s_id,
            ))?;
            let r = make_settlement_receipt(
                &format!("tx-net-{idx}"),
                "trusted-buyer",
                &s_name,
                40_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-net-{idx}"),
                "trusted-buyer",
                ReputationRole::Buyer,
                1,
                &s_name,
                &r,
                10_000,
                vec![ReputationTag::PaymentSettledOnTime],
                1_700_000_200 + idx,
                &s_id,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &s_id.verifying_key_bytes())?;
        }
        assert_eq!(
            policy.evaluate_buyer_for_seller(
                "trusted-buyer",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                score: 80,
                max_net_days: 30,
            }
        );

        // Verify `from_governance_yaml` synchronization with `GovernanceYamlRules`.
        let gov = GovernanceYamlRules {
            min_seller_reputation_for_hnp: 75,
            min_buyer_reputation_for_net_terms: 70,
            max_autonomous_discount_bps: 250,
            ..GovernanceYamlRules::default()
        }
        .with_computed_digest()?;
        let synced = ReputationTrustPolicy::from_governance_yaml(&gov);
        assert_eq!(synced.min_seller_score_for_hnp, 75);
        assert_eq!(synced.min_buyer_score_for_net_terms, 70);
        assert_eq!(synced.max_autonomous_discount_for_unverified_buyer_bps, 250);
        Ok(())
    }

    #[test]
    fn asymmetric_sla_breach_and_dispute_lost_penalties_reduce_score_without_quarantine()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let gate = derive_identity("gate");
        let buyer = derive_identity("dispute-buyer");
        let seller = derive_identity("dispute-seller");

        ledger.register_agent(make_binding(
            "dispute-buyer",
            "buyer_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer,
        ))?;
        ledger.register_agent(make_binding(
            "dispute-seller",
            "seller_co",
            KyaVerificationTier::NetworkTokenizedTap,
            &seller,
        ))?;

        let r1 = make_settlement_receipt(
            "tx-sla",
            "dispute-buyer",
            "dispute-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att1 = make_signed_attestation(
            "att-sla",
            "dispute-seller",
            ReputationRole::Seller,
            1,
            "dispute-buyer",
            &r1,
            5_000,
            vec![ReputationTag::SlaBreach],
            1_700_000_100,
            &buyer,
        )?;
        ledger.record_receipt_backed_attestation(att1, &r1, &buyer.verifying_key_bytes())?;
        let bd1 = ledger.compute_score_breakdown("dispute-seller");
        assert_eq!(bd1.score, 50); // 65 - 15 = 50
        assert!(!bd1.quarantined);

        let r2 = make_settlement_receipt(
            "tx-dispute",
            "dispute-buyer",
            "dispute-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att2 = make_signed_attestation(
            "att-dispute",
            "dispute-seller",
            ReputationRole::Seller,
            1,
            "dispute-buyer",
            &r2,
            5_000,
            vec![ReputationTag::DisputeLost],
            1_700_000_200,
            &buyer,
        )?;
        ledger.record_receipt_backed_attestation(att2, &r2, &buyer.verifying_key_bytes())?;
        let bd2 = ledger.compute_score_breakdown("dispute-seller");
        assert_eq!(bd2.score, 25); // 65 - 15 - 25 = 25 (< 30 HITL floor!)
        assert!(!bd2.quarantined);

        let policy = ReputationTrustPolicy::default();
        assert!(matches!(
            policy.evaluate_seller_for_buyer("dispute-seller", false, &ledger)?,
            SellerTrustDecision::BlockSeller { score: 25, .. }
        ));
        Ok(())
    }

    #[test]
    fn helpers_cover_exact_boundaries_overflow_safety_and_cycle_canonicalization() {
        // Pairwise anti-Sybil weight schedule boundaries.
        assert_eq!(pairwise_sybil_weight_pct(0), 0);
        assert_eq!(pairwise_sybil_weight_pct(1), 100);
        assert_eq!(pairwise_sybil_weight_pct(2), 50);
        assert_eq!(pairwise_sybil_weight_pct(3), 25);
        assert_eq!(pairwise_sybil_weight_pct(4), 10);
        assert_eq!(pairwise_sybil_weight_pct(5), 0);
        assert_eq!(pairwise_sybil_weight_pct(u64::MAX), 0);

        // Wash-trading amount similarity boundaries (exact 80.00% threshold & u64::MAX safety).
        assert!(!amounts_within_wash_tolerance(0, 0));
        assert!(!amounts_within_wash_tolerance(0, 10_000));
        assert!(!amounts_within_wash_tolerance(10_000, 0));
        assert!(amounts_within_wash_tolerance(8_000, 10_000));
        assert!(amounts_within_wash_tolerance(10_000, 8_000));
        assert!(!amounts_within_wash_tolerance(7_999, 10_000));
        assert!(!amounts_within_wash_tolerance(10_000, 7_999));
        assert!(amounts_within_wash_tolerance(u64::MAX, u64::MAX));

        // Canonical cycle rotation and empty slice guard.
        assert!(canonicalize_cycle(&[]).is_empty());
        assert_eq!(
            canonicalize_cycle(&["z", "a"]),
            vec!["a".to_string(), "z".to_string(), "a".to_string()]
        );
        assert_eq!(
            canonicalize_cycle(&["c", "a", "b"]),
            vec![
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "a".to_string()
            ]
        );

        // KYA tier verification predicates and ordering.
        assert!(!KyaVerificationTier::Unverified.is_verified());
        assert!(KyaVerificationTier::DomainVerifiedDidWeb.is_verified());
        assert!(KyaVerificationTier::VerifiedEnterpriseKyb.is_verified());
        assert!(KyaVerificationTier::NetworkTokenizedTap.is_verified());
        assert!(KyaVerificationTier::Unverified < KyaVerificationTier::DomainVerifiedDidWeb);
        assert!(
            KyaVerificationTier::DomainVerifiedDidWeb < KyaVerificationTier::VerifiedEnterpriseKyb
        );
        assert!(
            KyaVerificationTier::VerifiedEnterpriseKyb < KyaVerificationTier::NetworkTokenizedTap
        );

        // Tag classification & penalty matrix for all 7 variants.
        for tag in [
            ReputationTag::FulfillmentOnTime,
            ReputationTag::PriceIntegrity,
            ReputationTag::PaymentSettledOnTime,
        ] {
            assert!(!tag.is_negative());
            assert!(!tag.is_security_quarantine_tag());
            assert_eq!(tag.penalty_points(), 0);
        }
        assert!(ReputationTag::SlaBreach.is_negative());
        assert!(!ReputationTag::SlaBreach.is_security_quarantine_tag());
        assert_eq!(ReputationTag::SlaBreach.penalty_points(), 15);
        assert!(ReputationTag::DisputeLost.is_negative());
        assert!(!ReputationTag::DisputeLost.is_security_quarantine_tag());
        assert_eq!(ReputationTag::DisputeLost.penalty_points(), 25);
        for sec_tag in [
            ReputationTag::SecurityViolationRugPull,
            ReputationTag::SecurityViolationInjection,
        ] {
            assert!(sec_tag.is_negative());
            assert!(sec_tag.is_security_quarantine_tag());
            assert_eq!(sec_tag.penalty_points(), 45);
        }
    }

    #[test]
    fn binding_validation_key_decoding_revocation_registry_and_epoch_overflow_guards()
    -> Result<(), WebMcpGateError> {
        let valid_id = derive_identity("valid-agent");
        let valid_hex_upper = valid_id.verifying_key_hex().to_ascii_uppercase();

        // Short hex, non-hex, and invalid Ed25519 curve point are all rejected.
        assert!(matches!(
            decode_ed25519_verifying_key_hex("abcd"),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            decode_ed25519_verifying_key_hex(&"z".repeat(64)),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        // `y = 2` (0x02, 0x00, ...) is not a valid compressed Edwards Y coordinate in Ed25519.
        let non_curve_hex = format!("02{}", "00".repeat(31));
        assert!(matches!(
            decode_ed25519_verifying_key_hex(&non_curve_hex),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Empty agent_id and empty principal_company_id rejected by validate().
        let mut bad_agent = make_binding(
            "   ",
            "acme",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &valid_id,
        );
        assert!(matches!(
            bad_agent.validate(),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        bad_agent.agent_id = "agent-ok".to_string();
        bad_agent.principal_company_id = "  ".to_string();
        assert!(matches!(
            bad_agent.validate(),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Standalone RevokedAgentRegistry edge cases.
        let mut rev_reg = RevokedAgentRegistry::new();
        assert!(rev_reg.is_empty());
        assert_eq!(rev_reg.len(), 0);
        assert!(rev_reg.ensure_not_revoked("clean-agent").is_ok());
        assert!(matches!(
            rev_reg.revoke_agent("", "reason"),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            rev_reg.revoke_agent("agent-x", "   "),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        rev_reg.revoke_agent("agent-x", "key leak")?;
        assert!(!rev_reg.is_empty());
        assert_eq!(rev_reg.len(), 1);
        assert!(rev_reg.is_revoked("agent-x"));
        assert_eq!(rev_reg.revocation_reason("agent-x"), Some("key leak"));
        assert!(matches!(
            rev_reg.ensure_not_revoked("agent-x"),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));

        // Ledger registration normalization, duplicate rejection, pre-revocation, and epoch overflow.
        let mut ledger = ReputationLedger::new();
        let mut upper_binding = make_binding(
            "upper-agent",
            "corp_a",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &valid_id,
        );
        upper_binding.verifying_key_hex = valid_hex_upper;
        ledger.register_agent(upper_binding.clone())?;
        let stored = ledger.get_binding("upper-agent");
        assert!(stored.is_some());
        if let Some(b) = stored {
            assert_eq!(b.verifying_key_hex, valid_id.verifying_key_hex());
            assert_eq!(b.verifying_key_bytes()?, valid_id.verifying_key_bytes());
        }
        // Duplicate registration rejected.
        assert!(matches!(
            ledger.register_agent(upper_binding),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Pre-revoked agent cannot register later.
        ledger.revoke_agent("pre-revoked", "sanctioned")?;
        assert!(ledger.revoked_registry().is_revoked("pre-revoked"));
        assert_eq!(ledger.revocation_reason("pre-revoked"), Some("sanctioned"));
        assert!(matches!(
            ledger.register_agent(make_binding(
                "pre-revoked",
                "corp_b",
                KyaVerificationTier::Unverified,
                &valid_id
            )),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));

        // Registering a binding already marked `revoked: true` populates the kill switch.
        let mut already_revoked = make_binding(
            "born-revoked",
            "corp_c",
            KyaVerificationTier::Unverified,
            &valid_id,
        );
        already_revoked.revoked = true;
        ledger.register_agent(already_revoked)?;
        assert!(ledger.is_revoked("born-revoked"));

        // `transfer_principal_owner` rejects revoked, unregistered, empty company, bad vk, and u64::MAX overflow.
        let new_id = derive_identity("new-key");
        assert!(matches!(
            ledger.transfer_principal_owner("born-revoked", "co2", &new_id.verifying_key_hex()),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner("ghost-agent", "co2", &new_id.verifying_key_hex()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner("upper-agent", "  ", &new_id.verifying_key_hex()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner("upper-agent", "co2", "badhex"),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        let mut max_epoch_binding = make_binding(
            "max-epoch-agent",
            "corp_max",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &valid_id,
        );
        max_epoch_binding.principal_owner_epoch = u64::MAX;
        ledger.register_agent(max_epoch_binding)?;
        assert!(matches!(
            ledger.transfer_principal_owner("max-epoch-agent", "co2", &new_id.verifying_key_hex()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        Ok(())
    }

    #[test]
    fn record_attestation_and_slash_reject_every_malformed_or_violating_branch()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let gate = derive_identity("gate-err");
        let buyer = derive_identity("buyer-err");
        let seller = derive_identity("seller-err");
        let external_buyer = derive_identity("ext-buyer-err");
        let wrong_key = derive_identity("wrong-key-err");

        ledger.register_agent(make_binding(
            "buyer-err",
            "buyer_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer,
        ))?;
        ledger.register_agent(make_binding(
            "seller-err",
            "seller_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller,
        ))?;

        let receipt =
            make_settlement_receipt("tx-err-1", "buyer-err", "seller-err", 15_000, "USD", &gate)?;

        // 1. sign_with & verify_signature reject rating_bps > 10_000 and empty attestor_kid.
        let mut over_rating = make_signed_attestation(
            "att-over",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert_eq!(over_rating.compute_attestation_hash_sha256()?.len(), 64);
        over_rating.rating_bps = 10_001;
        assert!(matches!(
            over_rating.sign_with(&buyer),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            over_rating.verify_signature(&buyer.verifying_key_bytes()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                over_rating,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        let mut empty_kid = make_signed_attestation(
            "att-empty-kid",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        empty_kid.attestor_kid.clear();
        assert!(matches!(
            empty_kid.verify_signature(&buyer.verifying_key_bytes()),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // 2. Empty required field & zero settlement amount rejected.
        let mut empty_id = make_signed_attestation(
            " ",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                empty_id.clone(),
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        empty_id.attestation_id = "att-zero-amt".to_string();
        empty_id.settlement_amount_minor = 0;
        empty_id.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                empty_id,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 3. Unregistered subject rejected.
        let unreg_receipt =
            make_settlement_receipt("tx-unreg", "buyer-err", "ghost-seller", 5_000, "USD", &gate)?;
        let unreg_att = make_signed_attestation(
            "att-unreg",
            "ghost-seller",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &unreg_receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                unreg_att,
                &unreg_receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 4. Registered attestor key mismatch rejected.
        let wrong_vk_att = make_signed_attestation(
            "att-wrong-vk",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &wrong_key,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_vk_att,
                &receipt,
                &wrong_key.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 5. Non-admitted audit receipt rejected.
        let mut unadmitted = receipt.clone();
        unadmitted.audit_receipt.admitted = false;
        let att_unadmitted = make_signed_attestation(
            "att-unadmitted",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &unadmitted,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                att_unadmitted,
                &unadmitted,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 6. Mismatched transaction_id, mismatched currency, and wrong party for both Seller & Buyer roles.
        let mut wrong_tx = make_signed_attestation(
            "att-wrong-tx",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        wrong_tx.transaction_id = "tx-other".to_string();
        wrong_tx.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_tx,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        let mut wrong_curr = make_signed_attestation(
            "att-wrong-curr",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        wrong_curr.currency = "EUR".to_string();
        wrong_curr.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_curr,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Role swap: rating `seller-err` as Buyer on a receipt where `seller-err` was Merchant.
        let wrong_role_buyer = make_signed_attestation(
            "att-wrong-role-buyer",
            "seller-err",
            ReputationRole::Buyer,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_role_buyer,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Role swap: rating `buyer-err` as Seller on a receipt where `buyer-err` was Buyer.
        let wrong_role_seller = make_signed_attestation(
            "att-wrong-role-seller",
            "buyer-err",
            ReputationRole::Seller,
            1,
            "seller-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &seller,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_role_seller,
                &receipt,
                &seller.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 7. Unregistered external attestor with valid key & matching receipt succeeds, and duplicate attestation_id across txs fails.
        let ext_r1 =
            make_settlement_receipt("tx-ext-1", "ext-buyer", "seller-err", 10_000, "USD", &gate)?;
        let ext_r2 =
            make_settlement_receipt("tx-ext-2", "ext-buyer", "seller-err", 10_000, "USD", &gate)?;
        let ext_att1 = make_signed_attestation(
            "att-dup-id-global",
            "seller-err",
            ReputationRole::Seller,
            1,
            "ext-buyer",
            &ext_r1,
            10_000,
            vec![],
            1_700_000_100,
            &external_buyer,
        )?;
        ledger.record_receipt_backed_attestation(
            ext_att1,
            &ext_r1,
            &external_buyer.verifying_key_bytes(),
        )?;
        assert_eq!(ledger.attestations().len(), 1);

        let ext_att2_dup_id = make_signed_attestation(
            "att-dup-id-global",
            "seller-err",
            ReputationRole::Seller,
            1,
            "ext-buyer",
            &ext_r2,
            10_000,
            vec![],
            1_700_000_101,
            &external_buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                ext_att2_dup_id,
                &ext_r2,
                &external_buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 8. `record_security_incident_slash` error branches & unregistered agent slash.
        assert!(matches!(
            ledger.record_security_incident_slash(
                "",
                ReputationTag::SecurityViolationInjection,
                "blake3:abc",
                1_700_000_100
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.record_security_incident_slash(
                "seller-err",
                ReputationTag::SecurityViolationInjection,
                "   ",
                1_700_000_100
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.record_security_incident_slash(
                "seller-err",
                ReputationTag::FulfillmentOnTime,
                "blake3:abc",
                1_700_000_100
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        ledger.record_security_incident_slash(
            "unknown-attacker",
            ReputationTag::SecurityViolationInjection,
            "blake3:inj001",
            1_700_000_200,
        )?;
        assert_eq!(ledger.security_slashes().len(), 1);
        // Duplicate slash rejected.
        assert!(matches!(
            ledger.record_security_incident_slash(
                "unknown-attacker",
                ReputationTag::SecurityViolationInjection,
                "blake3:inj001",
                1_700_000_201
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        let unreg_slashed = ledger.compute_score_breakdown("unknown-attacker");
        assert!(unreg_slashed.quarantined);
        assert_eq!(unreg_slashed.score, 0); // 35 - 45 clamped to 0

        // Revoked attestor or subject cannot record attestations.
        ledger.revoke_agent("buyer-err", "compromised")?;
        let rev_att = make_signed_attestation(
            "att-rev-attestor",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_300,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                rev_att,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        Ok(())
    }

    #[test]
    fn scoring_handles_negative_ratings_clamping_currency_separation_and_policy_tiers()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let gate = derive_identity("gate-pol");
        let policy = ReputationTrustPolicy::default();

        // Empty seller_id / buyer_id fail closed.
        assert!(matches!(
            policy.evaluate_seller_for_buyer("  ", true, &ledger),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller("  ", SalesPaymentRail::CardNetworkAp2, &ledger),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Unregistered agent starts at Unverified prior 35, requires HITL / upfront rail.
        let unreg = ledger.compute_score_breakdown("brand-new-agent");
        assert_eq!(unreg.score, 35);
        assert_eq!(unreg.kya_tier, KyaVerificationTier::Unverified);
        assert!(matches!(
            policy.require_minimum_reputation("brand-new-agent", 50, &ledger),
            Err(WebMcpGateError::ReputationInsufficient { score: 35, .. })
        ));
        assert!(
            policy
                .require_minimum_reputation("brand-new-agent", 35, &ledger)
                .is_ok()
        );

        // 1. High-score TAP seller with ONLY 1 counterparty (score 65 + 18 = 83 >= 80, but unique_buyers = 1 < 3)
        //    MUST still RequireHitlApproval (counterparty diversity gate!).
        let tap_seller = derive_identity("tap-seller");
        let single_buyer = derive_identity("single-buyer");
        ledger.register_agent(make_binding(
            "tap-seller",
            "tap_co",
            KyaVerificationTier::NetworkTokenizedTap,
            &tap_seller,
        ))?;
        ledger.register_agent(make_binding(
            "single-buyer",
            "sb_co",
            KyaVerificationTier::NetworkTokenizedTap,
            &single_buyer,
        ))?;
        for i in 1..=4_u64 {
            let r = make_settlement_receipt(
                &format!("tx-tap-{i}"),
                "single-buyer",
                "tap-seller",
                10_000,
                "USD",
                &gate,
            )?;
            let att_s = make_signed_attestation(
                &format!("att-tap-s-{i}"),
                "tap-seller",
                ReputationRole::Seller,
                1,
                "single-buyer",
                &r,
                10_000,
                vec![],
                1_700_000_100 + i,
                &single_buyer,
            )?;
            ledger.record_receipt_backed_attestation(
                att_s,
                &r,
                &single_buyer.verifying_key_bytes(),
            )?;
            let att_b = make_signed_attestation(
                &format!("att-tap-b-{i}"),
                "single-buyer",
                ReputationRole::Buyer,
                1,
                "tap-seller",
                &r,
                10_000,
                vec![],
                1_700_000_100 + i,
                &tap_seller,
            )?;
            ledger.record_receipt_backed_attestation(
                att_b,
                &r,
                &tap_seller.verifying_key_bytes(),
            )?;
        }
        assert!(matches!(
            policy.evaluate_seller_for_buyer("tap-seller", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 83, .. }
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "single-buyer",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::RequireUpfrontRailOnly { score: 83, .. }
        ));
        // Human-present checkout (`proposed_hnp = false`) always requires HITL even for healthy sellers.
        assert!(matches!(
            policy.evaluate_seller_for_buyer("tap-seller", false, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { .. }
        ));

        // 2. Add 3 more unique buyers -> score reaches 100 (clamped!), ceiling_multiplier_bps = 15_000 (1.50x)!
        for i in 1..=3_u64 {
            let bn = format!("div-buyer-{i}");
            let bid = derive_identity(&bn);
            ledger.register_agent(make_binding(
                &bn,
                &bn,
                KyaVerificationTier::DomainVerifiedDidWeb,
                &bid,
            ))?;
            let r = make_settlement_receipt(
                &format!("tx-div-{i}"),
                &bn,
                "tap-seller",
                10_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-div-{i}"),
                "tap-seller",
                ReputationRole::Seller,
                1,
                &bn,
                &r,
                10_000,
                vec![],
                1_700_000_200 + i,
                &bid,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &bid.verifying_key_bytes())?;
        }
        assert_eq!(
            policy.evaluate_seller_for_buyer("tap-seller", true, &ledger)?,
            SellerTrustDecision::AllowAutonomousHnp {
                score: 100,
                ceiling_multiplier_bps: 15_000,
            }
        );

        // 3. Add 1 more unique seller for `single-buyer` (TAP, score 65 + 18 + 10 = 93 >= 90) -> 60 net days!
        let second_seller = derive_identity("second-seller");
        ledger.register_agent(make_binding(
            "second-seller",
            "ss_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &second_seller,
        ))?;
        let r_ss = make_settlement_receipt(
            "tx-ss-1",
            "single-buyer",
            "second-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att_ss = make_signed_attestation(
            "att-ss-1",
            "single-buyer",
            ReputationRole::Buyer,
            1,
            "second-seller",
            &r_ss,
            10_000,
            vec![],
            1_700_000_300,
            &second_seller,
        )?;
        ledger.record_receipt_backed_attestation(
            att_ss,
            &r_ss,
            &second_seller.verifying_key_bytes(),
        )?;
        assert_eq!(
            policy.evaluate_buyer_for_seller(
                "single-buyer",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                score: 93,
                max_net_days: 60,
            }
        );

        // 4. Negative rating_bps (< 5000) reduces score; quarantined / revoked discount ceiling = 0.
        let low_rating_seller = derive_identity("low-rating-seller");
        ledger.register_agent(make_binding(
            "low-rating-seller",
            "lr_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &low_rating_seller,
        ))?;
        let r_bad = make_settlement_receipt(
            "tx-low-rating",
            "single-buyer",
            "low-rating-seller",
            10_000,
            "EUR", // Different currency than USD
            &gate,
        )?;
        let att_bad = make_signed_attestation(
            "att-low-rating",
            "low-rating-seller",
            ReputationRole::Seller,
            1,
            "single-buyer",
            &r_bad,
            0, // 0 bps -> -10 pts (50 - 10 = 40)
            vec![],
            1_700_000_400,
            &single_buyer,
        )?;
        ledger.record_receipt_backed_attestation(
            att_bad,
            &r_bad,
            &single_buyer.verifying_key_bytes(),
        )?;
        assert_eq!(
            ledger.compute_score_breakdown("low-rating-seller").score,
            40
        );

        // Quarantined buyer -> BlockBuyer & effective discount = 0.
        let bad_buyer = derive_identity("bad-buyer");
        ledger.register_agent(make_binding(
            "bad-buyer",
            "bb_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &bad_buyer,
        ))?;
        ledger.record_security_incident_slash(
            "bad-buyer",
            ReputationTag::SecurityViolationInjection,
            "blake3:prompt-inj-999",
            1_700_000_500,
        )?;
        assert!(matches!(
            policy.evaluate_buyer_for_seller("bad-buyer", SalesPaymentRail::UsdcX402, &ledger)?,
            BuyerCreditDecision::BlockBuyer { score: 15, .. }
        ));
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("bad-buyer", 1_000, &ledger),
            0
        );

        // Wash-trading flagged seller & buyer get downgraded to HITL / upfront rail only!
        let wt_a = derive_identity("wt-pol-a");
        let wt_b = derive_identity("wt-pol-b");
        ledger.register_agent(make_binding(
            "wt-pol-a",
            "wt_a",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &wt_a,
        ))?;
        ledger.register_agent(make_binding(
            "wt-pol-b",
            "wt_b",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &wt_b,
        ))?;
        let r_w1 =
            make_settlement_receipt("tx-wp-1", "wt-pol-a", "wt-pol-b", 10_000, "USD", &gate)?;
        let r_w2 =
            make_settlement_receipt("tx-wp-2", "wt-pol-b", "wt-pol-a", 10_000, "USD", &gate)?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-wp-1",
                "wt-pol-b",
                ReputationRole::Seller,
                1,
                "wt-pol-a",
                &r_w1,
                10_000,
                vec![],
                1_700_000_600,
                &wt_a,
            )?,
            &r_w1,
            &wt_a.verifying_key_bytes(),
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-wp-2",
                "wt-pol-a",
                ReputationRole::Seller,
                1,
                "wt-pol-b",
                &r_w2,
                10_000,
                vec![],
                1_700_000_601,
                &wt_b,
            )?,
            &r_w2,
            &wt_b.verifying_key_bytes(),
        )?;
        // Score is 60 - 20 = 40 (>= 30 HITL floor, but wash_trading_flagged = true).
        assert!(matches!(
            policy.evaluate_seller_for_buyer("wt-pol-a", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 40, .. }
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "wt-pol-a",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::RequireUpfrontRailOnly { score: 40, .. }
        ));

        // Non-quarantined buyer below score 30 -> BlockBuyer!
        let low_buyer = derive_identity("low-buyer");
        ledger.register_agent(make_binding(
            "low-buyer",
            "lb_co",
            KyaVerificationTier::Unverified,
            &low_buyer,
        ))?;
        ledger.record_security_incident_slash(
            "low-buyer",
            ReputationTag::SlaBreach,
            "blake3:sla-low-1",
            1_700_000_700,
        )?;
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "low-buyer",
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            )?,
            BuyerCreditDecision::BlockBuyer { score: 20, .. }
        ));

        // Base HNP tier (80..90 -> 10_000 bps = 1.00x multiplier) and DomainVerifiedDidWeb seller.
        let base_hnp_seller = derive_identity("base-hnp-seller");
        ledger.register_agent(make_binding(
            "base-hnp-seller",
            "bh_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &base_hnp_seller,
        ))?;
        for i in 1..=3_u64 {
            let bn = format!("bh-buyer-{i}");
            let bid = derive_identity(&bn);
            let r = make_settlement_receipt(
                &format!("tx-bh-{i}"),
                &bn,
                "base-hnp-seller",
                10_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-bh-{i}"),
                "base-hnp-seller",
                ReputationRole::Seller,
                1,
                &bn,
                &r,
                10_000,
                vec![],
                1_700_000_800 + i,
                &bid,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &bid.verifying_key_bytes())?;
        }
        assert_eq!(
            policy.evaluate_seller_for_buyer("base-hnp-seller", true, &ledger)?,
            SellerTrustDecision::AllowAutonomousHnp {
                score: 80,
                ceiling_multiplier_bps: 10_000,
            }
        );

        // Serde JSON roundtrip for ReputationLedger & GovernanceYamlRules > 300 bps clamping.
        let serialized = serde_json::to_string(&ledger)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let restored: ReputationLedger = serde_json::from_str(&serialized)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            restored.compute_score_breakdown("base-hnp-seller"),
            ledger.compute_score_breakdown("base-hnp-seller")
        );

        let gov_default = GovernanceYamlRules::default();
        let synced_default = ReputationTrustPolicy::from_governance_yaml(&gov_default);
        assert_eq!(synced_default.min_seller_score_for_hnp, 70);
        assert_eq!(synced_default.min_buyer_score_for_net_terms, 60);
        assert_eq!(
            synced_default.max_autonomous_discount_for_unverified_buyer_bps,
            300
        );
        Ok(())
    }

    #[test]
    fn attestation_security_tag_quarantines_and_non_circular_or_cross_currency_trades_are_clean()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let gate = derive_identity("gate-sec");
        let a = derive_identity("chain-a");
        let b = derive_identity("chain-b");
        let c = derive_identity("chain-c");
        for (name, id) in [("chain-a", &a), ("chain-b", &b), ("chain-c", &c)] {
            ledger.register_agent(make_binding(
                name,
                name,
                KyaVerificationTier::DomainVerifiedDidWeb,
                id,
            ))?;
        }

        // Non-circular chain `A -> B -> C` (no `C -> A`) plus cross-currency `B -> A` in EUR: NOT wash trading!
        let r_ab_usd =
            make_settlement_receipt("tx-c-1", "chain-a", "chain-b", 10_000, "USD", &gate)?;
        let r_bc_usd =
            make_settlement_receipt("tx-c-2", "chain-b", "chain-c", 10_000, "USD", &gate)?;
        let r_ba_eur =
            make_settlement_receipt("tx-c-3", "chain-b", "chain-a", 10_000, "EUR", &gate)?;

        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-c-1",
                "chain-b",
                ReputationRole::Seller,
                1,
                "chain-a",
                &r_ab_usd,
                10_000,
                vec![],
                1_700_000_100,
                &a,
            )?,
            &r_ab_usd,
            &a.verifying_key_bytes(),
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-c-2",
                "chain-c",
                ReputationRole::Seller,
                1,
                "chain-b",
                &r_bc_usd,
                10_000,
                vec![],
                1_700_000_101,
                &b,
            )?,
            &r_bc_usd,
            &b.verifying_key_bytes(),
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-c-3",
                "chain-a",
                ReputationRole::Seller,
                1,
                "chain-b",
                &r_ba_eur,
                10_000,
                vec![],
                1_700_000_102,
                &b,
            )?,
            &r_ba_eur,
            &b.verifying_key_bytes(),
        )?;

        for name in ["chain-a", "chain-b", "chain-c"] {
            let bd = ledger.compute_score_breakdown(name);
            assert!(!bd.wash_trading_flagged);
            assert!(bd.wash_trading_cycles.is_empty());
            assert_eq!(bd.score, 60);
        }

        // Receipt-backed attestation carrying `SecurityViolationInjection` immediately quarantines
        // even if `rating_bps` was high (cannot award positive points alongside a negative tag!).
        let r_inj = make_settlement_receipt("tx-inj", "chain-a", "chain-c", 5_000, "USD", &gate)?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-inj",
                "chain-c",
                ReputationRole::Seller,
                1,
                "chain-a",
                &r_inj,
                10_000,
                vec![ReputationTag::SecurityViolationInjection],
                1_700_000_200,
                &a,
            )?,
            &r_inj,
            &a.verifying_key_bytes(),
        )?;
        let bd_c = ledger.compute_score_breakdown("chain-c");
        assert!(bd_c.quarantined);
        assert_eq!(bd_c.security_incidents, 1);
        // 50 prior + 10 (from chain-b) + 0 (blocked positive on negative-tag att) - 45 = 15.
        assert_eq!(bd_c.score, 15);
        Ok(())
    }
}
