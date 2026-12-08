use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::attestation::{Ed25519Identity, JwsArtifactTyp, verify_detached_jws_with_typ_and_kid};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::types::{CanonicalHex64, CompanyId, CurrencyCode, PrincipalId};

use super::*;

// ============================================================================
// 2. ERC-8004-Compatible Receipt-Backed `ReputationAttestation` & Gate Slashes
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

/// Structured commercial performance or gate-only security-violation tag.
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
    /// Returns `true` for severe gate-only security-violation tags that trigger immediate quarantine.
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
pub(super) struct UnsignedReputationAttestationClaims<'a> {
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

/// ERC-8004-compatible bilateral reputation attestation cryptographically bound to a gate-signed
/// [`SalesSettlementReceipt`] and signed via RFC 7515 Appendix F detached Ed25519 JWS with explicit
/// JOSE `typ` [`JwsArtifactTyp::Erc8004ReputationAttestation`] (`RT-05`, `RT-06`, `RT-30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReputationAttestation {
    pub attestation_id: String,
    pub subject_agent_id: String,
    pub subject_role: ReputationRole,
    pub subject_owner_epoch: u64,
    pub attestor_agent_id: String,
    pub transaction_id: String,
    pub receipt_checkout_hash_sha256: String,
    pub settlement_amount_minor: u64,
    pub currency: String,
    pub rating_bps: u16,
    #[serde(default)]
    pub tags: Vec<ReputationTag>,
    pub issued_at_unix: u64,
    #[serde(default)]
    pub attestor_kid: String,
    #[serde(default)]
    pub attestor_detached_jws: String,
}

impl ReputationAttestation {
    pub(super) fn unsigned_claims(&self) -> UnsignedReputationAttestationClaims<'_> {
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

    pub(super) fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        if self.tags.len() > MAX_ATTESTATION_TAGS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationAttestation::tags".to_string(),
                limit: MAX_ATTESTATION_TAGS,
            });
        }
        if self.rating_bps > MAX_RATING_BPS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "rating_bps ({}) exceeds maximum {MAX_RATING_BPS}",
                    self.rating_bps
                ),
            });
        }
        validate_strict_ascii_token("AttestationId", &self.attestation_id)?;
        let _ = PrincipalId::parse(&self.subject_agent_id)?;
        let _ = PrincipalId::parse(&self.attestor_agent_id)?;
        validate_strict_ascii_token("TransactionId", &self.transaction_id)?;
        let _ = CanonicalHex64::parse(&self.receipt_checkout_hash_sha256)?;
        let _ = CurrencyCode::from_str(&self.currency)?;
        Ok(())
    }

    /// Computes the deterministic 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS
    /// unsigned attestation claims.
    pub fn compute_attestation_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Validates canonical fields, sets `attestor_kid`, signs the RFC 8785 JCS unsigned claims as
    /// a detached Ed25519 JWS with [`JwsArtifactTyp::Erc8004ReputationAttestation`], and returns
    /// the 64-hex SHA-256 attestation digest.
    pub fn sign_with(&mut self, identity: &Ed25519Identity) -> Result<String, WebMcpGateError> {
        self.validate_canonical_fields()?;
        self.attestor_kid = identity.kid().to_string();
        let (jws, hash) = identity.sign_detached_jws_typed_and_hash(
            &self.unsigned_claims(),
            JwsArtifactTyp::Erc8004ReputationAttestation,
        )?;
        self.attestor_detached_jws = jws;
        Ok(hash)
    }

    /// Verifies canonical identifier/currency bounds, `rating_bps <= 10_000`, non-empty
    /// `attestor_kid`, Ed25519 detached JWS signature against `attestor_vk` with explicit JOSE
    /// `typ` [`JwsArtifactTyp::Erc8004ReputationAttestation`], and exact `kid` alignment (`RT-30`).
    pub fn verify_signature(&self, attestor_vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
        self.validate_canonical_fields()?;
        if self.attestor_kid.trim().is_empty() || self.attestor_kid != self.attestor_kid.trim() {
            return Err(WebMcpGateError::AttestationError(
                "ReputationAttestation attestor_kid must be non-empty without surrounding whitespace"
                    .to_string(),
            ));
        }
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.attestor_detached_jws,
            &self.unsigned_claims(),
            attestor_vk,
            JwsArtifactTyp::Erc8004ReputationAttestation,
            &self.attestor_kid,
        )?;
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ReputationAttestation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawReputationAttestation {
            #[serde(alias = "attestation_id")]
            attestation_id: String,
            #[serde(alias = "subject_agent_id")]
            subject_agent_id: String,
            #[serde(alias = "subject_role")]
            subject_role: ReputationRole,
            #[serde(alias = "subject_owner_epoch")]
            subject_owner_epoch: u64,
            #[serde(alias = "attestor_agent_id")]
            attestor_agent_id: String,
            #[serde(alias = "transaction_id")]
            transaction_id: String,
            #[serde(alias = "receipt_checkout_hash_sha256")]
            receipt_checkout_hash_sha256: String,
            #[serde(alias = "settlement_amount_minor")]
            settlement_amount_minor: u64,
            currency: String,
            #[serde(alias = "rating_bps")]
            rating_bps: u16,
            #[serde(default)]
            tags: Vec<ReputationTag>,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(default, alias = "attestor_kid")]
            attestor_kid: String,
            #[serde(default, alias = "attestor_detached_jws")]
            attestor_detached_jws: String,
        }

        let raw = RawReputationAttestation::deserialize(deserializer)?;
        let att = Self {
            attestation_id: raw.attestation_id,
            subject_agent_id: raw.subject_agent_id,
            subject_role: raw.subject_role,
            subject_owner_epoch: raw.subject_owner_epoch,
            attestor_agent_id: raw.attestor_agent_id,
            transaction_id: raw.transaction_id,
            receipt_checkout_hash_sha256: raw.receipt_checkout_hash_sha256,
            settlement_amount_minor: raw.settlement_amount_minor,
            currency: raw.currency,
            rating_bps: raw.rating_bps,
            tags: raw.tags,
            issued_at_unix: raw.issued_at_unix,
            attestor_kid: raw.attestor_kid,
            attestor_detached_jws: raw.attestor_detached_jws,
        };
        att.validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        if att.tags.iter().any(|t| t.is_security_quarantine_tag()) {
            return Err(serde::de::Error::custom(
                "counterparty ReputationAttestation must not contain security quarantine tags",
            ));
        }
        Ok(att)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedEpochTransferClaims<'a> {
    agent_id: &'a str,
    old_epoch: u64,
    new_epoch: u64,
    new_company_id: &'a str,
    old_kid: &'a str,
    new_kid: &'a str,
    new_verifying_key_hex: &'a str,
    issued_at_unix: u64,
}

/// Dual-signed ERC-8004 principal ownership & Ed25519 key rotation proof verified with
/// [`JwsArtifactTyp::Erc8004EpochTransfer`] against **BOTH** the currently pinned `old_vk` and the
/// incoming `new_vk` (`RT-29`, `RT-30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerEpochTransferProof {
    pub agent_id: String,
    pub old_epoch: u64,
    pub new_epoch: u64,
    pub new_company_id: String,
    pub old_kid: String,
    pub new_kid: String,
    pub new_verifying_key_hex: String,
    pub issued_at_unix: u64,
    pub old_owner_detached_jws: String,
    pub new_owner_detached_jws: String,
}

impl OwnerEpochTransferProof {
    pub(super) fn unsigned_claims<'a>(
        &'a self,
        normalized_new_vk_hex: &'a str,
    ) -> UnsignedEpochTransferClaims<'a> {
        UnsignedEpochTransferClaims {
            agent_id: &self.agent_id,
            old_epoch: self.old_epoch,
            new_epoch: self.new_epoch,
            new_company_id: &self.new_company_id,
            old_kid: &self.old_kid,
            new_kid: &self.new_kid,
            new_verifying_key_hex: normalized_new_vk_hex,
            issued_at_unix: self.issued_at_unix,
        }
    }

    pub(super) fn validate_canonical_fields(&self) -> Result<([u8; 32], String), WebMcpGateError> {
        let _ = PrincipalId::parse(&self.agent_id)?;
        let _ = CompanyId::parse(&self.new_company_id)?;
        validate_strict_ascii_token("OldSignerKid", &self.old_kid)?;
        validate_strict_ascii_token("NewSignerKid", &self.new_kid)?;
        let expected_new_epoch = self.old_epoch.checked_add(1).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "old_epoch ({}) overflow in OwnerEpochTransferProof",
                    self.old_epoch
                ),
            }
        })?;
        if self.new_epoch != expected_new_epoch {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "OwnerEpochTransferProof new_epoch ({}) != old_epoch + 1 ({expected_new_epoch})",
                    self.new_epoch
                ),
            });
        }
        if self.issued_at_unix == 0 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "OwnerEpochTransferProof issued_at_unix must be non-zero".to_string(),
            });
        }
        decode_ed25519_verifying_key_hex(&self.new_verifying_key_hex)
    }

    /// Constructs and dual-signs an [`OwnerEpochTransferProof`] with both `old_signer` and
    /// `new_signer` using [`JwsArtifactTyp::Erc8004EpochTransfer`] (`RT-29`).
    pub fn seal_dual_signed(
        agent_id: impl Into<String>,
        old_epoch: u64,
        new_company_id: impl Into<String>,
        issued_at_unix: u64,
        old_signer: &Ed25519Identity,
        new_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        if old_signer.verifying_key_bytes() == new_signer.verifying_key_bytes() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "OwnerEpochTransferProof requires a distinct new Ed25519 verifying key (no-op same-key epoch bump rejected)".to_string(),
            });
        }
        let new_epoch = old_epoch.checked_add(1).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("old_epoch ({old_epoch}) overflow in OwnerEpochTransferProof"),
            }
        })?;
        let new_vk_hex = new_signer.verifying_key_hex();
        let mut proof = Self {
            agent_id: agent_id.into(),
            old_epoch,
            new_epoch,
            new_company_id: new_company_id.into(),
            old_kid: old_signer.kid().to_string(),
            new_kid: new_signer.kid().to_string(),
            new_verifying_key_hex: new_vk_hex,
            issued_at_unix,
            old_owner_detached_jws: String::new(),
            new_owner_detached_jws: String::new(),
        };
        let (_, normalized_hex) = proof.validate_canonical_fields()?;
        proof.new_verifying_key_hex = normalized_hex.clone();
        let claims = proof.unsigned_claims(&normalized_hex);
        let old_jws =
            old_signer.sign_detached_jws_typed(&claims, JwsArtifactTyp::Erc8004EpochTransfer)?;
        let new_jws =
            new_signer.sign_detached_jws_typed(&claims, JwsArtifactTyp::Erc8004EpochTransfer)?;
        proof.old_owner_detached_jws = old_jws;
        proof.new_owner_detached_jws = new_jws;
        Ok(proof)
    }

    /// Computes the deterministic 64-character hex SHA-256 digest of the unsigned transfer claims.
    pub fn compute_proof_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        let (_, normalized_hex) = self.validate_canonical_fields()?;
        jcs_sha256_hex(&self.unsigned_claims(&normalized_hex))
    }

    /// Verifies canonical fields, `new_epoch == old_epoch + 1`, non-future/non-expired
    /// `issued_at_unix <= now_unix`, distinct `new_vk != pinned_old_vk`, and BOTH detached Ed25519
    /// JWS signatures (`old_vk` + `new_vk`) with [`JwsArtifactTyp::Erc8004EpochTransfer`] (`RT-29`).
    pub fn verify_signatures(
        &self,
        pinned_old_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<([u8; 32], String), WebMcpGateError> {
        let (new_vk_bytes, normalized_hex) = self.validate_canonical_fields()?;
        if &new_vk_bytes == pinned_old_vk {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "OwnerEpochTransferProof new_verifying_key_hex must differ from current pinned key".to_string(),
            });
        }
        if self.issued_at_unix > now_unix {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "OwnerEpochTransferProof is future-dated (issued_at_unix {} > now_unix {})",
                    self.issued_at_unix, now_unix
                ),
            });
        }
        if now_unix.saturating_sub(self.issued_at_unix) > MAX_EPOCH_TRANSFER_PROOF_TTL_SECS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "OwnerEpochTransferProof expired (issued_at_unix {}, now_unix {}, max TTL {}s)",
                    self.issued_at_unix, now_unix, MAX_EPOCH_TRANSFER_PROOF_TTL_SECS
                ),
            });
        }

        let claims = self.unsigned_claims(&normalized_hex);
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.old_owner_detached_jws,
            &claims,
            pinned_old_vk,
            JwsArtifactTyp::Erc8004EpochTransfer,
            &self.old_kid,
        )?;
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.new_owner_detached_jws,
            &claims,
            &new_vk_bytes,
            JwsArtifactTyp::Erc8004EpochTransfer,
            &self.new_kid,
        )?;

        Ok((new_vk_bytes, normalized_hex))
    }
}

impl<'de> Deserialize<'de> for OwnerEpochTransferProof {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawOwnerEpochTransferProof {
            #[serde(alias = "agent_id")]
            agent_id: String,
            #[serde(alias = "old_epoch")]
            old_epoch: u64,
            #[serde(alias = "new_epoch")]
            new_epoch: u64,
            #[serde(alias = "new_company_id")]
            new_company_id: String,
            #[serde(alias = "old_kid")]
            old_kid: String,
            #[serde(alias = "new_kid")]
            new_kid: String,
            #[serde(alias = "new_verifying_key_hex")]
            new_verifying_key_hex: String,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(alias = "old_owner_detached_jws")]
            old_owner_detached_jws: String,
            #[serde(alias = "new_owner_detached_jws")]
            new_owner_detached_jws: String,
        }

        let raw = RawOwnerEpochTransferProof::deserialize(deserializer)?;
        let mut proof = Self {
            agent_id: raw.agent_id,
            old_epoch: raw.old_epoch,
            new_epoch: raw.new_epoch,
            new_company_id: raw.new_company_id,
            old_kid: raw.old_kid,
            new_kid: raw.new_kid,
            new_verifying_key_hex: raw.new_verifying_key_hex,
            issued_at_unix: raw.issued_at_unix,
            old_owner_detached_jws: raw.old_owner_detached_jws,
            new_owner_detached_jws: raw.new_owner_detached_jws,
        };
        let (_, normalized_hex) = proof
            .validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        proof.new_verifying_key_hex = normalized_hex;
        Ok(proof)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedSecuritySlashClaims<'a> {
    slash_id: &'a str,
    subject_agent_id: &'a str,
    subject_owner_epoch: u64,
    tag: ReputationTag,
    evidence_hash: &'a str,
    occurred_at_unix: u64,
    gate_signer_kid: &'a str,
}

/// Cryptographically gate-signed security quarantine slash verified against
/// [`ReputationLedger::trusted_gate_verifying_keys`] using [`JwsArtifactTyp::WebMcpSecuritySlash`]
/// (`RT-05`, `RT-06`, `RT-29`, `RT-30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedSecuritySlash {
    pub slash_id: String,
    pub subject_agent_id: String,
    pub subject_owner_epoch: u64,
    pub tag: ReputationTag,
    pub evidence_hash: String,
    pub occurred_at_unix: u64,
    pub gate_signer_kid: String,
    pub gate_detached_jws: String,
}

impl SignedSecuritySlash {
    pub(super) fn unsigned_claims(&self) -> UnsignedSecuritySlashClaims<'_> {
        UnsignedSecuritySlashClaims {
            slash_id: &self.slash_id,
            subject_agent_id: &self.subject_agent_id,
            subject_owner_epoch: self.subject_owner_epoch,
            tag: self.tag,
            evidence_hash: &self.evidence_hash,
            occurred_at_unix: self.occurred_at_unix,
            gate_signer_kid: &self.gate_signer_kid,
        }
    }

    pub(super) fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        validate_strict_ascii_token("SlashId", &self.slash_id)?;
        let _ = PrincipalId::parse(&self.subject_agent_id)?;
        validate_strict_ascii_token("EvidenceHash", &self.evidence_hash)?;
        validate_strict_ascii_token("GateSignerKid", &self.gate_signer_kid)?;
        if !self.tag.is_security_quarantine_tag() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "SignedSecuritySlash requires a security quarantine tag (SecurityViolationRugPull or SecurityViolationInjection), got {:?}",
                    self.tag
                ),
            });
        }
        Ok(())
    }

    /// Constructs and signs a [`SignedSecuritySlash`] with `gate_signer` using
    /// [`JwsArtifactTyp::WebMcpSecuritySlash`].
    pub fn seal_and_sign(
        slash_id: impl Into<String>,
        subject_agent_id: impl Into<String>,
        subject_owner_epoch: u64,
        tag: ReputationTag,
        evidence_hash: impl Into<String>,
        occurred_at_unix: u64,
        gate_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let mut slash = Self {
            slash_id: slash_id.into(),
            subject_agent_id: subject_agent_id.into(),
            subject_owner_epoch,
            tag,
            evidence_hash: evidence_hash.into(),
            occurred_at_unix,
            gate_signer_kid: gate_signer.kid().to_string(),
            gate_detached_jws: String::new(),
        };
        slash.validate_canonical_fields()?;
        slash.gate_detached_jws = gate_signer.sign_detached_jws_typed(
            &slash.unsigned_claims(),
            JwsArtifactTyp::WebMcpSecuritySlash,
        )?;
        Ok(slash)
    }

    /// Verifies canonical identifier bounds, quarantine-tag membership, and detached Ed25519 JWS
    /// signature against `gate_vk` with [`JwsArtifactTyp::WebMcpSecuritySlash`].
    pub fn verify_signature(&self, gate_vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
        self.validate_canonical_fields()?;
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.gate_detached_jws,
            &self.unsigned_claims(),
            gate_vk,
            JwsArtifactTyp::WebMcpSecuritySlash,
            &self.gate_signer_kid,
        )?;
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SignedSecuritySlash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawSignedSecuritySlash {
            #[serde(alias = "slash_id")]
            slash_id: String,
            #[serde(alias = "subject_agent_id")]
            subject_agent_id: String,
            #[serde(alias = "subject_owner_epoch")]
            subject_owner_epoch: u64,
            tag: ReputationTag,
            #[serde(alias = "evidence_hash")]
            evidence_hash: String,
            #[serde(alias = "occurred_at_unix")]
            occurred_at_unix: u64,
            #[serde(alias = "gate_signer_kid")]
            gate_signer_kid: String,
            #[serde(alias = "gate_detached_jws")]
            gate_detached_jws: String,
        }

        let raw = RawSignedSecuritySlash::deserialize(deserializer)?;
        let slash = Self {
            slash_id: raw.slash_id,
            subject_agent_id: raw.subject_agent_id,
            subject_owner_epoch: raw.subject_owner_epoch,
            tag: raw.tag,
            evidence_hash: raw.evidence_hash,
            occurred_at_unix: raw.occurred_at_unix,
            gate_signer_kid: raw.gate_signer_kid,
            gate_detached_jws: raw.gate_detached_jws,
        };
        slash
            .validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        Ok(slash)
    }
}

/// Persisted gate-verified security slash record stored inside [`ReputationLedger`]
/// (e.g., immediate permanent quarantine on `ToolRugPullDetected` or prompt/secret injection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityIncidentSlash {
    pub subject_agent_id: String,
    pub subject_owner_epoch: u64,
    pub tag: ReputationTag,
    pub evidence_hash: String,
    pub occurred_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slash_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_signer_kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_detached_jws: Option<String>,
}

impl SecurityIncidentSlash {
    pub(super) fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        let _ = PrincipalId::parse(&self.subject_agent_id)?;
        validate_strict_ascii_token("EvidenceHash", &self.evidence_hash)?;
        if !self.tag.is_security_quarantine_tag() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "SecurityIncidentSlash requires a security quarantine tag, got {:?}",
                    self.tag
                ),
            });
        }
        if let Some(slash_id) = self.slash_id.as_deref() {
            validate_strict_ascii_token("SlashId", slash_id)?;
        }
        if let Some(kid) = self.gate_signer_kid.as_deref() {
            validate_strict_ascii_token("GateSignerKid", kid)?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SecurityIncidentSlash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawSecurityIncidentSlash {
            #[serde(alias = "subject_agent_id")]
            subject_agent_id: String,
            #[serde(alias = "subject_owner_epoch")]
            subject_owner_epoch: u64,
            tag: ReputationTag,
            #[serde(alias = "evidence_hash")]
            evidence_hash: String,
            #[serde(alias = "occurred_at_unix")]
            occurred_at_unix: u64,
            #[serde(default, alias = "slash_id")]
            slash_id: Option<String>,
            #[serde(default, alias = "gate_signer_kid")]
            gate_signer_kid: Option<String>,
            #[serde(default, alias = "gate_detached_jws")]
            gate_detached_jws: Option<String>,
        }

        let raw = RawSecurityIncidentSlash::deserialize(deserializer)?;
        let slash = Self {
            subject_agent_id: raw.subject_agent_id,
            subject_owner_epoch: raw.subject_owner_epoch,
            tag: raw.tag,
            evidence_hash: raw.evidence_hash,
            occurred_at_unix: raw.occurred_at_unix,
            slash_id: raw.slash_id,
            gate_signer_kid: raw.gate_signer_kid,
            gate_detached_jws: raw.gate_detached_jws,
        };
        slash
            .validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        Ok(slash)
    }
}

/// Settlement-time `(company_id, owner_epoch)` binding captured at AP2/x402 settlement execution
/// so post-settlement ownership transfers can neither launder intra-company self-dealing nor
/// inherit old-epoch positive boosts (`RT2-31`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettlementEpochBinding {
    #[serde(alias = "buyer_company_id")]
    pub buyer_company_id: String,
    #[serde(alias = "merchant_company_id")]
    pub merchant_company_id: String,
    #[serde(alias = "buyer_owner_epoch")]
    pub buyer_owner_epoch: u64,
    #[serde(alias = "seller_owner_epoch")]
    pub seller_owner_epoch: u64,
}

impl SettlementEpochBinding {
    /// Validates canonical [`CompanyId`] formatting on both settlement-time company identifiers.
    pub fn validate(&self) -> Result<(CompanyId, CompanyId), WebMcpGateError> {
        let buyer_co = CompanyId::parse(&self.buyer_company_id)?;
        let merchant_co = CompanyId::parse(&self.merchant_company_id)?;
        Ok((buyer_co, merchant_co))
    }
}

/// Directed settlement trade edge (`buyer_agent_id -> seller_agent_id`) used for deterministic
/// rolling-window `2 <= k <= 6` flow-conserving wash-trading cycle detection, Tarjan SCC
/// screening, and `SOTA-12` / `RT2-30` Hop-Decayed Dinic Max-Flow Min-Cut Sybil trust bounding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SettlementEdge {
    pub(super) transaction_id: String,
    pub(super) buyer_agent_id: String,
    pub(super) seller_agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) buyer_company_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) seller_company_id: Option<String>,
    pub(super) buyer_owner_epoch: Option<u64>,
    pub(super) seller_owner_epoch: Option<u64>,
    pub(super) amount_minor: u64,
    pub(super) currency: String,
    #[serde(default)]
    pub(super) settled_at_unix: u64,
}

impl SettlementEdge {
    pub(super) fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        validate_strict_ascii_token("TransactionId", &self.transaction_id)?;
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        let _ = PrincipalId::parse(&self.seller_agent_id)?;
        if let Some(co) = self.buyer_company_id.as_deref() {
            let _ = CompanyId::parse(co)?;
        }
        if let Some(co) = self.seller_company_id.as_deref() {
            let _ = CompanyId::parse(co)?;
        }
        let _ = CurrencyCode::from_str(&self.currency)?;
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SettlementEdge {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawSettlementEdge {
            #[serde(alias = "transaction_id")]
            transaction_id: String,
            #[serde(alias = "buyer_agent_id")]
            buyer_agent_id: String,
            #[serde(alias = "seller_agent_id")]
            seller_agent_id: String,
            #[serde(default, alias = "buyer_company_id")]
            buyer_company_id: Option<String>,
            #[serde(default, alias = "seller_company_id")]
            seller_company_id: Option<String>,
            #[serde(default, alias = "buyer_owner_epoch")]
            buyer_owner_epoch: Option<u64>,
            #[serde(default, alias = "seller_owner_epoch")]
            seller_owner_epoch: Option<u64>,
            #[serde(alias = "amount_minor")]
            amount_minor: u64,
            currency: String,
            #[serde(default, alias = "settled_at_unix")]
            settled_at_unix: u64,
        }

        let raw = RawSettlementEdge::deserialize(deserializer)?;
        let edge = Self {
            transaction_id: raw.transaction_id,
            buyer_agent_id: raw.buyer_agent_id,
            seller_agent_id: raw.seller_agent_id,
            buyer_company_id: raw.buyer_company_id,
            seller_company_id: raw.seller_company_id,
            buyer_owner_epoch: raw.buyer_owner_epoch,
            seller_owner_epoch: raw.seller_owner_epoch,
            amount_minor: raw.amount_minor,
            currency: raw.currency,
            settled_at_unix: raw.settled_at_unix,
        };
        edge.validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        Ok(edge)
    }
}
