use std::collections::BTreeSet;

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::attestation::{
    Ed25519Identity, JwsArtifactTyp, attach_middle_jws_segment, base64url_encode,
    decode_jws_ijson_segment, split_jws_three_parts, strip_middle_jws_segment,
    verify_detached_jws_with_typ_and_kid,
};
use crate::error::WebMcpGateError;
use crate::jcs::{canonicalize_jcs, jcs_sha256_hex};
use crate::types::{CanonicalHex64, CanonicalOrigin, CompanyId, PrincipalId};

use super::*;

/// FIDO AP2 v0.2 / `draft-ietf-oauth-sd-jwt-vc` salted selective disclosure preimage hiding Buyer
/// `max_amount_minor` reservation ceilings from Sellers during Layer-2 cart negotiation (`SOTA-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdJwtDisclosure {
    pub salt: String,
    #[serde(alias = "claim_name")]
    pub claim_name: String,
    #[serde(alias = "max_amount_minor")]
    pub max_amount_minor: u64,
}

impl SdJwtDisclosure {
    /// Canonical claim name supported for selective disclosure on [`IntentMandate`].
    pub const CLAIM_MAX_AMOUNT_MINOR: &'static str = "max_amount_minor";

    /// Constructs a validated selective disclosure for `max_amount_minor` (`SOTA-10`, `RT2-48`).
    pub fn new_max_amount(
        salt: impl Into<String>,
        max_amount_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        let disclosure = Self {
            salt: salt.into(),
            claim_name: Self::CLAIM_MAX_AMOUNT_MINOR.to_string(),
            max_amount_minor,
        };
        disclosure.validate()?;
        Ok(disclosure)
    }

    /// Constructs a strictly 128-bit-salted (`>= 22`-char base64url) selective disclosure for
    /// `max_amount_minor` (`RT2-48`).
    pub fn new_max_amount_128bit(
        salt: impl Into<String>,
        max_amount_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        let disclosure = Self {
            salt: salt.into(),
            claim_name: Self::CLAIM_MAX_AMOUNT_MINOR.to_string(),
            max_amount_minor,
        };
        disclosure.validate_128bit()?;
        Ok(disclosure)
    }

    /// Validates salt entropy/hygiene (strict base64url alphabet, rejecting `< 20`-char
    /// brute-forceable salts), claim name, and positive RFC 7493 safe-integer bounds (`RT2-48`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.salt.len() < 20
            || self.salt.len() > 128
            || self.salt != self.salt.trim()
            || !self
                .salt
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(WebMcpGateError::SalesMandateError(
                "SdJwtDisclosure salt must be 20..=128 unpadded base64url characters (128-bit salts require >= 22 chars, RT2-48)"
                    .to_string(),
            ));
        }
        if self.claim_name != Self::CLAIM_MAX_AMOUNT_MINOR {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "unsupported SdJwtDisclosure claim_name '{}' (expected '{}')",
                self.claim_name,
                Self::CLAIM_MAX_AMOUNT_MINOR
            )));
        }
        if self.max_amount_minor == 0 || self.max_amount_minor > MAX_IJSON_SAFE_UINT {
            return Err(WebMcpGateError::SalesMandateError(
                "SdJwtDisclosure max_amount_minor must be in 1..=9007199254740991".to_string(),
            ));
        }
        Ok(())
    }

    /// Enforces full 128-bit (`>= 22`-char unpadded base64url, decoding to `>= 16` bytes) salt
    /// entropy in addition to [`Self::validate`] (`RT2-48`).
    pub fn validate_128bit(&self) -> Result<(), WebMcpGateError> {
        self.validate()?;
        if self.salt.len() < MIN_SD_JWT_SALT_128BIT_B64URL_LEN {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "SdJwtDisclosure salt length {} < minimum {} base64url chars (128-bit entropy required, RT2-48)",
                self.salt.len(),
                MIN_SD_JWT_SALT_128BIT_B64URL_LEN
            )));
        }
        let decoded = crate::attestation::base64url_decode(&self.salt).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "SdJwtDisclosure salt is not valid unpadded base64url (RT2-48): {e}"
            ))
        })?;
        if decoded.len() < 16 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "SdJwtDisclosure salt decoded length {} < 16 bytes (128 bits, RT2-48)",
                decoded.len()
            )));
        }
        Ok(())
    }

    /// Computes `SHA-256(JCS([salt, "max_amount_minor", max_amount_minor]))` as 64-char lowercase hex.
    pub fn compute_commitment_sha256(&self) -> Result<String, WebMcpGateError> {
        self.validate()?;
        jcs_sha256_hex(&(&self.salt, &self.claim_name, self.max_amount_minor))
    }

    /// Verifies that this disclosure hashes to `expected_commitment_sha256`, returning `max_amount_minor`.
    pub fn verify_against_commitment(
        &self,
        expected_commitment_sha256: &str,
    ) -> Result<u64, WebMcpGateError> {
        let expected = CanonicalHex64::parse(expected_commitment_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!("invalid SD-JWT-VC commitment digest: {e}"))
        })?;
        let actual_hex = self.compute_commitment_sha256()?;
        let actual = CanonicalHex64::parse(&actual_hex)?;
        // Constant-time 32-byte digest comparison
        let a_bytes = actual.to_bytes();
        let e_bytes = expected.to_bytes();
        let mut diff = 0_u8;
        for i in 0..32 {
            diff |= a_bytes[i] ^ e_bytes[i];
        }
        if diff != 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "SD-JWT-VC disclosure preimage SHA-256 does not match signed IntentMandate _sd commitment"
                    .to_string(),
            ));
        }
        Ok(self.max_amount_minor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IntentSdJwsAttachment {
    sd_max_amount_commitment_sha256: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedIntentClaims<'a> {
    vct: &'a str,
    mandate_id: &'a str,
    buyer_agent_id: &'a str,
    buyer_company_id: &'a str,
    allowed_merchants: &'a BTreeSet<String>,
    max_amount_minor: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sd_max_amount_commitment_sha256: Option<&'a str>,
    currency: &'a str,
    allowed_categories: &'a BTreeSet<String>,
    human_present: bool,
    issued_at_unix: u64,
    expires_at_unix: u64,
    nonce: &'a str,
    signer_kid: &'a str,
}

/// Layer 1 AP2 `IntentMandate` (`vct: "mandate.intent.1"`, open alias `"mandate.checkout.open.1"`,
/// selective-disclosure `"mandate.intent.sd.v0.2"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentMandate {
    pub vct: String,
    pub mandate_id: String,
    pub buyer_agent_id: String,
    pub buyer_company_id: String,
    pub allowed_merchants: BTreeSet<String>,
    pub max_amount_minor: u64,
    pub currency: String,
    pub allowed_categories: BTreeSet<String>,
    pub human_present: bool,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub nonce: String,
    pub signer_kid: String,
    pub detached_jws: String,
}

impl Serialize for IntentMandate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct WireIntentMandate<'a> {
            vct: &'a str,
            mandate_id: &'a str,
            buyer_agent_id: &'a str,
            buyer_company_id: &'a str,
            allowed_merchants: &'a BTreeSet<String>,
            max_amount_minor: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            sd_max_amount_commitment_sha256: Option<String>,
            currency: &'a str,
            allowed_categories: &'a BTreeSet<String>,
            human_present: bool,
            issued_at_unix: u64,
            expires_at_unix: u64,
            nonce: &'a str,
            signer_kid: &'a str,
            detached_jws: &'a str,
        }

        let sd_commit = self
            .sd_max_amount_commitment_sha256()
            .map_err(serde::ser::Error::custom)?;
        WireIntentMandate {
            vct: &self.vct,
            mandate_id: &self.mandate_id,
            buyer_agent_id: &self.buyer_agent_id,
            buyer_company_id: &self.buyer_company_id,
            allowed_merchants: &self.allowed_merchants,
            max_amount_minor: self.max_amount_minor,
            sd_max_amount_commitment_sha256: sd_commit,
            currency: &self.currency,
            allowed_categories: &self.allowed_categories,
            human_present: self.human_present,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            nonce: &self.nonce,
            signer_kid: &self.signer_kid,
            detached_jws: &self.detached_jws,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for IntentMandate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawIntentMandate {
            #[serde(default = "default_vct_intent")]
            vct: String,
            #[serde(alias = "mandate_id")]
            mandate_id: String,
            #[serde(alias = "buyer_agent_id")]
            buyer_agent_id: String,
            #[serde(alias = "buyer_company_id")]
            buyer_company_id: String,
            #[serde(alias = "allowed_merchants")]
            allowed_merchants: BTreeSet<String>,
            #[serde(default, alias = "max_amount_minor")]
            max_amount_minor: u64,
            #[serde(default, alias = "sd_max_amount_commitment_sha256")]
            sd_max_amount_commitment_sha256: Option<String>,
            currency: String,
            #[serde(default, alias = "allowed_categories")]
            allowed_categories: BTreeSet<String>,
            #[serde(alias = "human_present")]
            human_present: bool,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(alias = "expires_at_unix")]
            expires_at_unix: u64,
            nonce: String,
            #[serde(default, alias = "signer_kid")]
            signer_kid: String,
            #[serde(default, alias = "detached_jws")]
            detached_jws: String,
        }

        let raw = RawIntentMandate::deserialize(deserializer)?;
        let mut detached_jws = raw.detached_jws;
        if let Some(ref commit_hex) = raw.sd_max_amount_commitment_sha256 {
            let _ = CanonicalHex64::parse(commit_hex).map_err(D::Error::custom)?;
            if !detached_jws.is_empty() {
                let (_, mid, _) = split_jws_three_parts(&detached_jws).map_err(D::Error::custom)?;
                if mid.is_empty() {
                    let attach = IntentSdJwsAttachment {
                        sd_max_amount_commitment_sha256: commit_hex.clone(),
                    };
                    detached_jws = attach_middle_jws_segment(&detached_jws, &attach)
                        .map_err(D::Error::custom)?;
                } else {
                    let parsed: IntentSdJwsAttachment =
                        decode_jws_ijson_segment(mid, "IntentMandate SD-JWT-VC attachment")
                            .map_err(D::Error::custom)?;
                    if &parsed.sd_max_amount_commitment_sha256 != commit_hex {
                        return Err(D::Error::custom(
                            "IntentMandate sdMaxAmountCommitmentSha256 conflicts with signed JWS attachment",
                        ));
                    }
                }
            }
        }

        Ok(Self {
            vct: raw.vct,
            mandate_id: raw.mandate_id,
            buyer_agent_id: raw.buyer_agent_id,
            buyer_company_id: raw.buyer_company_id,
            allowed_merchants: raw.allowed_merchants,
            max_amount_minor: raw.max_amount_minor,
            currency: raw.currency,
            allowed_categories: raw.allowed_categories,
            human_present: raw.human_present,
            issued_at_unix: raw.issued_at_unix,
            expires_at_unix: raw.expires_at_unix,
            nonce: raw.nonce,
            signer_kid: raw.signer_kid,
            detached_jws,
        })
    }
}

impl IntentMandate {
    pub(super) fn unsigned_claims<'a>(
        &'a self,
        sd_commitment: Option<&'a str>,
    ) -> UnsignedIntentClaims<'a> {
        UnsignedIntentClaims {
            vct: &self.vct,
            mandate_id: &self.mandate_id,
            buyer_agent_id: &self.buyer_agent_id,
            buyer_company_id: &self.buyer_company_id,
            allowed_merchants: &self.allowed_merchants,
            max_amount_minor: self.max_amount_minor,
            sd_max_amount_commitment_sha256: sd_commitment,
            currency: &self.currency,
            allowed_categories: &self.allowed_categories,
            human_present: self.human_present,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            nonce: &self.nonce,
            signer_kid: &self.signer_kid,
        }
    }

    /// Extracts the signed 64-hex `SD-JWT-VC` `max_amount_minor` commitment when this
    /// [`IntentMandate`] was blinded via [`Self::sign_with_sd_disclosure`] (`SOTA-10`).
    pub fn sd_max_amount_commitment_sha256(&self) -> Result<Option<String>, WebMcpGateError> {
        if self.detached_jws.trim().is_empty() {
            return Ok(None);
        }
        let (_, mid, _) = split_jws_three_parts(&self.detached_jws)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        if mid.is_empty() {
            return Ok(None);
        }
        let attachment: IntentSdJwsAttachment =
            decode_jws_ijson_segment(mid, "IntentMandate SD-JWT-VC attachment")
                .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        let _ = CanonicalHex64::parse(&attachment.sd_max_amount_commitment_sha256)?;
        Ok(Some(attachment.sd_max_amount_commitment_sha256))
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS unsigned claims.
    pub fn compute_intent_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        let sd_commit = self.sd_max_amount_commitment_sha256()?;
        jcs_sha256_hex(&self.unsigned_claims(sd_commit.as_deref()))
    }

    /// Sets `signer_kid`, signs the RFC 8785 JCS unsigned claims with `signer` using
    /// [`JwsArtifactTyp::Ap2IntentMandate`], and returns `intent_hash_sha256`.
    pub fn sign_with(&mut self, signer: &Ed25519Identity) -> Result<String, WebMcpGateError> {
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        let _ = CompanyId::parse(&self.buyer_company_id)?;
        validate_idempotency_token("IntentMandate.nonce", &self.nonce)?;
        validate_currency_code(&self.currency)?;
        self.signer_kid = signer.kid().to_string();
        let (jws, hash) = signer.sign_detached_jws_typed_and_hash(
            &self.unsigned_claims(None),
            JwsArtifactTyp::Ap2IntentMandate,
        )?;
        self.detached_jws = jws;
        Ok(hash)
    }

    /// Blinds `self.max_amount_minor` to `0`, binds `SHA-256(JCS([salt, "max_amount_minor", val]))`
    /// as a signed FIDO AP2 v0.2 `SD-JWT-VC` commitment (`SOTA-10`), signs with `signer` using
    /// [`JwsArtifactTyp::Ap2IntentMandate`], and returns `intent_hash_sha256`.
    pub fn sign_with_sd_disclosure(
        &mut self,
        signer: &Ed25519Identity,
        disclosure: &SdJwtDisclosure,
    ) -> Result<String, WebMcpGateError> {
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        let _ = CompanyId::parse(&self.buyer_company_id)?;
        validate_idempotency_token("IntentMandate.nonce", &self.nonce)?;
        validate_currency_code(&self.currency)?;
        let commitment = disclosure.compute_commitment_sha256()?;
        // RT2-48: Enforce strict `vct == VCT_INTENT_SD_JWT_V02` parity for blinded SD-JWT-VC intents.
        self.vct = VCT_INTENT_SD_JWT_V02.to_string();
        self.max_amount_minor = 0;
        self.signer_kid = signer.kid().to_string();
        let (raw_detached, hash) = signer.sign_detached_jws_typed_and_hash(
            &self.unsigned_claims(Some(&commitment)),
            JwsArtifactTyp::Ap2IntentMandate,
        )?;
        self.detached_jws = attach_middle_jws_segment(
            &raw_detached,
            &IntentSdJwsAttachment {
                sd_max_amount_commitment_sha256: commitment,
            },
        )
        .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        Ok(hash)
    }

    /// Verifies `vct`, canonical principal/company identifiers, structural bounds, expiry against
    /// `now_unix`, and Ed25519 detached JWS signature (`typ = "ap2-intent-mandate+jws"`) against
    /// `expected_vk_bytes`, returning `intent_hash_sha256`.
    pub fn verify_and_hash(
        &self,
        expected_vk_bytes: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        if self.vct != VCT_INTENT_MANDATE_V1
            && self.vct != VCT_INTENT_OPEN_ALIAS_V1
            && self.vct != VCT_INTENT_SD_JWT_V02
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "invalid IntentMandate vct '{}' (expected '{}', '{}', or '{}')",
                self.vct, VCT_INTENT_MANDATE_V1, VCT_INTENT_OPEN_ALIAS_V1, VCT_INTENT_SD_JWT_V02
            )));
        }
        if self.mandate_id.trim().is_empty()
            || self.buyer_agent_id.trim().is_empty()
            || self.buyer_company_id.trim().is_empty()
            || self.nonce.trim().is_empty()
            || self.signer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "IntentMandate missing required identifier, company, nonce, or signer_kid"
                    .to_string(),
            ));
        }
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        let _ = CompanyId::parse(&self.buyer_company_id)?;
        validate_idempotency_token("IntentMandate.nonce", &self.nonce)?;
        if self.allowed_merchants.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "IntentMandate allowed_merchants must not be empty".to_string(),
            ));
        }

        let sd_commit = self.sd_max_amount_commitment_sha256()?;
        match sd_commit.as_deref() {
            Some(_) => {
                if self.vct != VCT_INTENT_SD_JWT_V02 {
                    return Err(WebMcpGateError::SalesMandateError(format!(
                        "SD-JWT-VC blinded IntentMandate requires vct '{}' (got '{}', RT2-48)",
                        VCT_INTENT_SD_JWT_V02, self.vct
                    )));
                }
                if self.max_amount_minor != 0 {
                    return Err(WebMcpGateError::SalesMandateError(
                        "SD-JWT-VC blinded IntentMandate must carry max_amount_minor == 0 on wire"
                            .to_string(),
                    ));
                }
            }
            None => {
                if self.vct == VCT_INTENT_SD_JWT_V02 {
                    return Err(WebMcpGateError::SalesMandateError(
                        "IntentMandate vct 'mandate.intent.sd.v0.2' missing signed _sd commitment"
                            .to_string(),
                    ));
                }
                if self.max_amount_minor == 0 {
                    return Err(WebMcpGateError::SalesMandateError(
                        "IntentMandate max_amount_minor must be > 0".to_string(),
                    ));
                }
            }
        }

        let _ = validate_currency_code(&self.currency)?;
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(WebMcpGateError::SalesMandateError(
                "IntentMandate expires_at_unix must be strictly greater than issued_at_unix"
                    .to_string(),
            ));
        }
        // RT2-28: Enforce strict <= 24h (`86_400`s) mandate TTL cap to eliminate post-TTL replay.
        let ttl_secs = self.expires_at_unix.saturating_sub(self.issued_at_unix);
        if ttl_secs > MAX_MANDATE_TTL_SECS {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "IntentMandate '{}' TTL ({ttl_secs}s) exceeds maximum allowed {MAX_MANDATE_TTL_SECS}s (RT2-28)",
                self.mandate_id
            )));
        }
        if now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "IntentMandate '{}' expired at {} (now = {now_unix})",
                self.mandate_id, self.expires_at_unix
            )));
        }
        if self.issued_at_unix > now_unix.saturating_add(MAX_X402_CLOCK_SKEW_SECS) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "IntentMandate '{}' issued_at_unix ({}) is future-dated beyond allowed clock skew ({now_unix} + {MAX_X402_CLOCK_SKEW_SECS}s)",
                self.mandate_id, self.issued_at_unix
            )));
        }

        let bare_detached = strip_middle_jws_segment(&self.detached_jws)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        let _ = verify_detached_jws_with_typ_and_kid(
            &bare_detached,
            &self.unsigned_claims(sd_commit.as_deref()),
            expected_vk_bytes,
            JwsArtifactTyp::Ap2IntentMandate,
            &self.signer_kid,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "IntentMandate Ed25519 JWS verification failed: {e}"
            ))
        })?;

        jcs_sha256_hex(&self.unsigned_claims(sd_commit.as_deref()))
    }
}

/// Line item inside a Layer 2 [`CartMandate`], priced strictly in integer minor units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesLineItem {
    pub sku: String,
    pub name: String,
    pub category: String,
    pub quantity: u64,
    #[serde(alias = "unit_price_minor")]
    pub unit_price_minor: u64,
    #[serde(alias = "subtotal_minor")]
    pub subtotal_minor: u64,
}

/// Negotiated commercial Give-Get concessions cryptographically bound inside [`CartMandate`]
/// (`RT-04`, `RT-24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NegotiatedCommercialTerms {
    #[serde(
        default,
        alias = "negotiation_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub negotiation_id: Option<String>,
    #[serde(
        default,
        alias = "governance_policy_hash",
        skip_serializing_if = "Option::is_none"
    )]
    pub governance_policy_hash: Option<String>,
    #[serde(alias = "payment_net_days")]
    pub payment_net_days: u16,
    #[serde(alias = "delivery_sla_days")]
    pub delivery_sla_days: u16,
    #[serde(alias = "warranty_months")]
    pub warranty_months: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedCartClaims<'a> {
    vct: &'a str,
    cart_id: &'a str,
    quote_id: &'a str,
    intent_hash_sha256: &'a str,
    merchant_id: &'a str,
    merchant_origin: &'a str,
    merchant_kid: &'a str,
    buyer_kid: &'a str,
    state_version: u64,
    line_items: &'a [SalesLineItem],
    discount_minor: u64,
    tax_minor: u64,
    total_amount_minor: u64,
    currency: &'a str,
    expires_at_unix: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_proposal_hash_sha256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    negotiated_terms: Option<&'a NegotiatedCommercialTerms>,
}

/// Layer 2 AP2 `CartMandate` (`vct: "mandate.checkout.1"`), dual-signed by Merchant and Buyer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CartMandate {
    #[serde(default = "default_vct_cart")]
    pub vct: String,
    #[serde(alias = "cart_id")]
    pub cart_id: String,
    #[serde(alias = "quote_id")]
    pub quote_id: String,
    #[serde(alias = "intent_hash_sha256")]
    pub intent_hash_sha256: String,
    #[serde(alias = "merchant_id")]
    pub merchant_id: String,
    #[serde(alias = "merchant_origin")]
    pub merchant_origin: String,
    #[serde(alias = "state_version")]
    pub state_version: u64,
    #[serde(alias = "line_items")]
    pub line_items: Vec<SalesLineItem>,
    #[serde(alias = "discount_minor")]
    pub discount_minor: u64,
    #[serde(alias = "tax_minor")]
    pub tax_minor: u64,
    #[serde(alias = "total_amount_minor")]
    pub total_amount_minor: u64,
    pub currency: String,
    #[serde(alias = "expires_at_unix")]
    pub expires_at_unix: u64,
    #[serde(
        default,
        alias = "accepted_proposal_hash_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub accepted_proposal_hash_sha256: Option<String>,
    #[serde(
        default,
        alias = "negotiated_terms",
        skip_serializing_if = "Option::is_none"
    )]
    pub negotiated_terms: Option<NegotiatedCommercialTerms>,
    #[serde(default, alias = "merchant_kid")]
    pub merchant_kid: String,
    #[serde(default, alias = "merchant_authorization_jws")]
    pub merchant_authorization_jws: String,
    #[serde(default, alias = "buyer_kid")]
    pub buyer_kid: String,
    #[serde(default, alias = "buyer_confirmation_jws")]
    pub buyer_confirmation_jws: String,
}

impl CartMandate {
    pub(super) fn unsigned_claims(&self) -> UnsignedCartClaims<'_> {
        UnsignedCartClaims {
            vct: &self.vct,
            cart_id: &self.cart_id,
            quote_id: &self.quote_id,
            intent_hash_sha256: &self.intent_hash_sha256,
            merchant_id: &self.merchant_id,
            merchant_origin: &self.merchant_origin,
            merchant_kid: &self.merchant_kid,
            buyer_kid: &self.buyer_kid,
            state_version: self.state_version,
            line_items: &self.line_items,
            discount_minor: self.discount_minor,
            tax_minor: self.tax_minor,
            total_amount_minor: self.total_amount_minor,
            currency: &self.currency,
            expires_at_unix: self.expires_at_unix,
            accepted_proposal_hash_sha256: self.accepted_proposal_hash_sha256.as_deref(),
            negotiated_terms: self.negotiated_terms.as_ref(),
        }
    }

    /// Verifies exact integer minor-unit arithmetic across all line items, discount, tax, and total:
    /// `quantity * unit_price_minor == subtotal_minor` and `sum(subtotals) - discount + tax == total`.
    pub fn verify_checked_arithmetic(&self) -> Result<(), WebMcpGateError> {
        if self.line_items.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "CartMandate line_items must not be empty".to_string(),
            ));
        }

        let mut items_sum = 0_u64;
        for (idx, item) in self.line_items.iter().enumerate() {
            if item.sku.trim().is_empty() || item.name.trim().is_empty() {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "CartMandate line_items[{idx}] has empty sku or name"
                )));
            }
            if item.quantity == 0 {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "CartMandate line_items[{idx}] ('{}') quantity must be >= 1",
                    item.sku
                )));
            }
            let expected_sub = item
                .quantity
                .checked_mul(item.unit_price_minor)
                .ok_or_else(|| {
                    WebMcpGateError::SalesMandateError(format!(
                        "CartMandate line_items[{idx}] ('{}') subtotal multiplication overflow",
                        item.sku
                    ))
                })?;
            if expected_sub != item.subtotal_minor {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "CartMandate line_items[{idx}] ('{}') subtotal mismatch: {} * {} = {}, found {}",
                    item.sku,
                    item.quantity,
                    item.unit_price_minor,
                    expected_sub,
                    item.subtotal_minor
                )));
            }
            items_sum = items_sum.checked_add(expected_sub).ok_or_else(|| {
                WebMcpGateError::SalesMandateError(
                    "CartMandate cumulative line_items subtotal overflow".to_string(),
                )
            })?;
        }

        let after_discount = items_sum.checked_sub(self.discount_minor).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "CartMandate discount_minor ({}) exceeds line_items sum ({items_sum})",
                self.discount_minor
            ))
        })?;
        let expected_total = after_discount.checked_add(self.tax_minor).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(
                "CartMandate tax_minor addition overflow".to_string(),
            )
        })?;

        if expected_total != self.total_amount_minor {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "CartMandate total_amount_minor tampering or mismatch: expected {expected_total}, found {}",
                self.total_amount_minor
            )));
        }

        Ok(())
    }

    fn compute_checkout_hash_bytes(&self) -> Result<[u8; 32], WebMcpGateError> {
        let jcs_bytes = canonicalize_jcs(&self.unsigned_claims())?;
        let digest = Sha256::digest(&jcs_bytes);
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS unsigned cart claims.
    pub fn compute_checkout_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Computes the canonical AP2 `transaction_id` (`BASE64URL_NO_PAD(SHA256(JCS(unsigned_cart_claims)))`).
    pub fn transaction_id(&self) -> Result<String, WebMcpGateError> {
        let hash_bytes = self.compute_checkout_hash_bytes()?;
        Ok(base64url_encode(&hash_bytes))
    }

    /// Signs the cart claims with the Merchant/Seller Ed25519 identity (`merchant_authorization_jws`)
    /// using [`JwsArtifactTyp::Ap2CartMerchantAuth`].
    ///
    /// Requires `self.buyer_kid` to be pre-populated so both `merchant_kid` and `buyer_kid` are
    /// cryptographically bound inside [`UnsignedCartClaims`] (`RT-02`, `RT-04`).
    pub fn sign_merchant(
        &mut self,
        merchant_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        self.verify_checked_arithmetic()?;
        let _ = PrincipalId::parse(&self.merchant_id)?;
        let _ = CanonicalOrigin::parse(&self.merchant_origin)?;
        let _ = validate_currency_code(&self.currency)?;
        if self.buyer_kid.trim().is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "CartMandate::sign_merchant requires non-empty buyer_kid so UnsignedCartClaims binds both counterparty keys"
                    .to_string(),
            ));
        }
        self.merchant_kid = merchant_signer.kid().to_string();
        let (jws, hash) = merchant_signer.sign_detached_jws_typed_and_hash(
            &self.unsigned_claims(),
            JwsArtifactTyp::Ap2CartMerchantAuth,
        )?;
        self.merchant_authorization_jws = jws;
        Ok(hash)
    }

    /// Counter-signs the cart claims with the Buyer Ed25519 identity (`buyer_confirmation_jws`)
    /// using [`JwsArtifactTyp::Ap2CartBuyerConfirm`].
    pub fn sign_buyer(&mut self, buyer_signer: &Ed25519Identity) -> Result<(), WebMcpGateError> {
        self.verify_checked_arithmetic()?;
        let _ = validate_currency_code(&self.currency)?;
        if !self.buyer_kid.trim().is_empty() && self.buyer_kid != buyer_signer.kid() {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "CartMandate buyer_kid '{}' does not match buyer_signer kid '{}'",
                self.buyer_kid,
                buyer_signer.kid()
            )));
        }
        self.buyer_kid = buyer_signer.kid().to_string();
        self.buyer_confirmation_jws = buyer_signer.sign_detached_jws_typed(
            &self.unsigned_claims(),
            JwsArtifactTyp::Ap2CartBuyerConfirm,
        )?;
        Ok(())
    }

    /// Signs both `merchant_authorization_jws` and `buyer_confirmation_jws`, binding both
    /// `merchant_kid` and `buyer_kid` into [`UnsignedCartClaims`] and returning `checkout_hash_sha256`.
    pub fn sign_dual(
        &mut self,
        merchant_signer: &Ed25519Identity,
        buyer_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        self.merchant_kid = merchant_signer.kid().to_string();
        self.buyer_kid = buyer_signer.kid().to_string();
        let hash = self.sign_merchant(merchant_signer)?;
        self.sign_buyer(buyer_signer)?;
        Ok(hash)
    }

    /// Verifies only the Merchant's detached JWS signature (`typ = "ap2-cart-merchant+jws"`),
    /// checked arithmetic, and structural fields on a merchant-signed cart draft prior to Buyer
    /// countersigning (`RT-04`).
    pub fn verify_merchant_draft_signature(
        &self,
        merchant_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        if self.vct != VCT_CART_MANDATE_V1 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "invalid CartMandate vct '{}' (expected '{}')",
                self.vct, VCT_CART_MANDATE_V1
            )));
        }
        if self.cart_id.trim().is_empty()
            || self.quote_id.trim().is_empty()
            || self.merchant_id.trim().is_empty()
            || self.merchant_origin.trim().is_empty()
            || self.merchant_kid.trim().is_empty()
            || self.buyer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "CartMandate draft missing required identifiers or signer kids".to_string(),
            ));
        }
        let _ = CanonicalHex64::parse(&self.intent_hash_sha256)?;
        if let Some(ref prop_hash) = self.accepted_proposal_hash_sha256 {
            let _ = CanonicalHex64::parse(prop_hash)?;
        }
        let _ = PrincipalId::parse(&self.merchant_id)?;
        let _ = CanonicalOrigin::parse(&self.merchant_origin)?;
        if self.state_version == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "CartMandate state_version must be >= 1".to_string(),
            ));
        }
        let _ = validate_currency_code(&self.currency)?;
        if now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "CartMandate draft '{}' expired at {} (now = {now_unix})",
                self.cart_id, self.expires_at_unix
            )));
        }
        // RT2-28: Enforce strict <= 24h (`86_400`s) remaining validity horizon on CartMandate.
        if now_unix > 0 && self.expires_at_unix.saturating_sub(now_unix) > MAX_MANDATE_TTL_SECS {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "CartMandate '{}' validity horizon ({}s) exceeds maximum allowed {MAX_MANDATE_TTL_SECS}s (RT2-28)",
                self.cart_id,
                self.expires_at_unix.saturating_sub(now_unix)
            )));
        }
        self.verify_checked_arithmetic()?;

        let claims = self.unsigned_claims();
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.merchant_authorization_jws,
            &claims,
            merchant_vk,
            JwsArtifactTyp::Ap2CartMerchantAuth,
            &self.merchant_kid,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "CartMandate merchant_authorization_jws failed verification: {e}"
            ))
        })?;
        self.compute_checkout_hash_sha256()
    }

    /// Verifies `vct`, checked integer arithmetic, expiry, and both Merchant
    /// (`ap2-cart-merchant+jws`) and Buyer (`ap2-cart-buyer+jws`) Ed25519 detached JWS signatures,
    /// returning `checkout_hash_sha256`.
    pub fn verify_dual_signatures_and_hash(
        &self,
        merchant_vk: &[u8; 32],
        buyer_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        self.verify_merchant_draft_signature(merchant_vk, now_unix)?;

        let claims = self.unsigned_claims();
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.buyer_confirmation_jws,
            &claims,
            buyer_vk,
            JwsArtifactTyp::Ap2CartBuyerConfirm,
            &self.buyer_kid,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "CartMandate buyer_confirmation_jws failed verification: {e}"
            ))
        })?;

        self.compute_checkout_hash_sha256()
    }
}

/// Supported AP2 / B2B / M2M payment settlement rails for Layer 3 [`PaymentMandate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SalesPaymentRail {
    #[serde(alias = "CardNetworkAp2", alias = "cardNetworkAp2")]
    CardNetworkAp2,
    #[serde(alias = "AchWireB2b", alias = "achWireB2b")]
    AchWireB2b,
    #[serde(alias = "UsdcX402", alias = "usdcX402")]
    UsdcX402,
    #[serde(alias = "InvoiceNetTerms", alias = "invoiceNetTerms")]
    InvoiceNetTerms,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedPaymentClaims<'a> {
    vct: &'a str,
    mandate_id: &'a str,
    transaction_id: &'a str,
    checkout_hash_sha256: &'a str,
    intent_hash_sha256: &'a str,
    payee_merchant_id: &'a str,
    payment_amount_minor: u64,
    currency: &'a str,
    payment_rail: SalesPaymentRail,
    payment_instrument_ref: &'a str,
    human_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    hitl_ticket_hash: &'a Option<String>,
    idempotency_key: &'a str,
    issued_at_unix: u64,
    expires_at_unix: u64,
    signer_kid: &'a str,
}

/// Layer 3 AP2 `PaymentMandate` (`vct: "mandate.payment.1"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaymentMandate {
    #[serde(default = "default_vct_payment")]
    pub vct: String,
    #[serde(alias = "mandate_id")]
    pub mandate_id: String,
    #[serde(alias = "transaction_id")]
    pub transaction_id: String,
    #[serde(alias = "checkout_hash_sha256")]
    pub checkout_hash_sha256: String,
    #[serde(alias = "intent_hash_sha256")]
    pub intent_hash_sha256: String,
    #[serde(alias = "payee_merchant_id")]
    pub payee_merchant_id: String,
    #[serde(alias = "payment_amount_minor")]
    pub payment_amount_minor: u64,
    pub currency: String,
    #[serde(alias = "payment_rail")]
    pub payment_rail: SalesPaymentRail,
    #[serde(alias = "payment_instrument_ref")]
    pub payment_instrument_ref: String,
    #[serde(alias = "human_present")]
    pub human_present: bool,
    #[serde(
        default,
        alias = "hitl_ticket_hash",
        skip_serializing_if = "Option::is_none"
    )]
    pub hitl_ticket_hash: Option<String>,
    #[serde(alias = "idempotency_key")]
    pub idempotency_key: String,
    #[serde(alias = "issued_at_unix")]
    pub issued_at_unix: u64,
    #[serde(alias = "expires_at_unix")]
    pub expires_at_unix: u64,
    #[serde(default, alias = "signer_kid")]
    pub signer_kid: String,
    #[serde(default, alias = "detached_jws")]
    pub detached_jws: String,
}

impl PaymentMandate {
    pub(super) fn unsigned_claims(&self) -> UnsignedPaymentClaims<'_> {
        UnsignedPaymentClaims {
            vct: &self.vct,
            mandate_id: &self.mandate_id,
            transaction_id: &self.transaction_id,
            checkout_hash_sha256: &self.checkout_hash_sha256,
            intent_hash_sha256: &self.intent_hash_sha256,
            payee_merchant_id: &self.payee_merchant_id,
            payment_amount_minor: self.payment_amount_minor,
            currency: &self.currency,
            payment_rail: self.payment_rail,
            payment_instrument_ref: &self.payment_instrument_ref,
            human_present: self.human_present,
            hitl_ticket_hash: &self.hitl_ticket_hash,
            idempotency_key: &self.idempotency_key,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            signer_kid: &self.signer_kid,
        }
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS unsigned claims.
    pub fn compute_payment_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Enforces PCI-DSS Zero-Raw-PAN tokenized instrument checks, sets `signer_kid`, signs detached JWS with
    /// `signer` using [`JwsArtifactTyp::Ap2PaymentMandate`], and returns `payment_hash_sha256`.
    pub fn sign_with(&mut self, signer: &Ed25519Identity) -> Result<String, WebMcpGateError> {
        validate_tokenized_instrument_ref(&self.payment_instrument_ref)?;
        validate_idempotency_token("PaymentMandate.idempotency_key", &self.idempotency_key)?;
        let _ = PrincipalId::parse(&self.payee_merchant_id)?;
        let _ = validate_currency_code(&self.currency)?;
        let _ = CanonicalHex64::parse(&self.intent_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate invalid intent_hash_sha256: {e}"
            ))
        })?;
        let _ = CanonicalHex64::parse(&self.checkout_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate invalid checkout_hash_sha256: {e}"
            ))
        })?;
        if let Some(ref th) = self.hitl_ticket_hash {
            let _ = CanonicalHex64::parse(th).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "PaymentMandate invalid hitl_ticket_hash: {e}"
                ))
            })?;
        }
        self.signer_kid = signer.kid().to_string();
        let (jws, hash) = signer.sign_detached_jws_typed_and_hash(
            &self.unsigned_claims(),
            JwsArtifactTyp::Ap2PaymentMandate,
        )?;
        self.detached_jws = jws;
        Ok(hash)
    }

    /// Verifies `PaymentMandate` against a finalized [`CartMandate`], checking PCI-DSS Zero-Raw-PAN tokenized
    /// instrument bounds, expiry, exact hash-chain links (`intent_hash_sha256`,
    /// `checkout_hash_sha256`, `transaction_id`), payee/amount/currency equality, and Ed25519 JWS
    /// (`typ = "ap2-payment-mandate+jws"`).
    pub fn verify_against_cart(
        &self,
        cart: &CartMandate,
        expected_buyer_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        if self.vct != VCT_PAYMENT_MANDATE_V1 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "invalid PaymentMandate vct '{}' (expected '{}')",
                self.vct, VCT_PAYMENT_MANDATE_V1
            )));
        }
        if self.mandate_id.trim().is_empty()
            || self.idempotency_key.trim().is_empty()
            || self.signer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "PaymentMandate missing mandate_id, idempotency_key, or signer_kid".to_string(),
            ));
        }

        let _ = PrincipalId::parse(&self.payee_merchant_id)?;
        validate_tokenized_instrument_ref(&self.payment_instrument_ref)?;
        validate_idempotency_token("PaymentMandate.idempotency_key", &self.idempotency_key)?;
        let _ = validate_currency_code(&self.currency)?;
        let _ = CanonicalHex64::parse(&self.intent_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate invalid intent_hash_sha256: {e}"
            ))
        })?;
        let _ = CanonicalHex64::parse(&self.checkout_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate invalid checkout_hash_sha256: {e}"
            ))
        })?;
        if let Some(ref th) = self.hitl_ticket_hash {
            let _ = CanonicalHex64::parse(th).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "PaymentMandate invalid hitl_ticket_hash: {e}"
                ))
            })?;
        }

        if self.expires_at_unix <= self.issued_at_unix
            || now_unix >= self.expires_at_unix
            || self.issued_at_unix > now_unix.saturating_add(MAX_X402_CLOCK_SKEW_SECS)
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate '{}' is expired, future-dated, or has invalid validity window",
                self.mandate_id
            )));
        }
        // RT2-28: Enforce strict <= 24h (`86_400`s) mandate TTL cap on PaymentMandate.
        let payment_ttl = self.expires_at_unix.saturating_sub(self.issued_at_unix);
        if payment_ttl > MAX_MANDATE_TTL_SECS {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate '{}' TTL ({payment_ttl}s) exceeds maximum allowed {MAX_MANDATE_TTL_SECS}s (RT2-28)",
                self.mandate_id
            )));
        }

        let expected_checkout_hash = cart.compute_checkout_hash_sha256()?;
        let expected_tx_id = cart.transaction_id()?;

        if self.intent_hash_sha256 != cart.intent_hash_sha256 {
            return Err(WebMcpGateError::SalesMandateError(
                "PaymentMandate intent_hash_sha256 does not match CartMandate".to_string(),
            ));
        }
        if self.checkout_hash_sha256 != expected_checkout_hash {
            return Err(WebMcpGateError::SalesMandateError(
                "PaymentMandate checkout_hash_sha256 does not match CartMandate JCS SHA-256"
                    .to_string(),
            ));
        }
        if self.transaction_id != expected_tx_id {
            return Err(WebMcpGateError::SalesMandateError(
                "PaymentMandate transaction_id does not match base64url(checkout_hash)".to_string(),
            ));
        }
        if self.payee_merchant_id != cart.merchant_id {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate payee_merchant_id '{}' != cart.merchant_id '{}'",
                self.payee_merchant_id, cart.merchant_id
            )));
        }
        if self.payment_amount_minor != cart.total_amount_minor {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate payment_amount_minor ({}) != cart.total_amount_minor ({})",
                self.payment_amount_minor, cart.total_amount_minor
            )));
        }
        if self.currency != cart.currency {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate currency '{}' != cart.currency '{}'",
                self.currency, cart.currency
            )));
        }

        let _ = verify_detached_jws_with_typ_and_kid(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_buyer_vk,
            JwsArtifactTyp::Ap2PaymentMandate,
            &self.signer_kid,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate Ed25519 JWS verification failed: {e}"
            ))
        })?;

        self.compute_payment_hash_sha256()
    }
}

/// Tax-rate corridor policy (`[min_tax_rate_bps, max_tax_rate_bps]`) blocking drip-pricing fee
/// stuffing inside `CartMandate::tax_minor` on direct and negotiated AP2 checkouts (`RT2-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CartTaxCorridorPolicy {
    #[serde(alias = "min_tax_rate_bps")]
    pub min_tax_rate_bps: u16,
    #[serde(alias = "max_tax_rate_bps")]
    pub max_tax_rate_bps: u16,
}

impl CartTaxCorridorPolicy {
    /// Constructs a validated tax corridor (`min_tax_rate_bps <= max_tax_rate_bps <= 10_000`).
    pub fn new(min_tax_rate_bps: u16, max_tax_rate_bps: u16) -> Result<Self, WebMcpGateError> {
        let policy = Self {
            min_tax_rate_bps,
            max_tax_rate_bps,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.min_tax_rate_bps > self.max_tax_rate_bps || self.max_tax_rate_bps > 10_000 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "invalid CartTaxCorridorPolicy [{}, {}] bps (must satisfy 0 <= min <= max <= 10_000)",
                self.min_tax_rate_bps, self.max_tax_rate_bps
            )));
        }
        Ok(())
    }

    /// Verifies `cart.tax_minor` lies inside `[min_tax_rate_bps, max_tax_rate_bps]` of the
    /// post-discount taxable subtotal using exact `u128` arithmetic (`RT2-32`).
    pub fn verify_cart(&self, cart: &CartMandate) -> Result<(), WebMcpGateError> {
        self.validate()?;
        cart.verify_checked_arithmetic()?;
        let items_sum: u64 = cart
            .line_items
            .iter()
            .try_fold(0_u64, |acc, item| acc.checked_add(item.subtotal_minor))
            .ok_or_else(|| {
                WebMcpGateError::SalesMandateError(
                    "CartMandate line_items subtotal overflow during tax corridor check"
                        .to_string(),
                )
            })?;
        let taxable_subtotal = items_sum.checked_sub(cart.discount_minor).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(
                "CartMandate discount exceeds subtotal during tax corridor check".to_string(),
            )
        })?;

        let sub_u128 = u128::from(taxable_subtotal);
        let min_tax = (sub_u128 * u128::from(self.min_tax_rate_bps)) / 10_000;
        let max_tax = (sub_u128 * u128::from(self.max_tax_rate_bps)).div_ceil(10_000);
        let actual_tax = u128::from(cart.tax_minor);

        if actual_tax < min_tax || actual_tax > max_tax {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "CartMandate tax_minor ({actual_tax}) outside allowed tax corridor [{min_tax}, {max_tax}] ({}..={} bps of taxable subtotal {taxable_subtotal}) (RT2-32)",
                self.min_tax_rate_bps, self.max_tax_rate_bps
            )));
        }
        Ok(())
    }
}

/// Structured recurring / auto-renewal billing cadence terms for [`CartMandate`] (`RT2-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CartBillingCadence {
    #[serde(alias = "is_recurring")]
    pub is_recurring: bool,
    #[serde(default, alias = "auto_renew")]
    pub auto_renew: bool,
    #[serde(
        default,
        alias = "billing_interval_days",
        skip_serializing_if = "Option::is_none"
    )]
    pub billing_interval_days: Option<u16>,
}

impl CartBillingCadence {
    /// Returns `true` if this checkout commits the buyer to recurring or auto-renewing charges.
    #[must_use]
    pub const fn requires_explicit_hitl(&self) -> bool {
        self.is_recurring || self.auto_renew
    }

    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.auto_renew && !self.is_recurring {
            return Err(WebMcpGateError::SalesMandateError(
                "CartBillingCadence auto_renew=true requires is_recurring=true (RT2-32)"
                    .to_string(),
            ));
        }
        if self.is_recurring {
            match self.billing_interval_days {
                Some(days) if days > 0 => {}
                _ => {
                    return Err(WebMcpGateError::SalesMandateError(
                        "CartBillingCadence is_recurring=true requires billing_interval_days > 0 (RT2-32)"
                            .to_string(),
                    ));
                }
            }
        } else if self.billing_interval_days.is_some() {
            return Err(WebMcpGateError::SalesMandateError(
                "CartBillingCadence billing_interval_days must be None when is_recurring=false (RT2-32)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExtendedProvenanceDigestProjection<'a> {
    base_fields_jcs_blake3: &'a CanonicalHex64,
    tax_minor: u64,
    discount_minor: u64,
    total_amount_minor: u64,
    cadence: CartBillingCadence,
}

/// Extended CaMeL quote provenance pin closing the `RT2-32` blind spot in [`crate::types::ProvenanceRecord`]
/// by cryptographically pinning `(tax_minor, discount_minor, total_amount_minor, is_recurring,
/// auto_renew, billing_interval_days)` alongside the base single-SKU quote record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtendedQuoteProvenancePin {
    pub base: crate::types::ProvenanceRecord,
    #[serde(alias = "tax_minor")]
    pub tax_minor: u64,
    #[serde(alias = "discount_minor")]
    pub discount_minor: u64,
    #[serde(alias = "total_amount_minor")]
    pub total_amount_minor: u64,
    pub cadence: CartBillingCadence,
    #[serde(alias = "extended_jcs_blake3")]
    pub extended_jcs_blake3: CanonicalHex64,
}

impl ExtendedQuoteProvenancePin {
    /// Seals a new [`ExtendedQuoteProvenancePin`] binding base quote provenance plus tax,
    /// discount, total, and recurring billing cadence (`RT2-32`).
    pub fn seal(
        base: crate::types::ProvenanceRecord,
        tax_minor: u64,
        discount_minor: u64,
        total_amount_minor: u64,
        cadence: CartBillingCadence,
    ) -> Result<Self, WebMcpGateError> {
        cadence.validate()?;
        let projection = ExtendedProvenanceDigestProjection {
            base_fields_jcs_blake3: &base.fields_jcs_blake3,
            tax_minor,
            discount_minor,
            total_amount_minor,
            cadence,
        };
        let jcs_bytes = canonicalize_jcs(&projection)?;
        let digest = blake3::hash(&jcs_bytes);
        let extended_jcs_blake3 = CanonicalHex64::from_bytes(digest.as_bytes());
        Ok(Self {
            base,
            tax_minor,
            discount_minor,
            total_amount_minor,
            cadence,
            extended_jcs_blake3,
        })
    }

    /// Verifies both the base [`crate::types::ProvenanceRecord`] and the extended tax, discount,
    /// total, and billing cadence digest against `cart` and `observed_cadence` (`RT2-32`).
    pub fn verify_cart_match(
        &self,
        cart: &CartMandate,
        expected_origin: &CanonicalOrigin,
        expected_currency: CurrencySpec,
        observed_cadence: CartBillingCadence,
    ) -> Result<(), WebMcpGateError> {
        self.cadence.validate()?;
        observed_cadence.validate()?;
        let projection = ExtendedProvenanceDigestProjection {
            base_fields_jcs_blake3: &self.base.fields_jcs_blake3,
            tax_minor: self.tax_minor,
            discount_minor: self.discount_minor,
            total_amount_minor: self.total_amount_minor,
            cadence: self.cadence,
        };
        let jcs_bytes = canonicalize_jcs(&projection)?;
        let expected_digest = CanonicalHex64::from_bytes(blake3::hash(&jcs_bytes).as_bytes());
        if expected_digest != self.extended_jcs_blake3 {
            return Err(WebMcpGateError::SalesMandateError(
                "ExtendedQuoteProvenancePin extended_jcs_blake3 tamper mismatch (RT2-32)"
                    .to_string(),
            ));
        }
        if cart.line_items.len() != 1 {
            return Err(WebMcpGateError::SalesMandateError(
                "ExtendedQuoteProvenancePin requires exact single-SKU line_items parity (RT2-32)"
                    .to_string(),
            ));
        }
        let item = &cart.line_items[0];
        self.base.verify_match(
            expected_origin,
            &cart.quote_id,
            &item.sku,
            item.unit_price_minor,
            expected_currency,
            cart.state_version,
        )?;
        if self.tax_minor != cart.tax_minor
            || self.discount_minor != cart.discount_minor
            || self.total_amount_minor != cart.total_amount_minor
            || self.cadence != observed_cadence
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "ExtendedQuoteProvenancePin mismatch (drip-pricing or subscription trap blocked, RT2-32): pinned (tax={}, disc={}, total={}, recurring={}) != cart (tax={}, disc={}, total={}, recurring={})",
                self.tax_minor,
                self.discount_minor,
                self.total_amount_minor,
                self.cadence.is_recurring,
                cart.tax_minor,
                cart.discount_minor,
                cart.total_amount_minor,
                observed_cadence.is_recurring,
            )));
        }
        Ok(())
    }
}
