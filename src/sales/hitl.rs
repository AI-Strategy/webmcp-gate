use std::collections::BTreeSet;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::attestation::{
    Ed25519Identity, JwsArtifactTyp, attach_middle_jws_segment, base64url_decode, base64url_encode,
    decode_jws_ijson_segment, split_jws_three_parts, strip_middle_jws_segment,
    verify_detached_jws_with_typ, verify_detached_jws_with_typ_and_kid,
};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::types::{CanonicalHex64, CanonicalOrigin, CompanyId, PrincipalId};

use super::*;

/// W3C WebAuthn / FIDO2 hardware passkey assertion proving live human presence (`UP = 1`, bit `0x01`)
/// and user verification (`UV = 1`, bit `0x04`) over a HITL approval ticket hash (`SOTA-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebAuthnHitlAssertion {
    #[serde(alias = "credential_id")]
    pub credential_id: String,
    #[serde(alias = "authenticator_data", alias = "authenticator_data_b64")]
    pub authenticator_data: String,
    #[serde(alias = "client_data_json")]
    pub client_data_json: String,
    #[serde(
        default,
        alias = "signature_b64",
        skip_serializing_if = "Option::is_none"
    )]
    pub signature: Option<String>,
}

/// Verified WebAuthn passkey assertion metadata returned by [`WebAuthnHitlAssertion::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebAuthnAssertion {
    pub credential_id: String,
    pub rp_origin: CanonicalOrigin,
    pub sign_count: u32,
}

impl WebAuthnHitlAssertion {
    /// WebAuthn `authenticatorData` User Present (`UP`) flag bit (`0x01`).
    pub const FLAG_USER_PRESENT: u8 = 0x01;
    /// WebAuthn `authenticatorData` User Verified (`UV`) flag bit (`0x04`).
    pub const FLAG_USER_VERIFIED: u8 = 0x04;
    /// WebAuthn `authenticatorData` Backup Eligibility (`BE`) flag bit (`0x08`).
    pub const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
    /// WebAuthn `authenticatorData` Backup State (`BS`) flag bit (`0x10`).
    pub const FLAG_BACKUP_STATE: u8 = 0x10;
    /// WebAuthn `authenticatorData` Attested Credential Data (`AT`) flag bit (`0x40`).
    pub const FLAG_ATTESTED_CRED_DATA: u8 = 0x40;
    /// WebAuthn `authenticatorData` Extension Data (`ED`) flag bit (`0x80`).
    pub const FLAG_EXTENSION_DATA: u8 = 0x80;

    /// Constructs and signs an Ed25519 FIDO2/WebAuthn assertion binding `ticket_hash_sha256` with
    /// explicit `flags` (use `FLAG_USER_PRESENT | FLAG_USER_VERIFIED` = `0x05` for valid assertions).
    pub fn sign_ed25519_passkey_with_flags(
        credential_id_raw: &[u8],
        rp_origin: &str,
        flags: u8,
        sign_count: u32,
        ticket_hash_sha256: &str,
        passkey_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        if credential_id_raw.is_empty() || credential_id_raw.len() > 256 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn credential_id must be 1..=256 bytes".to_string(),
            ));
        }
        let parsed_origin = CanonicalOrigin::parse(rp_origin)?;
        let ticket_hex = CanonicalHex64::parse(ticket_hash_sha256)?;

        let rp_id_hash = Sha256::digest(parsed_origin.host().as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());

        let challenge_b64 = base64url_encode(&ticket_hex.to_bytes());
        let client_data_obj = json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": parsed_origin.as_str(),
            "crossOrigin": false,
        });
        let client_data_str = serde_json::to_string(&client_data_obj)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

        let client_data_hash = Sha256::digest(client_data_str.as_bytes());
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_data_hash);

        let sig_jws = passkey_signer.sign_detached_jws_typed(
            &json!({
                "webauthnSignedInputB64": base64url_encode(&signed_msg),
            }),
            JwsArtifactTyp::Ap2HitlTicket,
        )?;

        Ok(Self {
            credential_id: base64url_encode(credential_id_raw),
            authenticator_data: base64url_encode(&auth_data),
            client_data_json: client_data_str,
            signature: Some(sig_jws),
        })
    }

    /// Constructs and signs a hardware-verified (`UP=1, UV=1`) Ed25519 WebAuthn HITL assertion (`SOTA-10`).
    pub fn sign_verified_passkey(
        credential_id_raw: &[u8],
        rp_origin: &str,
        sign_count: u32,
        ticket_hash_sha256: &str,
        passkey_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        Self::sign_ed25519_passkey_with_flags(
            credential_id_raw,
            rp_origin,
            Self::FLAG_USER_PRESENT | Self::FLAG_USER_VERIFIED,
            sign_count,
            ticket_hash_sha256,
            passkey_signer,
        )
    }

    /// Verifies W3C WebAuthn `authenticatorData` (`>= 37` bytes, `UP == 1`, `UV == 1`, `rpIdHash`),
    /// `clientDataJSON` (`type == "webauthn.get"`, `crossOrigin != true`, `challenge` binding
    /// `expected_ticket_hash_sha256`), and optional passkey signature (`SOTA-10`).
    pub fn verify(
        &self,
        expected_ticket_hash_sha256: &str,
        allowed_rp_origins: &BTreeSet<CanonicalOrigin>,
        expected_passkey_vk: Option<&[u8; 32]>,
        require_signature: bool,
    ) -> Result<VerifiedWebAuthnAssertion, WebMcpGateError> {
        if allowed_rp_origins.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn HITL verification requires non-empty allowed_rp_origins (fail-closed)"
                    .to_string(),
            ));
        }
        if self.credential_id.is_empty() || self.credential_id != self.credential_id.trim() {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn credential_id must be non-empty without surrounding whitespace (RT2-12)"
                    .to_string(),
            ));
        }
        let cred_bytes = base64url_decode(&self.credential_id).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid WebAuthn credential_id base64url: {e}"
            ))
        })?;
        if cred_bytes.is_empty() || cred_bytes.len() > 256 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn credential_id decoded length must be 1..=256 bytes".to_string(),
            ));
        }

        if self.authenticator_data.is_empty()
            || self.authenticator_data != self.authenticator_data.trim()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn authenticator_data must be non-empty without surrounding whitespace (RT2-12)"
                    .to_string(),
            ));
        }
        let auth_data = base64url_decode(&self.authenticator_data).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid WebAuthn authenticator_data base64url: {e}"
            ))
        })?;
        if auth_data.len() < 37 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthn authenticator_data length {} < minimum 37 bytes",
                auth_data.len()
            )));
        }

        let flags = auth_data[32];
        if (flags & Self::FLAG_USER_PRESENT) == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn HITL assertion rejected: User Present (UP=1, bit 0x01) flag is 0"
                    .to_string(),
            ));
        }
        if (flags & Self::FLAG_USER_VERIFIED) == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn HITL assertion rejected: User Verified (UV=1, bit 0x04) flag is 0"
                    .to_string(),
            ));
        }
        // RT2-12: Reject invalid W3C WebAuthn backup state (BE=0 && BS=1).
        if (flags & Self::FLAG_BACKUP_ELIGIBLE) == 0 && (flags & Self::FLAG_BACKUP_STATE) != 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn HITL assertion rejected: invalid backup flags (BE=0 with BS=1, RT2-12)"
                    .to_string(),
            ));
        }
        // RT2-12: Enforce exact 37-byte authenticatorData length when AT=0 and ED=0.
        if (flags & (Self::FLAG_ATTESTED_CRED_DATA | Self::FLAG_EXTENSION_DATA)) == 0
            && auth_data.len() != 37
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthn authenticator_data trailing bytes rejected: length {} != 37 when AT=0 and ED=0 (RT2-12)",
                auth_data.len()
            )));
        }

        // RT2-12: Hash exact untrimmed `client_data_json` bytes (never `.trim()` before hashing).
        let client_data_bytes = if self.client_data_json.starts_with('{') {
            self.client_data_json.as_bytes().to_vec()
        } else if self.client_data_json != self.client_data_json.trim() {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn client_data_json contains leading or trailing whitespace (RT2-12)"
                    .to_string(),
            ));
        } else {
            base64url_decode(&self.client_data_json).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "invalid WebAuthn client_data_json encoding: {e}"
                ))
            })?
        };
        let client_data: Value =
            crate::jcs::parse_strict_ijson_slice(&client_data_bytes, crate::jcs::MAX_JCS_DEPTH)
                .map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid WebAuthn clientDataJSON: {e}"
                    ))
                })?;

        if client_data.get("type").and_then(Value::as_str) != Some("webauthn.get") {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn clientDataJSON 'type' must equal 'webauthn.get'".to_string(),
            ));
        }
        // RT2-12: Reject any present `crossOrigin` field not strictly equal to `Value::Bool(false)`.
        if let Some(cross_origin_val) = client_data.get("crossOrigin")
            && cross_origin_val != &Value::Bool(false)
        {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn crossOrigin field must be absent or strictly boolean false (RT2-12)"
                    .to_string(),
            ));
        }

        let origin_str = client_data
            .get("origin")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::SalesMandateError(
                    "WebAuthn clientDataJSON missing string 'origin'".to_string(),
                )
            })?;
        let parsed_cd_origin = CanonicalOrigin::parse(origin_str)?;
        if !allowed_rp_origins.contains(&parsed_cd_origin) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthn clientDataJSON origin '{}' is not in allowed_rp_origins",
                parsed_cd_origin.as_str()
            )));
        }
        let expected_rp_hash = Sha256::digest(parsed_cd_origin.host().as_bytes());
        if auth_data[..32] != expected_rp_hash[..] {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn authenticatorData rpIdHash does not match SHA-256(clientDataJSON.origin.host)"
                    .to_string(),
            ));
        }
        let sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

        let challenge_str = client_data
            .get("challenge")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::SalesMandateError(
                    "WebAuthn clientDataJSON missing string 'challenge'".to_string(),
                )
            })?;
        let ticket_hex = CanonicalHex64::parse(expected_ticket_hash_sha256)?;
        let expected_b64_bytes = base64url_encode(&ticket_hex.to_bytes());
        let expected_b64_ascii = base64url_encode(ticket_hex.as_str().as_bytes());
        if challenge_str != ticket_hex.as_str()
            && challenge_str != expected_b64_bytes
            && challenge_str != expected_b64_ascii
        {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn clientDataJSON challenge does not bind expected HitlApprovalTicket SHA-256"
                    .to_string(),
            ));
        }

        match (&self.signature, expected_passkey_vk) {
            (Some(sig_str), Some(vk_bytes)) => {
                let client_data_hash = Sha256::digest(&client_data_bytes);
                let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
                signed_msg.extend_from_slice(&auth_data);
                signed_msg.extend_from_slice(&client_data_hash);

                if sig_str.contains("..") {
                    let _ = verify_detached_jws_with_typ(
                        sig_str,
                        &json!({
                            "webauthnSignedInputB64": base64url_encode(&signed_msg),
                        }),
                        vk_bytes,
                        JwsArtifactTyp::Ap2HitlTicket,
                    )
                    .map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "WebAuthn passkey JWS signature verification failed: {e}"
                        ))
                    })?;
                } else {
                    let raw_sig = base64url_decode(sig_str).map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "invalid WebAuthn signature base64url: {e}"
                        ))
                    })?;
                    let sig_arr: [u8; 64] = raw_sig.as_slice().try_into().map_err(|_| {
                        WebMcpGateError::SalesMandateError(
                            "WebAuthn Ed25519 signature must be 64 bytes".to_string(),
                        )
                    })?;
                    let vk = VerifyingKey::from_bytes(vk_bytes).map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "invalid WebAuthn verifying key: {e}"
                        ))
                    })?;
                    if vk.is_weak() {
                        return Err(WebMcpGateError::SalesMandateError(
                            "rejected weak WebAuthn Ed25519 public key".to_string(),
                        ));
                    }
                    let signature = Signature::from_bytes(&sig_arr);
                    vk.verify_strict(&signed_msg, &signature).map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "WebAuthn Ed25519 passkey signature invalid: {e}"
                        ))
                    })?;
                }
            }
            (Some(_), None) => {
                return Err(WebMcpGateError::SalesMandateError(
                    "WebAuthn passkey signature present but no expected_passkey_vk provided (fail-closed)"
                        .to_string(),
                ));
            }
            (None, _) if require_signature => {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires signed WebAuthn passkey assertion signature"
                        .to_string(),
                ));
            }
            (None, _) => {}
        }

        Ok(VerifiedWebAuthnAssertion {
            credential_id: self.credential_id.clone(),
            rp_origin: parsed_cd_origin,
            sign_count,
        })
    }

    /// Verifies this WebAuthn assertion against a principal-bound [`WebAuthnPasskeyRecord`],
    /// enforcing strict hardware-vs-software key separation (`passkey_vk != hitl_surface_vk`),
    /// `credential_id`, `approver_id`, `buyer_company_id`, `rp_id`, origin, challenge, and `UV=1`
    /// (`RT2-12`).
    pub fn verify_with_passkey_record(
        &self,
        expected_ticket_hash_sha256: &str,
        allowed_rp_origins: &BTreeSet<CanonicalOrigin>,
        passkey_record: &WebAuthnPasskeyRecord,
        hitl_surface_vk: &[u8; 32],
        expected_approver_id: &str,
        expected_company_id: &CompanyId,
    ) -> Result<VerifiedWebAuthnAssertion, WebMcpGateError> {
        passkey_record.validate_separated_from_surface(hitl_surface_vk)?;
        if self.credential_id != passkey_record.credential_id {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthn credential_id '{}' does not match registered WebAuthnPasskeyRecord '{}' (RT2-12)",
                self.credential_id, passkey_record.credential_id
            )));
        }
        if passkey_record.approver_id != expected_approver_id {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthnPasskeyRecord approver_id '{}' != ticket approver_id '{expected_approver_id}' (RT2-12)",
                passkey_record.approver_id
            )));
        }
        if &passkey_record.buyer_company_id != expected_company_id {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthnPasskeyRecord buyer_company_id '{}' != checkout buyer_company_id '{expected_company_id}' (RT2-12)",
                passkey_record.buyer_company_id
            )));
        }
        let verified = self.verify(
            expected_ticket_hash_sha256,
            allowed_rp_origins,
            Some(&passkey_record.verifying_key),
            true,
        )?;
        if verified.rp_origin.host() != passkey_record.rp_id {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthn rp_origin host '{}' != registered WebAuthnPasskeyRecord rp_id '{}' (RT2-12)",
                verified.rp_origin.host(),
                passkey_record.rp_id
            )));
        }
        Ok(verified)
    }
}

/// Cryptographically bound payment-rail, instrument, tenant/agent principal, mid-chain failure
/// acknowledgement, and optional WebAuthn hardware assertion claims signed inside
/// [`HitlApprovalTicket`] (`RT-18`, `RT-21`, `SOTA-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HitlTicketScopeBinding {
    #[serde(alias = "buyer_company_id")]
    pub buyer_company_id: String,
    #[serde(alias = "buyer_agent_id")]
    pub buyer_agent_id: String,
    #[serde(alias = "payment_rail")]
    pub payment_rail: SalesPaymentRail,
    #[serde(alias = "payment_instrument_ref")]
    pub payment_instrument_ref: String,
    #[serde(alias = "total_amount_minor")]
    pub total_amount_minor: u64,
    pub currency: String,
    #[serde(
        default,
        alias = "acknowledged_failure_hashes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub acknowledged_failure_hashes: Vec<String>,
    #[serde(
        default,
        alias = "webauthn_assertion",
        skip_serializing_if = "Option::is_none"
    )]
    pub webauthn_assertion: Option<WebAuthnHitlAssertion>,
}

impl HitlTicketScopeBinding {
    /// Validates canonical company/agent identifiers, tokenized instrument reference, currency,
    /// and 64-hex failure digests.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let _ = CompanyId::parse(&self.buyer_company_id)?;
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        validate_tokenized_instrument_ref(&self.payment_instrument_ref)?;
        let _ = validate_currency_code(&self.currency)?;
        for h in &self.acknowledged_failure_hashes {
            let _ = CanonicalHex64::parse(h).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "invalid acknowledged_failure_hashes digest '{h}': {e}"
                ))
            })?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedHitlTicketClaims<'a> {
    ticket_id: &'a str,
    checkout_hash_sha256: &'a str,
    state_version: u64,
    merchant_origin: &'a str,
    tool_name: &'a str,
    approver_id: &'a str,
    issued_at_unix: u64,
    expires_at_unix: u64,
    signer_kid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    buyer_company_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buyer_agent_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_rail: Option<SalesPaymentRail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_instrument_ref: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_amount_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    currency: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acknowledged_failure_hashes: Option<&'a [String]>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedHitlTicketJwsClaims<'a> {
    #[serde(flatten)]
    core: UnsignedHitlTicketClaims<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    webauthn_assertion: Option<&'a WebAuthnHitlAssertion>,
}

/// Cryptographic HITL approval grant signed by a Trusted Surface Ed25519 key and strictly pinned
/// to `(checkout_hash_sha256, state_version, merchant_origin, tool_name)` plus optional/policy-gated
/// [`HitlTicketScopeBinding`] (`buyer_company_id`, `buyer_agent_id`, `payment_rail`,
/// `payment_instrument_ref`, `total_amount_minor`, `currency`, `acknowledged_failure_hashes`,
/// `webauthn_assertion`, `RT-18`, `RT-21`, `SOTA-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitlApprovalTicket {
    pub ticket_id: String,
    pub checkout_hash_sha256: String,
    pub state_version: u64,
    pub merchant_origin: String,
    pub tool_name: String,
    pub approver_id: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signer_kid: String,
    pub detached_jws: String,
}

impl Serialize for HitlApprovalTicket {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct WireHitlApprovalTicket<'a> {
            ticket_id: &'a str,
            checkout_hash_sha256: &'a str,
            state_version: u64,
            merchant_origin: &'a str,
            tool_name: &'a str,
            approver_id: &'a str,
            issued_at_unix: u64,
            expires_at_unix: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            buyer_company_id: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            buyer_agent_id: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_rail: Option<SalesPaymentRail>,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_instrument_ref: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            total_amount_minor: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            currency: Option<String>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            acknowledged_failure_hashes: Vec<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            webauthn_assertion: Option<WebAuthnHitlAssertion>,
            signer_kid: &'a str,
            detached_jws: &'a str,
        }

        let binding = self.scope_binding().map_err(serde::ser::Error::custom)?;
        WireHitlApprovalTicket {
            ticket_id: &self.ticket_id,
            checkout_hash_sha256: &self.checkout_hash_sha256,
            state_version: self.state_version,
            merchant_origin: &self.merchant_origin,
            tool_name: &self.tool_name,
            approver_id: &self.approver_id,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            buyer_company_id: binding.as_ref().map(|b| b.buyer_company_id.clone()),
            buyer_agent_id: binding.as_ref().map(|b| b.buyer_agent_id.clone()),
            payment_rail: binding.as_ref().map(|b| b.payment_rail),
            payment_instrument_ref: binding.as_ref().map(|b| b.payment_instrument_ref.clone()),
            total_amount_minor: binding.as_ref().map(|b| b.total_amount_minor),
            currency: binding.as_ref().map(|b| b.currency.clone()),
            acknowledged_failure_hashes: binding
                .as_ref()
                .map_or_else(Vec::new, |b| b.acknowledged_failure_hashes.clone()),
            webauthn_assertion: binding.and_then(|b| b.webauthn_assertion),
            signer_kid: &self.signer_kid,
            detached_jws: &self.detached_jws,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HitlApprovalTicket {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawHitlApprovalTicket {
            #[serde(alias = "ticket_id")]
            ticket_id: String,
            #[serde(alias = "checkout_hash_sha256")]
            checkout_hash_sha256: String,
            #[serde(alias = "state_version")]
            state_version: u64,
            #[serde(alias = "merchant_origin")]
            merchant_origin: String,
            #[serde(alias = "tool_name")]
            tool_name: String,
            #[serde(alias = "approver_id")]
            approver_id: String,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(alias = "expires_at_unix")]
            expires_at_unix: u64,
            #[serde(default, alias = "buyer_company_id")]
            buyer_company_id: Option<String>,
            #[serde(default, alias = "buyer_agent_id")]
            buyer_agent_id: Option<String>,
            #[serde(default, alias = "payment_rail")]
            payment_rail: Option<SalesPaymentRail>,
            #[serde(default, alias = "payment_instrument_ref")]
            payment_instrument_ref: Option<String>,
            #[serde(default, alias = "total_amount_minor")]
            total_amount_minor: Option<u64>,
            #[serde(default)]
            currency: Option<String>,
            #[serde(default, alias = "acknowledged_failure_hashes")]
            acknowledged_failure_hashes: Vec<String>,
            #[serde(default, alias = "webauthn_assertion")]
            webauthn_assertion: Option<WebAuthnHitlAssertion>,
            #[serde(default, alias = "signer_kid")]
            signer_kid: String,
            #[serde(default, alias = "detached_jws")]
            detached_jws: String,
        }

        let raw = RawHitlApprovalTicket::deserialize(deserializer)?;
        let has_any_scope_field = raw.buyer_company_id.is_some()
            || raw.buyer_agent_id.is_some()
            || raw.payment_rail.is_some()
            || raw.payment_instrument_ref.is_some()
            || raw.total_amount_minor.is_some()
            || raw.currency.is_some()
            || !raw.acknowledged_failure_hashes.is_empty()
            || raw.webauthn_assertion.is_some();

        let mut detached_jws = raw.detached_jws;
        if has_any_scope_field {
            let (
                Some(buyer_company_id),
                Some(buyer_agent_id),
                Some(payment_rail),
                Some(payment_instrument_ref),
                Some(total_amount_minor),
                Some(currency),
            ) = (
                raw.buyer_company_id,
                raw.buyer_agent_id,
                raw.payment_rail,
                raw.payment_instrument_ref,
                raw.total_amount_minor,
                raw.currency,
            )
            else {
                return Err(D::Error::custom(
                    "bound HitlApprovalTicket requires buyerCompanyId, buyerAgentId, paymentRail, paymentInstrumentRef, totalAmountMinor, and currency",
                ));
            };
            let wire_binding = HitlTicketScopeBinding {
                buyer_company_id,
                buyer_agent_id,
                payment_rail,
                payment_instrument_ref,
                total_amount_minor,
                currency,
                acknowledged_failure_hashes: raw.acknowledged_failure_hashes,
                webauthn_assertion: raw.webauthn_assertion,
            };
            wire_binding.validate().map_err(D::Error::custom)?;

            if !detached_jws.is_empty() {
                let (_, mid, _) = split_jws_three_parts(&detached_jws).map_err(D::Error::custom)?;
                if mid.is_empty() {
                    detached_jws = attach_middle_jws_segment(&detached_jws, &wire_binding)
                        .map_err(D::Error::custom)?;
                } else {
                    let jws_binding: HitlTicketScopeBinding =
                        decode_jws_ijson_segment(mid, "HitlApprovalTicket scope binding")
                            .map_err(D::Error::custom)?;
                    if jws_binding != wire_binding {
                        return Err(D::Error::custom(
                            "HitlApprovalTicket JSON scope fields conflict with signed JWS binding",
                        ));
                    }
                }
            }
        }

        Ok(Self {
            ticket_id: raw.ticket_id,
            checkout_hash_sha256: raw.checkout_hash_sha256,
            state_version: raw.state_version,
            merchant_origin: raw.merchant_origin,
            tool_name: raw.tool_name,
            approver_id: raw.approver_id,
            issued_at_unix: raw.issued_at_unix,
            expires_at_unix: raw.expires_at_unix,
            signer_kid: raw.signer_kid,
            detached_jws,
        })
    }
}

impl HitlApprovalTicket {
    pub(super) fn core_claims<'a>(
        &'a self,
        signer_kid: &'a str,
        binding: Option<&'a HitlTicketScopeBinding>,
    ) -> UnsignedHitlTicketClaims<'a> {
        UnsignedHitlTicketClaims {
            ticket_id: &self.ticket_id,
            checkout_hash_sha256: &self.checkout_hash_sha256,
            state_version: self.state_version,
            merchant_origin: &self.merchant_origin,
            tool_name: &self.tool_name,
            approver_id: &self.approver_id,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            signer_kid,
            buyer_company_id: binding.map(|b| b.buyer_company_id.as_str()),
            buyer_agent_id: binding.map(|b| b.buyer_agent_id.as_str()),
            payment_rail: binding.map(|b| b.payment_rail),
            payment_instrument_ref: binding.map(|b| b.payment_instrument_ref.as_str()),
            total_amount_minor: binding.map(|b| b.total_amount_minor),
            currency: binding.map(|b| b.currency.as_str()),
            acknowledged_failure_hashes: binding.map(|b| b.acknowledged_failure_hashes.as_slice()),
        }
    }

    fn full_jws_claims<'a>(
        &'a self,
        signer_kid: &'a str,
        binding: Option<&'a HitlTicketScopeBinding>,
    ) -> UnsignedHitlTicketJwsClaims<'a> {
        UnsignedHitlTicketJwsClaims {
            core: self.core_claims(signer_kid, binding),
            webauthn_assertion: binding.and_then(|b| b.webauthn_assertion.as_ref()),
        }
    }

    /// Extracts the signed [`HitlTicketScopeBinding`] attached to this ticket, when present.
    pub fn scope_binding(&self) -> Result<Option<HitlTicketScopeBinding>, WebMcpGateError> {
        if self.detached_jws.trim().is_empty() {
            return Ok(None);
        }
        let (_, mid, _) = split_jws_three_parts(&self.detached_jws)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        if mid.is_empty() {
            return Ok(None);
        }
        let binding: HitlTicketScopeBinding =
            decode_jws_ijson_segment(mid, "HitlApprovalTicket scope binding")
                .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        binding.validate()?;
        Ok(Some(binding))
    }

    /// Precomputes the canonical 64-hex `ticket_hash_sha256` for a bound ticket before sealing
    /// (allowing hardware FIDO2 passkeys to sign `ticket_hash_sha256` in `clientDataJSON.challenge`
    /// prior to [`Self::sign_bound`], `SOTA-10`).
    pub fn compute_bound_ticket_hash_sha256(
        &self,
        binding: &HitlTicketScopeBinding,
        signer_kid: &str,
    ) -> Result<String, WebMcpGateError> {
        binding.validate()?;
        jcs_sha256_hex(&self.core_claims(signer_kid, Some(binding)))
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS unsigned claims.
    pub fn compute_ticket_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        let binding = self.scope_binding()?;
        jcs_sha256_hex(&self.core_claims(&self.signer_kid, binding.as_ref()))
    }

    /// Signs a legacy/base ticket with `hitl_surface_signer` using [`JwsArtifactTyp::Ap2HitlTicket`]
    /// and returns `ticket_hash_sha256`.
    ///
    /// Prefer [`Self::sign_bound`] or [`Self::sign_for_checkout`] in `v0.4.0` callers to bind
    /// payment rail, tokenized instrument, principal identity, mid-chain failure hashes, and
    /// optional WebAuthn `UV=1` passkey assertions (`RT-18`, `RT-21`, `SOTA-10`).
    pub fn sign_with(
        &mut self,
        hitl_surface_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        self.signer_kid = hitl_surface_signer.kid().to_string();
        let (jws, hash) = hitl_surface_signer.sign_detached_jws_typed_and_hash(
            &self.core_claims(&self.signer_kid, None),
            JwsArtifactTyp::Ap2HitlTicket,
        )?;
        self.detached_jws = jws;
        Ok(hash)
    }

    /// Signs this ticket together with a strict [`HitlTicketScopeBinding`] (`RT-18`, `RT-21`,
    /// `SOTA-10`) using [`JwsArtifactTyp::Ap2HitlTicket`], returning `ticket_hash_sha256`.
    pub fn sign_bound(
        &mut self,
        binding: &HitlTicketScopeBinding,
        hitl_surface_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        binding.validate()?;
        self.signer_kid = hitl_surface_signer.kid().to_string();
        let ticket_hash = self.compute_bound_ticket_hash_sha256(binding, &self.signer_kid)?;
        if let Some(ref assertion) = binding.webauthn_assertion {
            // RT2-12: Validate structural WebAuthn invariants (`UP=1, UV=1`, RP origin, challenge)
            // without forcing key-confusion (`expected_passkey_vk == hitl_surface_vk`).
            let signing_rp_origins =
                BTreeSet::from([CanonicalOrigin::parse(&self.merchant_origin)?]);
            let mut structural_only = assertion.clone();
            structural_only.signature = None;
            let _ = structural_only.verify(&ticket_hash, &signing_rp_origins, None, false)?;
        }
        let raw_detached = hitl_surface_signer.sign_detached_jws_typed(
            &self.full_jws_claims(&self.signer_kid, Some(binding)),
            JwsArtifactTyp::Ap2HitlTicket,
        )?;
        self.detached_jws = attach_middle_jws_segment(&raw_detached, binding)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        Ok(ticket_hash)
    }

    /// Signs this ticket together with a strict [`HitlTicketScopeBinding`] while cryptographically
    /// verifying the attached WebAuthn `UV=1` assertion against a separate hardware
    /// [`WebAuthnPasskeyRecord`] (`passkey_vk != hitl_surface_vk`, `RT2-12`).
    pub fn sign_bound_with_passkey_record(
        &mut self,
        binding: &HitlTicketScopeBinding,
        passkey_record: &WebAuthnPasskeyRecord,
        allowed_rp_origins: &BTreeSet<CanonicalOrigin>,
        hitl_surface_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        binding.validate()?;
        let expected_company = CompanyId::parse(&binding.buyer_company_id)?;
        let ticket_hash =
            self.compute_bound_ticket_hash_sha256(binding, hitl_surface_signer.kid())?;
        let assertion = binding.webauthn_assertion.as_ref().ok_or_else(|| {
            WebMcpGateError::SalesMandateError(
                "sign_bound_with_passkey_record requires binding.webauthn_assertion (RT2-12)"
                    .to_string(),
            )
        })?;
        let _ = assertion.verify_with_passkey_record(
            &ticket_hash,
            allowed_rp_origins,
            passkey_record,
            &hitl_surface_signer.verifying_key_bytes(),
            &self.approver_id,
            &expected_company,
        )?;
        self.sign_bound(binding, hitl_surface_signer)
    }

    /// Convenience helper binding `(intent, cart, payment, acknowledged_failure_hashes,
    /// webauthn_assertion)` directly into this [`HitlApprovalTicket`] and signing with
    /// `hitl_surface_signer` (`RT-18`, `RT-21`, `SOTA-10`).
    pub fn sign_for_checkout(
        &mut self,
        intent: &IntentMandate,
        cart: &CartMandate,
        payment: &PaymentMandate,
        acknowledged_failure_hashes: Vec<String>,
        webauthn_assertion: Option<WebAuthnHitlAssertion>,
        hitl_surface_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        let binding = HitlTicketScopeBinding {
            buyer_company_id: intent.buyer_company_id.clone(),
            buyer_agent_id: intent.buyer_agent_id.clone(),
            payment_rail: payment.payment_rail,
            payment_instrument_ref: payment.payment_instrument_ref.clone(),
            total_amount_minor: cart.total_amount_minor,
            currency: cart.currency.clone(),
            acknowledged_failure_hashes,
            webauthn_assertion,
        };
        self.sign_bound(&binding, hitl_surface_signer)
    }

    /// Verifies expiry, exact binding to `(checkout_hash_sha256, state_version, merchant_origin, tool_name)`,
    /// optional attached WebAuthn assertion, and Trusted Surface Ed25519 JWS signature
    /// (`typ = "ap2-hitl-ticket+jws"`), returning `ticket_hash_sha256`.
    pub fn verify_binding(
        &self,
        expected_surface_vk: &[u8; 32],
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        let empty_rp_origins = BTreeSet::new();
        let (ticket_hash, _, _) = self.verify_binding_and_extract_scope(
            expected_surface_vk,
            expected_checkout_hash,
            expected_state_version,
            expected_merchant_origin,
            expected_tool_name,
            now_unix,
            false,
            &empty_rp_origins,
        )?;
        Ok(ticket_hash)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_binding_and_extract_scope(
        &self,
        expected_surface_vk: &[u8; 32],
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        now_unix: u64,
        require_webauthn_sig: bool,
        allowed_webauthn_rp_origins: &BTreeSet<CanonicalOrigin>,
    ) -> Result<
        (
            String,
            Option<HitlTicketScopeBinding>,
            Option<VerifiedWebAuthnAssertion>,
        ),
        WebMcpGateError,
    > {
        if self.ticket_id.trim().is_empty()
            || self.approver_id.trim().is_empty()
            || self.signer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "HitlApprovalTicket missing ticket_id, approver_id, or signer_kid".to_string(),
            ));
        }
        const MAX_HITL_TICKET_TTL_SECS: u64 = 3_600;
        if self.expires_at_unix <= self.issued_at_unix
            || now_unix >= self.expires_at_unix
            || self.issued_at_unix > now_unix.saturating_add(MAX_X402_CLOCK_SKEW_SECS)
            || self.expires_at_unix.saturating_sub(self.issued_at_unix) > MAX_HITL_TICKET_TTL_SECS
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket '{}' expired or future-dated at {} (now = {now_unix})",
                self.ticket_id, self.expires_at_unix
            )));
        }
        let _ = CanonicalHex64::parse(&self.checkout_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket invalid checkout_hash_sha256: {e}"
            ))
        })?;
        if self.checkout_hash_sha256 != expected_checkout_hash {
            return Err(WebMcpGateError::SalesMandateError(
                "HitlApprovalTicket checkout_hash_sha256 mismatch (cart mutated after approval)"
                    .to_string(),
            ));
        }
        if self.state_version != expected_state_version {
            return Err(WebMcpGateError::StaleWorkflowStateRejected {
                resource_id: self.ticket_id.clone(),
                expected_version: expected_state_version,
                actual_version: self.state_version,
                reason: "HitlApprovalTicket bound to stale cart state_version".to_string(),
            });
        }
        let parsed_ticket_origin = CanonicalOrigin::parse(&self.merchant_origin)?;
        let parsed_expected_origin = CanonicalOrigin::parse(expected_merchant_origin)?;
        if parsed_ticket_origin != parsed_expected_origin {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket merchant_origin '{}' != expected '{}'",
                self.merchant_origin, expected_merchant_origin
            )));
        }
        if self.tool_name != expected_tool_name {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket tool_name '{}' != expected '{}'",
                self.tool_name, expected_tool_name
            )));
        }

        let binding = self.scope_binding()?;
        let bare_detached = strip_middle_jws_segment(&self.detached_jws)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;

        let _ = match binding.as_ref() {
            Some(b) => verify_detached_jws_with_typ_and_kid(
                &bare_detached,
                &self.full_jws_claims(&self.signer_kid, Some(b)),
                expected_surface_vk,
                JwsArtifactTyp::Ap2HitlTicket,
                &self.signer_kid,
            ),
            None => verify_detached_jws_with_typ_and_kid(
                &bare_detached,
                &self.core_claims(&self.signer_kid, None),
                expected_surface_vk,
                JwsArtifactTyp::Ap2HitlTicket,
                &self.signer_kid,
            ),
        }
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket Ed25519 JWS verification failed: {e}"
            ))
        })?;

        let ticket_hash = jcs_sha256_hex(&self.core_claims(&self.signer_kid, binding.as_ref()))?;
        let mut verified_webauthn = None;
        if let Some(ref b) = binding
            && let Some(ref assertion) = b.webauthn_assertion
        {
            verified_webauthn = Some(assertion.verify(
                &ticket_hash,
                allowed_webauthn_rp_origins,
                Some(expected_surface_vk),
                require_webauthn_sig,
            )?);
        }

        Ok((ticket_hash, binding, verified_webauthn))
    }

    /// Verifies full HITL ticket cryptographic binding, rail/instrument/principal/amount/currency
    /// parity (`RT-18`), mid-chain failure hash coverage (`RT-21`), and strict hardware
    /// [`WebAuthnPasskeyRecord`] key-separated `UV=1` verification (`RT2-12`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_checkout_scope_with_passkey_registry(
        &self,
        expected_surface_vk: &[u8; 32],
        passkey_records: &std::collections::BTreeMap<String, WebAuthnPasskeyRecord>,
        intent: &IntentMandate,
        cart: &CartMandate,
        payment: &PaymentMandate,
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        unacknowledged_failure_hashes: &[String],
        require_payment_binding: bool,
        require_webauthn_uv: bool,
        allowed_webauthn_rp_origins: &BTreeSet<CanonicalOrigin>,
        now_unix: u64,
    ) -> Result<(String, Option<VerifiedWebAuthnAssertion>), WebMcpGateError> {
        // Verify ticket header/JWS/core claims first without falling back to `expected_surface_vk`
        // for the WebAuthn passkey signature.
        let (ticket_hash, binding_opt, _) = self.verify_binding_and_extract_scope_no_webauthn(
            expected_surface_vk,
            expected_checkout_hash,
            expected_state_version,
            expected_merchant_origin,
            expected_tool_name,
            now_unix,
        )?;

        let mut verified_webauthn = None;
        if let Some(ref b) = binding_opt {
            self.check_scope_binding_parity(
                b,
                intent,
                cart,
                payment,
                unacknowledged_failure_hashes,
            )?;
            if let Some(ref assertion) = b.webauthn_assertion {
                let buyer_company = CompanyId::parse(&intent.buyer_company_id)?;
                let passkey_rec = passkey_records.get(&assertion.credential_id).ok_or_else(|| {
                    WebMcpGateError::SalesMandateError(format!(
                        "unregistered WebAuthn credential_id '{}' rejected (WebAuthnPasskeyRecord registration required, RT2-12)",
                        assertion.credential_id
                    ))
                })?;
                verified_webauthn = Some(assertion.verify_with_passkey_record(
                    &ticket_hash,
                    allowed_webauthn_rp_origins,
                    passkey_rec,
                    expected_surface_vk,
                    &self.approver_id,
                    &buyer_company,
                )?);
            } else if require_webauthn_uv {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires WebAuthn UV=1 hardware passkey assertion on HitlApprovalTicket"
                        .to_string(),
                ));
            }
        } else {
            self.check_unbound_ticket_allowed(
                unacknowledged_failure_hashes,
                require_payment_binding,
                require_webauthn_uv,
            )?;
        }

        Ok((ticket_hash, verified_webauthn))
    }

    fn verify_binding_and_extract_scope_no_webauthn(
        &self,
        expected_surface_vk: &[u8; 32],
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        now_unix: u64,
    ) -> Result<(String, Option<HitlTicketScopeBinding>, ()), WebMcpGateError> {
        if self.ticket_id.trim().is_empty()
            || self.approver_id.trim().is_empty()
            || self.signer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "HitlApprovalTicket missing ticket_id, approver_id, or signer_kid".to_string(),
            ));
        }
        const MAX_HITL_TICKET_TTL_SECS: u64 = 3_600;
        if self.expires_at_unix <= self.issued_at_unix
            || now_unix >= self.expires_at_unix
            || self.issued_at_unix > now_unix.saturating_add(MAX_X402_CLOCK_SKEW_SECS)
            || self.expires_at_unix.saturating_sub(self.issued_at_unix) > MAX_HITL_TICKET_TTL_SECS
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket '{}' expired or future-dated at {} (now = {now_unix})",
                self.ticket_id, self.expires_at_unix
            )));
        }
        let _ = CanonicalHex64::parse(&self.checkout_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket invalid checkout_hash_sha256: {e}"
            ))
        })?;
        if self.checkout_hash_sha256 != expected_checkout_hash {
            return Err(WebMcpGateError::SalesMandateError(
                "HitlApprovalTicket checkout_hash_sha256 mismatch (cart mutated after approval)"
                    .to_string(),
            ));
        }
        if self.state_version != expected_state_version {
            return Err(WebMcpGateError::StaleWorkflowStateRejected {
                resource_id: self.ticket_id.clone(),
                expected_version: expected_state_version,
                actual_version: self.state_version,
                reason: "HitlApprovalTicket bound to stale cart state_version".to_string(),
            });
        }
        let parsed_ticket_origin = CanonicalOrigin::parse(&self.merchant_origin)?;
        let parsed_expected_origin = CanonicalOrigin::parse(expected_merchant_origin)?;
        if parsed_ticket_origin != parsed_expected_origin {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket merchant_origin '{}' != expected '{}'",
                self.merchant_origin, expected_merchant_origin
            )));
        }
        if self.tool_name != expected_tool_name {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket tool_name '{}' != expected '{}'",
                self.tool_name, expected_tool_name
            )));
        }

        let binding = self.scope_binding()?;
        let bare_detached = strip_middle_jws_segment(&self.detached_jws)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;

        let _ = match binding.as_ref() {
            Some(b) => verify_detached_jws_with_typ_and_kid(
                &bare_detached,
                &self.full_jws_claims(&self.signer_kid, Some(b)),
                expected_surface_vk,
                JwsArtifactTyp::Ap2HitlTicket,
                &self.signer_kid,
            ),
            None => verify_detached_jws_with_typ_and_kid(
                &bare_detached,
                &self.core_claims(&self.signer_kid, None),
                expected_surface_vk,
                JwsArtifactTyp::Ap2HitlTicket,
                &self.signer_kid,
            ),
        }
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket Ed25519 JWS verification failed: {e}"
            ))
        })?;

        let ticket_hash = jcs_sha256_hex(&self.core_claims(&self.signer_kid, binding.as_ref()))?;
        Ok((ticket_hash, binding, ()))
    }

    fn check_scope_binding_parity(
        &self,
        b: &HitlTicketScopeBinding,
        intent: &IntentMandate,
        cart: &CartMandate,
        payment: &PaymentMandate,
        unacknowledged_failure_hashes: &[String],
    ) -> Result<(), WebMcpGateError> {
        if b.buyer_company_id != intent.buyer_company_id {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket buyer_company_id '{}' != intent.buyer_company_id '{}'",
                b.buyer_company_id, intent.buyer_company_id
            )));
        }
        if b.buyer_agent_id != intent.buyer_agent_id {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket buyer_agent_id '{}' != intent.buyer_agent_id '{}'",
                b.buyer_agent_id, intent.buyer_agent_id
            )));
        }
        if b.payment_rail != payment.payment_rail {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket post-approval rail swap blocked: approved {:?}, presented {:?}",
                b.payment_rail, payment.payment_rail
            )));
        }
        if b.payment_instrument_ref != payment.payment_instrument_ref {
            return Err(WebMcpGateError::SalesMandateError(
                "HitlApprovalTicket post-approval payment_instrument_ref swap blocked".to_string(),
            ));
        }
        if b.total_amount_minor != cart.total_amount_minor
            || b.total_amount_minor != payment.payment_amount_minor
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket total_amount_minor ({}) != cart/payment total ({})",
                b.total_amount_minor, cart.total_amount_minor
            )));
        }
        if b.currency != cart.currency || b.currency != payment.currency {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket currency '{}' != cart/payment currency '{}'",
                b.currency, cart.currency
            )));
        }
        let ack_set: BTreeSet<&str> = b
            .acknowledged_failure_hashes
            .iter()
            .map(String::as_str)
            .collect();
        for req_hash in unacknowledged_failure_hashes {
            if !ack_set.contains(req_hash.as_str()) {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "Pizza Coupon Guard (RT-21): HitlApprovalTicket missing acknowledgement for mid-chain failure hash '{req_hash}'"
                )));
            }
        }
        Ok(())
    }

    fn check_unbound_ticket_allowed(
        &self,
        unacknowledged_failure_hashes: &[String],
        require_payment_binding: bool,
        require_webauthn_uv: bool,
    ) -> Result<(), WebMcpGateError> {
        if !unacknowledged_failure_hashes.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "Pizza Coupon Guard (RT-21): unacknowledged mid-chain failures require bound HitlApprovalTicket acknowledging every failure hash"
                    .to_string(),
            ));
        }
        if require_payment_binding {
            return Err(WebMcpGateError::SalesMandateError(
                "SalesGatePolicy requires payment-rail & instrument binding on HitlApprovalTicket (RT-18)"
                    .to_string(),
            ));
        }
        if require_webauthn_uv {
            return Err(WebMcpGateError::SalesMandateError(
                "SalesGatePolicy requires WebAuthn UV=1 hardware passkey assertion on HitlApprovalTicket (SOTA-10)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Verifies full HITL ticket cryptographic binding, rail/instrument/principal/amount/currency
    /// parity (`RT-18`), mid-chain failure hash coverage (`RT-21`), and WebAuthn `UV=1` policy
    /// requirements (`SOTA-10`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_checkout_scope(
        &self,
        expected_surface_vk: &[u8; 32],
        intent: &IntentMandate,
        cart: &CartMandate,
        payment: &PaymentMandate,
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        unacknowledged_failure_hashes: &[String],
        require_payment_binding: bool,
        require_webauthn_uv: bool,
        allowed_webauthn_rp_origins: &BTreeSet<CanonicalOrigin>,
        now_unix: u64,
    ) -> Result<(String, Option<VerifiedWebAuthnAssertion>), WebMcpGateError> {
        let (ticket_hash, binding_opt, verified_webauthn) = self.verify_binding_and_extract_scope(
            expected_surface_vk,
            expected_checkout_hash,
            expected_state_version,
            expected_merchant_origin,
            expected_tool_name,
            now_unix,
            require_webauthn_uv,
            allowed_webauthn_rp_origins,
        )?;

        if let Some(ref b) = binding_opt {
            if b.buyer_company_id != intent.buyer_company_id {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket buyer_company_id '{}' != intent.buyer_company_id '{}'",
                    b.buyer_company_id, intent.buyer_company_id
                )));
            }
            if b.buyer_agent_id != intent.buyer_agent_id {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket buyer_agent_id '{}' != intent.buyer_agent_id '{}'",
                    b.buyer_agent_id, intent.buyer_agent_id
                )));
            }
            if b.payment_rail != payment.payment_rail {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket post-approval rail swap blocked: approved {:?}, presented {:?}",
                    b.payment_rail, payment.payment_rail
                )));
            }
            if b.payment_instrument_ref != payment.payment_instrument_ref {
                return Err(WebMcpGateError::SalesMandateError(
                    "HitlApprovalTicket post-approval payment_instrument_ref swap blocked"
                        .to_string(),
                ));
            }
            if b.total_amount_minor != cart.total_amount_minor
                || b.total_amount_minor != payment.payment_amount_minor
            {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket total_amount_minor ({}) != cart/payment total ({})",
                    b.total_amount_minor, cart.total_amount_minor
                )));
            }
            if b.currency != cart.currency || b.currency != payment.currency {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket currency '{}' != cart/payment currency '{}'",
                    b.currency, cart.currency
                )));
            }
            let ack_set: BTreeSet<&str> = b
                .acknowledged_failure_hashes
                .iter()
                .map(String::as_str)
                .collect();
            for req_hash in unacknowledged_failure_hashes {
                if !ack_set.contains(req_hash.as_str()) {
                    return Err(WebMcpGateError::SalesMandateError(format!(
                        "Pizza Coupon Guard (RT-21): HitlApprovalTicket missing acknowledgement for mid-chain failure hash '{req_hash}'"
                    )));
                }
            }
            if require_webauthn_uv && b.webauthn_assertion.is_none() {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires WebAuthn UV=1 hardware passkey assertion on HitlApprovalTicket"
                        .to_string(),
                ));
            }
        } else {
            if !unacknowledged_failure_hashes.is_empty() {
                return Err(WebMcpGateError::SalesMandateError(
                    "Pizza Coupon Guard (RT-21): unacknowledged mid-chain failures require bound HitlApprovalTicket acknowledging every failure hash"
                        .to_string(),
                ));
            }
            if require_payment_binding {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires payment-rail & instrument binding on HitlApprovalTicket (RT-18)"
                        .to_string(),
                ));
            }
            if require_webauthn_uv {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires WebAuthn UV=1 hardware passkey assertion on HitlApprovalTicket (SOTA-10)"
                        .to_string(),
                ));
            }
        }

        Ok((ticket_hash, verified_webauthn))
    }
}
