use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize};

use crate::attestation::{
    Ed25519Identity, JwsArtifactTyp, base64url_encode, decode_jws_ijson_segment,
    split_jws_three_parts, verify_detached_jws_with_typ_and_kid,
};
use crate::error::WebMcpGateError;
use crate::jcs::{canonicalize_jcs, jcs_sha256_hex};
use crate::types::{BoundedLruMap, CanonicalHex64, CompanyId, PrincipalId};
use crate::verified_kernel::{
    X402SettlementDecisionInput, capabilities::AdmittedX402Settlement, decide_x402_settlement,
};

use super::*;

// ============================================================================
// `x402` v1 / v2 M2M Header & Payload Codec (CAIP-2 Network IDs + Ed25519 JWS)
// ============================================================================

/// Wire version of the `x402` M2M micropayment protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum X402ProtocolVersion {
    /// Legacy `x402/v1` (`X-PAYMENT` / `X-PAYMENT-RESPONSE`).
    #[serde(rename = "x402/v1", alias = "v1", alias = "V1")]
    V1,
    /// Normative `x402` v2 (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`).
    #[serde(
        rename = "https://x402.org/a2a/v2",
        alias = "x402/v2",
        alias = "v2",
        alias = "V2"
    )]
    V2,
}

/// Type alias for [`X402ProtocolVersion`] (`RT-36`).
pub type X402Version = X402ProtocolVersion;
///
/// Validates a CAIP-2 blockchain network identifier (`<namespace>:<reference>`, e.g. `"eip155:8453"`).
///
/// Per CAIP-2 specification:
/// - `namespace`: 3..=8 chars matching `[-a-z0-9]`
/// - `reference`: 1..=32 chars matching `[-_a-zA-Z0-9]`
pub fn validate_caip2_network_id(network: &str) -> Result<(), WebMcpGateError> {
    if network != network.trim() || network.chars().any(char::is_control) {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-2 network ID '{network}': surrounding whitespace or control characters forbidden"
        )));
    }
    let Some((namespace, reference)) = network.split_once(':') else {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-2 network ID '{network}': missing ':' separator (expected e.g. 'eip155:8453')"
        )));
    };
    if reference.contains(':') {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-2 network ID '{network}': multiple ':' separators"
        )));
    }
    if !(3..=8).contains(&namespace.len())
        || !namespace
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-2 namespace '{namespace}' in '{network}' (expected 3-8 [-a-z0-9] chars)"
        )));
    }
    if !(1..=32).contains(&reference.len())
        || !reference
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-2 reference '{reference}' in '{network}' (expected 1-32 [-_a-zA-Z0-9] chars)"
        )));
    }
    Ok(())
}

/// Validates a CAIP-19 blockchain asset identifier (`<caip2_chain_id>/<asset_namespace>:<asset_reference>`,
/// e.g. `"eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913"`, `RT2-48`).
///
/// Returns `(chain_id, asset_namespace, asset_reference)` on success.
pub fn validate_caip19_asset_id(asset_id: &str) -> Result<(&str, &str, &str), WebMcpGateError> {
    if asset_id.is_empty()
        || asset_id != asset_id.trim()
        || asset_id
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-19 asset ID '{asset_id}': empty, whitespace, or control characters forbidden (RT2-48)"
        )));
    }
    let Some((chain_id, asset_part)) = asset_id.split_once('/') else {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-19 asset ID '{asset_id}': missing '/' separator (RT2-48)"
        )));
    };
    if asset_part.contains('/') {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-19 asset ID '{asset_id}': multiple '/' separators (RT2-48)"
        )));
    }
    validate_caip2_network_id(chain_id)?;
    let Some((asset_namespace, asset_reference)) = asset_part.split_once(':') else {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-19 asset ID '{asset_id}': missing ':' in asset part (RT2-48)"
        )));
    };
    if asset_reference.contains(':') {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-19 asset ID '{asset_id}': multiple ':' in asset part (RT2-48)"
        )));
    }
    if !(3..=8).contains(&asset_namespace.len())
        || !asset_namespace
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-19 asset namespace '{asset_namespace}' in '{asset_id}' (expected 3..=8 [-a-z0-9] chars, RT2-48)"
        )));
    }
    if !(1..=128).contains(&asset_reference.len())
        || !asset_reference
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '%'))
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "invalid CAIP-19 asset reference '{asset_reference}' in '{asset_id}' (expected 1..=128 [-.%a-zA-Z0-9] chars, RT2-48)"
        )));
    }
    Ok((chain_id, asset_namespace, asset_reference))
}

/// Verifies `caip19_asset_id` is syntactically valid and belongs to `expected_caip2_network` (`RT2-48`).
pub fn validate_caip19_matches_caip2(
    caip19_asset_id: &str,
    expected_caip2_network: &str,
) -> Result<(), WebMcpGateError> {
    let (chain_id, _, _) = validate_caip19_asset_id(caip19_asset_id)?;
    validate_caip2_network_id(expected_caip2_network)?;
    if chain_id != expected_caip2_network {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "CAIP-19 chain_id '{chain_id}' does not match expected CAIP-2 network '{expected_caip2_network}' (RT2-48)"
        )));
    }
    Ok(())
}

fn encode_x402_header<T: Serialize>(
    header_name: &str,
    value: &T,
) -> Result<(String, String), WebMcpGateError> {
    let jcs = canonicalize_jcs(value)?;
    Ok((header_name.to_string(), base64url_encode(&jcs)))
}

fn decode_x402_header_json<T: serde::de::DeserializeOwned>(
    raw_header: &str,
    label: &str,
) -> Result<T, WebMcpGateError> {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "{label} header value must not be empty"
        )));
    }
    if trimmed.starts_with('{') {
        let ijson_val =
            crate::jcs::parse_strict_ijson_slice(trimmed.as_bytes(), crate::jcs::MAX_JCS_DEPTH)
                .map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid {label} I-JSON payload: {e}"
                    ))
                })?;
        serde_json::from_value(ijson_val).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!("invalid {label} JSON payload: {e}"))
        })
    } else {
        decode_jws_ijson_segment(trimmed, label)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))
    }
}

fn decode_x402_versioned_header<T, F>(
    header_name: &str,
    header_value: &str,
    v2_header: &str,
    v1_header: &str,
    kind: &str,
    extract_version: F,
) -> Result<(T, X402ProtocolVersion), WebMcpGateError>
where
    T: serde::de::DeserializeOwned,
    F: FnOnce(&T) -> X402ProtocolVersion,
{
    if header_name.chars().any(char::is_control) {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "x402 {kind} header_name contains control characters"
        )));
    }
    let norm = header_name.trim().to_ascii_uppercase();
    let expected_version = if norm == v2_header {
        X402ProtocolVersion::V2
    } else if norm == v1_header {
        X402ProtocolVersion::V1
    } else {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "unsupported x402 {kind} header '{header_name}' (expected '{v2_header}' or '{v1_header}')"
        )));
    };
    let parsed: T = decode_x402_header_json(header_value, &norm)?;
    let declared_version = extract_version(&parsed);
    if declared_version != expected_version {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "x402 {kind} header/version mismatch: header '{norm}' requires {expected_version:?}, payload declared {declared_version:?}"
        )));
    }
    Ok((parsed, expected_version))
}

/// `x402` `PAYMENT-REQUIRED` M2M payment challenge descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct X402Challenge {
    pub version: X402ProtocolVersion,
    #[serde(alias = "challenge_id")]
    pub challenge_id: String,
    #[serde(alias = "resource_uri")]
    pub resource_uri: String,
    #[serde(alias = "payee_address")]
    pub payee_address: String,
    #[serde(alias = "amount_minor")]
    pub amount_minor: u64,
    #[serde(alias = "asset_symbol")]
    pub asset_symbol: String,
    #[serde(alias = "caip2_network")]
    pub caip2_network: String,
    #[serde(
        default,
        alias = "checkout_hash_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub checkout_hash_sha256: Option<String>,
    #[serde(alias = "expires_at_unix")]
    pub expires_at_unix: u64,
    pub nonce: String,
}

impl X402Challenge {
    /// Validates external HTTPS `resource_uri`, token hygiene, CAIP-2 network syntax, non-zero
    /// integer minor amount, optional 64-hex `checkout_hash_sha256`, and expiry window (`RT-36`, `RT-38`).
    pub fn validate(&self, now_unix: u64) -> Result<(), WebMcpGateError> {
        if self.challenge_id.trim().is_empty()
            || self.resource_uri.trim().is_empty()
            || self.payee_address.trim().is_empty()
            || self.nonce.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402Challenge missing challenge_id, resource_uri, payee_address, or nonce"
                    .to_string(),
            ));
        }
        validate_idempotency_token("X402Challenge.challenge_id", &self.challenge_id)?;
        validate_idempotency_token("X402Challenge.nonce", &self.nonce)?;
        if self.payee_address != self.payee_address.trim()
            || self
                .payee_address
                .chars()
                .any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402Challenge payee_address must be trimmed printable ASCII without whitespace"
                    .to_string(),
            ));
        }
        validate_external_https_url(&self.resource_uri).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "X402Challenge invalid resource_uri '{}': {e}",
                self.resource_uri
            ))
        })?;
        if self.amount_minor == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "X402Challenge amount_minor must be > 0".to_string(),
            ));
        }
        validate_currency_code(&self.asset_symbol)?;
        validate_caip2_network_id(&self.caip2_network)?;
        if let Some(ref ch_hash) = self.checkout_hash_sha256 {
            let _ = CanonicalHex64::parse(ch_hash).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "X402Challenge invalid checkout_hash_sha256: {e}"
                ))
            })?;
        }
        if now_unix == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "X402Challenge::validate requires non-zero now_unix".to_string(),
            ));
        }
        if self.expires_at_unix == 0 || now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "X402Challenge '{}' expired at {} (now = {now_unix})",
                self.challenge_id, self.expires_at_unix
            )));
        }
        // RT2-48: Enforce <= 3_600s TTL cap on X402Challenge so challenges cannot outlive replay cache.
        if self.expires_at_unix.saturating_sub(now_unix) > MAX_X402_CHALLENGE_TTL_SECS {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "X402Challenge '{}' TTL ({}s) exceeds maximum allowed {MAX_X402_CHALLENGE_TTL_SECS}s (RT2-48)",
                self.challenge_id,
                self.expires_at_unix.saturating_sub(now_unix)
            )));
        }
        Ok(())
    }

    fn validate_structural(&self) -> Result<(), WebMcpGateError> {
        if self.expires_at_unix == 0 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "X402Challenge '{}' expires_at_unix must be > 0",
                self.challenge_id
            )));
        }
        self.validate(self.expires_at_unix.saturating_sub(1).max(1))
    }

    /// Validates structural invariants and encodes the challenge into the version-matched HTTP
    /// header (`PAYMENT-REQUIRED` for `V2`, `X-PAYMENT-REQUIRED` for `V1`, `RT-36`, `RT2-48`).
    pub fn encode_header(&self) -> Result<(String, String), WebMcpGateError> {
        self.validate_structural()?;
        let hdr = match self.version {
            X402ProtocolVersion::V2 => X402_HEADER_PAYMENT_REQUIRED,
            X402ProtocolVersion::V1 => X402_V1_HEADER_PAYMENT_REQUIRED,
        };
        encode_x402_header(hdr, self)
    }

    /// Validates structural and live `now_unix` expiry invariants before encoding the challenge
    /// into `(PAYMENT-REQUIRED | X-PAYMENT-REQUIRED, <base64url(JCS(self))>)` (`RT-36`).
    pub fn encode_header_at(&self, now_unix: u64) -> Result<(String, String), WebMcpGateError> {
        self.validate(now_unix)?;
        let hdr = match self.version {
            X402ProtocolVersion::V2 => X402_HEADER_PAYMENT_REQUIRED,
            X402ProtocolVersion::V1 => X402_V1_HEADER_PAYMENT_REQUIRED,
        };
        encode_x402_header(hdr, self)
    }

    /// Decodes and validates an `X402Challenge` from a `PAYMENT-REQUIRED` header value.
    pub fn decode_header(header_value: &str, now_unix: u64) -> Result<Self, WebMcpGateError> {
        let challenge: Self = decode_x402_header_json(header_value, X402_HEADER_PAYMENT_REQUIRED)?;
        challenge.validate(now_unix)?;
        Ok(challenge)
    }

    /// Decodes and validates an `X402Challenge` while enforcing strict HTTP header-to-version
    /// parity (`PAYMENT-REQUIRED` <-> `V2`, `X-PAYMENT-REQUIRED` <-> `V1`, `RT-36`).
    pub fn decode_named_header(
        header_name: &str,
        header_value: &str,
        now_unix: u64,
    ) -> Result<Self, WebMcpGateError> {
        let (challenge, _): (Self, _) = decode_x402_versioned_header(
            header_name,
            header_value,
            X402_HEADER_PAYMENT_REQUIRED,
            X402_V1_HEADER_PAYMENT_REQUIRED,
            "challenge",
            |c: &Self| c.version,
        )?;
        challenge.validate(now_unix)?;
        Ok(challenge)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedX402ProofClaims<'a> {
    version: X402ProtocolVersion,
    challenge_id: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    resource_uri: &'a str,
    payer_agent_id: &'a str,
    payee_address: &'a str,
    amount_minor: u64,
    asset_symbol: &'a str,
    caip2_network: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkout_hash_sha256: &'a Option<String>,
    nonce: &'a str,
    issued_at_unix: u64,
    expires_at_unix: u64,
    signer_kid: &'a str,
}

/// `x402` signed payment proof carried in `PAYMENT-SIGNATURE` (v2) or `X-PAYMENT` (v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct X402PaymentProof {
    pub version: X402ProtocolVersion,
    pub challenge_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource_uri: String,
    pub payer_agent_id: String,
    pub payee_address: String,
    pub amount_minor: u64,
    pub asset_symbol: String,
    pub caip2_network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_hash_sha256: Option<String>,
    pub nonce: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signer_kid: String,
    pub detached_jws: String,
}

impl<'de> Deserialize<'de> for X402PaymentProof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawX402PaymentProof {
            version: X402ProtocolVersion,
            #[serde(alias = "challenge_id")]
            challenge_id: String,
            #[serde(default, alias = "resource_uri")]
            resource_uri: String,
            #[serde(alias = "payer_agent_id")]
            payer_agent_id: String,
            #[serde(alias = "payee_address")]
            payee_address: String,
            #[serde(alias = "amount_minor")]
            amount_minor: u64,
            #[serde(alias = "asset_symbol")]
            asset_symbol: String,
            #[serde(alias = "caip2_network")]
            caip2_network: String,
            #[serde(default, alias = "checkout_hash_sha256")]
            checkout_hash_sha256: Option<String>,
            nonce: String,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(alias = "expires_at_unix")]
            expires_at_unix: u64,
            #[serde(alias = "signer_kid")]
            signer_kid: String,
            #[serde(alias = "detached_jws")]
            detached_jws: String,
        }

        let raw = RawX402PaymentProof::deserialize(deserializer)?;
        if raw.version == X402ProtocolVersion::V2 && raw.resource_uri.trim().is_empty() {
            return Err(D::Error::custom(
                "X402PaymentProof v2 requires non-empty resourceUri binding (RT-36)",
            ));
        }
        if !raw.resource_uri.is_empty() {
            validate_external_https_url(&raw.resource_uri).map_err(D::Error::custom)?;
        }
        Ok(Self {
            version: raw.version,
            challenge_id: raw.challenge_id,
            resource_uri: raw.resource_uri,
            payer_agent_id: raw.payer_agent_id,
            payee_address: raw.payee_address,
            amount_minor: raw.amount_minor,
            asset_symbol: raw.asset_symbol,
            caip2_network: raw.caip2_network,
            checkout_hash_sha256: raw.checkout_hash_sha256,
            nonce: raw.nonce,
            issued_at_unix: raw.issued_at_unix,
            expires_at_unix: raw.expires_at_unix,
            signer_kid: raw.signer_kid,
            detached_jws: raw.detached_jws,
        })
    }
}

impl X402PaymentProof {
    fn unsigned_claims(&self) -> UnsignedX402ProofClaims<'_> {
        UnsignedX402ProofClaims {
            version: self.version,
            challenge_id: &self.challenge_id,
            resource_uri: &self.resource_uri,
            payer_agent_id: &self.payer_agent_id,
            payee_address: &self.payee_address,
            amount_minor: self.amount_minor,
            asset_symbol: &self.asset_symbol,
            caip2_network: &self.caip2_network,
            checkout_hash_sha256: &self.checkout_hash_sha256,
            nonce: &self.nonce,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            signer_kid: &self.signer_kid,
        }
    }

    /// Canonical HTTP header name for this proof's protocol version (`PAYMENT-SIGNATURE` or `X-PAYMENT`).
    #[must_use]
    pub const fn header_name(&self) -> &'static str {
        match self.version {
            X402ProtocolVersion::V2 => X402_HEADER_PAYMENT_SIGNATURE,
            X402ProtocolVersion::V1 => X402_V1_HEADER_PAYMENT,
        }
    }

    fn validate_internal(
        &self,
        now_unix: Option<u64>,
        require_resource_uri: bool,
    ) -> Result<(), WebMcpGateError> {
        validate_idempotency_token("X402PaymentProof.challenge_id", &self.challenge_id)?;
        validate_idempotency_token("X402PaymentProof.nonce", &self.nonce)?;
        if require_resource_uri || self.version == X402ProtocolVersion::V2 {
            if self.resource_uri.trim().is_empty() {
                return Err(WebMcpGateError::SalesMandateError(
                    "X402PaymentProof missing mandatory resource_uri binding (RT-36)".to_string(),
                ));
            }
            validate_external_https_url(&self.resource_uri).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "X402PaymentProof invalid resource_uri '{}': {e}",
                    self.resource_uri
                ))
            })?;
        } else if !self.resource_uri.is_empty() {
            validate_external_https_url(&self.resource_uri).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "X402PaymentProof invalid resource_uri '{}': {e}",
                    self.resource_uri
                ))
            })?;
        }
        if self.payer_agent_id.trim().is_empty()
            || self.payee_address.trim().is_empty()
            || self.signer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof missing payer_agent_id, payee_address, or signer_kid".to_string(),
            ));
        }
        if self.payee_address != self.payee_address.trim()
            || self
                .payee_address
                .chars()
                .any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof payee_address contains whitespace or control characters"
                    .to_string(),
            ));
        }
        if self.signer_kid != self.signer_kid.trim()
            || self.signer_kid.chars().any(char::is_control)
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof signer_kid contains surrounding whitespace or control characters"
                    .to_string(),
            ));
        }
        let _ = PrincipalId::parse(&self.payer_agent_id)?;
        if self.amount_minor == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof amount_minor must be > 0".to_string(),
            ));
        }
        validate_currency_code(&self.asset_symbol)?;
        validate_caip2_network_id(&self.caip2_network)?;
        if let Some(ref ch_hash) = self.checkout_hash_sha256 {
            let _ = CanonicalHex64::parse(ch_hash).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "X402PaymentProof invalid checkout_hash_sha256: {e}"
                ))
            })?;
        }
        const MAX_X402_TTL_SECS: u64 = 3_600;
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof expires_at_unix must be strictly greater than issued_at_unix"
                    .to_string(),
            ));
        }
        if self.expires_at_unix.saturating_sub(self.issued_at_unix) > MAX_X402_TTL_SECS {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "X402PaymentProof validity window ({}s) exceeds maximum allowed {MAX_X402_TTL_SECS}s",
                self.expires_at_unix.saturating_sub(self.issued_at_unix)
            )));
        }
        if let Some(now) = now_unix {
            if now >= self.expires_at_unix {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "X402PaymentProof expired at {} (now = {now})",
                    self.expires_at_unix
                )));
            }
            if self.issued_at_unix > now.saturating_add(MAX_X402_CLOCK_SKEW_SECS) {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "X402PaymentProof issued_at_unix ({}) is future-dated beyond allowed clock skew ({now} + {MAX_X402_CLOCK_SKEW_SECS}s)",
                    self.issued_at_unix
                )));
            }
        }
        let _ = split_jws_three_parts(&self.detached_jws)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        Ok(())
    }

    /// Validates structural, `resource_uri`, `CanonicalHex64`, clock-skew (`issued_at_unix <= now + 30s`),
    /// and expiry invariants on this [`X402PaymentProof`] (`RT-36`). Fails closed when `now_unix == 0`.
    pub fn validate(&self, now_unix: u64) -> Result<(), WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof::validate requires non-zero now_unix".to_string(),
            ));
        }
        self.validate_internal(Some(now_unix), true)
    }

    /// Constructs and signs an [`X402PaymentProof`] answering `challenge` with `payer_signer`,
    /// binding `challenge.resource_uri` directly into the signed JCS claims (`RT-36`).
    pub fn sign_for_challenge(
        challenge: &X402Challenge,
        payer_agent_id: &str,
        issued_at_unix: u64,
        expires_at_unix: u64,
        payer_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        challenge.validate(issued_at_unix)?;
        if expires_at_unix <= issued_at_unix || expires_at_unix > challenge.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof validity window must satisfy issued_at_unix < expires_at_unix <= challenge.expires_at_unix"
                    .to_string(),
            ));
        }
        let mut proof = Self {
            version: challenge.version,
            challenge_id: challenge.challenge_id.clone(),
            resource_uri: challenge.resource_uri.clone(),
            payer_agent_id: payer_agent_id.to_string(),
            payee_address: challenge.payee_address.clone(),
            amount_minor: challenge.amount_minor,
            asset_symbol: challenge.asset_symbol.clone(),
            caip2_network: challenge.caip2_network.clone(),
            checkout_hash_sha256: challenge.checkout_hash_sha256.clone(),
            nonce: challenge.nonce.clone(),
            issued_at_unix,
            expires_at_unix,
            signer_kid: payer_signer.kid().to_string(),
            detached_jws: String::new(),
        };
        proof.detached_jws = payer_signer
            .sign_detached_jws_typed(&proof.unsigned_claims(), JwsArtifactTyp::X402PaymentProof)?;
        proof.validate(issued_at_unix)?;
        Ok(proof)
    }

    /// Verifies CAIP-2 network ID, version & `resource_uri` parity, clock-skew bounds
    /// (`issued_at_unix <= now_unix + 30s`), expiry, and Ed25519 JWS signature
    /// (`typ = "x402-payment+jws"`), returning the 64-hex SHA-256 digest of the unsigned proof claims.
    pub fn verify_against_challenge(
        &self,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        challenge.validate(now_unix)?;
        self.validate(now_unix)?;

        if self.version != challenge.version
            || self.resource_uri != challenge.resource_uri
            || self.challenge_id != challenge.challenge_id
            || self.payee_address != challenge.payee_address
            || self.amount_minor != challenge.amount_minor
            || self.asset_symbol != challenge.asset_symbol
            || self.caip2_network != challenge.caip2_network
            || self.checkout_hash_sha256 != challenge.checkout_hash_sha256
            || self.nonce != challenge.nonce
            || self.expires_at_unix > challenge.expires_at_unix
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof claims (version, resource_uri, amount, network, or nonce) do not match X402Challenge"
                    .to_string(),
            ));
        }

        let _ = verify_detached_jws_with_typ_and_kid(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_payer_vk,
            JwsArtifactTyp::X402PaymentProof,
            &self.signer_kid,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "X402PaymentProof Ed25519 JWS verification failed: {e}"
            ))
        })?;

        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Verifies this [`X402PaymentProof`] against `challenge` and atomically records its
    /// `(caip2_network, challenge_id, nonce)` tuple as single-use spent in `replay_ledger` (`RT-36`).
    pub fn verify_against_challenge_with_ledger(
        &self,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        now_unix: u64,
        replay_ledger: &mut X402ReplayLedger,
    ) -> Result<String, WebMcpGateError> {
        replay_ledger.verify_and_record_proof(self, challenge, expected_payer_vk, now_unix)
    }

    /// Validates structural invariants and encodes the proof into
    /// `(PAYMENT-SIGNATURE | X-PAYMENT, <base64url(JCS(self))>)` (`RT-36`).
    pub fn encode_header(&self) -> Result<(String, String), WebMcpGateError> {
        self.validate_internal(None, true)?;
        encode_x402_header(self.header_name(), self)
    }

    /// Validates structural, clock-skew, and expiry invariants at `now_unix` before encoding into
    /// `(PAYMENT-SIGNATURE | X-PAYMENT, <base64url(JCS(self))>)` (`RT-36`).
    pub fn encode_header_at(&self, now_unix: u64) -> Result<(String, String), WebMcpGateError> {
        self.validate(now_unix)?;
        encode_x402_header(self.header_name(), self)
    }

    /// Decodes an [`X402PaymentProof`] while enforcing strict HTTP header-to-version parity
    /// (`PAYMENT-SIGNATURE` <-> `V2`, `X-PAYMENT` <-> `V1`, `RT-36`).
    pub fn decode_header(header_name: &str, header_value: &str) -> Result<Self, WebMcpGateError> {
        let (proof, expected_version): (Self, _) = decode_x402_versioned_header(
            header_name,
            header_value,
            X402_HEADER_PAYMENT_SIGNATURE,
            X402_V1_HEADER_PAYMENT,
            "payment",
            |p: &Self| p.version,
        )?;
        proof.validate_internal(None, expected_version == X402ProtocolVersion::V2)?;
        Ok(proof)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedX402ReceiptClaims<'a> {
    version: X402ProtocolVersion,
    challenge_id: &'a str,
    proof_hash_sha256: &'a str,
    settlement_tx_ref: &'a str,
    caip2_network: &'a str,
    settled_amount_minor: u64,
    asset_symbol: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    payee_address: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkout_hash_sha256: Option<&'a str>,
    settled_at_unix: u64,
    signer_kid: &'a str,
}

/// `x402` signed settlement receipt carried in `PAYMENT-RESPONSE` (v2) or `X-PAYMENT-RESPONSE` (v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct X402SettlementReceipt {
    pub version: X402ProtocolVersion,
    #[serde(alias = "challenge_id")]
    pub challenge_id: String,
    #[serde(alias = "proof_hash_sha256")]
    pub proof_hash_sha256: String,
    #[serde(alias = "settlement_tx_ref")]
    pub settlement_tx_ref: String,
    #[serde(alias = "caip2_network")]
    pub caip2_network: String,
    #[serde(alias = "settled_amount_minor")]
    pub settled_amount_minor: u64,
    #[serde(alias = "asset_symbol")]
    pub asset_symbol: String,
    #[serde(
        default,
        alias = "payee_address",
        skip_serializing_if = "Option::is_none"
    )]
    pub payee_address: Option<String>,
    #[serde(
        default,
        alias = "checkout_hash_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub checkout_hash_sha256: Option<String>,
    #[serde(alias = "settled_at_unix")]
    pub settled_at_unix: u64,
    #[serde(alias = "signer_kid")]
    pub signer_kid: String,
    #[serde(alias = "detached_jws")]
    pub detached_jws: String,
}

impl X402SettlementReceipt {
    fn unsigned_claims(&self) -> UnsignedX402ReceiptClaims<'_> {
        UnsignedX402ReceiptClaims {
            version: self.version,
            challenge_id: &self.challenge_id,
            proof_hash_sha256: &self.proof_hash_sha256,
            settlement_tx_ref: &self.settlement_tx_ref,
            caip2_network: &self.caip2_network,
            settled_amount_minor: self.settled_amount_minor,
            asset_symbol: &self.asset_symbol,
            payee_address: self.payee_address.as_deref(),
            checkout_hash_sha256: self.checkout_hash_sha256.as_deref(),
            settled_at_unix: self.settled_at_unix,
            signer_kid: &self.signer_kid,
        }
    }

    /// Canonical HTTP response header name (`PAYMENT-RESPONSE` for v2, `X-PAYMENT-RESPONSE` for v1).
    #[must_use]
    pub const fn header_name(&self) -> &'static str {
        match self.version {
            X402ProtocolVersion::V2 => X402_HEADER_PAYMENT_RESPONSE,
            X402ProtocolVersion::V1 => X402_V1_HEADER_PAYMENT_RESPONSE,
        }
    }

    /// Validates structural, `CanonicalHex64`, currency, CAIP-2, and non-zero settlement amount
    /// invariants on this [`X402SettlementReceipt`] (`RT-36`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        validate_idempotency_token("X402SettlementReceipt.challenge_id", &self.challenge_id)?;
        if self.settlement_tx_ref.trim().is_empty()
            || self.settlement_tx_ref != self.settlement_tx_ref.trim()
            || self
                .settlement_tx_ref
                .chars()
                .any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402SettlementReceipt settlement_tx_ref must be non-empty trimmed printable ASCII"
                    .to_string(),
            ));
        }
        if self.signer_kid.trim().is_empty()
            || self.signer_kid != self.signer_kid.trim()
            || self.signer_kid.chars().any(char::is_control)
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402SettlementReceipt signer_kid must be non-empty without surrounding whitespace or controls"
                    .to_string(),
            ));
        }
        if self.settled_amount_minor == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "X402SettlementReceipt settled_amount_minor must be > 0".to_string(),
            ));
        }
        if self.settled_at_unix == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "X402SettlementReceipt settled_at_unix must be > 0".to_string(),
            ));
        }
        validate_currency_code(&self.asset_symbol)?;
        validate_caip2_network_id(&self.caip2_network)?;
        if let Some(ref payee) = self.payee_address
            && (payee.trim().is_empty()
                || payee != payee.trim()
                || payee
                    .chars()
                    .any(|c| c.is_control() || c.is_ascii_whitespace()))
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402SettlementReceipt payee_address must be non-empty trimmed printable ASCII (RT2-48)"
                    .to_string(),
            ));
        }
        if let Some(ref ch_hash) = self.checkout_hash_sha256 {
            let _ = CanonicalHex64::parse(ch_hash).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "X402SettlementReceipt invalid checkout_hash_sha256 (RT2-48): {e}"
                ))
            })?;
        }
        let _ = CanonicalHex64::parse(&self.proof_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "X402SettlementReceipt invalid proof_hash_sha256: {e}"
            ))
        })?;
        let _ = split_jws_three_parts(&self.detached_jws)
            .map_err(|e| WebMcpGateError::SalesMandateError(e.to_string()))?;
        Ok(())
    }

    /// Verifies `proof` against `challenge`, then seals and signs an [`X402SettlementReceipt`].
    pub fn seal_and_sign(
        proof: &X402PaymentProof,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        settlement_tx_ref: &str,
        settled_at_unix: u64,
        merchant_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let proof_hash_sha256 =
            proof.verify_against_challenge(challenge, expected_payer_vk, settled_at_unix)?;
        Self::seal_verified_proof_hash(
            proof.version,
            challenge,
            proof_hash_sha256,
            settlement_tx_ref,
            settled_at_unix,
            merchant_signer,
        )
    }

    /// Verifies `proof` against `challenge` with single-use `replay_ledger` enforcement, then seals
    /// and signs an [`X402SettlementReceipt`] (`RT-36`).
    pub fn seal_and_sign_with_ledger(
        proof: &X402PaymentProof,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        settlement_tx_ref: &str,
        settled_at_unix: u64,
        merchant_signer: &Ed25519Identity,
        replay_ledger: &mut X402ReplayLedger,
    ) -> Result<Self, WebMcpGateError> {
        // L-2: Verify proof & check replay freshness read-only, seal the settlement receipt
        // (validating `settlement_tx_ref` and `merchant_signer.kid()`), and burn the nonce in
        // `replay_ledger` ONLY after sealing succeeds so a bad `settlement_tx_ref` cannot burn
        // a valid proof nonce.
        let proof_hash_sha256 =
            proof.verify_against_challenge(challenge, expected_payer_vk, settled_at_unix)?;
        if replay_ledger.is_spent(
            &challenge.caip2_network,
            &challenge.challenge_id,
            &challenge.nonce,
            settled_at_unix,
        ) {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: format!(
                    "{}:{}:{}",
                    challenge.caip2_network, challenge.challenge_id, challenge.nonce
                ),
                reason: "replayed x402 payment proof nonce rejected (single-use ledger)"
                    .to_string(),
            });
        }
        let receipt = Self::seal_verified_proof_hash(
            proof.version,
            challenge,
            proof_hash_sha256,
            settlement_tx_ref,
            settled_at_unix,
            merchant_signer,
        )?;
        let _ = replay_ledger.verify_and_record_proof(
            proof,
            challenge,
            expected_payer_vk,
            settled_at_unix,
        )?;
        Ok(receipt)
    }

    fn seal_verified_proof_hash(
        version: X402ProtocolVersion,
        challenge: &X402Challenge,
        proof_hash_sha256: String,
        settlement_tx_ref: &str,
        settled_at_unix: u64,
        merchant_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let mut receipt = Self {
            version,
            challenge_id: challenge.challenge_id.clone(),
            proof_hash_sha256,
            settlement_tx_ref: settlement_tx_ref.to_string(),
            caip2_network: challenge.caip2_network.clone(),
            settled_amount_minor: challenge.amount_minor,
            asset_symbol: challenge.asset_symbol.clone(),
            payee_address: Some(challenge.payee_address.clone()),
            checkout_hash_sha256: challenge.checkout_hash_sha256.clone(),
            settled_at_unix,
            signer_kid: merchant_signer.kid().to_string(),
            detached_jws: String::new(),
        };
        receipt.detached_jws = merchant_signer.sign_detached_jws_typed(
            &receipt.unsigned_claims(),
            JwsArtifactTyp::X402SettlementReceipt,
        )?;
        receipt.validate()?;
        Ok(receipt)
    }

    /// Verifies structural invariants, `CanonicalHex64` proof digest, CAIP-2 network ID, and
    /// Merchant Ed25519 detached JWS signature (`typ = "x402-receipt+jws"`) on the receipt.
    pub fn verify(&self, expected_merchant_vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
        self.validate()?;
        let _ = verify_detached_jws_with_typ_and_kid(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_merchant_vk,
            JwsArtifactTyp::X402SettlementReceipt,
            &self.signer_kid,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "X402SettlementReceipt Ed25519 JWS verification failed: {e}"
            ))
        })?;
        Ok(())
    }

    /// Verifies signature AND exact binding of `(challenge_id, version, caip2_network,
    /// settled_amount_minor, asset_symbol, payee_address, checkout_hash_sha256)` against
    /// `challenge` (`RT2-48`, `RT2-11`).
    pub fn verify_against_challenge(
        &self,
        challenge: &X402Challenge,
        expected_merchant_vk: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        self.verify(expected_merchant_vk)?;
        if self.version != challenge.version
            || self.challenge_id != challenge.challenge_id
            || self.caip2_network != challenge.caip2_network
            || self.settled_amount_minor != challenge.amount_minor
            || self.asset_symbol != challenge.asset_symbol
            || self.payee_address.as_deref() != Some(challenge.payee_address.as_str())
            || self.checkout_hash_sha256 != challenge.checkout_hash_sha256
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402SettlementReceipt claims (payee_address, checkout_hash_sha256, amount, network, or challenge_id) do not match X402Challenge (RT2-48)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Validates structural invariants and encodes the receipt into
    /// `(PAYMENT-RESPONSE | X-PAYMENT-RESPONSE, <base64url(JCS(self))>)` (`RT-36`).
    pub fn encode_header(&self) -> Result<(String, String), WebMcpGateError> {
        self.validate()?;
        encode_x402_header(self.header_name(), self)
    }

    /// Decodes an [`X402SettlementReceipt`] while enforcing strict HTTP header-to-version parity
    /// (`PAYMENT-RESPONSE` <-> `V2`, `X-PAYMENT-RESPONSE` <-> `V1`, `RT-36`).
    pub fn decode_header(header_name: &str, header_value: &str) -> Result<Self, WebMcpGateError> {
        let (receipt, _): (Self, _) = decode_x402_versioned_header(
            header_name,
            header_value,
            X402_HEADER_PAYMENT_RESPONSE,
            X402_V1_HEADER_PAYMENT_RESPONSE,
            "receipt",
            |r: &Self| r.version,
        )?;
        receipt.validate()?;
        Ok(receipt)
    }
}

/// Bounded single-use anti-replay ledger for `x402` M2M payment proofs tracking spent
/// `(facilitator_or_network, challenge_id, nonce)` tuples (`16,384` entries, `RT-35`, `RT-36`).
#[derive(Debug, Clone)]
pub struct X402ReplayLedger {
    max_entries: usize,
    spent_nonces: BoundedLruMap<(String, String, String), String>,
}

impl Default for X402ReplayLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl X402ReplayLedger {
    /// Maximum tracked `x402` challenge nonces (`RT-35`).
    pub const MAX_ENTRIES: usize = MAX_X402_REPLAY_ENTRIES;

    /// Creates a new bounded `X402ReplayLedger` with [`MAX_X402_REPLAY_ENTRIES`] (`16,384`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entries(Self::MAX_ENTRIES)
    }

    /// Creates a new bounded `X402ReplayLedger` with an explicit deterministic capacity and
    /// `3,600s` TTL (`RT-35`, `M-1`). Fails closed on full unexpired replay buckets.
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            spent_nonces: BoundedLruMap::new(cap, 3_600),
        }
    }

    /// Configured maximum entries (`RT-35`).
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.spent_nonces.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spent_nonces.is_empty()
    }

    /// Returns `true` if `(facilitator_or_network, challenge_id, nonce)` has already been spent (`RT-36`).
    #[must_use]
    pub fn is_spent(
        &self,
        facilitator_or_network: &str,
        challenge_id: &str,
        nonce: &str,
        now_unix: u64,
    ) -> bool {
        let key = (
            facilitator_or_network.to_string(),
            challenge_id.to_string(),
            nonce.to_string(),
        );
        self.spent_nonces.contains_key_at(&key, now_unix)
    }

    /// Verifies an [`X402PaymentProof`] against `challenge` and records
    /// `(challenge.caip2_network, challenge.challenge_id, challenge.nonce)` as single-use spent (`RT-01`, `RT-36`).
    pub fn verify_and_record_proof(
        &mut self,
        proof: &X402PaymentProof,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        self.verify_and_record_proof_for_facilitator(
            &challenge.caip2_network,
            proof,
            challenge,
            expected_payer_vk,
            now_unix,
        )
    }

    /// Verifies an [`X402PaymentProof`] against `challenge` and records
    /// `(facilitator_or_network, challenge.challenge_id, challenge.nonce)` as single-use spent (`RT-36`).
    pub fn verify_and_record_proof_for_facilitator(
        &mut self,
        facilitator_or_network: &str,
        proof: &X402PaymentProof,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        validate_idempotency_token(
            "X402ReplayLedger.facilitator_or_network",
            facilitator_or_network,
        )?;
        let proof_hash = proof.verify_against_challenge(challenge, expected_payer_vk, now_unix)?;
        let tuple_key = (
            facilitator_or_network.to_string(),
            challenge.challenge_id.clone(),
            challenge.nonce.clone(),
        );
        if self.spent_nonces.contains_key_at(&tuple_key, now_unix) {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: format!("{}:{}:{}", tuple_key.0, tuple_key.1, tuple_key.2),
                reason: "replayed x402 payment proof nonce rejected (single-use ledger)"
                    .to_string(),
            });
        }
        self.spent_nonces.try_insert_no_live_eviction(
            tuple_key,
            proof_hash.clone(),
            now_unix,
            "X402ReplayLedger::spent_nonces",
        )?;
        Ok(proof_hash)
    }

    /// Verifies an [`X402PaymentProof`] against `challenge`, enforces CAIP-19 asset & server-pinned
    /// payee parity, checks cross-rail mutual exclusion against [`SettledCheckoutRegistry`] (`RT2-13`),
    /// mints an unforgeable [`AdmittedX402Settlement`] kernel witness (`RT2-11`), and atomically
    /// records both the single-use `x402` nonce and the cross-rail settled `checkout_hash_sha256`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_record_proof_with_cross_rail(
        &mut self,
        buyer_company_id: &CompanyId,
        proof: &X402PaymentProof,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        expected_cart_total_minor: u64,
        allowed_payee_address: &str,
        expected_caip19_asset_id: &str,
        now_unix: u64,
        cross_rail_registry: &mut SettledCheckoutRegistry,
    ) -> Result<(String, AdmittedX402Settlement), WebMcpGateError> {
        validate_caip19_matches_caip2(expected_caip19_asset_id, &challenge.caip2_network)?;
        let checkout_hash_str = challenge.checkout_hash_sha256.as_deref().ok_or_else(|| {
            WebMcpGateError::SalesMandateError(
                "cross-rail x402 settlement requires challenge.checkout_hash_sha256 (RT2-13)"
                    .to_string(),
            )
        })?;
        let checkout_hash_hex = CanonicalHex64::parse(checkout_hash_str)?;

        let proof_hash = proof.verify_against_challenge(challenge, expected_payer_vk, now_unix)?;
        let tuple_key = (
            challenge.caip2_network.clone(),
            challenge.challenge_id.clone(),
            challenge.nonce.clone(),
        );
        let already_replayed_nonce = self.spent_nonces.contains_key_at(&tuple_key, now_unix);
        let already_settled_other_rail = cross_rail_registry
            .verify_checkout_unsettled(buyer_company_id, &checkout_hash_hex, now_unix)
            .is_err();

        let payee_hash = *blake3::hash(challenge.payee_address.as_bytes()).as_bytes();
        let allowed_payee_hash = *blake3::hash(allowed_payee_address.as_bytes()).as_bytes();
        let asset_net_hash = *blake3::hash(
            format!("{expected_caip19_asset_id}|{}", challenge.caip2_network).as_bytes(),
        )
        .as_bytes();

        let witness = decide_x402_settlement(X402SettlementDecisionInput {
            checkout_hash: checkout_hash_hex.to_bytes(),
            expected_checkout_hash: checkout_hash_hex.to_bytes(),
            payee_destination_hash: payee_hash,
            allowed_payee_destination_hash: allowed_payee_hash,
            asset_and_network_hash: asset_net_hash,
            expected_asset_and_network_hash: asset_net_hash,
            amount_minor: challenge.amount_minor,
            expected_cart_total_minor,
            now_unix,
            expires_at_unix: challenge.expires_at_unix,
            signature_and_receipt_verified: true,
            already_replayed_or_settled_on_other_rail: already_replayed_nonce
                || already_settled_other_rail,
        })
        .map_err(|e| e.into_gate_error(checkout_hash_hex.as_str()))?;

        // Commit cross-rail registry and replay ledger atomically after kernel admission.
        cross_rail_registry.record_settled_checkout(
            buyer_company_id,
            checkout_hash_hex,
            SalesPaymentRail::UsdcX402,
            now_unix,
        )?;
        self.spent_nonces.try_insert_no_live_eviction(
            tuple_key,
            proof_hash.clone(),
            now_unix,
            "X402ReplayLedger::spent_nonces",
        )?;
        Ok((proof_hash, witness))
    }
}
