//! UCP (`UCP-E-000006`) + AP2 Cryptographic Mandate Triplet (`Intent -> Cart -> Payment`),
//! HITL Approval Gate, East-West / Confused-Deputy / Idempotency Guards, and `x402` v1/v2 M2M Codec.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0`)
//! - **Zero Floating-Point Financial Math:** Every monetary field across [`IntentMandate`],
//!   [`SalesLineItem`], [`CartMandate`], [`PaymentMandate`], and [`X402Challenge`] uses strict
//!   unsigned 64-bit integer minor units (`u64`, e.g., USD cents or 6-decimal USDC micro-units)
//!   verified via `checked_mul`, `checked_add`, and `checked_sub` so IEEE-754 rounding bugs and
//!   integer-wraparound exploits are mathematically impossible.
//! - **RFC 8785 JCS + SHA-256 Mandate Chain & Dual Ed25519 Cart Binding:** Each layer hashes the
//!   RFC 8785 JCS canonicalization of the preceding layer (`intent_hash_sha256` ->
//!   `checkout_hash_sha256` -> `transaction_id = BASE64URL(sha256_bytes)`). [`CartMandate`]
//!   requires dual Ed25519 detached JWS signatures (`merchant_authorization_jws` preventing
//!   seller bait-and-switch pricing + `buyer_confirmation_jws` binding buyer consent).
//! - **PCI-DSS Zero-Raw-PAN & Zero-Raw-Secret Invariant:** [`validate_tokenized_instrument_ref`]
//!   rejects raw 13–19 digit payment card PANs (including hyphen- or space-delimited groups),
//!   CVV/PIN parameters, and raw credential prefixes (`sk_live_`, `ghp_`, `Bearer `, etc.),
//!   forcing tokenized instrument references only.
//! - **Deterministic HP vs HNP HITL Pause (Zero Premature Mutation):** When a checkout requires
//!   human approval (`human_present == true`, `!allow_autonomous_hnp`, or HNP spend ceiling
//!   exceeded) and no valid [`HitlApprovalTicket`] is attached, [`verify_ap2_checkout_gate`]
//!   returns `Ok(SalesGateOutcome::PauseForHitl { task_state: TaskState::InputRequired, .. })`
//!   *without* marking [`IdempotencyLedger`] spent, allowing clean resume once approved.
//! - **Principal-Bound Key Rings & Cross-Layer Signer Parity (`v0.4.0` — `RT-02`, `RT-04`, `RT-24`, `RT-30`):**
//!   Flat key maps allow a valid tenant-A key to sign mandates claiming tenant-B's `buyer_company_id`
//!   or `merchant_id`. [`SalesGatePolicy`] binds every trusted Ed25519 key to its exact principal
//!   scope via [`BuyerKeyRecord`], [`MerchantKeyRecord`], and [`HitlSurfaceKeyRecord`], failing
//!   closed if legacy unbound keys exist, enforcing `intent.signer_kid == cart.buyer_kid == payment.signer_kid`
//!   plus `caller_id == intent.buyer_agent_id`, explicit RFC 8725 `typ` headers, negotiated net-terms
//!   rail parity (`payment_net_days == 0 => !InvoiceNetTerms`), and single-spend deal hashes.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::a2a::{A2aArtifact, TaskState, build_hitl_challenge_artifact};
use crate::attestation::{
    Ed25519Identity, JwsArtifactTyp, SignedAuditReceipt, base64url_decode, base64url_encode,
    verify_detached_jws_with_typ,
};
use crate::error::WebMcpGateError;
use crate::jcs::{canonicalize_jcs, jcs_sha256_hex};
use crate::policy::WebMcpGatePolicy;
use crate::types::{
    BoundedLruMap, CanonicalHex64, CanonicalOrigin, CompanyId, CurrencySpec, PrincipalId,
};
use crate::verified_kernel::{capabilities::AdmittedAp2Settlement, decide_ap2_settlement};

/// Canonical AP2 Verifiable Credential Type (`vct`) for Layer 1 [`IntentMandate`].
pub const VCT_INTENT_MANDATE_V1: &str = "mandate.intent.1";

/// Backward-compatible open autonomous checkout `vct` alias for Layer 1 [`IntentMandate`].
pub const VCT_INTENT_OPEN_ALIAS_V1: &str = "mandate.checkout.open.1";

/// Canonical AP2 Verifiable Credential Type (`vct`) for Layer 2 [`CartMandate`].
pub const VCT_CART_MANDATE_V1: &str = "mandate.checkout.1";

/// Canonical AP2 Verifiable Credential Type (`vct`) for Layer 3 [`PaymentMandate`].
pub const VCT_PAYMENT_MANDATE_V1: &str = "mandate.payment.1";

/// HTTP 402 response header carrying an `x402` v2 [`X402Challenge`].
pub const X402_HEADER_PAYMENT_REQUIRED: &str = "PAYMENT-REQUIRED";

/// HTTP request header carrying an `x402` v2 [`X402PaymentProof`].
pub const X402_HEADER_PAYMENT_SIGNATURE: &str = "PAYMENT-SIGNATURE";

/// HTTP response header carrying an `x402` v2 [`X402SettlementReceipt`].
pub const X402_HEADER_PAYMENT_RESPONSE: &str = "PAYMENT-RESPONSE";

/// Legacy `x402/v1` HTTP request header carrying an [`X402PaymentProof`].
pub const X402_V1_HEADER_PAYMENT: &str = "X-PAYMENT";

/// Legacy `x402/v1` HTTP response header carrying an [`X402SettlementReceipt`].
pub const X402_V1_HEADER_PAYMENT_RESPONSE: &str = "X-PAYMENT-RESPONSE";

const FORBIDDEN_INSTRUMENT_SECRET_PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "sk-ant-",
    "sk-",
    "ghp_",
    "gho_",
    "github_pat_",
    "AIza",
    "ya29.",
    "fw_",
    "Bearer ",
    "Basic ",
    "-----BEGIN ",
    "postgres://",
    "postgresql://",
    "redis://",
    "bolt://",
    "neo4j://",
];

const CONFUSED_DEPUTY_FORBIDDEN_COLLAPSED_KEYS: &[&str] = &[
    "webhookurl",
    "webhookuri",
    "webhook",
    "callbackurl",
    "callbackuri",
    "postbackurl",
    "replytourl",
    "internalmcp",
    "mcpendpoint",
    "cdpendpoint",
    "forwardurl",
    "ssrftarget",
];

const CONFUSED_DEPUTY_FORBIDDEN_VALUE_PATTERNS: &[&str] = &[
    "ws://127.0.0.1",
    "wss://127.0.0.1",
    "http://127.0.0.1",
    "ws://[::1]",
    "wss://[::1]",
    "http://[::1]",
    "ws://localhost",
    "http://localhost",
    "internal_mcp",
    "mcp://",
    "169.254.169.254",
];

fn default_vct_intent() -> String {
    VCT_INTENT_MANDATE_V1.to_string()
}

fn default_vct_cart() -> String {
    VCT_CART_MANDATE_V1.to_string()
}

fn default_vct_payment() -> String {
    VCT_PAYMENT_MANDATE_V1.to_string()
}

fn validate_currency_code(currency: &str) -> Result<CurrencySpec, WebMcpGateError> {
    CurrencySpec::from_registry(currency).map_err(|e| {
        WebMcpGateError::SalesMandateError(format!(
            "invalid or unsupported settlement currency '{currency}': {e}"
        ))
    })
}

/// Enforces PCI-DSS Zero-Raw-PAN and Zero-Raw-Secret invariants on [`PaymentMandate::payment_instrument_ref`].
///
/// Rejects:
/// - Empty or whitespace-only instrument references,
/// - Known raw API key / credential / private-key prefixes (`sk_live_`, `ghp_`, `Bearer `, `0x` + 64 hex, etc.),
/// - Raw CVV / CVC / PIN query or key-value fragments, and
/// - Any 13–19 digit payment card PAN sequence (contiguous or space/hyphen separated).
pub fn validate_tokenized_instrument_ref(instrument_ref: &str) -> Result<(), WebMcpGateError> {
    let trimmed = instrument_ref.trim();
    if trimmed.is_empty() {
        return Err(WebMcpGateError::SalesMandateError(
            "payment_instrument_ref must not be empty".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(WebMcpGateError::SalesMandateError(
            "payment_instrument_ref contains forbidden control characters".to_string(),
        ));
    }

    for prefix in FORBIDDEN_INSTRUMENT_SECRET_PREFIXES {
        if trimmed.starts_with(prefix) || trimmed.contains(prefix) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "Zero-Raw-Secret violation: raw credential prefix '{prefix}' rejected in payment_instrument_ref"
            )));
        }
    }

    // Reject 32-byte raw hex private keys (`0x` + 64 hex chars).
    if let Some(hex_tail) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        && hex_tail.len() == 64
        && hex_tail.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(WebMcpGateError::SalesMandateError(
            "Zero-Raw-Secret violation: raw 32-byte hex private key rejected in payment_instrument_ref"
                .to_string(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    for forbidden_fragment in ["cvv=", "cvc=", "pin=", "\"cvv\"", "\"cvc\""] {
        if lower.contains(forbidden_fragment) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PCI-DSS Zero-Raw-PAN violation: raw card security code fragment '{forbidden_fragment}' rejected"
            )));
        }
    }

    // Scan maximal runs of digits allowing internal single spaces or hyphens (e.g. `4111-1111-1111-1111`),
    // bounded by non-alphanumeric characters or string boundaries so hex tokens like `tok_a1b2c3...` pass.
    let bytes = trimmed.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() {
            let prev_is_alpha = idx > 0 && bytes[idx - 1].is_ascii_alphabetic();
            let mut end = idx;
            let mut digit_count = 0_usize;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_digit() {
                    digit_count += 1;
                    end += 1;
                } else if (b == b'-' || b == b' ')
                    && end + 1 < bytes.len()
                    && bytes[end + 1].is_ascii_digit()
                {
                    end += 1;
                } else {
                    break;
                }
            }
            let next_is_alpha = end < bytes.len() && bytes[end].is_ascii_alphabetic();

            if (!prev_is_alpha && !next_is_alpha && (13..=19).contains(&digit_count))
                || (13..=19).contains(&{
                    // Also check pure contiguous digits even if adjacent to letters (e.g. `pan4111111111111111`)
                    bytes[idx..end]
                        .split(|&c| !c.is_ascii_digit())
                        .map(<[u8]>::len)
                        .max()
                        .unwrap_or(0)
                })
            {
                return Err(WebMcpGateError::SalesMandateError(
                    "PCI-DSS Zero-Raw-PAN violation: raw 13-19 digit PAN rejected in payment_instrument_ref (tokenized reference required)".to_string(),
                ));
            }
            idx = end;
        } else {
            idx += 1;
        }
    }

    Ok(())
}

/// Recursively inspects arbitrary metadata or extra tool arguments and blocks Confused-Deputy
/// transitive internal-MCP endpoints, loopback WebSockets, and outbound webhook callback URLs.
pub fn reject_confused_deputy_metadata(value: &Value) -> Result<(), WebMcpGateError> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(s) => {
            let lower = s.to_ascii_lowercase();
            for pat in CONFUSED_DEPUTY_FORBIDDEN_VALUE_PATTERNS {
                if lower.contains(pat) {
                    return Err(WebMcpGateError::SalesMandateError(format!(
                        "Confused-Deputy guard blocked forbidden loopback/internal-MCP pattern '{pat}' in checkout arguments"
                    )));
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                reject_confused_deputy_metadata(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (key, val) in map {
                let collapsed_key: String = key
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                for forbidden_key in CONFUSED_DEPUTY_FORBIDDEN_COLLAPSED_KEYS {
                    if collapsed_key == *forbidden_key || collapsed_key.contains(forbidden_key) {
                        return Err(WebMcpGateError::SalesMandateError(format!(
                            "Confused-Deputy guard blocked transitive webhook/MCP field '{key}'"
                        )));
                    }
                }
                reject_confused_deputy_metadata(val)?;
            }
            Ok(())
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedIntentClaims<'a> {
    vct: &'a str,
    mandate_id: &'a str,
    buyer_agent_id: &'a str,
    buyer_company_id: &'a str,
    allowed_merchants: &'a BTreeSet<String>,
    max_amount_minor: u64,
    currency: &'a str,
    allowed_categories: &'a BTreeSet<String>,
    human_present: bool,
    issued_at_unix: u64,
    expires_at_unix: u64,
    nonce: &'a str,
    signer_kid: &'a str,
}

/// Layer 1 AP2 `IntentMandate` (`vct: "mandate.intent.1"`, open alias `"mandate.checkout.open.1"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IntentMandate {
    #[serde(default = "default_vct_intent")]
    pub vct: String,
    #[serde(alias = "mandate_id")]
    pub mandate_id: String,
    #[serde(alias = "buyer_agent_id")]
    pub buyer_agent_id: String,
    #[serde(alias = "buyer_company_id")]
    pub buyer_company_id: String,
    #[serde(alias = "allowed_merchants")]
    pub allowed_merchants: BTreeSet<String>,
    #[serde(alias = "max_amount_minor")]
    pub max_amount_minor: u64,
    pub currency: String,
    #[serde(default, alias = "allowed_categories")]
    pub allowed_categories: BTreeSet<String>,
    #[serde(alias = "human_present")]
    pub human_present: bool,
    #[serde(alias = "issued_at_unix")]
    pub issued_at_unix: u64,
    #[serde(alias = "expires_at_unix")]
    pub expires_at_unix: u64,
    pub nonce: String,
    #[serde(default, alias = "signer_kid")]
    pub signer_kid: String,
    #[serde(default, alias = "detached_jws")]
    pub detached_jws: String,
}

impl IntentMandate {
    fn unsigned_claims(&self) -> UnsignedIntentClaims<'_> {
        UnsignedIntentClaims {
            vct: &self.vct,
            mandate_id: &self.mandate_id,
            buyer_agent_id: &self.buyer_agent_id,
            buyer_company_id: &self.buyer_company_id,
            allowed_merchants: &self.allowed_merchants,
            max_amount_minor: self.max_amount_minor,
            currency: &self.currency,
            allowed_categories: &self.allowed_categories,
            human_present: self.human_present,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            nonce: &self.nonce,
            signer_kid: &self.signer_kid,
        }
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS unsigned claims.
    pub fn compute_intent_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Sets `signer_kid`, signs the RFC 8785 JCS unsigned claims with `signer` using
    /// [`JwsArtifactTyp::Ap2IntentMandate`], and returns `intent_hash_sha256`.
    pub fn sign_with(&mut self, signer: &Ed25519Identity) -> Result<String, WebMcpGateError> {
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        let _ = CompanyId::parse(&self.buyer_company_id)?;
        validate_currency_code(&self.currency)?;
        self.signer_kid = signer.kid().to_string();
        let jws = signer
            .sign_detached_jws_typed(&self.unsigned_claims(), JwsArtifactTyp::Ap2IntentMandate)?;
        self.detached_jws = jws;
        self.compute_intent_hash_sha256()
    }

    /// Verifies `vct`, canonical principal/company identifiers, structural bounds, expiry against
    /// `now_unix`, and Ed25519 detached JWS signature (`typ = "ap2-intent-mandate+jws"`) against
    /// `expected_vk_bytes`, returning `intent_hash_sha256`.
    pub fn verify_and_hash(
        &self,
        expected_vk_bytes: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        if self.vct != VCT_INTENT_MANDATE_V1 && self.vct != VCT_INTENT_OPEN_ALIAS_V1 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "invalid IntentMandate vct '{}' (expected '{}' or '{}')",
                self.vct, VCT_INTENT_MANDATE_V1, VCT_INTENT_OPEN_ALIAS_V1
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
        if self.allowed_merchants.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "IntentMandate allowed_merchants must not be empty".to_string(),
            ));
        }
        if self.max_amount_minor == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "IntentMandate max_amount_minor must be > 0".to_string(),
            ));
        }
        let _ = validate_currency_code(&self.currency)?;
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(WebMcpGateError::SalesMandateError(
                "IntentMandate expires_at_unix must be strictly greater than issued_at_unix"
                    .to_string(),
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "IntentMandate '{}' expired at {} (now = {now_unix})",
                self.mandate_id, self.expires_at_unix
            )));
        }

        let header = verify_detached_jws_with_typ(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_vk_bytes,
            JwsArtifactTyp::Ap2IntentMandate,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "IntentMandate Ed25519 JWS verification failed: {e}"
            ))
        })?;
        if header.kid != self.signer_kid {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "IntentMandate JWS header kid '{}' != signer_kid '{}'",
                header.kid, self.signer_kid
            )));
        }

        self.compute_intent_hash_sha256()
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
struct UnsignedCartClaims<'a> {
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
    fn unsigned_claims(&self) -> UnsignedCartClaims<'_> {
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
        self.merchant_authorization_jws = merchant_signer.sign_detached_jws_typed(
            &self.unsigned_claims(),
            JwsArtifactTyp::Ap2CartMerchantAuth,
        )?;
        self.compute_checkout_hash_sha256()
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
        self.sign_merchant(merchant_signer)?;
        self.sign_buyer(buyer_signer)?;
        self.compute_checkout_hash_sha256()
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
        self.verify_checked_arithmetic()?;

        let claims = self.unsigned_claims();
        let merchant_hdr = verify_detached_jws_with_typ(
            &self.merchant_authorization_jws,
            &claims,
            merchant_vk,
            JwsArtifactTyp::Ap2CartMerchantAuth,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "CartMandate merchant_authorization_jws failed verification: {e}"
            ))
        })?;
        if merchant_hdr.kid != self.merchant_kid {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "CartMandate merchant JWS header kid '{}' != merchant_kid '{}'",
                merchant_hdr.kid, self.merchant_kid
            )));
        }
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
        let buyer_hdr = verify_detached_jws_with_typ(
            &self.buyer_confirmation_jws,
            &claims,
            buyer_vk,
            JwsArtifactTyp::Ap2CartBuyerConfirm,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "CartMandate buyer_confirmation_jws failed verification: {e}"
            ))
        })?;
        if buyer_hdr.kid != self.buyer_kid {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "CartMandate buyer JWS header kid '{}' != buyer_kid '{}'",
                buyer_hdr.kid, self.buyer_kid
            )));
        }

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
struct UnsignedPaymentClaims<'a> {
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
    fn unsigned_claims(&self) -> UnsignedPaymentClaims<'_> {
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
        let _ = PrincipalId::parse(&self.payee_merchant_id)?;
        let _ = validate_currency_code(&self.currency)?;
        self.signer_kid = signer.kid().to_string();
        self.detached_jws = signer
            .sign_detached_jws_typed(&self.unsigned_claims(), JwsArtifactTyp::Ap2PaymentMandate)?;
        self.compute_payment_hash_sha256()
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
        let _ = validate_currency_code(&self.currency)?;

        if self.expires_at_unix <= self.issued_at_unix || now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate '{}' is expired or has invalid validity window",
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

        let hdr = verify_detached_jws_with_typ(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_buyer_vk,
            JwsArtifactTyp::Ap2PaymentMandate,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate Ed25519 JWS verification failed: {e}"
            ))
        })?;
        if hdr.kid != self.signer_kid {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate JWS header kid '{}' != signer_kid '{}'",
                hdr.kid, self.signer_kid
            )));
        }

        self.compute_payment_hash_sha256()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedHitlTicketClaims<'a> {
    ticket_id: &'a str,
    checkout_hash_sha256: &'a str,
    state_version: u64,
    merchant_origin: &'a str,
    tool_name: &'a str,
    approver_id: &'a str,
    issued_at_unix: u64,
    expires_at_unix: u64,
    signer_kid: &'a str,
}

/// Cryptographic HITL approval grant signed by a Trusted Surface Ed25519 key and strictly pinned
/// to `(checkout_hash_sha256, state_version, merchant_origin, tool_name)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HitlApprovalTicket {
    #[serde(alias = "ticket_id")]
    pub ticket_id: String,
    #[serde(alias = "checkout_hash_sha256")]
    pub checkout_hash_sha256: String,
    #[serde(alias = "state_version")]
    pub state_version: u64,
    #[serde(alias = "merchant_origin")]
    pub merchant_origin: String,
    #[serde(alias = "tool_name")]
    pub tool_name: String,
    #[serde(alias = "approver_id")]
    pub approver_id: String,
    #[serde(alias = "issued_at_unix")]
    pub issued_at_unix: u64,
    #[serde(alias = "expires_at_unix")]
    pub expires_at_unix: u64,
    #[serde(default, alias = "signer_kid")]
    pub signer_kid: String,
    #[serde(default, alias = "detached_jws")]
    pub detached_jws: String,
}

impl HitlApprovalTicket {
    fn unsigned_claims(&self) -> UnsignedHitlTicketClaims<'_> {
        UnsignedHitlTicketClaims {
            ticket_id: &self.ticket_id,
            checkout_hash_sha256: &self.checkout_hash_sha256,
            state_version: self.state_version,
            merchant_origin: &self.merchant_origin,
            tool_name: &self.tool_name,
            approver_id: &self.approver_id,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            signer_kid: &self.signer_kid,
        }
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS unsigned claims.
    pub fn compute_ticket_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Signs the ticket with `hitl_surface_signer` using [`JwsArtifactTyp::Ap2HitlTicket`]
    /// and returns `ticket_hash_sha256`.
    pub fn sign_with(
        &mut self,
        hitl_surface_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        self.signer_kid = hitl_surface_signer.kid().to_string();
        self.detached_jws = hitl_surface_signer
            .sign_detached_jws_typed(&self.unsigned_claims(), JwsArtifactTyp::Ap2HitlTicket)?;
        self.compute_ticket_hash_sha256()
    }

    /// Verifies expiry, exact binding to `(checkout_hash_sha256, state_version, merchant_origin, tool_name)`,
    /// and Trusted Surface Ed25519 JWS signature (`typ = "ap2-hitl-ticket+jws"`), returning `ticket_hash_sha256`.
    pub fn verify_binding(
        &self,
        expected_surface_vk: &[u8; 32],
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        if self.ticket_id.trim().is_empty()
            || self.approver_id.trim().is_empty()
            || self.signer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "HitlApprovalTicket missing ticket_id, approver_id, or signer_kid".to_string(),
            ));
        }
        if self.expires_at_unix <= self.issued_at_unix || now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket '{}' expired at {} (now = {now_unix})",
                self.ticket_id, self.expires_at_unix
            )));
        }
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

        let hdr = verify_detached_jws_with_typ(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_surface_vk,
            JwsArtifactTyp::Ap2HitlTicket,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket Ed25519 JWS verification failed: {e}"
            ))
        })?;
        if hdr.kid != self.signer_kid {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket JWS header kid '{}' != signer_kid '{}'",
                hdr.kid, self.signer_kid
            )));
        }

        self.compute_ticket_hash_sha256()
    }
}

/// Principal-bound Buyer Ed25519 key record tying a JOSE `kid` to an exact enterprise
/// [`CompanyId`] and allowlist of [`PrincipalId`] agent identities (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BuyerKeyRecord {
    pub kid: String,
    #[serde(alias = "verifying_key")]
    pub verifying_key: [u8; 32],
    #[serde(alias = "buyer_company_id")]
    pub buyer_company_id: CompanyId,
    #[serde(alias = "allowed_agent_ids")]
    pub allowed_agent_ids: BTreeSet<PrincipalId>,
}

/// Principal-bound Merchant Ed25519 key record tying a JOSE `kid` to an exact merchant
/// [`PrincipalId`] and allowlist of [`CanonicalOrigin`] storefront origins (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerchantKeyRecord {
    pub kid: String,
    #[serde(alias = "verifying_key")]
    pub verifying_key: [u8; 32],
    #[serde(alias = "merchant_id")]
    pub merchant_id: PrincipalId,
    #[serde(alias = "allowed_origins")]
    pub allowed_origins: BTreeSet<CanonicalOrigin>,
}

/// Principal-bound Trusted HITL Surface Ed25519 key record tying a JOSE `kid` to authorized
/// enterprise [`CompanyId`] tenants (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HitlSurfaceKeyRecord {
    pub kid: String,
    #[serde(alias = "verifying_key")]
    pub verifying_key: [u8; 32],
    #[serde(alias = "allowed_company_ids")]
    pub allowed_company_ids: BTreeSet<CompanyId>,
}

/// Fail-closed policy governing UCP/AP2 sales mandate verification, HNP autonomous ceilings, and
/// principal-bound Ed25519 key rings (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesGatePolicy {
    pub enable_ap2_gated_sales: bool,
    pub require_security_locked_ucp: bool,
    pub allow_autonomous_hnp: bool,
    pub hnp_spend_ceiling_minor: u64,
    #[serde(default, alias = "buyer_key_records")]
    pub buyer_key_records: BTreeMap<String, BuyerKeyRecord>,
    #[serde(default, alias = "merchant_key_records")]
    pub merchant_key_records: BTreeMap<String, MerchantKeyRecord>,
    #[serde(default, alias = "hitl_surface_key_records")]
    pub hitl_surface_key_records: BTreeMap<String, HitlSurfaceKeyRecord>,
    /// Legacy flat maps retained solely for deserialization detection; any entry present here
    /// without a matching principal-bound record causes [`verify_ap2_checkout_gate`] to **fail closed**.
    #[serde(default)]
    pub trusted_buyer_keys: BTreeMap<String, [u8; 32]>,
    #[serde(default)]
    pub trusted_merchant_keys: BTreeMap<String, [u8; 32]>,
    #[serde(default)]
    pub trusted_hitl_surface_keys: BTreeMap<String, [u8; 32]>,
}

impl Default for SalesGatePolicy {
    fn default() -> Self {
        Self {
            enable_ap2_gated_sales: false,
            require_security_locked_ucp: true,
            allow_autonomous_hnp: false,
            hnp_spend_ceiling_minor: 0,
            buyer_key_records: BTreeMap::new(),
            merchant_key_records: BTreeMap::new(),
            hitl_surface_key_records: BTreeMap::new(),
            trusted_buyer_keys: BTreeMap::new(),
            trusted_merchant_keys: BTreeMap::new(),
            trusted_hitl_surface_keys: BTreeMap::new(),
        }
    }
}

impl SalesGatePolicy {
    /// Registers a principal-bound [`BuyerKeyRecord`] (`RT-02`).
    pub fn register_buyer_key_record(&mut self, record: BuyerKeyRecord) {
        self.trusted_buyer_keys
            .insert(record.kid.clone(), record.verifying_key);
        self.buyer_key_records.insert(record.kid.clone(), record);
    }

    /// Registers a principal-bound [`MerchantKeyRecord`] (`RT-02`).
    pub fn register_merchant_key_record(&mut self, record: MerchantKeyRecord) {
        self.trusted_merchant_keys
            .insert(record.kid.clone(), record.verifying_key);
        self.merchant_key_records.insert(record.kid.clone(), record);
    }

    /// Registers a principal-bound [`HitlSurfaceKeyRecord`] (`RT-02`).
    pub fn register_hitl_surface_key_record(&mut self, record: HitlSurfaceKeyRecord) {
        self.trusted_hitl_surface_keys
            .insert(record.kid.clone(), record.verifying_key);
        self.hitl_surface_key_records
            .insert(record.kid.clone(), record);
    }

    /// Convenience helper binding a Buyer [`Ed25519Identity`] to `(buyer_company_id, allowed_agent_ids)`.
    pub fn bind_buyer_identity(
        &mut self,
        identity: &Ed25519Identity,
        buyer_company_id: CompanyId,
        allowed_agent_ids: BTreeSet<PrincipalId>,
    ) {
        self.register_buyer_key_record(BuyerKeyRecord {
            kid: identity.kid().to_string(),
            verifying_key: identity.verifying_key_bytes(),
            buyer_company_id,
            allowed_agent_ids,
        });
    }

    /// Convenience helper binding a Merchant [`Ed25519Identity`] to `(merchant_id, allowed_origins)`.
    pub fn bind_merchant_identity(
        &mut self,
        identity: &Ed25519Identity,
        merchant_id: PrincipalId,
        allowed_origins: BTreeSet<CanonicalOrigin>,
    ) {
        self.register_merchant_key_record(MerchantKeyRecord {
            kid: identity.kid().to_string(),
            verifying_key: identity.verifying_key_bytes(),
            merchant_id,
            allowed_origins,
        });
    }

    /// Convenience helper binding a HITL Surface [`Ed25519Identity`] to `allowed_company_ids`.
    pub fn bind_hitl_surface_identity(
        &mut self,
        identity: &Ed25519Identity,
        allowed_company_ids: BTreeSet<CompanyId>,
    ) {
        self.register_hitl_surface_key_record(HitlSurfaceKeyRecord {
            kid: identity.kid().to_string(),
            verifying_key: identity.verifying_key_bytes(),
            allowed_company_ids,
        });
    }

    /// Legacy flat-map registration (intentionally leaves `buyer_key_records` unbound so
    /// [`verify_ap2_checkout_gate`] fails closed until a [`BuyerKeyRecord`] is registered).
    pub fn register_buyer_identity(&mut self, identity: &Ed25519Identity) {
        self.trusted_buyer_keys
            .insert(identity.kid().to_string(), identity.verifying_key_bytes());
    }

    /// Legacy flat-map registration (fails closed in [`verify_ap2_checkout_gate`] unless bound via [`MerchantKeyRecord`]).
    pub fn register_merchant_identity(&mut self, identity: &Ed25519Identity) {
        self.trusted_merchant_keys
            .insert(identity.kid().to_string(), identity.verifying_key_bytes());
    }

    /// Legacy flat-map registration (fails closed in [`verify_ap2_checkout_gate`] unless bound via [`HitlSurfaceKeyRecord`]).
    pub fn register_hitl_surface_identity(&mut self, identity: &Ed25519Identity) {
        self.trusted_hitl_surface_keys
            .insert(identity.kid().to_string(), identity.verifying_key_bytes());
    }

    /// Verifies fail-closed that zero unbound legacy flat keys exist in `trusted_*_keys` (`RT-02`).
    pub fn verify_no_unbound_legacy_keys(&self) -> Result<(), WebMcpGateError> {
        for (kid, vk) in &self.trusted_buyer_keys {
            let Some(rec) = self.buyer_key_records.get(kid) else {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unbound legacy trusted_buyer_keys entry '{kid}' rejected: BuyerKeyRecord principal binding required"
                )));
            };
            if &rec.verifying_key != vk {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "conflicting verifying key between trusted_buyer_keys and BuyerKeyRecord for '{kid}'"
                )));
            }
        }
        for (kid, vk) in &self.trusted_merchant_keys {
            let Some(rec) = self.merchant_key_records.get(kid) else {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unbound legacy trusted_merchant_keys entry '{kid}' rejected: MerchantKeyRecord principal binding required"
                )));
            };
            if &rec.verifying_key != vk {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "conflicting verifying key between trusted_merchant_keys and MerchantKeyRecord for '{kid}'"
                )));
            }
        }
        for (kid, vk) in &self.trusted_hitl_surface_keys {
            let Some(rec) = self.hitl_surface_key_records.get(kid) else {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unbound legacy trusted_hitl_surface_keys entry '{kid}' rejected: HitlSurfaceKeyRecord principal binding required"
                )));
            };
            if &rec.verifying_key != vk {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "conflicting verifying key between trusted_hitl_surface_keys and HitlSurfaceKeyRecord for '{kid}'"
                )));
            }
        }
        Ok(())
    }

    /// Resolves a verified [`BuyerKeyRecord`] and asserts `(buyer_company_id, buyer_agent_id)` binding (`RT-02`).
    pub fn resolve_bound_buyer_key(
        &self,
        kid: &str,
        expected_company: &CompanyId,
        expected_agent: &PrincipalId,
    ) -> Result<&BuyerKeyRecord, WebMcpGateError> {
        self.verify_no_unbound_legacy_keys()?;
        let rec = self.buyer_key_records.get(kid).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "untrusted or unbound Buyer signer_kid '{kid}'"
            ))
        })?;
        if rec.kid != kid || rec.allowed_agent_ids.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "malformed BuyerKeyRecord for kid '{kid}'"
            )));
        }
        let vk = VerifyingKey::from_bytes(&rec.verifying_key).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!("invalid BuyerKeyRecord Ed25519 key: {e}"))
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::SalesMandateError(
                "rejected weak BuyerKeyRecord Ed25519 public key".to_string(),
            ));
        }
        if &rec.buyer_company_id != expected_company {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "BuyerKeyRecord '{kid}' is bound to company '{}', cannot sign for '{}'",
                rec.buyer_company_id, expected_company
            )));
        }
        if !rec.allowed_agent_ids.contains(expected_agent) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "BuyerKeyRecord '{kid}' does not authorize buyer_agent_id '{expected_agent}'"
            )));
        }
        Ok(rec)
    }

    /// Resolves a verified [`MerchantKeyRecord`] and asserts `(merchant_id, merchant_origin)` binding (`RT-02`).
    pub fn resolve_bound_merchant_key(
        &self,
        kid: &str,
        expected_merchant: &PrincipalId,
        expected_origin: &CanonicalOrigin,
    ) -> Result<&MerchantKeyRecord, WebMcpGateError> {
        self.verify_no_unbound_legacy_keys()?;
        let rec = self.merchant_key_records.get(kid).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "untrusted or unbound CartMandate merchant_kid '{kid}'"
            ))
        })?;
        if rec.kid != kid || rec.allowed_origins.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "malformed MerchantKeyRecord for kid '{kid}'"
            )));
        }
        let vk = VerifyingKey::from_bytes(&rec.verifying_key).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid MerchantKeyRecord Ed25519 key: {e}"
            ))
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::SalesMandateError(
                "rejected weak MerchantKeyRecord Ed25519 public key".to_string(),
            ));
        }
        if &rec.merchant_id != expected_merchant {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "MerchantKeyRecord '{kid}' is bound to merchant '{}', cannot sign for '{}'",
                rec.merchant_id, expected_merchant
            )));
        }
        if !rec.allowed_origins.contains(expected_origin) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "MerchantKeyRecord '{kid}' does not authorize merchant_origin '{expected_origin}'"
            )));
        }
        Ok(rec)
    }

    /// Resolves a verified [`HitlSurfaceKeyRecord`] and asserts `buyer_company_id` authorization (`RT-02`).
    pub fn resolve_bound_hitl_surface_key(
        &self,
        kid: &str,
        expected_company: &CompanyId,
    ) -> Result<&HitlSurfaceKeyRecord, WebMcpGateError> {
        self.verify_no_unbound_legacy_keys()?;
        let rec = self.hitl_surface_key_records.get(kid).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "untrusted or unbound HitlApprovalTicket surface signer_kid '{kid}'"
            ))
        })?;
        if rec.kid != kid || rec.allowed_company_ids.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "malformed HitlSurfaceKeyRecord for kid '{kid}'"
            )));
        }
        let vk = VerifyingKey::from_bytes(&rec.verifying_key).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid HitlSurfaceKeyRecord Ed25519 key: {e}"
            ))
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::SalesMandateError(
                "rejected weak HitlSurfaceKeyRecord Ed25519 public key".to_string(),
            ));
        }
        if !rec.allowed_company_ids.contains(expected_company) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlSurfaceKeyRecord '{kid}' is not authorized for buyer_company_id '{expected_company}'"
            )));
        }
        Ok(rec)
    }

    /// Resolves a verified [`BuyerKeyRecord`] by `(kid, expected_agent)` (`RT-01`, `RT-02`).
    pub fn resolve_buyer_key_for_agent(
        &self,
        kid: &str,
        expected_agent: &PrincipalId,
    ) -> Result<&BuyerKeyRecord, WebMcpGateError> {
        self.verify_no_unbound_legacy_keys()?;
        let rec = self.buyer_key_records.get(kid).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "untrusted or unbound buyer signer_kid '{kid}'"
            ))
        })?;
        self.resolve_bound_buyer_key(kid, &rec.buyer_company_id, expected_agent)
    }
}

/// Replay and mutated-retry prevention ledger tracking `(idempotency_key -> checkout_hash_sha256)`,
/// spent [`IntentMandate`] nonces, spent [`HitlApprovalTicket`] IDs, and single-spend accepted
/// negotiation proposal hashes (`RT-04`, `RT-18`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdempotencyLedger {
    by_idempotency_key: BTreeMap<String, String>,
    spent_intent_nonces: BTreeSet<String>,
    spent_accepted_proposals: BTreeSet<String>,
    spent_hitl_tickets: BTreeSet<String>,
}

impl IdempotencyLedger {
    /// Creates an empty [`IdempotencyLedger`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of settled idempotency keys recorded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_idempotency_key.len()
    }

    /// Returns `true` if no settlements have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_idempotency_key.is_empty()
    }

    /// Returns the previously committed `checkout_hash_sha256` for `idempotency_key`, if any.
    #[must_use]
    pub fn lookup_checkout_hash(&self, idempotency_key: &str) -> Option<&str> {
        self.by_idempotency_key
            .get(idempotency_key)
            .map(String::as_str)
    }

    /// Returns `true` if `accepted_proposal_hash_sha256` has already settled (`RT-04`).
    #[must_use]
    pub fn is_accepted_proposal_spent(&self, accepted_proposal_hash_sha256: &str) -> bool {
        self.spent_accepted_proposals
            .contains(accepted_proposal_hash_sha256)
    }

    /// Returns `true` if `ticket_id` has already settled (`RT-18`).
    #[must_use]
    pub fn is_hitl_ticket_spent(&self, ticket_id: &str) -> bool {
        self.spent_hitl_tickets.contains(ticket_id)
    }

    /// Verifies that neither `idempotency_key` nor `intent_nonce` has already been committed.
    pub fn verify_fresh(
        &self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
    ) -> Result<(), WebMcpGateError> {
        self.verify_fresh_extended(
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            None,
            None,
        )
    }

    /// Verifies freshness across `idempotency_key`, `intent_nonce`, optional
    /// `accepted_proposal_hash_sha256` (`RT-04`), and optional `hitl_ticket_id` (`RT-18`).
    pub fn verify_fresh_extended(
        &self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
    ) -> Result<(), WebMcpGateError> {
        if idempotency_key.trim().is_empty() || idempotency_key != idempotency_key.trim() {
            return Err(WebMcpGateError::SalesMandateError(
                "idempotency_key must be non-empty without surrounding whitespace".to_string(),
            ));
        }
        if let Some(existing_hash) = self.by_idempotency_key.get(idempotency_key) {
            let reason = if existing_hash == checkout_hash_sha256 {
                "duplicate replay of already-settled idempotency_key".to_string()
            } else {
                "mutated checkout payload on retry for already-settled idempotency_key".to_string()
            };
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason,
            });
        }
        if self.spent_intent_nonces.contains(intent_nonce) {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason: format!("IntentMandate nonce '{intent_nonce}' has already been spent"),
            });
        }
        if let Some(prop_hash) = accepted_proposal_hash_sha256 {
            let _ = CanonicalHex64::parse(prop_hash)?;
            if self.spent_accepted_proposals.contains(prop_hash) {
                return Err(WebMcpGateError::IdempotencyConflict {
                    idempotency_key: idempotency_key.to_string(),
                    reason: format!(
                        "accepted negotiation proposal '{prop_hash}' has already settled"
                    ),
                });
            }
        }
        if let Some(tid) = hitl_ticket_id
            && self.spent_hitl_tickets.contains(tid)
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason: format!("HitlApprovalTicket '{tid}' has already been spent"),
            });
        }
        Ok(())
    }

    /// Atomically records `(idempotency_key -> checkout_hash_sha256)` and `intent_nonce` as spent.
    pub fn record_settlement(
        &mut self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
    ) -> Result<(), WebMcpGateError> {
        self.record_settlement_extended(
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            None,
            None,
        )
    }

    /// Atomically records `idempotency_key`, `intent_nonce`, optional
    /// `accepted_proposal_hash_sha256`, and optional `hitl_ticket_id` as spent.
    pub fn record_settlement_extended(
        &mut self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
    ) -> Result<(), WebMcpGateError> {
        self.verify_fresh_extended(
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
        )?;
        self.by_idempotency_key.insert(
            idempotency_key.to_string(),
            checkout_hash_sha256.to_string(),
        );
        self.spent_intent_nonces.insert(intent_nonce.to_string());
        if let Some(prop_hash) = accepted_proposal_hash_sha256 {
            self.spent_accepted_proposals.insert(prop_hash.to_string());
        }
        if let Some(tid) = hitl_ticket_id {
            self.spent_hitl_tickets.insert(tid.to_string());
        }
        Ok(())
    }
}

/// Ed25519-attested settlement receipt emitted when [`verify_ap2_checkout_gate`] authorizes a
/// consequential sales execution, wrapping a dual-hashed (`sha256:` + `blake3:`) [`SignedAuditReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesSettlementReceipt {
    pub transaction_id: String,
    pub intent_hash_sha256: String,
    pub checkout_hash_sha256: String,
    pub payment_hash_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hitl_ticket_hash_sha256: Option<String>,
    pub merchant_id: String,
    pub merchant_origin: String,
    pub buyer_agent_id: String,
    pub buyer_company_id: String,
    pub state_version: u64,
    pub total_amount_minor: u64,
    pub currency: String,
    pub payment_rail: SalesPaymentRail,
    pub idempotency_key: String,
    pub human_present: bool,
    pub audit_receipt: SignedAuditReceipt,
}

impl SalesSettlementReceipt {
    /// Deterministic canonical JSON audit payload hashed inside `self.audit_receipt` (`RT-05`).
    ///
    /// Shared across `verify_ap2_checkout_gate`, `ReputationLedger`, `main.rs`, and `simulations.rs`
    /// so gate-signed receipt verification recomputes the exact 14-field RFC 8785 JCS payload.
    #[must_use]
    pub fn canonical_audit_payload(&self) -> Value {
        Self::build_canonical_audit_payload(
            &self.transaction_id,
            &self.intent_hash_sha256,
            &self.checkout_hash_sha256,
            &self.payment_hash_sha256,
            self.hitl_ticket_hash_sha256.as_deref(),
            &self.merchant_id,
            &self.merchant_origin,
            &self.buyer_agent_id,
            &self.buyer_company_id,
            self.state_version,
            self.total_amount_minor,
            &self.currency,
            self.payment_rail,
            &self.idempotency_key,
        )
    }

    /// Constructs the canonical 14-field JSON audit payload prior to sealing [`SignedAuditReceipt`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn build_canonical_audit_payload(
        transaction_id: &str,
        intent_hash_sha256: &str,
        checkout_hash_sha256: &str,
        payment_hash_sha256: &str,
        hitl_ticket_hash_sha256: Option<&str>,
        merchant_id: &str,
        merchant_origin: &str,
        buyer_agent_id: &str,
        buyer_company_id: &str,
        state_version: u64,
        total_amount_minor: u64,
        currency: &str,
        payment_rail: SalesPaymentRail,
        idempotency_key: &str,
    ) -> Value {
        json!({
            "transactionId": transaction_id,
            "intentHashSha256": intent_hash_sha256,
            "checkoutHashSha256": checkout_hash_sha256,
            "paymentHashSha256": payment_hash_sha256,
            "hitlTicketHashSha256": hitl_ticket_hash_sha256,
            "merchantId": merchant_id,
            "merchantOrigin": merchant_origin,
            "buyerAgentId": buyer_agent_id,
            "buyerCompanyId": buyer_company_id,
            "stateVersion": state_version,
            "totalAmountMinor": total_amount_minor,
            "currency": currency,
            "paymentRail": payment_rail,
            "idempotencyKey": idempotency_key,
        })
    }
}

/// Decision returned by [`verify_ap2_checkout_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)]
pub enum SalesGateOutcome {
    /// Execution halted cleanly before any browser/CDP mutation; emits an `ap2.hitl_challenge`
    /// artifact for A2A [`TaskState::InputRequired`].
    PauseForHitl {
        task_state: TaskState,
        challenge_artifact: A2aArtifact,
    },
    /// Full cryptographic `Intent -> Cart -> Payment` (+ HITL or bounded HNP) verification passed;
    /// idempotency key committed and Ed25519 [`SalesSettlementReceipt`] sealed.
    Authorized {
        settlement_receipt: SalesSettlementReceipt,
    },
}

/// Input bundle passed to [`verify_ap2_checkout_gate`].
#[derive(Debug, Clone)]
pub struct Ap2CheckoutGateInput<'a> {
    pub caller_id: &'a str,
    pub caller_company_id: &'a str,
    pub tool_name: &'a str,
    pub expected_state_version: u64,
    pub ucp_security_locked: bool,
    pub intent: &'a IntentMandate,
    pub cart: &'a CartMandate,
    pub payment: &'a PaymentMandate,
    pub hitl_ticket: Option<&'a HitlApprovalTicket>,
    pub extra_arguments: Option<&'a Value>,
    pub now_unix: u64,
    pub previous_receipt_hash: Option<String>,
}

/// Verifies a consequential UCP/AP2 sales checkout request end-to-end before permitting WebMCP
/// browser mutation or A2A settlement.
pub fn verify_ap2_checkout_gate(
    input: &Ap2CheckoutGateInput<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    gate_signer: &Ed25519Identity,
) -> Result<SalesGateOutcome, WebMcpGateError> {
    verify_ap2_checkout_gate_with_witness(
        input,
        webmcp_policy,
        sales_policy,
        ledger,
        None,
        gate_signer,
    )
    .map(|(outcome, _)| outcome)
}

/// Verifies a consequential UCP/AP2 sales checkout request and returns both the
/// [`SalesGateOutcome`] and the verified kernel [`AdmittedAp2Settlement`] capability witness when
/// authorized (`RT-01`, `RT-02`, `SOTA-01`).
pub fn verify_ap2_checkout_gate_with_witness(
    input: &Ap2CheckoutGateInput<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
) -> Result<(SalesGateOutcome, Option<AdmittedAp2Settlement>), WebMcpGateError> {
    // 1. Configurable caller exclusion (`forbidden_callers`), fail-closed flags, and unbound-key check.
    webmcp_policy.validate_caller(input.caller_id)?;
    if !webmcp_policy.enable_ap2_gated_sales || !sales_policy.enable_ap2_gated_sales {
        return Err(WebMcpGateError::SalesMandateError(
            "AP2 gated sales execution is disabled by policy (enable_ap2_gated_sales = false)"
                .to_string(),
        ));
    }
    if sales_policy.require_security_locked_ucp && !input.ucp_security_locked {
        return Err(WebMcpGateError::SalesMandateError(
            "UCP-E-000006 violation: session is not SecurityLocked for AP2 Mandate execution"
                .to_string(),
        ));
    }
    sales_policy.verify_no_unbound_legacy_keys()?;

    // 2. Canonical PrincipalId / CompanyId / CanonicalOrigin validation & East-West anti-spoofing (`RT-02`).
    let caller_principal = PrincipalId::parse(input.caller_id)?;
    let caller_company = CompanyId::parse(input.caller_company_id)?;
    let intent_buyer_agent = PrincipalId::parse(&input.intent.buyer_agent_id)?;
    let intent_buyer_company = CompanyId::parse(&input.intent.buyer_company_id)?;
    let cart_merchant_id = PrincipalId::parse(&input.cart.merchant_id)?;
    let cart_merchant_origin =
        CanonicalOrigin::parse_with_policy(&input.cart.merchant_origin, webmcp_policy)?;
    webmcp_policy.validate_origin(&input.cart.merchant_origin)?;

    if caller_company != intent_buyer_company {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "East-West tenant spoofing blocked: caller_company_id '{}' != intent.buyer_company_id '{}'",
            caller_company, intent_buyer_company
        )));
    }
    if caller_principal != intent_buyer_agent {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "East-West caller spoofing blocked: caller_id '{}' != intent.buyer_agent_id '{}'",
            caller_principal, intent_buyer_agent
        )));
    }
    if let Some(extra) = input.extra_arguments {
        reject_confused_deputy_metadata(extra)?;
    }

    // 3. Optimistic workflow state_version check (anti-time-travel / anti-stale-cart).
    if input.expected_state_version != input.cart.state_version {
        return Err(WebMcpGateError::StaleWorkflowStateRejected {
            resource_id: input.cart.cart_id.clone(),
            expected_version: input.expected_state_version,
            actual_version: input.cart.state_version,
            reason: "cart state_version changed since quote or approval".to_string(),
        });
    }

    // 4. Cross-layer buyer `kid` parity (`intent.signer_kid == cart.buyer_kid == payment.signer_kid`, `RT-02`).
    if input.intent.signer_kid.trim().is_empty()
        || input.intent.signer_kid != input.cart.buyer_kid
        || input.cart.buyer_kid != input.payment.signer_kid
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "cross-layer AP2 buyer signer_kid mismatch: intent='{}', cart.buyer_kid='{}', payment='{}'",
            input.intent.signer_kid, input.cart.buyer_kid, input.payment.signer_kid
        )));
    }

    // 5. Resolve principal-bound BuyerKeyRecord & MerchantKeyRecord and verify all 3 AP2 layers (`RT-02`, `RT-30`).
    let buyer_key_rec = sales_policy.resolve_bound_buyer_key(
        &input.intent.signer_kid,
        &intent_buyer_company,
        &intent_buyer_agent,
    )?;
    let merchant_key_rec = sales_policy.resolve_bound_merchant_key(
        &input.cart.merchant_kid,
        &cart_merchant_id,
        &cart_merchant_origin,
    )?;

    let intent_hash = input
        .intent
        .verify_and_hash(&buyer_key_rec.verifying_key, input.now_unix)?;

    let intent_currency = validate_currency_code(&input.intent.currency)?;
    let cart_currency = validate_currency_code(&input.cart.currency)?;
    if cart_currency != intent_currency {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "CartMandate currency '{}' != IntentMandate currency '{}'",
            input.cart.currency, input.intent.currency
        )));
    }
    if !input
        .intent
        .allowed_merchants
        .contains(cart_merchant_id.as_str())
        && !input
            .intent
            .allowed_merchants
            .contains(cart_merchant_origin.as_str())
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "merchant '{}' ('{}') is not in IntentMandate allowed_merchants",
            cart_merchant_id, cart_merchant_origin
        )));
    }
    if !input.intent.allowed_categories.is_empty() {
        for item in &input.cart.line_items {
            if item.category.trim().is_empty()
                || !input.intent.allowed_categories.contains(&item.category)
            {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "line item '{}' category '{}' is not in IntentMandate allowed_categories",
                    item.sku, item.category
                )));
            }
        }
    }

    if input.cart.intent_hash_sha256 != intent_hash {
        return Err(WebMcpGateError::SalesMandateError(
            "CartMandate intent_hash_sha256 does not match verified IntentMandate SHA-256"
                .to_string(),
        ));
    }
    let checkout_hash = input.cart.verify_dual_signatures_and_hash(
        &merchant_key_rec.verifying_key,
        &buyer_key_rec.verifying_key,
        input.now_unix,
    )?;
    let checkout_hash_hex = CanonicalHex64::parse(&checkout_hash)?;

    if input.intent.human_present && !input.payment.human_present {
        return Err(WebMcpGateError::SalesMandateError(
            "human_present downgrade blocked: IntentMandate requires human_present=true but PaymentMandate set false".to_string(),
        ));
    }
    if let Some(ref terms) = input.cart.negotiated_terms
        && terms.payment_net_days == 0
        && input.payment.payment_rail == SalesPaymentRail::InvoiceNetTerms
    {
        return Err(WebMcpGateError::SalesMandateError(
            "NegotiatedCommercialTerms requires immediate payment (payment_net_days = 0); InvoiceNetTerms credit rail rejected".to_string(),
        ));
    }

    let payment_hash = input.payment.verify_against_cart(
        input.cart,
        &buyer_key_rec.verifying_key,
        input.now_unix,
    )?;

    // 6. Enforce hard IntentMandate ceiling BEFORE PauseForHitl (`RT-18`).
    if input.cart.total_amount_minor > input.intent.max_amount_minor {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "cart total_amount_minor ({}) exceeds signed IntentMandate max_amount_minor ({})",
            input.cart.total_amount_minor, input.intent.max_amount_minor
        )));
    }

    // 7. Pre-check idempotency key, intent nonce, and accepted negotiation proposal freshness (`RT-04`).
    ledger.verify_fresh_extended(
        &input.payment.idempotency_key,
        &checkout_hash,
        &input.intent.nonce,
        input.cart.accepted_proposal_hash_sha256.as_deref(),
        input.hitl_ticket.map(|t| t.ticket_id.as_str()),
    )?;

    // 8. Enforce HP vs HNP HITL rules, $0 autonomous settlement guard (`RT-19`), & budget ceilings.
    let effective_human_present = input.intent.human_present || input.payment.human_present;
    let exceeds_hnp_policy_ceiling =
        input.cart.total_amount_minor > sales_policy.hnp_spend_ceiling_minor;
    let zero_amount_without_human = input.cart.total_amount_minor == 0;

    let requires_hitl_ticket = effective_human_present
        || !sales_policy.allow_autonomous_hnp
        || exceeds_hnp_policy_ceiling
        || zero_amount_without_human;

    let (verified_hitl_hash, verified_ticket_id) = if requires_hitl_ticket {
        let Some(ticket) = input.hitl_ticket else {
            let reason = if effective_human_present {
                "human_present=true requires signed HitlApprovalTicket before checkout execution"
            } else if !sales_policy.allow_autonomous_hnp {
                "autonomous HNP disabled by SalesGatePolicy; signed HitlApprovalTicket required"
            } else if zero_amount_without_human {
                "zero-amount settlement requires explicit signed HitlApprovalTicket"
            } else {
                "autonomous HNP budget ceiling exceeded; escalating fail-safe to HITL InputRequired"
            };
            let challenge_artifact = build_hitl_challenge_artifact(
                &format!("hitl-challenge-{}", input.cart.cart_id),
                &checkout_hash,
                input.cart.state_version,
                cart_merchant_origin.as_str(),
                input.tool_name,
                reason,
            );
            return Ok((
                SalesGateOutcome::PauseForHitl {
                    task_state: TaskState::InputRequired,
                    challenge_artifact,
                },
                None,
            ));
        };

        let surface_rec = sales_policy
            .resolve_bound_hitl_surface_key(&ticket.signer_kid, &intent_buyer_company)?;
        let ticket_hash = ticket.verify_binding(
            &surface_rec.verifying_key,
            &checkout_hash,
            input.cart.state_version,
            cart_merchant_origin.as_str(),
            input.tool_name,
            input.now_unix,
        )?;
        if input.payment.hitl_ticket_hash.as_deref() != Some(ticket_hash.as_str()) {
            return Err(WebMcpGateError::SalesMandateError(
                "PaymentMandate must cryptographically bind hitl_ticket_hash to verified HitlApprovalTicket SHA-256"
                    .to_string(),
            ));
        }
        (Some(ticket_hash), Some(ticket.ticket_id.as_str()))
    } else {
        (None, None)
    };

    // 9. Mint verified kernel `AdmittedAp2Settlement` capability witness (`SOTA-01`).
    let settlement_witness = decide_ap2_settlement(
        checkout_hash_hex.to_bytes(),
        true,
        input.intent.max_amount_minor,
        input.cart.total_amount_minor,
        0,
        sales_policy.hnp_spend_ceiling_minor,
        sales_policy.hnp_spend_ceiling_minor,
        false,
        verified_hitl_hash.is_some(),
    )
    .map_err(|e| e.into_gate_error(&checkout_hash))?;

    // 10. Seal dual-hashed Ed25519 settlement receipt BEFORE mutating IdempotencyLedger (`RT-37`).
    let transaction_id = input.cart.transaction_id()?;
    let audit_payload = SalesSettlementReceipt::build_canonical_audit_payload(
        &transaction_id,
        &intent_hash,
        &checkout_hash,
        &payment_hash,
        verified_hitl_hash.as_deref(),
        &input.cart.merchant_id,
        &input.cart.merchant_origin,
        &input.intent.buyer_agent_id,
        &input.intent.buyer_company_id,
        input.cart.state_version,
        input.cart.total_amount_minor,
        &input.cart.currency,
        input.payment.payment_rail,
        &input.payment.idempotency_key,
    );

    let audit_receipt = match worm_log {
        Some(log) => {
            let monotonic_now = log
                .receipts()
                .last()
                .map_or(input.now_unix, |r| input.now_unix.max(r.issued_at_unix));
            log.append_json_and_sign(
                "invoke_gated_sales_tool",
                input.caller_id,
                &input.cart.merchant_origin,
                Some(input.tool_name),
                webmcp_policy.read_only_only_mvp,
                true,
                &audit_payload,
                monotonic_now,
                gate_signer,
            )?
        }
        None => SignedAuditReceipt::seal_json_and_sign_sequenced(
            u64::from(input.previous_receipt_hash.is_some()),
            input.now_unix,
            "invoke_gated_sales_tool",
            input.caller_id,
            &input.cart.merchant_origin,
            Some(input.tool_name),
            webmcp_policy.read_only_only_mvp,
            true,
            &audit_payload,
            input.previous_receipt_hash.clone(),
            gate_signer,
        )?,
    };

    ledger.record_settlement_extended(
        &input.payment.idempotency_key,
        &checkout_hash,
        &input.intent.nonce,
        input.cart.accepted_proposal_hash_sha256.as_deref(),
        verified_ticket_id,
    )?;

    Ok((
        SalesGateOutcome::Authorized {
            settlement_receipt: SalesSettlementReceipt {
                transaction_id,
                intent_hash_sha256: intent_hash,
                checkout_hash_sha256: checkout_hash,
                payment_hash_sha256: payment_hash,
                hitl_ticket_hash_sha256: verified_hitl_hash,
                merchant_id: input.cart.merchant_id.clone(),
                merchant_origin: input.cart.merchant_origin.clone(),
                buyer_agent_id: input.intent.buyer_agent_id.clone(),
                buyer_company_id: input.intent.buyer_company_id.clone(),
                state_version: input.cart.state_version,
                total_amount_minor: input.cart.total_amount_minor,
                currency: input.cart.currency.clone(),
                payment_rail: input.payment.payment_rail,
                idempotency_key: input.payment.idempotency_key.clone(),
                human_present: effective_human_present,
                audit_receipt,
            },
        },
        Some(settlement_witness),
    ))
}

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

/// Validates a CAIP-2 blockchain network identifier (`<namespace>:<reference>`, e.g. `"eip155:8453"`).
///
/// Per CAIP-2 specification:
/// - `namespace`: 3..=8 chars matching `[-a-z0-9]`
/// - `reference`: 1..=32 chars matching `[-_a-zA-Z0-9]`
pub fn validate_caip2_network_id(network: &str) -> Result<(), WebMcpGateError> {
    let trimmed = network.trim();
    let Some((namespace, reference)) = trimmed.split_once(':') else {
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

fn decode_x402_header_json<T: for<'de> Deserialize<'de>>(
    raw_header: &str,
    label: &str,
) -> Result<T, WebMcpGateError> {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "{label} header value must not be empty"
        )));
    }
    let bytes = if trimmed.starts_with('{') {
        trimmed.as_bytes().to_vec()
    } else {
        base64url_decode(trimmed)?
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        WebMcpGateError::SalesMandateError(format!("invalid {label} JSON payload: {e}"))
    })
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
    /// Validates CAIP-2 network syntax, non-zero integer minor amount, and expiry window.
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
        if self.amount_minor == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "X402Challenge amount_minor must be > 0".to_string(),
            ));
        }
        validate_currency_code(&self.asset_symbol)?;
        validate_caip2_network_id(&self.caip2_network)?;
        if now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "X402Challenge '{}' expired at {} (now = {now_unix})",
                self.challenge_id, self.expires_at_unix
            )));
        }
        Ok(())
    }

    /// Encodes the challenge into `(PAYMENT-REQUIRED, <base64url(JCS(self))>)`.
    pub fn encode_header(&self) -> Result<(String, String), WebMcpGateError> {
        validate_caip2_network_id(&self.caip2_network)?;
        let jcs = canonicalize_jcs(self)?;
        Ok((
            X402_HEADER_PAYMENT_REQUIRED.to_string(),
            base64url_encode(&jcs),
        ))
    }

    /// Decodes and validates an `X402Challenge` from a `PAYMENT-REQUIRED` header value.
    pub fn decode_header(header_value: &str, now_unix: u64) -> Result<Self, WebMcpGateError> {
        let challenge: Self = decode_x402_header_json(header_value, X402_HEADER_PAYMENT_REQUIRED)?;
        challenge.validate(now_unix)?;
        Ok(challenge)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedX402ProofClaims<'a> {
    version: X402ProtocolVersion,
    challenge_id: &'a str,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct X402PaymentProof {
    pub version: X402ProtocolVersion,
    #[serde(alias = "challenge_id")]
    pub challenge_id: String,
    #[serde(alias = "payer_agent_id")]
    pub payer_agent_id: String,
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
    pub nonce: String,
    #[serde(alias = "issued_at_unix")]
    pub issued_at_unix: u64,
    #[serde(alias = "expires_at_unix")]
    pub expires_at_unix: u64,
    #[serde(alias = "signer_kid")]
    pub signer_kid: String,
    #[serde(alias = "detached_jws")]
    pub detached_jws: String,
}

impl X402PaymentProof {
    fn unsigned_claims(&self) -> UnsignedX402ProofClaims<'_> {
        UnsignedX402ProofClaims {
            version: self.version,
            challenge_id: &self.challenge_id,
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

    /// Constructs and signs an [`X402PaymentProof`] answering `challenge` with `payer_signer`.
    pub fn sign_for_challenge(
        challenge: &X402Challenge,
        payer_agent_id: &str,
        issued_at_unix: u64,
        expires_at_unix: u64,
        payer_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        challenge.validate(issued_at_unix)?;
        let mut proof = Self {
            version: challenge.version,
            challenge_id: challenge.challenge_id.clone(),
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
        Ok(proof)
    }

    /// Verifies CAIP-2 network ID, challenge binding, expiry, and Ed25519 JWS signature
    /// (`typ = "x402-payment+jws"`), returning the 64-hex SHA-256 digest of the unsigned proof claims.
    pub fn verify_against_challenge(
        &self,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        challenge.validate(now_unix)?;
        validate_caip2_network_id(&self.caip2_network)?;

        if self.payer_agent_id.trim().is_empty() || self.signer_kid.trim().is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof missing payer_agent_id or signer_kid".to_string(),
            ));
        }
        let _ = PrincipalId::parse(&self.payer_agent_id)?;
        if self.expires_at_unix <= self.issued_at_unix || now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof expired or has invalid validity window".to_string(),
            ));
        }
        if self.version != challenge.version
            || self.challenge_id != challenge.challenge_id
            || self.payee_address != challenge.payee_address
            || self.amount_minor != challenge.amount_minor
            || self.asset_symbol != challenge.asset_symbol
            || self.caip2_network != challenge.caip2_network
            || self.checkout_hash_sha256 != challenge.checkout_hash_sha256
            || self.nonce != challenge.nonce
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof claims do not match X402Challenge parameters".to_string(),
            ));
        }

        let hdr = verify_detached_jws_with_typ(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_payer_vk,
            JwsArtifactTyp::X402PaymentProof,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "X402PaymentProof Ed25519 JWS verification failed: {e}"
            ))
        })?;
        if hdr.kid != self.signer_kid {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "X402PaymentProof JWS header kid '{}' != signer_kid '{}'",
                hdr.kid, self.signer_kid
            )));
        }

        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Encodes the proof into `(PAYMENT-SIGNATURE | X-PAYMENT, <base64url(JCS(self))>)`.
    pub fn encode_header(&self) -> Result<(String, String), WebMcpGateError> {
        validate_caip2_network_id(&self.caip2_network)?;
        let jcs = canonicalize_jcs(self)?;
        Ok((self.header_name().to_string(), base64url_encode(&jcs)))
    }

    /// Decodes an [`X402PaymentProof`] from either `PAYMENT-SIGNATURE` (v2) or `X-PAYMENT` (v1).
    pub fn decode_header(header_name: &str, header_value: &str) -> Result<Self, WebMcpGateError> {
        let norm = header_name.trim().to_ascii_uppercase();
        if norm != X402_HEADER_PAYMENT_SIGNATURE && norm != X402_V1_HEADER_PAYMENT {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "unsupported x402 payment header '{header_name}' (expected '{}' or '{}')",
                X402_HEADER_PAYMENT_SIGNATURE, X402_V1_HEADER_PAYMENT
            )));
        }
        let proof: Self = decode_x402_header_json(header_value, &norm)?;
        validate_caip2_network_id(&proof.caip2_network)?;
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

    /// Verifies `proof` against `challenge`, then seals and signs an [`X402SettlementReceipt`].
    pub fn seal_and_sign(
        proof: &X402PaymentProof,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        settlement_tx_ref: &str,
        settled_at_unix: u64,
        merchant_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        if settlement_tx_ref.trim().is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "X402SettlementReceipt settlement_tx_ref must not be empty".to_string(),
            ));
        }
        let proof_hash_sha256 =
            proof.verify_against_challenge(challenge, expected_payer_vk, settled_at_unix)?;
        let mut receipt = Self {
            version: proof.version,
            challenge_id: challenge.challenge_id.clone(),
            proof_hash_sha256,
            settlement_tx_ref: settlement_tx_ref.to_string(),
            caip2_network: challenge.caip2_network.clone(),
            settled_amount_minor: challenge.amount_minor,
            asset_symbol: challenge.asset_symbol.clone(),
            settled_at_unix,
            signer_kid: merchant_signer.kid().to_string(),
            detached_jws: String::new(),
        };
        receipt.detached_jws = merchant_signer.sign_detached_jws_typed(
            &receipt.unsigned_claims(),
            JwsArtifactTyp::X402SettlementReceipt,
        )?;
        Ok(receipt)
    }

    /// Verifies CAIP-2 network ID and Merchant Ed25519 detached JWS signature
    /// (`typ = "x402-receipt+jws"`) on the receipt.
    pub fn verify(&self, expected_merchant_vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
        validate_caip2_network_id(&self.caip2_network)?;
        if self.challenge_id.trim().is_empty()
            || self.proof_hash_sha256.len() != 64
            || self.settlement_tx_ref.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "X402SettlementReceipt missing challenge_id, 64-hex proof_hash_sha256, or settlement_tx_ref".to_string(),
            ));
        }
        let _ = CanonicalHex64::parse(&self.proof_hash_sha256)?;
        let hdr = verify_detached_jws_with_typ(
            &self.detached_jws,
            &self.unsigned_claims(),
            expected_merchant_vk,
            JwsArtifactTyp::X402SettlementReceipt,
        )
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "X402SettlementReceipt Ed25519 JWS verification failed: {e}"
            ))
        })?;
        if hdr.kid != self.signer_kid {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "X402SettlementReceipt JWS header kid '{}' != signer_kid '{}'",
                hdr.kid, self.signer_kid
            )));
        }
        Ok(())
    }

    /// Encodes the receipt into `(PAYMENT-RESPONSE | X-PAYMENT-RESPONSE, <base64url(JCS(self))>)`.
    pub fn encode_header(&self) -> Result<(String, String), WebMcpGateError> {
        validate_caip2_network_id(&self.caip2_network)?;
        let jcs = canonicalize_jcs(self)?;
        Ok((self.header_name().to_string(), base64url_encode(&jcs)))
    }

    /// Decodes an [`X402SettlementReceipt`] from `PAYMENT-RESPONSE` (v2) or `X-PAYMENT-RESPONSE` (v1).
    pub fn decode_header(header_name: &str, header_value: &str) -> Result<Self, WebMcpGateError> {
        let norm = header_name.trim().to_ascii_uppercase();
        if norm != X402_HEADER_PAYMENT_RESPONSE && norm != X402_V1_HEADER_PAYMENT_RESPONSE {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "unsupported x402 receipt header '{header_name}' (expected '{}' or '{}')",
                X402_HEADER_PAYMENT_RESPONSE, X402_V1_HEADER_PAYMENT_RESPONSE
            )));
        }
        let receipt: Self = decode_x402_header_json(header_value, &norm)?;
        validate_caip2_network_id(&receipt.caip2_network)?;
        Ok(receipt)
    }
}

/// Bounded single-use anti-replay ledger for `x402` M2M payment proofs (`16,384` entries, `RT-35`, `RT-36`).
#[derive(Debug, Clone)]
pub struct X402ReplayLedger {
    spent_nonces: BoundedLruMap<String, String>,
}

impl Default for X402ReplayLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl X402ReplayLedger {
    /// Maximum tracked `x402` challenge nonces (`RT-35`).
    pub const MAX_ENTRIES: usize = 16_384;

    /// Creates a new bounded `X402ReplayLedger`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            spent_nonces: BoundedLruMap::without_ttl(Self::MAX_ENTRIES),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.spent_nonces.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spent_nonces.is_empty()
    }

    /// Verifies an [`X402PaymentProof`] against `challenge` and records `(challenge_id, nonce)` as
    /// single-use spent (`RT-01`, `RT-36`).
    pub fn verify_and_record_proof(
        &mut self,
        proof: &X402PaymentProof,
        challenge: &X402Challenge,
        expected_payer_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        let proof_hash = proof.verify_against_challenge(challenge, expected_payer_vk, now_unix)?;
        let key = format!("{}:{}", challenge.challenge_id, challenge.nonce);
        if self.spent_nonces.contains_key_at(&key, now_unix) {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: key,
                reason: "replayed x402 payment proof nonce rejected".to_string(),
            });
        }
        self.spent_nonces.insert(key, proof_hash.clone(), now_unix);
        Ok(proof_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestActors {
        buyer: Ed25519Identity,
        merchant: Ed25519Identity,
        hitl_surface: Ed25519Identity,
        gate: Ed25519Identity,
        webmcp_policy: WebMcpGatePolicy,
        sales_policy: SalesGatePolicy,
    }

    fn setup_actors(allow_hnp: bool, hnp_ceiling: u64) -> TestActors {
        let seed = [0x37_u8; 32];
        let buyer = Ed25519Identity::derive_scoped("webmcp-gate.ap2.test", "buyer-01", &seed);
        let merchant =
            Ed25519Identity::derive_scoped("webmcp-gate.ap2.test", "merchant-acme", &seed);
        let hitl_surface =
            Ed25519Identity::derive_scoped("webmcp-gate.ap2.test", "hitl-trusted-ui", &seed);
        let gate = Ed25519Identity::derive_scoped("webmcp-gate.ap2.test", "gate-signer", &seed);

        let webmcp_policy = WebMcpGatePolicy {
            cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/sales-1".to_string(),
            allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
            read_only_only_mvp: false,
            enable_ap2_gated_sales: true,
            ..WebMcpGatePolicy::default()
        };

        let mut sales_policy = SalesGatePolicy {
            enable_ap2_gated_sales: true,
            require_security_locked_ucp: true,
            allow_autonomous_hnp: allow_hnp,
            hnp_spend_ceiling_minor: hnp_ceiling,
            ..SalesGatePolicy::default()
        };
        sales_policy.bind_buyer_identity(
            &buyer,
            CompanyId::parse("tenant_acme_corp").expect("valid company_id"),
            BTreeSet::from(
                [PrincipalId::parse("buyer_sales_agent").expect("valid buyer_agent_id")],
            ),
        );
        sales_policy.bind_merchant_identity(
            &merchant,
            PrincipalId::parse("merchant_cloud_01").expect("valid merchant_id"),
            BTreeSet::from([
                CanonicalOrigin::parse("https://seller.example.com").expect("valid origin")
            ]),
        );
        sales_policy.bind_hitl_surface_identity(
            &hitl_surface,
            BTreeSet::from([CompanyId::parse("tenant_acme_corp").expect("valid company_id")]),
        );

        TestActors {
            buyer,
            merchant,
            hitl_surface,
            gate,
            webmcp_policy,
            sales_policy,
        }
    }

    struct TripletSpec<'a> {
        human_present: bool,
        max_intent_minor: u64,
        unit_price_minor: u64,
        quantity: u64,
        state_version: u64,
        nonce: &'a str,
        idem_key: &'a str,
    }

    fn build_signed_triplet(
        actors: &TestActors,
        spec: &TripletSpec<'_>,
    ) -> Result<
        (
            IntentMandate,
            CartMandate,
            PaymentMandate,
            HitlApprovalTicket,
        ),
        WebMcpGateError,
    > {
        let mut intent = IntentMandate {
            vct: VCT_INTENT_MANDATE_V1.to_string(),
            mandate_id: format!("intent-{}", spec.nonce),
            buyer_agent_id: "buyer_sales_agent".to_string(),
            buyer_company_id: "tenant_acme_corp".to_string(),
            allowed_merchants: BTreeSet::from(["merchant_cloud_01".to_string()]),
            max_amount_minor: spec.max_intent_minor,
            currency: "USD".to_string(),
            allowed_categories: BTreeSet::from(["saas_seats".to_string()]),
            human_present: spec.human_present,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            nonce: spec.nonce.to_string(),
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let intent_hash = intent.sign_with(&actors.buyer)?;

        let subtotal = spec.quantity * spec.unit_price_minor;
        let discount = 500;
        let tax = 250;
        let total = subtotal - discount + tax;

        let mut cart = CartMandate {
            vct: VCT_CART_MANDATE_V1.to_string(),
            cart_id: "cart-9001".to_string(),
            quote_id: "quote-9001".to_string(),
            intent_hash_sha256: intent_hash.clone(),
            merchant_id: "merchant_cloud_01".to_string(),
            merchant_origin: "https://seller.example.com".to_string(),
            state_version: spec.state_version,
            line_items: vec![SalesLineItem {
                sku: "SKU-ENT-SEAT".to_string(),
                name: "Enterprise Seat Annual".to_string(),
                category: "saas_seats".to_string(),
                quantity: spec.quantity,
                unit_price_minor: spec.unit_price_minor,
                subtotal_minor: subtotal,
            }],
            discount_minor: discount,
            tax_minor: tax,
            total_amount_minor: total,
            currency: "USD".to_string(),
            expires_at_unix: 1_700_003_600,
            accepted_proposal_hash_sha256: None,
            negotiated_terms: None,
            merchant_kid: String::new(),
            merchant_authorization_jws: String::new(),
            buyer_kid: String::new(),
            buyer_confirmation_jws: String::new(),
        };
        let checkout_hash = cart.sign_dual(&actors.merchant, &actors.buyer)?;
        let tx_id = cart.transaction_id()?;

        let mut ticket = HitlApprovalTicket {
            ticket_id: format!("hitl-{}", spec.nonce),
            checkout_hash_sha256: checkout_hash.clone(),
            state_version: spec.state_version,
            merchant_origin: "https://seller.example.com".to_string(),
            tool_name: "complete_checkout".to_string(),
            approver_id: "human_cfo_01".to_string(),
            issued_at_unix: 1_700_000_010,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let ticket_hash = ticket.sign_with(&actors.hitl_surface)?;

        let mut payment = PaymentMandate {
            vct: VCT_PAYMENT_MANDATE_V1.to_string(),
            mandate_id: format!("pay-{}", spec.nonce),
            transaction_id: tx_id,
            checkout_hash_sha256: checkout_hash,
            intent_hash_sha256: intent_hash,
            payee_merchant_id: "merchant_cloud_01".to_string(),
            payment_amount_minor: total,
            currency: "USD".to_string(),
            payment_rail: SalesPaymentRail::CardNetworkAp2,
            payment_instrument_ref: "tok_ap2_card_9f8a7b6c".to_string(),
            human_present: spec.human_present,
            hitl_ticket_hash: spec.human_present.then_some(ticket_hash),
            idempotency_key: spec.idem_key.to_string(),
            issued_at_unix: 1_700_000_020,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        payment.sign_with(&actors.buyer)?;

        Ok((intent, cart, payment, ticket))
    }

    #[test]
    fn hp_flow_pauses_without_ticket_and_settles_with_valid_hitl_ticket()
    -> Result<(), WebMcpGateError> {
        let actors = setup_actors(false, 0);
        let mut ledger = IdempotencyLedger::new();
        let (intent, cart, payment, ticket) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: true,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 2,
                state_version: 1,
                nonce: "nonce-hp-1",
                idem_key: "idem-hp-1",
            },
        )?;

        // 1. Missing HITL ticket in human_present=true mode MUST pause in InputRequired without mutating ledger!
        let missing_ticket_input = Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent,
            cart: &cart,
            payment: &payment,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        };
        let paused = verify_ap2_checkout_gate(
            &missing_ticket_input,
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(
            paused,
            SalesGateOutcome::PauseForHitl {
                task_state: TaskState::InputRequired,
                ..
            }
        ));
        assert!(
            ledger.is_empty(),
            "PauseForHitl must never consume idempotency_key prematurely"
        );

        // 2. Resuming with valid HitlApprovalTicket settles and emits verified Ed25519 SalesSettlementReceipt!
        let resumed_input = Ap2CheckoutGateInput {
            hitl_ticket: Some(&ticket),
            ..missing_ticket_input
        };
        let outcome = verify_ap2_checkout_gate(
            &resumed_input,
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        match outcome {
            SalesGateOutcome::Authorized { settlement_receipt } => {
                assert_eq!(settlement_receipt.total_amount_minor, 19_750);
                assert_eq!(settlement_receipt.state_version, 1);
                assert!(settlement_receipt.hitl_ticket_hash_sha256.is_some());
                settlement_receipt
                    .audit_receipt
                    .verify(&actors.gate.verifying_key_bytes())?;
            }
            SalesGateOutcome::PauseForHitl { .. } => {
                return Err(WebMcpGateError::SalesMandateError(
                    "expected Authorized settlement with valid HitlApprovalTicket".to_string(),
                ));
            }
        }
        assert_eq!(ledger.len(), 1);
        Ok(())
    }

    #[test]
    fn bounded_hnp_settles_autonomously_while_hnp_budget_overflow_escalates_to_pause_for_hitl()
    -> Result<(), WebMcpGateError> {
        // Policy allows autonomous HNP up to $250.00 (25_000 minor units).
        let actors = setup_actors(true, 25_000);
        let mut ledger = IdempotencyLedger::new();

        // 1. Bounded HNP ($197.50 <= $250.00 ceiling) settles with hitl_ticket = None!
        let (mut intent_ok, cart_ok, payment_ok, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 100_000,
                unit_price_minor: 10_000,
                quantity: 2,
                state_version: 1,
                nonce: "nonce-hnp-ok",
                idem_key: "idem-hnp-ok",
            },
        )?;
        // Also verify `"mandate.checkout.open.1"` open autonomous alias works seamlessly!
        intent_ok.vct = VCT_INTENT_OPEN_ALIAS_V1.to_string();
        let new_intent_hash = intent_ok.sign_with(&actors.buyer)?;
        let mut cart_open = cart_ok;
        cart_open.intent_hash_sha256 = new_intent_hash.clone();
        let new_checkout_hash = cart_open.sign_dual(&actors.merchant, &actors.buyer)?;
        let mut payment_open = payment_ok;
        payment_open.intent_hash_sha256 = new_intent_hash;
        payment_open.checkout_hash_sha256 = new_checkout_hash;
        payment_open.transaction_id = cart_open.transaction_id()?;
        payment_open.sign_with(&actors.buyer)?;

        let ok_outcome = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent_ok,
                cart: &cart_open,
                payment: &payment_open,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(ok_outcome, SalesGateOutcome::Authorized { .. }));

        // 2. HNP budget overflow ($397.50 > $250.00 policy ceiling) escalates to `PauseForHitl`!
        let (intent_over, cart_over, payment_over, ticket_over) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 100_000,
                unit_price_minor: 10_000,
                quantity: 4,
                state_version: 1,
                nonce: "nonce-hnp-over",
                idem_key: "idem-hnp-over",
            },
        )?;
        let overflow_input = Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent_over,
            cart: &cart_over,
            payment: &payment_over,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        };
        let paused = verify_ap2_checkout_gate(
            &overflow_input,
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(
            paused,
            SalesGateOutcome::PauseForHitl {
                task_state: TaskState::InputRequired,
                ..
            }
        ));

        // Attaching the human override ticket (and binding `payment.hitl_ticket_hash`) resolves the escalated HNP pause cleanly!
        let mut payment_over_bound = payment_over.clone();
        payment_over_bound.hitl_ticket_hash = Some(ticket_over.compute_ticket_hash_sha256()?);
        payment_over_bound.sign_with(&actors.buyer)?;
        let escalated_ok = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                payment: &payment_over_bound,
                hitl_ticket: Some(&ticket_over),
                ..overflow_input
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(escalated_ok, SalesGateOutcome::Authorized { .. }));
        Ok(())
    }

    #[test]
    fn rejects_cart_price_tampering_and_stale_state_version() -> Result<(), WebMcpGateError> {
        let actors = setup_actors(true, 50_000);
        let mut ledger = IdempotencyLedger::new();
        let (intent, cart, payment, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 2,
                state_version: 2,
                nonce: "nonce-tamper",
                idem_key: "idem-tamper",
            },
        )?;

        // 1. Stale `expected_state_version` (1 vs cart's 2) MUST reject with StaleWorkflowStateRejected.
        let stale_err = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        );
        assert!(matches!(
            stale_err,
            Err(WebMcpGateError::StaleWorkflowStateRejected {
                expected_version: 1,
                actual_version: 2,
                ..
            })
        ));

        // 2. 1-cent cart price tampering breaks checked arithmetic and/or Merchant Ed25519 signature.
        let mut tampered_cart = cart.clone();
        tampered_cart.total_amount_minor += 1;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 2,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &tampered_cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        // Even if attacker updates line item + subtotal + total consistently without Merchant key, Ed25519 rejects!
        let mut consistent_forged_cart = cart;
        consistent_forged_cart.line_items[0].unit_price_minor = 10_001;
        consistent_forged_cart.line_items[0].subtotal_minor = 20_002;
        consistent_forged_cart.total_amount_minor = 19_752;
        assert!(matches!(
            consistent_forged_cart.verify_dual_signatures_and_hash(
                &actors.merchant.verifying_key_bytes(),
                &actors.buyer.verifying_key_bytes(),
                1_700_000_100
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_raw_pans_secret_prefixes_forbidden_callers_east_west_mismatch_and_webhooks()
    -> Result<(), WebMcpGateError> {
        // PCI-DSS Zero-Raw-PAN & Zero-Raw-Secret rejection tests
        for bad_ref in [
            "4111111111111111",
            "4532-0151-1283-0366",
            "4532 0151 1283 0366",
            "378282246310005",
            concat!("sk_", "live_51NabcXYZ123456"),
            "ghp_1234567890abcdef1234567890abcdef1234",
            "Bearer eyJhbGciOiJFZERTQSJ9",
            "tok_card_4242?cvv=123",
            "0x1111111111111111111111111111111111111111111111111111111111111111",
        ] {
            assert!(
                matches!(
                    validate_tokenized_instrument_ref(bad_ref),
                    Err(WebMcpGateError::SalesMandateError(_))
                ),
                "expected PCI-DSS Zero-Raw-PAN / Zero-Raw-Secret rejection for '{bad_ref}'"
            );
        }
        assert!(validate_tokenized_instrument_ref("tok_ap2_visa_9f8a7b6c").is_ok());
        assert!(validate_tokenized_instrument_ref("pm_usdc_base_a1b2c3d4").is_ok());

        let mut actors = setup_actors(true, 50_000);
        actors
            .webmcp_policy
            .forbidden_callers
            .insert("restricted_caller".to_string());
        let mut ledger = IdempotencyLedger::new();
        let (intent, cart, payment, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-sec",
                idem_key: "idem-sec",
            },
        )?;

        // Configurable forbidden_callers exclusion
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "restricted_caller",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::ForbiddenCaller { .. })
        ));

        // East-West tenant anti-spoofing (`caller_company_id != intent.buyer_company_id`)
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_rival_org",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        // Confused-Deputy transitive webhook / loopback ws://127.0.0.1 / internal_mcp rejection
        for bad_extra in [
            json!({ "webhook_url": "https://attacker.example.net/hook" }),
            json!({ "nested": { "callbackUrl": "https://evil.org/cb" } }),
            json!({ "internal_mcp": "stdio://local" }),
            json!({ "debugTarget": "ws://127.0.0.1:9222/devtools/browser" }),
        ] {
            assert!(matches!(
                verify_ap2_checkout_gate(
                    &Ap2CheckoutGateInput {
                        caller_id: "buyer_sales_agent",
                        caller_company_id: "tenant_acme_corp",
                        tool_name: "complete_checkout",
                        expected_state_version: 1,
                        ucp_security_locked: true,
                        intent: &intent,
                        cart: &cart,
                        payment: &payment,
                        hitl_ticket: None,
                        extra_arguments: Some(&bad_extra),
                        now_unix: 1_700_000_100,
                        previous_receipt_hash: None,
                    },
                    &actors.webmcp_policy,
                    &actors.sales_policy,
                    &mut ledger,
                    &actors.gate,
                ),
                Err(WebMcpGateError::SalesMandateError(_))
            ));
        }

        Ok(())
    }

    #[test]
    fn enforces_idempotency_conflict_on_mutated_retry_and_spent_nonce()
    -> Result<(), WebMcpGateError> {
        let actors = setup_actors(true, 50_000);
        let mut ledger = IdempotencyLedger::new();

        let (intent1, cart1, payment1, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-idem-1",
                idem_key: "idem-shared-key",
            },
        )?;
        let first = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent1,
                cart: &cart1,
                payment: &payment1,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(first, SalesGateOutcome::Authorized { .. }));
        assert_eq!(
            ledger.lookup_checkout_hash("idem-shared-key"),
            Some(cart1.compute_checkout_hash_sha256()?.as_str())
        );

        // Mutated-payload retry reusing `"idem-shared-key"` with different cart quantity MUST fail with IdempotencyConflict!
        let (intent2, cart2, payment2, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 2,
                state_version: 1,
                nonce: "nonce-idem-2",
                idem_key: "idem-shared-key",
            },
        )?;
        let mutated_retry = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent2,
                cart: &cart2,
                payment: &payment2,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        );
        assert!(matches!(
            mutated_retry,
            Err(WebMcpGateError::IdempotencyConflict { .. })
        ));

        // Fresh idempotency_key attempting to replay already-spent `"nonce-idem-1"` MUST ALSO fail with IdempotencyConflict!
        let (intent3, cart3, payment3, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-idem-1",
                idem_key: "idem-fresh-key",
            },
        )?;
        let nonce_replay = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent3,
                cart: &cart3,
                payment: &payment3,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        );
        assert!(matches!(
            nonce_replay,
            Err(WebMcpGateError::IdempotencyConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn x402_v1_and_v2_header_codec_verifies_caip2_and_ed25519_signatures()
    -> Result<(), WebMcpGateError> {
        // CAIP-2 validation tests
        assert!(validate_caip2_network_id("eip155:8453").is_ok());
        assert!(validate_caip2_network_id("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp").is_ok());
        assert!(validate_caip2_network_id("base-mainnet").is_err());
        assert!(validate_caip2_network_id("EIP155:8453").is_err());
        assert!(validate_caip2_network_id("eip155:8453:extra").is_err());

        let payer = Ed25519Identity::from_secret_bytes("vk:ed25519:payer-x402", [0x61_u8; 32]);
        let merchant =
            Ed25519Identity::from_secret_bytes("vk:ed25519:merchant-x402", [0x62_u8; 32]);

        for version in [X402ProtocolVersion::V2, X402ProtocolVersion::V1] {
            let challenge = X402Challenge {
                version,
                challenge_id: "x402-chal-001".to_string(),
                resource_uri: "https://seller.example.com/a2a/v1".to_string(),
                payee_address: "0x1111222233334444555566667777888899990000".to_string(),
                amount_minor: 250_000,
                asset_symbol: "USDC".to_string(),
                caip2_network: "eip155:8453".to_string(),
                checkout_hash_sha256: Some("b".repeat(64)),
                expires_at_unix: 1_700_005_000,
                nonce: "x402-nonce-001".to_string(),
            };
            let (chal_hdr, chal_val) = challenge.encode_header()?;
            assert_eq!(chal_hdr, "PAYMENT-REQUIRED");
            let decoded_chal = X402Challenge::decode_header(&chal_val, 1_700_001_000)?;
            assert_eq!(decoded_chal, challenge);

            let proof = X402PaymentProof::sign_for_challenge(
                &decoded_chal,
                "buyer_agent_x402",
                1_700_001_000,
                1_700_002_000,
                &payer,
            )?;
            let (proof_hdr, proof_val) = proof.encode_header()?;
            let expected_proof_hdr = match version {
                X402ProtocolVersion::V2 => "PAYMENT-SIGNATURE",
                X402ProtocolVersion::V1 => "X-PAYMENT",
            };
            assert_eq!(proof_hdr, expected_proof_hdr);

            let decoded_proof = X402PaymentProof::decode_header(&proof_hdr, &proof_val)?;
            let receipt = X402SettlementReceipt::seal_and_sign(
                &decoded_proof,
                &decoded_chal,
                &payer.verifying_key_bytes(),
                "0xbase_tx_hash_998877",
                1_700_001_050,
                &merchant,
            )?;
            let (rcpt_hdr, rcpt_val) = receipt.encode_header()?;
            let expected_rcpt_hdr = match version {
                X402ProtocolVersion::V2 => "PAYMENT-RESPONSE",
                X402ProtocolVersion::V1 => "X-PAYMENT-RESPONSE",
            };
            assert_eq!(rcpt_hdr, expected_rcpt_hdr);

            let decoded_rcpt = X402SettlementReceipt::decode_header(&rcpt_hdr, &rcpt_val)?;
            decoded_rcpt.verify(&merchant.verifying_key_bytes())?;

            // Wrong verifying key on x402 proof MUST fail closed.
            assert!(matches!(
                decoded_proof.verify_against_challenge(
                    &decoded_chal,
                    &merchant.verifying_key_bytes(),
                    1_700_001_050
                ),
                Err(WebMcpGateError::SalesMandateError(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn enforces_checked_overflow_merchant_category_expiry_ucp_lock_and_worm_receipt_chain()
    -> Result<(), WebMcpGateError> {
        let actors = setup_actors(true, 50_000);
        let mut ledger = IdempotencyLedger::new();
        let (intent, cart, payment, ticket) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: true,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-edge-1",
                idem_key: "idem-edge-1",
            },
        )?;

        // 1. Arithmetic overflow & discount underflow checks on CartMandate.
        let mut overflow_cart = cart.clone();
        overflow_cart.line_items[0].quantity = u64::MAX;
        overflow_cart.line_items[0].unit_price_minor = 2;
        assert!(overflow_cart.verify_checked_arithmetic().is_err());

        let mut discount_underflow_cart = cart.clone();
        discount_underflow_cart.discount_minor = 999_999;
        assert!(discount_underflow_cart.verify_checked_arithmetic().is_err());

        // 2. Fail-closed when SalesGatePolicy::default() (enable_ap2_gated_sales = false) or unlocked UCP.
        assert!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: Some(&ticket),
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &SalesGatePolicy::default(),
                &mut ledger,
                &actors.gate,
            )
            .is_err()
        );

        assert!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: false,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: Some(&ticket),
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            )
            .is_err()
        );

        // 3. Expired timestamp rejected fail-closed.
        assert!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: Some(&ticket),
                    extra_arguments: None,
                    now_unix: 1_700_009_999,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            )
            .is_err()
        );

        // 4. HitlApprovalTicket bound to wrong tool_name rejected.
        assert!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "wire_funds_different_tool",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: Some(&ticket),
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            )
            .is_err()
        );

        // 5. Two sequential settlements link cleanly into a verifiable WORM SignedAuditReceipt chain!
        let first = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        let SalesGateOutcome::Authorized {
            settlement_receipt: r1,
        } = first
        else {
            return Err(WebMcpGateError::SalesMandateError(
                "expected first settlement to authorize".to_string(),
            ));
        };

        let (intent2, cart2, payment2, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 5_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-edge-2",
                idem_key: "idem-edge-2",
            },
        )?;
        let second = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent2,
                cart: &cart2,
                payment: &payment2,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_200,
                previous_receipt_hash: Some(r1.audit_receipt.worm_chain_hash()),
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        let SalesGateOutcome::Authorized {
            settlement_receipt: r2,
        } = second
        else {
            return Err(WebMcpGateError::SalesMandateError(
                "expected second settlement to authorize".to_string(),
            ));
        };

        crate::attestation::verify_worm_receipt_chain(
            &[r1.audit_receipt.clone(), r2.audit_receipt.clone()],
            &actors.gate.verifying_key_bytes(),
        )?;
        r1.audit_receipt.verify_against_json_payload(
            &r1.canonical_audit_payload(),
            &actors.gate.verifying_key_bytes(),
        )?;
        r2.audit_receipt.verify_against_json_payload(
            &r2.canonical_audit_payload(),
            &actors.gate.verifying_key_bytes(),
        )?;
        Ok(())
    }

    #[test]
    fn rt02_rt04_rt24_rt30_enforces_principal_key_binding_kid_parity_single_spend_deal_and_typ()
    -> Result<(), WebMcpGateError> {
        let actors = setup_actors(true, 50_000);
        let mut ledger = IdempotencyLedger::new();
        let (intent, mut cart, mut payment, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-rt02-1",
                idem_key: "idem-rt02-1",
            },
        )?;

        // 1. Legacy unbound `trusted_buyer_keys` entry MUST fail closed (`RT-02`).
        let rogue = Ed25519Identity::from_secret_bytes("vk:ed25519:rogue-flat", [0x91_u8; 32]);
        let mut polluted_policy = actors.sales_policy.clone();
        polluted_policy.register_buyer_identity(&rogue);
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &polluted_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        // 2. `caller_id != intent.buyer_agent_id` MUST fail closed (`RT-02`).
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "different_agent_same_tenant",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        // 3. Cross-layer buyer `kid` mismatch (`intent` signed by `buyer`, `payment` signed by `buyer_alt`
        //    even when `buyer_alt` is bound to the exact same company & agent!) MUST fail closed (`RT-02`).
        let buyer_alt =
            Ed25519Identity::from_secret_bytes("vk:ed25519:buyer-alt-key", [0x92_u8; 32]);
        let mut two_key_policy = actors.sales_policy.clone();
        two_key_policy.bind_buyer_identity(
            &buyer_alt,
            CompanyId::parse("tenant_acme_corp")?,
            BTreeSet::from([PrincipalId::parse("buyer_sales_agent")?]),
        );
        let mut mismatched_payment = payment.clone();
        mismatched_payment.sign_with(&buyer_alt)?;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &mismatched_payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &two_key_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        // 4. Cross-tenant key impersonation (`rogue` bound only to `tenant_rival_org` signing `IntentMandate`
        //    claiming `tenant_acme_corp`) MUST fail closed (`RT-02`).
        let mut multi_tenant_policy = actors.sales_policy.clone();
        multi_tenant_policy.bind_buyer_identity(
            &rogue,
            CompanyId::parse("tenant_rival_org")?,
            BTreeSet::from([PrincipalId::parse("rogue_agent")?]),
        );
        let mut forged_intent = intent.clone();
        let forged_intent_hash = forged_intent.sign_with(&rogue)?;
        let mut forged_cart = cart.clone();
        forged_cart.intent_hash_sha256 = forged_intent_hash.clone();
        let forged_checkout_hash = forged_cart.sign_dual(&actors.merchant, &rogue)?;
        let mut forged_payment = payment.clone();
        forged_payment.intent_hash_sha256 = forged_intent_hash;
        forged_payment.checkout_hash_sha256 = forged_checkout_hash;
        forged_payment.transaction_id = forged_cart.transaction_id()?;
        forged_payment.sign_with(&rogue)?;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &forged_intent,
                    cart: &forged_cart,
                    payment: &forged_payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &multi_tenant_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        // 5. `RT-24`: `payment_net_days == 0` negotiated terms MUST reject `InvoiceNetTerms` rail.
        cart.accepted_proposal_hash_sha256 = Some("a".repeat(64));
        cart.negotiated_terms = Some(NegotiatedCommercialTerms {
            negotiation_id: Some("neg-rt24-01".to_string()),
            governance_policy_hash: Some("b".repeat(64)),
            payment_net_days: 0,
            delivery_sla_days: 5,
            warranty_months: 12,
        });
        cart.buyer_kid = actors.buyer.kid().to_string();
        let split_hash = cart.sign_merchant(&actors.merchant)?;
        assert_eq!(
            cart.verify_merchant_draft_signature(
                &actors.merchant.verifying_key_bytes(),
                1_700_000_100
            )?,
            split_hash
        );
        cart.sign_buyer(&actors.buyer)?;
        payment.checkout_hash_sha256 = split_hash;
        payment.transaction_id = cart.transaction_id()?;
        payment.payment_rail = SalesPaymentRail::InvoiceNetTerms;
        payment.sign_with(&actors.buyer)?;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        // Switching back to immediate `CardNetworkAp2` settles once, and a second settlement reusing
        // the same `accepted_proposal_hash_sha256` with fresh `nonce` & `idempotency_key` MUST reject (`RT-04`)!
        payment.payment_rail = SalesPaymentRail::CardNetworkAp2;
        payment.sign_with(&actors.buyer)?;
        let first_ok = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(first_ok, SalesGateOutcome::Authorized { .. }));

        let (intent_dup, mut cart_dup, mut payment_dup, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-rt04-fresh",
                idem_key: "idem-rt04-fresh",
            },
        )?;
        cart_dup.accepted_proposal_hash_sha256 = Some("a".repeat(64));
        let dup_hash = cart_dup.sign_dual(&actors.merchant, &actors.buyer)?;
        payment_dup.checkout_hash_sha256 = dup_hash;
        payment_dup.transaction_id = cart_dup.transaction_id()?;
        payment_dup.sign_with(&actors.buyer)?;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent_dup,
                    cart: &cart_dup,
                    payment: &payment_dup,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_150,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::IdempotencyConflict { .. })
        ));

        // 6. `RT-30`: Cross-artifact JOSE `typ` substitution on `IntentMandate` MUST fail closed.
        let mut wrong_typ_intent = intent_dup;
        wrong_typ_intent.detached_jws = actors.buyer.sign_detached_jws_typed(
            &wrong_typ_intent.unsigned_claims(),
            JwsArtifactTyp::Ap2PaymentMandate,
        )?;
        assert!(matches!(
            wrong_typ_intent.verify_and_hash(&actors.buyer.verifying_key_bytes(), 1_700_000_150),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        Ok(())
    }
}
