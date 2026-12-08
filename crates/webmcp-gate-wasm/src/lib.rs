#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

//! WASM32-verified zero-I/O cryptographic edge verifier for `webmcp-gate`.
//!
//! # Architectural Rationale & Decision Record (`v0.5.0` -> `v0.5.1` Round-2 Hardening)
//! - **Zero-I/O Edge Portability (`wasm32-wasip1` & `wasm32-unknown-unknown`):**
//!   Edge runtimes (Cloudflare Workers, Fastly Compute, Deno Deploy, browser WebWorkers, and
//!   WASI sandboxes) cannot rely on filesystem access, raw sockets, subprocesses, or ambient
//!   wall-clock syscalls (`SystemTime::now()` panics on `wasm32-unknown-unknown`). This crate
//!   contains strictly pure-Rust verification wrappers over `webmcp-gate` with zero `std::fs`,
//!   zero `std::net`, and zero `std::process` usage.
//! - **Mandatory Non-Zero Edge Clocks (`RT2-03`):**
//!   Every time-bounded verification entrypoint (`NegotiationProposal`, `CartMandate`, and full
//!   AP2 Mandate Triplet) requires an explicit non-zero `now_unix: u64` supplied by the edge
//!   host. Omitting `now_unix` or passing `0` fails closed immediately so expired mandates and
//!   proposals can never bypass expiry at the edge.
//! - **Fail-Closed `SignedAuditReceipt` Admission & Payload Binding (`RT2-03`):**
//!   [`verify_signed_audit_receipt_json`] and [`verify_signed_audit_receipt_against_payload_json`]
//!   explicitly enforce `receipt.admitted == true`, rejecting gate-signed denial/quarantine
//!   receipts fail-closed while returning verified receipt claims in [`EdgeVerificationReport`].
//! - **Full AP2 Kernel Parity (`RT2-03`, `RT2-36`):**
//!   [`verify_ap2_mandate_triplet_edge_json`] enforces Layer-1 `IntentMandate` (including
//!   `SD-JWT-VC` selective disclosure), Layer-2 `CartMandate`, Layer-3 `PaymentMandate`,
//!   `merchant_vk != buyer_vk`, principal/origin/kid bindings, external HTTPS origin checks,
//!   PCI-DSS PAN/SAD scanning, and invokes [`webmcp_gate::verified_kernel::decide_ap2_settlement`]
//!   / [`webmcp_gate::verified_kernel::decide_ap2_settlement_three_tier`] to mint an unforgeable
//!   `AdmittedAp2Settlement` kernel witness.
//! - **Safe `cdylib` FFI Exports (`RT2-44`):**
//!   Exposes panic-free, `#![forbid(unsafe_code)]` C-ABI entrypoints
//!   (`webmcp_edge_abi_version`, `webmcp_edge_req_reset`, `webmcp_edge_req_push_byte`,
//!   `webmcp_edge_verify_buffered`, `webmcp_edge_resp_len`, `webmcp_edge_resp_read_byte`) over
//!   a bounded 1 MiB request buffer alongside [`verify_edge_request_json`].

use std::cell::RefCell;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use webmcp_gate::a2a::{AgentCard, validate_external_https_url, verify_agent_card_signature};
use webmcp_gate::attestation::{SignedAuditReceipt, blake3_prefixed};
use webmcp_gate::jcs::{MAX_JCS_DEPTH, canonicalize_jcs_value, jcs_blake3_hex, parse_strict_ijson};
use webmcp_gate::negotiation::NegotiationProposal;
use webmcp_gate::sales::{
    CartMandate, IntentMandate, PaymentMandate, SdJwtDisclosure, scan_pci_pan_and_sad_json_value,
};
use webmcp_gate::types::{CanonicalHex64, CanonicalOrigin, CompanyId, PrincipalId};
use webmcp_gate::verified_kernel::{
    ThreeTierHnpBudgetInput, decide_ap2_settlement, decide_ap2_settlement_three_tier,
};

/// ABI version exposed by the safe `cdylib` C-ABI edge verification interface (`RT2-44`).
pub const EDGE_FFI_ABI_VERSION: u32 = 2;

/// Maximum buffered request size accepted by the safe `cdylib` FFI bridge (`1 MiB`).
pub const MAX_EDGE_FFI_BYTES: usize = 1024 * 1024;

/// Verified claims projected from an admitted production [`SignedAuditReceipt`] (`RT2-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedAuditReceiptClaims {
    pub seq: u64,
    pub issued_at_unix: u64,
    pub operation: String,
    pub caller_id: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    pub admitted: bool,
    pub payload_sha256: String,
    pub payload_blake3: String,
}

/// Structured JSON-serializable verification result emitted by all edge verifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EdgeVerificationReport {
    pub verified: bool,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_blake3: Option<String>,
    /// Canonical unsigned-claims SHA-256 digest (`proposal_hash_sha256` or `checkout_hash_sha256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_claims_sha256: Option<String>,
    /// Verified receipt claims populated when a production `SignedAuditReceipt` passes (`admitted == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_claims: Option<VerifiedAuditReceiptClaims>,
    /// Post-settlement Tier-1 rolling HNP spend returned by the verified kernel witness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_rolling_hnp_after_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl EdgeVerificationReport {
    fn pass(operation: &str, digest_blake3: Option<String>) -> Self {
        Self {
            verified: true,
            operation: operation.to_string(),
            digest_blake3,
            canonical_claims_sha256: None,
            receipt_claims: None,
            kernel_rolling_hnp_after_minor: None,
            error_message: None,
        }
    }

    fn pass_with_claims_hash(
        operation: &str,
        digest_blake3: Option<String>,
        canonical_claims_sha256: String,
    ) -> Self {
        Self {
            verified: true,
            operation: operation.to_string(),
            digest_blake3,
            canonical_claims_sha256: Some(canonical_claims_sha256),
            receipt_claims: None,
            kernel_rolling_hnp_after_minor: None,
            error_message: None,
        }
    }

    fn fail(operation: &str, error_message: impl Into<String>) -> Self {
        Self {
            verified: false,
            operation: operation.to_string(),
            digest_blake3: None,
            canonical_claims_sha256: None,
            receipt_claims: None,
            kernel_rolling_hnp_after_minor: None,
            error_message: Some(error_message.into()),
        }
    }

    fn fail_with_digest(
        operation: &str,
        digest_blake3: Option<String>,
        error_message: impl Into<String>,
    ) -> Self {
        Self {
            verified: false,
            operation: operation.to_string(),
            digest_blake3,
            canonical_claims_sha256: None,
            receipt_claims: None,
            kernel_rolling_hnp_after_minor: None,
            error_message: Some(error_message.into()),
        }
    }
}

/// Optional 3-tier FX-normalized micro-USD HNP anti-structuring budget inputs for edge AP2
/// verification (`RT2-03`, `RT2-15`, `RT2-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThreeTierEdgeHnpParams {
    pub tx_amount_micro_usd: u64,
    pub tier2_agent_rolling_micro_usd: u64,
    pub tier2_agent_max_per_tx_micro_usd: u64,
    pub tier2_agent_max_rolling_micro_usd: u64,
    pub tier3_company_rolling_micro_usd: u64,
    pub tier3_company_max_per_tx_micro_usd: u64,
    pub tier3_company_max_rolling_micro_usd: u64,
}

/// Full AP2 Mandate Triplet edge verification request enforcing origin kernel parity (`RT2-03`, `RT2-36`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ap2TripletEdgeVerificationRequest {
    pub intent_json: String,
    pub cart_json: String,
    pub payment_json: String,
    pub buyer_pub_key_hex: String,
    pub merchant_pub_key_hex: String,
    pub expected_buyer_company_id: String,
    pub expected_buyer_agent_id: String,
    pub expected_merchant_id: String,
    pub expected_merchant_origin: String,
    pub now_unix: u64,
    pub rolling_hnp_spent_minor: u64,
    pub max_per_tx_minor: u64,
    pub max_rolling_window_minor: u64,
    #[serde(default)]
    pub has_unacknowledged_failure_taint: bool,
    #[serde(default)]
    pub has_verified_hitl_ticket: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub three_tier_hnp: Option<ThreeTierEdgeHnpParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sd_max_amount_disclosure_json: Option<String>,
}

/// Tagged request envelope accepted by [`verify_edge_request_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum EdgeVerificationRequest {
    JcsDigest {
        payload_json: String,
        expected_blake3_hex: String,
    },
    AgentCard {
        agent_card_json: String,
        expected_pub_key_hex: String,
    },
    NegotiationProposal {
        proposal_json: String,
        expected_pub_key_hex: String,
        now_unix: u64,
    },
    SignedAuditReceipt {
        receipt_json: String,
        expected_pub_key_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_payload_json: Option<String>,
    },
    CartMandate {
        cart_json: String,
        merchant_pub_key_hex: String,
        buyer_pub_key_hex: String,
        now_unix: u64,
    },
    Ap2Triplet(Box<Ap2TripletEdgeVerificationRequest>),
}

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn parse_strict_lower_hex_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "{label} must be exactly 64 lowercase hex characters (got {})",
            bytes.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let Some(hi) = decode_lower_hex_nibble(chunk[0]) else {
            return Err(format!(
                "{label} contains non-lowercase-hex character at byte index {}",
                idx * 2
            ));
        };
        let Some(lo) = decode_lower_hex_nibble(chunk[1]) else {
            return Err(format!(
                "{label} contains non-lowercase-hex character at byte index {}",
                idx * 2 + 1
            ));
        };
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_strict_typed_with_value<T: for<'de> Deserialize<'de>>(
    raw_json: &str,
) -> Result<(Value, T), String> {
    let value: Value = parse_strict_ijson(raw_json, MAX_JCS_DEPTH)
        .map_err(|e| format!("strict I-JSON parse error: {e}"))?;
    let typed = serde_json::from_value(value.clone())
        .map_err(|e| format!("typed JSON deserialization error: {e}"))?;
    Ok((value, typed))
}

fn parse_strict_typed<T: for<'de> Deserialize<'de>>(raw_json: &str) -> Result<T, String> {
    let value: Value = parse_strict_ijson(raw_json, MAX_JCS_DEPTH)
        .map_err(|e| format!("strict I-JSON parse error: {e}"))?;
    serde_json::from_value(value).map_err(|e| format!("typed JSON deserialization error: {e}"))
}

fn compute_blake3_lower_hex(bytes: &[u8]) -> Result<String, String> {
    let prefixed = blake3_prefixed(bytes);
    prefixed
        .strip_prefix("blake3:")
        .map(str::to_string)
        .ok_or_else(|| "internal blake3_prefixed formatting invariant violated".to_string())
}

fn require_non_zero_now_unix(now_unix: u64) -> Result<(), &'static str> {
    if now_unix == 0 {
        return Err("mandatory non-zero now_unix is required for edge expiry enforcement (RT2-03)");
    }
    Ok(())
}

/// Parses `json_str` via [`parse_strict_ijson`], canonicalizes it using RFC 8785 JCS
/// ([`canonicalize_jcs_value`]), computes its lowercase hex BLAKE3 digest, and compares it in
/// constant time against `expected_blake3_hex` (strict 64-character lowercase hex).
#[must_use]
pub fn verify_jcs_canonical_digest(
    json_str: &str,
    expected_blake3_hex: &str,
) -> EdgeVerificationReport {
    const OP: &str = "verify_jcs_canonical_digest";

    let expected_bytes = match parse_strict_lower_hex_32(expected_blake3_hex, "expected_blake3_hex")
    {
        Ok(b) => b,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    let value = match parse_strict_ijson(json_str, MAX_JCS_DEPTH) {
        Ok(v) => v,
        Err(e) => {
            return EdgeVerificationReport::fail(OP, format!("strict I-JSON parse error: {e}"));
        }
    };

    let canonical_bytes = match canonicalize_jcs_value(&value) {
        Ok(b) => b,
        Err(e) => {
            return EdgeVerificationReport::fail(OP, format!("JCS canonicalization error: {e}"));
        }
    };

    let computed_hex = match compute_blake3_lower_hex(&canonical_bytes) {
        Ok(h) => h,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    let computed_bytes = match parse_strict_lower_hex_32(&computed_hex, "computed_blake3_hex") {
        Ok(b) => b,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    if constant_time_eq_32(&computed_bytes, &expected_bytes) {
        EdgeVerificationReport::pass(OP, Some(computed_hex))
    } else {
        EdgeVerificationReport::fail_with_digest(
            OP,
            Some(computed_hex),
            "JCS canonical BLAKE3 digest mismatch",
        )
    }
}

/// Parses and validates a Google A2A v1.0 [`AgentCard`] and verifies its Ed25519 detached-JWS
/// signature (`typ = "a2a-agent-card+jws"`) against `expected_pub_key_hex`.
#[must_use]
pub fn verify_signed_agent_card_json(
    agent_card_json: &str,
    expected_pub_key_hex: &str,
) -> EdgeVerificationReport {
    const OP: &str = "verify_signed_agent_card_json";

    let expected_vk = match parse_strict_lower_hex_32(expected_pub_key_hex, "expected_pub_key_hex")
    {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    let card: AgentCard = match parse_strict_typed(agent_card_json) {
        Ok(c) => c,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    if let Err(e) = verify_agent_card_signature(&card, &expected_vk) {
        return EdgeVerificationReport::fail(OP, e.to_string());
    }

    let digest = match jcs_blake3_hex(&card.unsigned_projection()) {
        Ok(d) => Some(d),
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    EdgeVerificationReport::pass(OP, digest)
}

/// Parses a [`NegotiationProposal`], enforces mandatory non-zero `now_unix` non-expiry
/// (`now_unix < proposal.expires_at_unix`, `RT2-03`), verifies checked minor-unit arithmetic and
/// identifier hygiene, and verifies its Ed25519 detached-JWS signature
/// (`typ = "a2a-negotiation-proposal+jws"`) against `expected_pub_key_hex`.
///
/// Returns the canonical unsigned-claim `proposal_hash_sha256` alongside the JCS BLAKE3 digest.
#[must_use]
pub fn verify_negotiation_proposal_jws(
    proposal_json: &str,
    expected_pub_key_hex: &str,
    now_unix: u64,
) -> EdgeVerificationReport {
    const OP: &str = "verify_negotiation_proposal_jws";

    if let Err(msg) = require_non_zero_now_unix(now_unix) {
        return EdgeVerificationReport::fail(OP, msg);
    }

    let expected_vk = match parse_strict_lower_hex_32(expected_pub_key_hex, "expected_pub_key_hex")
    {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    let proposal: NegotiationProposal = match parse_strict_typed(proposal_json) {
        Ok(p) => p,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    let proposal_hash_sha256 = match proposal.verify_signature_at(&expected_vk, now_unix) {
        Ok(h) => h,
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    let digest = match jcs_blake3_hex(&proposal) {
        Ok(d) => Some(d),
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    EdgeVerificationReport::pass_with_claims_hash(OP, digest, proposal_hash_sha256)
}

/// Parses a production [`SignedAuditReceipt`], verifies its Ed25519 detached-JWS signature
/// (`typ = "webmcp-audit-receipt+jws"`), `signer_kid`, dual SHA-256 / BLAKE3 claim binding,
/// optional `expected_payload_json` canonical binding, AND explicitly enforces
/// `receipt.admitted == true` fail-closed (`RT2-03`).
#[must_use]
pub fn verify_signed_audit_receipt_against_payload_json(
    receipt_json: &str,
    expected_pub_key_hex: &str,
    expected_payload_json: Option<&str>,
) -> EdgeVerificationReport {
    const OP: &str = "verify_signed_audit_receipt_json";

    let expected_vk = match parse_strict_lower_hex_32(expected_pub_key_hex, "expected_pub_key_hex")
    {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    let receipt: SignedAuditReceipt = match parse_strict_typed(receipt_json) {
        Ok(r) => r,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    if let Some(payload_raw) = expected_payload_json {
        let payload_val = match parse_strict_ijson(payload_raw, MAX_JCS_DEPTH) {
            Ok(v) => v,
            Err(e) => {
                return EdgeVerificationReport::fail(
                    OP,
                    format!("expected_payload_json strict I-JSON parse error: {e}"),
                );
            }
        };
        if let Err(e) = receipt.verify_against_json_payload(&payload_val, &expected_vk) {
            return EdgeVerificationReport::fail(OP, e.to_string());
        }
    } else if let Err(e) = receipt.verify(&expected_vk) {
        return EdgeVerificationReport::fail(OP, e.to_string());
    }

    // RT2-03: Gate-signed denial/quarantine receipts (`admitted == false`) MUST NEVER pass as
    // verified admissions at the edge.
    if !receipt.admitted {
        return EdgeVerificationReport::fail(
            OP,
            "SignedAuditReceipt represents a rejected/quarantined operation (admitted == false) (RT2-03)",
        );
    }

    let claims = VerifiedAuditReceiptClaims {
        seq: receipt.seq,
        issued_at_unix: receipt.issued_at_unix,
        operation: receipt.operation,
        caller_id: receipt.caller_id,
        origin: receipt.origin,
        tool_name: receipt.tool_name,
        admitted: receipt.admitted,
        payload_sha256: receipt.payload_sha256,
        payload_blake3: receipt.payload_blake3,
    };

    let mut report = EdgeVerificationReport::pass(OP, Some(receipt.receipt_blake3_hex));
    report.receipt_claims = Some(claims);
    report
}

/// Parses a production [`SignedAuditReceipt`], verifies its Ed25519 detached-JWS signature
/// (`typ = "webmcp-audit-receipt+jws"`), `signer_kid`, dual SHA-256 / BLAKE3 claim binding, and
/// explicitly enforces `receipt.admitted == true` fail-closed (`RT2-03`).
#[must_use]
pub fn verify_signed_audit_receipt_json(
    receipt_json: &str,
    expected_pub_key_hex: &str,
) -> EdgeVerificationReport {
    verify_signed_audit_receipt_against_payload_json(receipt_json, expected_pub_key_hex, None)
}

/// Parses a Layer 2 AP2 [`CartMandate`], requires mandatory non-zero `now_unix` (`RT2-03`),
/// enforces `merchant_vk != buyer_vk`, external HTTPS origin (`validate_external_https_url`),
/// PCI-DSS PAN/SAD cleanliness, checked minor-unit arithmetic, expiry, and dual Merchant
/// (`ap2-cart-merchant+jws`) + Buyer (`ap2-cart-buyer+jws`) Ed25519 detached-JWS signatures.
///
/// Returns the canonical unsigned-claim `checkout_hash_sha256` alongside the JCS BLAKE3 digest.
#[must_use]
pub fn verify_cart_mandate_dual_signatures_at_json(
    cart_json: &str,
    merchant_pub_key_hex: &str,
    buyer_pub_key_hex: &str,
    now_unix: u64,
) -> EdgeVerificationReport {
    const OP: &str = "verify_cart_mandate_dual_signatures_json";

    if let Err(msg) = require_non_zero_now_unix(now_unix) {
        return EdgeVerificationReport::fail(OP, msg);
    }

    let merchant_vk = match parse_strict_lower_hex_32(merchant_pub_key_hex, "merchant_pub_key_hex")
    {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };
    let buyer_vk = match parse_strict_lower_hex_32(buyer_pub_key_hex, "buyer_pub_key_hex") {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };
    if constant_time_eq_32(&merchant_vk, &buyer_vk) {
        return EdgeVerificationReport::fail(
            OP,
            "merchant_pub_key_hex and buyer_pub_key_hex must be distinct Ed25519 keys (RT2-03)",
        );
    }

    let (cart_val, cart): (Value, CartMandate) = match parse_strict_typed_with_value(cart_json) {
        Ok(pair) => pair,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    if let Err(e) = validate_external_https_url(&cart.merchant_origin) {
        return EdgeVerificationReport::fail(
            OP,
            format!("CartMandate merchant_origin rejected by external HTTPS guard (RT2-03): {e}"),
        );
    }
    if let Err(e) = scan_pci_pan_and_sad_json_value("cart_mandate", &cart_val) {
        return EdgeVerificationReport::fail(
            OP,
            format!("CartMandate failed PCI-DSS PAN/SAD scan (RT2-03): {e}"),
        );
    }

    let checkout_hash_sha256 =
        match cart.verify_dual_signatures_and_hash(&merchant_vk, &buyer_vk, now_unix) {
            Ok(h) => h,
            Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
        };

    let digest = match jcs_blake3_hex(&cart) {
        Ok(d) => Some(d),
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    EdgeVerificationReport::pass_with_claims_hash(OP, digest, checkout_hash_sha256)
}

/// Verifies a full Layer 1–3 AP2 Mandate Triplet (`IntentMandate -> CartMandate -> PaymentMandate`)
/// at the WASM edge with complete origin kernel parity (`RT2-03`, `RT2-36`):
/// - Mandatory non-zero `now_unix`,
/// - Distinct Buyer & Merchant Ed25519 keys (`merchant_vk != buyer_vk`),
/// - External HTTPS origin enforcement (`validate_external_https_url`) & canonical origin parity,
/// - Principal-to-key & cross-layer `kid` binding (`intent.signer_kid == cart.buyer_kid == payment.signer_kid`),
/// - Full PCI-DSS PAN/SAD scan across all three mandates,
/// - Optional `SD-JWT-VC` selective disclosure verification for blinded `IntentMandate`s, and
/// - Mandatory [`decide_ap2_settlement`] or [`decide_ap2_settlement_three_tier`] kernel witness minting.
#[must_use]
pub fn verify_ap2_mandate_triplet_edge_json(
    req: &Ap2TripletEdgeVerificationRequest,
) -> EdgeVerificationReport {
    const OP: &str = "verify_ap2_mandate_triplet_edge_json";

    if let Err(msg) = require_non_zero_now_unix(req.now_unix) {
        return EdgeVerificationReport::fail(OP, msg);
    }

    let buyer_vk = match parse_strict_lower_hex_32(&req.buyer_pub_key_hex, "buyer_pub_key_hex") {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };
    let merchant_vk =
        match parse_strict_lower_hex_32(&req.merchant_pub_key_hex, "merchant_pub_key_hex") {
            Ok(vk) => vk,
            Err(msg) => return EdgeVerificationReport::fail(OP, msg),
        };
    if constant_time_eq_32(&buyer_vk, &merchant_vk) {
        return EdgeVerificationReport::fail(
            OP,
            "buyer_pub_key_hex and merchant_pub_key_hex must be distinct Ed25519 keys (RT2-03)",
        );
    }

    let expected_company = match CompanyId::parse(&req.expected_buyer_company_id) {
        Ok(c) => c,
        Err(e) => {
            return EdgeVerificationReport::fail(OP, format!("expected_buyer_company_id: {e}"));
        }
    };
    let expected_agent = match PrincipalId::parse(&req.expected_buyer_agent_id) {
        Ok(p) => p,
        Err(e) => return EdgeVerificationReport::fail(OP, format!("expected_buyer_agent_id: {e}")),
    };
    let expected_merchant = match PrincipalId::parse(&req.expected_merchant_id) {
        Ok(p) => p,
        Err(e) => return EdgeVerificationReport::fail(OP, format!("expected_merchant_id: {e}")),
    };
    if let Err(e) = validate_external_https_url(&req.expected_merchant_origin) {
        return EdgeVerificationReport::fail(
            OP,
            format!("expected_merchant_origin rejected by external HTTPS guard (RT2-03): {e}"),
        );
    }
    let expected_origin =
        match CanonicalOrigin::parse_strict(&req.expected_merchant_origin, false, None) {
            Ok(o) => o,
            Err(e) => {
                return EdgeVerificationReport::fail(OP, format!("expected_merchant_origin: {e}"));
            }
        };

    let (intent_val, intent): (Value, IntentMandate) =
        match parse_strict_typed_with_value(&req.intent_json) {
            Ok(pair) => pair,
            Err(msg) => return EdgeVerificationReport::fail(OP, format!("intent: {msg}")),
        };
    let (cart_val, cart): (Value, CartMandate) = match parse_strict_typed_with_value(&req.cart_json)
    {
        Ok(pair) => pair,
        Err(msg) => return EdgeVerificationReport::fail(OP, format!("cart: {msg}")),
    };
    let (payment_val, payment): (Value, PaymentMandate) =
        match parse_strict_typed_with_value(&req.payment_json) {
            Ok(pair) => pair,
            Err(msg) => return EdgeVerificationReport::fail(OP, format!("payment: {msg}")),
        };

    // PCI-DSS PAN/SAD cleanliness across all three mandate layers.
    if let Err(e) = scan_pci_pan_and_sad_json_value("intent_mandate", &intent_val)
        .and_then(|()| scan_pci_pan_and_sad_json_value("cart_mandate", &cart_val))
        .and_then(|()| scan_pci_pan_and_sad_json_value("payment_mandate", &payment_val))
    {
        return EdgeVerificationReport::fail(
            OP,
            format!("AP2 triplet failed PCI-DSS PAN/SAD scan (RT2-03): {e}"),
        );
    }

    // External HTTPS origin + canonical origin parity on CartMandate.
    if let Err(e) = validate_external_https_url(&cart.merchant_origin) {
        return EdgeVerificationReport::fail(
            OP,
            format!("CartMandate merchant_origin rejected by external HTTPS guard (RT2-03): {e}"),
        );
    }
    let cart_origin = match CanonicalOrigin::parse_strict(&cart.merchant_origin, false, None) {
        Ok(o) => o,
        Err(e) => return EdgeVerificationReport::fail(OP, format!("cart.merchant_origin: {e}")),
    };
    if cart_origin != expected_origin {
        return EdgeVerificationReport::fail(
            OP,
            format!(
                "CartMandate merchant_origin '{}' does not match bound expected_merchant_origin '{}'",
                cart_origin.as_str(),
                expected_origin.as_str()
            ),
        );
    }

    // Principal & cross-layer signer key-id parity.
    let intent_company = match CompanyId::parse(&intent.buyer_company_id) {
        Ok(c) => c,
        Err(e) => return EdgeVerificationReport::fail(OP, format!("intent.buyer_company_id: {e}")),
    };
    let intent_agent = match PrincipalId::parse(&intent.buyer_agent_id) {
        Ok(p) => p,
        Err(e) => return EdgeVerificationReport::fail(OP, format!("intent.buyer_agent_id: {e}")),
    };
    let cart_merchant = match PrincipalId::parse(&cart.merchant_id) {
        Ok(p) => p,
        Err(e) => return EdgeVerificationReport::fail(OP, format!("cart.merchant_id: {e}")),
    };
    if intent_company != expected_company || intent_agent != expected_agent {
        return EdgeVerificationReport::fail(
            OP,
            "IntentMandate buyer_company_id/buyer_agent_id mismatch against bound buyer principal (RT2-03)",
        );
    }
    if cart_merchant != expected_merchant {
        return EdgeVerificationReport::fail(
            OP,
            "CartMandate merchant_id mismatch against bound merchant principal (RT2-03)",
        );
    }
    let merchant_allowed = intent
        .allowed_merchants
        .iter()
        .any(|m| PrincipalId::parse(m).is_ok_and(|parsed| parsed == cart_merchant));
    if !merchant_allowed {
        return EdgeVerificationReport::fail(
            OP,
            "CartMandate merchant_id is not present in IntentMandate.allowed_merchants",
        );
    }
    if intent.signer_kid != cart.buyer_kid || cart.buyer_kid != payment.signer_kid {
        return EdgeVerificationReport::fail(
            OP,
            "AP2 triplet cross-layer buyer signer_kid mismatch (intent/cart/payment) (RT2-03)",
        );
    }
    if intent.currency != cart.currency || cart.currency != payment.currency {
        return EdgeVerificationReport::fail(
            OP,
            "AP2 triplet currency mismatch across intent/cart/payment",
        );
    }

    // Cryptographic Layer 1 -> Layer 2 -> Layer 3 verification.
    let intent_hash = match intent.verify_and_hash(&buyer_vk, req.now_unix) {
        Ok(h) => h,
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };
    if cart.intent_hash_sha256 != intent_hash {
        return EdgeVerificationReport::fail(
            OP,
            "CartMandate intent_hash_sha256 does not match verified IntentMandate hash",
        );
    }

    let checkout_hash_sha256 =
        match cart.verify_dual_signatures_and_hash(&merchant_vk, &buyer_vk, req.now_unix) {
            Ok(h) => h,
            Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
        };

    if let Err(e) = payment.verify_against_cart(&cart, &buyer_vk, req.now_unix) {
        return EdgeVerificationReport::fail(OP, e.to_string());
    }

    if (intent.human_present || payment.human_present) && !req.has_verified_hitl_ticket {
        return EdgeVerificationReport::fail(
            OP,
            "human-present (HP) AP2 checkout requires has_verified_hitl_ticket == true",
        );
    }

    // Resolve Layer-1 ceiling (standard or SD-JWT-VC selective disclosure).
    let effective_intent_max_minor = match intent.sd_max_amount_commitment_sha256() {
        Ok(Some(commitment_hex)) => {
            let Some(disclosure_raw) = req.sd_max_amount_disclosure_json.as_deref() else {
                return EdgeVerificationReport::fail(
                    OP,
                    "SD-JWT-VC blinded IntentMandate requires sd_max_amount_disclosure_json",
                );
            };
            let disclosure: SdJwtDisclosure = match parse_strict_typed(disclosure_raw) {
                Ok(d) => d,
                Err(msg) => {
                    return EdgeVerificationReport::fail(
                        OP,
                        format!("sd_max_amount_disclosure_json: {msg}"),
                    );
                }
            };
            match disclosure.verify_against_commitment(&commitment_hex) {
                Ok(ceiling) => ceiling,
                Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
            }
        }
        Ok(None) => intent.max_amount_minor,
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    let checkout_hash_bytes = match CanonicalHex64::parse(&checkout_hash_sha256) {
        Ok(h) => h.to_bytes(),
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    // Wire verified_kernel AP2 settlement decision (`RT2-03`, `RT2-36`).
    let kernel_witness = if let Some(three_tier) = req.three_tier_hnp {
        let budget_input = ThreeTierHnpBudgetInput {
            tx_amount_minor: cart.total_amount_minor,
            tx_amount_micro_usd: three_tier.tx_amount_micro_usd,
            tier1_rolling_spent_minor: req.rolling_hnp_spent_minor,
            tier1_max_per_tx_minor: req.max_per_tx_minor,
            tier1_max_rolling_window_minor: req.max_rolling_window_minor,
            tier2_agent_rolling_micro_usd: three_tier.tier2_agent_rolling_micro_usd,
            tier2_agent_max_per_tx_micro_usd: three_tier.tier2_agent_max_per_tx_micro_usd,
            tier2_agent_max_rolling_micro_usd: three_tier.tier2_agent_max_rolling_micro_usd,
            tier3_company_rolling_micro_usd: three_tier.tier3_company_rolling_micro_usd,
            tier3_company_max_per_tx_micro_usd: three_tier.tier3_company_max_per_tx_micro_usd,
            tier3_company_max_rolling_micro_usd: three_tier.tier3_company_max_rolling_micro_usd,
        };
        match decide_ap2_settlement_three_tier(
            checkout_hash_bytes,
            true,
            effective_intent_max_minor,
            budget_input,
            req.has_unacknowledged_failure_taint,
            req.has_verified_hitl_ticket,
        ) {
            Ok((witness, _after)) => witness,
            Err(kernel_err) => {
                return EdgeVerificationReport::fail(
                    OP,
                    format!(
                        "verified_kernel::decide_ap2_settlement_three_tier rejected settlement: {kernel_err:?}"
                    ),
                );
            }
        }
    } else {
        match decide_ap2_settlement(
            checkout_hash_bytes,
            true,
            effective_intent_max_minor,
            cart.total_amount_minor,
            req.rolling_hnp_spent_minor,
            req.max_per_tx_minor,
            req.max_rolling_window_minor,
            req.has_unacknowledged_failure_taint,
            req.has_verified_hitl_ticket,
        ) {
            Ok(witness) => witness,
            Err(kernel_err) => {
                return EdgeVerificationReport::fail(
                    OP,
                    format!(
                        "verified_kernel::decide_ap2_settlement rejected settlement: {kernel_err:?}"
                    ),
                );
            }
        }
    };

    let digest = match jcs_blake3_hex(&(&intent, &cart, &payment)) {
        Ok(d) => Some(d),
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    let mut report =
        EdgeVerificationReport::pass_with_claims_hash(OP, digest, checkout_hash_sha256);
    report.kernel_rolling_hnp_after_minor = Some(kernel_witness.rolling_hnp_after_minor());
    report
}

/// JSON-in / JSON-out FFI & WASM boundary entrypoint dispatching [`EdgeVerificationRequest`]
/// variants and serializing the resulting [`EdgeVerificationReport`] as compact JSON.
#[must_use]
pub fn verify_edge_request_json(request_json: &str) -> String {
    let report = match parse_strict_typed::<EdgeVerificationRequest>(request_json) {
        Ok(EdgeVerificationRequest::JcsDigest {
            payload_json,
            expected_blake3_hex,
        }) => verify_jcs_canonical_digest(&payload_json, &expected_blake3_hex),
        Ok(EdgeVerificationRequest::AgentCard {
            agent_card_json,
            expected_pub_key_hex,
        }) => verify_signed_agent_card_json(&agent_card_json, &expected_pub_key_hex),
        Ok(EdgeVerificationRequest::NegotiationProposal {
            proposal_json,
            expected_pub_key_hex,
            now_unix,
        }) => verify_negotiation_proposal_jws(&proposal_json, &expected_pub_key_hex, now_unix),
        Ok(EdgeVerificationRequest::SignedAuditReceipt {
            receipt_json,
            expected_pub_key_hex,
            expected_payload_json,
        }) => verify_signed_audit_receipt_against_payload_json(
            &receipt_json,
            &expected_pub_key_hex,
            expected_payload_json.as_deref(),
        ),
        Ok(EdgeVerificationRequest::CartMandate {
            cart_json,
            merchant_pub_key_hex,
            buyer_pub_key_hex,
            now_unix,
        }) => verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant_pub_key_hex,
            &buyer_pub_key_hex,
            now_unix,
        ),
        Ok(EdgeVerificationRequest::Ap2Triplet(triplet_req)) => {
            verify_ap2_mandate_triplet_edge_json(&triplet_req)
        }
        Err(msg) => EdgeVerificationReport::fail("verify_edge_request_json", msg),
    };

    serde_json::to_string(&report).unwrap_or_else(|_| {
        r#"{"verified":false,"operation":"verify_edge_request_json","errorMessage":"failed to serialize EdgeVerificationReport"}"#
            .to_string()
    })
}

// ============================================================================
// Safe `cdylib` C-ABI Boundary (`RT2-44`, `#![forbid(unsafe_code)]`, Zero Panics)
// ============================================================================

thread_local! {
    static FFI_REQ_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static FFI_RESP_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Returns the ABI version (`2`) of the safe `cdylib` edge verifier bridge (`RT2-44`).
pub extern "C" fn webmcp_edge_abi_version() -> u32 {
    EDGE_FFI_ABI_VERSION
}

/// Clears both the inbound request buffer and outbound response buffer for the current thread/WASM instance.
pub extern "C" fn webmcp_edge_req_reset() {
    FFI_REQ_BUF.with(|buf| buf.borrow_mut().clear());
    FFI_RESP_BUF.with(|buf| buf.borrow_mut().clear());
}

/// Appends one UTF-8 JSON request byte into the bounded FFI request buffer (`<= MAX_EDGE_FFI_BYTES`).
///
/// Returns `1` on success and `0` if appending would exceed [`MAX_EDGE_FFI_BYTES`].
pub extern "C" fn webmcp_edge_req_push_byte(byte: u8) -> u32 {
    FFI_REQ_BUF.with(|buf| {
        let mut guard = buf.borrow_mut();
        if guard.len() >= MAX_EDGE_FFI_BYTES {
            return 0;
        }
        guard.push(byte);
        1
    })
}

/// Executes [`verify_edge_request_json`] over the buffered request bytes, writes the compact JSON
/// response into the outbound response buffer, and returns the response length in bytes.
///
/// Never panics; invalid UTF-8 fails closed with a structured JSON [`EdgeVerificationReport`].
pub extern "C" fn webmcp_edge_verify_buffered() -> u32 {
    let response_json = FFI_REQ_BUF.with(|buf| {
        let guard = buf.borrow();
        match core::str::from_utf8(&guard) {
            Ok(req_str) => verify_edge_request_json(req_str),
            Err(e) => {
                let report = EdgeVerificationReport::fail(
                    "webmcp_edge_verify_buffered",
                    format!("request buffer is not valid UTF-8: {e}"),
                );
                serde_json::to_string(&report).unwrap_or_else(|_| {
                    r#"{"verified":false,"operation":"webmcp_edge_verify_buffered","errorMessage":"invalid UTF-8"}"#
                        .to_string()
                })
            }
        }
    });

    let bytes = response_json.into_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    FFI_RESP_BUF.with(|buf| {
        *buf.borrow_mut() = bytes;
    });
    len
}

/// Returns the byte length of the last response written by [`webmcp_edge_verify_buffered`].
pub extern "C" fn webmcp_edge_resp_len() -> u32 {
    FFI_RESP_BUF.with(|buf| u32::try_from(buf.borrow().len()).unwrap_or(u32::MAX))
}

/// Reads a single byte at `index` from the outbound response buffer (`0..=255`), or `-1` if out of bounds.
pub extern "C" fn webmcp_edge_resp_read_byte(index: u32) -> i32 {
    FFI_RESP_BUF.with(|buf| {
        let guard = buf.borrow();
        let Ok(idx) = usize::try_from(index) else {
            return -1;
        };
        guard.get(idx).map_or(-1, |&b| i32::from(b))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::json;
    use webmcp_gate::a2a::{
        A2A_PROTOCOL_VERSION_V1, AgentCapabilities, AgentInterface, ProtocolBinding,
    };
    use webmcp_gate::attestation::Ed25519Identity;
    use webmcp_gate::negotiation::{
        NegotiationAction, NegotiationParameterVector, NegotiationRole,
    };
    use webmcp_gate::sales::{
        SalesLineItem, SalesPaymentRail, VCT_CART_MANDATE_V1, VCT_INTENT_MANDATE_V1,
        VCT_PAYMENT_MANDATE_V1,
    };

    use super::*;

    const TEST_NOW_UNIX: u64 = 1_899_990_000;
    const TEST_EXPIRES_UNIX: u64 = 1_900_000_000;

    fn test_identity(kid: &str, seed_byte: u8) -> Ed25519Identity {
        Ed25519Identity::from_secret_bytes(kid, [seed_byte; 32])
    }

    fn build_signed_card(signer: &Ed25519Identity) -> Result<AgentCard, String> {
        let mut card = AgentCard {
            name: "Edge Commerce Seller".to_string(),
            description: "WASM-verified A2A v1.0 Seller Agent".to_string(),
            version: "1.0.0".to_string(),
            documentation_url: Some("https://seller.example.com/docs".to_string()),
            provider: None,
            supported_interfaces: vec![AgentInterface {
                url: "https://seller.example.com/a2a/v1/rpc".to_string(),
                protocol_binding: ProtocolBinding::JsonRpc,
                protocol_version: A2A_PROTOCOL_VERSION_V1.to_string(),
            }],
            url: None,
            capabilities: AgentCapabilities::default(),
            security_schemes: BTreeMap::new(),
            security_requirements: Vec::new(),
            default_input_modes: vec!["application/json".to_string()],
            default_output_modes: vec!["application/json".to_string()],
            skills: Vec::new(),
            signatures: Vec::new(),
        };
        card.sign_with(signer).map_err(|e| e.to_string())?;
        Ok(card)
    }

    fn build_signed_proposal(signer: &Ed25519Identity) -> Result<NegotiationProposal, String> {
        let params = NegotiationParameterVector::compute_checked(
            "SKU-EDGE-100",
            "Edge Compute Node",
            "hardware",
            10,
            10_000,
            500,
            30,
            5,
            24,
            "USD",
            7_600,
        )
        .map_err(|e| e.to_string())?;
        let mut proposal = NegotiationProposal {
            negotiation_id: "neg-edge-001".to_string(),
            proposal_id: "prop-edge-001".to_string(),
            parent_proposal_hash: None,
            round: 1,
            proposer_agent_id: "buyer-agent-edge".to_string(),
            proposer_role: NegotiationRole::Buyer,
            action: NegotiationAction::Offer,
            parameters: params,
            sanitized_rationale: "Standard Q4 enterprise order".to_string(),
            expires_at_unix: TEST_EXPIRES_UNIX,
            governance_policy_hash: "a".repeat(64),
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        proposal.sign_with(signer).map_err(|e| e.to_string())?;
        Ok(proposal)
    }

    fn build_signed_cart(
        merchant: &Ed25519Identity,
        buyer: &Ed25519Identity,
    ) -> Result<CartMandate, String> {
        let mut cart = CartMandate {
            vct: VCT_CART_MANDATE_V1.to_string(),
            cart_id: "cart-edge-001".to_string(),
            quote_id: "quote-edge-001".to_string(),
            intent_hash_sha256: "b".repeat(64),
            merchant_id: "merchant-edge-01".to_string(),
            merchant_origin: "https://merchant.example.com".to_string(),
            state_version: 1,
            line_items: vec![SalesLineItem {
                sku: "SKU-EDGE-100".to_string(),
                name: "Edge Compute Node".to_string(),
                category: "hardware".to_string(),
                quantity: 2,
                unit_price_minor: 50_000,
                subtotal_minor: 100_000,
            }],
            discount_minor: 5_000,
            tax_minor: 7_600,
            total_amount_minor: 102_600,
            currency: "USD".to_string(),
            expires_at_unix: TEST_EXPIRES_UNIX,
            accepted_proposal_hash_sha256: None,
            negotiated_terms: None,
            merchant_kid: String::new(),
            merchant_authorization_jws: String::new(),
            buyer_kid: String::new(),
            buyer_confirmation_jws: String::new(),
        };
        cart.sign_dual(merchant, buyer).map_err(|e| e.to_string())?;
        Ok(cart)
    }

    fn build_signed_ap2_triplet(
        merchant: &Ed25519Identity,
        buyer: &Ed25519Identity,
        human_present: bool,
    ) -> Result<(IntentMandate, CartMandate, PaymentMandate), String> {
        let mut allowed_merchants = BTreeSet::new();
        allowed_merchants.insert("merchant-edge-01".to_string());
        let mut allowed_categories = BTreeSet::new();
        allowed_categories.insert("hardware".to_string());

        let mut intent = IntentMandate {
            vct: VCT_INTENT_MANDATE_V1.to_string(),
            mandate_id: "intent-edge-001".to_string(),
            buyer_agent_id: "buyer-agent-edge".to_string(),
            buyer_company_id: "acme-corp".to_string(),
            allowed_merchants,
            max_amount_minor: 200_000,
            currency: "USD".to_string(),
            allowed_categories,
            human_present,
            issued_at_unix: TEST_NOW_UNIX - 60,
            expires_at_unix: TEST_EXPIRES_UNIX,
            nonce: "nonce-edge-001".to_string(),
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let intent_hash = intent.sign_with(buyer).map_err(|e| e.to_string())?;

        let mut cart = CartMandate {
            vct: VCT_CART_MANDATE_V1.to_string(),
            cart_id: "cart-edge-001".to_string(),
            quote_id: "quote-edge-001".to_string(),
            intent_hash_sha256: intent_hash.clone(),
            merchant_id: "merchant-edge-01".to_string(),
            merchant_origin: "https://merchant.example.com".to_string(),
            state_version: 1,
            line_items: vec![SalesLineItem {
                sku: "SKU-EDGE-100".to_string(),
                name: "Edge Compute Node".to_string(),
                category: "hardware".to_string(),
                quantity: 2,
                unit_price_minor: 50_000,
                subtotal_minor: 100_000,
            }],
            discount_minor: 5_000,
            tax_minor: 7_600,
            total_amount_minor: 102_600,
            currency: "USD".to_string(),
            expires_at_unix: TEST_EXPIRES_UNIX,
            accepted_proposal_hash_sha256: None,
            negotiated_terms: None,
            merchant_kid: String::new(),
            merchant_authorization_jws: String::new(),
            buyer_kid: String::new(),
            buyer_confirmation_jws: String::new(),
        };
        let checkout_hash = cart.sign_dual(merchant, buyer).map_err(|e| e.to_string())?;
        let tx_id = cart.transaction_id().map_err(|e| e.to_string())?;

        let mut payment = PaymentMandate {
            vct: VCT_PAYMENT_MANDATE_V1.to_string(),
            mandate_id: "pay-edge-001".to_string(),
            transaction_id: tx_id,
            checkout_hash_sha256: checkout_hash,
            intent_hash_sha256: intent_hash,
            payee_merchant_id: "merchant-edge-01".to_string(),
            payment_amount_minor: 102_600,
            currency: "USD".to_string(),
            payment_rail: SalesPaymentRail::CardNetworkAp2,
            payment_instrument_ref: "tok_visa_corp_9911".to_string(),
            human_present,
            hitl_ticket_hash: None,
            idempotency_key: "idem-edge-001".to_string(),
            issued_at_unix: TEST_NOW_UNIX - 30,
            expires_at_unix: TEST_EXPIRES_UNIX,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let _ = payment.sign_with(buyer).map_err(|e| e.to_string())?;
        Ok((intent, cart, payment))
    }

    #[test]
    fn jcs_digest_passes_across_key_order_and_rejects_tamper_and_uppercase_hex()
    -> Result<(), String> {
        let canonical_source = r#"{"b":2,"a":1.0}"#;
        let expected_digest =
            jcs_blake3_hex(&json!({ "a": 1, "b": 2 })).map_err(|e| e.to_string())?;

        let ok_report = verify_jcs_canonical_digest(canonical_source, &expected_digest);
        assert!(ok_report.verified);
        assert_eq!(
            ok_report.digest_blake3.as_deref(),
            Some(expected_digest.as_str())
        );
        assert!(ok_report.error_message.is_none());

        // Uppercase hex must fail closed.
        let upper_report =
            verify_jcs_canonical_digest(canonical_source, &expected_digest.to_ascii_uppercase());
        assert!(!upper_report.verified);
        assert!(upper_report.error_message.is_some());

        // Duplicate keys must fail closed via strict I-JSON.
        let dup_report = verify_jcs_canonical_digest(r#"{"a":1,"a":2}"#, &expected_digest);
        assert!(!dup_report.verified);
        assert!(dup_report.error_message.is_some());

        // Mismatched payload must fail closed while returning computed digest.
        let mismatch_report = verify_jcs_canonical_digest(r#"{"a":999,"b":2}"#, &expected_digest);
        assert!(!mismatch_report.verified);
        assert!(mismatch_report.digest_blake3.is_some());
        assert!(mismatch_report.error_message.is_some());
        Ok(())
    }

    #[test]
    fn signed_agent_card_verifies_and_rejects_tampered_card() -> Result<(), String> {
        let signer = test_identity("vk:ed25519:card-unit", 0x11);
        let card = build_signed_card(&signer)?;
        let card_json = serde_json::to_string(&card).map_err(|e| e.to_string())?;

        let ok = verify_signed_agent_card_json(&card_json, &signer.verifying_key_hex());
        assert!(ok.verified);
        assert!(ok.digest_blake3.is_some());

        let mut tampered = card;
        tampered.description = "Hijacked description".to_string();
        let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
        let bad = verify_signed_agent_card_json(&tampered_json, &signer.verifying_key_hex());
        assert!(!bad.verified);
        assert!(bad.error_message.is_some());
        Ok(())
    }

    #[test]
    fn negotiation_proposal_enforces_nonzero_now_unix_and_expiry_rt2_03() -> Result<(), String> {
        let signer = test_identity("vk:ed25519:prop-unit", 0x22);
        let proposal = build_signed_proposal(&signer)?;
        let proposal_json = serde_json::to_string(&proposal).map_err(|e| e.to_string())?;
        let expected_hash = proposal
            .compute_proposal_hash_sha256()
            .map_err(|e| e.to_string())?;

        let ok = verify_negotiation_proposal_jws(
            &proposal_json,
            &signer.verifying_key_hex(),
            TEST_NOW_UNIX,
        );
        assert!(ok.verified);
        assert_eq!(
            ok.canonical_claims_sha256.as_deref(),
            Some(expected_hash.as_str())
        );

        // RT2-03: now_unix == 0 must fail closed.
        let zero_clock =
            verify_negotiation_proposal_jws(&proposal_json, &signer.verifying_key_hex(), 0);
        assert!(!zero_clock.verified);

        // RT2-03: boundary expiry now_unix == expires_at_unix must fail closed.
        let expired = verify_negotiation_proposal_jws(
            &proposal_json,
            &signer.verifying_key_hex(),
            TEST_EXPIRES_UNIX,
        );
        assert!(!expired.verified);

        // Tampered math must fail closed.
        let mut tampered = proposal;
        tampered.parameters.total_minor = tampered.parameters.total_minor.saturating_add(1);
        let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
        let bad = verify_negotiation_proposal_jws(
            &tampered_json,
            &signer.verifying_key_hex(),
            TEST_NOW_UNIX,
        );
        assert!(!bad.verified);
        Ok(())
    }

    #[test]
    fn signed_audit_receipt_rejects_denial_receipts_and_binds_payload_rt2_03() -> Result<(), String>
    {
        let signer = test_identity("vk:ed25519:receipt-unit", 0x33);
        let wrong_signer = test_identity("vk:ed25519:receipt-wrong", 0x34);
        let payload = json!({"quoteId": "q-1"});
        let payload_json = serde_json::to_string(&payload).map_err(|e| e.to_string())?;

        let admitted_receipt = SignedAuditReceipt::seal_json_and_sign_sequenced(
            1,
            1_750_000_000,
            "webmcp_edge_verify",
            "caller-edge-1",
            "https://seller.example.com",
            Some("get_quote"),
            true,
            true,
            &payload,
            None,
            &signer,
        )
        .map_err(|e| e.to_string())?;
        let receipt_json = serde_json::to_string(&admitted_receipt).map_err(|e| e.to_string())?;

        let ok = verify_signed_audit_receipt_against_payload_json(
            &receipt_json,
            &signer.verifying_key_hex(),
            Some(&payload_json),
        );
        assert!(ok.verified);
        assert_eq!(
            ok.digest_blake3.as_deref(),
            Some(admitted_receipt.receipt_blake3_hex.as_str())
        );
        let claims = ok
            .receipt_claims
            .as_ref()
            .ok_or_else(|| "missing verified receipt_claims".to_string())?;
        assert!(claims.admitted);
        assert_eq!(claims.seq, 1);
        assert_eq!(claims.caller_id, "caller-edge-1");

        // Mismatched expected payload must fail closed.
        let bad_payload = verify_signed_audit_receipt_against_payload_json(
            &receipt_json,
            &signer.verifying_key_hex(),
            Some(r#"{"quoteId":"q-2"}"#),
        );
        assert!(!bad_payload.verified);

        // Wrong key must fail closed.
        let bad_key =
            verify_signed_audit_receipt_json(&receipt_json, &wrong_signer.verifying_key_hex());
        assert!(!bad_key.verified);

        // RT2-03: Gate-signed denial receipt (`admitted == false`) MUST fail closed!
        let denial_receipt = SignedAuditReceipt::seal_json_and_sign_sequenced(
            2,
            1_750_000_001,
            "webmcp_edge_verify",
            "caller-edge-1",
            "https://seller.example.com",
            Some("get_quote"),
            true,
            false,
            &payload,
            None,
            &signer,
        )
        .map_err(|e| e.to_string())?;
        let denial_json = serde_json::to_string(&denial_receipt).map_err(|e| e.to_string())?;
        let denial_report =
            verify_signed_audit_receipt_json(&denial_json, &signer.verifying_key_hex());
        assert!(!denial_report.verified);
        assert!(
            denial_report
                .error_message
                .as_deref()
                .is_some_and(|m| m.contains("admitted == false"))
        );
        Ok(())
    }

    #[test]
    fn cart_mandate_enforces_nonzero_clock_distinct_keys_and_external_https_rt2_03()
    -> Result<(), String> {
        let merchant = test_identity("vk:ed25519:merchant-unit", 0x44);
        let buyer = test_identity("vk:ed25519:buyer-unit", 0x55);
        let cart = build_signed_cart(&merchant, &buyer)?;
        let cart_json = serde_json::to_string(&cart).map_err(|e| e.to_string())?;
        let expected_checkout_hash = cart
            .compute_checkout_hash_sha256()
            .map_err(|e| e.to_string())?;

        let ok = verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            TEST_NOW_UNIX,
        );
        assert!(ok.verified);
        assert_eq!(
            ok.canonical_claims_sha256.as_deref(),
            Some(expected_checkout_hash.as_str())
        );

        // RT2-03: now_unix == 0 must fail closed.
        let zero_clock = verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            0,
        );
        assert!(!zero_clock.verified);

        // RT2-03: expired clock must fail closed.
        let expired = verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            TEST_EXPIRES_UNIX,
        );
        assert!(!expired.verified);

        // RT2-03: merchant_vk == buyer_vk must fail closed.
        let self_signed_cart = build_signed_cart(&merchant, &merchant)?;
        let self_signed_json =
            serde_json::to_string(&self_signed_cart).map_err(|e| e.to_string())?;
        let same_key = verify_cart_mandate_dual_signatures_at_json(
            &self_signed_json,
            &merchant.verifying_key_hex(),
            &merchant.verifying_key_hex(),
            TEST_NOW_UNIX,
        );
        assert!(!same_key.verified);

        // RT2-03: link-local cloud metadata merchant_origin must fail closed at the edge.
        let mut metadata_cart = cart;
        metadata_cart.merchant_origin = "https://169.254.169.254".to_string();
        metadata_cart
            .sign_dual(&merchant, &buyer)
            .map_err(|e| e.to_string())?;
        let metadata_json = serde_json::to_string(&metadata_cart).map_err(|e| e.to_string())?;
        let metadata_report = verify_cart_mandate_dual_signatures_at_json(
            &metadata_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            TEST_NOW_UNIX,
        );
        assert!(!metadata_report.verified);
        Ok(())
    }

    #[test]
    fn ap2_triplet_edge_verifier_enforces_kernel_parity_and_three_tier_hnp_rt2_03()
    -> Result<(), String> {
        let merchant = test_identity("vk:ed25519:merchant-ap2", 0x46);
        let buyer = test_identity("vk:ed25519:buyer-ap2", 0x56);
        let (intent, cart, payment) = build_signed_ap2_triplet(&merchant, &buyer, false)?;

        let base_req = Ap2TripletEdgeVerificationRequest {
            intent_json: serde_json::to_string(&intent).map_err(|e| e.to_string())?,
            cart_json: serde_json::to_string(&cart).map_err(|e| e.to_string())?,
            payment_json: serde_json::to_string(&payment).map_err(|e| e.to_string())?,
            buyer_pub_key_hex: buyer.verifying_key_hex(),
            merchant_pub_key_hex: merchant.verifying_key_hex(),
            expected_buyer_company_id: "acme-corp".to_string(),
            expected_buyer_agent_id: "buyer-agent-edge".to_string(),
            expected_merchant_id: "merchant-edge-01".to_string(),
            expected_merchant_origin: "https://merchant.example.com".to_string(),
            now_unix: TEST_NOW_UNIX,
            rolling_hnp_spent_minor: 50_000,
            max_per_tx_minor: 150_000,
            max_rolling_window_minor: 200_000,
            has_unacknowledged_failure_taint: false,
            has_verified_hitl_ticket: false,
            three_tier_hnp: None,
            sd_max_amount_disclosure_json: None,
        };

        // 1. Standard 1-tier kernel decision passes and returns rolling_hnp_after_minor.
        let ok = verify_ap2_mandate_triplet_edge_json(&base_req);
        assert!(ok.verified, "expected pass, got {:?}", ok.error_message);
        assert_eq!(ok.kernel_rolling_hnp_after_minor, Some(152_600));
        assert!(ok.canonical_claims_sha256.is_some());

        // 2. Exceeding rolling HNP budget without HITL fails closed via verified_kernel.
        let mut over_budget = base_req.clone();
        over_budget.rolling_hnp_spent_minor = 100_000;
        let over_report = verify_ap2_mandate_triplet_edge_json(&over_budget);
        assert!(!over_report.verified);

        // 3. 3-tier anti-structuring kernel parity: company-wide micro-USD cap blocks structuring.
        let mut three_tier_req = base_req.clone();
        three_tier_req.three_tier_hnp = Some(ThreeTierEdgeHnpParams {
            tx_amount_micro_usd: 1_026_000_000,
            tier2_agent_rolling_micro_usd: 0,
            tier2_agent_max_per_tx_micro_usd: 2_000_000_000,
            tier2_agent_max_rolling_micro_usd: 5_000_000_000,
            tier3_company_rolling_micro_usd: 4_500_000_000,
            tier3_company_max_per_tx_micro_usd: 2_000_000_000,
            tier3_company_max_rolling_micro_usd: 5_000_000_000,
        });
        let blocked_structuring = verify_ap2_mandate_triplet_edge_json(&three_tier_req);
        assert!(!blocked_structuring.verified);

        // Within company cap passes 3-tier kernel.
        if let Some(ref mut tt) = three_tier_req.three_tier_hnp {
            tt.tier3_company_rolling_micro_usd = 1_000_000_000;
        }
        let ok_three_tier = verify_ap2_mandate_triplet_edge_json(&three_tier_req);
        assert!(
            ok_three_tier.verified,
            "expected 3-tier pass, got {:?}",
            ok_three_tier.error_message
        );

        // 4. Unacknowledged mid-chain failure taint without HITL fails closed.
        let mut tainted = base_req;
        tainted.has_unacknowledged_failure_taint = true;
        assert!(!verify_ap2_mandate_triplet_edge_json(&tainted).verified);
        Ok(())
    }

    #[test]
    fn cdylib_ffi_buffered_bridge_verifies_and_fails_closed_without_panics_rt2_44()
    -> Result<(), String> {
        assert_eq!(webmcp_edge_abi_version(), EDGE_FFI_ABI_VERSION);

        let expected_digest =
            jcs_blake3_hex(&json!({"hello": "edge"})).map_err(|e| e.to_string())?;
        let req = serde_json::to_string(&EdgeVerificationRequest::JcsDigest {
            payload_json: r#"{"hello":"edge"}"#.to_string(),
            expected_blake3_hex: expected_digest,
        })
        .map_err(|e| e.to_string())?;

        webmcp_edge_req_reset();
        for &b in req.as_bytes() {
            assert_eq!(webmcp_edge_req_push_byte(b), 1);
        }
        let resp_len = webmcp_edge_verify_buffered();
        assert_eq!(resp_len, webmcp_edge_resp_len());
        assert!(resp_len > 0);

        let mut resp_bytes = Vec::with_capacity(resp_len as usize);
        for i in 0..resp_len {
            let v = webmcp_edge_resp_read_byte(i);
            assert!((0..=255).contains(&v));
            resp_bytes.push(v as u8);
        }
        assert_eq!(webmcp_edge_resp_read_byte(resp_len), -1);

        let report: EdgeVerificationReport =
            serde_json::from_slice(&resp_bytes).map_err(|e| e.to_string())?;
        assert!(report.verified);
        assert_eq!(report.operation, "verify_jcs_canonical_digest");

        // Invalid UTF-8 in FFI buffer fails closed cleanly without panicking.
        webmcp_edge_req_reset();
        assert_eq!(webmcp_edge_req_push_byte(0xFF), 1);
        assert_eq!(webmcp_edge_req_push_byte(0xFE), 1);
        let bad_len = webmcp_edge_verify_buffered();
        let mut bad_bytes = Vec::with_capacity(bad_len as usize);
        for i in 0..bad_len {
            bad_bytes.push(webmcp_edge_resp_read_byte(i) as u8);
        }
        let bad_report: EdgeVerificationReport =
            serde_json::from_slice(&bad_bytes).map_err(|e| e.to_string())?;
        assert!(!bad_report.verified);
        Ok(())
    }

    #[test]
    fn edge_request_json_wrapper_rejects_omitted_now_unix_and_unknown_fields() -> Result<(), String>
    {
        // Missing now_unix on CartMandate must fail closed at deserialization (`RT2-03`).
        let missing_clock = r#"{"op":"cart_mandate","cart_json":"{}","merchant_pub_key_hex":"00","buyer_pub_key_hex":"00"}"#;
        let report: EdgeVerificationReport =
            serde_json::from_str(&verify_edge_request_json(missing_clock))
                .map_err(|e| e.to_string())?;
        assert!(!report.verified);
        assert!(report.error_message.is_some());

        // Unknown op fails closed cleanly as JSON.
        let bad_resp_str = verify_edge_request_json(r#"{"op":"unknown_op"}"#);
        let bad_report: EdgeVerificationReport =
            serde_json::from_str(&bad_resp_str).map_err(|e| e.to_string())?;
        assert!(!bad_report.verified);
        assert!(bad_report.error_message.is_some());
        Ok(())
    }
}
