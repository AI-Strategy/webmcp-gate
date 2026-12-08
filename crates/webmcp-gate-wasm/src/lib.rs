#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

//! WASM32-verified zero-I/O cryptographic edge verifier for `webmcp-gate`.
//!
//! # Architectural Rationale & Decision Record (`v0.5.0`)
//! - **Zero-I/O Edge Portability (`wasm32-wasip1` & `wasm32-unknown-unknown`):**
//!   Edge runtimes (Cloudflare Workers, Fastly Compute, Deno Deploy, browser WebWorkers, and
//!   WASI sandboxes) cannot rely on filesystem access, raw sockets, subprocesses, or ambient
//!   wall-clock syscalls (`SystemTime::now()` panics on `wasm32-unknown-unknown`). This crate
//!   contains strictly pure-Rust verification wrappers over `webmcp-gate` with zero `std::fs`,
//!   zero `std::net`, and zero `std::process` usage.
//! - **RFC 7493 Strict I-JSON Ingress:**
//!   Every JSON entrypoint parses raw strings through [`webmcp_gate::jcs::parse_strict_ijson`]
//!   (`MAX_JCS_DEPTH = 32`) prior to typed deserialization, rejecting duplicate object keys,
//!   NUL object member names, trailing garbage tokens, and excessive nesting depth fail-closed
//!   at the edge boundary.
//! - **Constant-Time Digest Comparison & Strict Lowercase Hex:**
//!   Public keys (`[u8; 32]`) and expected BLAKE3 digests are parsed strictly as 64-character
//!   lowercase hexadecimal strings (`0-9a-f`), and digest comparisons run in constant time over
//!   fixed-length byte slices.
//! - **JSON-in / JSON-out FFI & WASM Boundary Marshaling:**
//!   [`verify_edge_request_json`] provides a single string-in / string-out entrypoint so host
//!   runtimes and WASM bindings can invoke all five verifiers without per-operation ABI glue.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use webmcp_gate::a2a::{AgentCard, verify_agent_card_signature};
use webmcp_gate::attestation::{SignedAuditReceipt, blake3_prefixed};
use webmcp_gate::jcs::{MAX_JCS_DEPTH, canonicalize_jcs_value, jcs_blake3_hex, parse_strict_ijson};
use webmcp_gate::negotiation::NegotiationProposal;
use webmcp_gate::sales::CartMandate;

/// Structured JSON-serializable verification result emitted by all edge verifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EdgeVerificationReport {
    pub verified: bool,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl EdgeVerificationReport {
    fn pass(operation: &str, digest_blake3: Option<String>) -> Self {
        Self {
            verified: true,
            operation: operation.to_string(),
            digest_blake3,
            error_message: None,
        }
    }

    fn fail(operation: &str, error_message: impl Into<String>) -> Self {
        Self {
            verified: false,
            operation: operation.to_string(),
            digest_blake3: None,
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
            error_message: Some(error_message.into()),
        }
    }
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
    },
    SignedAuditReceipt {
        receipt_json: String,
        expected_pub_key_hex: String,
    },
    CartMandate {
        cart_json: String,
        merchant_pub_key_hex: String,
        buyer_pub_key_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        now_unix: Option<u64>,
    },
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

/// Parses a [`NegotiationProposal`], verifies checked minor-unit arithmetic and identifier
/// hygiene, and verifies its Ed25519 detached-JWS signature (`typ = "a2a-negotiation-proposal+jws"`)
/// against `expected_pub_key_hex`.
#[must_use]
pub fn verify_negotiation_proposal_jws(
    proposal_json: &str,
    expected_pub_key_hex: &str,
) -> EdgeVerificationReport {
    const OP: &str = "verify_negotiation_proposal_jws";

    let expected_vk = match parse_strict_lower_hex_32(expected_pub_key_hex, "expected_pub_key_hex")
    {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    let proposal: NegotiationProposal = match parse_strict_typed(proposal_json) {
        Ok(p) => p,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    if let Err(e) = proposal.verify_signature(&expected_vk) {
        return EdgeVerificationReport::fail(OP, e.to_string());
    }

    let digest = match jcs_blake3_hex(&proposal) {
        Ok(d) => Some(d),
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    EdgeVerificationReport::pass(OP, digest)
}

/// Parses a [`SignedAuditReceipt`] and verifies its Ed25519 detached-JWS signature
/// (`typ = "webmcp-audit-receipt+jws"`), `signer_kid`, and dual SHA-256 / BLAKE3 claim binding
/// against `expected_pub_key_hex`.
#[must_use]
pub fn verify_signed_audit_receipt_json(
    receipt_json: &str,
    expected_pub_key_hex: &str,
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

    if let Err(e) = receipt.verify(&expected_vk) {
        return EdgeVerificationReport::fail(OP, e.to_string());
    }

    EdgeVerificationReport::pass(OP, Some(receipt.receipt_blake3_hex))
}

/// Parses a Layer 2 AP2 [`CartMandate`], verifies checked minor-unit arithmetic, structural
/// fields, expiry against `now_unix`, and dual Merchant (`ap2-cart-merchant+jws`) + Buyer
/// (`ap2-cart-buyer+jws`) Ed25519 detached-JWS signatures.
#[must_use]
pub fn verify_cart_mandate_dual_signatures_at_json(
    cart_json: &str,
    merchant_pub_key_hex: &str,
    buyer_pub_key_hex: &str,
    now_unix: u64,
) -> EdgeVerificationReport {
    const OP: &str = "verify_cart_mandate_dual_signatures_json";

    let merchant_vk = match parse_strict_lower_hex_32(merchant_pub_key_hex, "merchant_pub_key_hex")
    {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };
    let buyer_vk = match parse_strict_lower_hex_32(buyer_pub_key_hex, "buyer_pub_key_hex") {
        Ok(vk) => vk,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    let cart: CartMandate = match parse_strict_typed(cart_json) {
        Ok(c) => c,
        Err(msg) => return EdgeVerificationReport::fail(OP, msg),
    };

    if let Err(e) = cart.verify_dual_signatures_and_hash(&merchant_vk, &buyer_vk, now_unix) {
        return EdgeVerificationReport::fail(OP, e.to_string());
    }

    let digest = match jcs_blake3_hex(&cart) {
        Ok(d) => Some(d),
        Err(e) => return EdgeVerificationReport::fail(OP, e.to_string()),
    };

    EdgeVerificationReport::pass(OP, digest)
}

/// Parses a Layer 2 AP2 [`CartMandate`], verifies checked minor-unit arithmetic, structural
/// fields, and dual Merchant + Buyer Ed25519 detached-JWS signatures without invoking host
/// wall-clock syscalls (`now_unix = 0`, rejecting `expires_at_unix == 0`).
///
/// For edge runtimes with a trusted clock (e.g., Cloudflare Workers), prefer
/// [`verify_cart_mandate_dual_signatures_at_json`].
#[must_use]
pub fn verify_cart_mandate_dual_signatures_json(
    cart_json: &str,
    merchant_pub_key_hex: &str,
    buyer_pub_key_hex: &str,
) -> EdgeVerificationReport {
    verify_cart_mandate_dual_signatures_at_json(
        cart_json,
        merchant_pub_key_hex,
        buyer_pub_key_hex,
        0,
    )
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
        }) => verify_negotiation_proposal_jws(&proposal_json, &expected_pub_key_hex),
        Ok(EdgeVerificationRequest::SignedAuditReceipt {
            receipt_json,
            expected_pub_key_hex,
        }) => verify_signed_audit_receipt_json(&receipt_json, &expected_pub_key_hex),
        Ok(EdgeVerificationRequest::CartMandate {
            cart_json,
            merchant_pub_key_hex,
            buyer_pub_key_hex,
            now_unix,
        }) => verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant_pub_key_hex,
            &buyer_pub_key_hex,
            now_unix.unwrap_or(0),
        ),
        Err(msg) => EdgeVerificationReport::fail("verify_edge_request_json", msg),
    };

    serde_json::to_string(&report).unwrap_or_else(|_| {
        r#"{"verified":false,"operation":"verify_edge_request_json","errorMessage":"failed to serialize EdgeVerificationReport"}"#
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;
    use webmcp_gate::a2a::{
        A2A_PROTOCOL_VERSION_V1, AgentCapabilities, AgentInterface, ProtocolBinding,
    };
    use webmcp_gate::attestation::Ed25519Identity;
    use webmcp_gate::negotiation::{
        NegotiationAction, NegotiationParameterVector, NegotiationRole,
    };
    use webmcp_gate::sales::{SalesLineItem, VCT_CART_MANDATE_V1};

    use super::*;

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
            expires_at_unix: 1_900_000_000,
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
            expires_at_unix: 1_900_000_000,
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
    fn negotiation_proposal_verifies_and_rejects_math_tamper() -> Result<(), String> {
        let signer = test_identity("vk:ed25519:prop-unit", 0x22);
        let proposal = build_signed_proposal(&signer)?;
        let proposal_json = serde_json::to_string(&proposal).map_err(|e| e.to_string())?;

        let ok = verify_negotiation_proposal_jws(&proposal_json, &signer.verifying_key_hex());
        assert!(ok.verified);
        assert!(ok.digest_blake3.is_some());

        let mut tampered = proposal;
        tampered.parameters.total_minor = tampered.parameters.total_minor.saturating_add(1);
        let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
        let bad = verify_negotiation_proposal_jws(&tampered_json, &signer.verifying_key_hex());
        assert!(!bad.verified);
        assert!(bad.error_message.is_some());
        Ok(())
    }

    #[test]
    fn signed_audit_receipt_verifies_and_rejects_wrong_key() -> Result<(), String> {
        let signer = test_identity("vk:ed25519:receipt-unit", 0x33);
        let wrong_signer = test_identity("vk:ed25519:receipt-wrong", 0x34);
        let receipt = SignedAuditReceipt::seal_json_and_sign_sequenced(
            1,
            1_750_000_000,
            "webmcp_edge_verify",
            "caller-edge-1",
            "https://seller.example.com",
            Some("get_quote"),
            true,
            true,
            &json!({"quoteId": "q-1"}),
            None,
            &signer,
        )
        .map_err(|e| e.to_string())?;
        let receipt_json = serde_json::to_string(&receipt).map_err(|e| e.to_string())?;

        let ok = verify_signed_audit_receipt_json(&receipt_json, &signer.verifying_key_hex());
        assert!(ok.verified);
        assert_eq!(
            ok.digest_blake3.as_deref(),
            Some(receipt.receipt_blake3_hex.as_str())
        );

        let bad =
            verify_signed_audit_receipt_json(&receipt_json, &wrong_signer.verifying_key_hex());
        assert!(!bad.verified);
        assert!(bad.error_message.is_some());
        Ok(())
    }

    #[test]
    fn cart_mandate_verifies_dual_signatures_and_rejects_expiry_or_tamper() -> Result<(), String> {
        let merchant = test_identity("vk:ed25519:merchant-unit", 0x44);
        let buyer = test_identity("vk:ed25519:buyer-unit", 0x55);
        let cart = build_signed_cart(&merchant, &buyer)?;
        let cart_json = serde_json::to_string(&cart).map_err(|e| e.to_string())?;

        let ok = verify_cart_mandate_dual_signatures_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
        );
        assert!(ok.verified);
        assert!(ok.digest_blake3.is_some());

        // Expired clock fails closed via `verify_cart_mandate_dual_signatures_at_json`.
        let expired = verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            1_900_000_001,
        );
        assert!(!expired.verified);

        // Swapping merchant/buyer keys must fail closed (typ + key mismatch).
        let swapped = verify_cart_mandate_dual_signatures_json(
            &cart_json,
            &buyer.verifying_key_hex(),
            &merchant.verifying_key_hex(),
        );
        assert!(!swapped.verified);
        Ok(())
    }

    #[test]
    fn edge_request_json_wrapper_dispatches_and_rejects_unknown_fields() -> Result<(), String> {
        let expected_digest =
            jcs_blake3_hex(&json!({"hello": "edge"})).map_err(|e| e.to_string())?;
        let req = serde_json::to_string(&EdgeVerificationRequest::JcsDigest {
            payload_json: r#"{"hello":"edge"}"#.to_string(),
            expected_blake3_hex: expected_digest,
        })
        .map_err(|e| e.to_string())?;

        let resp_str = verify_edge_request_json(&req);
        let report: EdgeVerificationReport =
            serde_json::from_str(&resp_str).map_err(|e| e.to_string())?;
        assert!(report.verified);
        assert_eq!(report.operation, "verify_jcs_canonical_digest");

        // Unknown op / malformed request fails closed cleanly as JSON.
        let bad_resp_str = verify_edge_request_json(r#"{"op":"unknown_op"}"#);
        let bad_report: EdgeVerificationReport =
            serde_json::from_str(&bad_resp_str).map_err(|e| e.to_string())?;
        assert!(!bad_report.verified);
        assert!(bad_report.error_message.is_some());
        Ok(())
    }
}
