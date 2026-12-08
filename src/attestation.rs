//! Cryptographic attestation, deterministic Ed25519 key derivation, RFC 7515 Appendix F
//! detached-payload JWS (`EdDSA`), and WORM hash-chained `SignedAuditReceipt`s.
//!
//! # Architectural Rationale & Decision Record
//! - **Zero OS-RNG / Zero Async Bloat:** Agent, merchant, and HITL surface identities are either
//!   instantiated from explicit 32-byte seeds (`from_secret_bytes`) or deterministically derived
//!   via `blake3::derive_key` (`derive_scoped`), eliminating ambient RNG dependencies while
//!   zeroizing secret key material on drop (`ed25519-dalek` `zeroize` feature).
//! - **Zero-Raw-Secret Invariant:** [`Ed25519Identity`] implements a custom [`std::fmt::Debug`]
//!   that prints only `kid` and `verifying_key_hex`, preventing accidental secret-key leakage in
//!   structured logs or test failure traces.
//! - **Malleability-Resistant Verification:** [`verify_detached_jws`] enforces `"alg": "EdDSA"`
//!   header pinning, canonicalizes payloads via RFC 8785 JCS (`crate::jcs`), and uses
//!   `VerifyingKey::verify_strict` to reject small-order / non-canonical `(R, S)` signatures.
//! - **Dual SHA-256 + BLAKE3 WORM Receipts:** [`SignedAuditReceipt`] binds both UCP/AP2
//!   interoperable `sha256:<64hex>` and internal WORM `blake3:<64hex>` payload digests with an
//!   optional `previous_receipt_hash` WORM ledger link and detached Ed25519 JWS signature.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::WebMcpGateError;
use crate::jcs::canonicalize_jcs;

/// Default JOSE `typ` header value for AP2 / WebMCP detached JWS tokens.
pub const DEFAULT_DETACHED_JWS_TYP: &str = "ap2-mandate+jws";

/// JOSE `typ` header value emitted on [`SignedAuditReceipt`] detached JWS signatures.
pub const AUDIT_RECEIPT_JWS_TYP: &str = "webmcp-audit-receipt+jws";

/// Computes a `"sha256:<64hex>"` prefixed lowercase digest over `bytes`.
#[must_use]
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(digest))
}

/// Computes a `"blake3:<64hex>"` prefixed lowercase digest over `bytes`.
#[must_use]
pub fn blake3_prefixed(bytes: &[u8]) -> String {
    let hash = blake3::hash(bytes);
    format!("blake3:{}", hash.to_hex())
}

/// Encodes raw bytes using RFC 4648 §5 / RFC 7515 unpadded URL-safe Base64 (`BASE64URL`).
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes an unpadded RFC 7515 `BASE64URL` string into raw bytes.
pub fn base64url_decode(encoded: &str) -> Result<Vec<u8>, WebMcpGateError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| WebMcpGateError::AttestationError(format!("invalid base64url encoding: {e}")))
}

/// Protected JOSE header for RFC 7515 Appendix F detached-payload JWS (`alg = "EdDSA"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwsHeader {
    pub alg: String,
    pub kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
}

/// Zeroize-on-drop Ed25519 signing identity for A2A agents, AP2 mandates, HITL surfaces, and audit receipts.
#[derive(Clone)]
pub struct Ed25519Identity {
    kid: String,
    signing_key: SigningKey,
}

impl fmt::Debug for Ed25519Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Identity")
            .field("kid", &self.kid)
            .field("verifying_key_hex", &self.verifying_key_hex())
            .finish_non_exhaustive()
    }
}

impl Ed25519Identity {
    /// Constructs an [`Ed25519Identity`] from an explicit key identifier and 32-byte secret key.
    #[must_use]
    pub fn from_secret_bytes(kid: impl Into<String>, secret_bytes: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        Self {
            kid: kid.into(),
            signing_key,
        }
    }

    /// Deterministically derives a domain- and agent-scoped Ed25519 identity via
    /// `blake3::derive_key(domain_context, length_prefixed(agent_id) || 0x00 || master_seed)`.
    ///
    /// Automatically assigns `kid = "vk:ed25519:<verifying_key_hex>"` for WORM / A2A compatibility.
    #[must_use]
    pub fn derive_scoped(domain_context: &str, agent_id: &str, master_seed: &[u8]) -> Self {
        let mut material = Vec::with_capacity(8 + agent_id.len() + 1 + master_seed.len());
        let id_len = u64::try_from(agent_id.len()).unwrap_or(0);
        material.extend_from_slice(&id_len.to_be_bytes());
        material.extend_from_slice(agent_id.as_bytes());
        material.push(0x00);
        material.extend_from_slice(master_seed);

        let mut derived_secret = blake3::derive_key(domain_context, &material);
        let signing_key = SigningKey::from_bytes(&derived_secret);
        derived_secret.fill(0);

        let vk_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let kid = format!("vk:ed25519:{vk_hex}");
        Self { kid, signing_key }
    }

    /// Overrides the JOSE `kid` identifier while preserving the derived signing key.
    #[must_use]
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = kid.into();
        self
    }

    /// Returns the JOSE `kid` associated with this identity.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Returns the 32-byte compressed Ed25519 public verifying key.
    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the 64-character lowercase hex encoding of the Ed25519 public verifying key.
    #[must_use]
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key_bytes())
    }

    /// Signs `payload` (canonicalized via RFC 8785 JCS) as an RFC 7515 Appendix F detached-payload
    /// JWS (`<b64url_header>..<b64url_ed25519_sig>`) with `typ = "ap2-mandate+jws"`.
    pub fn sign_detached_jws<T: Serialize + ?Sized>(
        &self,
        payload: &T,
    ) -> Result<String, WebMcpGateError> {
        self.sign_detached_jws_with_typ(payload, DEFAULT_DETACHED_JWS_TYP)
    }

    /// Signs `payload` (canonicalized via RFC 8785 JCS) as an RFC 7515 Appendix F detached-payload
    /// JWS with a caller-specified JOSE `typ` header.
    pub fn sign_detached_jws_with_typ<T: Serialize + ?Sized>(
        &self,
        payload: &T,
        typ: &str,
    ) -> Result<String, WebMcpGateError> {
        if self.kid.trim().is_empty() {
            return Err(WebMcpGateError::AttestationError(
                "JWS signer kid must not be empty".to_string(),
            ));
        }
        let header = JwsHeader {
            alg: "EdDSA".to_string(),
            kid: self.kid.clone(),
            typ: Some(typ.to_string()),
        };
        let header_jcs = canonicalize_jcs(&header)?;
        let payload_jcs = canonicalize_jcs(payload)?;

        let b64_header = base64url_encode(&header_jcs);
        let b64_payload = base64url_encode(&payload_jcs);
        let signing_input = format!("{b64_header}.{b64_payload}");

        let signature: Signature = self.signing_key.sign(signing_input.as_bytes());
        let b64_sig = base64url_encode(&signature.to_bytes());
        Ok(format!("{b64_header}..{b64_sig}"))
    }
}

/// Verifies an RFC 7515 Appendix F detached-payload JWS (`<b64url_header>..<b64url_sig>`) over the
/// RFC 8785 JCS canonicalization of `payload` against `expected_vk_bytes` using strict Ed25519
/// verification (`verify_strict`).
pub fn verify_detached_jws<T: Serialize + ?Sized>(
    detached_jws: &str,
    payload: &T,
    expected_vk_bytes: &[u8; 32],
) -> Result<JwsHeader, WebMcpGateError> {
    let mut parts = detached_jws.split('.');
    let (Some(b64_header), Some(middle), Some(b64_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(WebMcpGateError::AttestationError(
            "detached JWS must contain exactly 3 dot-separated segments ('<hdr>..<sig>')"
                .to_string(),
        ));
    };
    if !middle.is_empty() || b64_header.is_empty() || b64_sig.is_empty() {
        return Err(WebMcpGateError::AttestationError(
            "detached JWS must have non-empty header/signature and an empty payload segment"
                .to_string(),
        ));
    }

    let header_bytes = base64url_decode(b64_header)?;
    let header: JwsHeader = serde_json::from_slice(&header_bytes).map_err(|e| {
        WebMcpGateError::AttestationError(format!("invalid detached JWS header JSON: {e}"))
    })?;
    if header.alg != "EdDSA" {
        return Err(WebMcpGateError::AttestationError(format!(
            "rejected JWS alg '{}': strict 'EdDSA' required",
            header.alg
        )));
    }
    if header.kid.trim().is_empty() {
        return Err(WebMcpGateError::AttestationError(
            "detached JWS header 'kid' must not be empty".to_string(),
        ));
    }

    let sig_vec = base64url_decode(b64_sig)?;
    let sig_bytes: [u8; 64] = sig_vec.as_slice().try_into().map_err(|_| {
        WebMcpGateError::AttestationError(format!(
            "invalid Ed25519 signature byte length {} (expected 64)",
            sig_vec.len()
        ))
    })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let verifying_key = VerifyingKey::from_bytes(expected_vk_bytes).map_err(|e| {
        WebMcpGateError::AttestationError(format!("invalid Ed25519 public verifying key: {e}"))
    })?;

    let payload_jcs = canonicalize_jcs(payload)?;
    let b64_payload = base64url_encode(&payload_jcs);
    let signing_input = format!("{b64_header}.{b64_payload}");

    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "Ed25519 detached JWS verification failed: {e}"
            ))
        })?;

    Ok(header)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedReceiptHashClaims<'a> {
    operation: &'a str,
    caller_id: &'a str,
    origin: &'a str,
    tool_name: Option<&'a str>,
    read_only_only_mvp: bool,
    admitted: bool,
    payload_sha256: &'a str,
    payload_blake3: &'a str,
    previous_receipt_hash: Option<&'a str>,
    signer_kid: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignedReceiptJwsClaims<'a> {
    operation: &'a str,
    caller_id: &'a str,
    origin: &'a str,
    tool_name: Option<&'a str>,
    read_only_only_mvp: bool,
    admitted: bool,
    payload_sha256: &'a str,
    payload_blake3: &'a str,
    previous_receipt_hash: Option<&'a str>,
    receipt_blake3_hex: &'a str,
    signer_kid: &'a str,
}

/// Ed25519-attested, dual-digest (`sha256:` + `blake3:`), WORM-chainable audit receipt for WebMCP
/// discovery, tool execution, and gated A2A/AP2 sales settlements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAuditReceipt {
    pub operation: String,
    pub caller_id: String,
    pub origin: String,
    pub tool_name: Option<String>,
    pub read_only_only_mvp: bool,
    pub admitted: bool,
    pub payload_sha256: String,
    pub payload_blake3: String,
    pub previous_receipt_hash: Option<String>,
    pub receipt_blake3_hex: String,
    pub signer_kid: String,
    pub ed25519_detached_jws: String,
}

impl SignedAuditReceipt {
    fn compute_receipt_blake3_hex(
        claims: &UnsignedReceiptHashClaims<'_>,
    ) -> Result<String, WebMcpGateError> {
        let jcs_bytes = canonicalize_jcs(claims)?;
        let mut hasher = blake3::Hasher::new_derive_key("webmcp-gate.signed_audit_receipt.v2");
        hasher.update(&jcs_bytes);
        Ok(hasher.finalize().to_hex().to_string())
    }

    /// Seals raw payload bytes with dual `sha256:` + `blake3:` digests, optional WORM
    /// `previous_receipt_hash`, keyed BLAKE3 receipt hash, and detached Ed25519 JWS signature.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_and_sign(
        operation: &str,
        caller_id: &str,
        origin: &str,
        tool_name: Option<&str>,
        read_only_only_mvp: bool,
        admitted: bool,
        payload_bytes: &[u8],
        previous_receipt_hash: Option<String>,
        signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let payload_sha256 = sha256_prefixed(payload_bytes);
        let payload_blake3 = blake3_prefixed(payload_bytes);
        let signer_kid = signer.kid().to_string();

        let hash_claims = UnsignedReceiptHashClaims {
            operation,
            caller_id,
            origin,
            tool_name,
            read_only_only_mvp,
            admitted,
            payload_sha256: &payload_sha256,
            payload_blake3: &payload_blake3,
            previous_receipt_hash: previous_receipt_hash.as_deref(),
            signer_kid: &signer_kid,
        };
        let receipt_blake3_hex = Self::compute_receipt_blake3_hex(&hash_claims)?;

        let jws_claims = SignedReceiptJwsClaims {
            operation,
            caller_id,
            origin,
            tool_name,
            read_only_only_mvp,
            admitted,
            payload_sha256: &payload_sha256,
            payload_blake3: &payload_blake3,
            previous_receipt_hash: previous_receipt_hash.as_deref(),
            receipt_blake3_hex: &receipt_blake3_hex,
            signer_kid: &signer_kid,
        };
        let ed25519_detached_jws =
            signer.sign_detached_jws_with_typ(&jws_claims, AUDIT_RECEIPT_JWS_TYP)?;

        Ok(Self {
            operation: operation.to_string(),
            caller_id: caller_id.to_string(),
            origin: origin.to_string(),
            tool_name: tool_name.map(str::to_string),
            read_only_only_mvp,
            admitted,
            payload_sha256,
            payload_blake3,
            previous_receipt_hash,
            receipt_blake3_hex,
            signer_kid,
            ed25519_detached_jws,
        })
    }

    /// Canonicalizes a structured JSON payload via RFC 8785 JCS and seals + signs an audit receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_json_and_sign<T: Serialize + ?Sized>(
        operation: &str,
        caller_id: &str,
        origin: &str,
        tool_name: Option<&str>,
        read_only_only_mvp: bool,
        admitted: bool,
        payload: &T,
        previous_receipt_hash: Option<String>,
        signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let jcs_bytes = canonicalize_jcs(payload)?;
        Self::seal_and_sign(
            operation,
            caller_id,
            origin,
            tool_name,
            read_only_only_mvp,
            admitted,
            &jcs_bytes,
            previous_receipt_hash,
            signer,
        )
    }

    /// Returns the canonical `"blake3:<64hex>"` receipt hash for linking as `previous_receipt_hash`
    /// in the next WORM-chained receipt.
    #[must_use]
    pub fn worm_chain_hash(&self) -> String {
        format!("blake3:{}", self.receipt_blake3_hex)
    }

    /// Verifies dual digest formatting, recomputes `receipt_blake3_hex`, checks `signer_kid`, and
    /// verifies `ed25519_detached_jws` against `expected_vk_bytes`.
    pub fn verify(&self, expected_vk_bytes: &[u8; 32]) -> Result<JwsHeader, WebMcpGateError> {
        if !self.payload_sha256.starts_with("sha256:") || self.payload_sha256.len() != 71 {
            return Err(WebMcpGateError::AttestationError(
                "malformed payload_sha256 digest prefix or length".to_string(),
            ));
        }
        if !self.payload_blake3.starts_with("blake3:") || self.payload_blake3.len() != 71 {
            return Err(WebMcpGateError::AttestationError(
                "malformed payload_blake3 digest prefix or length".to_string(),
            ));
        }

        let hash_claims = UnsignedReceiptHashClaims {
            operation: &self.operation,
            caller_id: &self.caller_id,
            origin: &self.origin,
            tool_name: self.tool_name.as_deref(),
            read_only_only_mvp: self.read_only_only_mvp,
            admitted: self.admitted,
            payload_sha256: &self.payload_sha256,
            payload_blake3: &self.payload_blake3,
            previous_receipt_hash: self.previous_receipt_hash.as_deref(),
            signer_kid: &self.signer_kid,
        };
        let expected_blake3_hex = Self::compute_receipt_blake3_hex(&hash_claims)?;
        if expected_blake3_hex != self.receipt_blake3_hex {
            return Err(WebMcpGateError::AttestationError(
                "SignedAuditReceipt receipt_blake3_hex mismatch (claims tampered)".to_string(),
            ));
        }

        let jws_claims = SignedReceiptJwsClaims {
            operation: &self.operation,
            caller_id: &self.caller_id,
            origin: &self.origin,
            tool_name: self.tool_name.as_deref(),
            read_only_only_mvp: self.read_only_only_mvp,
            admitted: self.admitted,
            payload_sha256: &self.payload_sha256,
            payload_blake3: &self.payload_blake3,
            previous_receipt_hash: self.previous_receipt_hash.as_deref(),
            receipt_blake3_hex: &self.receipt_blake3_hex,
            signer_kid: &self.signer_kid,
        };
        let header =
            verify_detached_jws(&self.ed25519_detached_jws, &jws_claims, expected_vk_bytes)?;
        if header.kid != self.signer_kid {
            return Err(WebMcpGateError::AttestationError(format!(
                "JWS header kid '{}' does not match receipt signer_kid '{}'",
                header.kid, self.signer_kid
            )));
        }
        Ok(header)
    }
}

/// Verifies an ordered slice of WORM hash-chained [`SignedAuditReceipt`]s against `expected_vk_bytes`,
/// ensuring every signature is valid and every entry's `previous_receipt_hash` matches the
/// preceding receipt's [`SignedAuditReceipt::worm_chain_hash`].
pub fn verify_worm_receipt_chain(
    receipts: &[SignedAuditReceipt],
    expected_vk_bytes: &[u8; 32],
) -> Result<(), WebMcpGateError> {
    for (idx, receipt) in receipts.iter().enumerate() {
        receipt.verify(expected_vk_bytes)?;
        if idx > 0
            && let Some(prev) = receipts.get(idx - 1)
        {
            let expected_prev = prev.worm_chain_hash();
            if receipt.previous_receipt_hash.as_deref() != Some(expected_prev.as_str()) {
                return Err(WebMcpGateError::AttestationError(format!(
                    "broken WORM receipt chain at index {idx}: expected previous_receipt_hash '{expected_prev}', found '{:?}'",
                    receipt.previous_receipt_hash
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn prefixed_hashes_and_base64url_roundtrip_without_padding() -> Result<(), WebMcpGateError> {
        let data = b"webmcp-gate-v0.2.0-ap2-mandate";
        let s256 = sha256_prefixed(data);
        let b3 = blake3_prefixed(data);
        assert!(s256.starts_with("sha256:"));
        assert_eq!(s256.len(), 71);
        assert!(b3.starts_with("blake3:"));
        assert_eq!(b3.len(), 71);

        let encoded = base64url_encode(data);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        let decoded = base64url_decode(&encoded)?;
        assert_eq!(decoded, data);
        Ok(())
    }

    #[test]
    fn deterministic_derive_scoped_and_detached_jws_sign_verify_with_1bit_tamper_rejection()
    -> Result<(), WebMcpGateError> {
        let master_seed = [0x42_u8; 32];
        let buyer_a1 =
            Ed25519Identity::derive_scoped("webmcp-gate.a2a.v1", "buyer_agent", &master_seed);
        let buyer_a2 =
            Ed25519Identity::derive_scoped("webmcp-gate.a2a.v1", "buyer_agent", &master_seed);
        let merchant =
            Ed25519Identity::derive_scoped("webmcp-gate.a2a.v1", "merchant_agent", &master_seed);

        assert_eq!(
            buyer_a1.verifying_key_bytes(),
            buyer_a2.verifying_key_bytes()
        );
        assert_ne!(
            buyer_a1.verifying_key_bytes(),
            merchant.verifying_key_bytes()
        );
        assert!(buyer_a1.kid().starts_with("vk:ed25519:"));
        assert!(!format!("{buyer_a1:?}").contains("66")); // Zero-Raw-Secret: zero secret bytes in Debug

        let mandate_payload = json!({
            "vct": "mandate.checkout.1",
            "merchantOrigin": "https://shop.example.com",
            "stateVersion": 1,
            "totalAmountMinor": 25990,
            "currency": "USD"
        });
        let jws = buyer_a1.sign_detached_jws(&mandate_payload)?;
        assert_eq!(jws.matches('.').count(), 2);
        assert!(jws.contains(".."));

        // Verify passes even if JSON key insertion order or float 25990.0 representation differs.
        let reordered_payload: serde_json::Value = serde_json::from_str(
            r#"{"currency":"USD","totalAmountMinor":25990.0,"stateVersion":1,"merchantOrigin":"https://shop.example.com","vct":"mandate.checkout.1"}"#,
        )
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let header =
            verify_detached_jws(&jws, &reordered_payload, &buyer_a1.verifying_key_bytes())?;
        assert_eq!(header.alg, "EdDSA");
        assert_eq!(header.kid, buyer_a1.kid());

        // Wrong public key MUST fail closed.
        assert!(matches!(
            verify_detached_jws(&jws, &mandate_payload, &merchant.verifying_key_bytes()),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // 1-cent payload tamper MUST fail closed.
        let tampered_payload = json!({
            "vct": "mandate.checkout.1",
            "merchantOrigin": "https://shop.example.com",
            "stateVersion": 1,
            "totalAmountMinor": 25991,
            "currency": "USD"
        });
        assert!(matches!(
            verify_detached_jws(&jws, &tampered_payload, &buyer_a1.verifying_key_bytes()),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // 1-bit signature tamper MUST fail closed.
        let mut parts = jws.split("..");
        let hdr_part = parts.next().unwrap_or("");
        let sig_part = parts.next().unwrap_or("");
        let mut sig_bytes = base64url_decode(sig_part)?;
        if let Some(first_byte) = sig_bytes.first_mut() {
            *first_byte ^= 0x01;
        }
        let bit_flipped_jws = format!("{hdr_part}..{}", base64url_encode(&sig_bytes));
        assert!(matches!(
            verify_detached_jws(
                &bit_flipped_jws,
                &mandate_payload,
                &buyer_a1.verifying_key_bytes()
            ),
            Err(WebMcpGateError::AttestationError(_))
        ));

        Ok(())
    }

    #[test]
    fn signed_audit_receipt_worm_chain_verifies_and_rejects_tampering()
    -> Result<(), WebMcpGateError> {
        let gate_signer = Ed25519Identity::from_secret_bytes("vk:ed25519:gate-01", [0x19_u8; 32]);
        let vk = gate_signer.verifying_key_bytes();

        let r1 = SignedAuditReceipt::seal_json_and_sign(
            "discover_tools",
            "sales_buyer_agent",
            "https://seller.example.com",
            None,
            true,
            true,
            &json!({"toolCount": 3}),
            None,
            &gate_signer,
        )?;
        let r2 = SignedAuditReceipt::seal_json_and_sign(
            "invoke_gated_sales_tool",
            "sales_buyer_agent",
            "https://seller.example.com",
            Some("complete_checkout"),
            false,
            true,
            &json!({"orderId": "ORD-9001", "amountMinor": 4900}),
            Some(r1.worm_chain_hash()),
            &gate_signer,
        )?;

        verify_worm_receipt_chain(&[r1.clone(), r2.clone()], &vk)?;

        let mut tampered_r2 = r2.clone();
        tampered_r2.admitted = false;
        assert!(matches!(
            tampered_r2.verify(&vk),
            Err(WebMcpGateError::AttestationError(_))
        ));

        let mut broken_chain_r2 = r2;
        broken_chain_r2.previous_receipt_hash = Some("blake3:0000".to_string());
        assert!(matches!(
            verify_worm_receipt_chain(&[r1, broken_chain_r2], &vk),
            Err(WebMcpGateError::AttestationError(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_alg_confusion_non_detached_payload_empty_kid_and_short_sig() {
        let signer = Ed25519Identity::from_secret_bytes("kid-1", [0x55_u8; 32]);
        let vk = signer.verifying_key_bytes();
        let payload = json!({"amountMinor": 100});

        // Empty kid rejected on signing
        let empty_kid_signer = Ed25519Identity::from_secret_bytes("   ", [0x55_u8; 32]);
        assert!(matches!(
            empty_kid_signer.sign_detached_jws(&payload),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // Non-detached JWS (middle payload non-empty) rejected
        assert!(matches!(
            verify_detached_jws(
                "eyJhbGciOiJFZERTQSIsImtpZCI6ImtpZC0xIn0.e30.c2ln",
                &payload,
                &vk
            ),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // Wrong segment count rejected
        assert!(matches!(
            verify_detached_jws("only.two", &payload, &vk),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // Algorithm confusion ("alg": "none") rejected before signature check
        let none_hdr = base64url_encode(br#"{"alg":"none","kid":"kid-1"}"#);
        let dummy_sig = base64url_encode(&[0u8; 64]);
        let alg_none_jws = format!("{none_hdr}..{dummy_sig}");
        assert!(matches!(
            verify_detached_jws(&alg_none_jws, &payload, &vk),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // Short signature (< 64 bytes) rejected
        let ed_hdr = base64url_encode(br#"{"alg":"EdDSA","kid":"kid-1"}"#);
        let short_sig = base64url_encode(&[0u8; 32]);
        let short_sig_jws = format!("{ed_hdr}..{short_sig}");
        assert!(matches!(
            verify_detached_jws(&short_sig_jws, &payload, &vk),
            Err(WebMcpGateError::AttestationError(_))
        ));
    }
}
