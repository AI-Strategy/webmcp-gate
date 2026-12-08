use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::jcs::canonicalize_jcs;
use crate::types::CanonicalHex64;

use super::{
    Ed25519Identity, JwsArtifactTyp, JwsHeader, blake3_prefixed, sha256_prefixed,
    verify_detached_jws_with_typ_and_kid,
};

// ============================================================================
// 1. Sequenced WORM `SignedAuditReceipt` & Anchored Chain Verification (`RT-31`)
// ============================================================================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedReceiptHashClaims<'a> {
    seq: u64,
    issued_at_unix: u64,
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
pub(super) struct SignedReceiptJwsClaims<'a> {
    seq: u64,
    issued_at_unix: u64,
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

/// Ed25519-attested, dual-digest (`sha256:` + `blake3:`), sequence-numbered WORM audit receipt for
/// WebMCP discovery, tool execution, and gated A2A/AP2 sales settlements (`RT-31`, `RT-45`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAuditReceipt {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub issued_at_unix: u64,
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

    /// Seals raw payload bytes with explicit WORM `seq`, `issued_at_unix`, and `artifact_typ`
    /// (`WebMcpAuditReceipt` for production vs `WebMcpSimulationReceipt` for simulations/evals).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_and_sign_sequenced_typed(
        seq: u64,
        issued_at_unix: u64,
        operation: &str,
        caller_id: &str,
        origin: &str,
        tool_name: Option<&str>,
        read_only_only_mvp: bool,
        admitted: bool,
        payload_bytes: &[u8],
        previous_receipt_hash: Option<String>,
        artifact_typ: JwsArtifactTyp,
        signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        if let Some(prev) = previous_receipt_hash.as_deref() {
            let _ = CanonicalHex64::parse_prefixed(prev, "blake3:")?;
        }
        let payload_sha256 = sha256_prefixed(payload_bytes);
        let payload_blake3 = blake3_prefixed(payload_bytes);
        let signer_kid = signer.kid().to_string();

        let hash_claims = UnsignedReceiptHashClaims {
            seq,
            issued_at_unix,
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
            seq,
            issued_at_unix,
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
        let ed25519_detached_jws = signer.sign_detached_jws_typed(&jws_claims, artifact_typ)?;

        Ok(Self {
            seq,
            issued_at_unix,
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

    /// Canonicalizes `payload` via RFC 8785 JCS and seals a production (`WebMcpAuditReceipt`)
    /// sequenced WORM receipt (`RT-31`).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_json_and_sign_sequenced<T: Serialize + ?Sized>(
        seq: u64,
        issued_at_unix: u64,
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
        Self::seal_and_sign_sequenced_typed(
            seq,
            issued_at_unix,
            operation,
            caller_id,
            origin,
            tool_name,
            read_only_only_mvp,
            admitted,
            &jcs_bytes,
            previous_receipt_hash,
            JwsArtifactTyp::WebMcpAuditReceipt,
            signer,
        )
    }

    /// Canonicalizes `payload` via RFC 8785 JCS and seals a sequenced receipt with an explicit
    /// [`JwsArtifactTyp`] (e.g. [`JwsArtifactTyp::WebMcpSimulationReceipt`] for sandbox runs, `RT-45`).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_json_and_sign_typed<T: Serialize + ?Sized>(
        seq: u64,
        issued_at_unix: u64,
        operation: &str,
        caller_id: &str,
        origin: &str,
        tool_name: Option<&str>,
        read_only_only_mvp: bool,
        admitted: bool,
        payload: &T,
        previous_receipt_hash: Option<String>,
        artifact_typ: JwsArtifactTyp,
        signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let jcs_bytes = canonicalize_jcs(payload)?;
        Self::seal_and_sign_sequenced_typed(
            seq,
            issued_at_unix,
            operation,
            caller_id,
            origin,
            tool_name,
            read_only_only_mvp,
            admitted,
            &jcs_bytes,
            previous_receipt_hash,
            artifact_typ,
            signer,
        )
    }

    /// Seals raw payload bytes with default `seq = 0, issued_at_unix = 0` for backward compatibility.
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
        Self::seal_and_sign_sequenced_typed(
            0,
            0,
            operation,
            caller_id,
            origin,
            tool_name,
            read_only_only_mvp,
            admitted,
            payload_bytes,
            previous_receipt_hash,
            JwsArtifactTyp::WebMcpAuditReceipt,
            signer,
        )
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

    /// Verifies strict `CanonicalHex64` dual digest formatting, recomputes `receipt_blake3_hex`,
    /// checks `signer_kid`, and verifies `ed25519_detached_jws` with explicit `expected_typ` (`RT-30`).
    pub fn verify_with_typ(
        &self,
        expected_vk_bytes: &[u8; 32],
        expected_typ: JwsArtifactTyp,
    ) -> Result<JwsHeader, WebMcpGateError> {
        CanonicalHex64::parse_prefixed(&self.payload_sha256, "sha256:").map_err(|_| {
            WebMcpGateError::AttestationError(
                "malformed payload_sha256 digest prefix or non-hex characters".to_string(),
            )
        })?;
        CanonicalHex64::parse_prefixed(&self.payload_blake3, "blake3:").map_err(|_| {
            WebMcpGateError::AttestationError(
                "malformed payload_blake3 digest prefix or non-hex characters".to_string(),
            )
        })?;
        CanonicalHex64::parse(&self.receipt_blake3_hex).map_err(|_| {
            WebMcpGateError::AttestationError(
                "malformed receipt_blake3_hex (expected 64 lowercase hex chars)".to_string(),
            )
        })?;
        if let Some(prev) = self.previous_receipt_hash.as_deref() {
            CanonicalHex64::parse_prefixed(prev, "blake3:").map_err(|_| {
                WebMcpGateError::AttestationError(
                    "malformed previous_receipt_hash (expected 'blake3:<64hex>')".to_string(),
                )
            })?;
        }

        let hash_claims = UnsignedReceiptHashClaims {
            seq: self.seq,
            issued_at_unix: self.issued_at_unix,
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
            seq: self.seq,
            issued_at_unix: self.issued_at_unix,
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
        verify_detached_jws_with_typ_and_kid(
            &self.ed25519_detached_jws,
            &jws_claims,
            expected_vk_bytes,
            expected_typ,
            &self.signer_kid,
        )
    }

    /// Verifies this receipt as a production [`JwsArtifactTyp::WebMcpAuditReceipt`].
    pub fn verify(&self, expected_vk_bytes: &[u8; 32]) -> Result<JwsHeader, WebMcpGateError> {
        self.verify_with_typ(expected_vk_bytes, JwsArtifactTyp::WebMcpAuditReceipt)
    }

    /// Verifies this production audit receipt (`WebMcpAuditReceipt`) AND confirms both
    /// `payload_sha256` and `payload_blake3` match the RFC 8785 JCS canonicalization of `payload`
    /// (`RT-05`, `RT-45`).
    pub fn verify_against_json_payload<T: Serialize + ?Sized>(
        &self,
        payload: &T,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<JwsHeader, WebMcpGateError> {
        let header = self.verify_with_typ(expected_vk_bytes, JwsArtifactTyp::WebMcpAuditReceipt)?;
        let jcs_bytes = canonicalize_jcs(payload)?;
        if self.payload_sha256 != sha256_prefixed(&jcs_bytes)
            || self.payload_blake3 != blake3_prefixed(&jcs_bytes)
        {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "SignedAuditReceipt payload digest mismatch against canonical JSON payload"
                    .to_string(),
            ));
        }
        Ok(header)
    }
}

/// Trusted origin anchor preventing WORM receipt chain prefix-truncation attacks (`RT-31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WormChainAnchor<'a> {
    /// Full chain starting from genesis (`!receipts.is_empty() && seq == 0 && previous_receipt_hash.is_none()`).
    Genesis,
    /// Chain slice anchored at a previously verified checkpoint (`seq == expected_start_seq && previous_receipt_hash == blake3:<expected_prev_hash>`).
    Checkpoint {
        expected_start_seq: u64,
        expected_prev_hash: &'a CanonicalHex64,
    },
}

/// Verifies a non-empty anchored WORM receipt chain (`RT-31`), enforcing:
/// - `!receipts.is_empty()` (empty slices fail closed),
/// - [`WormChainAnchor::Genesis`] (`seq == 0 && previous_receipt_hash.is_none()`) or
///   [`WormChainAnchor::Checkpoint`] (`seq == expected_start_seq` and matching `previous_receipt_hash`),
/// - Contiguous sequence numbers (`receipts[i].seq == receipts[i - 1].seq + 1`),
/// - Monotonic non-decreasing timestamps (`receipts[i].issued_at_unix >= receipts[i - 1].issued_at_unix`),
/// - Strict `CanonicalHex64` digests and production [`JwsArtifactTyp::WebMcpAuditReceipt`] Ed25519 signatures.
pub fn verify_worm_receipt_chain_anchored(
    receipts: &[SignedAuditReceipt],
    anchor: WormChainAnchor<'_>,
    expected_vk_bytes: &[u8; 32],
) -> Result<(), WebMcpGateError> {
    let Some(first) = receipts.first() else {
        return Err(WebMcpGateError::WormChainIntegrityError(
            "WORM receipt chain must not be empty".to_string(),
        ));
    };

    match anchor {
        WormChainAnchor::Genesis => {
            if first.seq != 0 || first.previous_receipt_hash.is_some() {
                return Err(WebMcpGateError::WormChainIntegrityError(format!(
                    "Genesis-anchored WORM chain must start at seq=0 with previous_receipt_hash=None (found seq={}, prev={:?})",
                    first.seq, first.previous_receipt_hash
                )));
            }
        }
        WormChainAnchor::Checkpoint {
            expected_start_seq,
            expected_prev_hash,
        } => {
            let expected_link = format!("blake3:{expected_prev_hash}");
            if first.seq != expected_start_seq
                || first.previous_receipt_hash.as_deref() != Some(expected_link.as_str())
            {
                return Err(WebMcpGateError::WormChainIntegrityError(format!(
                    "Checkpoint-anchored WORM chain head mismatch: expected seq={expected_start_seq} prev='{expected_link}', found seq={} prev={:?}",
                    first.seq, first.previous_receipt_hash
                )));
            }
        }
    }

    for (idx, receipt) in receipts.iter().enumerate() {
        receipt.verify_with_typ(expected_vk_bytes, JwsArtifactTyp::WebMcpAuditReceipt)?;
        if idx > 0
            && let Some(prev) = receipts.get(idx - 1)
        {
            let Some(expected_seq) = prev.seq.checked_add(1) else {
                return Err(WebMcpGateError::WormChainIntegrityError(
                    "WORM receipt sequence number u64 overflow".to_string(),
                ));
            };
            if receipt.seq != expected_seq {
                return Err(WebMcpGateError::WormChainIntegrityError(format!(
                    "non-contiguous WORM seq at index {idx}: expected {expected_seq}, found {}",
                    receipt.seq
                )));
            }
            if receipt.issued_at_unix < prev.issued_at_unix {
                return Err(WebMcpGateError::WormChainIntegrityError(format!(
                    "non-monotonic WORM issued_at_unix at index {idx}: {} < {}",
                    receipt.issued_at_unix, prev.issued_at_unix
                )));
            }
            let expected_prev = prev.worm_chain_hash();
            if receipt.previous_receipt_hash.as_deref() != Some(expected_prev.as_str()) {
                return Err(WebMcpGateError::WormChainIntegrityError(format!(
                    "broken WORM receipt chain at index {idx}: expected previous_receipt_hash '{expected_prev}', found {:?}",
                    receipt.previous_receipt_hash
                )));
            }
        }
    }
    Ok(())
}

/// Backward-compatible WORM chain verifier preserved for Wave 0 callers.
///
///Wave 1–3 callers should migrate to [`verify_worm_receipt_chain_anchored`] to enforce
/// non-emptiness, genesis/checkpoint anchoring, and contiguous `seq` progression.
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

