//! Cryptographic attestation, `Zeroizing` Ed25519 key custody, RFC 8725 §3.11 explicit-`typ`
//! detached-payload JWS (`EdDSA`), anchored WORM hash-chained `SignedAuditReceipt`s, RFC 9162
//! `0x00`/`0x01` BLAKE3 Merkle transparency logs (`SOTA-11`), and RFC 9449 OAuth 2.0 DPoP
//! sender-constrained proofs (`SOTA-09`).
//!
//! # Architectural Rationale & Decision Record (`v0.3.0` -> `v0.4.0`)
//! - **RFC 8725 §3.11 Explicit JOSE `typ` Domain Separation (`RT-30`, `RT-45`):** Every signed
//!   artifact class in `webmcp-gate` is assigned one of 18 mutually exclusive MIME `typ` values in
//!   [`JwsArtifactTyp`]. [`verify_detached_jws_with_typ`] enforces exact `typ` equality so
//!   sandbox simulation receipts (`webmcp-simulation-receipt+jws`) or negotiation proposals cannot
//!   be replayed into production reputation or AP2 mandate gates.
//! - **Zero-Raw-Secret & `Zeroizing` Custody (`RT-03`, `RT-44`):** [`Ed25519Identity`] rejects
//!   all-zero seeds, `< 32`-byte master seeds, and small-order weak Ed25519 public keys, wraps KDF
//!   buffers and seed arrays in [`zeroize::Zeroizing`], and provides [`IdentityCustodyProvider`]
//!   loading secrets from `WEBMCP_GATE_KEY_FILE` / `WEBMCP_GATE_KEY_HEX` or per-boot OS CSPRNG
//!   (`getrandom`).
//! - **Anchored Sequenced WORM & RFC 9162 Merkle Transparency (`RT-31`, `SOTA-11`):**
//!   [`SignedAuditReceipt`] binds monotonic `seq` and `issued_at_unix` into both its keyed BLAKE3
//!   digest and detached Ed25519 JWS. [`verify_worm_receipt_chain_anchored`] prevents prefix
//!   truncation via [`WormChainAnchor`], while [`CheckpointedMerkleWormLog`] maintains an RFC 9162
//!   domain-separated (`0x00` leaf / `0x01` internal node) BLAKE3 Merkle tree with $O(\log N)$
//!   inclusion and prefix-consistency proofs.
//! - **RFC 9449 DPoP & RFC 7638 JWK Thumbprints (`SOTA-09`):** [`sign_dpop_proof`] and
//!   [`verify_dpop_proof`] bind HTTP method (`htm`), target URI (`htu`), freshness (`iat`),
//!   SHA-256 access-token hash (`ath`), and anti-replay (`jti`) to KYA Ed25519 keys.


mod dpop;
mod merkle_worm;
mod worm;
#[cfg(test)]
mod tests;

pub use self::dpop::*;
pub use self::merkle_worm::*;
pub use self::worm::*;

use std::fmt;
use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::WebMcpGateError;
use crate::jcs::canonicalize_jcs;
use crate::types::{CanonicalOrigin, CompanyId, PrincipalId};

/// Legacy default JOSE `typ` header value preserved for Wave 0 backward compatibility.
pub const DEFAULT_DETACHED_JWS_TYP: &str = "ap2-mandate+jws";

/// Production JOSE `typ` header value emitted on [`SignedAuditReceipt`] detached JWS signatures.
pub const AUDIT_RECEIPT_JWS_TYP: &str = "webmcp-audit-receipt+jws";

/// Exhaustive 18-variant RFC 8725 §3.11 JOSE `typ` registry enforcing cross-protocol domain
/// separation across every signed artifact in `webmcp-gate v0.4.0` (`RT-30`, `RT-45`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum JwsArtifactTyp {
    /// `"ap2-intent-mandate+jws"`
    Ap2IntentMandate,
    /// `"ap2-cart-merchant+jws"`
    Ap2CartMerchantAuth,
    /// `"ap2-cart-buyer+jws"`
    Ap2CartBuyerConfirm,
    /// `"ap2-payment-mandate+jws"`
    Ap2PaymentMandate,
    /// `"ap2-hitl-ticket+jws"`
    Ap2HitlTicket,
    /// `"a2a-doa-hitl-ticket+jws"`
    A2aDoaHitlTicket,
    /// `"x402-payment+jws"`
    X402PaymentProof,
    /// `"x402-receipt+jws"`
    X402SettlementReceipt,
    /// `"a2a-negotiation-proposal+jws"`
    A2aNegotiationProposal,
    /// `"a2a-agent-card+jws"`
    A2aAgentCard,
    /// `"dpop+jwt"`
    DpopProof,
    /// `"erc8004-reputation+jws"`
    Erc8004ReputationAttestation,
    /// `"erc8004-epoch-transfer+jws"`
    Erc8004EpochTransfer,
    /// `"webmcp-security-slash+jws"`
    WebMcpSecuritySlash,
    /// `"webmcp-audit-receipt+jws"` (Production WORM & ReputationLedger prerequisite)
    WebMcpAuditReceipt,
    /// `"webmcp-worm-checkpoint+jws"`
    WebMcpWormCheckpoint,
    /// `"mcp-skill-manifest+jws"`
    McpSkillManifest,
    /// `"webmcp-simulation-receipt+jws"` (Sandbox/evals only; rejected by production ReputationLedger)
    WebMcpSimulationReceipt,
}

impl JwsArtifactTyp {
    /// Complete array of all 18 canonical JOSE `typ` variants.
    pub const ALL: [Self; 18] = [
        Self::Ap2IntentMandate,
        Self::Ap2CartMerchantAuth,
        Self::Ap2CartBuyerConfirm,
        Self::Ap2PaymentMandate,
        Self::Ap2HitlTicket,
        Self::A2aDoaHitlTicket,
        Self::X402PaymentProof,
        Self::X402SettlementReceipt,
        Self::A2aNegotiationProposal,
        Self::A2aAgentCard,
        Self::DpopProof,
        Self::Erc8004ReputationAttestation,
        Self::Erc8004EpochTransfer,
        Self::WebMcpSecuritySlash,
        Self::WebMcpAuditReceipt,
        Self::WebMcpWormCheckpoint,
        Self::McpSkillManifest,
        Self::WebMcpSimulationReceipt,
    ];

    /// Returns the exact JOSE `typ` header string for this artifact class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ap2IntentMandate => "ap2-intent-mandate+jws",
            Self::Ap2CartMerchantAuth => "ap2-cart-merchant+jws",
            Self::Ap2CartBuyerConfirm => "ap2-cart-buyer+jws",
            Self::Ap2PaymentMandate => "ap2-payment-mandate+jws",
            Self::Ap2HitlTicket => "ap2-hitl-ticket+jws",
            Self::A2aDoaHitlTicket => "a2a-doa-hitl-ticket+jws",
            Self::X402PaymentProof => "x402-payment+jws",
            Self::X402SettlementReceipt => "x402-receipt+jws",
            Self::A2aNegotiationProposal => "a2a-negotiation-proposal+jws",
            Self::A2aAgentCard => "a2a-agent-card+jws",
            Self::DpopProof => "dpop+jwt",
            Self::Erc8004ReputationAttestation => "erc8004-reputation+jws",
            Self::Erc8004EpochTransfer => "erc8004-epoch-transfer+jws",
            Self::WebMcpSecuritySlash => "webmcp-security-slash+jws",
            Self::WebMcpAuditReceipt => "webmcp-audit-receipt+jws",
            Self::WebMcpWormCheckpoint => "webmcp-worm-checkpoint+jws",
            Self::McpSkillManifest => "mcp-skill-manifest+jws",
            Self::WebMcpSimulationReceipt => "webmcp-simulation-receipt+jws",
        }
    }

    /// Parses a JOSE `typ` string strictly against the 18-variant registry.
    pub fn from_typ_header(raw: &str) -> Result<Self, WebMcpGateError> {
        for candidate in Self::ALL {
            if candidate.as_str() == raw {
                return Ok(candidate);
            }
        }
        Err(WebMcpGateError::JwsTypMismatch {
            expected: "<registered-v0.4.0-jws-typ>".to_string(),
            actual: Some(raw.to_string()),
        })
    }
}

impl fmt::Display for JwsArtifactTyp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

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
    ///
    /// Prefer [`Self::try_from_secret_bytes`] in `v0.4.0` production paths to enforce `Zeroizing`
    /// seed custody, all-zero seed rejection, and weak-key checks (`RT-44`).
    #[must_use]
    pub fn from_secret_bytes(kid: impl Into<String>, secret_bytes: [u8; 32]) -> Self {
        let wrapped = Zeroizing::new(secret_bytes);
        let signing_key = SigningKey::from_bytes(&wrapped);
        Self {
            kid: kid.into(),
            signing_key,
        }
    }

    /// Hardened `v0.4.0` constructor validating non-empty `kid`, rejecting all-zero 32-byte seeds,
    /// and rejecting small-order / weak Ed25519 verifying keys (`RT-03`, `RT-44`).
    pub fn try_from_secret_bytes(
        kid: impl Into<String>,
        secret_bytes: Zeroizing<[u8; 32]>,
    ) -> Result<Self, WebMcpGateError> {
        let kid_str = kid.into();
        if kid_str.trim().is_empty() {
            return Err(WebMcpGateError::AttestationError(
                "Ed25519Identity kid must not be empty or whitespace".to_string(),
            ));
        }
        if secret_bytes.iter().all(|&b| b == 0) {
            return Err(WebMcpGateError::AttestationError(
                "all-zero 32-byte Ed25519 secret seed rejected".to_string(),
            ));
        }
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        if signing_key.verifying_key().is_weak() {
            return Err(WebMcpGateError::AttestationError(
                "derived Ed25519 public key is small-order / weak".to_string(),
            ));
        }
        Ok(Self {
            kid: kid_str,
            signing_key,
        })
    }

    /// Deterministically derives a domain- and agent-scoped Ed25519 identity via
    /// `blake3::derive_key(domain_context, length_prefixed(agent_id) || 0x00 || master_seed)` with
    /// automatic `Zeroizing` intermediate buffer cleanup.
    ///
    /// Prefer [`Self::try_derive_scoped`] in `v0.4.0` callers to enforce `PrincipalId` canonicality
    /// and `master_seed.len() >= 32` (`RT-44`).
    #[must_use]
    pub fn derive_scoped(domain_context: &str, agent_id: &str, master_seed: &[u8]) -> Self {
        let mut material = Zeroizing::new(Vec::with_capacity(
            8 + agent_id.len() + 1 + master_seed.len(),
        ));
        let id_len = u64::try_from(agent_id.len()).unwrap_or(0);
        material.extend_from_slice(&id_len.to_be_bytes());
        material.extend_from_slice(agent_id.as_bytes());
        material.push(0x00);
        material.extend_from_slice(master_seed);

        let derived_secret = Zeroizing::new(blake3::derive_key(domain_context, &material));
        let signing_key = SigningKey::from_bytes(&derived_secret);

        let vk_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let kid = format!("vk:ed25519:{vk_hex}");
        Self { kid, signing_key }
    }

    /// Hardened `v0.4.0` scoped identity derivation enforcing non-empty `domain_context`,
    /// canonical [`PrincipalId`], `master_seed.len() >= 32`, non-zero entropy, `Zeroizing` KDF
    /// buffers, and weak-key rejection (`RT-03`, `RT-44`).
    pub fn try_derive_scoped(
        domain_context: &str,
        agent_id: &PrincipalId,
        master_seed: &[u8],
    ) -> Result<Self, WebMcpGateError> {
        if domain_context.trim().is_empty() {
            return Err(WebMcpGateError::AttestationError(
                "KDF domain_context must not be empty".to_string(),
            ));
        }
        if master_seed.len() < 32 {
            return Err(WebMcpGateError::AttestationError(format!(
                "master_seed length {} is below minimum 32 bytes",
                master_seed.len()
            )));
        }
        if master_seed.iter().all(|&b| b == 0) {
            return Err(WebMcpGateError::AttestationError(
                "all-zero master_seed rejected in try_derive_scoped".to_string(),
            ));
        }

        let agent_str = agent_id.as_str();
        let mut material = Zeroizing::new(Vec::with_capacity(
            8 + agent_str.len() + 1 + master_seed.len(),
        ));
        let id_len = u64::try_from(agent_str.len()).unwrap_or(0);
        material.extend_from_slice(&id_len.to_be_bytes());
        material.extend_from_slice(agent_str.as_bytes());
        material.push(0x00);
        material.extend_from_slice(master_seed);

        let derived_secret = Zeroizing::new(blake3::derive_key(domain_context, &material));
        let signing_key = SigningKey::from_bytes(&derived_secret);
        if signing_key.verifying_key().is_weak() {
            return Err(WebMcpGateError::AttestationError(
                "derived scoped Ed25519 public key is weak".to_string(),
            ));
        }

        let vk_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let kid = format!("vk:ed25519:{vk_hex}");
        Ok(Self { kid, signing_key })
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

    /// Computes the RFC 7638 SHA-256 `BASE64URL` JWK Thumbprint (`jkt`) for this Ed25519 identity.
    pub fn jwk_thumbprint_rfc7638(&self) -> Result<String, WebMcpGateError> {
        compute_ed25519_jwk_thumbprint_rfc7638(&self.verifying_key_bytes())
    }

    /// Signs `payload` (canonicalized via RFC 8785 JCS) as an RFC 7515 Appendix F detached-payload
    /// JWS (`<b64url_header>..<b64url_ed25519_sig>`) with `typ = "ap2-mandate+jws"`.
    pub fn sign_detached_jws<T: Serialize + ?Sized>(
        &self,
        payload: &T,
    ) -> Result<String, WebMcpGateError> {
        self.sign_detached_jws_with_typ(payload, DEFAULT_DETACHED_JWS_TYP)
    }

    /// Signs `payload` as a detached-payload JWS using an explicit [`JwsArtifactTyp`] (`RT-30`).
    pub fn sign_detached_jws_typed<T: Serialize + ?Sized>(
        &self,
        payload: &T,
        artifact_typ: JwsArtifactTyp,
    ) -> Result<String, WebMcpGateError> {
        self.sign_detached_jws_with_typ(payload, artifact_typ.as_str())
    }

    /// Signs `payload` (canonicalized via RFC 8785 JCS) as an RFC 7515 Appendix F detached-payload
    /// JWS with a caller-specified JOSE `typ` header, rejecting empty or whitespace `typ` values (`RT-30`).
    pub fn sign_detached_jws_with_typ<T: Serialize + ?Sized>(
        &self,
        payload: &T,
        typ: &str,
    ) -> Result<String, WebMcpGateError> {
        let (jws, _) = self.sign_detached_jws_with_typ_raw(payload, typ)?;
        Ok(jws)
    }

    /// Signs `payload` (canonicalized via RFC 8785 JCS) with `artifact_typ` and returns
    /// `(detached_jws, payload_jcs_sha256_hex)` in a single canonicalization pass.
    pub(crate) fn sign_detached_jws_typed_and_hash<T: Serialize + ?Sized>(
        &self,
        payload: &T,
        artifact_typ: JwsArtifactTyp,
    ) -> Result<(String, String), WebMcpGateError> {
        let (jws, payload_jcs) =
            self.sign_detached_jws_with_typ_raw(payload, artifact_typ.as_str())?;
        Ok((jws, hex::encode(Sha256::digest(&payload_jcs))))
    }

    fn sign_detached_jws_with_typ_raw<T: Serialize + ?Sized>(
        &self,
        payload: &T,
        typ: &str,
    ) -> Result<(String, Vec<u8>), WebMcpGateError> {
        if self.kid.trim().is_empty() {
            return Err(WebMcpGateError::AttestationError(
                "JWS signer kid must not be empty".to_string(),
            ));
        }
        if typ.is_empty() || typ != typ.trim() || typ.chars().any(char::is_whitespace) {
            return Err(WebMcpGateError::AttestationError(
                "JWS header 'typ' must be non-empty and contain zero whitespace".to_string(),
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
        Ok((format!("{b64_header}..{b64_sig}"), payload_jcs))
    }
}

/// Source provenance of a [`IdentityCustodyProvider`] master seed (`RT-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityCustodySource {
    KeyFile,
    EnvHex,
    EphemeralBootCsprng,
    ExplicitSeed,
}

/// Zeroize-on-drop master key custody provider replacing hardcoded seeds (`RT-03`, `RT-44`).
#[derive(Clone)]
pub struct IdentityCustodyProvider {
    master_seed: Zeroizing<[u8; 32]>,
    source: IdentityCustodySource,
}

impl fmt::Debug for IdentityCustodyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityCustodyProvider")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl IdentityCustodyProvider {
    /// Wraps an explicit 32-byte `Zeroizing` seed, rejecting all-zero seeds fail-closed.
    pub fn from_seed_bytes(
        seed: Zeroizing<[u8; 32]>,
        source: IdentityCustodySource,
    ) -> Result<Self, WebMcpGateError> {
        if seed.iter().all(|&b| b == 0) {
            return Err(WebMcpGateError::AttestationError(
                "all-zero 32-byte master seed rejected by IdentityCustodyProvider".to_string(),
            ));
        }
        Ok(Self {
            master_seed: seed,
            source,
        })
    }

    /// Generates a fresh 256-bit OS CSPRNG master seed via `getrandom` inside `Zeroizing<[u8; 32]>`.
    pub fn from_csprng() -> Result<Self, WebMcpGateError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(&mut *seed).map_err(|e| {
            WebMcpGateError::AttestationError(format!("OS CSPRNG getrandom failed: {e}"))
        })?;
        Self::from_seed_bytes(seed, IdentityCustodySource::EphemeralBootCsprng)
    }

    /// Parses a 64-character hex master seed into `Zeroizing<[u8; 32]>` without leaking plaintext copies.
    pub fn from_hex_seed(
        raw_hex: &str,
        source: IdentityCustodySource,
    ) -> Result<Self, WebMcpGateError> {
        let trimmed = raw_hex.trim();
        if trimmed.len() != 64 {
            return Err(WebMcpGateError::AttestationError(format!(
                "hex master seed must be exactly 64 hex chars (got {})",
                trimmed.len()
            )));
        }
        let mut seed = Zeroizing::new([0_u8; 32]);
        hex::decode_to_slice(trimmed, &mut *seed).map_err(|e| {
            WebMcpGateError::AttestationError(format!("invalid hex in master seed: {e}"))
        })?;
        Self::from_seed_bytes(seed, source)
    }

    /// Loads a 32-byte raw binary or 64-character hex master seed from a regular non-symlink file.
    pub fn from_key_file(path: &Path) -> Result<Self, WebMcpGateError> {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "failed to stat key file '{}': {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(WebMcpGateError::AttestationError(format!(
                "key file '{}' must be a regular non-symlink file",
                path.display()
            )));
        }
        let raw_bytes = Zeroizing::new(fs::read(path).map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "failed reading key file '{}': {e}",
                path.display()
            ))
        })?);

        if raw_bytes.len() == 32 {
            let mut seed = Zeroizing::new([0_u8; 32]);
            seed.copy_from_slice(&raw_bytes);
            return Self::from_seed_bytes(seed, IdentityCustodySource::KeyFile);
        }

        let as_utf8 = core::str::from_utf8(&raw_bytes).map_err(|_| {
            WebMcpGateError::AttestationError(
                "key file must contain either 32 raw bytes or 64 UTF-8 hex characters".to_string(),
            )
        })?;
        Self::from_hex_seed(as_utf8, IdentityCustodySource::KeyFile)
    }

    /// Loads custody from `WEBMCP_GATE_KEY_FILE`, else `WEBMCP_GATE_KEY_HEX`, else mints a per-boot
    /// 256-bit `getrandom` CSPRNG seed (failing closed if either env var is set to an invalid value).
    pub fn from_env_or_csprng() -> Result<Self, WebMcpGateError> {
        if let Some(os_file) = std::env::var_os("WEBMCP_GATE_KEY_FILE") {
            let file_str = os_file.into_string().map_err(|_| {
                WebMcpGateError::AttestationError(
                    "WEBMCP_GATE_KEY_FILE contains invalid UTF-8".to_string(),
                )
            })?;
            return Self::from_key_file(Path::new(&file_str));
        }
        if let Some(os_hex) = std::env::var_os("WEBMCP_GATE_KEY_HEX") {
            let hex_str = Zeroizing::new(os_hex.into_string().map_err(|_| {
                WebMcpGateError::AttestationError(
                    "WEBMCP_GATE_KEY_HEX contains invalid UTF-8".to_string(),
                )
            })?);
            return Self::from_hex_seed(&hex_str, IdentityCustodySource::EnvHex);
        }
        Self::from_csprng()
    }

    #[must_use]
    pub const fn source(&self) -> IdentityCustodySource {
        self.source
    }

    /// Derives a scoped [`Ed25519Identity`] for `agent_id` under `domain_context`.
    pub fn derive_scoped_identity(
        &self,
        domain_context: &str,
        agent_id: &PrincipalId,
    ) -> Result<Ed25519Identity, WebMcpGateError> {
        Ed25519Identity::try_derive_scoped(domain_context, agent_id, &*self.master_seed)
    }
}

/// Splits a 3-segment compact or detached JWS (`<hdr>.<mid>.<sig>`), enforcing that header and
/// signature segments are non-empty.
pub(crate) fn split_jws_three_parts(jws: &str) -> Result<(&str, &str, &str), WebMcpGateError> {
    let mut parts = jws.split('.');
    let (Some(hdr), Some(mid), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(WebMcpGateError::AttestationError(
            "JWS must contain exactly 3 dot-separated segments".to_string(),
        ));
    };
    if hdr.is_empty() || sig.is_empty() {
        return Err(WebMcpGateError::AttestationError(
            "JWS header and signature segments must be non-empty".to_string(),
        ));
    }
    Ok((hdr, mid, sig))
}

/// Decodes a base64url-encoded JWS segment as strict RFC 7493 I-JSON and deserializes `T`.
pub(crate) fn decode_jws_ijson_segment<T: serde::de::DeserializeOwned>(
    b64_segment: &str,
    context: &str,
) -> Result<T, WebMcpGateError> {
    let bytes = base64url_decode(b64_segment)?;
    let val = crate::jcs::parse_strict_ijson_slice(&bytes, crate::jcs::MAX_JCS_DEPTH)
        .map_err(|e| WebMcpGateError::AttestationError(format!("invalid {context} JSON: {e}")))?;
    serde_json::from_value(val)
        .map_err(|e| WebMcpGateError::AttestationError(format!("invalid {context} JSON: {e}")))
}

/// Encodes `attachment` as `base64url(JCS(attachment))` and inserts it into the empty middle
/// segment of a detached JWS (`<hdr>..<sig>` -> `<hdr>.<mid>.<sig>`).
pub(crate) fn attach_middle_jws_segment<T: Serialize>(
    detached_jws: &str,
    attachment: &T,
) -> Result<String, WebMcpGateError> {
    let (hdr, mid, sig) = split_jws_three_parts(detached_jws)?;
    if !mid.is_empty() {
        return Err(WebMcpGateError::AttestationError(
            "expected detached JWS with empty payload segment prior to attachment".to_string(),
        ));
    }
    let encoded_mid = base64url_encode(&canonicalize_jcs(attachment)?);
    Ok(format!("{hdr}.{encoded_mid}.{sig}"))
}

/// Strips the middle segment from a 3-part JWS (`<hdr>.<mid>.<sig>` -> `<hdr>..<sig>`) for
/// detached-payload verification.
pub(crate) fn strip_middle_jws_segment(jws: &str) -> Result<String, WebMcpGateError> {
    let (hdr, _, sig) = split_jws_three_parts(jws)?;
    Ok(format!("{hdr}..{sig}"))
}

/// Verifies an RFC 7515 Appendix F detached-payload JWS (`<b64url_header>..<b64url_sig>`) over the
/// RFC 8785 JCS canonicalization of `payload` against `expected_vk_bytes` using strict Ed25519
/// verification (`verify_strict`).
///
/// Prefer [`verify_detached_jws_with_typ`] in `v0.4.0` callers to enforce RFC 8725 §3.11 `typ`
/// domain separation (`RT-30`).
pub fn verify_detached_jws<T: Serialize + ?Sized>(
    detached_jws: &str,
    payload: &T,
    expected_vk_bytes: &[u8; 32],
) -> Result<JwsHeader, WebMcpGateError> {
    let (b64_header, middle, b64_sig) = split_jws_three_parts(detached_jws)?;
    if !middle.is_empty() {
        return Err(WebMcpGateError::AttestationError(
            "detached JWS must have non-empty header/signature and an empty payload segment"
                .to_string(),
        ));
    }

    let header: JwsHeader = decode_jws_ijson_segment(b64_header, "detached JWS header")?;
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
    if verifying_key.is_weak() {
        return Err(WebMcpGateError::AttestationError(
            "rejected small-order / weak Ed25519 verifying key".to_string(),
        ));
    }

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

/// Verifies a detached-payload Ed25519 JWS AND enforces exact RFC 8725 §3.11 JOSE `typ` matching
/// against `expected_typ` (`RT-30`, `RT-45`).
pub fn verify_detached_jws_with_typ<T: Serialize + ?Sized>(
    detached_jws: &str,
    payload: &T,
    expected_vk_bytes: &[u8; 32],
    expected_typ: JwsArtifactTyp,
) -> Result<JwsHeader, WebMcpGateError> {
    let header = verify_detached_jws(detached_jws, payload, expected_vk_bytes)?;
    if header.typ.as_deref() != Some(expected_typ.as_str()) {
        return Err(WebMcpGateError::JwsTypMismatch {
            expected: expected_typ.as_str().to_string(),
            actual: header.typ,
        });
    }
    Ok(header)
}

/// Verifies a detached-payload Ed25519 JWS, enforces exact RFC 8725 §3.11 JOSE `typ` matching
/// against `expected_typ`, and enforces exact JOSE `kid` matching against `expected_kid`.
pub fn verify_detached_jws_with_typ_and_kid<T: Serialize + ?Sized>(
    detached_jws: &str,
    payload: &T,
    expected_vk_bytes: &[u8; 32],
    expected_typ: JwsArtifactTyp,
    expected_kid: &str,
) -> Result<JwsHeader, WebMcpGateError> {
    let header =
        verify_detached_jws_with_typ(detached_jws, payload, expected_vk_bytes, expected_typ)?;
    if header.kid != expected_kid {
        return Err(WebMcpGateError::AttestationError(format!(
            "JWS header kid '{}' does not match expected kid '{}'",
            header.kid, expected_kid
        )));
    }
    Ok(header)
}

/// Principal-bound FIDO2/WebAuthn hardware passkey registration record (`RT2-12`).
///
/// Enforces cryptographic key separation between software HITL UI surface keys and hardware
/// authenticator passkey verifying keys, pinning `credential_id`, `approver_id`,
/// `buyer_company_id`, `rp_id`, and `verifying_key` so compromised software surface keys cannot
/// forge `UV=1` hardware passkey assertions or rotate arbitrary `credential_id`s to bypass
/// monotonic `signCount` replay protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebAuthnPasskeyRecord {
    #[serde(alias = "credential_id")]
    pub credential_id: String,
    #[serde(alias = "approver_id")]
    pub approver_id: String,
    #[serde(alias = "buyer_company_id")]
    pub buyer_company_id: CompanyId,
    #[serde(alias = "rp_id")]
    pub rp_id: String,
    #[serde(alias = "verifying_key")]
    pub verifying_key: [u8; 32],
}

impl WebAuthnPasskeyRecord {
    /// Constructs and validates a [`WebAuthnPasskeyRecord`] from raw `credential_id` bytes and an
    /// Ed25519 hardware passkey identity (`RT2-12`).
    pub fn from_identity(
        credential_id_raw: &[u8],
        approver_id: impl Into<String>,
        buyer_company_id: CompanyId,
        rp_id: impl Into<String>,
        passkey_identity: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let rec = Self {
            credential_id: base64url_encode(credential_id_raw),
            approver_id: approver_id.into(),
            buyer_company_id,
            rp_id: rp_id.into(),
            verifying_key: passkey_identity.verifying_key_bytes(),
        };
        rec.validate()?;
        Ok(rec)
    }

    /// Validates `credential_id` base64url bounds (`1..=256` decoded bytes), trimmed `approver_id`,
    /// canonical lowercase `rp_id` hostname, and non-weak Ed25519 `verifying_key` (`RT2-12`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.credential_id.is_empty()
            || self.credential_id != self.credential_id.trim()
            || self
                .credential_id
                .chars()
                .any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err(WebMcpGateError::AttestationError(
                "WebAuthnPasskeyRecord credential_id must be trimmed non-empty base64url"
                    .to_string(),
            ));
        }
        let decoded_cred = base64url_decode(&self.credential_id)?;
        if decoded_cred.is_empty() || decoded_cred.len() > 256 {
            return Err(WebMcpGateError::AttestationError(
                "WebAuthnPasskeyRecord credential_id decoded length must be 1..=256 bytes"
                    .to_string(),
            ));
        }
        if self.approver_id.is_empty()
            || self.approver_id != self.approver_id.trim()
            || self.approver_id.len() > 128
            || self.approver_id.chars().any(char::is_control)
        {
            return Err(WebMcpGateError::AttestationError(
                "WebAuthnPasskeyRecord approver_id must be 1..=128 trimmed printable chars"
                    .to_string(),
            ));
        }
        if self.rp_id.is_empty()
            || self.rp_id != self.rp_id.trim()
            || self.rp_id.contains('/')
            || self.rp_id.contains(':')
            || self.rp_id != self.rp_id.to_ascii_lowercase()
        {
            return Err(WebMcpGateError::AttestationError(format!(
                "WebAuthnPasskeyRecord rp_id '{}' must be a canonical lowercase hostname without scheme or port",
                self.rp_id
            )));
        }
        let parsed = CanonicalOrigin::parse(&format!("https://{}", self.rp_id))?;
        if parsed.host() != self.rp_id {
            return Err(WebMcpGateError::AttestationError(format!(
                "WebAuthnPasskeyRecord rp_id '{}' failed canonical host parity",
                self.rp_id
            )));
        }
        let vk = VerifyingKey::from_bytes(&self.verifying_key).map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "invalid WebAuthnPasskeyRecord Ed25519 verifying_key: {e}"
            ))
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::AttestationError(
                "rejected weak WebAuthnPasskeyRecord Ed25519 public key".to_string(),
            ));
        }
        Ok(())
    }

    /// Enforces strict cryptographic key separation between this hardware passkey and a software
    /// HITL UI surface verifying key (`passkey_vk != hitl_surface_vk`, `RT2-12`).
    pub fn validate_separated_from_surface(
        &self,
        hitl_surface_vk: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        self.validate()?;
        if &self.verifying_key == hitl_surface_vk {
            return Err(WebMcpGateError::AttestationError(
                "WebAuthnPasskeyRecord key-confusion rejected: hardware passkey verifying_key must be distinct from software HITL surface verifying_key (RT2-12)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

