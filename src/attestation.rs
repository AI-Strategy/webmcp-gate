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
use crate::types::{BoundedLruMap, CanonicalHex64, PrincipalId};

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

// ============================================================================
// 1. Sequenced WORM `SignedAuditReceipt` & Anchored Chain Verification (`RT-31`)
// ============================================================================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedReceiptHashClaims<'a> {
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
struct SignedReceiptJwsClaims<'a> {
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

// ============================================================================
// 2. RFC 9162 Domain-Separated BLAKE3 Merkle-WORM Transparency Log (`SOTA-11`)
// ============================================================================

/// Computes the RFC 9162 §2.1 domain-separated leaf hash `BLAKE3(0x00 || leaf_bytes)`.
#[must_use]
pub fn merkle_leaf_hash_blake3(leaf_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(leaf_bytes);
    *hasher.finalize().as_bytes()
}

/// Computes the RFC 9162 §2.1 domain-separated internal node hash `BLAKE3(0x01 || left || right)`.
#[must_use]
pub fn merkle_node_hash_blake3(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Computes the canonical RFC 9162 leaf hash for a [`SignedAuditReceipt`] over its 32-byte
/// decoded `receipt_blake3_hex`.
pub fn merkle_leaf_hash_for_receipt(
    receipt: &SignedAuditReceipt,
) -> Result<[u8; 32], WebMcpGateError> {
    let digest = CanonicalHex64::parse(&receipt.receipt_blake3_hex)?;
    Ok(merkle_leaf_hash_blake3(&digest.to_bytes()))
}

const fn largest_power_of_two_less_than(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let prev = n - 1;
    1_usize << ((usize::BITS - 1) - prev.leading_zeros())
}

fn compute_mth_from_leaf_hashes(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => *blake3::hash(&[]).as_bytes(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = compute_mth_from_leaf_hashes(&leaves[..k]);
            let right = compute_mth_from_leaf_hashes(&leaves[k..]);
            merkle_node_hash_blake3(&left, &right)
        }
    }
}

fn build_inclusion_audit_path(m: usize, leaves: &[[u8; 32]], out: &mut Vec<CanonicalHex64>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        build_inclusion_audit_path(m, &leaves[..k], out);
        let right_root = compute_mth_from_leaf_hashes(&leaves[k..]);
        out.push(CanonicalHex64::from_bytes(&right_root));
    } else {
        build_inclusion_audit_path(m - k, &leaves[k..], out);
        let left_root = compute_mth_from_leaf_hashes(&leaves[..k]);
        out.push(CanonicalHex64::from_bytes(&left_root));
    }
}

fn build_consistency_subproof(
    m: usize,
    leaves: &[[u8; 32]],
    is_complete_subtree: bool,
    out: &mut Vec<CanonicalHex64>,
) {
    let n = leaves.len();
    if m == n {
        if !is_complete_subtree {
            let sub_root = compute_mth_from_leaf_hashes(leaves);
            out.push(CanonicalHex64::from_bytes(&sub_root));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        build_consistency_subproof(m, &leaves[..k], is_complete_subtree, out);
        let right_root = compute_mth_from_leaf_hashes(&leaves[k..]);
        out.push(CanonicalHex64::from_bytes(&right_root));
    } else {
        build_consistency_subproof(m - k, &leaves[k..], false, out);
        let left_root = compute_mth_from_leaf_hashes(&leaves[..k]);
        out.push(CanonicalHex64::from_bytes(&left_root));
    }
}

fn verify_consistency_subproof<'a, I>(
    m: usize,
    n: usize,
    is_complete_subtree: bool,
    old_root: &[u8; 32],
    proof_iter: &mut I,
) -> Result<([u8; 32], [u8; 32]), WebMcpGateError>
where
    I: Iterator<Item = &'a CanonicalHex64>,
{
    if m == n {
        if is_complete_subtree {
            return Ok((*old_root, *old_root));
        }
        let node = proof_iter.next().ok_or_else(|| {
            WebMcpGateError::WormChainIntegrityError(
                "truncated Merkle consistency proof".to_string(),
            )
        })?;
        let bytes = node.to_bytes();
        return Ok((bytes, bytes));
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        let (old_sub, new_left) =
            verify_consistency_subproof(m, k, is_complete_subtree, old_root, proof_iter)?;
        let right_node = proof_iter.next().ok_or_else(|| {
            WebMcpGateError::WormChainIntegrityError(
                "truncated Merkle consistency proof (missing right sibling)".to_string(),
            )
        })?;
        let right_bytes = right_node.to_bytes();
        Ok((old_sub, merkle_node_hash_blake3(&new_left, &right_bytes)))
    } else {
        let (old_right, new_right) =
            verify_consistency_subproof(m - k, n - k, false, old_root, proof_iter)?;
        let left_node = proof_iter.next().ok_or_else(|| {
            WebMcpGateError::WormChainIntegrityError(
                "truncated Merkle consistency proof (missing left sibling)".to_string(),
            )
        })?;
        let left_bytes = left_node.to_bytes();
        Ok((
            merkle_node_hash_blake3(&left_bytes, &old_right),
            merkle_node_hash_blake3(&left_bytes, &new_right),
        ))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedWormCheckpointClaims<'a> {
    log_origin: &'a str,
    tree_size: u64,
    root_blake3_hex: &'a CanonicalHex64,
    head_receipt_hash: Option<&'a CanonicalHex64>,
    issued_at_unix: u64,
    signer_kid: &'a str,
}

/// Signed C2SP `tlog-checkpoint`-style Merkle-WORM transparency checkpoint (`SOTA-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WormLogCheckpoint {
    pub log_origin: String,
    pub tree_size: u64,
    pub root_blake3_hex: CanonicalHex64,
    pub head_receipt_hash: Option<CanonicalHex64>,
    pub issued_at_unix: u64,
    pub signer_kid: String,
    pub ed25519_detached_jws: String,
}

impl WormLogCheckpoint {
    /// Verifies the checkpoint's detached Ed25519 JWS signature with explicit
    /// [`JwsArtifactTyp::WebMcpWormCheckpoint`] header typing.
    pub fn verify(&self, expected_vk_bytes: &[u8; 32]) -> Result<JwsHeader, WebMcpGateError> {
        if self.log_origin.trim().is_empty() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "WormLogCheckpoint log_origin must not be empty".to_string(),
            ));
        }
        if (self.tree_size == 0) != self.head_receipt_hash.is_none() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "WormLogCheckpoint tree_size/head_receipt_hash presence mismatch".to_string(),
            ));
        }
        let claims = UnsignedWormCheckpointClaims {
            log_origin: &self.log_origin,
            tree_size: self.tree_size,
            root_blake3_hex: &self.root_blake3_hex,
            head_receipt_hash: self.head_receipt_hash.as_ref(),
            issued_at_unix: self.issued_at_unix,
            signer_kid: &self.signer_kid,
        };
        verify_detached_jws_with_typ_and_kid(
            &self.ed25519_detached_jws,
            &claims,
            expected_vk_bytes,
            JwsArtifactTyp::WebMcpWormCheckpoint,
            &self.signer_kid,
        )
        .map_err(|e| match e {
            WebMcpGateError::JwsTypMismatch { .. } => e,
            other => WebMcpGateError::WormChainIntegrityError(format!(
                "checkpoint JWS verification failed: {other}"
            )),
        })
    }
}

/// $O(\log N)$ RFC 9162 Merkle audit path proving receipt inclusion in a [`WormLogCheckpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerkleInclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub audit_path: Vec<CanonicalHex64>,
}

/// $O(\log N)$ RFC 9162 Merkle consistency proof proving an older [`WormLogCheckpoint`] is an
/// append-only prefix of a newer [`WormLogCheckpoint`] (non-equivocation, `SOTA-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerkleConsistencyProof {
    pub older_tree_size: u64,
    pub newer_tree_size: u64,
    pub subproof: Vec<CanonicalHex64>,
}

/// Append-only RFC 9162 BLAKE3 Merkle-WORM transparency log (`SOTA-11`, `RT-31`).
#[derive(Debug, Clone)]
pub struct CheckpointedMerkleWormLog {
    log_origin: String,
    receipts: Vec<SignedAuditReceipt>,
    leaf_hashes: Vec<[u8; 32]>,
}

impl CheckpointedMerkleWormLog {
    /// Initializes an empty transparency log identified by `log_origin`.
    #[must_use]
    pub fn new(log_origin: impl Into<String>) -> Self {
        Self {
            log_origin: log_origin.into(),
            receipts: Vec::new(),
            leaf_hashes: Vec::new(),
        }
    }

    #[must_use]
    pub fn log_origin(&self) -> &str {
        &self.log_origin
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.receipts.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.receipts.is_empty()
    }

    #[must_use]
    pub fn tree_size(&self) -> u64 {
        u64::try_from(self.leaf_hashes.len()).unwrap_or(u64::MAX)
    }

    #[must_use]
    pub fn receipts(&self) -> &[SignedAuditReceipt] {
        &self.receipts
    }

    /// Returns `"blake3:<head_receipt_blake3_hex>"` of the latest appended receipt, or `None` at genesis.
    #[must_use]
    pub fn head_worm_chain_hash(&self) -> Option<String> {
        self.receipts
            .last()
            .map(SignedAuditReceipt::worm_chain_hash)
    }

    /// Computes the current 32-byte RFC 9162 BLAKE3 Merkle root.
    #[must_use]
    pub fn root_hash(&self) -> [u8; 32] {
        compute_mth_from_leaf_hashes(&self.leaf_hashes)
    }

    /// Returns the current 64-character lowercase hex RFC 9162 BLAKE3 Merkle root.
    #[must_use]
    pub fn root_hex(&self) -> CanonicalHex64 {
        CanonicalHex64::from_bytes(&self.root_hash())
    }

    /// Seals, signs, and appends the next sequenced production [`SignedAuditReceipt`] to the log.
    #[allow(clippy::too_many_arguments)]
    pub fn append_json_and_sign<T: Serialize + ?Sized>(
        &mut self,
        operation: &str,
        caller_id: &str,
        origin: &str,
        tool_name: Option<&str>,
        read_only_only_mvp: bool,
        admitted: bool,
        payload: &T,
        issued_at_unix: u64,
        signer: &Ed25519Identity,
    ) -> Result<SignedAuditReceipt, WebMcpGateError> {
        if let Some(last) = self.receipts.last()
            && issued_at_unix < last.issued_at_unix
        {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "non-monotonic issued_at_unix {} < previous {}",
                issued_at_unix, last.issued_at_unix
            )));
        }
        let seq = self.tree_size();
        let prev_hash = self.head_worm_chain_hash();
        let receipt = SignedAuditReceipt::seal_json_and_sign_sequenced(
            seq,
            issued_at_unix,
            operation,
            caller_id,
            origin,
            tool_name,
            read_only_only_mvp,
            admitted,
            payload,
            prev_hash,
            signer,
        )?;
        let leaf = merkle_leaf_hash_for_receipt(&receipt)?;
        self.leaf_hashes.push(leaf);
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }

    /// Verifies `receipt` (`WebMcpAuditReceipt`, contiguous `seq`, `previous_receipt_hash`,
    /// monotonic `issued_at_unix`) against `expected_vk_bytes` and appends it to the log.
    pub fn append_verified_receipt(
        &mut self,
        receipt: SignedAuditReceipt,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<u64, WebMcpGateError> {
        receipt.verify_with_typ(expected_vk_bytes, JwsArtifactTyp::WebMcpAuditReceipt)?;
        let expected_seq = self.tree_size();
        if receipt.seq != expected_seq {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "cannot append receipt seq={} to log of size {expected_seq}",
                receipt.seq
            )));
        }
        let expected_prev = self.head_worm_chain_hash();
        if receipt.previous_receipt_hash != expected_prev {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "receipt previous_receipt_hash {:?} does not match log head {:?}",
                receipt.previous_receipt_hash, expected_prev
            )));
        }
        if let Some(last) = self.receipts.last()
            && receipt.issued_at_unix < last.issued_at_unix
        {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "non-monotonic receipt timestamp rejected by Merkle-WORM log".to_string(),
            ));
        }

        let leaf = merkle_leaf_hash_for_receipt(&receipt)?;
        self.leaf_hashes.push(leaf);
        self.receipts.push(receipt);
        Ok(expected_seq)
    }

    /// Emits a signed [`WormLogCheckpoint`] (`JwsArtifactTyp::WebMcpWormCheckpoint`) over the
    /// current Merkle tree state.
    pub fn issue_checkpoint(
        &self,
        issued_at_unix: u64,
        signer: &Ed25519Identity,
    ) -> Result<WormLogCheckpoint, WebMcpGateError> {
        if self.log_origin.trim().is_empty() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "log_origin must not be empty when issuing checkpoint".to_string(),
            ));
        }
        let tree_size = self.tree_size();
        let root_blake3_hex = self.root_hex();
        let head_receipt_hash = match self.receipts.last() {
            Some(r) => Some(CanonicalHex64::parse(&r.receipt_blake3_hex)?),
            None => None,
        };
        let signer_kid = signer.kid().to_string();

        let claims = UnsignedWormCheckpointClaims {
            log_origin: &self.log_origin,
            tree_size,
            root_blake3_hex: &root_blake3_hex,
            head_receipt_hash: head_receipt_hash.as_ref(),
            issued_at_unix,
            signer_kid: &signer_kid,
        };
        let ed25519_detached_jws =
            signer.sign_detached_jws_typed(&claims, JwsArtifactTyp::WebMcpWormCheckpoint)?;

        Ok(WormLogCheckpoint {
            log_origin: self.log_origin.clone(),
            tree_size,
            root_blake3_hex,
            head_receipt_hash,
            issued_at_unix,
            signer_kid,
            ed25519_detached_jws,
        })
    }

    /// Builds an $O(\log N)$ RFC 9162 Merkle inclusion proof for `leaf_index` against the current tree.
    pub fn build_inclusion_proof(
        &self,
        leaf_index: u64,
    ) -> Result<MerkleInclusionProof, WebMcpGateError> {
        let n = self.leaf_hashes.len();
        let idx = usize::try_from(leaf_index).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("leaf_index exceeds usize".to_string())
        })?;
        if idx >= n {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "leaf_index {leaf_index} out of bounds for tree_size {n}"
            )));
        }
        let mut audit_path = Vec::new();
        build_inclusion_audit_path(idx, &self.leaf_hashes, &mut audit_path);
        Ok(MerkleInclusionProof {
            leaf_index,
            tree_size: self.tree_size(),
            audit_path,
        })
    }

    /// Builds an $O(\log N)$ RFC 9162 prefix consistency proof from `older_tree_size` to `self.tree_size()`.
    pub fn build_consistency_proof(
        &self,
        older_tree_size: u64,
    ) -> Result<MerkleConsistencyProof, WebMcpGateError> {
        let newer_tree_size = self.tree_size();
        if older_tree_size > newer_tree_size {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "older_tree_size ({older_tree_size}) exceeds current tree_size ({newer_tree_size})"
            )));
        }
        let mut subproof = Vec::new();
        if older_tree_size > 0 && older_tree_size < newer_tree_size {
            let m = usize::try_from(older_tree_size).map_err(|_| {
                WebMcpGateError::WormChainIntegrityError(
                    "older_tree_size exceeds usize".to_string(),
                )
            })?;
            build_consistency_subproof(m, &self.leaf_hashes, true, &mut subproof);
        }
        Ok(MerkleConsistencyProof {
            older_tree_size,
            newer_tree_size,
            subproof,
        })
    }

    /// Verifies $O(\log N)$ inclusion of `receipt` inside a signed [`WormLogCheckpoint`] (`SOTA-11`).
    pub fn verify_receipt_inclusion(
        receipt: &SignedAuditReceipt,
        proof: &MerkleInclusionProof,
        checkpoint: &WormLogCheckpoint,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        checkpoint.verify(expected_vk_bytes)?;
        receipt.verify_with_typ(expected_vk_bytes, JwsArtifactTyp::WebMcpAuditReceipt)?;

        if proof.tree_size != checkpoint.tree_size || checkpoint.tree_size == 0 {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "inclusion proof tree_size mismatch or empty checkpoint".to_string(),
            ));
        }
        if proof.leaf_index >= proof.tree_size || receipt.seq != proof.leaf_index {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "inclusion proof leaf_index out of bounds or receipt.seq mismatch".to_string(),
            ));
        }

        let m = usize::try_from(proof.leaf_index).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("leaf_index exceeds usize".to_string())
        })?;
        let n = usize::try_from(proof.tree_size).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("tree_size exceeds usize".to_string())
        })?;

        let mut directions_is_right = Vec::new();
        let mut lo = 0_usize;
        let mut hi = n;
        while hi - lo > 1 {
            let k = largest_power_of_two_less_than(hi - lo);
            if m < lo + k {
                directions_is_right.push(false);
                hi = lo + k;
            } else {
                directions_is_right.push(true);
                lo += k;
            }
        }

        if directions_is_right.len() != proof.audit_path.len() {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "inclusion proof path length {} does not match expected tree depth {}",
                proof.audit_path.len(),
                directions_is_right.len()
            )));
        }

        let mut acc = merkle_leaf_hash_for_receipt(receipt)?;
        for (&is_right, sibling_hex) in directions_is_right.iter().rev().zip(&proof.audit_path) {
            let sibling = sibling_hex.to_bytes();
            acc = if is_right {
                merkle_node_hash_blake3(&sibling, &acc)
            } else {
                merkle_node_hash_blake3(&acc, &sibling)
            };
        }

        if acc != checkpoint.root_blake3_hex.to_bytes() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "Merkle inclusion proof reconstructed root does not match signed checkpoint"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Verifies that `older` is an append-only prefix of `newer` (non-equivocation, `SOTA-11`).
    pub fn verify_checkpoint_consistency(
        older: &WormLogCheckpoint,
        newer: &WormLogCheckpoint,
        proof: &MerkleConsistencyProof,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        older.verify(expected_vk_bytes)?;
        newer.verify(expected_vk_bytes)?;

        if older.log_origin != newer.log_origin {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "checkpoint log_origin mismatch".to_string(),
            ));
        }
        if older.tree_size != proof.older_tree_size || newer.tree_size != proof.newer_tree_size {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "consistency proof tree sizes do not match checkpoints".to_string(),
            ));
        }
        if older.tree_size > newer.tree_size || newer.issued_at_unix < older.issued_at_unix {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "checkpoint tree_size or issued_at_unix regression detected".to_string(),
            ));
        }

        if older.tree_size == 0 {
            if !proof.subproof.is_empty()
                || older.root_blake3_hex.to_bytes() != *blake3::hash(&[]).as_bytes()
            {
                return Err(WebMcpGateError::WormChainIntegrityError(
                    "invalid empty-tree checkpoint consistency proof".to_string(),
                ));
            }
            return Ok(());
        }

        if older.tree_size == newer.tree_size {
            if !proof.subproof.is_empty() || older.root_blake3_hex != newer.root_blake3_hex {
                return Err(WebMcpGateError::WormChainIntegrityError(
                    "equivocating checkpoints detected at identical tree_size".to_string(),
                ));
            }
            return Ok(());
        }

        let m = usize::try_from(older.tree_size).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("older_tree_size exceeds usize".to_string())
        })?;
        let n = usize::try_from(newer.tree_size).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("newer_tree_size exceeds usize".to_string())
        })?;

        let old_root_bytes = older.root_blake3_hex.to_bytes();
        let mut iter = proof.subproof.iter();
        let (rec_old, rec_new) =
            verify_consistency_subproof(m, n, true, &old_root_bytes, &mut iter)?;
        if iter.next().is_some() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "trailing extra nodes in Merkle consistency proof".to_string(),
            ));
        }
        if rec_old != old_root_bytes || rec_new != newer.root_blake3_hex.to_bytes() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "Merkle consistency proof root mismatch (split-view equivocation detected)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

// ============================================================================
// 3. RFC 9449 OAuth 2.0 DPoP & RFC 7638 Ed25519 JWK Thumbprint (`SOTA-09`)
// ============================================================================

/// RFC 8037 `OKP` Ed25519 public JWK representation (fields ordered lexicographically for
/// direct RFC 7638 §3.1 JWK Thumbprint JCS serialization: `crv`, `kty`, `x`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ed25519PublicJwk {
    pub crv: String,
    pub kty: String,
    pub x: String,
}

impl Ed25519PublicJwk {
    /// Constructs an RFC 8037 `OKP` public JWK from a 32-byte compressed Ed25519 verifying key.
    #[must_use]
    pub fn from_verifying_key_bytes(vk_bytes: &[u8; 32]) -> Self {
        Self {
            crv: "Ed25519".to_string(),
            kty: "OKP".to_string(),
            x: base64url_encode(vk_bytes),
        }
    }

    /// Validates `"kty": "OKP"`, `"crv": "Ed25519"`, decodes `x`, and rejects weak Ed25519 keys.
    pub fn to_verified_key_bytes(&self) -> Result<[u8; 32], WebMcpGateError> {
        if self.kty != "OKP" || self.crv != "Ed25519" {
            return Err(WebMcpGateError::DpopVerificationFailed(format!(
                "DPoP header JWK requires kty='OKP' and crv='Ed25519' (got kty='{}', crv='{}')",
                self.kty, self.crv
            )));
        }
        let decoded = base64url_decode(&self.x)
            .map_err(|e| WebMcpGateError::DpopVerificationFailed(format!("invalid JWK x: {e}")))?;
        let vk_bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
            WebMcpGateError::DpopVerificationFailed(format!(
                "invalid Ed25519 JWK x byte length {} (expected 32)",
                decoded.len()
            ))
        })?;
        let vk = VerifyingKey::from_bytes(&vk_bytes).map_err(|e| {
            WebMcpGateError::DpopVerificationFailed(format!("invalid Ed25519 public key: {e}"))
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::DpopVerificationFailed(
                "rejected small-order / weak Ed25519 public key in DPoP JWK".to_string(),
            ));
        }
        Ok(vk_bytes)
    }
}

/// Protected JOSE header for RFC 9449 DPoP compact JWS proofs (`typ = "dpop+jwt"`, `alg = "EdDSA"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopJwsHeader {
    pub alg: String,
    pub typ: String,
    pub jwk: Ed25519PublicJwk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// RFC 9449 §4.2 OAuth 2.0 Demonstrating Proof-of-Possession (DPoP) JWT payload claims (`SOTA-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopProofClaims {
    /// Unique identifier for the DPoP proof JWT (anti-replay).
    pub jti: String,
    /// Case-sensitive HTTP method (`"POST"`, `"GET"`, etc.).
    pub htm: String,
    /// HTTP target URI (`scheme://host[:port]/path`, strictly without query or fragment).
    pub htu: String,
    /// Creation timestamp (seconds since UNIX epoch).
    pub iat: u64,
    /// Base64url-encoded SHA-256 hash of the ASCII access token (`RFC 9449 §4.2`), when bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
    /// Optional server-provided DPoP-Nonce value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Verified sender-constrained DPoP output binding an Ed25519 key and its RFC 7638 `jkt` thumbprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDpopProof {
    pub jkt: String,
    pub verifying_key_bytes: [u8; 32],
    pub claims: DpopProofClaims,
}

/// Computes the RFC 7638 SHA-256 `BASE64URL` JWK Thumbprint (`cnf.jkt`) for a 32-byte Ed25519
/// public verifying key over `{"crv":"Ed25519","kty":"OKP","x":"<b64url>"}`.
pub fn compute_ed25519_jwk_thumbprint_rfc7638(
    verifying_key_bytes: &[u8; 32],
) -> Result<String, WebMcpGateError> {
    let jwk = Ed25519PublicJwk::from_verifying_key_bytes(verifying_key_bytes);
    let _ = jwk.to_verified_key_bytes()?;
    let canonical_jwk = canonicalize_jcs(&jwk)?;
    let digest = Sha256::digest(&canonical_jwk);
    Ok(base64url_encode(&digest))
}

/// Computes the RFC 9449 `ath` (`BASE64URL(SHA-256(ASCII(access_token)))`) claim for `access_token`.
#[must_use]
pub fn compute_dpop_access_token_hash(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    base64url_encode(&digest)
}

fn canonicalize_dpop_htu(raw_htu: &str) -> Result<String, WebMcpGateError> {
    if raw_htu.is_empty()
        || raw_htu != raw_htu.trim()
        || !raw_htu.is_ascii()
        || raw_htu
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'?' | b'#' | b'\\'))
    {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP 'htu' must be single-line ASCII without query ('?'), fragment ('#'), or backslashes"
                .to_string(),
        ));
    }
    let Some((scheme, rest)) = raw_htu.split_once("://") else {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP 'htu' must include 'scheme://authority'".to_string(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "unsupported DPoP 'htu' scheme '{scheme}'"
        )));
    }
    let (authority, path) = match rest.split_once('/') {
        Some((auth, tail)) => (auth, format!("/{tail}")),
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP 'htu' authority must be non-empty without userinfo".to_string(),
        ));
    }
    let scheme_low = scheme.to_ascii_lowercase();
    let mut auth_low = authority.to_ascii_lowercase();
    if scheme_low == "https"
        && let Some(stripped) = auth_low.strip_suffix(":443")
    {
        auth_low = stripped.to_string();
    } else if scheme_low == "http"
        && let Some(stripped) = auth_low.strip_suffix(":80")
    {
        auth_low = stripped.to_string();
    }
    Ok(format!("{scheme_low}://{auth_low}{path}"))
}

/// Signs an RFC 9449 DPoP compact JWS (`typ = "dpop+jwt"`, `alg = "EdDSA"`) embedding `signer`'s
/// public `OKP` JWK (`SOTA-09`).
pub fn sign_dpop_proof(
    signer: &Ed25519Identity,
    claims: &DpopProofClaims,
) -> Result<String, WebMcpGateError> {
    if claims.jti.trim().is_empty() || claims.jti.len() > 128 {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP 'jti' must be non-empty and <= 128 bytes".to_string(),
        ));
    }
    if claims.htm.trim().is_empty() || claims.htm != claims.htm.trim() {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP 'htm' must be non-empty without surrounding whitespace".to_string(),
        ));
    }
    let _ = canonicalize_dpop_htu(&claims.htu)?;

    let header = DpopJwsHeader {
        alg: "EdDSA".to_string(),
        typ: JwsArtifactTyp::DpopProof.as_str().to_string(),
        jwk: Ed25519PublicJwk::from_verifying_key_bytes(&signer.verifying_key_bytes()),
        kid: (!signer.kid.trim().is_empty()).then(|| signer.kid.clone()),
    };

    let b64_hdr = base64url_encode(&canonicalize_jcs(&header)?);
    let b64_claims = base64url_encode(&canonicalize_jcs(claims)?);
    let signing_input = format!("{b64_hdr}.{b64_claims}");
    let sig: Signature = signer.signing_key.sign(signing_input.as_bytes());
    let b64_sig = base64url_encode(&sig.to_bytes());
    Ok(format!("{signing_input}.{b64_sig}"))
}

/// Verifies an RFC 9449 DPoP compact JWS proof (`SOTA-09`), enforcing:
/// 1. Explicit JOSE `typ == "dpop+jwt"` ([`JwsArtifactTyp::DpopProof`]) and `alg == "EdDSA"`,
/// 2. Valid non-weak `OKP` Ed25519 public JWK and `verify_strict` signature over `<hdr>.<claims>`,
/// 3. Optional `cnf.jkt` RFC 7638 thumbprint binding (`expected_jkt`),
/// 4. Exact case-sensitive `htm` and canonical query/fragment-free `htu` matching,
/// 5. `iat` freshness within `now_unix +/- max_iat_window_secs`,
/// 6. SHA-256 `ath` access-token binding when `expected_access_token` is supplied, and
/// 7. Single-use `jti` anti-replay recording in `jti_replay_cache`.
#[allow(clippy::too_many_arguments)]
pub fn verify_dpop_proof(
    compact_dpop_jws: &str,
    expected_htm: &str,
    expected_htu: &str,
    expected_access_token: Option<&str>,
    expected_jkt: Option<&str>,
    now_unix: u64,
    max_iat_window_secs: u64,
    jti_replay_cache: &mut BoundedLruMap<String, u64>,
) -> Result<VerifiedDpopProof, WebMcpGateError> {
    let (b64_hdr, b64_claims, b64_sig) = split_jws_three_parts(compact_dpop_jws)
        .map_err(|e| WebMcpGateError::DpopVerificationFailed(e.to_string()))?;
    if b64_claims.is_empty() {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP compact JWS segments must all be non-empty".to_string(),
        ));
    }

    let header: DpopJwsHeader = decode_jws_ijson_segment(b64_hdr, "DPoP header")
        .map_err(|e| WebMcpGateError::DpopVerificationFailed(e.to_string()))?;
    if header.typ != JwsArtifactTyp::DpopProof.as_str() {
        return Err(WebMcpGateError::JwsTypMismatch {
            expected: JwsArtifactTyp::DpopProof.as_str().to_string(),
            actual: Some(header.typ),
        });
    }
    if header.alg != "EdDSA" {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "rejected DPoP alg '{}': strict 'EdDSA' required",
            header.alg
        )));
    }

    let vk_bytes = header.jwk.to_verified_key_bytes()?;
    let verifying_key = VerifyingKey::from_bytes(&vk_bytes).map_err(|e| {
        WebMcpGateError::DpopVerificationFailed(format!("invalid Ed25519 key: {e}"))
    })?;

    let sig_vec = base64url_decode(b64_sig).map_err(|e| {
        WebMcpGateError::DpopVerificationFailed(format!("signature base64url: {e}"))
    })?;
    let sig_bytes: [u8; 64] = sig_vec.as_slice().try_into().map_err(|_| {
        WebMcpGateError::DpopVerificationFailed(format!(
            "invalid Ed25519 DPoP signature length {} (expected 64)",
            sig_vec.len()
        ))
    })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let signing_input = format!("{b64_hdr}.{b64_claims}");
    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|e| {
            WebMcpGateError::DpopVerificationFailed(format!("DPoP Ed25519 signature invalid: {e}"))
        })?;

    let jkt = compute_ed25519_jwk_thumbprint_rfc7638(&vk_bytes)?;
    if let Some(exp_jkt) = expected_jkt
        && jkt != exp_jkt
    {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "DPoP JWK thumbprint '{jkt}' does not match bound cnf.jkt '{exp_jkt}'"
        )));
    }

    let claims: DpopProofClaims = decode_jws_ijson_segment(b64_claims, "DPoP claims")
        .map_err(|e| WebMcpGateError::DpopVerificationFailed(e.to_string()))?;

    if claims.jti.trim().is_empty() || claims.jti.len() > 128 || claims.jti != claims.jti.trim() {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP 'jti' must be non-empty trimmed ASCII <= 128 bytes".to_string(),
        ));
    }
    if claims.htm != expected_htm {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "DPoP 'htm' mismatch: expected '{expected_htm}', got '{}'",
            claims.htm
        )));
    }
    let claim_htu_norm = canonicalize_dpop_htu(&claims.htu)?;
    let expected_htu_norm = canonicalize_dpop_htu(expected_htu)?;
    if claim_htu_norm != expected_htu_norm {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "DPoP 'htu' mismatch: expected '{expected_htu_norm}', got '{claim_htu_norm}'"
        )));
    }

    let earliest_allowed = now_unix.saturating_sub(max_iat_window_secs);
    let latest_allowed = now_unix.saturating_add(max_iat_window_secs);
    if claims.iat < earliest_allowed || claims.iat > latest_allowed {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "DPoP 'iat' {} outside allowed freshness window [{earliest_allowed}, {latest_allowed}]",
            claims.iat
        )));
    }

    if let Some(token) = expected_access_token {
        let expected_ath = compute_dpop_access_token_hash(token);
        if claims.ath.as_deref() != Some(expected_ath.as_str()) {
            return Err(WebMcpGateError::DpopVerificationFailed(
                "DPoP 'ath' SHA-256 access-token binding mismatch".to_string(),
            ));
        }
    }

    if jti_replay_cache.contains_key_at(&claims.jti, now_unix) {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "replayed DPoP 'jti' '{}' rejected",
            claims.jti
        )));
    }
    jti_replay_cache.insert(claims.jti.clone(), claims.iat, now_unix);

    Ok(VerifiedDpopProof {
        jkt,
        verifying_key_bytes: vk_bytes,
        claims,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn prefixed_hashes_and_base64url_roundtrip_without_padding() -> Result<(), WebMcpGateError> {
        let data = b"webmcp-gate-v0.4.0-ap2-mandate";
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
    fn jws_artifact_typ_registry_enforces_18_distinct_domain_separators_rt30()
    -> Result<(), WebMcpGateError> {
        assert_eq!(JwsArtifactTyp::ALL.len(), 18);
        let signer = Ed25519Identity::try_from_secret_bytes(
            "vk:ed25519:typ-test",
            Zeroizing::new([0x37_u8; 32]),
        )?;
        let vk = signer.verifying_key_bytes();
        let payload = json!({"id": "artifact-1"});

        for (i, &typ_a) in JwsArtifactTyp::ALL.iter().enumerate() {
            assert_eq!(JwsArtifactTyp::from_typ_header(typ_a.as_str())?, typ_a);
            let jws = signer.sign_detached_jws_typed(&payload, typ_a)?;
            verify_detached_jws_with_typ(&jws, &payload, &vk, typ_a)?;

            let other = JwsArtifactTyp::ALL[(i + 1) % JwsArtifactTyp::ALL.len()];
            assert!(matches!(
                verify_detached_jws_with_typ(&jws, &payload, &vk, other),
                Err(WebMcpGateError::JwsTypMismatch { .. })
            ));
        }

        // Empty or whitespace typ rejected on sign.
        for bad_typ in [
            "",
            "   ",
            "ap2-mandate+jws ",
            " ap2-mandate+jws",
            "ap2 mandate",
        ] {
            assert!(
                signer
                    .sign_detached_jws_with_typ(&payload, bad_typ)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn hardened_zeroizing_key_custody_rejects_zero_and_short_seeds_rt44()
    -> Result<(), WebMcpGateError> {
        assert!(
            Ed25519Identity::try_from_secret_bytes("kid-1", Zeroizing::new([0_u8; 32])).is_err()
        );
        assert!(
            Ed25519Identity::try_from_secret_bytes("  ", Zeroizing::new([0x11_u8; 32])).is_err()
        );

        let pid = PrincipalId::parse("buyer-agent-01")?;
        assert!(
            Ed25519Identity::try_derive_scoped("webmcp-gate.v4", &pid, &[0x42_u8; 31]).is_err()
        );
        assert!(Ed25519Identity::try_derive_scoped("webmcp-gate.v4", &pid, &[0_u8; 32]).is_err());

        let custody = IdentityCustodyProvider::from_csprng()?;
        assert_eq!(custody.source(), IdentityCustodySource::EphemeralBootCsprng);
        assert!(!format!("{custody:?}").contains("master_seed"));
        let derived = custody.derive_scoped_identity("webmcp-gate.a2a.v4", &pid)?;
        assert!(derived.kid().starts_with("vk:ed25519:"));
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
        assert!(!format!("{buyer_a1:?}").contains("66"));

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

        let reordered_payload: serde_json::Value = serde_json::from_str(
            r#"{"currency":"USD","totalAmountMinor":25990.0,"stateVersion":1,"merchantOrigin":"https://shop.example.com","vct":"mandate.checkout.1"}"#,
        )
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let header =
            verify_detached_jws(&jws, &reordered_payload, &buyer_a1.verifying_key_bytes())?;
        assert_eq!(header.alg, "EdDSA");
        assert_eq!(header.kid, buyer_a1.kid());

        assert!(matches!(
            verify_detached_jws(&jws, &mandate_payload, &merchant.verifying_key_bytes()),
            Err(WebMcpGateError::AttestationError(_))
        ));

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
    fn anchored_worm_chain_rejects_empty_prefix_truncation_seq_gaps_and_sim_typ_rt31_rt45()
    -> Result<(), WebMcpGateError> {
        let gate_signer = Ed25519Identity::try_from_secret_bytes(
            "vk:ed25519:gate-01",
            Zeroizing::new([0x19_u8; 32]),
        )?;
        let vk = gate_signer.verifying_key_bytes();

        // Empty slice MUST fail closed!
        assert!(matches!(
            verify_worm_receipt_chain_anchored(&[], WormChainAnchor::Genesis, &vk),
            Err(WebMcpGateError::WormChainIntegrityError(_))
        ));

        let r0 = SignedAuditReceipt::seal_json_and_sign_sequenced(
            0,
            1_700_000_000,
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
        let r1 = SignedAuditReceipt::seal_json_and_sign_sequenced(
            1,
            1_700_000_010,
            "invoke_gated_sales_tool",
            "sales_buyer_agent",
            "https://seller.example.com",
            Some("complete_checkout"),
            false,
            true,
            &json!({"orderId": "ORD-9001", "amountMinor": 4900}),
            Some(r0.worm_chain_hash()),
            &gate_signer,
        )?;

        verify_worm_receipt_chain_anchored(
            &[r0.clone(), r1.clone()],
            WormChainAnchor::Genesis,
            &vk,
        )?;
        r1.verify_against_json_payload(&json!({"amountMinor": 4900, "orderId": "ORD-9001"}), &vk)?;

        // Prefix truncation ([r1] presented as Genesis) MUST fail closed!
        assert!(matches!(
            verify_worm_receipt_chain_anchored(
                std::slice::from_ref(&r1),
                WormChainAnchor::Genesis,
                &vk
            ),
            Err(WebMcpGateError::WormChainIntegrityError(_))
        ));

        // Checkpoint anchor succeeds when pinned to r0's hash and expected_start_seq = 1.
        let r0_hex = CanonicalHex64::parse(&r0.receipt_blake3_hex)?;
        verify_worm_receipt_chain_anchored(
            &[r1],
            WormChainAnchor::Checkpoint {
                expected_start_seq: 1,
                expected_prev_hash: &r0_hex,
            },
            &vk,
        )?;

        // Simulation receipt (`WebMcpSimulationReceipt`) MUST be rejected by production WORM & Reputation checks!
        let sim_r0 = SignedAuditReceipt::seal_json_and_sign_typed(
            0,
            1_700_000_000,
            "invoke_gated_sales_tool",
            "sim_buyer",
            "https://seller.example.com",
            Some("complete_checkout"),
            false,
            true,
            &json!({"sim": true}),
            None,
            JwsArtifactTyp::WebMcpSimulationReceipt,
            &gate_signer,
        )?;
        assert!(matches!(
            verify_worm_receipt_chain_anchored(&[sim_r0], WormChainAnchor::Genesis, &vk),
            Err(WebMcpGateError::JwsTypMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn merkle_worm_log_inclusion_and_prefix_consistency_proofs_sota11()
    -> Result<(), WebMcpGateError> {
        let gate_signer = Ed25519Identity::try_from_secret_bytes(
            "vk:ed25519:tlog-01",
            Zeroizing::new([0x2B_u8; 32]),
        )?;
        let vk = gate_signer.verifying_key_bytes();

        let mut log = CheckpointedMerkleWormLog::new("webmcp-gate.worm.v1");
        let cp_empty = log.issue_checkpoint(1_700_000_000, &gate_signer)?;
        cp_empty.verify(&vk)?;

        let mut checkpoints = Vec::new();
        for i in 0..7_u64 {
            let _ = log.append_json_and_sign(
                "invoke_gated_sales_tool",
                "buyer_agent",
                "https://seller.example.com",
                Some("complete_checkout"),
                false,
                true,
                &json!({"seq": i, "amountMinor": (i + 1) * 1000}),
                1_700_000_100 + i,
                &gate_signer,
            )?;
            checkpoints.push(log.issue_checkpoint(1_700_000_200 + i, &gate_signer)?);
        }

        let cp_7 = checkpoints
            .last()
            .ok_or_else(|| WebMcpGateError::WormChainIntegrityError("missing cp".to_string()))?;

        // Every leaf 0..7 verifies inclusion in O(log N) against cp_7, and fails against tampered leaf index.
        for idx in 0..7_u64 {
            let proof = log.build_inclusion_proof(idx)?;
            let receipt = &log.receipts()[usize::try_from(idx).unwrap_or(0)];
            CheckpointedMerkleWormLog::verify_receipt_inclusion(receipt, &proof, cp_7, &vk)?;

            let wrong_idx = (idx + 1) % 7;
            let wrong_receipt = &log.receipts()[usize::try_from(wrong_idx).unwrap_or(0)];
            assert!(
                CheckpointedMerkleWormLog::verify_receipt_inclusion(
                    wrong_receipt,
                    &proof,
                    cp_7,
                    &vk
                )
                .is_err()
            );
        }

        // Prefix consistency verifies from empty -> 7 and from every intermediate size (1..=7) -> 7.
        let empty_to_7 = log.build_consistency_proof(0)?;
        CheckpointedMerkleWormLog::verify_checkpoint_consistency(
            &cp_empty,
            cp_7,
            &empty_to_7,
            &vk,
        )?;

        for (idx, older_cp) in checkpoints.iter().enumerate() {
            let older_size = u64::try_from(idx + 1).unwrap_or(1);
            let cproof = log.build_consistency_proof(older_size)?;
            CheckpointedMerkleWormLog::verify_checkpoint_consistency(older_cp, cp_7, &cproof, &vk)?;
        }

        // Split-view equivocation detection: another log with diverging entry at seq=2 fails consistency!
        let mut forked_log = CheckpointedMerkleWormLog::new("webmcp-gate.worm.v1");
        for i in 0..3_u64 {
            let _ = forked_log.append_json_and_sign(
                "invoke_gated_sales_tool",
                "buyer_agent",
                "https://seller.example.com",
                Some("complete_checkout"),
                false,
                true,
                &json!({"seq": i, "forked": i == 2}),
                1_700_000_100 + i,
                &gate_signer,
            )?;
        }
        let forked_cp_3 = forked_log.issue_checkpoint(1_700_000_202, &gate_signer)?;
        let cproof_3_to_7 = log.build_consistency_proof(3)?;
        assert!(
            CheckpointedMerkleWormLog::verify_checkpoint_consistency(
                &forked_cp_3,
                cp_7,
                &cproof_3_to_7,
                &vk
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn rfc9449_dpop_proof_binds_jkt_htm_htu_ath_freshness_and_blocks_jti_replay_sota09()
    -> Result<(), WebMcpGateError> {
        let agent_key = Ed25519Identity::try_from_secret_bytes(
            "vk:ed25519:dpop-buyer",
            Zeroizing::new([0x73_u8; 32]),
        )?;
        let expected_jkt = agent_key.jwk_thumbprint_rfc7638()?;
        let access_token = "eyJhbGciOiJFZERTQSJ9.a2a-access-token-v1.sig";

        let claims = DpopProofClaims {
            jti: "dpop-jti-0001".to_string(),
            htm: "POST".to_string(),
            htu: "https://Seller.Example.com:443/a2a/v1/rpc".to_string(),
            iat: 1_750_000_000,
            ath: Some(compute_dpop_access_token_hash(access_token)),
            nonce: None,
        };
        let dpop_jws = sign_dpop_proof(&agent_key, &claims)?;

        let mut replay_cache = BoundedLruMap::new(1_024, 300);
        let verified = verify_dpop_proof(
            &dpop_jws,
            "POST",
            "https://seller.example.com/a2a/v1/rpc",
            Some(access_token),
            Some(&expected_jkt),
            1_750_000_010,
            60,
            &mut replay_cache,
        )?;
        assert_eq!(verified.jkt, expected_jkt);
        assert_eq!(
            verified.verifying_key_bytes,
            agent_key.verifying_key_bytes()
        );

        // Immediate replay of identical jti MUST fail closed!
        assert!(matches!(
            verify_dpop_proof(
                &dpop_jws,
                "POST",
                "https://seller.example.com/a2a/v1/rpc",
                Some(access_token),
                Some(&expected_jkt),
                1_750_000_011,
                60,
                &mut replay_cache,
            ),
            Err(WebMcpGateError::DpopVerificationFailed(_))
        ));

        // Wrong method, wrong URI, wrong token (`ath`), stale `iat`, or wrong `cnf.jkt` all fail closed.
        let mut fresh_cache = BoundedLruMap::new(1_024, 300);
        assert!(
            verify_dpop_proof(
                &dpop_jws,
                "GET",
                "https://seller.example.com/a2a/v1/rpc",
                Some(access_token),
                Some(&expected_jkt),
                1_750_000_010,
                60,
                &mut fresh_cache,
            )
            .is_err()
        );

        assert!(
            verify_dpop_proof(
                &dpop_jws,
                "POST",
                "https://other.example.com/a2a/v1/rpc",
                Some(access_token),
                Some(&expected_jkt),
                1_750_000_010,
                60,
                &mut fresh_cache,
            )
            .is_err()
        );

        assert!(
            verify_dpop_proof(
                &dpop_jws,
                "POST",
                "https://seller.example.com/a2a/v1/rpc",
                Some("stolen-different-access-token"),
                Some(&expected_jkt),
                1_750_000_010,
                60,
                &mut fresh_cache,
            )
            .is_err()
        );

        assert!(
            verify_dpop_proof(
                &dpop_jws,
                "POST",
                "https://seller.example.com/a2a/v1/rpc",
                Some(access_token),
                Some(&expected_jkt),
                1_750_000_500,
                60,
                &mut fresh_cache,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_alg_confusion_non_detached_payload_empty_kid_and_short_sig() {
        let signer = Ed25519Identity::from_secret_bytes("kid-1", [0x55_u8; 32]);
        let vk = signer.verifying_key_bytes();
        let payload = json!({"amountMinor": 100});

        let empty_kid_signer = Ed25519Identity::from_secret_bytes("   ", [0x55_u8; 32]);
        assert!(matches!(
            empty_kid_signer.sign_detached_jws(&payload),
            Err(WebMcpGateError::AttestationError(_))
        ));

        assert!(matches!(
            verify_detached_jws(
                "eyJhbGciOiJFZERTQSIsImtpZCI6ImtpZC0xIn0.e30.c2ln",
                &payload,
                &vk
            ),
            Err(WebMcpGateError::AttestationError(_))
        ));

        assert!(matches!(
            verify_detached_jws("only.two", &payload, &vk),
            Err(WebMcpGateError::AttestationError(_))
        ));

        let none_hdr = base64url_encode(br#"{"alg":"none","kid":"kid-1"}"#);
        let dummy_sig = base64url_encode(&[0u8; 64]);
        let alg_none_jws = format!("{none_hdr}..{dummy_sig}");
        assert!(matches!(
            verify_detached_jws(&alg_none_jws, &payload, &vk),
            Err(WebMcpGateError::AttestationError(_))
        ));

        let ed_hdr = base64url_encode(br#"{"alg":"EdDSA","kid":"kid-1"}"#);
        let short_sig = base64url_encode(&[0u8; 32]);
        let short_sig_jws = format!("{ed_hdr}..{short_sig}");
        assert!(matches!(
            verify_detached_jws(&short_sig_jws, &payload, &vk),
            Err(WebMcpGateError::AttestationError(_))
        ));
    }
}
