use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::WebMcpGateError;
use crate::jcs::canonicalize_jcs;
use crate::types::BoundedLruMap;

use super::{
    Ed25519Identity, JwsArtifactTyp, base64url_decode, base64url_encode, decode_jws_ijson_segment,
    split_jws_three_parts,
};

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

pub(super) fn canonicalize_dpop_htu(raw_htu: &str) -> Result<String, WebMcpGateError> {
    if raw_htu.is_empty()
        || raw_htu != raw_htu.trim()
        || !raw_htu.is_ascii()
        || raw_htu
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'?' | b'#' | b'\\' | b';'))
    {
        return Err(WebMcpGateError::DpopVerificationFailed(
            "DPoP 'htu' must be single-line ASCII without query ('?'), fragment ('#'), matrix params (';'), or backslashes"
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

    // RT2-48: Reject leading-zero ports (`:0443`, `:080`), dot-segments (`/.`, `/..`),
    // double slashes (`//`), and malformed or unnormalized `%XX` percent-encodings in `htu`.
    if let Some((_, port_str)) = authority.rsplit_once(':')
        && !authority.ends_with(']')
        && (port_str.is_empty()
            || port_str.starts_with('0')
            || port_str.parse::<u16>().is_err())
    {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "invalid or leading-zero port in DPoP 'htu' authority '{authority}' (RT2-48)"
        )));
    }
    if !path.is_empty() {
        let pbytes = path.as_bytes();
        let mut i = 0_usize;
        while i < pbytes.len() {
            if pbytes[i] == b'%' {
                if i + 2 >= pbytes.len() {
                    return Err(WebMcpGateError::DpopVerificationFailed(
                        "truncated percent-encoding in DPoP 'htu' path (RT2-48)".to_string(),
                    ));
                }
                let hi = pbytes[i + 1];
                let lo = pbytes[i + 2];
                if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                    return Err(WebMcpGateError::DpopVerificationFailed(
                        "invalid percent-encoding hex in DPoP 'htu' path (RT2-48)".to_string(),
                    ));
                }
                // Reject unnormalized lowercase hex or percent-encoded unreserved/delimiter bytes.
                if hi.is_ascii_lowercase() || lo.is_ascii_lowercase() {
                    return Err(WebMcpGateError::DpopVerificationFailed(
                        "unnormalized lowercase percent-encoding in DPoP 'htu' path (RT2-48)"
                            .to_string(),
                    ));
                }
                if crate::verified_kernel::decode_unreserved_percent_byte(hi, lo).is_some() {
                    return Err(WebMcpGateError::DpopVerificationFailed(
                        "unnormalized percent-encoded unreserved character in DPoP 'htu' path (RT2-48)"
                            .to_string(),
                    ));
                }
                let val_hi = if hi.is_ascii_digit() {
                    hi - b'0'
                } else {
                    hi - b'A' + 10
                };
                let val_lo = if lo.is_ascii_digit() {
                    lo - b'0'
                } else {
                    lo - b'A' + 10
                };
                let decoded = (val_hi << 4) | val_lo;
                if decoded < 0x20
                    || decoded == 0x7F
                    || matches!(decoded, b'/' | b'\\' | b'?' | b'#' | b';' | b'%')
                {
                    return Err(WebMcpGateError::DpopVerificationFailed(
                        "percent-encoded path delimiter or control byte in DPoP 'htu' rejected (RT2-48)"
                            .to_string(),
                    ));
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        if path.contains("//") {
            return Err(WebMcpGateError::DpopVerificationFailed(
                "DPoP 'htu' path contains empty segment '//' (RT2-48)".to_string(),
            ));
        }
        for seg in path.split('/').skip(1) {
            if seg == "." || seg == ".." {
                return Err(WebMcpGateError::DpopVerificationFailed(
                    "DPoP 'htu' path contains dot-segment traversal ('.' or '..') (RT2-48)"
                        .to_string(),
                ));
            }
        }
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

    match expected_access_token {
        Some(token) => {
            let expected_ath = compute_dpop_access_token_hash(token);
            if claims.ath.as_deref() != Some(expected_ath.as_str()) {
                return Err(WebMcpGateError::DpopVerificationFailed(
                    "DPoP 'ath' SHA-256 access-token binding mismatch".to_string(),
                ));
            }
        }
        None => {
            // RT2-48: Fail closed when an unexpected `ath` claim is present without a bound access token.
            if claims.ath.is_some() {
                return Err(WebMcpGateError::DpopVerificationFailed(
                    "unexpected DPoP 'ath' claim supplied when no access token is bound (RT2-48)"
                        .to_string(),
                ));
            }
        }
    }

    if jti_replay_cache.contains_key_at(&claims.jti, now_unix) {
        return Err(WebMcpGateError::DpopVerificationFailed(format!(
            "replayed DPoP 'jti' '{}' rejected",
            claims.jti
        )));
    }
    jti_replay_cache.try_insert_no_live_eviction(
        claims.jti.clone(),
        claims.iat,
        now_unix,
        "dpop_jti_replay_cache",
    )?;

    Ok(VerifiedDpopProof {
        jkt,
        verifying_key_bytes: vk_bytes,
        claims,
    })
}

