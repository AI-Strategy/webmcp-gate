//! Quotient security identifier newtypes, RFC 6454 canonical origins, authoritative currency
//! registry specs, deterministic `BTreeMap`-backed LRU+TTL state containers, and CaMeL provenance
//! handles (`RT-06`, `RT-07`, `RT-33`, `RT-34`, `RT-35`, `SOTA-04`).
//!
//! # Architectural Rationale & Decision Record (`v0.4.0`)
//! - **Fail-Closed Quotient Identifiers (`RT-06`, `RT-34`):** Stringly typed identifiers permit
//!   trailing-space slash evasion (`"seller-1 "` vs `"seller-1"`), case-split allowlist bypasses,
//!   and invisible Unicode smuggling. [`PrincipalId`] and [`CompanyId`] reject non-canonical strings
//!   at parse and `serde::Deserialize` boundaries rather than silently `.trim()`-ing, while
//!   [`CanonicalCallerId`] defines an idempotent case- and separator-folded quotient over valid
//!   ASCII caller tokens.
//! - **RFC 6454 Canonical Origins (`RT-33`):** [`CanonicalOrigin`] rejects paths, queries,
//!   fragments, userinfo, backslashes, trailing slashes, forbidden host ports, and the active CDP
//!   port, normalizing default `:443` (`https`) and `:80` (`http` loopback) ports so origin
//!   comparisons across CDP frames, tool pins, and AP2 merchant keys operate on a unique normal form.
//! - **Deterministic Bounded State (`RT-35`):** [`BoundedLruMap`] uses exclusively `BTreeMap`
//!   indices (zero `HashMap` randomized iteration order) to enforce `max_entries` LRU eviction and
//!   `ttl_secs` expiry deterministically across sessions and tests.
//! - **CaMeL Provenance Handles (`SOTA-04`):** [`ProvenanceRecord`] binds webpage/A2A quote terms
//!   (`quote_id`, `sku`, `unit_price_minor`, `currency`, `state_version`) to a JCS-BLAKE3 digest
//!   so compromised System-1 callers cannot mutate commercial parameters prior to settlement.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_blake3_hex;
use crate::policy::{FORBIDDEN_STANDARD_PORTS, WebMcpGatePolicy};
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};

/// Maximum byte length permitted for [`PrincipalId`], [`CompanyId`], and [`CanonicalCallerId`].
pub const MAX_CANONICAL_ID_BYTES: usize = 128;

/// Maximum character/byte length permitted for a W3C WebMCP tool name (`^[A-Za-z0-9_.-]{1,128}$`).
pub const WEBMCP_SPEC_MAX_TOOL_NAME_CHARS: usize = 128;

/// Returns `true` if `name` strictly matches the W3C WebMCP tool name grammar
/// `^[A-Za-z0-9_.-]{1,128}$` (non-empty, `<= 128` ASCII bytes, alphanumeric plus `_`, `.`, `-`).
#[must_use]
pub fn is_valid_webmcp_tool_name_charset(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= WEBMCP_SPEC_MAX_TOOL_NAME_CHARS
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Validated W3C WebMCP tool name (`^[A-Za-z0-9_.-]{1,128}$`).
///
/// Single source of truth shared across `sanitizer`, `policy`, `producer`, and `evals` (`P0-1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct WebMcpToolName(String);

impl WebMcpToolName {
    /// Validates `raw` fail-closed against the W3C WebMCP tool name charset
    /// `^[A-Za-z0-9_.-]{1,128}$` without silent trimming or normalization.
    pub fn parse(raw: &str) -> Result<Self, WebMcpGateError> {
        if raw.is_empty() {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "WebMcpToolName".to_string(),
                reason: "tool name must not be empty".to_string(),
            });
        }
        if raw.len() > WEBMCP_SPEC_MAX_TOOL_NAME_CHARS {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "WebMcpToolName".to_string(),
                reason: format!(
                    "tool name length {} exceeds W3C WebMCP maximum {} characters",
                    raw.len(),
                    WEBMCP_SPEC_MAX_TOOL_NAME_CHARS
                ),
            });
        }
        if !is_valid_webmcp_tool_name_charset(raw) {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "WebMcpToolName".to_string(),
                reason: "tool name must match W3C WebMCP charset ^[A-Za-z0-9_.-]{1,128}$"
                    .to_string(),
            });
        }
        Ok(Self(raw.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl Deref for WebMcpToolName {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for WebMcpToolName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WebMcpToolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for WebMcpToolName {
    type Err = WebMcpGateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for WebMcpToolName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Allocation-free byte predicate matching the exact [`PrincipalId`] / [`CompanyId`] grammar
/// `^[a-z0-9][a-z0-9._:-]{0,127}$` (shared with Kani CBMC harnesses).
#[must_use]
pub(crate) fn is_valid_strict_lowercase_id_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_CANONICAL_ID_BYTES {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..].iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b':' | b'-')
    })
}

/// Allocation-free single-byte canonical folding for [`CanonicalCallerId`] (shared with Kani CBMC).
#[must_use]
pub(crate) const fn fold_canonical_caller_byte(b: u8) -> Option<u8> {
    if b.is_ascii_alphanumeric() {
        Some(b.to_ascii_lowercase())
    } else if matches!(b, b'_' | b'-' | b'.' | b':') {
        Some(b'_')
    } else {
        None
    }
}

fn validate_strict_lowercase_id(kind: &'static str, raw: &str) -> Result<(), WebMcpGateError> {
    if raw.is_empty() {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: "identifier must not be empty".to_string(),
        });
    }
    if raw.len() > MAX_CANONICAL_ID_BYTES {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: format!(
                "identifier length {} exceeds maximum {} bytes",
                raw.len(),
                MAX_CANONICAL_ID_BYTES
            ),
        });
    }
    if raw != raw.trim() {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: "leading or trailing whitespace is strictly forbidden".to_string(),
        });
    }
    if has_invisible_bidi_or_control(raw) || raw.chars().any(is_any_control_char) {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: "invisible, bidi, or control character rejected".to_string(),
        });
    }
    let bytes = raw.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: "first character must be lowercase ASCII alphanumeric ('a-z' or '0-9')"
                .to_string(),
        });
    }
    if !is_valid_strict_lowercase_id_bytes(bytes) {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: "identifier must match ^[a-z0-9][a-z0-9._:-]{0,127}$".to_string(),
        });
    }
    Ok(())
}

/// Canonical KYA / A2A agent or merchant principal identifier (`^[a-z0-9][a-z0-9._:-]{0,127}$`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PrincipalId(String);

impl PrincipalId {
    /// Validates `raw` fail-closed without silent trimming or case folding (`RT-06`).
    pub fn parse(raw: &str) -> Result<Self, WebMcpGateError> {
        validate_strict_lowercase_id("PrincipalId", raw)?;
        Ok(Self(raw.to_string()))
    }

    /// Returns the static canonical default unscoped merchant identifier without panicking.
    #[must_use]
    pub(crate) fn unscoped_default() -> Self {
        Self("default_unscoped_merchant".to_string())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl Deref for PrincipalId {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PrincipalId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PrincipalId {
    type Err = WebMcpGateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for PrincipalId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical enterprise / tenant organization identifier (`^[a-z0-9][a-z0-9._:-]{0,127}$`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CompanyId(String);

impl CompanyId {
    /// Validates `raw` fail-closed without silent trimming or case folding (`RT-06`).
    pub fn parse(raw: &str) -> Result<Self, WebMcpGateError> {
        validate_strict_lowercase_id("CompanyId", raw)?;
        Ok(Self(raw.to_string()))
    }

    /// Returns the static canonical default unscoped tenant identifier without panicking.
    #[must_use]
    pub(crate) fn unscoped_default() -> Self {
        Self("default_unscoped_tenant".to_string())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl Deref for CompanyId {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CompanyId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CompanyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CompanyId {
    type Err = WebMcpGateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for CompanyId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Quotient MCP caller identifier (`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$` folded to lowercase
/// ASCII with `'-' | '.' | ':' -> '_'`, `RT-34`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CanonicalCallerId(String);

impl CanonicalCallerId {
    /// Validates `raw` against `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$` (rejecting empty, whitespace,
    /// `>128` bytes, non-ASCII, invisible, and control chars) and folds ASCII uppercase to
    /// lowercase and `'-' | '.' | ':'` to `'_'`.
    pub fn parse(raw: &str) -> Result<Self, WebMcpGateError> {
        if raw.is_empty() {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CanonicalCallerId".to_string(),
                reason: "caller_id must not be empty".to_string(),
            });
        }
        if raw.len() > MAX_CANONICAL_ID_BYTES {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CanonicalCallerId".to_string(),
                reason: format!(
                    "caller_id length {} exceeds maximum {} bytes",
                    raw.len(),
                    MAX_CANONICAL_ID_BYTES
                ),
            });
        }
        if raw != raw.trim() {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CanonicalCallerId".to_string(),
                reason: "caller_id must not contain leading or trailing whitespace".to_string(),
            });
        }
        if !raw.is_ascii()
            || has_invisible_bidi_or_control(raw)
            || raw.chars().any(is_any_control_char)
        {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CanonicalCallerId".to_string(),
                reason: "caller_id must be printable single-line ASCII".to_string(),
            });
        }

        let bytes = raw.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CanonicalCallerId".to_string(),
                reason: "caller_id must start with an ASCII letter or digit".to_string(),
            });
        }

        let mut folded = String::with_capacity(raw.len());
        for &b in bytes {
            if let Some(mapped) = fold_canonical_caller_byte(b) {
                folded.push(char::from(mapped));
            } else {
                return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                    kind: "CanonicalCallerId".to_string(),
                    reason: "caller_id must match ^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$".to_string(),
                });
            }
        }
        Ok(Self(folded))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl Deref for CanonicalCallerId {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CanonicalCallerId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalCallerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CanonicalCallerId {
    type Err = WebMcpGateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for CanonicalCallerId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Strict 64-character lowercase ASCII hexadecimal digest (`^[0-9a-f]{64}$`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CanonicalHex64(String);

impl CanonicalHex64 {
    /// Validates that `raw` consists of exactly 64 lowercase ASCII hex characters (`0-9a-f`).
    pub fn parse(raw: &str) -> Result<Self, WebMcpGateError> {
        if raw.len() != 64
            || !raw
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CanonicalHex64".to_string(),
                reason: "expected exactly 64 lowercase hexadecimal digits ('0-9a-f')".to_string(),
            });
        }
        Ok(Self(raw.to_string()))
    }

    /// Parses a prefixed digest such as `"blake3:<64hex>"` or `"sha256:<64hex>"`.
    pub fn parse_prefixed(raw: &str, expected_prefix: &str) -> Result<Self, WebMcpGateError> {
        let Some(hex_body) = raw.strip_prefix(expected_prefix) else {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CanonicalHex64".to_string(),
                reason: format!("missing required digest prefix '{expected_prefix}'"),
            });
        };
        Self::parse(hex_body)
    }

    /// Encodes a 32-byte digest into a [`CanonicalHex64`].
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(hex::encode(bytes))
    }

    /// Decodes this 64-hex digest back into its raw 32-byte representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        let _ = hex::decode_to_slice(&self.0, &mut out);
        out
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl Deref for CanonicalHex64 {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CanonicalHex64 {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalHex64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CanonicalHex64 {
    type Err = WebMcpGateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for CanonicalHex64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Strict RFC 6454 origin (`scheme://host[:port]`, `RT-33`) with normalized lowercase scheme/host,
/// stripped default ports (`:443` for `https`, `:80` for loopback `http`), and zero paths, queries,
/// fragments, userinfo, or backslashes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalOrigin {
    scheme: &'static str,
    host: String,
    port: Option<u16>,
    serialized: String,
}

impl CanonicalOrigin {
    /// Parses a strict RFC 6454 `https://` or loopback `http://` origin without policy allowlist
    /// lookup, rejecting forbidden standard ports (`3000, 5432, 7474, 7687, 8080`).
    pub fn parse(raw: &str) -> Result<Self, WebMcpGateError> {
        Self::parse_strict(raw, true, None)
    }

    /// Parses a strict RFC 6454 origin with explicit loopback HTTP permission and optional
    /// excluded CDP debugger port (`RT-33`).
    pub fn parse_strict(
        raw: &str,
        allow_loopback_http: bool,
        excluded_cdp_port: Option<u16>,
    ) -> Result<Self, WebMcpGateError> {
        if raw.is_empty() || raw != raw.trim() {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw.to_string(),
                reason: "origin must be non-empty without leading or trailing whitespace"
                    .to_string(),
            });
        }
        if !raw.is_ascii()
            || has_invisible_bidi_or_control(raw)
            || raw
                .chars()
                .any(|c| is_any_control_char(c) || c.is_ascii_whitespace())
        {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw.to_string(),
                reason: "origin contains non-ASCII, whitespace, or control characters".to_string(),
            });
        }

        let Some((scheme_raw, after_scheme)) = raw.split_once("://") else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw.to_string(),
                reason: "origin must match RFC 6454 'scheme://host[:port]'".to_string(),
            });
        };

        let scheme: &'static str = if scheme_raw.eq_ignore_ascii_case("https") {
            "https"
        } else if scheme_raw.eq_ignore_ascii_case("http") {
            if !allow_loopback_http {
                return Err(WebMcpGateError::OriginNotAllowed {
                    origin: raw.to_string(),
                    reason: "insecure 'http://' origins are disabled by policy".to_string(),
                });
            }
            "http"
        } else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw.to_string(),
                reason: format!("unsupported origin scheme '{scheme_raw}'"),
            });
        };

        if after_scheme.is_empty()
            || after_scheme
                .bytes()
                .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
        {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw.to_string(),
                reason:
                    "RFC 6454 origin must not include path ('/'), query ('?'), fragment ('#'), userinfo ('@'), or backslash ('\\')"
                        .to_string(),
            });
        }

        let (host_norm, explicit_port) = parse_origin_authority(raw, after_scheme)?;

        if scheme == "http" && host_norm != "127.0.0.1" && host_norm != "[::1]" {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw.to_string(),
                reason: "loopback HTTP origins are restricted strictly to '127.0.0.1' or '[::1]'"
                    .to_string(),
            });
        }

        let default_port = if scheme == "https" { 443 } else { 80 };
        let effective_port = explicit_port.unwrap_or(default_port);

        if FORBIDDEN_STANDARD_PORTS.contains(&effective_port) {
            return Err(WebMcpGateError::ForbiddenStandardPort {
                endpoint: raw.to_string(),
                port: effective_port,
            });
        }
        if excluded_cdp_port == Some(effective_port) {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw.to_string(),
                reason: format!(
                    "origin port {effective_port} collides with active loopback CDP debugger port"
                ),
            });
        }

        let normalized_port = if effective_port == default_port {
            None
        } else {
            Some(effective_port)
        };

        let serialized = match normalized_port {
            Some(p) => format!("{scheme}://{host_norm}:{p}"),
            None => format!("{scheme}://{host_norm}"),
        };

        Ok(Self {
            scheme,
            host: host_norm,
            port: normalized_port,
            serialized,
        })
    }

    /// Parses and validates `raw` against `policy` (`allow_loopback_http_testing`, CDP port
    /// exclusion, and `allowed_https_domains` matching).
    pub fn parse_with_policy(
        raw: &str,
        policy: &WebMcpGatePolicy,
    ) -> Result<Self, WebMcpGateError> {
        let cdp_port = Some(policy.validate_cdp_endpoint()?.port);
        let parsed = Self::parse_strict(raw, policy.allow_loopback_http_testing, cdp_port)?;

        let authority = parsed.authority();
        let allowed = policy
            .allowed_https_domains
            .iter()
            .any(|entry| entry.trim().eq_ignore_ascii_case(&authority));
        if !allowed {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw.to_string(),
                reason: format!(
                    "normalized authority '{authority}' is not present in allowed_https_domains"
                ),
            });
        }
        Ok(parsed)
    }

    #[must_use]
    pub const fn scheme(&self) -> &'static str {
        self.scheme
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    #[must_use]
    pub const fn effective_port(&self) -> u16 {
        match self.port {
            Some(p) => p,
            None => {
                if self.scheme.len() == 5 {
                    443
                } else {
                    80
                }
            }
        }
    }

    /// Returns `host` when using the scheme's default port, or `host:port` for non-default ports.
    #[must_use]
    pub fn authority(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.clone(),
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.serialized
    }
}

fn parse_origin_authority(
    raw_origin: &str,
    authority: &str,
) -> Result<(String, Option<u16>), WebMcpGateError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((bracket_body, tail)) = after_open.split_once(']') else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw_origin.to_string(),
                reason: "unclosed IPv6 bracket in origin authority".to_string(),
            });
        };
        if bracket_body.is_empty()
            || !bracket_body
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':')
            || !bracket_body.contains(':')
        {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw_origin.to_string(),
                reason: "malformed IPv6 literal in origin authority".to_string(),
            });
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(port_str) = tail.strip_prefix(':') {
            Some(parse_strict_tcp_port(raw_origin, port_str)?)
        } else {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw_origin.to_string(),
                reason: "unexpected trailing characters after IPv6 authority".to_string(),
            });
        };
        return Ok((format!("[{}]", bracket_body.to_ascii_lowercase()), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: raw_origin.to_string(),
            reason: "unexpected bracket in non-IPv6 origin host".to_string(),
        });
    }

    let (host_raw, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(parse_strict_tcp_port(raw_origin, p)?)),
        None => (authority, None),
    };

    if host_raw.is_empty()
        || host_raw.len() > 253
        || host_raw.starts_with('.')
        || host_raw.ends_with('.')
        || host_raw.contains("..")
    {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: raw_origin.to_string(),
            reason: "invalid or empty origin hostname".to_string(),
        });
    }

    for label in host_raw.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(WebMcpGateError::OriginNotAllowed {
                origin: raw_origin.to_string(),
                reason: format!("invalid DNS/IPv4 host label '{label}' in origin"),
            });
        }
    }

    Ok((host_raw.to_ascii_lowercase(), port))
}

fn parse_strict_tcp_port(raw_origin: &str, port_str: &str) -> Result<u16, WebMcpGateError> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: raw_origin.to_string(),
            reason: format!(
                "invalid TCP port '{port_str}' (leading zeros and non-digits forbidden)"
            ),
        });
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| WebMcpGateError::OriginNotAllowed {
            origin: raw_origin.to_string(),
            reason: format!("TCP port '{port_str}' out of u16 range"),
        })?;
    if port == 0 {
        return Err(WebMcpGateError::OriginNotAllowed {
            origin: raw_origin.to_string(),
            reason: "TCP port 0 is invalid".to_string(),
        });
    }
    Ok(port)
}

impl Deref for CanonicalOrigin {
    type Target = str;

    fn deref(&self) -> &str {
        &self.serialized
    }
}

impl AsRef<str> for CanonicalOrigin {
    fn as_ref(&self) -> &str {
        &self.serialized
    }
}

impl fmt::Display for CanonicalOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.serialized)
    }
}

impl FromStr for CanonicalOrigin {
    type Err = WebMcpGateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for CanonicalOrigin {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.serialized)
    }
}

impl<'de> Deserialize<'de> for CanonicalOrigin {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Authoritative settlement currency and regulated digital-asset codes supported by `webmcp-gate`
/// (`RT-07`, `RT-19`).
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CurrencyCode {
    USD,
    EUR,
    GBP,
    JPY,
    KWD,
    USDC,
}

impl CurrencyCode {
    /// Looks up a canonical uppercase currency or settlement asset code fail-closed.
    pub fn from_registry(raw: &str) -> Result<Self, WebMcpGateError> {
        match raw {
            "USD" => Ok(Self::USD),
            "EUR" => Ok(Self::EUR),
            "GBP" => Ok(Self::GBP),
            "JPY" => Ok(Self::JPY),
            "KWD" => Ok(Self::KWD),
            "USDC" => Ok(Self::USDC),
            _ => Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CurrencyCode".to_string(),
                reason: format!(
                    "unsupported or non-canonical currency code '{raw}' (expected USD, EUR, GBP, JPY, KWD, or USDC)"
                ),
            }),
        }
    }

    /// Returns the authoritative minor-unit decimal exponent (`2, 2, 2, 0, 3, 6`).
    #[must_use]
    pub const fn minor_decimals(self) -> u8 {
        match self {
            Self::USD | Self::EUR | Self::GBP => 2,
            Self::JPY => 0,
            Self::KWD => 3,
            Self::USDC => 6,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::USD => "USD",
            Self::EUR => "EUR",
            Self::GBP => "GBP",
            Self::JPY => "JPY",
            Self::KWD => "KWD",
            Self::USDC => "USDC",
        }
    }
}

impl fmt::Display for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CurrencyCode {
    type Err = WebMcpGateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_registry(s)
    }
}

/// Authoritative currency code paired with its verified minor-unit decimal precision (`RT-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct CurrencySpec {
    pub code: CurrencyCode,
    pub minor_decimals: u8,
}

impl CurrencySpec {
    /// Constructs the authoritative [`CurrencySpec`] for `code`.
    #[must_use]
    pub const fn from_code(code: CurrencyCode) -> Self {
        Self {
            code,
            minor_decimals: code.minor_decimals(),
        }
    }

    /// Resolves `raw_code` against the authoritative currency registry (`USD->2`, `EUR->2`,
    /// `GBP->2`, `JPY->0`, `KWD->3`, `USDC->6`), failing closed on unknown or non-canonical codes.
    pub fn from_registry(raw_code: &str) -> Result<Self, WebMcpGateError> {
        let code = CurrencyCode::from_registry(raw_code)?;
        Ok(Self::from_code(code))
    }

    /// Validates that `(raw_code, decimals)` matches the authoritative currency registry,
    /// blocking `USD` (2) vs `USDC` (6) or `JPY` (0) vs `KWD` (3) decimal-shift attacks (`RT-07`).
    pub fn validate_decimals(raw_code: &str, decimals: u8) -> Result<Self, WebMcpGateError> {
        let spec = Self::from_registry(raw_code)?;
        if spec.minor_decimals != decimals {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "CurrencySpec".to_string(),
                reason: format!(
                    "currency '{}' requires minor_decimals={}, observed {}",
                    spec.code, spec.minor_decimals, decimals
                ),
            });
        }
        Ok(spec)
    }
}

impl<'de> Deserialize<'de> for CurrencySpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawCurrencySpec {
            code: CurrencyCode,
            minor_decimals: u8,
        }

        let raw = RawCurrencySpec::deserialize(deserializer)?;
        if raw.minor_decimals != raw.code.minor_decimals() {
            return Err(serde::de::Error::custom(format!(
                "CurrencySpec decimal mismatch for '{}': expected {}, got {}",
                raw.code,
                raw.code.minor_decimals(),
                raw.minor_decimals
            )));
        }
        Ok(Self {
            code: raw.code,
            minor_decimals: raw.minor_decimals,
        })
    }
}

/// Deterministic `BTreeMap`-backed bounded state container enforcing `max_entries` LRU eviction
/// and `ttl_secs` time-to-live expiration (`RT-35`).
#[derive(Debug, Clone)]
pub struct BoundedLruMap<K: Ord + Clone, V> {
    max_entries: usize,
    ttl_secs: u64,
    entries: BTreeMap<K, (u64, u64, V)>,
    order: BTreeMap<u64, K>,
    clock_seq: u64,
}

impl<K: Ord + Clone, V> BoundedLruMap<K, V> {
    /// Creates a new deterministic LRU+TTL map. A `max_entries` of `0` is clamped to `1` so
    /// capacity invariants remain total without panicking. Pass `u64::MAX` for `ttl_secs` (or use
    /// [`Self::without_ttl`]) to disable time-based expiration.
    #[must_use]
    pub fn new(max_entries: usize, ttl_secs: u64) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl_secs,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            clock_seq: 0,
        }
    }

    /// Creates a deterministic bounded LRU map with time-based expiration disabled (`ttl_secs = u64::MAX`).
    #[must_use]
    pub fn without_ttl(max_entries: usize) -> Self {
        Self::new(max_entries, u64::MAX)
    }

    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    #[must_use]
    pub const fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    const fn is_expired(&self, expires_unix: u64, now_unix: u64) -> bool {
        self.ttl_secs != u64::MAX && now_unix >= expires_unix
    }

    fn next_seq(&mut self) -> u64 {
        self.clock_seq = self.clock_seq.saturating_add(1);
        self.clock_seq
    }

    /// Purges all entries whose TTL has elapsed as of `now_unix`, returning the number of evicted items.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        if self.ttl_secs == u64::MAX || self.entries.is_empty() {
            return 0;
        }
        let expired_keys: Vec<(K, u64)> = self
            .entries
            .iter()
            .filter_map(|(k, (seq, exp, _))| {
                if self.is_expired(*exp, now_unix) {
                    Some((k.clone(), *seq))
                } else {
                    None
                }
            })
            .collect();

        let count = expired_keys.len();
        for (k, seq) in expired_keys {
            self.entries.remove(&k);
            self.order.remove(&seq);
        }
        count
    }

    /// Inserts or updates `(key, value)` at `now_unix`, pruning expired items first and evicting
    /// the least-recently-used entry if `self.len() >= self.max_entries`.
    pub fn insert(&mut self, key: K, value: V, now_unix: u64) -> Option<V> {
        self.prune_expired(now_unix);

        let expires_unix = now_unix.saturating_add(self.ttl_secs);
        let seq = self.next_seq();

        if let Some((old_seq, _, old_val)) = self.entries.remove(&key) {
            self.order.remove(&old_seq);
            self.order.insert(seq, key.clone());
            self.entries.insert(key, (seq, expires_unix, value));
            return Some(old_val);
        }

        while self.entries.len() >= self.max_entries {
            let Some((_, lru_key)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&lru_key);
        }

        self.order.insert(seq, key.clone());
        self.entries.insert(key, (seq, expires_unix, value));
        None
    }

    /// Inserts or updates `(key, value)` at `now_unix`, pruning expired items first, and
    /// **failing closed** with `CapacityExceeded` if the map is still full of unexpired entries
    /// (preventing cross-tenant or same-tenant flood eviction of live anti-replay guards).
    pub fn try_insert_no_live_eviction(
        &mut self,
        key: K,
        value: V,
        now_unix: u64,
        container_name: &str,
    ) -> Result<Option<V>, WebMcpGateError> {
        self.prune_expired(now_unix);

        let expires_unix = now_unix.saturating_add(self.ttl_secs);
        let seq = self.next_seq();

        if let Some((old_seq, _, old_val)) = self.entries.remove(&key) {
            self.order.remove(&old_seq);
            self.order.insert(seq, key.clone());
            self.entries.insert(key, (seq, expires_unix, value));
            return Ok(Some(old_val));
        }

        if self.entries.len() >= self.max_entries {
            return Err(WebMcpGateError::CapacityExceeded {
                container: container_name.to_string(),
                limit: self.max_entries,
            });
        }

        self.order.insert(seq, key.clone());
        self.entries.insert(key, (seq, expires_unix, value));
        Ok(None)
    }

    /// Read-only lookup at `now_unix`; returns `None` if `key` is absent or expired.
    #[must_use]
    pub fn get_at(&self, key: &K, now_unix: u64) -> Option<&V> {
        let (_, expires_unix, val) = self.entries.get(key)?;
        if self.is_expired(*expires_unix, now_unix) {
            return None;
        }
        Some(val)
    }

    /// Mutable lookup at `now_unix`; removes and returns `None` if expired, or advances the entry's
    /// LRU touch sequence and returns `Some(&mut V)`.
    pub fn get_mut_at(&mut self, key: &K, now_unix: u64) -> Option<&mut V> {
        let (old_seq, expires_unix) = {
            let (seq, exp, _) = self.entries.get(key)?;
            (*seq, *exp)
        };

        if self.is_expired(expires_unix, now_unix) {
            self.entries.remove(key);
            self.order.remove(&old_seq);
            return None;
        }

        let new_seq = self.next_seq();
        self.order.remove(&old_seq);
        self.order.insert(new_seq, key.clone());

        let (seq_slot, _, val) = self.entries.get_mut(key)?;
        *seq_slot = new_seq;
        Some(val)
    }

    /// Returns `true` iff `key` is present and unexpired as of `now_unix`.
    #[must_use]
    pub fn contains_key_at(&self, key: &K, now_unix: u64) -> bool {
        self.get_at(key, now_unix).is_some()
    }

    /// Removes `key` unconditionally and returns its stored value (if any).
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let (seq, _, val) = self.entries.remove(key)?;
        self.order.remove(&seq);
        Some(val)
    }

    /// Clears all entries and resets the internal LRU sequence counter.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.clock_seq = 0;
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProvenanceDigestProjection<'a> {
    handle_id: &'a str,
    origin: &'a CanonicalOrigin,
    tool_name: &'a str,
    quote_id: &'a str,
    sku: &'a str,
    unit_price_minor: u64,
    currency: CurrencySpec,
    state_version: u64,
}

/// CaMeL session capability handle (`SOTA-04`) pinning tool-observed commerce quote fields
/// (`quote_id`, `sku`, `unit_price_minor`, `currency`, `state_version`) via RFC 8785 JCS + BLAKE3
/// so prompt-injected System-1 callers cannot tamper with commercial parameters prior to commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProvenanceRecord {
    pub handle_id: String,
    pub origin: CanonicalOrigin,
    pub tool_name: String,
    pub quote_id: String,
    pub sku: String,
    pub unit_price_minor: u64,
    pub currency: CurrencySpec,
    pub state_version: u64,
    pub fields_jcs_blake3: CanonicalHex64,
}

impl ProvenanceRecord {
    /// Seals a new [`ProvenanceRecord`] and computes its canonical `fields_jcs_blake3` digest.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        handle_id: impl Into<String>,
        origin: CanonicalOrigin,
        tool_name: impl Into<String>,
        quote_id: impl Into<String>,
        sku: impl Into<String>,
        unit_price_minor: u64,
        currency: CurrencySpec,
        state_version: u64,
    ) -> Result<Self, WebMcpGateError> {
        let handle_id = handle_id.into();
        let tool_name = tool_name.into();
        let quote_id = quote_id.into();
        let sku = sku.into();

        if handle_id.trim().is_empty()
            || tool_name.trim().is_empty()
            || quote_id.trim().is_empty()
            || sku.trim().is_empty()
        {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "ProvenanceRecord".to_string(),
                reason: "handle_id, tool_name, quote_id, and sku must be non-empty".to_string(),
            });
        }

        let projection = ProvenanceDigestProjection {
            handle_id: &handle_id,
            origin: &origin,
            tool_name: &tool_name,
            quote_id: &quote_id,
            sku: &sku,
            unit_price_minor,
            currency,
            state_version,
        };
        let digest_hex = jcs_blake3_hex(&projection)?;
        let fields_jcs_blake3 = CanonicalHex64::parse(&digest_hex)?;

        Ok(Self {
            handle_id,
            origin,
            tool_name,
            quote_id,
            sku,
            unit_price_minor,
            currency,
            state_version,
            fields_jcs_blake3,
        })
    }

    /// Recomputes `fields_jcs_blake3` and verifies that all commercial parameters match this
    /// session-pinned CaMeL provenance handle.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_match(
        &self,
        expected_origin: &CanonicalOrigin,
        expected_quote_id: &str,
        expected_sku: &str,
        expected_unit_price_minor: u64,
        expected_currency: CurrencySpec,
        expected_state_version: u64,
    ) -> Result<(), WebMcpGateError> {
        let projection = ProvenanceDigestProjection {
            handle_id: &self.handle_id,
            origin: &self.origin,
            tool_name: &self.tool_name,
            quote_id: &self.quote_id,
            sku: &self.sku,
            unit_price_minor: self.unit_price_minor,
            currency: self.currency,
            state_version: self.state_version,
        };
        let recomputed = jcs_blake3_hex(&projection)?;
        if recomputed != self.fields_jcs_blake3.as_str() {
            return Err(WebMcpGateError::SalesMandateError(
                "CaMeL ProvenanceRecord JCS-BLAKE3 integrity check failed".to_string(),
            ));
        }
        if &self.origin != expected_origin
            || self.quote_id != expected_quote_id
            || self.sku != expected_sku
            || self.unit_price_minor != expected_unit_price_minor
            || self.currency != expected_currency
            || self.state_version != expected_state_version
        {
            return Err(WebMcpGateError::SalesMandateError(
                "CaMeL ProvenanceRecord parameter mismatch against pinned quote handle".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn principal_and_company_ids_enforce_strict_lowercase_without_trimming()
    -> Result<(), WebMcpGateError> {
        let p = PrincipalId::parse("did:web:seller.example.com")?;
        assert_eq!(p.as_str(), "did:web:seller.example.com");

        let c = CompanyId::parse("acme_corp-01")?;
        assert_eq!(c.as_str(), "acme_corp-01");

        let overlong = "a".repeat(129);
        for bad in [
            "",
            "seller-1 ",
            " seller-1",
            "Seller-1",
            "-leading-dash",
            ".leading-dot",
            ":leading-colon",
            "seller/path",
            "seller\u{200B}1",
            "seller\x001",
            overlong.as_str(),
        ] {
            assert!(PrincipalId::parse(bad).is_err(), "should reject '{bad}'");
            assert!(CompanyId::parse(bad).is_err(), "should reject '{bad}'");
        }

        // Custom Deserialize rejects poisoned snapshots containing trailing whitespace or uppercase.
        assert!(serde_json::from_str::<PrincipalId>(r#""seller-1 ""#).is_err());
        assert!(serde_json::from_str::<CompanyId>(r#""AcmeCorp""#).is_err());
        assert_eq!(
            serde_json::from_str::<PrincipalId>(r#""did:web:seller.example.com""#)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?,
            p
        );
        Ok(())
    }

    #[test]
    fn canonical_caller_id_folds_case_and_separators_idempotently() -> Result<(), WebMcpGateError> {
        let c1 = CanonicalCallerId::parse("Restricted-Caller.v1:prod")?;
        let c2 = CanonicalCallerId::parse("restricted_caller_v1_prod")?;
        assert_eq!(c1, c2);
        assert_eq!(c1.as_str(), "restricted_caller_v1_prod");
        assert_eq!(CanonicalCallerId::parse(c1.as_str())?, c1);

        for bad in ["", " caller", "caller ", "_leading", "caller id", "cаller"] {
            assert!(CanonicalCallerId::parse(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn canonical_hex64_accepts_only_64_lowercase_hex_digits() -> Result<(), WebMcpGateError> {
        let valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let h = CanonicalHex64::parse(valid)?;
        assert_eq!(CanonicalHex64::from_bytes(&h.to_bytes()), h);

        let pref = CanonicalHex64::parse_prefixed(&format!("blake3:{valid}"), "blake3:")?;
        assert_eq!(pref, h);

        assert!(CanonicalHex64::parse(&valid.to_ascii_uppercase()).is_err());
        assert!(CanonicalHex64::parse(&valid[..63]).is_err());
        assert!(serde_json::from_str::<CanonicalHex64>(r#""not-hex""#).is_err());
        Ok(())
    }

    #[test]
    fn canonical_origin_enforces_rfc6454_port_normalization_and_exclusions()
    -> Result<(), WebMcpGateError> {
        let o1 = CanonicalOrigin::parse("HTTPS://Shop.Example.COM:443")?;
        assert_eq!(o1.as_str(), "https://shop.example.com");
        assert_eq!(o1.port(), None);
        assert_eq!(o1.effective_port(), 443);

        let o2 = CanonicalOrigin::parse("https://Shop.Example.com:8443")?;
        assert_eq!(o2.as_str(), "https://shop.example.com:8443");
        assert_eq!(o2.port(), Some(8443));

        let lo = CanonicalOrigin::parse("http://127.0.0.1:80")?;
        assert_eq!(lo.as_str(), "http://127.0.0.1");

        let lo6 = CanonicalOrigin::parse("http://[::1]:8081")?;
        assert_eq!(lo6.as_str(), "http://[::1]:8081");

        // Reject paths, trailing slash, query, fragment, userinfo, backslashes, non-loopback http,
        // forbidden ports, and active CDP port.
        for bad in [
            "https://shop.example.com/",
            "https://shop.example.com/path",
            "https://shop.example.com?q=1",
            "https://shop.example.com#frag",
            "https://user@shop.example.com",
            "https://shop.example.com\\evil",
            "http://shop.example.com",
            "https://shop.example.com:8080",
            "https://shop.example.com:5432",
            "https://shop.example.com:0",
        ] {
            assert!(
                CanonicalOrigin::parse(bad).is_err(),
                "should reject '{bad}'"
            );
        }

        // CDP port collision rejected on both https and loopback http.
        assert!(CanonicalOrigin::parse_strict("http://127.0.0.1:9222", true, Some(9222)).is_err());

        let policy = WebMcpGatePolicy {
            cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/browser".to_string(),
            allowed_https_domains: BTreeSet::from([
                "shop.example.com".to_string(),
                "api.example.com:8443".to_string(),
            ]),
            ..WebMcpGatePolicy::default()
        };
        assert!(
            CanonicalOrigin::parse_with_policy("https://shop.example.com:443", &policy).is_ok()
        );
        assert!(
            CanonicalOrigin::parse_with_policy("https://shop.example.com:8443", &policy).is_err()
        );
        assert!(
            CanonicalOrigin::parse_with_policy("https://api.example.com:8443", &policy).is_ok()
        );
        Ok(())
    }

    #[test]
    fn currency_registry_validates_decimals_and_blocks_usd_usdc_confusion()
    -> Result<(), WebMcpGateError> {
        assert_eq!(CurrencySpec::from_registry("USD")?.minor_decimals, 2);
        assert_eq!(CurrencySpec::from_registry("EUR")?.minor_decimals, 2);
        assert_eq!(CurrencySpec::from_registry("GBP")?.minor_decimals, 2);
        assert_eq!(CurrencySpec::from_registry("JPY")?.minor_decimals, 0);
        assert_eq!(CurrencySpec::from_registry("KWD")?.minor_decimals, 3);
        assert_eq!(CurrencySpec::from_registry("USDC")?.minor_decimals, 6);

        assert!(CurrencySpec::validate_decimals("USD", 2).is_ok());
        assert!(CurrencySpec::validate_decimals("USD", 6).is_err());
        assert!(CurrencySpec::validate_decimals("USDC", 2).is_err());
        assert!(CurrencySpec::from_registry("usd").is_err());
        assert!(CurrencySpec::from_registry("BTC").is_err());
        assert!(
            serde_json::from_str::<CurrencySpec>(r#"{"code":"USDC","minor_decimals":2}"#).is_err()
        );
        Ok(())
    }

    #[test]
    fn bounded_lru_map_enforces_deterministic_eviction_and_ttl() {
        let mut lru = BoundedLruMap::new(2, 60);
        assert!(lru.is_empty());

        assert_eq!(lru.insert("a".to_string(), 10, 1_000), None);
        assert_eq!(lru.insert("b".to_string(), 20, 1_010), None);
        assert_eq!(lru.len(), 2);

        // Touch "a" via get_mut_at so "b" becomes least-recently-used.
        if let Some(v) = lru.get_mut_at(&"a".to_string(), 1_020) {
            *v = 11;
        }
        assert_eq!(lru.insert("c".to_string(), 30, 1_030), None);
        assert_eq!(lru.len(), 2);
        assert_eq!(lru.get_at(&"a".to_string(), 1_030), Some(&11));
        assert_eq!(lru.get_at(&"b".to_string(), 1_030), None);
        assert_eq!(lru.get_at(&"c".to_string(), 1_030), Some(&30));

        // At t = 1_060, "a" (inserted at 1_000 with ttl=60) expires, while "c" (1_030 + 60 = 1_090) remains live.
        assert!(!lru.contains_key_at(&"a".to_string(), 1_060));
        assert!(lru.contains_key_at(&"c".to_string(), 1_060));
        assert_eq!(lru.remove(&"c".to_string()), Some(30));
    }

    #[test]
    fn camel_provenance_record_seals_and_detects_quote_mutation() -> Result<(), WebMcpGateError> {
        let origin = CanonicalOrigin::parse("https://seller.example.com")?;
        let usd = CurrencySpec::from_code(CurrencyCode::USD);
        let rec = ProvenanceRecord::seal(
            "prov-001",
            origin.clone(),
            "get_enterprise_quote",
            "Q-2026-99",
            "SKU-GPU-H200",
            250_000,
            usd,
            3,
        )?;

        rec.verify_match(&origin, "Q-2026-99", "SKU-GPU-H200", 250_000, usd, 3)?;
        assert!(
            rec.verify_match(&origin, "Q-2026-99", "SKU-GPU-H200", 199_900, usd, 3)
                .is_err()
        );

        let mut tampered = rec;
        tampered.unit_price_minor = 199_900;
        assert!(
            tampered
                .verify_match(&origin, "Q-2026-99", "SKU-GPU-H200", 199_900, usd, 3)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn webmcp_tool_name_enforces_w3c_spec_charset_and_128_char_cap_p0_1()
    -> Result<(), WebMcpGateError> {
        assert_eq!(WEBMCP_SPEC_MAX_TOOL_NAME_CHARS, 128);
        assert!(is_valid_webmcp_tool_name_charset("search_products"));
        assert!(is_valid_webmcp_tool_name_charset("catalog.v2-Lookup_01"));
        assert!(is_valid_webmcp_tool_name_charset(&"a".repeat(128)));

        let parsed = WebMcpToolName::parse("catalog.v2-Lookup_01")?;
        assert_eq!(parsed.as_str(), "catalog.v2-Lookup_01");
        assert_eq!(parsed.to_string(), "catalog.v2-Lookup_01");
        let rt: WebMcpToolName = serde_json::from_str("\"search_products\"")
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(rt.as_str(), "search_products");

        // Reject empty, >128 chars, spaces, colons, slashes, non-ASCII, and controls.
        for bad in [
            "",
            &"a".repeat(129),
            "search products",
            "search:products",
            "search/products",
            " search_products",
            "search_products ",
            "search_pr\u{00F6}ducts",
            "search\u{200B}products",
            "search\nproducts",
        ] {
            assert!(
                !is_valid_webmcp_tool_name_charset(bad),
                "expected invalid charset for {bad:?}"
            );
            assert!(
                matches!(
                    WebMcpToolName::parse(bad),
                    Err(WebMcpGateError::CanonicalIdentifierInvalid { ref kind, .. })
                        if kind == "WebMcpToolName"
                ),
                "expected CanonicalIdentifierInvalid for {bad:?}"
            );
            let json = serde_json::to_string(bad)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            assert!(serde_json::from_str::<WebMcpToolName>(&json).is_err());
        }
        Ok(())
    }

    #[test]
    fn rt2_02_rejects_leading_zero_ports_in_canonical_origin() -> Result<(), WebMcpGateError> {
        for bad_origin in [
            "https://shop.example:0443",
            "https://shop.example:00443",
            "https://shop.example:000443",
            "https://shop.example:08443",
            "https://shop.example:0",
            "http://127.0.0.1:080",
            "http://[::1]:08080",
        ] {
            assert!(
                matches!(
                    CanonicalOrigin::parse_strict(bad_origin, true, None),
                    Err(WebMcpGateError::OriginNotAllowed { .. })
                ),
                "expected leading-zero port origin to be rejected: {bad_origin}"
            );
        }

        // Canonical ports without leading zeros remain accepted.
        assert_eq!(
            CanonicalOrigin::parse_strict("https://shop.example:443", false, None)?.as_str(),
            "https://shop.example"
        );
        assert_eq!(
            CanonicalOrigin::parse_strict("https://shop.example:8443", false, None)?.as_str(),
            "https://shop.example:8443"
        );
        Ok(())
    }
}
