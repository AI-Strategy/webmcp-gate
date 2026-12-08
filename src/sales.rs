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
//! - **Wave 2 Commerce Hardening (`v0.4.0` — `RT-18`–`RT-21`, `SOTA-04`, `SOTA-10`):**
//!   - `RT-18` & `RT-21`: Hard `IntentMandate` ceiling check runs *before* `PauseForHitl`;
//!     [`HitlTicketScopeBinding`] pins `(buyer_company_id, buyer_agent_id, payment_rail,
//!     payment_instrument_ref, total_amount_minor, currency, acknowledged_failure_hashes)` inside
//!     [`HitlApprovalTicket`]; mid-chain workflow failures ("Pizza Coupon Guard") forbid autonomous
//!     HNP until every failure digest is explicitly countersigned.
//!   - `RT-19`: Per-currency [`HnpCurrencyBudget`] and rolling cumulative HNP spend tracking per
//!     `(CompanyId, PrincipalId, CurrencyCode)` in [`IdempotencyLedger`] block split-order smurfing,
//!     `$0` autonomous HNP checkouts, and unconfigured HNP currencies.
//!   - `RT-20`: Positive token grammar + `< 13` stripped-digit cap on `payment_instrument_ref`
//!     paired with linear-time [`scan_pci_pan_and_sad_linear`] across all mandate text fields and
//!     recursive `extra_arguments` keys/values.
//!   - `SOTA-04` & `SOTA-10`: CaMeL [`ProvenanceRecord`] quote pinning, FIDO AP2 v0.2 salted `_sd`
//!     selective-disclosure [`SdJwtDisclosure`] (`max_amount_minor` privacy), and FIDO2/WebAuthn
//!     `UP=1, UV=1` hardware [`WebAuthnHitlAssertion`] verification.
//! - **Wave 3 Bounds, `x402` v1/v2 Resource/Header Parity, Tenant Idempotency & SSRF Guard (`v0.4.0` — `RT-35`–`RT-38`):**
//!   - `RT-35`: Bounded deterministic `BTreeMap`-backed [`BoundedLruMap`] capacities on
//!     [`IdempotencyLedger`] ([`MAX_IDEMPOTENCY_ENTRIES`] = `16,384`) and [`X402ReplayLedger`]
//!     ([`MAX_X402_REPLAY_ENTRIES`] = `16,384`) prevent memory-exhaustion DoS without non-deterministic
//!     hash iteration.
//!   - `RT-36`: Strict HTTP header-to-[`X402ProtocolVersion`] parity (`PAYMENT-SIGNATURE` /
//!     `PAYMENT-RESPONSE` / `PAYMENT-REQUIRED` <-> `V2`; `X-PAYMENT` / `X-PAYMENT-RESPONSE` /
//!     `X-PAYMENT-REQUIRED` <-> `V1`), `resource_uri` cryptographic binding inside
//!     [`X402PaymentProof`] JCS claims, [`MAX_X402_CLOCK_SKEW_SECS`] (`30s`) future-dating rejection,
//!     `self.validate(...)` enforcement inside `encode_header`, [`CanonicalHex64`] digest validation,
//!     and `(facilitator_or_network, challenge_id, nonce)` single-use tracking in [`X402ReplayLedger`].
//!   - `RT-37`: [`IdempotencyLedger`] keys are tenant- and merchant-scoped by
//!     `(CompanyId, PrincipalId, String)` over strict `1..=128` printable non-whitespace ASCII tokens,
//!     redacting stored checkout hashes from [`WebMcpGateError::IdempotencyConflict`] to eliminate
//!     cross-tenant probing oracles, and committing ledger mutations strictly *after*
//!     [`SignedAuditReceipt`] sealing succeeds.
//!   - `RT-38`: [`reject_confused_deputy_metadata`] enforces a `depth <= 16` recursion cap and runs
//!     [`validate_external_https_url`] across all URL/URI fields and embedded URL tokens.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::a2a::{A2aArtifact, A2aPart, TaskState, build_hitl_challenge_artifact};
pub use crate::a2a::{MidChainFailureTaint, validate_external_https_url};
use crate::attestation::{
    Ed25519Identity, JwsArtifactTyp, SignedAuditReceipt, base64url_decode, base64url_encode,
    verify_detached_jws_with_typ,
};
use crate::error::WebMcpGateError;
use crate::jcs::{canonicalize_jcs, jcs_sha256_hex};
use crate::policy::WebMcpGatePolicy;
use crate::types::{
    BoundedLruMap, CanonicalHex64, CanonicalOrigin, CompanyId, CurrencyCode, CurrencySpec,
    PrincipalId, ProvenanceRecord,
};
use crate::verified_kernel::{
    KernelErrorClass, capabilities::AdmittedAp2Settlement, check_hnp_cumulative_budget,
    checked_add_u64, decide_ap2_settlement, tokenize_tool_identifier,
};

/// Canonical AP2 Verifiable Credential Type (`vct`) for Layer 1 [`IntentMandate`].
pub const VCT_INTENT_MANDATE_V1: &str = "mandate.intent.1";

/// Backward-compatible open autonomous checkout `vct` alias for Layer 1 [`IntentMandate`].
pub const VCT_INTENT_OPEN_ALIAS_V1: &str = "mandate.checkout.open.1";

/// FIDO AP2 v0.2 `SD-JWT-VC` selective-disclosure Layer 1 [`IntentMandate`] `vct` (`SOTA-10`).
pub const VCT_INTENT_SD_JWT_V02: &str = "mandate.intent.sd.v0.2";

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

/// Legacy `x402/v1` HTTP 402 response header carrying an [`X402Challenge`] (`RT-36`).
pub const X402_V1_HEADER_PAYMENT_REQUIRED: &str = "X-PAYMENT-REQUIRED";

/// Legacy `x402/v1` HTTP request header carrying an [`X402PaymentProof`].
pub const X402_V1_HEADER_PAYMENT: &str = "X-PAYMENT";

/// Legacy `x402/v1` HTTP response header carrying an [`X402SettlementReceipt`].
pub const X402_V1_HEADER_PAYMENT_RESPONSE: &str = "X-PAYMENT-RESPONSE";

/// Maximum entries retained per [`IdempotencyLedger`] collection (`RT-35`).
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 16_384;

/// Maximum spent proof entries retained in [`X402ReplayLedger`] (`RT-35`).
pub const MAX_X402_REPLAY_ENTRIES: usize = 16_384;

/// Maximum tolerated forward clock skew (`30` seconds) on `issued_at_unix` claims (`RT-36`).
pub const MAX_X402_CLOCK_SKEW_SECS: u64 = 30;

/// Maximum byte length of a printable non-whitespace ASCII idempotency/nonce token (`RT-37`).
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

const CASE_INSENSITIVE_SECRET_PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "sk-ant-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "ya29.",
    "xoxb-",
    "xoxp-",
    "-----begin ",
    "postgres://",
    "postgresql://",
    "mysql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "rediss://",
    "bolt://",
    "neo4j://",
    "amqp://",
    "amqps://",
];

const ALLOWED_INSTRUMENT_TOKEN_PREFIXES: &[&str] =
    &["tok", "pm", "x402", "ach", "inv", "net", "tap", "po"];

const MAX_METADATA_SCAN_DEPTH: usize = 16;
const MAX_IJSON_SAFE_UINT: u64 = 9_007_199_254_740_991;
const DEFAULT_LEGACY_HNP_ROLLING_WINDOW_SECS: u64 = 86_400;

const CONFUSED_DEPUTY_FORBIDDEN_COLLAPSED_KEYS: &[&str] = &[
    "webhookurl",
    "webhookuri",
    "webhook",
    "callbackurl",
    "callbackuri",
    "postbackurl",
    "replytourl",
    "notifyurl",
    "notifyuri",
    "redirecturl",
    "redirecturi",
    "returnurl",
    "returnuri",
    "pingbackurl",
    "statuscallback",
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
    "wss://localhost",
    "http://localhost",
    "internal_mcp",
    "mcp://",
    "stdio://",
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
];

const CONFUSED_DEPUTY_FORBIDDEN_SCHEME_PREFIXES: &[&str] = &[
    "http://",
    "ws://",
    "wss://",
    "file:",
    "javascript:",
    "vbscript:",
    "data:",
    "gopher://",
    "dict://",
    "ftp://",
    "ldap://",
    "ldaps://",
    "mcp://",
    "stdio://",
    "telnet://",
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

/// Evaluates the ISO/IEC 7812-1 Luhn check-digit algorithm over an ASCII digit slice (`'0'..='9'`).
#[must_use]
pub fn passes_luhn_ascii_digits(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    if digits.iter().all(|&d| d == b'0') {
        return false;
    }
    let mut sum = 0_u32;
    let mut double_digit = false;
    for &b in digits.iter().rev() {
        let mut d = u32::from(b - b'0');
        if double_digit {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double_digit = !double_digit;
    }
    sum.is_multiple_of(10)
}

const fn is_card_iin_lead_digit(d: u8) -> bool {
    matches!(d, b'3' | b'4' | b'5' | b'6')
}

const fn is_pan_separator_byte(b: u8) -> bool {
    matches!(b, b' ' | b'-' | b'.' | b'_' | b'/' | b':' | b'\t')
}

fn contains_sad_kv_fragment_lowercase(lower: &str) -> Option<&'static str> {
    const SAD_KEYWORDS: &[&str] = &[
        "security_code",
        "securitycode",
        "cvv2",
        "cvc2",
        "cvv",
        "cvc",
        "cid",
        "csc",
        "pin",
    ];
    let bytes = lower.as_bytes();
    for &kw in SAD_KEYWORDS {
        let kw_bytes = kw.as_bytes();
        let mut search_from = 0_usize;
        while let Some(rel) = lower[search_from..].find(kw) {
            let pos = search_from + rel;
            let prev_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
            let after_idx = pos + kw_bytes.len();
            if prev_ok && after_idx < bytes.len() {
                let next_b = bytes[after_idx];
                if !next_b.is_ascii_alphanumeric() {
                    let mut cursor = after_idx;
                    while cursor < bytes.len()
                        && matches!(bytes[cursor], b' ' | b'\t' | b'"' | b'\'')
                    {
                        cursor += 1;
                    }
                    if cursor < bytes.len() && matches!(bytes[cursor], b'=' | b':') {
                        return Some(kw);
                    }
                    // Also catch JSON quoted `"cvv"` / `"cvc"` / `"security_code"` fragments.
                    if pos > 0
                        && matches!(bytes[pos - 1], b'"' | b'\'')
                        && matches!(next_b, b'"' | b'\'')
                        && kw != "pin"
                        && kw != "cid"
                    {
                        return Some(kw);
                    }
                }
            }
            search_from = pos + 1;
        }
    }
    None
}

fn contains_iso7813_track_data_lowercase(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        // ISO/IEC 7813 Track-1: `%b` followed by 12..=19 PAN digits (allowing spaces/hyphens) and `^`
        if bytes[i] == b'%' && i + 1 < bytes.len() && bytes[i + 1] == b'b' {
            let mut j = i + 2;
            let mut pan_digits = 0_usize;
            while j < bytes.len() && pan_digits <= 19 {
                if bytes[j].is_ascii_digit() {
                    pan_digits += 1;
                    j += 1;
                } else if matches!(bytes[j], b' ' | b'-') {
                    j += 1;
                } else {
                    break;
                }
            }
            if (12..=19).contains(&pan_digits) && j < bytes.len() && bytes[j] == b'^' {
                return true;
            }
        }
        // ISO/IEC 7813 Track-2: `;` followed by 12..=19 PAN digits, `=`, and >= 4 expiry/service digits
        if bytes[i] == b';' {
            let mut j = i + 1;
            let mut pan_digits = 0_usize;
            while j < bytes.len() && bytes[j].is_ascii_digit() && pan_digits <= 19 {
                pan_digits += 1;
                j += 1;
            }
            if (12..=19).contains(&pan_digits) && j + 4 < bytes.len() && bytes[j] == b'=' {
                let trailing_digits = bytes[j + 1..].iter().take(4).all(u8::is_ascii_digit);
                if trailing_digits {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_case_insensitive_secret_lowercase(lower: &str) -> Option<&'static str> {
    for &prefix in CASE_INSENSITIVE_SECRET_PREFIXES {
        if lower.contains(prefix) {
            return Some(prefix);
        }
    }
    let bytes = lower.as_bytes();

    // Case-insensitive `bearer <token>` (`>= 6` non-whitespace token chars or JWT `eyj`)
    let mut pos = 0_usize;
    while let Some(rel) = lower[pos..].find("bearer ") {
        let idx = pos + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        if prev_ok {
            let after = lower[idx + 7..].trim_start_matches(' ');
            let tok_len = after
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'_' | b'-' | b'+' | b'/' | b'=')
                })
                .count();
            if tok_len >= 6 || after.starts_with("eyj") {
                return Some("bearer ");
            }
        }
        pos = idx + 1;
    }

    // Case-insensitive OpenAI / API `sk-` (`sk-` followed by >= 12 token chars, avoiding short SKU-1 labels)
    let mut sk_pos = 0_usize;
    while let Some(rel) = lower[sk_pos..].find("sk-") {
        let idx = sk_pos + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        if prev_ok {
            let tail_len = bytes[idx + 3..]
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                .count();
            if tail_len >= 12 {
                return Some("sk-");
            }
        }
        sk_pos = idx + 1;
    }

    // Case-insensitive AWS IAM Access Key ID (`AKIA[A-Z0-9]{16}`)
    let mut akia_pos = 0_usize;
    while let Some(rel) = lower[akia_pos..].find("akia") {
        let idx = akia_pos + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after = idx + 4;
        if prev_ok && after + 16 <= bytes.len() {
            let body_ok = bytes[after..after + 16]
                .iter()
                .all(u8::is_ascii_alphanumeric);
            let next_ok = after + 16 == bytes.len() || !bytes[after + 16].is_ascii_alphanumeric();
            if body_ok && next_ok {
                return Some("akia");
            }
        }
        akia_pos = idx + 1;
    }

    // Case-insensitive Google API key (`AIza[0-9A-Za-z_-]{20,}`)
    let mut aiza_pos = 0_usize;
    while let Some(rel) = lower[aiza_pos..].find("aiza") {
        let idx = aiza_pos + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        if prev_ok {
            let tail_len = bytes[idx + 4..]
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                .count();
            if tail_len >= 20 {
                return Some("aiza");
            }
        }
        aiza_pos = idx + 1;
    }

    // Raw 32-byte hex private key (`0x` + 64 hex digits)
    let mut hex_pos = 0_usize;
    while let Some(rel) = lower[hex_pos..].find("0x") {
        let idx = hex_pos + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after = idx + 2;
        if prev_ok && after + 64 <= bytes.len() {
            let is_64_hex = bytes[after..after + 64].iter().all(u8::is_ascii_hexdigit);
            let next_ok = after + 64 == bytes.len() || !bytes[after + 64].is_ascii_hexdigit();
            if is_64_hex && next_ok {
                return Some("0x<64hex>");
            }
        }
        hex_pos = idx + 1;
    }

    None
}

/// Linear-time $O(N)$ PCI-DSS v4.0.1 PAN, SAD (CVV/CVC/CID/PIN/Track-1/Track-2), and raw-secret
/// scanner (`RT-20`).
///
/// Scans without letter-boundary exemptions across digit+separator runs (`' '`, `'-'`, `'.'`,
/// `'_'`, `'/'`, `':'`, `'\t'`), sliding every `13..=19` digit window (catching `>= 20`-digit
/// concatenated `PAN+MMYY+CVV` strings) against card IIN prefixes (`3, 4, 5, 6`) + Luhn.
pub fn scan_pci_pan_and_sad_linear(field_label: &str, text: &str) -> Result<(), WebMcpGateError> {
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "PCI-DSS / Zero-Raw-Secret violation: control character rejected in '{field_label}'"
        )));
    }

    let lower = text.to_ascii_lowercase();
    if let Some(secret_prefix) = contains_case_insensitive_secret_lowercase(&lower) {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "Zero-Raw-Secret violation: raw credential pattern '{secret_prefix}' rejected in '{field_label}'"
        )));
    }
    if contains_iso7813_track_data_lowercase(&lower) {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "PCI-DSS v4.0.1 SAD violation: ISO 7813 Track-1/Track-2 magnetic-stripe data rejected in '{field_label}'"
        )));
    }
    if let Some(sad_kw) = contains_sad_kv_fragment_lowercase(&lower) {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "PCI-DSS v4.0.1 SAD violation: card security code fragment '{sad_kw}' rejected in '{field_label}'"
        )));
    }

    // Linear single-pass extraction of digit+separator runs (zero letter-adjacency exemptions!).
    let bytes = text.as_bytes();
    let mut idx = 0_usize;
    let mut run_digits = Vec::new();
    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() {
            run_digits.clear();
            let mut end = idx;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_digit() {
                    run_digits.push(b);
                    end += 1;
                } else if is_pan_separator_byte(b) {
                    let mut look = end + 1;
                    while look < bytes.len() && is_pan_separator_byte(bytes[look]) {
                        look += 1;
                    }
                    if look < bytes.len() && bytes[look].is_ascii_digit() {
                        end = look;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }

            if run_digits.len() >= 13 {
                for start in 0..=run_digits.len().saturating_sub(13) {
                    let max_w = (run_digits.len() - start).min(19);
                    if is_card_iin_lead_digit(run_digits[start]) {
                        for w in 13..=max_w {
                            if passes_luhn_ascii_digits(&run_digits[start..start + w]) {
                                return Err(WebMcpGateError::SalesMandateError(format!(
                                    "PCI-DSS v4.0.1 Zero-Raw-PAN violation: Luhn-valid payment card PAN detected in '{field_label}'"
                                )));
                            }
                        }
                    }
                }
            }
            idx = end;
        } else {
            idx += 1;
        }
    }

    Ok(())
}

fn is_forbidden_sad_json_key(key: &str) -> bool {
    let tokens = tokenize_tool_identifier(key);
    for (i, tok) in tokens.iter().enumerate() {
        if matches!(
            tok.as_str(),
            "cvv" | "cvv2" | "cvc" | "cvc2" | "csc" | "cid" | "pin" | "track1" | "track2"
        ) {
            return true;
        }
        if tok == "security" && tokens.get(i + 1).is_some_and(|n| n == "code") {
            return true;
        }
        if tok == "card"
            && tokens
                .get(i + 1)
                .is_some_and(|n| matches!(n.as_str(), "verification" | "number" | "pan"))
        {
            return true;
        }
    }
    false
}

/// Recursively scans an arbitrary JSON value (keys and string leaves) up to depth `16` for
/// PCI-DSS PANs, SAD (`cvv`/`cvc`/`cid`/`security_code`/Track-1/2), and raw credentials (`RT-20`).
pub fn scan_pci_pan_and_sad_json_value(
    field_label: &str,
    value: &Value,
) -> Result<(), WebMcpGateError> {
    scan_pci_pan_and_sad_json_value_inner(field_label, value, 0)
}

fn scan_pci_pan_and_sad_json_value_inner(
    field_label: &str,
    value: &Value,
    depth: usize,
) -> Result<(), WebMcpGateError> {
    if depth > MAX_METADATA_SCAN_DEPTH {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "checkout metadata '{field_label}' exceeded maximum JSON recursion depth {MAX_METADATA_SCAN_DEPTH}"
        )));
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(s) => scan_pci_pan_and_sad_linear(field_label, s),
        Value::Array(items) => {
            for item in items {
                scan_pci_pan_and_sad_json_value_inner(field_label, item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if is_forbidden_sad_json_key(k) {
                    return Err(WebMcpGateError::SalesMandateError(format!(
                        "PCI-DSS v4.0.1 SAD violation: forbidden card security/PAN key '{k}' in '{field_label}'"
                    )));
                }
                scan_pci_pan_and_sad_linear(field_label, k)?;
                // Skip strict 64-hex cryptographic digests inside reserved security fields (`unacknowledgedFailureHashes`, `fieldsJcsBlake3`).
                let skip_verified_digest =
                    matches!(
                        k.as_str(),
                        "fieldsJcsBlake3"
                            | "fields_jcs_blake3"
                            | "sdMaxAmountCommitmentSha256"
                            | "sd_max_amount_commitment_sha256"
                    ) && v.as_str().is_some_and(|s| CanonicalHex64::parse(s).is_ok());
                if !skip_verified_digest {
                    scan_pci_pan_and_sad_json_value_inner(k, v, depth + 1)?;
                }
            }
            Ok(())
        }
    }
}

/// Enforces PCI-DSS v4.0.1 Zero-Raw-PAN, positive token grammar, and Zero-Raw-Secret invariants
/// on [`PaymentMandate::payment_instrument_ref`] (`RT-20`).
///
/// Enforces:
/// 1. Strict positive token grammar `^(tok|pm|x402|ach|inv|net|tap|po)[_:][A-Za-z0-9:_-]{6,96}$`,
/// 2. `< 13` total ASCII digits after stripping all non-digits (defeating separator/letter-stuffed
///    and `>= 20`-digit concatenated PAN+expiry strings), and
/// 3. Full [`scan_pci_pan_and_sad_linear`] SAD, Track-1/2, Luhn, and case-insensitive secret checks.
pub fn validate_tokenized_instrument_ref(instrument_ref: &str) -> Result<(), WebMcpGateError> {
    if instrument_ref.is_empty() {
        return Err(WebMcpGateError::SalesMandateError(
            "payment_instrument_ref must not be empty".to_string(),
        ));
    }
    if instrument_ref != instrument_ref.trim() || instrument_ref.chars().any(char::is_control) {
        return Err(WebMcpGateError::SalesMandateError(
            "payment_instrument_ref contains surrounding whitespace or control characters"
                .to_string(),
        ));
    }

    // Run deep linear SAD/secret/Track/Luhn scanner first for clear diagnostic classification.
    scan_pci_pan_and_sad_linear("payment_instrument_ref", instrument_ref)?;

    // Reject if stripping all non-digits yields >= 13 digits (catches PANs split by letters/underscores or >=20 digits).
    let stripped_digit_count = instrument_ref.bytes().filter(u8::is_ascii_digit).count();
    if stripped_digit_count >= 13 {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "PCI-DSS v4.0.1 Zero-Raw-PAN violation: payment_instrument_ref contains {stripped_digit_count} digits (>= 13 stripped-digit limit)"
        )));
    }

    // Enforce positive token grammar: `^(tok|pm|x402|ach|inv|net|tap|po)[_:][A-Za-z0-9:_-]{6,96}$`
    let Some(sep_idx) = instrument_ref.find(['_', ':']) else {
        return Err(WebMcpGateError::SalesMandateError(
            "payment_instrument_ref rejected: must match positive token grammar ^(tok|pm|x402|ach|inv|net|tap|po)[_:][A-Za-z0-9:_-]{6,96}$"
                .to_string(),
        ));
    };
    let prefix = &instrument_ref[..sep_idx];
    let body = &instrument_ref[sep_idx + 1..];
    if !ALLOWED_INSTRUMENT_TOKEN_PREFIXES.contains(&prefix)
        || !(6..=96).contains(&body.len())
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "payment_instrument_ref '{instrument_ref}' rejected: must match positive token grammar ^(tok|pm|x402|ach|inv|net|tap|po)[_:][A-Za-z0-9:_-]{{6,96}}$"
        )));
    }

    // Also block embedded SAD tokens inside underscore/hyphen-delimited token bodies (e.g. `tok_card_cvv_1234`).
    if is_forbidden_sad_json_key(body) {
        return Err(WebMcpGateError::SalesMandateError(
            "PCI-DSS v4.0.1 SAD violation: card security code token forbidden inside payment_instrument_ref"
                .to_string(),
        ));
    }

    Ok(())
}

/// Validates that `raw` is a `1..=128` byte printable ASCII token containing zero leading,
/// trailing, or interior whitespace and zero control characters (`RT-36`, `RT-37`).
pub fn validate_idempotency_token(field_label: &str, raw: &str) -> Result<(), WebMcpGateError> {
    if raw.is_empty() || raw.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "{field_label} length must be within 1..={MAX_IDEMPOTENCY_KEY_BYTES} printable ASCII bytes"
        )));
    }
    if !raw.is_ascii() || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "{field_label} must contain only printable non-whitespace ASCII tokens (0x21..=0x7E)"
        )));
    }
    Ok(())
}

fn validate_metadata_string_urls(s: &str, require_direct_url: bool) -> Result<(), WebMcpGateError> {
    let lower = s.to_ascii_lowercase();
    for pat in CONFUSED_DEPUTY_FORBIDDEN_VALUE_PATTERNS {
        if lower.contains(pat) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "Confused-Deputy guard blocked forbidden loopback/internal-MCP pattern '{pat}' in checkout arguments"
            )));
        }
    }
    let trimmed_lower = lower.trim_start();
    for scheme in CONFUSED_DEPUTY_FORBIDDEN_SCHEME_PREFIXES {
        if trimmed_lower.starts_with(scheme) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "Confused-Deputy guard blocked disallowed URI scheme '{scheme}' in checkout metadata"
            )));
        }
    }
    if require_direct_url {
        validate_external_https_url(s).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "Confused-Deputy SSRF guard rejected URL field value '{s}': {e}"
            ))
        })?;
        return Ok(());
    }
    if s.contains("://") {
        if !s.chars().any(|c| c.is_ascii_whitespace()) {
            validate_external_https_url(s).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "Confused-Deputy SSRF guard rejected metadata URL '{s}': {e}"
                ))
            })?;
        } else {
            for raw_tok in s.split_ascii_whitespace() {
                let tok = raw_tok
                    .trim_start_matches(['"', '\'', '<', '('])
                    .trim_end_matches(['"', '\'', '>', ')', ',', ';']);
                let tok_lower = tok.to_ascii_lowercase();
                for scheme in CONFUSED_DEPUTY_FORBIDDEN_SCHEME_PREFIXES {
                    if tok_lower.starts_with(scheme) {
                        return Err(WebMcpGateError::SalesMandateError(format!(
                            "Confused-Deputy guard blocked embedded non-HTTPS URI '{tok}' in checkout metadata"
                        )));
                    }
                }
                if tok.contains("://") {
                    validate_external_https_url(tok).map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "Confused-Deputy SSRF guard rejected embedded metadata URL '{tok}': {e}"
                        ))
                    })?;
                }
            }
        }
    }
    Ok(())
}

/// Recursively inspects arbitrary metadata or extra tool arguments (capped at depth `<= 16`, `RT-38`)
/// and blocks Confused-Deputy transitive internal-MCP endpoints, loopback WebSockets, outbound
/// webhook/redirect callback fields, and SSRF URLs targeting private, loopback, link-local, CGNAT,
/// single-label, or non-HTTPS hosts.
pub fn reject_confused_deputy_metadata(value: &Value) -> Result<(), WebMcpGateError> {
    reject_confused_deputy_metadata_inner(value, 0)
}

fn reject_confused_deputy_metadata_inner(
    value: &Value,
    depth: usize,
) -> Result<(), WebMcpGateError> {
    if depth > MAX_METADATA_SCAN_DEPTH {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "Confused-Deputy guard rejected metadata exceeding maximum recursion depth {MAX_METADATA_SCAN_DEPTH}"
        )));
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(s) => validate_metadata_string_urls(s, false),
        Value::Array(items) => {
            for item in items {
                reject_confused_deputy_metadata_inner(item, depth + 1)?;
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
                let key_is_url_typed =
                    collapsed_key.ends_with("url") || collapsed_key.ends_with("uri");
                if key_is_url_typed && let Value::String(s) = val {
                    if depth + 1 > MAX_METADATA_SCAN_DEPTH {
                        return Err(WebMcpGateError::SalesMandateError(format!(
                            "Confused-Deputy guard rejected metadata exceeding maximum recursion depth {MAX_METADATA_SCAN_DEPTH}"
                        )));
                    }
                    validate_metadata_string_urls(s, true)?;
                    continue;
                }
                reject_confused_deputy_metadata_inner(val, depth + 1)?;
            }
            Ok(())
        }
    }
}

/// FIDO AP2 v0.2 / `draft-ietf-oauth-sd-jwt-vc` salted selective disclosure preimage hiding Buyer
/// `max_amount_minor` reservation ceilings from Sellers during Layer-2 cart negotiation (`SOTA-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdJwtDisclosure {
    pub salt: String,
    #[serde(alias = "claim_name")]
    pub claim_name: String,
    #[serde(alias = "max_amount_minor")]
    pub max_amount_minor: u64,
}

impl SdJwtDisclosure {
    /// Canonical claim name supported for selective disclosure on [`IntentMandate`].
    pub const CLAIM_MAX_AMOUNT_MINOR: &'static str = "max_amount_minor";

    /// Constructs a validated selective disclosure for `max_amount_minor` (`SOTA-10`).
    pub fn new_max_amount(
        salt: impl Into<String>,
        max_amount_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        let disclosure = Self {
            salt: salt.into(),
            claim_name: Self::CLAIM_MAX_AMOUNT_MINOR.to_string(),
            max_amount_minor,
        };
        disclosure.validate()?;
        Ok(disclosure)
    }

    /// Validates salt entropy/hygiene, claim name, and positive RFC 7493 safe-integer bounds.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.salt.len() < 8
            || self.salt.len() > 128
            || self.salt != self.salt.trim()
            || !self.salt.is_ascii()
            || self
                .salt
                .chars()
                .any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err(WebMcpGateError::SalesMandateError(
                "SdJwtDisclosure salt must be 8..=128 trimmed printable ASCII characters"
                    .to_string(),
            ));
        }
        if self.claim_name != Self::CLAIM_MAX_AMOUNT_MINOR {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "unsupported SdJwtDisclosure claim_name '{}' (expected '{}')",
                self.claim_name,
                Self::CLAIM_MAX_AMOUNT_MINOR
            )));
        }
        if self.max_amount_minor == 0 || self.max_amount_minor > MAX_IJSON_SAFE_UINT {
            return Err(WebMcpGateError::SalesMandateError(
                "SdJwtDisclosure max_amount_minor must be in 1..=9007199254740991".to_string(),
            ));
        }
        Ok(())
    }

    /// Computes `SHA-256(JCS([salt, "max_amount_minor", max_amount_minor]))` as 64-char lowercase hex.
    pub fn compute_commitment_sha256(&self) -> Result<String, WebMcpGateError> {
        self.validate()?;
        jcs_sha256_hex(&(&self.salt, &self.claim_name, self.max_amount_minor))
    }

    /// Verifies that this disclosure hashes to `expected_commitment_sha256`, returning `max_amount_minor`.
    pub fn verify_against_commitment(
        &self,
        expected_commitment_sha256: &str,
    ) -> Result<u64, WebMcpGateError> {
        let expected = CanonicalHex64::parse(expected_commitment_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!("invalid SD-JWT-VC commitment digest: {e}"))
        })?;
        let actual_hex = self.compute_commitment_sha256()?;
        let actual = CanonicalHex64::parse(&actual_hex)?;
        // Constant-time 32-byte digest comparison
        let a_bytes = actual.to_bytes();
        let e_bytes = expected.to_bytes();
        let mut diff = 0_u8;
        for i in 0..32 {
            diff |= a_bytes[i] ^ e_bytes[i];
        }
        if diff != 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "SD-JWT-VC disclosure preimage SHA-256 does not match signed IntentMandate _sd commitment"
                    .to_string(),
            ));
        }
        Ok(self.max_amount_minor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IntentSdJwsAttachment {
    sd_max_amount_commitment_sha256: String,
}

fn split_jws_three_parts(jws: &str) -> Result<(&str, &str, &str), WebMcpGateError> {
    let mut parts = jws.split('.');
    let (Some(hdr), Some(mid), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(WebMcpGateError::SalesMandateError(
            "JWS must contain exactly 3 dot-separated segments".to_string(),
        ));
    };
    if hdr.is_empty() || sig.is_empty() {
        return Err(WebMcpGateError::SalesMandateError(
            "JWS header and signature segments must be non-empty".to_string(),
        ));
    }
    Ok((hdr, mid, sig))
}

fn attach_middle_jws_segment<T: Serialize>(
    detached_jws: &str,
    attachment: &T,
) -> Result<String, WebMcpGateError> {
    let (hdr, mid, sig) = split_jws_three_parts(detached_jws)?;
    if !mid.is_empty() {
        return Err(WebMcpGateError::SalesMandateError(
            "expected detached JWS with empty payload segment prior to attachment".to_string(),
        ));
    }
    let encoded_mid = base64url_encode(&canonicalize_jcs(attachment)?);
    Ok(format!("{hdr}.{encoded_mid}.{sig}"))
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
    #[serde(skip_serializing_if = "Option::is_none")]
    sd_max_amount_commitment_sha256: Option<&'a str>,
    currency: &'a str,
    allowed_categories: &'a BTreeSet<String>,
    human_present: bool,
    issued_at_unix: u64,
    expires_at_unix: u64,
    nonce: &'a str,
    signer_kid: &'a str,
}

/// Layer 1 AP2 `IntentMandate` (`vct: "mandate.intent.1"`, open alias `"mandate.checkout.open.1"`,
/// selective-disclosure `"mandate.intent.sd.v0.2"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentMandate {
    pub vct: String,
    pub mandate_id: String,
    pub buyer_agent_id: String,
    pub buyer_company_id: String,
    pub allowed_merchants: BTreeSet<String>,
    pub max_amount_minor: u64,
    pub currency: String,
    pub allowed_categories: BTreeSet<String>,
    pub human_present: bool,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub nonce: String,
    pub signer_kid: String,
    pub detached_jws: String,
}

impl Serialize for IntentMandate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct WireIntentMandate<'a> {
            vct: &'a str,
            mandate_id: &'a str,
            buyer_agent_id: &'a str,
            buyer_company_id: &'a str,
            allowed_merchants: &'a BTreeSet<String>,
            max_amount_minor: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            sd_max_amount_commitment_sha256: Option<String>,
            currency: &'a str,
            allowed_categories: &'a BTreeSet<String>,
            human_present: bool,
            issued_at_unix: u64,
            expires_at_unix: u64,
            nonce: &'a str,
            signer_kid: &'a str,
            detached_jws: &'a str,
        }

        let sd_commit = self.sd_max_amount_commitment_sha256().ok().flatten();
        WireIntentMandate {
            vct: &self.vct,
            mandate_id: &self.mandate_id,
            buyer_agent_id: &self.buyer_agent_id,
            buyer_company_id: &self.buyer_company_id,
            allowed_merchants: &self.allowed_merchants,
            max_amount_minor: self.max_amount_minor,
            sd_max_amount_commitment_sha256: sd_commit,
            currency: &self.currency,
            allowed_categories: &self.allowed_categories,
            human_present: self.human_present,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            nonce: &self.nonce,
            signer_kid: &self.signer_kid,
            detached_jws: &self.detached_jws,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for IntentMandate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawIntentMandate {
            #[serde(default = "default_vct_intent")]
            vct: String,
            #[serde(alias = "mandate_id")]
            mandate_id: String,
            #[serde(alias = "buyer_agent_id")]
            buyer_agent_id: String,
            #[serde(alias = "buyer_company_id")]
            buyer_company_id: String,
            #[serde(alias = "allowed_merchants")]
            allowed_merchants: BTreeSet<String>,
            #[serde(default, alias = "max_amount_minor")]
            max_amount_minor: u64,
            #[serde(default, alias = "sd_max_amount_commitment_sha256")]
            sd_max_amount_commitment_sha256: Option<String>,
            currency: String,
            #[serde(default, alias = "allowed_categories")]
            allowed_categories: BTreeSet<String>,
            #[serde(alias = "human_present")]
            human_present: bool,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(alias = "expires_at_unix")]
            expires_at_unix: u64,
            nonce: String,
            #[serde(default, alias = "signer_kid")]
            signer_kid: String,
            #[serde(default, alias = "detached_jws")]
            detached_jws: String,
        }

        let raw = RawIntentMandate::deserialize(deserializer)?;
        let mut detached_jws = raw.detached_jws;
        if let Some(ref commit_hex) = raw.sd_max_amount_commitment_sha256 {
            let _ = CanonicalHex64::parse(commit_hex).map_err(D::Error::custom)?;
            if !detached_jws.is_empty() {
                let (_, mid, _) = split_jws_three_parts(&detached_jws).map_err(D::Error::custom)?;
                if mid.is_empty() {
                    let attach = IntentSdJwsAttachment {
                        sd_max_amount_commitment_sha256: commit_hex.clone(),
                    };
                    detached_jws = attach_middle_jws_segment(&detached_jws, &attach)
                        .map_err(D::Error::custom)?;
                } else {
                    let mid_bytes = base64url_decode(mid).map_err(D::Error::custom)?;
                    let mid_val =
                        crate::jcs::parse_strict_ijson_slice(&mid_bytes, crate::jcs::MAX_JCS_DEPTH)
                            .map_err(D::Error::custom)?;
                    let parsed: IntentSdJwsAttachment =
                        serde_json::from_value(mid_val).map_err(D::Error::custom)?;
                    if &parsed.sd_max_amount_commitment_sha256 != commit_hex {
                        return Err(D::Error::custom(
                            "IntentMandate sdMaxAmountCommitmentSha256 conflicts with signed JWS attachment",
                        ));
                    }
                }
            }
        }

        Ok(Self {
            vct: raw.vct,
            mandate_id: raw.mandate_id,
            buyer_agent_id: raw.buyer_agent_id,
            buyer_company_id: raw.buyer_company_id,
            allowed_merchants: raw.allowed_merchants,
            max_amount_minor: raw.max_amount_minor,
            currency: raw.currency,
            allowed_categories: raw.allowed_categories,
            human_present: raw.human_present,
            issued_at_unix: raw.issued_at_unix,
            expires_at_unix: raw.expires_at_unix,
            nonce: raw.nonce,
            signer_kid: raw.signer_kid,
            detached_jws,
        })
    }
}

impl IntentMandate {
    fn unsigned_claims<'a>(&'a self, sd_commitment: Option<&'a str>) -> UnsignedIntentClaims<'a> {
        UnsignedIntentClaims {
            vct: &self.vct,
            mandate_id: &self.mandate_id,
            buyer_agent_id: &self.buyer_agent_id,
            buyer_company_id: &self.buyer_company_id,
            allowed_merchants: &self.allowed_merchants,
            max_amount_minor: self.max_amount_minor,
            sd_max_amount_commitment_sha256: sd_commitment,
            currency: &self.currency,
            allowed_categories: &self.allowed_categories,
            human_present: self.human_present,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            nonce: &self.nonce,
            signer_kid: &self.signer_kid,
        }
    }

    /// Extracts the signed 64-hex `SD-JWT-VC` `max_amount_minor` commitment when this
    /// [`IntentMandate`] was blinded via [`Self::sign_with_sd_disclosure`] (`SOTA-10`).
    pub fn sd_max_amount_commitment_sha256(&self) -> Result<Option<String>, WebMcpGateError> {
        if self.detached_jws.trim().is_empty() {
            return Ok(None);
        }
        let (_, mid, _) = split_jws_three_parts(&self.detached_jws)?;
        if mid.is_empty() {
            return Ok(None);
        }
        let mid_bytes = base64url_decode(mid)?;
        let mid_val = crate::jcs::parse_strict_ijson_slice(&mid_bytes, crate::jcs::MAX_JCS_DEPTH)
            .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid IntentMandate SD-JWT-VC attachment JSON: {e}"
            ))
        })?;
        let attachment: IntentSdJwsAttachment = serde_json::from_value(mid_val).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid IntentMandate SD-JWT-VC attachment JSON: {e}"
            ))
        })?;
        let _ = CanonicalHex64::parse(&attachment.sd_max_amount_commitment_sha256)?;
        Ok(Some(attachment.sd_max_amount_commitment_sha256))
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS unsigned claims.
    pub fn compute_intent_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        let sd_commit = self.sd_max_amount_commitment_sha256()?;
        jcs_sha256_hex(&self.unsigned_claims(sd_commit.as_deref()))
    }

    /// Sets `signer_kid`, signs the RFC 8785 JCS unsigned claims with `signer` using
    /// [`JwsArtifactTyp::Ap2IntentMandate`], and returns `intent_hash_sha256`.
    pub fn sign_with(&mut self, signer: &Ed25519Identity) -> Result<String, WebMcpGateError> {
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        let _ = CompanyId::parse(&self.buyer_company_id)?;
        validate_idempotency_token("IntentMandate.nonce", &self.nonce)?;
        validate_currency_code(&self.currency)?;
        self.signer_kid = signer.kid().to_string();
        let jws = signer.sign_detached_jws_typed(
            &self.unsigned_claims(None),
            JwsArtifactTyp::Ap2IntentMandate,
        )?;
        self.detached_jws = jws;
        self.compute_intent_hash_sha256()
    }

    /// Blinds `self.max_amount_minor` to `0`, binds `SHA-256(JCS([salt, "max_amount_minor", val]))`
    /// as a signed FIDO AP2 v0.2 `SD-JWT-VC` commitment (`SOTA-10`), signs with `signer` using
    /// [`JwsArtifactTyp::Ap2IntentMandate`], and returns `intent_hash_sha256`.
    pub fn sign_with_sd_disclosure(
        &mut self,
        signer: &Ed25519Identity,
        disclosure: &SdJwtDisclosure,
    ) -> Result<String, WebMcpGateError> {
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        let _ = CompanyId::parse(&self.buyer_company_id)?;
        validate_idempotency_token("IntentMandate.nonce", &self.nonce)?;
        validate_currency_code(&self.currency)?;
        let commitment = disclosure.compute_commitment_sha256()?;
        if self.vct == VCT_INTENT_MANDATE_V1 {
            self.vct = VCT_INTENT_SD_JWT_V02.to_string();
        }
        self.max_amount_minor = 0;
        self.signer_kid = signer.kid().to_string();
        let raw_detached = signer.sign_detached_jws_typed(
            &self.unsigned_claims(Some(&commitment)),
            JwsArtifactTyp::Ap2IntentMandate,
        )?;
        self.detached_jws = attach_middle_jws_segment(
            &raw_detached,
            &IntentSdJwsAttachment {
                sd_max_amount_commitment_sha256: commitment,
            },
        )?;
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
        if self.vct != VCT_INTENT_MANDATE_V1
            && self.vct != VCT_INTENT_OPEN_ALIAS_V1
            && self.vct != VCT_INTENT_SD_JWT_V02
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "invalid IntentMandate vct '{}' (expected '{}', '{}', or '{}')",
                self.vct, VCT_INTENT_MANDATE_V1, VCT_INTENT_OPEN_ALIAS_V1, VCT_INTENT_SD_JWT_V02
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
        validate_idempotency_token("IntentMandate.nonce", &self.nonce)?;
        if self.allowed_merchants.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(
                "IntentMandate allowed_merchants must not be empty".to_string(),
            ));
        }

        let sd_commit = self.sd_max_amount_commitment_sha256()?;
        match sd_commit.as_deref() {
            Some(_) => {
                if self.max_amount_minor != 0 {
                    return Err(WebMcpGateError::SalesMandateError(
                        "SD-JWT-VC blinded IntentMandate must carry max_amount_minor == 0 on wire"
                            .to_string(),
                    ));
                }
            }
            None => {
                if self.vct == VCT_INTENT_SD_JWT_V02 {
                    return Err(WebMcpGateError::SalesMandateError(
                        "IntentMandate vct 'mandate.intent.sd.v0.2' missing signed _sd commitment"
                            .to_string(),
                    ));
                }
                if self.max_amount_minor == 0 {
                    return Err(WebMcpGateError::SalesMandateError(
                        "IntentMandate max_amount_minor must be > 0".to_string(),
                    ));
                }
            }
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
        if self.issued_at_unix > now_unix.saturating_add(MAX_X402_CLOCK_SKEW_SECS) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "IntentMandate '{}' issued_at_unix ({}) is future-dated beyond allowed clock skew ({now_unix} + {MAX_X402_CLOCK_SKEW_SECS}s)",
                self.mandate_id, self.issued_at_unix
            )));
        }

        let (hdr_seg, _, sig_seg) = split_jws_three_parts(&self.detached_jws)?;
        let bare_detached = format!("{hdr_seg}..{sig_seg}");
        let header = verify_detached_jws_with_typ(
            &bare_detached,
            &self.unsigned_claims(sd_commit.as_deref()),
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

        jcs_sha256_hex(&self.unsigned_claims(sd_commit.as_deref()))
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
        validate_idempotency_token("PaymentMandate.idempotency_key", &self.idempotency_key)?;
        let _ = PrincipalId::parse(&self.payee_merchant_id)?;
        let _ = validate_currency_code(&self.currency)?;
        let _ = CanonicalHex64::parse(&self.intent_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate invalid intent_hash_sha256: {e}"
            ))
        })?;
        let _ = CanonicalHex64::parse(&self.checkout_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate invalid checkout_hash_sha256: {e}"
            ))
        })?;
        if let Some(ref th) = self.hitl_ticket_hash {
            let _ = CanonicalHex64::parse(th).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "PaymentMandate invalid hitl_ticket_hash: {e}"
                ))
            })?;
        }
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
        validate_idempotency_token("PaymentMandate.idempotency_key", &self.idempotency_key)?;
        let _ = validate_currency_code(&self.currency)?;
        let _ = CanonicalHex64::parse(&self.intent_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate invalid intent_hash_sha256: {e}"
            ))
        })?;
        let _ = CanonicalHex64::parse(&self.checkout_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate invalid checkout_hash_sha256: {e}"
            ))
        })?;
        if let Some(ref th) = self.hitl_ticket_hash {
            let _ = CanonicalHex64::parse(th).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "PaymentMandate invalid hitl_ticket_hash: {e}"
                ))
            })?;
        }

        if self.expires_at_unix <= self.issued_at_unix
            || now_unix >= self.expires_at_unix
            || self.issued_at_unix > now_unix.saturating_add(MAX_X402_CLOCK_SKEW_SECS)
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "PaymentMandate '{}' is expired, future-dated, or has invalid validity window",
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

/// W3C WebAuthn / FIDO2 hardware passkey assertion proving live human presence (`UP = 1`, bit `0x01`)
/// and user verification (`UV = 1`, bit `0x04`) over a HITL approval ticket hash (`SOTA-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WebAuthnHitlAssertion {
    #[serde(alias = "credential_id")]
    pub credential_id: String,
    #[serde(alias = "authenticator_data", alias = "authenticator_data_b64")]
    pub authenticator_data: String,
    #[serde(alias = "client_data_json")]
    pub client_data_json: String,
    #[serde(
        default,
        alias = "signature_b64",
        skip_serializing_if = "Option::is_none"
    )]
    pub signature: Option<String>,
}

impl WebAuthnHitlAssertion {
    /// WebAuthn `authenticatorData` User Present (`UP`) flag bit (`0x01`).
    pub const FLAG_USER_PRESENT: u8 = 0x01;
    /// WebAuthn `authenticatorData` User Verified (`UV`) flag bit (`0x04`).
    pub const FLAG_USER_VERIFIED: u8 = 0x04;

    /// Constructs and signs an Ed25519 FIDO2/WebAuthn assertion binding `ticket_hash_sha256` with
    /// explicit `flags` (use `FLAG_USER_PRESENT | FLAG_USER_VERIFIED` = `0x05` for valid assertions).
    pub fn sign_ed25519_passkey_with_flags(
        credential_id_raw: &[u8],
        rp_origin: &str,
        flags: u8,
        sign_count: u32,
        ticket_hash_sha256: &str,
        passkey_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        if credential_id_raw.is_empty() || credential_id_raw.len() > 256 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn credential_id must be 1..=256 bytes".to_string(),
            ));
        }
        let parsed_origin = CanonicalOrigin::parse(rp_origin)?;
        let ticket_hex = CanonicalHex64::parse(ticket_hash_sha256)?;

        let rp_id_hash = Sha256::digest(parsed_origin.host().as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());

        let challenge_b64 = base64url_encode(&ticket_hex.to_bytes());
        let client_data_obj = json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": parsed_origin.as_str(),
            "crossOrigin": false,
        });
        let client_data_str = serde_json::to_string(&client_data_obj)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

        let client_data_hash = Sha256::digest(client_data_str.as_bytes());
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_data_hash);

        let sig_jws = passkey_signer.sign_detached_jws_typed(
            &json!({
                "webauthnSignedInputB64": base64url_encode(&signed_msg),
            }),
            JwsArtifactTyp::Ap2HitlTicket,
        )?;

        Ok(Self {
            credential_id: base64url_encode(credential_id_raw),
            authenticator_data: base64url_encode(&auth_data),
            client_data_json: client_data_str,
            signature: Some(sig_jws),
        })
    }

    /// Constructs and signs a hardware-verified (`UP=1, UV=1`) Ed25519 WebAuthn HITL assertion (`SOTA-10`).
    pub fn sign_verified_passkey(
        credential_id_raw: &[u8],
        rp_origin: &str,
        sign_count: u32,
        ticket_hash_sha256: &str,
        passkey_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        Self::sign_ed25519_passkey_with_flags(
            credential_id_raw,
            rp_origin,
            Self::FLAG_USER_PRESENT | Self::FLAG_USER_VERIFIED,
            sign_count,
            ticket_hash_sha256,
            passkey_signer,
        )
    }

    /// Verifies W3C WebAuthn `authenticatorData` (`>= 37` bytes, `UP == 1`, `UV == 1`, `rpIdHash`),
    /// `clientDataJSON` (`type == "webauthn.get"`, `crossOrigin != true`, `challenge` binding
    /// `expected_ticket_hash_sha256`), and optional passkey signature (`SOTA-10`).
    pub fn verify(
        &self,
        expected_ticket_hash_sha256: &str,
        expected_passkey_vk: Option<&[u8; 32]>,
        require_signature: bool,
    ) -> Result<(), WebMcpGateError> {
        let cred_bytes = base64url_decode(self.credential_id.trim()).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid WebAuthn credential_id base64url: {e}"
            ))
        })?;
        if cred_bytes.is_empty() || cred_bytes.len() > 256 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn credential_id decoded length must be 1..=256 bytes".to_string(),
            ));
        }

        let auth_data = base64url_decode(self.authenticator_data.trim()).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid WebAuthn authenticator_data base64url: {e}"
            ))
        })?;
        if auth_data.len() < 37 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthn authenticator_data length {} < minimum 37 bytes",
                auth_data.len()
            )));
        }

        let flags = auth_data[32];
        if (flags & Self::FLAG_USER_PRESENT) == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn HITL assertion rejected: User Present (UP=1, bit 0x01) flag is 0"
                    .to_string(),
            ));
        }
        if (flags & Self::FLAG_USER_VERIFIED) == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn HITL assertion rejected: User Verified (UV=1, bit 0x04) flag is 0"
                    .to_string(),
            ));
        }

        let raw_cd_trimmed = self.client_data_json.trim();
        let client_data_bytes = if raw_cd_trimmed.starts_with('{') {
            raw_cd_trimmed.as_bytes().to_vec()
        } else {
            base64url_decode(raw_cd_trimmed).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "invalid WebAuthn client_data_json encoding: {e}"
                ))
            })?
        };
        let client_data: Value =
            crate::jcs::parse_strict_ijson_slice(&client_data_bytes, crate::jcs::MAX_JCS_DEPTH)
                .map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid WebAuthn clientDataJSON: {e}"
                    ))
                })?;

        if client_data.get("type").and_then(Value::as_str) != Some("webauthn.get") {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn clientDataJSON 'type' must equal 'webauthn.get'".to_string(),
            ));
        }
        if client_data.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn crossOrigin=true assertion rejected".to_string(),
            ));
        }

        let origin_str = client_data
            .get("origin")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::SalesMandateError(
                    "WebAuthn clientDataJSON missing string 'origin'".to_string(),
                )
            })?;
        let parsed_cd_origin = CanonicalOrigin::parse(origin_str)?;
        let expected_rp_hash = Sha256::digest(parsed_cd_origin.host().as_bytes());
        if auth_data[..32] != expected_rp_hash[..] {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn authenticatorData rpIdHash does not match SHA-256(clientDataJSON.origin.host)"
                    .to_string(),
            ));
        }

        let challenge_str = client_data
            .get("challenge")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebMcpGateError::SalesMandateError(
                    "WebAuthn clientDataJSON missing string 'challenge'".to_string(),
                )
            })?;
        let ticket_hex = CanonicalHex64::parse(expected_ticket_hash_sha256)?;
        let expected_b64_bytes = base64url_encode(&ticket_hex.to_bytes());
        let expected_b64_ascii = base64url_encode(ticket_hex.as_str().as_bytes());
        if challenge_str != ticket_hex.as_str()
            && challenge_str != expected_b64_bytes
            && challenge_str != expected_b64_ascii
        {
            return Err(WebMcpGateError::SalesMandateError(
                "WebAuthn clientDataJSON challenge does not bind expected HitlApprovalTicket SHA-256"
                    .to_string(),
            ));
        }

        match (&self.signature, expected_passkey_vk) {
            (Some(sig_str), Some(vk_bytes)) => {
                let client_data_hash = Sha256::digest(&client_data_bytes);
                let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
                signed_msg.extend_from_slice(&auth_data);
                signed_msg.extend_from_slice(&client_data_hash);

                if sig_str.contains("..") {
                    let _ = verify_detached_jws_with_typ(
                        sig_str,
                        &json!({
                            "webauthnSignedInputB64": base64url_encode(&signed_msg),
                        }),
                        vk_bytes,
                        JwsArtifactTyp::Ap2HitlTicket,
                    )
                    .map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "WebAuthn passkey JWS signature verification failed: {e}"
                        ))
                    })?;
                } else {
                    let raw_sig = base64url_decode(sig_str).map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "invalid WebAuthn signature base64url: {e}"
                        ))
                    })?;
                    let sig_arr: [u8; 64] = raw_sig.as_slice().try_into().map_err(|_| {
                        WebMcpGateError::SalesMandateError(
                            "WebAuthn Ed25519 signature must be 64 bytes".to_string(),
                        )
                    })?;
                    let vk = VerifyingKey::from_bytes(vk_bytes).map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "invalid WebAuthn verifying key: {e}"
                        ))
                    })?;
                    if vk.is_weak() {
                        return Err(WebMcpGateError::SalesMandateError(
                            "rejected weak WebAuthn Ed25519 public key".to_string(),
                        ));
                    }
                    let signature = Signature::from_bytes(&sig_arr);
                    vk.verify_strict(&signed_msg, &signature).map_err(|e| {
                        WebMcpGateError::SalesMandateError(format!(
                            "WebAuthn Ed25519 passkey signature invalid: {e}"
                        ))
                    })?;
                }
            }
            (None, _) if require_signature => {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires signed WebAuthn passkey assertion signature"
                        .to_string(),
                ));
            }
            _ => {}
        }

        Ok(())
    }
}

/// Cryptographically bound payment-rail, instrument, tenant/agent principal, mid-chain failure
/// acknowledgement, and optional WebAuthn hardware assertion claims signed inside
/// [`HitlApprovalTicket`] (`RT-18`, `RT-21`, `SOTA-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HitlTicketScopeBinding {
    #[serde(alias = "buyer_company_id")]
    pub buyer_company_id: String,
    #[serde(alias = "buyer_agent_id")]
    pub buyer_agent_id: String,
    #[serde(alias = "payment_rail")]
    pub payment_rail: SalesPaymentRail,
    #[serde(alias = "payment_instrument_ref")]
    pub payment_instrument_ref: String,
    #[serde(alias = "total_amount_minor")]
    pub total_amount_minor: u64,
    pub currency: String,
    #[serde(
        default,
        alias = "acknowledged_failure_hashes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub acknowledged_failure_hashes: Vec<String>,
    #[serde(
        default,
        alias = "webauthn_assertion",
        skip_serializing_if = "Option::is_none"
    )]
    pub webauthn_assertion: Option<WebAuthnHitlAssertion>,
}

impl HitlTicketScopeBinding {
    /// Validates canonical company/agent identifiers, tokenized instrument reference, currency,
    /// and 64-hex failure digests.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let _ = CompanyId::parse(&self.buyer_company_id)?;
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        validate_tokenized_instrument_ref(&self.payment_instrument_ref)?;
        let _ = validate_currency_code(&self.currency)?;
        for h in &self.acknowledged_failure_hashes {
            let _ = CanonicalHex64::parse(h).map_err(|e| {
                WebMcpGateError::SalesMandateError(format!(
                    "invalid acknowledged_failure_hashes digest '{h}': {e}"
                ))
            })?;
        }
        Ok(())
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
    #[serde(skip_serializing_if = "Option::is_none")]
    buyer_company_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buyer_agent_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_rail: Option<SalesPaymentRail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_instrument_ref: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_amount_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    currency: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acknowledged_failure_hashes: Option<&'a [String]>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedHitlTicketJwsClaims<'a> {
    #[serde(flatten)]
    core: UnsignedHitlTicketClaims<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    webauthn_assertion: Option<&'a WebAuthnHitlAssertion>,
}

/// Cryptographic HITL approval grant signed by a Trusted Surface Ed25519 key and strictly pinned
/// to `(checkout_hash_sha256, state_version, merchant_origin, tool_name)` plus optional/policy-gated
/// [`HitlTicketScopeBinding`] (`buyer_company_id`, `buyer_agent_id`, `payment_rail`,
/// `payment_instrument_ref`, `total_amount_minor`, `currency`, `acknowledged_failure_hashes`,
/// `webauthn_assertion`, `RT-18`, `RT-21`, `SOTA-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitlApprovalTicket {
    pub ticket_id: String,
    pub checkout_hash_sha256: String,
    pub state_version: u64,
    pub merchant_origin: String,
    pub tool_name: String,
    pub approver_id: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signer_kid: String,
    pub detached_jws: String,
}

impl Serialize for HitlApprovalTicket {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct WireHitlApprovalTicket<'a> {
            ticket_id: &'a str,
            checkout_hash_sha256: &'a str,
            state_version: u64,
            merchant_origin: &'a str,
            tool_name: &'a str,
            approver_id: &'a str,
            issued_at_unix: u64,
            expires_at_unix: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            buyer_company_id: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            buyer_agent_id: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_rail: Option<SalesPaymentRail>,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_instrument_ref: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            total_amount_minor: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            currency: Option<String>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            acknowledged_failure_hashes: Vec<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            webauthn_assertion: Option<WebAuthnHitlAssertion>,
            signer_kid: &'a str,
            detached_jws: &'a str,
        }

        let binding = self.scope_binding().ok().flatten();
        WireHitlApprovalTicket {
            ticket_id: &self.ticket_id,
            checkout_hash_sha256: &self.checkout_hash_sha256,
            state_version: self.state_version,
            merchant_origin: &self.merchant_origin,
            tool_name: &self.tool_name,
            approver_id: &self.approver_id,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            buyer_company_id: binding.as_ref().map(|b| b.buyer_company_id.clone()),
            buyer_agent_id: binding.as_ref().map(|b| b.buyer_agent_id.clone()),
            payment_rail: binding.as_ref().map(|b| b.payment_rail),
            payment_instrument_ref: binding.as_ref().map(|b| b.payment_instrument_ref.clone()),
            total_amount_minor: binding.as_ref().map(|b| b.total_amount_minor),
            currency: binding.as_ref().map(|b| b.currency.clone()),
            acknowledged_failure_hashes: binding
                .as_ref()
                .map_or_else(Vec::new, |b| b.acknowledged_failure_hashes.clone()),
            webauthn_assertion: binding.and_then(|b| b.webauthn_assertion),
            signer_kid: &self.signer_kid,
            detached_jws: &self.detached_jws,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HitlApprovalTicket {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawHitlApprovalTicket {
            #[serde(alias = "ticket_id")]
            ticket_id: String,
            #[serde(alias = "checkout_hash_sha256")]
            checkout_hash_sha256: String,
            #[serde(alias = "state_version")]
            state_version: u64,
            #[serde(alias = "merchant_origin")]
            merchant_origin: String,
            #[serde(alias = "tool_name")]
            tool_name: String,
            #[serde(alias = "approver_id")]
            approver_id: String,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(alias = "expires_at_unix")]
            expires_at_unix: u64,
            #[serde(default, alias = "buyer_company_id")]
            buyer_company_id: Option<String>,
            #[serde(default, alias = "buyer_agent_id")]
            buyer_agent_id: Option<String>,
            #[serde(default, alias = "payment_rail")]
            payment_rail: Option<SalesPaymentRail>,
            #[serde(default, alias = "payment_instrument_ref")]
            payment_instrument_ref: Option<String>,
            #[serde(default, alias = "total_amount_minor")]
            total_amount_minor: Option<u64>,
            #[serde(default)]
            currency: Option<String>,
            #[serde(default, alias = "acknowledged_failure_hashes")]
            acknowledged_failure_hashes: Vec<String>,
            #[serde(default, alias = "webauthn_assertion")]
            webauthn_assertion: Option<WebAuthnHitlAssertion>,
            #[serde(default, alias = "signer_kid")]
            signer_kid: String,
            #[serde(default, alias = "detached_jws")]
            detached_jws: String,
        }

        let raw = RawHitlApprovalTicket::deserialize(deserializer)?;
        let has_any_scope_field = raw.buyer_company_id.is_some()
            || raw.buyer_agent_id.is_some()
            || raw.payment_rail.is_some()
            || raw.payment_instrument_ref.is_some()
            || raw.total_amount_minor.is_some()
            || raw.currency.is_some()
            || !raw.acknowledged_failure_hashes.is_empty()
            || raw.webauthn_assertion.is_some();

        let mut detached_jws = raw.detached_jws;
        if has_any_scope_field {
            let (
                Some(buyer_company_id),
                Some(buyer_agent_id),
                Some(payment_rail),
                Some(payment_instrument_ref),
                Some(total_amount_minor),
                Some(currency),
            ) = (
                raw.buyer_company_id,
                raw.buyer_agent_id,
                raw.payment_rail,
                raw.payment_instrument_ref,
                raw.total_amount_minor,
                raw.currency,
            )
            else {
                return Err(D::Error::custom(
                    "bound HitlApprovalTicket requires buyerCompanyId, buyerAgentId, paymentRail, paymentInstrumentRef, totalAmountMinor, and currency",
                ));
            };
            let wire_binding = HitlTicketScopeBinding {
                buyer_company_id,
                buyer_agent_id,
                payment_rail,
                payment_instrument_ref,
                total_amount_minor,
                currency,
                acknowledged_failure_hashes: raw.acknowledged_failure_hashes,
                webauthn_assertion: raw.webauthn_assertion,
            };
            wire_binding.validate().map_err(D::Error::custom)?;

            if !detached_jws.is_empty() {
                let (_, mid, _) = split_jws_three_parts(&detached_jws).map_err(D::Error::custom)?;
                if mid.is_empty() {
                    detached_jws = attach_middle_jws_segment(&detached_jws, &wire_binding)
                        .map_err(D::Error::custom)?;
                } else {
                    let mid_bytes = base64url_decode(mid).map_err(D::Error::custom)?;
                    let mid_val =
                        crate::jcs::parse_strict_ijson_slice(&mid_bytes, crate::jcs::MAX_JCS_DEPTH)
                            .map_err(D::Error::custom)?;
                    let jws_binding: HitlTicketScopeBinding =
                        serde_json::from_value(mid_val).map_err(D::Error::custom)?;
                    if jws_binding != wire_binding {
                        return Err(D::Error::custom(
                            "HitlApprovalTicket JSON scope fields conflict with signed JWS binding",
                        ));
                    }
                }
            }
        }

        Ok(Self {
            ticket_id: raw.ticket_id,
            checkout_hash_sha256: raw.checkout_hash_sha256,
            state_version: raw.state_version,
            merchant_origin: raw.merchant_origin,
            tool_name: raw.tool_name,
            approver_id: raw.approver_id,
            issued_at_unix: raw.issued_at_unix,
            expires_at_unix: raw.expires_at_unix,
            signer_kid: raw.signer_kid,
            detached_jws,
        })
    }
}

impl HitlApprovalTicket {
    fn core_claims<'a>(
        &'a self,
        signer_kid: &'a str,
        binding: Option<&'a HitlTicketScopeBinding>,
    ) -> UnsignedHitlTicketClaims<'a> {
        UnsignedHitlTicketClaims {
            ticket_id: &self.ticket_id,
            checkout_hash_sha256: &self.checkout_hash_sha256,
            state_version: self.state_version,
            merchant_origin: &self.merchant_origin,
            tool_name: &self.tool_name,
            approver_id: &self.approver_id,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            signer_kid,
            buyer_company_id: binding.map(|b| b.buyer_company_id.as_str()),
            buyer_agent_id: binding.map(|b| b.buyer_agent_id.as_str()),
            payment_rail: binding.map(|b| b.payment_rail),
            payment_instrument_ref: binding.map(|b| b.payment_instrument_ref.as_str()),
            total_amount_minor: binding.map(|b| b.total_amount_minor),
            currency: binding.map(|b| b.currency.as_str()),
            acknowledged_failure_hashes: binding.map(|b| b.acknowledged_failure_hashes.as_slice()),
        }
    }

    fn full_jws_claims<'a>(
        &'a self,
        signer_kid: &'a str,
        binding: Option<&'a HitlTicketScopeBinding>,
    ) -> UnsignedHitlTicketJwsClaims<'a> {
        UnsignedHitlTicketJwsClaims {
            core: self.core_claims(signer_kid, binding),
            webauthn_assertion: binding.and_then(|b| b.webauthn_assertion.as_ref()),
        }
    }

    /// Extracts the signed [`HitlTicketScopeBinding`] attached to this ticket, when present.
    pub fn scope_binding(&self) -> Result<Option<HitlTicketScopeBinding>, WebMcpGateError> {
        if self.detached_jws.trim().is_empty() {
            return Ok(None);
        }
        let (_, mid, _) = split_jws_three_parts(&self.detached_jws)?;
        if mid.is_empty() {
            return Ok(None);
        }
        let mid_bytes = base64url_decode(mid)?;
        let mid_val = crate::jcs::parse_strict_ijson_slice(&mid_bytes, crate::jcs::MAX_JCS_DEPTH)
            .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid HitlApprovalTicket scope binding JSON: {e}"
            ))
        })?;
        let binding: HitlTicketScopeBinding = serde_json::from_value(mid_val).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid HitlApprovalTicket scope binding JSON: {e}"
            ))
        })?;
        binding.validate()?;
        Ok(Some(binding))
    }

    /// Precomputes the canonical 64-hex `ticket_hash_sha256` for a bound ticket before sealing
    /// (allowing hardware FIDO2 passkeys to sign `ticket_hash_sha256` in `clientDataJSON.challenge`
    /// prior to [`Self::sign_bound`], `SOTA-10`).
    pub fn compute_bound_ticket_hash_sha256(
        &self,
        binding: &HitlTicketScopeBinding,
        signer_kid: &str,
    ) -> Result<String, WebMcpGateError> {
        binding.validate()?;
        jcs_sha256_hex(&self.core_claims(signer_kid, Some(binding)))
    }

    /// Computes the 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS unsigned claims.
    pub fn compute_ticket_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        let binding = self.scope_binding()?;
        jcs_sha256_hex(&self.core_claims(&self.signer_kid, binding.as_ref()))
    }

    /// Signs a legacy/base ticket with `hitl_surface_signer` using [`JwsArtifactTyp::Ap2HitlTicket`]
    /// and returns `ticket_hash_sha256`.
    ///
    /// Prefer [`Self::sign_bound`] or [`Self::sign_for_checkout`] in `v0.4.0` callers to bind
    /// payment rail, tokenized instrument, principal identity, mid-chain failure hashes, and
    /// optional WebAuthn `UV=1` passkey assertions (`RT-18`, `RT-21`, `SOTA-10`).
    pub fn sign_with(
        &mut self,
        hitl_surface_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        self.signer_kid = hitl_surface_signer.kid().to_string();
        self.detached_jws = hitl_surface_signer.sign_detached_jws_typed(
            &self.core_claims(&self.signer_kid, None),
            JwsArtifactTyp::Ap2HitlTicket,
        )?;
        self.compute_ticket_hash_sha256()
    }

    /// Signs this ticket together with a strict [`HitlTicketScopeBinding`] (`RT-18`, `RT-21`,
    /// `SOTA-10`) using [`JwsArtifactTyp::Ap2HitlTicket`], returning `ticket_hash_sha256`.
    pub fn sign_bound(
        &mut self,
        binding: &HitlTicketScopeBinding,
        hitl_surface_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        binding.validate()?;
        self.signer_kid = hitl_surface_signer.kid().to_string();
        let ticket_hash = self.compute_bound_ticket_hash_sha256(binding, &self.signer_kid)?;
        if let Some(ref assertion) = binding.webauthn_assertion {
            assertion.verify(
                &ticket_hash,
                Some(&hitl_surface_signer.verifying_key_bytes()),
                assertion.signature.is_some(),
            )?;
        }
        let raw_detached = hitl_surface_signer.sign_detached_jws_typed(
            &self.full_jws_claims(&self.signer_kid, Some(binding)),
            JwsArtifactTyp::Ap2HitlTicket,
        )?;
        self.detached_jws = attach_middle_jws_segment(&raw_detached, binding)?;
        Ok(ticket_hash)
    }

    /// Convenience helper binding `(intent, cart, payment, acknowledged_failure_hashes,
    /// webauthn_assertion)` directly into this [`HitlApprovalTicket`] and signing with
    /// `hitl_surface_signer` (`RT-18`, `RT-21`, `SOTA-10`).
    pub fn sign_for_checkout(
        &mut self,
        intent: &IntentMandate,
        cart: &CartMandate,
        payment: &PaymentMandate,
        acknowledged_failure_hashes: Vec<String>,
        webauthn_assertion: Option<WebAuthnHitlAssertion>,
        hitl_surface_signer: &Ed25519Identity,
    ) -> Result<String, WebMcpGateError> {
        let binding = HitlTicketScopeBinding {
            buyer_company_id: intent.buyer_company_id.clone(),
            buyer_agent_id: intent.buyer_agent_id.clone(),
            payment_rail: payment.payment_rail,
            payment_instrument_ref: payment.payment_instrument_ref.clone(),
            total_amount_minor: cart.total_amount_minor,
            currency: cart.currency.clone(),
            acknowledged_failure_hashes,
            webauthn_assertion,
        };
        self.sign_bound(&binding, hitl_surface_signer)
    }

    /// Verifies expiry, exact binding to `(checkout_hash_sha256, state_version, merchant_origin, tool_name)`,
    /// optional attached WebAuthn assertion, and Trusted Surface Ed25519 JWS signature
    /// (`typ = "ap2-hitl-ticket+jws"`), returning `ticket_hash_sha256`.
    pub fn verify_binding(
        &self,
        expected_surface_vk: &[u8; 32],
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        let (ticket_hash, _) = self.verify_binding_and_extract_scope(
            expected_surface_vk,
            expected_checkout_hash,
            expected_state_version,
            expected_merchant_origin,
            expected_tool_name,
            now_unix,
            false,
        )?;
        Ok(ticket_hash)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_binding_and_extract_scope(
        &self,
        expected_surface_vk: &[u8; 32],
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        now_unix: u64,
        require_webauthn_sig: bool,
    ) -> Result<(String, Option<HitlTicketScopeBinding>), WebMcpGateError> {
        if self.ticket_id.trim().is_empty()
            || self.approver_id.trim().is_empty()
            || self.signer_kid.trim().is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "HitlApprovalTicket missing ticket_id, approver_id, or signer_kid".to_string(),
            ));
        }
        if self.expires_at_unix <= self.issued_at_unix
            || now_unix >= self.expires_at_unix
            || self.issued_at_unix > now_unix.saturating_add(MAX_X402_CLOCK_SKEW_SECS)
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket '{}' expired or future-dated at {} (now = {now_unix})",
                self.ticket_id, self.expires_at_unix
            )));
        }
        let _ = CanonicalHex64::parse(&self.checkout_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "HitlApprovalTicket invalid checkout_hash_sha256: {e}"
            ))
        })?;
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

        let binding = self.scope_binding()?;
        let (hdr_seg, _, sig_seg) = split_jws_three_parts(&self.detached_jws)?;
        let bare_detached = format!("{hdr_seg}..{sig_seg}");

        let hdr = match binding.as_ref() {
            Some(b) => verify_detached_jws_with_typ(
                &bare_detached,
                &self.full_jws_claims(&self.signer_kid, Some(b)),
                expected_surface_vk,
                JwsArtifactTyp::Ap2HitlTicket,
            ),
            None => verify_detached_jws_with_typ(
                &bare_detached,
                &self.core_claims(&self.signer_kid, None),
                expected_surface_vk,
                JwsArtifactTyp::Ap2HitlTicket,
            ),
        }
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

        let ticket_hash = jcs_sha256_hex(&self.core_claims(&self.signer_kid, binding.as_ref()))?;
        if let Some(ref b) = binding
            && let Some(ref assertion) = b.webauthn_assertion
        {
            assertion.verify(
                &ticket_hash,
                Some(expected_surface_vk),
                require_webauthn_sig,
            )?;
        }

        Ok((ticket_hash, binding))
    }

    /// Verifies full HITL ticket cryptographic binding, rail/instrument/principal/amount/currency
    /// parity (`RT-18`), mid-chain failure hash coverage (`RT-21`), and WebAuthn `UV=1` policy
    /// requirements (`SOTA-10`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_checkout_scope(
        &self,
        expected_surface_vk: &[u8; 32],
        intent: &IntentMandate,
        cart: &CartMandate,
        payment: &PaymentMandate,
        expected_checkout_hash: &str,
        expected_state_version: u64,
        expected_merchant_origin: &str,
        expected_tool_name: &str,
        unacknowledged_failure_hashes: &[String],
        require_payment_binding: bool,
        require_webauthn_uv: bool,
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        let (ticket_hash, binding_opt) = self.verify_binding_and_extract_scope(
            expected_surface_vk,
            expected_checkout_hash,
            expected_state_version,
            expected_merchant_origin,
            expected_tool_name,
            now_unix,
            require_webauthn_uv,
        )?;

        if let Some(ref b) = binding_opt {
            if b.buyer_company_id != intent.buyer_company_id {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket buyer_company_id '{}' != intent.buyer_company_id '{}'",
                    b.buyer_company_id, intent.buyer_company_id
                )));
            }
            if b.buyer_agent_id != intent.buyer_agent_id {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket buyer_agent_id '{}' != intent.buyer_agent_id '{}'",
                    b.buyer_agent_id, intent.buyer_agent_id
                )));
            }
            if b.payment_rail != payment.payment_rail {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket post-approval rail swap blocked: approved {:?}, presented {:?}",
                    b.payment_rail, payment.payment_rail
                )));
            }
            if b.payment_instrument_ref != payment.payment_instrument_ref {
                return Err(WebMcpGateError::SalesMandateError(
                    "HitlApprovalTicket post-approval payment_instrument_ref swap blocked"
                        .to_string(),
                ));
            }
            if b.total_amount_minor != cart.total_amount_minor
                || b.total_amount_minor != payment.payment_amount_minor
            {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket total_amount_minor ({}) != cart/payment total ({})",
                    b.total_amount_minor, cart.total_amount_minor
                )));
            }
            if b.currency != cart.currency || b.currency != payment.currency {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "HitlApprovalTicket currency '{}' != cart/payment currency '{}'",
                    b.currency, cart.currency
                )));
            }
            let ack_set: BTreeSet<&str> = b
                .acknowledged_failure_hashes
                .iter()
                .map(String::as_str)
                .collect();
            for req_hash in unacknowledged_failure_hashes {
                if !ack_set.contains(req_hash.as_str()) {
                    return Err(WebMcpGateError::SalesMandateError(format!(
                        "Pizza Coupon Guard (RT-21): HitlApprovalTicket missing acknowledgement for mid-chain failure hash '{req_hash}'"
                    )));
                }
            }
            if require_webauthn_uv && b.webauthn_assertion.is_none() {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires WebAuthn UV=1 hardware passkey assertion on HitlApprovalTicket"
                        .to_string(),
                ));
            }
        } else {
            if !unacknowledged_failure_hashes.is_empty() {
                return Err(WebMcpGateError::SalesMandateError(
                    "Pizza Coupon Guard (RT-21): unacknowledged mid-chain failures require bound HitlApprovalTicket acknowledging every failure hash"
                        .to_string(),
                ));
            }
            if require_payment_binding {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires payment-rail & instrument binding on HitlApprovalTicket (RT-18)"
                        .to_string(),
                ));
            }
            if require_webauthn_uv {
                return Err(WebMcpGateError::SalesMandateError(
                    "SalesGatePolicy requires WebAuthn UV=1 hardware passkey assertion on HitlApprovalTicket (SOTA-10)"
                        .to_string(),
                ));
            }
        }

        Ok(ticket_hash)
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

/// Per-currency per-transaction and rolling-window cumulative autonomous HNP spend ceiling (`RT-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HnpCurrencyBudget {
    pub spec: CurrencySpec,
    #[serde(alias = "max_per_tx_minor")]
    pub max_per_tx_minor: u64,
    #[serde(alias = "max_rolling_window_minor")]
    pub max_rolling_window_minor: u64,
    #[serde(alias = "rolling_window_secs")]
    pub rolling_window_secs: u64,
}

impl HnpCurrencyBudget {
    /// Constructs a validated per-currency HNP budget policy (`RT-19`).
    pub fn new(
        code: CurrencyCode,
        max_per_tx_minor: u64,
        max_rolling_window_minor: u64,
        rolling_window_secs: u64,
    ) -> Result<Self, WebMcpGateError> {
        let budget = Self {
            spec: CurrencySpec::from_code(code),
            max_per_tx_minor,
            max_rolling_window_minor,
            rolling_window_secs,
        };
        budget.validate(code)?;
        Ok(budget)
    }

    /// Verifies currency decimal precision, positive rolling window duration, and `max_per_tx <= max_rolling`.
    pub fn validate(&self, expected_code: CurrencyCode) -> Result<(), WebMcpGateError> {
        if self.spec.code != expected_code
            || self.spec.minor_decimals != expected_code.minor_decimals()
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HnpCurrencyBudget currency/decimal mismatch for '{}': got {:?} ({} decimals)",
                expected_code, self.spec.code, self.spec.minor_decimals
            )));
        }
        if self.rolling_window_secs == 0 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HnpCurrencyBudget for '{}' requires rolling_window_secs > 0",
                expected_code
            )));
        }
        if self.max_per_tx_minor > self.max_rolling_window_minor {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HnpCurrencyBudget for '{}' has max_per_tx_minor ({}) > max_rolling_window_minor ({})",
                expected_code, self.max_per_tx_minor, self.max_rolling_window_minor
            )));
        }
        Ok(())
    }
}

/// Fail-closed policy governing UCP/AP2 sales mandate verification, per-currency rolling HNP
/// autonomous ceilings (`RT-19`), HITL scope/WebAuthn requirements (`RT-18`, `SOTA-10`), and
/// principal-bound Ed25519 key rings (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesGatePolicy {
    pub enable_ap2_gated_sales: bool,
    pub require_security_locked_ucp: bool,
    pub allow_autonomous_hnp: bool,
    pub hnp_spend_ceiling_minor: u64,
    #[serde(default, alias = "hnp_budgets_by_currency")]
    pub hnp_budgets_by_currency: BTreeMap<CurrencyCode, HnpCurrencyBudget>,
    #[serde(default, alias = "require_hitl_payment_binding")]
    pub require_hitl_payment_binding: bool,
    #[serde(default, alias = "require_webauthn_uv_hitl")]
    pub require_webauthn_uv_hitl: bool,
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
            hnp_budgets_by_currency: BTreeMap::new(),
            require_hitl_payment_binding: false,
            require_webauthn_uv_hitl: false,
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

    /// Registers a validated [`HnpCurrencyBudget`] for `budget.spec.code` (`RT-19`).
    pub fn set_hnp_currency_budget(
        &mut self,
        budget: HnpCurrencyBudget,
    ) -> Result<(), WebMcpGateError> {
        budget.validate(budget.spec.code)?;
        self.hnp_budgets_by_currency
            .insert(budget.spec.code, budget);
        Ok(())
    }

    /// Resolves the active [`HnpCurrencyBudget`] for `currency` (`RT-19`).
    ///
    /// - When `hnp_budgets_by_currency` is configured, validates all configured entries and returns
    ///   `Ok(Some(budget))` **only** if `currency.code` is explicitly registered (`None` fails closed
    ///   for unconfigured HNP currencies).
    /// - When `hnp_budgets_by_currency` is empty and legacy `hnp_spend_ceiling_minor > 0` is set,
    ///   scopes the legacy ceiling to `CurrencyCode::USD` (and 6-decimal `CurrencyCode::USDC` strictly
    ///   on `SalesPaymentRail::UsdcX402`, where `1` minor unit = `$0.000001` <= `$0.01`) with rolling
    ///   24-hour cumulative anti-smurfing tracking, rejecting `JPY`/`EUR`/`GBP`/`KWD` fail-closed.
    pub fn resolve_hnp_currency_budget(
        &self,
        currency: CurrencySpec,
        payment_rail: SalesPaymentRail,
    ) -> Result<Option<HnpCurrencyBudget>, WebMcpGateError> {
        if !self.hnp_budgets_by_currency.is_empty() {
            for (&code, budget) in &self.hnp_budgets_by_currency {
                budget.validate(code)?;
            }
            return Ok(self.hnp_budgets_by_currency.get(&currency.code).copied());
        }
        if self.hnp_spend_ceiling_minor == 0 {
            return Ok(None);
        }
        match currency.code {
            CurrencyCode::USD => Ok(Some(HnpCurrencyBudget {
                spec: CurrencySpec::from_code(CurrencyCode::USD),
                max_per_tx_minor: self.hnp_spend_ceiling_minor,
                max_rolling_window_minor: self.hnp_spend_ceiling_minor,
                rolling_window_secs: DEFAULT_LEGACY_HNP_ROLLING_WINDOW_SECS,
            })),
            CurrencyCode::USDC if payment_rail == SalesPaymentRail::UsdcX402 => {
                Ok(Some(HnpCurrencyBudget {
                    spec: CurrencySpec::from_code(CurrencyCode::USDC),
                    max_per_tx_minor: self.hnp_spend_ceiling_minor,
                    max_rolling_window_minor: self.hnp_spend_ceiling_minor,
                    rolling_window_secs: DEFAULT_LEGACY_HNP_ROLLING_WINDOW_SECS,
                }))
            }
            _ => Ok(None),
        }
    }
}

const MAX_HNP_WINDOW_EVENTS_PER_BUCKET: usize = 4_096;

fn default_unscoped_tenant_id() -> CompanyId {
    CompanyId::parse("default_unscoped_tenant")
        .unwrap_or_else(|_| unreachable!("static canonical CompanyId"))
}

fn default_unscoped_merchant_id() -> PrincipalId {
    PrincipalId::parse("default_unscoped_merchant")
        .unwrap_or_else(|_| unreachable!("static canonical PrincipalId"))
}

/// Bounded, tenant-scoped replay and mutated-retry prevention ledger tracking
/// `((buyer_company_id, merchant_id, idempotency_key) -> checkout_hash_sha256)`, tenant-scoped
/// spent [`IntentMandate`] nonces, tenant-scoped spent [`HitlApprovalTicket`] IDs, single-spend
/// accepted negotiation proposal hashes, and per-`(CompanyId, PrincipalId, CurrencyCode)` rolling
/// cumulative HNP spend (`RT-04`, `RT-18`, `RT-19`, `RT-35`, `RT-37`).
#[derive(Debug, Clone)]
pub struct IdempotencyLedger {
    max_entries: usize,
    by_idempotency_key: BoundedLruMap<(CompanyId, PrincipalId, String), String>,
    spent_intent_nonces: BoundedLruMap<(CompanyId, PrincipalId, String), ()>,
    spent_accepted_proposals: BoundedLruMap<String, ()>,
    spent_hitl_tickets: BoundedLruMap<(CompanyId, String), ()>,
    rolling_hnp_spend: BoundedLruMap<(CompanyId, PrincipalId, CurrencyCode), Vec<(u64, u64)>>,
}

impl Default for IdempotencyLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl IdempotencyLedger {
    /// Default deterministic capacity ceiling per internal collection (`RT-35`).
    pub const MAX_ENTRIES: usize = MAX_IDEMPOTENCY_ENTRIES;

    /// Creates an empty [`IdempotencyLedger`] bounded to [`MAX_IDEMPOTENCY_ENTRIES`] (`16,384`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entries(Self::MAX_ENTRIES)
    }

    /// Creates an empty [`IdempotencyLedger`] with an explicit deterministic LRU capacity ceiling (`RT-35`).
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            by_idempotency_key: BoundedLruMap::without_ttl(cap),
            spent_intent_nonces: BoundedLruMap::without_ttl(cap),
            spent_accepted_proposals: BoundedLruMap::without_ttl(cap),
            spent_hitl_tickets: BoundedLruMap::without_ttl(cap),
            rolling_hnp_spend: BoundedLruMap::without_ttl(cap),
        }
    }

    /// Configured maximum entries per bounded ledger map (`RT-35`).
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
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

    /// Tenant-scoped lookup of the previously committed `checkout_hash_sha256` for
    /// `(buyer_company_id, merchant_id, idempotency_key)` (`RT-37`).
    #[must_use]
    pub fn lookup_checkout_hash_scoped(
        &self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        idempotency_key: &str,
    ) -> Option<&str> {
        let key = (
            buyer_company_id.clone(),
            merchant_id.clone(),
            idempotency_key.to_string(),
        );
        self.by_idempotency_key.get_at(&key, 0).map(String::as_str)
    }

    /// Legacy unscoped lookup delegating to the default unscoped sentinel tenant/merchant pair.
    #[must_use]
    pub fn lookup_checkout_hash(&self, idempotency_key: &str) -> Option<&str> {
        self.lookup_checkout_hash_scoped(
            &default_unscoped_tenant_id(),
            &default_unscoped_merchant_id(),
            idempotency_key,
        )
    }

    /// Returns `true` if `accepted_proposal_hash_sha256` has already settled (`RT-04`).
    #[must_use]
    pub fn is_accepted_proposal_spent(&self, accepted_proposal_hash_sha256: &str) -> bool {
        self.spent_accepted_proposals
            .contains_key_at(&accepted_proposal_hash_sha256.to_string(), 0)
    }

    /// Returns `true` if `ticket_id` has already settled for `buyer_company_id` (`RT-18`, `RT-37`).
    #[must_use]
    pub fn is_hitl_ticket_spent_scoped(
        &self,
        buyer_company_id: &CompanyId,
        ticket_id: &str,
    ) -> bool {
        self.spent_hitl_tickets
            .contains_key_at(&(buyer_company_id.clone(), ticket_id.to_string()), 0)
    }

    /// Returns `true` if `ticket_id` has already settled in the default unscoped tenant bucket (`RT-18`).
    #[must_use]
    pub fn is_hitl_ticket_spent(&self, ticket_id: &str) -> bool {
        self.is_hitl_ticket_spent_scoped(&default_unscoped_tenant_id(), ticket_id)
    }

    /// Read-only tenant-scoped conflict and freshness check (`RT-37`).
    ///
    /// Enforces `1..=128` printable non-whitespace ASCII token hygiene on `idempotency_key` and
    /// `intent_nonce`, scopes collisions strictly to `(buyer_company_id, merchant_id, key)` so
    /// Tenant A can never DoS or probe Tenant B, and **redacts** `existing_hash` from all
    /// [`WebMcpGateError::IdempotencyConflict`] error strings.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_fresh_scoped(
        &self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
    ) -> Result<(), WebMcpGateError> {
        validate_idempotency_token("idempotency_key", idempotency_key)?;
        validate_idempotency_token("intent_nonce", intent_nonce)?;
        if let Some(tid) = hitl_ticket_id {
            validate_idempotency_token("hitl_ticket_id", tid)?;
        }

        let scoped_idem_key = (
            buyer_company_id.clone(),
            merchant_id.clone(),
            idempotency_key.to_string(),
        );
        if let Some(existing_hash) = self.by_idempotency_key.get_at(&scoped_idem_key, 0) {
            // RT-37 Zero Hash-Oracle: NEVER echo `existing_hash` or `checkout_hash_sha256` in errors!
            let reason = if existing_hash == checkout_hash_sha256 {
                "duplicate replay of already-settled idempotency_key (stored digest redacted)"
                    .to_string()
            } else {
                "mutated checkout payload on retry for already-settled idempotency_key (stored digest redacted)"
                    .to_string()
            };
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason,
            });
        }

        let scoped_nonce_key = (
            buyer_company_id.clone(),
            merchant_id.clone(),
            intent_nonce.to_string(),
        );
        if self
            .spent_intent_nonces
            .contains_key_at(&scoped_nonce_key, 0)
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason: "IntentMandate nonce has already been spent for this tenant/merchant scope"
                    .to_string(),
            });
        }

        if let Some(prop_hash) = accepted_proposal_hash_sha256 {
            let _ = CanonicalHex64::parse(prop_hash)?;
            if self
                .spent_accepted_proposals
                .contains_key_at(&prop_hash.to_string(), 0)
            {
                return Err(WebMcpGateError::IdempotencyConflict {
                    idempotency_key: idempotency_key.to_string(),
                    reason: "accepted negotiation proposal has already settled".to_string(),
                });
            }
        }

        if let Some(tid) = hitl_ticket_id
            && self
                .spent_hitl_tickets
                .contains_key_at(&(buyer_company_id.clone(), tid.to_string()), 0)
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason: "HitlApprovalTicket has already been spent".to_string(),
            });
        }

        Ok(())
    }

    /// Legacy unscoped freshness check delegating to the default unscoped sentinel tenant/merchant pair.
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

    /// Legacy unscoped extended freshness check delegating to [`Self::verify_fresh_scoped`].
    pub fn verify_fresh_extended(
        &self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
    ) -> Result<(), WebMcpGateError> {
        self.verify_fresh_scoped(
            &default_unscoped_tenant_id(),
            &default_unscoped_merchant_id(),
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
        )
    }

    /// Atomically commits tenant-scoped `(buyer_company_id, merchant_id, idempotency_key)` and
    /// spent nonces/proposals/tickets at `now_unix` (`RT-37`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_settlement_scoped(
        &mut self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.verify_fresh_scoped(
            buyer_company_id,
            merchant_id,
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
        )?;
        self.by_idempotency_key.insert(
            (
                buyer_company_id.clone(),
                merchant_id.clone(),
                idempotency_key.to_string(),
            ),
            checkout_hash_sha256.to_string(),
            now_unix,
        );
        self.spent_intent_nonces.insert(
            (
                buyer_company_id.clone(),
                merchant_id.clone(),
                intent_nonce.to_string(),
            ),
            (),
            now_unix,
        );
        if let Some(prop_hash) = accepted_proposal_hash_sha256 {
            self.spent_accepted_proposals
                .insert(prop_hash.to_string(), (), now_unix);
        }
        if let Some(tid) = hitl_ticket_id {
            self.spent_hitl_tickets.insert(
                (buyer_company_id.clone(), tid.to_string()),
                (),
                now_unix,
            );
        }
        Ok(())
    }

    /// Legacy unscoped settlement recorder delegating to [`Self::record_settlement_scoped`].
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

    /// Legacy unscoped extended settlement recorder delegating to [`Self::record_settlement_scoped`].
    pub fn record_settlement_extended(
        &mut self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
    ) -> Result<(), WebMcpGateError> {
        self.record_settlement_scoped(
            &default_unscoped_tenant_id(),
            &default_unscoped_merchant_id(),
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
            0,
        )
    }

    /// Computes cumulative autonomous HNP spend for `(company, agent, currency)` within
    /// `(now_unix - rolling_window_secs, +inf)` using checked `u64` arithmetic (`RT-19`).
    ///
    /// Future-dated entries (`ts > now_unix`) remain active so backdating `now_unix` can never
    /// evade the rolling cumulative budget window.
    pub fn rolling_hnp_spent_minor(
        &self,
        company: &CompanyId,
        agent: &PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
    ) -> Result<u64, WebMcpGateError> {
        let key = (company.clone(), agent.clone(), currency);
        let Some(events) = self.rolling_hnp_spend.get_at(&key, 0) else {
            return Ok(0);
        };
        let mut sum = 0_u64;
        for &(ts, amount) in events {
            if ts.saturating_add(rolling_window_secs) > now_unix {
                sum = checked_add_u64(sum, amount)
                    .map_err(|e| e.into_gate_error("rolling_hnp_spent_minor overflow"))?;
            }
        }
        Ok(sum)
    }

    /// Read-only pre-seal capacity check ensuring the rolling HNP event window has space for a new
    /// autonomous HNP settlement before sealing a [`SignedAuditReceipt`] (`RT-37`).
    pub fn verify_hnp_bucket_capacity(
        &self,
        company: &CompanyId,
        agent: &PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let key = (company.clone(), agent.clone(), currency);
        if let Some(events) = self.rolling_hnp_spend.get_at(&key, 0) {
            let active_count = events
                .iter()
                .filter(|&&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix)
                .count();
            if active_count >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "IdempotencyLedger.rolling_hnp_spend".to_string(),
                    limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
                });
            }
        }
        Ok(())
    }

    /// Records a settled autonomous HNP transaction of `amount_minor` at `now_unix` (`RT-19`).
    pub fn record_hnp_spend(
        &mut self,
        company: CompanyId,
        agent: PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
        amount_minor: u64,
    ) -> Result<(), WebMcpGateError> {
        let key = (company, agent, currency);
        let mut bucket = self
            .rolling_hnp_spend
            .get_at(&key, 0)
            .cloned()
            .unwrap_or_default();
        bucket.retain(|&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix);
        if bucket.len() >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "IdempotencyLedger.rolling_hnp_spend".to_string(),
                limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
            });
        }
        bucket.push((now_unix, amount_minor));
        self.rolling_hnp_spend.insert(key, bucket, now_unix);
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

/// Extended `v0.4.0` security evidence attached to an AP2 checkout verification (`RT-21`,
/// `SOTA-04`, `SOTA-10`):
/// - `unacknowledged_failure_hashes`: mid-chain coupon/step failure SHA-256 digests ("Pizza Coupon Guard")
///   that forbid autonomous HNP and require explicit human countersignature inside [`HitlApprovalTicket`].
/// - `required_quote_provenance`: CaMeL session-pinned [`ProvenanceRecord`] cross-checked against
///   `(origin, quote_id, sku, unit_price_minor, currency, state_version)`.
/// - `sd_disclosures`: FIDO AP2 v0.2 salted `_sd` selective-disclosure preimages revealing
///   `max_amount_minor` for blinded [`IntentMandate`]s.
#[derive(Debug, Clone, Default)]
pub struct Ap2CheckoutSecurityContext<'a> {
    pub unacknowledged_failure_hashes: &'a [String],
    pub required_quote_provenance: Option<&'a ProvenanceRecord>,
    pub sd_disclosures: &'a [SdJwtDisclosure],
    pub reputation_ledger: Option<&'a crate::reputation::ReputationLedger>,
    pub reputation_policy: Option<&'a crate::reputation::ReputationTrustPolicy>,
}

impl<'a> Ap2CheckoutSecurityContext<'a> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            unacknowledged_failure_hashes: &[],
            required_quote_provenance: None,
            sd_disclosures: &[],
            reputation_ledger: None,
            reputation_policy: None,
        }
    }

    #[must_use]
    pub const fn with_reputation_gate(
        mut self,
        ledger: &'a crate::reputation::ReputationLedger,
        policy: &'a crate::reputation::ReputationTrustPolicy,
    ) -> Self {
        self.reputation_ledger = Some(ledger);
        self.reputation_policy = Some(policy);
        self
    }

    #[must_use]
    pub const fn with_unacknowledged_failure_hashes(mut self, hashes: &'a [String]) -> Self {
        self.unacknowledged_failure_hashes = hashes;
        self
    }

    #[must_use]
    pub const fn with_required_quote_provenance(
        mut self,
        provenance: Option<&'a ProvenanceRecord>,
    ) -> Self {
        self.required_quote_provenance = provenance;
        self
    }

    #[must_use]
    pub const fn with_sd_disclosures(mut self, disclosures: &'a [SdJwtDisclosure]) -> Self {
        self.sd_disclosures = disclosures;
        self
    }
}

fn scan_mandate_triplet_pci_and_sad(
    intent: &IntentMandate,
    cart: &CartMandate,
    payment: &PaymentMandate,
    hitl_ticket: Option<&HitlApprovalTicket>,
) -> Result<(), WebMcpGateError> {
    scan_pci_pan_and_sad_linear("intent.mandate_id", &intent.mandate_id)?;
    scan_pci_pan_and_sad_linear("intent.buyer_agent_id", &intent.buyer_agent_id)?;
    scan_pci_pan_and_sad_linear("intent.buyer_company_id", &intent.buyer_company_id)?;
    scan_pci_pan_and_sad_linear("intent.currency", &intent.currency)?;
    scan_pci_pan_and_sad_linear("intent.nonce", &intent.nonce)?;
    for merchant in &intent.allowed_merchants {
        scan_pci_pan_and_sad_linear("intent.allowed_merchants", merchant)?;
    }
    for cat in &intent.allowed_categories {
        scan_pci_pan_and_sad_linear("intent.allowed_categories", cat)?;
    }

    scan_pci_pan_and_sad_linear("cart.cart_id", &cart.cart_id)?;
    scan_pci_pan_and_sad_linear("cart.quote_id", &cart.quote_id)?;
    scan_pci_pan_and_sad_linear("cart.merchant_id", &cart.merchant_id)?;
    scan_pci_pan_and_sad_linear("cart.merchant_origin", &cart.merchant_origin)?;
    scan_pci_pan_and_sad_linear("cart.currency", &cart.currency)?;
    for item in &cart.line_items {
        scan_pci_pan_and_sad_linear("cart.line_items.sku", &item.sku)?;
        scan_pci_pan_and_sad_linear("cart.line_items.name", &item.name)?;
        scan_pci_pan_and_sad_linear("cart.line_items.category", &item.category)?;
    }
    if let Some(ref terms) = cart.negotiated_terms
        && let Some(ref neg_id) = terms.negotiation_id
    {
        scan_pci_pan_and_sad_linear("cart.negotiated_terms.negotiation_id", neg_id)?;
    }

    scan_pci_pan_and_sad_linear("payment.mandate_id", &payment.mandate_id)?;
    scan_pci_pan_and_sad_linear("payment.payee_merchant_id", &payment.payee_merchant_id)?;
    scan_pci_pan_and_sad_linear("payment.currency", &payment.currency)?;
    scan_pci_pan_and_sad_linear(
        "payment.payment_instrument_ref",
        &payment.payment_instrument_ref,
    )?;
    scan_pci_pan_and_sad_linear("payment.idempotency_key", &payment.idempotency_key)?;

    if let Some(ticket) = hitl_ticket {
        scan_pci_pan_and_sad_linear("hitl_ticket.ticket_id", &ticket.ticket_id)?;
        scan_pci_pan_and_sad_linear("hitl_ticket.merchant_origin", &ticket.merchant_origin)?;
        scan_pci_pan_and_sad_linear("hitl_ticket.tool_name", &ticket.tool_name)?;
        scan_pci_pan_and_sad_linear("hitl_ticket.approver_id", &ticket.approver_id)?;
    }

    Ok(())
}

struct MergedSecurityEvidence {
    failure_hashes: Vec<String>,
    quote_provenance: Option<ProvenanceRecord>,
    sd_disclosures: Vec<SdJwtDisclosure>,
}

fn extract_merged_security_evidence(
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    extra_arguments: Option<&Value>,
) -> Result<MergedSecurityEvidence, WebMcpGateError> {
    let mut failure_set = BTreeSet::new();
    let mut failure_hashes = Vec::new();
    for h in security_ctx.unacknowledged_failure_hashes {
        let _ = CanonicalHex64::parse(h).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid unacknowledged_failure_hashes digest '{h}': {e}"
            ))
        })?;
        if failure_set.insert(h.clone()) {
            failure_hashes.push(h.clone());
        }
    }

    let mut quote_provenance = security_ctx.required_quote_provenance.cloned();
    let mut sd_disclosures = security_ctx.sd_disclosures.to_vec();

    if let Some(Value::Object(obj)) = extra_arguments {
        if let Some(raw_failures) = obj
            .get("unacknowledgedFailureHashes")
            .or_else(|| obj.get("unacknowledged_failure_hashes"))
            && !raw_failures.is_null()
        {
            let parsed: Vec<String> =
                serde_json::from_value(raw_failures.clone()).map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid unacknowledgedFailureHashes in extra_arguments: {e}"
                    ))
                })?;
            for h in parsed {
                let _ = CanonicalHex64::parse(&h).map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid unacknowledgedFailureHashes digest '{h}': {e}"
                    ))
                })?;
                if failure_set.insert(h.clone()) {
                    failure_hashes.push(h);
                }
            }
        }

        if let Some(raw_taints) = obj
            .get("midChainFailureTaints")
            .or_else(|| obj.get("mid_chain_failure_taints"))
            && !raw_taints.is_null()
        {
            let taints: Vec<MidChainFailureTaint> = serde_json::from_value(raw_taints.clone())
                .map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid midChainFailureTaints in extra_arguments: {e}"
                    ))
                })?;
            for t in taints {
                t.validate()?;
                if failure_set.insert(t.failure_hash_sha256.clone()) {
                    failure_hashes.push(t.failure_hash_sha256);
                }
            }
        }

        if let Some(raw_prov) = obj
            .get("requiredQuoteProvenance")
            .or_else(|| obj.get("required_quote_provenance"))
            .or_else(|| obj.get("provenanceQuote"))
            .or_else(|| obj.get("provenance_quote"))
            && !raw_prov.is_null()
        {
            let parsed_prov: ProvenanceRecord =
                serde_json::from_value(raw_prov.clone()).map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid requiredQuoteProvenance in extra_arguments: {e}"
                    ))
                })?;
            if let Some(ref existing) = quote_provenance
                && existing != &parsed_prov
            {
                return Err(WebMcpGateError::SalesMandateError(
                    "conflicting requiredQuoteProvenance between security context and extra_arguments"
                        .to_string(),
                ));
            }
            quote_provenance = Some(parsed_prov);
        }

        if let Some(raw_sds) = obj
            .get("sdDisclosures")
            .or_else(|| obj.get("sd_disclosures"))
            && !raw_sds.is_null()
        {
            let parsed_sds: Vec<SdJwtDisclosure> = serde_json::from_value(raw_sds.clone())
                .map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid sdDisclosures in extra_arguments: {e}"
                    ))
                })?;
            for sd in parsed_sds {
                if !sd_disclosures.contains(&sd) {
                    sd_disclosures.push(sd);
                }
            }
        }
    }

    Ok(MergedSecurityEvidence {
        failure_hashes,
        quote_provenance,
        sd_disclosures,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_scoped_hitl_challenge_artifact(
    artifact_id: &str,
    checkout_hash_sha256: &str,
    state_version: u64,
    merchant_origin: &str,
    tool_name: &str,
    reason: &str,
    intent: &IntentMandate,
    cart: &CartMandate,
    payment: &PaymentMandate,
    unacknowledged_failure_hashes: &[String],
) -> A2aArtifact {
    let mut art = build_hitl_challenge_artifact(
        artifact_id,
        checkout_hash_sha256,
        state_version,
        merchant_origin,
        tool_name,
        reason,
    );
    if let Some(A2aPart::Data { data, .. }) = art.parts.first_mut()
        && let Some(obj) = data.as_object_mut()
    {
        obj.insert(
            "buyerCompanyId".to_string(),
            Value::String(intent.buyer_company_id.clone()),
        );
        obj.insert(
            "buyerAgentId".to_string(),
            Value::String(intent.buyer_agent_id.clone()),
        );
        if let Ok(rail_val) = serde_json::to_value(payment.payment_rail) {
            obj.insert("paymentRail".to_string(), rail_val);
        }
        obj.insert(
            "paymentInstrumentRef".to_string(),
            Value::String(payment.payment_instrument_ref.clone()),
        );
        obj.insert(
            "totalAmountMinor".to_string(),
            Value::from(cart.total_amount_minor),
        );
        obj.insert("currency".to_string(), Value::String(cart.currency.clone()));
        if !unacknowledged_failure_hashes.is_empty() {
            obj.insert(
                "unacknowledgedFailureHashes".to_string(),
                json!(unacknowledged_failure_hashes),
            );
        }
    }
    art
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
    verify_ap2_checkout_gate_extended(
        input,
        &Ap2CheckoutSecurityContext::new(),
        webmcp_policy,
        sales_policy,
        ledger,
        worm_log,
        gate_signer,
    )
}

/// Verifies a consequential UCP/AP2 sales checkout request with explicit [`Ap2CheckoutSecurityContext`]
/// (`RT-18`–`RT-21`, `SOTA-01`, `SOTA-04`, `SOTA-10`).
pub fn verify_ap2_checkout_gate_extended(
    input: &Ap2CheckoutGateInput<'_>,
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
) -> Result<(SalesGateOutcome, Option<AdmittedAp2Settlement>), WebMcpGateError> {
    verify_ap2_checkout_gate_internal(
        input,
        security_ctx,
        webmcp_policy,
        sales_policy,
        ledger,
        worm_log,
        gate_signer,
        None,
    )
}

/// Verifies a consequential UCP/AP2 sales checkout request with an explicit [`crate::lean_cosigner::LeanSpecSidecar`]
/// runtime co-signer (`SOTA-01`), failing closed if the Lean 4 `webmcp-spec-oracle` subprocess fails
/// verification or diverges from the Rust verified kernel verdict.
#[allow(clippy::too_many_arguments)]
pub fn verify_ap2_checkout_gate_with_cosigner(
    input: &Ap2CheckoutGateInput<'_>,
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
    lean_cosigner: &crate::lean_cosigner::LeanSpecSidecar,
) -> Result<(SalesGateOutcome, Option<AdmittedAp2Settlement>), WebMcpGateError> {
    verify_ap2_checkout_gate_internal(
        input,
        security_ctx,
        webmcp_policy,
        sales_policy,
        ledger,
        worm_log,
        gate_signer,
        Some(lean_cosigner),
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_ap2_checkout_gate_internal(
    input: &Ap2CheckoutGateInput<'_>,
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
    explicit_cosigner: Option<&crate::lean_cosigner::LeanSpecSidecar>,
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

    // 2. Canonical PrincipalId / CompanyId / CanonicalOrigin validation, East-West anti-spoofing (`RT-02`),
    //    and linear-time PCI-DSS v4.0.1 PAN/SAD/Secret scanning across all mandates & extra_arguments (`RT-20`).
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

    scan_mandate_triplet_pci_and_sad(input.intent, input.cart, input.payment, input.hitl_ticket)?;
    if let Some(extra) = input.extra_arguments {
        reject_confused_deputy_metadata(extra)?;
        scan_pci_pan_and_sad_json_value("extra_arguments", extra)?;
    }

    let evidence = extract_merged_security_evidence(security_ctx, input.extra_arguments)?;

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

    // 5a. Live `ReputationLedger` & `ReputationTrustPolicy` gate (`RT-29`, `RT-40`, `SOTA-12`):
    //     Enforces multi-index kill-switch revocations (`PrincipalId`, `[u8; 32]` key, `CompanyId`),
    //     unconditional gate security quarantine blocks (`SecurityQuarantineActive`), trust-floor
    //     hard blocks (`BlockSeller` / `BlockBuyer`), and registered-KYA HNP / Net-Terms HITL step-up.
    let mut reputation_requires_hitl = false;
    if let Some(rep_ledger) = security_ctx.reputation_ledger {
        rep_ledger.ensure_not_revoked(intent_buyer_agent.as_str())?;
        rep_ledger.ensure_not_revoked(cart_merchant_id.as_str())?;
        if rep_ledger
            .revoked_registry()
            .is_verifying_key_revoked(&buyer_key_rec.verifying_key)
        {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: intent_buyer_agent.as_str().to_string(),
                reason: "buyer Ed25519 verifying key is revoked in RevokedAgentRegistry"
                    .to_string(),
            });
        }
        if rep_ledger
            .revoked_registry()
            .is_company_revoked(&intent_buyer_company)
        {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: intent_buyer_agent.as_str().to_string(),
                reason: format!(
                    "buyer company '{}' is revoked in RevokedAgentRegistry",
                    intent_buyer_company
                ),
            });
        }
        if rep_ledger
            .revoked_registry()
            .is_verifying_key_revoked(&merchant_key_rec.verifying_key)
        {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: cart_merchant_id.as_str().to_string(),
                reason: "merchant Ed25519 verifying key is revoked in RevokedAgentRegistry"
                    .to_string(),
            });
        }
        if rep_ledger.is_principal_quarantined(&intent_buyer_agent) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: intent_buyer_agent.as_str().to_string(),
                reason: "buyer principal is under active security quarantine in ReputationLedger"
                    .to_string(),
            });
        }
        if rep_ledger.is_principal_quarantined(&cart_merchant_id) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: cart_merchant_id.as_str().to_string(),
                reason:
                    "merchant principal is under active security quarantine in ReputationLedger"
                        .to_string(),
            });
        }

        let default_rep_pol = crate::reputation::ReputationTrustPolicy::default();
        let rep_pol = security_ctx.reputation_policy.unwrap_or(&default_rep_pol);
        if let crate::reputation::SellerTrustDecision::BlockSeller { score, reason } =
            rep_pol.evaluate_seller_for_buyer(cart_merchant_id.as_str(), false, rep_ledger)?
        {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: cart_merchant_id.as_str().to_string(),
                score,
                min_required: rep_pol.min_seller_score_for_hitl_allowed,
                reason,
            });
        }
        let buyer_credit_dec = rep_pol.evaluate_buyer_for_seller(
            intent_buyer_agent.as_str(),
            input.payment.payment_rail,
            rep_ledger,
        )?;
        if let crate::reputation::BuyerCreditDecision::BlockBuyer { score, reason } =
            buyer_credit_dec
        {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: intent_buyer_agent.as_str().to_string(),
                score,
                min_required: rep_pol.min_buyer_score_for_allowed,
                reason,
            });
        }
        if rep_ledger
            .try_get_binding(cart_merchant_id.as_str())?
            .is_some()
            && !matches!(
                rep_pol.evaluate_seller_for_buyer(cart_merchant_id.as_str(), true, rep_ledger)?,
                crate::reputation::SellerTrustDecision::AllowAutonomousHnp { .. }
            )
        {
            reputation_requires_hitl = true;
        }
        if input.payment.payment_rail == SalesPaymentRail::InvoiceNetTerms
            && rep_ledger
                .try_get_binding(intent_buyer_agent.as_str())?
                .is_some()
            && !matches!(
                buyer_credit_dec,
                crate::reputation::BuyerCreditDecision::UnlockNetTermsAndDiscounts { .. }
            )
        {
            reputation_requires_hitl = true;
        }
    }

    let intent_hash = input
        .intent
        .verify_and_hash(&buyer_key_rec.verifying_key, input.now_unix)?;

    // 5b. Resolve FIDO AP2 v0.2 `SD-JWT-VC` selective disclosure for `max_amount_minor` (`SOTA-10`).
    let effective_intent_max_amount_minor = match input.intent.sd_max_amount_commitment_sha256()? {
        Some(sd_commitment) => {
            if evidence.sd_disclosures.is_empty() {
                return Err(WebMcpGateError::SalesMandateError(
                        "SD-JWT-VC blinded IntentMandate requires SdJwtDisclosure for 'max_amount_minor'"
                            .to_string(),
                    ));
            }
            if evidence.sd_disclosures.len() > 1 {
                return Err(WebMcpGateError::SalesMandateError(
                    "duplicate SdJwtDisclosure entries for 'max_amount_minor' rejected".to_string(),
                ));
            }
            evidence.sd_disclosures[0].verify_against_commitment(&sd_commitment)?
        }
        None => {
            if !evidence.sd_disclosures.is_empty() {
                return Err(WebMcpGateError::SalesMandateError(
                    "unexpected SdJwtDisclosure supplied for plaintext non-SD IntentMandate"
                        .to_string(),
                ));
            }
            input.intent.max_amount_minor
        }
    };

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

    // 5c. CaMeL session-pinned quote provenance verification (`SOTA-04`) BEFORE PauseForHitl.
    if let Some(ref prov) = evidence.quote_provenance {
        if input.cart.line_items.len() != 1 {
            return Err(WebMcpGateError::SalesMandateError(
                "CaMeL ProvenanceRecord requires exact single-SKU line_items parity (unpinned extra line items rejected)"
                    .to_string(),
            ));
        }
        let item = &input.cart.line_items[0];
        prov.verify_match(
            &cart_merchant_origin,
            &input.cart.quote_id,
            &item.sku,
            item.unit_price_minor,
            cart_currency,
            input.cart.state_version,
        )?;
    }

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

    // 6. Enforce hard IntentMandate ceiling BEFORE PauseForHitl (`RT-18`, `SOTA-10`).
    if input.cart.total_amount_minor > effective_intent_max_amount_minor {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "MandateCeilingExceeded: cart total_amount_minor ({}) exceeds signed IntentMandate max_amount_minor ({effective_intent_max_amount_minor})",
            input.cart.total_amount_minor
        )));
    }

    // 7. Read-only tenant-scoped pre-check of idempotency key, intent nonce, accepted proposal hash,
    //    and single-use HITL ticket ID BEFORE PauseForHitl or receipt sealing (`RT-04`, `RT-18`, `RT-37`).
    ledger.verify_fresh_scoped(
        &intent_buyer_company,
        &cart_merchant_id,
        &input.payment.idempotency_key,
        &checkout_hash,
        &input.intent.nonce,
        input.cart.accepted_proposal_hash_sha256.as_deref(),
        input.hitl_ticket.map(|t| t.ticket_id.as_str()),
    )?;

    // 8. Enforce HP vs HNP HITL rules, per-currency rolling HNP budgets (`RT-19`), $0 autonomous guard,
    //    and mid-chain failure taint ("Pizza Coupon Guard", `RT-21`).
    let effective_human_present = input.intent.human_present || input.payment.human_present;
    let has_mid_chain_failure_taint = !evidence.failure_hashes.is_empty();
    let zero_amount = input.cart.total_amount_minor == 0;

    // Reject $0 autonomous HNP checkouts fail-closed without HITL (`RT-19`).
    if zero_amount && !effective_human_present && input.hitl_ticket.is_none() {
        return Err(WebMcpGateError::SalesMandateError(
            "zero-amount ($0) autonomous HNP checkout rejected: explicit signed HitlApprovalTicket required (RT-19)"
                .to_string(),
        ));
    }

    let resolved_hnp_budget =
        sales_policy.resolve_hnp_currency_budget(cart_currency, input.payment.payment_rail)?;

    if !effective_human_present
        && sales_policy.allow_autonomous_hnp
        && !has_mid_chain_failure_taint
        && input.hitl_ticket.is_none()
        && resolved_hnp_budget.is_none()
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "unconfigured autonomous HNP currency '{}' on rail {:?} rejected fail-closed (RT-19)",
            cart_currency.code, input.payment.payment_rail
        )));
    }

    let (rolling_spent_before, max_per_tx_minor, max_rolling_minor, rolling_window_secs) =
        match resolved_hnp_budget {
            Some(b) => {
                let spent = ledger.rolling_hnp_spent_minor(
                    &intent_buyer_company,
                    &intent_buyer_agent,
                    cart_currency.code,
                    b.rolling_window_secs,
                    input.now_unix,
                )?;
                (
                    spent,
                    b.max_per_tx_minor,
                    b.max_rolling_window_minor,
                    b.rolling_window_secs,
                )
            }
            None => (0, 0, 0, DEFAULT_LEGACY_HNP_ROLLING_WINDOW_SECS),
        };

    let over_hnp_budget = match check_hnp_cumulative_budget(
        rolling_spent_before,
        input.cart.total_amount_minor,
        max_per_tx_minor,
        max_rolling_minor,
    ) {
        Ok(_) => false,
        Err(KernelErrorClass::HnpBudgetExceeded | KernelErrorClass::HitlRequiredOrInvalid) => true,
        Err(other_err) => return Err(other_err.into_gate_error("check_hnp_cumulative_budget")),
    };

    let requires_hitl_ticket = effective_human_present
        || !sales_policy.allow_autonomous_hnp
        || over_hnp_budget
        || zero_amount
        || has_mid_chain_failure_taint
        || reputation_requires_hitl;

    let has_supplied_ticket_or_hash =
        input.hitl_ticket.is_some() || input.payment.hitl_ticket_hash.is_some();

    let (verified_hitl_hash, verified_ticket_id) = if requires_hitl_ticket
        || has_supplied_ticket_or_hash
    {
        let Some(ticket) = input.hitl_ticket else {
            if !requires_hitl_ticket {
                return Err(WebMcpGateError::SalesMandateError(
                        "PaymentMandate carries hitl_ticket_hash without an attached HitlApprovalTicket"
                            .to_string(),
                    ));
            }
            let reason = if has_mid_chain_failure_taint {
                "Pizza Coupon Guard (RT-21): unacknowledged mid-chain step failure forbids autonomous HNP; signed HitlApprovalTicket required"
            } else if effective_human_present {
                "human_present=true requires signed HitlApprovalTicket before checkout execution"
            } else if !sales_policy.allow_autonomous_hnp {
                "autonomous HNP disabled by SalesGatePolicy; signed HitlApprovalTicket required"
            } else if zero_amount {
                "zero-amount settlement requires explicit signed HitlApprovalTicket"
            } else {
                "autonomous HNP per-transaction or rolling cumulative budget exceeded; escalating fail-safe to HITL InputRequired"
            };
            let challenge_artifact = build_scoped_hitl_challenge_artifact(
                &format!("hitl-challenge-{}", input.cart.cart_id),
                &checkout_hash,
                input.cart.state_version,
                cart_merchant_origin.as_str(),
                input.tool_name,
                reason,
                input.intent,
                input.cart,
                input.payment,
                &evidence.failure_hashes,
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
        let ticket_hash = ticket.verify_checkout_scope(
            &surface_rec.verifying_key,
            input.intent,
            input.cart,
            input.payment,
            &checkout_hash,
            input.cart.state_version,
            cart_merchant_origin.as_str(),
            input.tool_name,
            &evidence.failure_hashes,
            sales_policy.require_hitl_payment_binding,
            sales_policy.require_webauthn_uv_hitl,
            input.now_unix,
        )?;
        if input.payment.hitl_ticket_hash.as_deref() != Some(ticket_hash.as_str()) {
            return Err(WebMcpGateError::SalesMandateError(
                    "PaymentMandate must cryptographically bind hitl_ticket_hash to verified HitlApprovalTicket SHA-256 (RT-18)"
                        .to_string(),
                ));
        }
        (Some(ticket_hash), Some(ticket.ticket_id.as_str()))
    } else {
        (None, None)
    };

    // 9. Mint verified kernel `AdmittedAp2Settlement` capability witness and co-evaluate with
    //    `LeanSpecSidecar` when active (`SOTA-01`).
    let settlement_witness = decide_ap2_settlement(
        checkout_hash_hex.to_bytes(),
        true,
        effective_intent_max_amount_minor,
        input.cart.total_amount_minor,
        rolling_spent_before,
        max_per_tx_minor,
        max_rolling_minor,
        has_mid_chain_failure_taint,
        verified_hitl_hash.is_some(),
    )
    .map_err(|e| e.into_gate_error(&checkout_hash))?;

    let cosign_req = crate::lean_cosigner::KernelOracleRequest::MandateA2a(
        crate::lean_cosigner::Ap2AndA2aKernelInput {
            task_id: format!("ap2-checkout-{}", input.cart.cart_id),
            current_state: crate::verified_kernel::KernelA2aTaskLifecycle::Working,
            prior_security_locked: input.ucp_security_locked,
            request_enables_security_extension: input.ucp_security_locked,
            require_auth: true,
            has_verified_auth: true,
            target_tier: crate::verified_kernel::KernelSafetyTier::ConsequentialMandateGated,
            checkout_hash_hex: checkout_hash.clone(),
            signatures_and_kids_verified: true,
            intent_max_amount_minor: effective_intent_max_amount_minor,
            cart_total_minor: input.cart.total_amount_minor,
            rolling_hnp_spent_minor: rolling_spent_before,
            max_per_tx_minor,
            max_rolling_window_minor: max_rolling_minor,
            has_unacknowledged_failure_taint: has_mid_chain_failure_taint,
            has_verified_hitl_ticket: verified_hitl_hash.is_some(),
            has_verified_x402: false,
        },
    );
    let cosign_verdict = match explicit_cosigner {
        Some(sidecar) => sidecar.co_evaluate(&cosign_req, input.cart.total_amount_minor)?,
        None => crate::lean_cosigner::LeanSpecSidecar::co_evaluate_from_env(
            &cosign_req,
            input.cart.total_amount_minor,
        )?,
    };
    if let crate::lean_cosigner::KernelOracleResponse::Reject { error_class } = cosign_verdict {
        return Err(error_class.into_gate_error(&checkout_hash));
    }

    // 9a. Read-only pre-seal HNP window capacity check so post-seal commit never fails (`RT-37`).
    if verified_hitl_hash.is_none() {
        ledger.verify_hnp_bucket_capacity(
            &intent_buyer_company,
            &intent_buyer_agent,
            cart_currency.code,
            rolling_window_secs,
            input.now_unix,
        )?;
    }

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

    // 11. Commit tenant-scoped idempotency state & rolling HNP spend ONLY AFTER sealing succeeds (`RT-37`).
    ledger.record_settlement_scoped(
        &intent_buyer_company,
        &cart_merchant_id,
        &input.payment.idempotency_key,
        &checkout_hash,
        &input.intent.nonce,
        input.cart.accepted_proposal_hash_sha256.as_deref(),
        verified_ticket_id,
        input.now_unix,
    )?;

    if verified_hitl_hash.is_none() {
        ledger.record_hnp_spend(
            intent_buyer_company,
            intent_buyer_agent,
            cart_currency.code,
            rolling_window_secs,
            input.now_unix,
            input.cart.total_amount_minor,
        )?;
    }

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
    let ijson_val = crate::jcs::parse_strict_ijson_slice(&bytes, crate::jcs::MAX_JCS_DEPTH)
        .map_err(|e| {
            WebMcpGateError::SalesMandateError(format!("invalid {label} I-JSON payload: {e}"))
        })?;
    serde_json::from_value(ijson_val).map_err(|e| {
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
        if self.expires_at_unix == 0 || now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "X402Challenge '{}' expired at {} (now = {now_unix})",
                self.challenge_id, self.expires_at_unix
            )));
        }
        Ok(())
    }

    /// Validates structural invariants and encodes the challenge into
    /// `(PAYMENT-REQUIRED, <base64url(JCS(self))>)` (`RT-36`).
    pub fn encode_header(&self) -> Result<(String, String), WebMcpGateError> {
        self.validate(0)?;
        let jcs = canonicalize_jcs(self)?;
        Ok((
            X402_HEADER_PAYMENT_REQUIRED.to_string(),
            base64url_encode(&jcs),
        ))
    }

    /// Validates structural and live `now_unix` expiry invariants before encoding the challenge
    /// into `(PAYMENT-REQUIRED | X-PAYMENT-REQUIRED, <base64url(JCS(self))>)` (`RT-36`).
    pub fn encode_header_at(&self, now_unix: u64) -> Result<(String, String), WebMcpGateError> {
        self.validate(now_unix)?;
        let hdr = match self.version {
            X402ProtocolVersion::V2 => X402_HEADER_PAYMENT_REQUIRED,
            X402ProtocolVersion::V1 => X402_V1_HEADER_PAYMENT_REQUIRED,
        };
        let jcs = canonicalize_jcs(self)?;
        Ok((hdr.to_string(), base64url_encode(&jcs)))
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
        if header_name.chars().any(char::is_control) {
            return Err(WebMcpGateError::SalesMandateError(
                "x402 challenge header_name contains control characters".to_string(),
            ));
        }
        let norm = header_name.trim().to_ascii_uppercase();
        let expected_version = match norm.as_str() {
            X402_HEADER_PAYMENT_REQUIRED => X402ProtocolVersion::V2,
            X402_V1_HEADER_PAYMENT_REQUIRED => X402ProtocolVersion::V1,
            _ => {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unsupported x402 challenge header '{header_name}' (expected '{}' or '{}')",
                    X402_HEADER_PAYMENT_REQUIRED, X402_V1_HEADER_PAYMENT_REQUIRED
                )));
            }
        };
        let challenge: Self = decode_x402_header_json(header_value, &norm)?;
        if challenge.version != expected_version {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "x402 challenge header/version mismatch: header '{norm}' requires {:?}, payload declared {:?}",
                expected_version, challenge.version
            )));
        }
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
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(WebMcpGateError::SalesMandateError(
                "X402PaymentProof expires_at_unix must be strictly greater than issued_at_unix"
                    .to_string(),
            ));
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
        let _ = split_jws_three_parts(&self.detached_jws)?;
        Ok(())
    }

    /// Validates structural, `resource_uri`, `CanonicalHex64`, clock-skew (`issued_at_unix <= now + 30s`),
    /// and expiry invariants on this [`X402PaymentProof`] (`RT-36`).
    pub fn validate(&self, now_unix: u64) -> Result<(), WebMcpGateError> {
        let live_now = (now_unix > 0).then_some(now_unix);
        self.validate_internal(live_now, true)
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
        self.validate(0)?;
        let jcs = canonicalize_jcs(self)?;
        Ok((self.header_name().to_string(), base64url_encode(&jcs)))
    }

    /// Validates structural, clock-skew, and expiry invariants at `now_unix` before encoding into
    /// `(PAYMENT-SIGNATURE | X-PAYMENT, <base64url(JCS(self))>)` (`RT-36`).
    pub fn encode_header_at(&self, now_unix: u64) -> Result<(String, String), WebMcpGateError> {
        self.validate(now_unix)?;
        let jcs = canonicalize_jcs(self)?;
        Ok((self.header_name().to_string(), base64url_encode(&jcs)))
    }

    /// Decodes an [`X402PaymentProof`] while enforcing strict HTTP header-to-version parity
    /// (`PAYMENT-SIGNATURE` <-> `V2`, `X-PAYMENT` <-> `V1`, `RT-36`).
    pub fn decode_header(header_name: &str, header_value: &str) -> Result<Self, WebMcpGateError> {
        if header_name.chars().any(char::is_control) {
            return Err(WebMcpGateError::SalesMandateError(
                "x402 payment header_name contains control characters".to_string(),
            ));
        }
        let norm = header_name.trim().to_ascii_uppercase();
        let expected_version = match norm.as_str() {
            X402_HEADER_PAYMENT_SIGNATURE => X402ProtocolVersion::V2,
            X402_V1_HEADER_PAYMENT => X402ProtocolVersion::V1,
            _ => {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unsupported x402 payment header '{header_name}' (expected '{}' or '{}')",
                    X402_HEADER_PAYMENT_SIGNATURE, X402_V1_HEADER_PAYMENT
                )));
            }
        };
        let proof: Self = decode_x402_header_json(header_value, &norm)?;
        if proof.version != expected_version {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "x402 payment header/version mismatch: header '{norm}' requires {:?}, payload declared {:?}",
                expected_version, proof.version
            )));
        }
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
        let _ = CanonicalHex64::parse(&self.proof_hash_sha256).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "X402SettlementReceipt invalid proof_hash_sha256: {e}"
            ))
        })?;
        let _ = split_jws_three_parts(&self.detached_jws)?;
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
        let proof_hash_sha256 = proof.verify_against_challenge_with_ledger(
            challenge,
            expected_payer_vk,
            settled_at_unix,
            replay_ledger,
        )?;
        Self::seal_verified_proof_hash(
            proof.version,
            challenge,
            proof_hash_sha256,
            settlement_tx_ref,
            settled_at_unix,
            merchant_signer,
        )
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

    /// Validates structural invariants and encodes the receipt into
    /// `(PAYMENT-RESPONSE | X-PAYMENT-RESPONSE, <base64url(JCS(self))>)` (`RT-36`).
    pub fn encode_header(&self) -> Result<(String, String), WebMcpGateError> {
        self.validate()?;
        let jcs = canonicalize_jcs(self)?;
        Ok((self.header_name().to_string(), base64url_encode(&jcs)))
    }

    /// Decodes an [`X402SettlementReceipt`] while enforcing strict HTTP header-to-version parity
    /// (`PAYMENT-RESPONSE` <-> `V2`, `X-PAYMENT-RESPONSE` <-> `V1`, `RT-36`).
    pub fn decode_header(header_name: &str, header_value: &str) -> Result<Self, WebMcpGateError> {
        if header_name.chars().any(char::is_control) {
            return Err(WebMcpGateError::SalesMandateError(
                "x402 receipt header_name contains control characters".to_string(),
            ));
        }
        let norm = header_name.trim().to_ascii_uppercase();
        let expected_version = match norm.as_str() {
            X402_HEADER_PAYMENT_RESPONSE => X402ProtocolVersion::V2,
            X402_V1_HEADER_PAYMENT_RESPONSE => X402ProtocolVersion::V1,
            _ => {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unsupported x402 receipt header '{header_name}' (expected '{}' or '{}')",
                    X402_HEADER_PAYMENT_RESPONSE, X402_V1_HEADER_PAYMENT_RESPONSE
                )));
            }
        };
        let receipt: Self = decode_x402_header_json(header_value, &norm)?;
        if receipt.version != expected_version {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "x402 receipt header/version mismatch: header '{norm}' requires {:?}, payload declared {:?}",
                expected_version, receipt.version
            )));
        }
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

    /// Creates a new bounded `X402ReplayLedger` with an explicit deterministic LRU capacity (`RT-35`).
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            spent_nonces: BoundedLruMap::without_ttl(cap),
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
        self.spent_nonces
            .insert(tuple_key, proof_hash.clone(), now_unix);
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

    fn setup_actors(allow_hnp: bool, hnp_ceiling: u64) -> Result<TestActors, WebMcpGateError> {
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
            CompanyId::parse("tenant_acme_corp")?,
            BTreeSet::from([PrincipalId::parse("buyer_sales_agent")?]),
        );
        sales_policy.bind_merchant_identity(
            &merchant,
            PrincipalId::parse("merchant_cloud_01")?,
            BTreeSet::from([CanonicalOrigin::parse("https://seller.example.com")?]),
        );
        sales_policy.bind_hitl_surface_identity(
            &hitl_surface,
            BTreeSet::from([CompanyId::parse("tenant_acme_corp")?]),
        );

        Ok(TestActors {
            buyer,
            merchant,
            hitl_surface,
            gate,
            webmcp_policy,
            sales_policy,
        })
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
        let actors = setup_actors(false, 0)?;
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
        let actors = setup_actors(true, 25_000)?;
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
        let actors = setup_actors(true, 50_000)?;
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

        let mut actors = setup_actors(true, 50_000)?;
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
        let actors = setup_actors(true, 50_000)?;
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
            ledger.lookup_checkout_hash_scoped(
                &CompanyId::parse("tenant_acme_corp")?,
                &PrincipalId::parse("merchant_cloud_01")?,
                "idem-shared-key",
            ),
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
        let actors = setup_actors(true, 50_000)?;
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
        let actors = setup_actors(true, 50_000)?;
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
            &wrong_typ_intent.unsigned_claims(None),
            JwsArtifactTyp::Ap2PaymentMandate,
        )?;
        assert!(matches!(
            wrong_typ_intent.verify_and_hash(&actors.buyer.verifying_key_bytes(), 1_700_000_150),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        Ok(())
    }

    #[test]
    fn rt18_blocks_over_ceiling_pause_post_hitl_rail_and_instrument_swap_missing_hash_and_ticket_replay()
    -> Result<(), WebMcpGateError> {
        let mut actors = setup_actors(false, 0)?;
        actors.sales_policy.require_hitl_payment_binding = true;
        let mut ledger = IdempotencyLedger::new();

        // 1. Over-ceiling cart (`$600.00 > $500.00` intent max) MUST fail immediately with
        // `SalesMandateError` BEFORE returning `PauseForHitl` (`RT-18`)!
        let (intent_over, cart_over, payment_over, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: true,
                max_intent_minor: 50_000,
                unit_price_minor: 30_250,
                quantity: 2,
                state_version: 1,
                nonce: "nonce-rt18-ceil",
                idem_key: "idem-rt18-ceil",
            },
        )?;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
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
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));

        // 2. Unbound legacy `ticket.sign_with` MUST reject when `require_hitl_payment_binding = true`.
        let (intent, cart, mut payment, unbound_ticket) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: true,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 2,
                state_version: 1,
                nonce: "nonce-rt18-bind",
                idem_key: "idem-rt18-bind",
            },
        )?;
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
                    hitl_ticket: Some(&unbound_ticket),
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

        // Sign a strictly bound HITL ticket pinning `(InvoiceNetTerms, po_enterprise_net30_01)`.
        payment.payment_rail = SalesPaymentRail::InvoiceNetTerms;
        payment.payment_instrument_ref = "po_enterprise_net30_01".to_string();
        let mut bound_ticket = HitlApprovalTicket {
            ticket_id: "hitl-rt18-bound-01".to_string(),
            checkout_hash_sha256: cart.compute_checkout_hash_sha256()?,
            state_version: 1,
            merchant_origin: "https://seller.example.com".to_string(),
            tool_name: "complete_checkout".to_string(),
            approver_id: "cfo@acme.example".to_string(),
            issued_at_unix: 1_700_000_050,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let bound_ticket_hash = bound_ticket.sign_for_checkout(
            &intent,
            &cart,
            &payment,
            Vec::new(),
            None,
            &actors.hitl_surface,
        )?;

        // 3. Post-HITL `hitl_ticket_hash: None` omission MUST fail closed (`RT-18`)!
        payment.hitl_ticket_hash = None;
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
                    hitl_ticket: Some(&bound_ticket),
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

        // 4. Post-HITL rail swap (`InvoiceNetTerms -> UsdcX402`) EVEN WHEN Buyer keeps `Some(bound_ticket_hash)`
        // and re-signs `PaymentMandate` MUST fail closed (`RT-18`)!
        let mut swapped_rail_pay = payment.clone();
        swapped_rail_pay.payment_rail = SalesPaymentRail::UsdcX402;
        swapped_rail_pay.hitl_ticket_hash = Some(bound_ticket_hash.clone());
        swapped_rail_pay.sign_with(&actors.buyer)?;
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
                    payment: &swapped_rail_pay,
                    hitl_ticket: Some(&bound_ticket),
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

        // 5. Post-HITL instrument swap (`po_enterprise_net30_01 -> po_attacker_vault_99`) MUST fail closed!
        let mut swapped_inst_pay = payment.clone();
        swapped_inst_pay.payment_instrument_ref = "po_attacker_vault_99".to_string();
        swapped_inst_pay.hitl_ticket_hash = Some(bound_ticket_hash.clone());
        swapped_inst_pay.sign_with(&actors.buyer)?;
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
                    payment: &swapped_inst_pay,
                    hitl_ticket: Some(&bound_ticket),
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

        // 6. Exact matching rail + instrument + `Some(bound_ticket_hash)` settles cleanly once, and
        // replaying the same `ticket_id` on a fresh checkout fails closed with `IdempotencyConflict`!
        payment.hitl_ticket_hash = Some(bound_ticket_hash);
        payment.sign_with(&actors.buyer)?;
        let settled = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&bound_ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(settled, SalesGateOutcome::Authorized { .. }));

        let (intent2, cart2, mut payment2, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: true,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-rt18-replay",
                idem_key: "idem-rt18-replay",
            },
        )?;
        let mut replayed_ticket_id = HitlApprovalTicket {
            ticket_id: "hitl-rt18-bound-01".to_string(),
            checkout_hash_sha256: cart2.compute_checkout_hash_sha256()?,
            state_version: 1,
            merchant_origin: "https://seller.example.com".to_string(),
            tool_name: "complete_checkout".to_string(),
            approver_id: "cfo@acme.example".to_string(),
            issued_at_unix: 1_700_000_110,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let replay_th = replayed_ticket_id.sign_for_checkout(
            &intent2,
            &cart2,
            &payment2,
            Vec::new(),
            None,
            &actors.hitl_surface,
        )?;
        payment2.hitl_ticket_hash = Some(replay_th);
        payment2.sign_with(&actors.buyer)?;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent2,
                    cart: &cart2,
                    payment: &payment2,
                    hitl_ticket: Some(&replayed_ticket_id),
                    extra_arguments: None,
                    now_unix: 1_700_000_120,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::IdempotencyConflict { .. })
        ));

        Ok(())
    }

    #[test]
    fn rt19_enforces_per_currency_rolling_hnp_budgets_anti_smurfing_zero_amount_guard_and_unconfigured_currency_block()
    -> Result<(), WebMcpGateError> {
        let mut actors = setup_actors(true, 0)?;
        // Per-tx cap: $150.00 (`15_000`); rolling 1-hour cap: $250.00 (`25_000`) strictly for USD.
        actors.sales_policy.hnp_budgets_by_currency.insert(
            CurrencyCode::USD,
            HnpCurrencyBudget::new(CurrencyCode::USD, 15_000, 25_000, 3_600)?,
        );
        let mut ledger = IdempotencyLedger::new();

        // 1. Order 1 ($147.50 <= $150 per-tx, cumulative $147.50 <= $250 rolling) -> `Authorized`.
        let (i1, c1, p1, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 15_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-rt19-1",
                idem_key: "idem-rt19-1",
            },
        )?;
        let out1 = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i1,
                cart: &c1,
                payment: &p1,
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
        assert!(matches!(out1, SalesGateOutcome::Authorized { .. }));

        // 2. Split-order smurfing: Order 2 ($117.50 <= $150 per-tx, BUT cumulative $265.00 > $250 rolling!)
        // MUST escalate to `PauseForHitl` (`RT-19`), including under backdated `now_unix`!
        let (i2, c2, p2, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 12_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-rt19-2",
                idem_key: "idem-rt19-2",
            },
        )?;
        for probe_ts in [1_700_000_200_u64, 1_700_000_080_u64] {
            let smurf = verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &i2,
                    cart: &c2,
                    payment: &p2,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: probe_ts,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            )?;
            assert!(matches!(smurf, SalesGateOutcome::PauseForHitl { .. }));
        }

        // 3. After the 3,600s rolling window elapses (`t = 1_700_003_705`), Order 2 settles cleanly!
        let mut i2_late = i2;
        i2_late.expires_at_unix = 1_700_010_000;
        let i2_hash = i2_late.sign_with(&actors.buyer)?;
        let mut c2_late = c2;
        c2_late.intent_hash_sha256 = i2_hash.clone();
        c2_late.expires_at_unix = 1_700_010_000;
        let c2_hash = c2_late.sign_dual(&actors.merchant, &actors.buyer)?;
        let mut p2_late = p2;
        p2_late.intent_hash_sha256 = i2_hash;
        p2_late.checkout_hash_sha256 = c2_hash;
        p2_late.transaction_id = c2_late.transaction_id()?;
        p2_late.expires_at_unix = 1_700_010_000;
        p2_late.sign_with(&actors.buyer)?;
        let out_after_window = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i2_late,
                cart: &c2_late,
                payment: &p2_late,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_003_705,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(
            out_after_window,
            SalesGateOutcome::Authorized { .. }
        ));

        // 4. Unconfigured HNP currency (`JPY` 0-decimal or `EUR`) MUST fail closed (`Err(SalesMandateError)`)!
        let (mut ijpy, mut cjpy, mut pjpy, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-rt19-jpy",
                idem_key: "idem-rt19-jpy",
            },
        )?;
        ijpy.currency = "JPY".to_string();
        let ijpy_hash = ijpy.sign_with(&actors.buyer)?;
        cjpy.currency = "JPY".to_string();
        cjpy.intent_hash_sha256 = ijpy_hash.clone();
        let cjpy_hash = cjpy.sign_dual(&actors.merchant, &actors.buyer)?;
        pjpy.currency = "JPY".to_string();
        pjpy.intent_hash_sha256 = ijpy_hash;
        pjpy.checkout_hash_sha256 = cjpy_hash;
        pjpy.transaction_id = cjpy.transaction_id()?;
        pjpy.sign_with(&actors.buyer)?;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &ijpy,
                    cart: &cjpy,
                    payment: &pjpy,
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

        // 5. `$0` (`total_amount_minor == 0`) autonomous HNP checkout MUST reject fail-closed without HITL,
        // and settle cleanly once an explicit signed `HitlApprovalTicket` is attached (`RT-19`)!
        let mut izero = i1.clone();
        izero.nonce = "nonce-rt19-zero".to_string();
        let izero_hash = izero.sign_with(&actors.buyer)?;
        let mut czero = c1.clone();
        czero.cart_id = "cart-rt19-zero".to_string();
        czero.quote_id = "quote-rt19-zero".to_string();
        czero.intent_hash_sha256 = izero_hash.clone();
        czero.line_items[0].unit_price_minor = 5_000;
        czero.line_items[0].subtotal_minor = 5_000;
        czero.discount_minor = 5_000;
        czero.tax_minor = 0;
        czero.total_amount_minor = 0;
        let czero_hash = czero.sign_dual(&actors.merchant, &actors.buyer)?;
        let mut pzero = p1;
        pzero.mandate_id = "pay-rt19-zero".to_string();
        pzero.idempotency_key = "idem-rt19-zero".to_string();
        pzero.intent_hash_sha256 = izero_hash;
        pzero.checkout_hash_sha256 = czero_hash.clone();
        pzero.transaction_id = czero.transaction_id()?;
        pzero.payment_amount_minor = 0;
        pzero.sign_with(&actors.buyer)?;

        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &izero,
                    cart: &czero,
                    payment: &pzero,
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

        let mut zero_ticket = HitlApprovalTicket {
            ticket_id: "hitl-rt19-zero-01".to_string(),
            checkout_hash_sha256: czero_hash,
            state_version: 1,
            merchant_origin: "https://seller.example.com".to_string(),
            tool_name: "complete_checkout".to_string(),
            approver_id: "cfo@acme.example".to_string(),
            issued_at_unix: 1_700_000_090,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let zero_th = zero_ticket.sign_for_checkout(
            &izero,
            &czero,
            &pzero,
            Vec::new(),
            None,
            &actors.hitl_surface,
        )?;
        pzero.hitl_ticket_hash = Some(zero_th);
        pzero.sign_with(&actors.buyer)?;
        let zero_approved = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &izero,
                cart: &czero,
                payment: &pzero,
                hitl_ticket: Some(&zero_ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(zero_approved, SalesGateOutcome::Authorized { .. }));

        Ok(())
    }

    #[test]
    fn rt20_enforces_strict_token_grammar_digit_cap_and_deep_luhn_track_sad_secret_scanner()
    -> Result<(), WebMcpGateError> {
        // 1. Positive token grammar & `< 13` digit cap on `validate_tokenized_instrument_ref`.
        assert!(validate_tokenized_instrument_ref("tok_ap2_card_9f8a7b6c").is_ok());
        assert!(
            validate_tokenized_instrument_ref("x402:eip155:8453:treasury_hot_wallet_01").is_ok()
        );
        assert!(validate_tokenized_instrument_ref("Thermal Shipping Labels (10-Pack)").is_err());

        for bad_token in [
            "",
            "card_4242_vault_token",
            "visa_tok_1234567890",
            "tok_short",
            "tok_bad$symbol_123456",
            "tok_1234567890123",        // 13 stripped digits (even non-Luhn!)
            "tok_4111_1111_1111_1111",  // Luhn PAN disguised under tok_
            "tok_41111111111111111228", // 20-digit PAN+MMYY
            "pm_has_cvv=123_inside",    // SAD fragment
            concat!("tok_sk_", "live_1234567890abcdef"), // Secret prefix
        ] {
            assert!(
                validate_tokenized_instrument_ref(bad_token).is_err(),
                "expected validate_tokenized_instrument_ref to reject '{bad_token}'"
            );
        }

        // 2. Linear-time `scan_pci_pan_and_sad_linear` catches obfuscated Luhn PANs, >=20-digit
        // concatenated runs, ISO 7813 Track-1/2, SAD keys, and case-insensitive secrets, while
        // allowing benign commerce text without false positives.
        assert!(
            scan_pci_pan_and_sad_linear("item.name", "Thermal Shipping Labels (10-Pack)").is_ok()
        );
        assert!(scan_pci_pan_and_sad_linear("cart.id", "Order #2026-00042 SKU-CLOUD-99").is_ok());

        for malicious_field in [
            "4111.1111.1111.1111",
            "4111  1111__1111--1111",
            "card4111-1111-1111-1111exp",
            "acct41111111111111110929end",
            "%B4111111111111111^DOE/JOHN^2912101000000?",
            ";4111111111111111=291210100000?",
            "backup cvv: 912",
            "card security_code=442",
            "pin=9876",
            "Authorization: BEARER eyJhbGciOiJFZERTQSJ9.secret",
            concat!("key=SK_", "LIVE_9988776655443322"),
            concat!("openai=sk-", "proj-abcdef123456"),
            "github=GHP_abcdef1234567890",
            "aws=AKIAIOSFODNN7EXAMPLE",
            "db=POSTGRES://user:pass@prod.db/app",
        ] {
            assert!(
                scan_pci_pan_and_sad_linear("probe", malicious_field).is_err(),
                "expected scan_pci_pan_and_sad_linear to block '{malicious_field}'"
            );
        }

        // 3. End-to-end gate scan across recursive `extra_arguments` keys/values and mandate text fields!
        let actors = setup_actors(true, 50_000)?;
        let mut ledger = IdempotencyLedger::new();
        let (intent, cart, payment, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-rt20-gate",
                idem_key: "idem-rt20-gate",
            },
        )?;

        for poisoned_extra in [
            json!({ "delivery": { "notes": "backup card4111.1111.1111.1111" } }),
            json!({ "nested": [{ "key_with_cvv=123": "innocent" }] }),
            json!({ "headers": { "upstream": "BEARER secret_jwt_value" } }),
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
                        extra_arguments: Some(&poisoned_extra),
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

        // Poisoned `cart.line_items[0].name` (even dual-signed!) MUST be caught by deep mandate scan!
        let mut pan_cart = cart;
        pan_cart.line_items[0].name = "Gift Pack 4111.1111.1111.1111".to_string();
        let pan_ch = pan_cart.sign_dual(&actors.merchant, &actors.buyer)?;
        let mut pan_pay = payment;
        pan_pay.checkout_hash_sha256 = pan_ch;
        pan_pay.transaction_id = pan_cart.transaction_id()?;
        pan_pay.sign_with(&actors.buyer)?;
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &pan_cart,
                    payment: &pan_pay,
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

        Ok(())
    }

    #[test]
    fn rt21_sota04_sota10_enforces_pizza_coupon_guard_quote_provenance_sd_jwt_and_webauthn_uv()
    -> Result<(), WebMcpGateError> {
        let mut actors = setup_actors(true, 50_000)?;
        actors.sales_policy.require_hitl_payment_binding = true;
        actors.sales_policy.require_webauthn_uv_hitl = true;
        let mut ledger = IdempotencyLedger::new();

        // 1. FIDO AP2 v0.2 `SD-JWT-VC` blinded `IntentMandate` (`max_amount_minor = 0` on wire,
        // salted `_sd` commitment = `$300.00`).
        let mut sd_intent = IntentMandate {
            vct: VCT_INTENT_SD_JWT_V02.to_string(),
            mandate_id: "intent-sota10-01".to_string(),
            buyer_agent_id: "buyer_sales_agent".to_string(),
            buyer_company_id: "tenant_acme_corp".to_string(),
            allowed_merchants: BTreeSet::from(["merchant_cloud_01".to_string()]),
            max_amount_minor: 0,
            currency: "USD".to_string(),
            allowed_categories: BTreeSet::from(["enterprise_saas".to_string()]),
            human_present: false,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            nonce: "nonce-sota10-01".to_string(),
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let disclosure_ok = SdJwtDisclosure::new_max_amount("salt-sota10-secret", 30_000)?;
        let _ = sd_intent.sign_with_sd_disclosure(&actors.buyer, &disclosure_ok)?;
        // Verify JSON wire roundtrip preserves `_sd` commitment and rejects tampered commitment!
        let intent_wire = serde_json::to_value(&sd_intent)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(intent_wire["maxAmountMinor"], 0);
        assert!(intent_wire["sdMaxAmountCommitmentSha256"].is_string());
        let sd_intent_rt: IntentMandate = serde_json::from_value(intent_wire)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let intent_hash =
            sd_intent_rt.verify_and_hash(&actors.buyer.verifying_key_bytes(), 1_700_000_050)?;

        let mut cart = CartMandate {
            vct: VCT_CART_MANDATE_V1.to_string(),
            cart_id: "cart-sota10-01".to_string(),
            quote_id: "quote-sota04-01".to_string(),
            intent_hash_sha256: intent_hash.clone(),
            merchant_id: "merchant_cloud_01".to_string(),
            merchant_origin: "https://seller.example.com".to_string(),
            state_version: 4,
            line_items: vec![SalesLineItem {
                sku: "SKU-ENT-PRO".to_string(),
                name: "Enterprise Pro Seat".to_string(),
                category: "enterprise_saas".to_string(),
                quantity: 2,
                unit_price_minor: 10_000,
                subtotal_minor: 20_000,
            }],
            discount_minor: 0,
            tax_minor: 0,
            total_amount_minor: 20_000,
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

        let mut payment = PaymentMandate {
            vct: VCT_PAYMENT_MANDATE_V1.to_string(),
            mandate_id: "pay-sota10-01".to_string(),
            transaction_id: tx_id,
            checkout_hash_sha256: checkout_hash.clone(),
            intent_hash_sha256: intent_hash,
            payee_merchant_id: "merchant_cloud_01".to_string(),
            payment_amount_minor: 20_000,
            currency: "USD".to_string(),
            payment_rail: SalesPaymentRail::CardNetworkAp2,
            payment_instrument_ref: "tok_ap2_sota10_card_01".to_string(),
            human_present: false,
            hitl_ticket_hash: None,
            idempotency_key: "idem-sota10-01".to_string(),
            issued_at_unix: 1_700_000_020,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        payment.sign_with(&actors.buyer)?;

        // 2. Missing or wrong-salt `SdJwtDisclosure` MUST fail closed (`SOTA-10`)!
        let bad_salt_disc = SdJwtDisclosure::new_max_amount("wrong-salt-128bit", 30_000)?;
        for bad_discs in [Vec::<SdJwtDisclosure>::new(), vec![bad_salt_disc]] {
            assert!(
                verify_ap2_checkout_gate_extended(
                    &Ap2CheckoutGateInput {
                        caller_id: "buyer_sales_agent",
                        caller_company_id: "tenant_acme_corp",
                        tool_name: "complete_checkout",
                        expected_state_version: 4,
                        ucp_security_locked: true,
                        intent: &sd_intent_rt,
                        cart: &cart,
                        payment: &payment,
                        hitl_ticket: None,
                        extra_arguments: None,
                        now_unix: 1_700_000_100,
                        previous_receipt_hash: None,
                    },
                    &Ap2CheckoutSecurityContext {
                        unacknowledged_failure_hashes: &[],
                        required_quote_provenance: None,
                        sd_disclosures: &bad_discs,
                        ..Ap2CheckoutSecurityContext::new()
                    },
                    &actors.webmcp_policy,
                    &actors.sales_policy,
                    &mut ledger,
                    None,
                    &actors.gate,
                )
                .is_err()
            );
        }

        // 3. CaMeL Quote Provenance (`SOTA-04`) detects 1-cent price drift!
        let seller_origin = CanonicalOrigin::parse("https://seller.example.com")?;
        let wrong_price_prov = ProvenanceRecord::seal(
            "prov-sota04-wrong-price",
            seller_origin.clone(),
            "sales.quote.configure",
            "quote-sota04-01",
            "SKU-ENT-PRO",
            9_999,
            CurrencySpec::from_code(CurrencyCode::USD),
            4,
        )?;
        assert!(
            verify_ap2_checkout_gate_extended(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 4,
                    ucp_security_locked: true,
                    intent: &sd_intent_rt,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &Ap2CheckoutSecurityContext {
                    unacknowledged_failure_hashes: &[],
                    required_quote_provenance: Some(&wrong_price_prov),
                    sd_disclosures: std::slice::from_ref(&disclosure_ok),
                    ..Ap2CheckoutSecurityContext::new()
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                None,
                &actors.gate,
            )
            .is_err()
        );

        let valid_prov = ProvenanceRecord::seal(
            "prov-sota04-valid",
            seller_origin,
            "sales.quote.configure",
            "quote-sota04-01",
            "SKU-ENT-PRO",
            10_000,
            CurrencySpec::from_code(CurrencyCode::USD),
            4,
        )?;

        // 4. Pizza Coupon Guard (`RT-21`) with TWO mid-chain failure hashes + WebAuthn `UV=1` (`SOTA-10`):
        let f1 = MidChainFailureTaint::seal("apply_coupon_1", &json!({"err": "EXPIRED"}))?;
        let f2 = MidChainFailureTaint::seal("apply_loyalty_2", &json!({"err": "UNAVAILABLE"}))?;
        let failure_hashes = vec![
            f1.failure_hash_sha256.clone(),
            f2.failure_hash_sha256.clone(),
        ];

        // Without HITL ticket -> pauses in `PauseForHitl` (never autonomous HNP!).
        let (paused_tainted, _) = verify_ap2_checkout_gate_extended(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 4,
                ucp_security_locked: true,
                intent: &sd_intent_rt,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &Ap2CheckoutSecurityContext {
                unacknowledged_failure_hashes: &failure_hashes,
                required_quote_provenance: Some(&valid_prov),
                sd_disclosures: std::slice::from_ref(&disclosure_ok),
                ..Ap2CheckoutSecurityContext::new()
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            None,
            &actors.gate,
        )?;
        assert!(matches!(
            paused_tainted,
            SalesGateOutcome::PauseForHitl { .. }
        ));

        let base_ticket = HitlApprovalTicket {
            ticket_id: "hitl-sota10-uv-01".to_string(),
            checkout_hash_sha256: checkout_hash,
            state_version: 4,
            merchant_origin: "https://seller.example.com".to_string(),
            tool_name: "complete_checkout".to_string(),
            approver_id: "cfo_passkey_01".to_string(),
            issued_at_unix: 1_700_000_060,
            expires_at_unix: 1_700_001_800,
            signer_kid: actors.hitl_surface.kid().to_string(),
            detached_jws: String::new(),
        };

        // Compute pre-signature ticket hash so the FIDO2 passkey binds `challenge = base64url(ticket_hash)`!
        let scope_for_hash = HitlTicketScopeBinding {
            buyer_company_id: sd_intent_rt.buyer_company_id.clone(),
            buyer_agent_id: sd_intent_rt.buyer_agent_id.clone(),
            payment_rail: payment.payment_rail,
            payment_instrument_ref: payment.payment_instrument_ref.clone(),
            total_amount_minor: cart.total_amount_minor,
            currency: cart.currency.clone(),
            acknowledged_failure_hashes: failure_hashes.clone(),
            webauthn_assertion: None,
        };
        let pre_hash = jcs_sha256_hex(
            &base_ticket.core_claims(actors.hitl_surface.kid(), Some(&scope_for_hash)),
        )?;

        // WebAuthn assertion with `UV=0` (`FLAG_USER_PRESENT` only, `0x01`) MUST be rejected (`SOTA-10`)!
        let uv0_assertion = WebAuthnHitlAssertion::sign_ed25519_passkey_with_flags(
            b"cred-cfo-yubikey-01",
            "https://seller.example.com",
            WebAuthnHitlAssertion::FLAG_USER_PRESENT,
            7,
            &pre_hash,
            &actors.hitl_surface,
        )?;
        assert!(
            uv0_assertion
                .verify(
                    &pre_hash,
                    Some(&actors.hitl_surface.verifying_key_bytes()),
                    true
                )
                .is_err()
        );

        // Valid `UP=1 | UV=1` (`0x05`) WebAuthn assertion verifies cleanly!
        let uv1_assertion = WebAuthnHitlAssertion::sign_verified_passkey(
            b"cred-cfo-yubikey-01",
            "https://seller.example.com",
            8,
            &pre_hash,
            &actors.hitl_surface,
        )?;
        uv1_assertion.verify(
            &pre_hash,
            Some(&actors.hitl_surface.verifying_key_bytes()),
            true,
        )?;

        // Partial failure acknowledgement (acknowledging only `f1`, omitting `f2`) MUST fail closed (`RT-21`)!
        let mut partial_ticket = base_ticket.clone();
        let partial_scope = HitlTicketScopeBinding {
            acknowledged_failure_hashes: vec![f1.failure_hash_sha256],
            ..scope_for_hash.clone()
        };
        let partial_pre_hash = jcs_sha256_hex(
            &partial_ticket.core_claims(actors.hitl_surface.kid(), Some(&partial_scope)),
        )?;
        let partial_uv = WebAuthnHitlAssertion::sign_verified_passkey(
            b"cred-cfo-yubikey-01",
            "https://seller.example.com",
            9,
            &partial_pre_hash,
            &actors.hitl_surface,
        )?;
        let partial_th = partial_ticket.sign_for_checkout(
            &sd_intent_rt,
            &cart,
            &payment,
            partial_scope.acknowledged_failure_hashes,
            Some(partial_uv),
            &actors.hitl_surface,
        )?;
        let mut partial_pay = payment.clone();
        partial_pay.hitl_ticket_hash = Some(partial_th);
        partial_pay.sign_with(&actors.buyer)?;
        assert!(
            verify_ap2_checkout_gate_extended(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 4,
                    ucp_security_locked: true,
                    intent: &sd_intent_rt,
                    cart: &cart,
                    payment: &partial_pay,
                    hitl_ticket: Some(&partial_ticket),
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &Ap2CheckoutSecurityContext {
                    unacknowledged_failure_hashes: &failure_hashes,
                    required_quote_provenance: Some(&valid_prov),
                    sd_disclosures: std::slice::from_ref(&disclosure_ok),
                    ..Ap2CheckoutSecurityContext::new()
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                None,
                &actors.gate,
            )
            .is_err()
        );

        // Full acknowledgement (`[f1, f2]`) + `UP=1, UV=1` WebAuthn + CaMeL quote provenance + SD-JWT-VC settles!
        let mut full_ticket = base_ticket;
        let final_th = full_ticket.sign_for_checkout(
            &sd_intent_rt,
            &cart,
            &payment,
            failure_hashes.clone(),
            Some(uv1_assertion),
            &actors.hitl_surface,
        )?;
        assert_eq!(final_th, pre_hash);
        payment.hitl_ticket_hash = Some(final_th);
        payment.sign_with(&actors.buyer)?;

        let (final_out, witness) = verify_ap2_checkout_gate_extended(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 4,
                ucp_security_locked: true,
                intent: &sd_intent_rt,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&full_ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &Ap2CheckoutSecurityContext {
                unacknowledged_failure_hashes: &failure_hashes,
                required_quote_provenance: Some(&valid_prov),
                sd_disclosures: std::slice::from_ref(&disclosure_ok),
                ..Ap2CheckoutSecurityContext::new()
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            None,
            &actors.gate,
        )?;
        assert!(matches!(final_out, SalesGateOutcome::Authorized { .. }));
        assert!(witness.is_some());

        Ok(())
    }

    #[test]
    fn rt35_rt36_x402_enforces_header_version_parity_resource_uri_clock_skew_encode_validate_and_replay_ledger()
    -> Result<(), WebMcpGateError> {
        assert_eq!(MAX_IDEMPOTENCY_ENTRIES, 16_384);
        assert_eq!(MAX_X402_REPLAY_ENTRIES, 16_384);
        assert_eq!(MAX_X402_CLOCK_SKEW_SECS, 30);

        let seed = [0x71_u8; 32];
        let payer = Ed25519Identity::derive_scoped("webmcp-gate.rt36", "payer", &seed);
        let merchant = Ed25519Identity::derive_scoped("webmcp-gate.rt36", "merchant", &seed);
        let now_unix = 1_700_100_000_u64;
        let valid_hash = "a".repeat(64);

        let challenge_v2 = X402Challenge {
            version: X402Version::V2,
            challenge_id: "chal-rt36-v2-01".to_string(),
            resource_uri: "https://seller.example.com/a2a/v1/checkout".to_string(),
            payee_address: "0x1111222233334444555566667777888899990000".to_string(),
            amount_minor: 2_500,
            asset_symbol: "USDC".to_string(),
            caip2_network: "eip155:8453".to_string(),
            checkout_hash_sha256: Some(valid_hash.clone()),
            expires_at_unix: now_unix + 600,
            nonce: "nonce-rt36-v2-01".to_string(),
        };
        let challenge_v1 = X402Challenge {
            version: X402Version::V1,
            challenge_id: "chal-rt36-v1-01".to_string(),
            resource_uri: "https://seller.example.com/a2a/v1/quote".to_string(),
            payee_address: "0x1111222233334444555566667777888899990000".to_string(),
            amount_minor: 500,
            asset_symbol: "USDC".to_string(),
            caip2_network: "eip155:8453".to_string(),
            checkout_hash_sha256: None,
            expires_at_unix: now_unix + 600,
            nonce: "nonce-rt36-v1-01".to_string(),
        };

        // 1. Challenge header-to-version parity (`PAYMENT-REQUIRED` <-> V2, `X-PAYMENT-REQUIRED` <-> V1).
        let (ch2_hdr, ch2_val) = challenge_v2.encode_header_at(now_unix)?;
        assert_eq!(ch2_hdr, "PAYMENT-REQUIRED");
        assert_eq!(
            X402Challenge::decode_named_header("PAYMENT-REQUIRED", &ch2_val, now_unix)?,
            challenge_v2
        );
        assert!(
            X402Challenge::decode_named_header("X-PAYMENT-REQUIRED", &ch2_val, now_unix).is_err()
        );

        let (ch1_hdr, ch1_val) = challenge_v1.encode_header_at(now_unix)?;
        assert_eq!(ch1_hdr, "X-PAYMENT-REQUIRED");
        assert_eq!(
            X402Challenge::decode_named_header("X-PAYMENT-REQUIRED", &ch1_val, now_unix)?,
            challenge_v1
        );
        assert!(
            X402Challenge::decode_named_header("PAYMENT-REQUIRED", &ch1_val, now_unix).is_err()
        );

        // 2. Proof & receipt header-to-version parity (`PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` <-> V2;
        //    `X-PAYMENT` / `X-PAYMENT-RESPONSE` <-> V1).
        let proof_v2 = X402PaymentProof::sign_for_challenge(
            &challenge_v2,
            "buyer_sales_agent",
            now_unix,
            now_unix + 300,
            &payer,
        )?;
        let (p2_hdr, p2_val) = proof_v2.encode_header()?;
        assert_eq!(p2_hdr, "PAYMENT-SIGNATURE");
        assert_eq!(
            X402PaymentProof::decode_header("PAYMENT-SIGNATURE", &p2_val)?,
            proof_v2
        );
        assert!(X402PaymentProof::decode_header("X-PAYMENT", &p2_val).is_err());
        assert!(X402PaymentProof::decode_header("PAYMENT-SIGNATURE\r\n", &p2_val).is_err());

        let proof_v1 = X402PaymentProof::sign_for_challenge(
            &challenge_v1,
            "buyer_sales_agent",
            now_unix,
            now_unix + 300,
            &payer,
        )?;
        let (p1_hdr, p1_val) = proof_v1.encode_header()?;
        assert_eq!(p1_hdr, "X-PAYMENT");
        assert_eq!(
            X402PaymentProof::decode_header("X-PAYMENT", &p1_val)?,
            proof_v1
        );
        assert!(X402PaymentProof::decode_header("PAYMENT-SIGNATURE", &p1_val).is_err());

        let receipt_v2 = X402SettlementReceipt::seal_and_sign(
            &proof_v2,
            &challenge_v2,
            &payer.verifying_key_bytes(),
            "0xtx_rt36_v2",
            now_unix + 5,
            &merchant,
        )?;
        let (r2_hdr, r2_val) = receipt_v2.encode_header()?;
        assert_eq!(r2_hdr, "PAYMENT-RESPONSE");
        assert_eq!(
            X402SettlementReceipt::decode_header("PAYMENT-RESPONSE", &r2_val)?,
            receipt_v2
        );
        assert!(X402SettlementReceipt::decode_header("X-PAYMENT-RESPONSE", &r2_val).is_err());

        let receipt_v1 = X402SettlementReceipt::seal_and_sign(
            &proof_v1,
            &challenge_v1,
            &payer.verifying_key_bytes(),
            "0xtx_rt36_v1",
            now_unix + 5,
            &merchant,
        )?;
        let (r1_hdr, r1_val) = receipt_v1.encode_header()?;
        assert_eq!(r1_hdr, "X-PAYMENT-RESPONSE");
        assert_eq!(
            X402SettlementReceipt::decode_header("X-PAYMENT-RESPONSE", &r1_val)?,
            receipt_v1
        );
        assert!(X402SettlementReceipt::decode_header("PAYMENT-RESPONSE", &r1_val).is_err());

        // 3. `resource_uri` cryptographic JCS claim binding & legacy v1 missing-resource rejection.
        let mut other_endpoint_challenge = challenge_v2.clone();
        other_endpoint_challenge.resource_uri =
            "https://seller.example.com/a2a/v1/high-value-export".to_string();
        assert!(
            proof_v2
                .verify_against_challenge(
                    &other_endpoint_challenge,
                    &payer.verifying_key_bytes(),
                    now_unix
                )
                .is_err()
        );
        let mut swapped_resource_proof = proof_v2.clone();
        swapped_resource_proof.resource_uri = other_endpoint_challenge.resource_uri.clone();
        assert!(
            swapped_resource_proof
                .verify_against_challenge(
                    &other_endpoint_challenge,
                    &payer.verifying_key_bytes(),
                    now_unix
                )
                .is_err()
        );

        // V2 proof missing `resourceUri` on wire MUST fail deserialization; legacy V1 missing
        // `resourceUri` deserializes with empty default but MUST fail `verify_against_challenge`!
        let mut v2_wire = serde_json::to_value(&proof_v2)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        if let Some(obj) = v2_wire.as_object_mut() {
            obj.remove("resourceUri");
        }
        assert!(serde_json::from_value::<X402PaymentProof>(v2_wire).is_err());

        let mut v1_wire = serde_json::to_value(&proof_v1)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        if let Some(obj) = v1_wire.as_object_mut() {
            obj.remove("resourceUri");
        }
        let legacy_v1_missing_res: X402PaymentProof = serde_json::from_value(v1_wire)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert!(legacy_v1_missing_res.resource_uri.is_empty());
        assert!(
            legacy_v1_missing_res
                .verify_against_challenge(&challenge_v1, &payer.verifying_key_bytes(), now_unix)
                .is_err()
        );

        // 4. Clock-skew upper bound (`issued_at_unix <= now_unix + MAX_X402_CLOCK_SKEW_SECS` [30s]).
        let skew_ok_proof = X402PaymentProof::sign_for_challenge(
            &challenge_v2,
            "buyer_sales_agent",
            now_unix + MAX_X402_CLOCK_SKEW_SECS,
            now_unix + 300,
            &payer,
        )?;
        let _ = skew_ok_proof.verify_against_challenge(
            &challenge_v2,
            &payer.verifying_key_bytes(),
            now_unix,
        )?;

        let future_dated_proof = X402PaymentProof::sign_for_challenge(
            &challenge_v2,
            "buyer_sales_agent",
            now_unix + MAX_X402_CLOCK_SKEW_SECS + 1,
            now_unix + 300,
            &payer,
        )?;
        assert!(
            future_dated_proof
                .verify_against_challenge(&challenge_v2, &payer.verifying_key_bytes(), now_unix)
                .is_err()
        );

        // 5. `encode_header()` fail-closed validation & `CanonicalHex64` digest checks.
        let mut zero_amt_chal = challenge_v2.clone();
        zero_amt_chal.amount_minor = 0;
        assert!(zero_amt_chal.encode_header().is_err());

        let mut bad_hex_chal = challenge_v2.clone();
        bad_hex_chal.checkout_hash_sha256 = Some("A".repeat(64));
        assert!(bad_hex_chal.encode_header().is_err());

        let mut ssrf_chal = challenge_v2.clone();
        ssrf_chal.resource_uri = "https://169.254.169.254/latest/meta-data/".to_string();
        assert!(ssrf_chal.encode_header().is_err());

        let mut zero_amt_proof = proof_v2.clone();
        zero_amt_proof.amount_minor = 0;
        assert!(zero_amt_proof.encode_header().is_err());

        let mut bad_hex_receipt = receipt_v2;
        bad_hex_receipt.proof_hash_sha256 = "not-a-64-hex-digest".to_string();
        assert!(bad_hex_receipt.encode_header().is_err());

        // 6. Single-use `X402ReplayLedger` enforcement & bounded capacity (`RT-35`, `RT-36`).
        let mut replay_ledger = X402ReplayLedger::with_max_entries(2);
        let first_hash = proof_v2.verify_against_challenge_with_ledger(
            &challenge_v2,
            &payer.verifying_key_bytes(),
            now_unix,
            &mut replay_ledger,
        )?;
        assert_eq!(first_hash.len(), 64);
        assert!(replay_ledger.is_spent(
            &challenge_v2.caip2_network,
            &challenge_v2.challenge_id,
            &challenge_v2.nonce,
            now_unix
        ));
        assert!(matches!(
            proof_v2.verify_against_challenge_with_ledger(
                &challenge_v2,
                &payer.verifying_key_bytes(),
                now_unix,
                &mut replay_ledger,
            ),
            Err(WebMcpGateError::IdempotencyConflict { .. })
        ));

        // Recording 2 more distinct nonces evicts oldest under `with_max_entries(2)`.
        let _ = X402SettlementReceipt::seal_and_sign_with_ledger(
            &proof_v1,
            &challenge_v1,
            &payer.verifying_key_bytes(),
            "0xtx_ledger_2",
            now_unix + 1,
            &merchant,
            &mut replay_ledger,
        )?;
        let mut ch3 = challenge_v1.clone();
        ch3.challenge_id = "chal-rt36-v1-03".to_string();
        ch3.nonce = "nonce-rt36-v1-03".to_string();
        let p3 = X402PaymentProof::sign_for_challenge(
            &ch3,
            "buyer_sales_agent",
            now_unix,
            now_unix + 300,
            &payer,
        )?;
        let _ = p3.verify_against_challenge_with_ledger(
            &ch3,
            &payer.verifying_key_bytes(),
            now_unix,
            &mut replay_ledger,
        )?;
        assert_eq!(replay_ledger.len(), 2);

        Ok(())
    }

    #[test]
    fn rt35_rt37_idempotency_ledger_enforces_tenant_isolation_token_hygiene_redacted_errors_and_commit_after_seal()
    -> Result<(), WebMcpGateError> {
        let mut actors = setup_actors(true, 50_000)?;
        let seed_b = [0x72_u8; 32];
        let buyer_b = Ed25519Identity::derive_scoped("webmcp-gate.rt37", "buyer-globex", &seed_b);
        let merchant_2 =
            Ed25519Identity::derive_scoped("webmcp-gate.rt37", "merchant-two", &seed_b);

        let co_acme = CompanyId::parse("tenant_acme_corp")?;
        let co_globex = CompanyId::parse("tenant_globex_inc")?;
        let ag_globex = PrincipalId::parse("globex_buyer_agent")?;
        let merch_1 = PrincipalId::parse("merchant_cloud_01")?;
        let merch_2 = PrincipalId::parse("merchant_cloud_02")?;

        actors.sales_policy.bind_buyer_identity(
            &buyer_b,
            co_globex.clone(),
            BTreeSet::from([ag_globex]),
        );
        actors.sales_policy.bind_merchant_identity(
            &merchant_2,
            merch_2.clone(),
            BTreeSet::from([CanonicalOrigin::parse("https://seller.example.com")?]),
        );
        actors.sales_policy.bind_hitl_surface_identity(
            &actors.hitl_surface,
            BTreeSet::from([co_acme.clone(), co_globex.clone()]),
        );
        actors.sales_policy.hnp_budgets_by_currency.insert(
            CurrencyCode::USD,
            HnpCurrencyBudget::new(CurrencyCode::USD, 50_000, 100_000, 3_600)?,
        );

        // 1. Strict `1..=128` printable ASCII token hygiene (`RT-37`).
        for bad_tok in [
            "",
            " idem-leading",
            "idem-trailing ",
            "idem interior",
            "idem\ttab",
            "idem\r\ncrlf",
            "idem-\u{00e9}",
        ] {
            assert!(
                validate_idempotency_token("idempotency_key", bad_tok).is_err(),
                "expected rejection for bad token {bad_tok:?}"
            );
        }
        let overlong = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES + 1);
        assert!(validate_idempotency_token("idempotency_key", &overlong).is_err());
        let max_valid = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES);
        validate_idempotency_token("idempotency_key", &max_valid)?;

        // 2. Commit-after-seal atomicity: when `SignedAuditReceipt::seal_json_and_sign` fails at
        //    Step 10 (empty gate signer `kid`), `IdempotencyLedger` MUST remain completely uncommitted!
        let mut ledger = IdempotencyLedger::new();
        let (hnp_intent, hnp_cart, hnp_payment, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 10_000,
                quantity: 1,
                state_version: 1,
                nonce: "nonce-rt37-atomic-01",
                idem_key: "idem-rt37-atomic-01",
            },
        )?;
        let broken_gate_signer = Ed25519Identity::from_secret_bytes("", [0x55_u8; 32]);
        let failed_seal = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &hnp_intent,
                cart: &hnp_cart,
                payment: &hnp_payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &broken_gate_signer,
        );
        assert!(failed_seal.is_err());
        assert!(
            ledger.is_empty(),
            "IdempotencyLedger must not commit key when receipt sealing fails"
        );
        assert_eq!(
            ledger.rolling_hnp_spent_minor(
                &co_acme,
                &PrincipalId::parse("buyer_sales_agent")?,
                CurrencyCode::USD,
                3_600,
                1_700_000_100,
            )?,
            0,
            "rolling HNP spend must not commit when receipt sealing fails"
        );

        // Retrying the exact same checkout triplet with a valid `gate_signer` now succeeds cleanly!
        let settled_acme = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &hnp_intent,
                cart: &hnp_cart,
                payment: &hnp_payment,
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
        assert!(matches!(settled_acme, SalesGateOutcome::Authorized { .. }));
        assert_eq!(ledger.len(), 1);

        // 3. Cross-tenant & cross-merchant isolation (`(CompanyId, PrincipalId, String)`):
        //    Tenant B (`tenant_globex_inc`) settling a different cart with the EXACT SAME
        //    `idempotency_key = "idem-rt37-atomic-01"` and `nonce = "nonce-rt37-atomic-01"` MUST succeed!
        let mut intent_b = IntentMandate {
            vct: VCT_INTENT_MANDATE_V1.to_string(),
            mandate_id: "intent-globex-01".to_string(),
            buyer_agent_id: "globex_buyer_agent".to_string(),
            buyer_company_id: "tenant_globex_inc".to_string(),
            allowed_merchants: BTreeSet::from(["merchant_cloud_01".to_string()]),
            max_amount_minor: 50_000,
            currency: "USD".to_string(),
            allowed_categories: BTreeSet::from(["saas_seats".to_string()]),
            human_present: false,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            nonce: "nonce-rt37-atomic-01".to_string(),
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        let intent_b_hash = intent_b.sign_with(&buyer_b)?;
        let mut cart_b = hnp_cart.clone();
        cart_b.cart_id = "cart-globex-01".to_string();
        cart_b.intent_hash_sha256 = intent_b_hash.clone();
        cart_b.line_items[0].quantity = 2;
        cart_b.line_items[0].subtotal_minor = 20_000;
        cart_b.total_amount_minor = 19_750;
        let checkout_b_hash = cart_b.sign_dual(&actors.merchant, &buyer_b)?;
        let tx_b_id = cart_b.transaction_id()?;
        let mut payment_b = PaymentMandate {
            vct: VCT_PAYMENT_MANDATE_V1.to_string(),
            mandate_id: "pay-globex-01".to_string(),
            transaction_id: tx_b_id,
            checkout_hash_sha256: checkout_b_hash.clone(),
            intent_hash_sha256: intent_b_hash,
            payee_merchant_id: "merchant_cloud_01".to_string(),
            payment_amount_minor: 19_750,
            currency: "USD".to_string(),
            payment_rail: SalesPaymentRail::CardNetworkAp2,
            payment_instrument_ref: "tok_ap2_globex_card_01".to_string(),
            human_present: false,
            hitl_ticket_hash: None,
            idempotency_key: "idem-rt37-atomic-01".to_string(),
            issued_at_unix: 1_700_000_010,
            expires_at_unix: 1_700_001_800,
            signer_kid: String::new(),
            detached_jws: String::new(),
        };
        payment_b.sign_with(&buyer_b)?;

        let settled_globex = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "globex_buyer_agent",
                caller_company_id: "tenant_globex_inc",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent_b,
                cart: &cart_b,
                payment: &payment_b,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_105,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(
            settled_globex,
            SalesGateOutcome::Authorized { .. }
        ));
        assert_eq!(ledger.len(), 2);

        // Cross-merchant isolation for Tenant A (`merchant_cloud_02` vs `merchant_cloud_01`).
        ledger.verify_fresh_scoped(
            &co_acme,
            &merch_2,
            "idem-rt37-atomic-01",
            &checkout_b_hash,
            "nonce-rt37-merch2-01",
            None,
            None,
        )?;

        // 4. Zero hash-oracle: same-tenant conflict MUST redact `existing_hash` from error output!
        let stored_acme_hash = hnp_payment.checkout_hash_sha256.clone();
        let (_, _, conflict_payment, _) = build_signed_triplet(
            &actors,
            &TripletSpec {
                human_present: false,
                max_intent_minor: 50_000,
                unit_price_minor: 12_000,
                quantity: 1,
                state_version: 2,
                nonce: "nonce-rt37-conflict-02",
                idem_key: "idem-rt37-atomic-01",
            },
        )?;
        let conflict_err = ledger
            .verify_fresh_scoped(
                &co_acme,
                &merch_1,
                "idem-rt37-atomic-01",
                &conflict_payment.checkout_hash_sha256,
                "nonce-rt37-conflict-02",
                None,
                None,
            )
            .err()
            .ok_or_else(|| {
                WebMcpGateError::SalesMandateError("expected IdempotencyConflict".to_string())
            })?;
        let rendered = conflict_err.to_string();
        assert!(
            !rendered.contains(&stored_acme_hash)
                && !rendered.contains(&conflict_payment.checkout_hash_sha256),
            "IdempotencyConflict leaked checkout hash oracle: {rendered}"
        );

        // 5. Bounded `IdempotencyLedger` capacity (`RT-35`).
        let mut small_ledger = IdempotencyLedger::with_max_entries(3);
        for idx in 0..5_u8 {
            let hash = format!("{idx:064x}");
            small_ledger.record_settlement_scoped(
                &co_acme,
                &merch_1,
                &format!("idem-cap-{idx}"),
                &hash,
                &format!("nonce-cap-{idx}"),
                None,
                None,
                1_700_000_200 + u64::from(idx),
            )?;
        }
        assert_eq!(small_ledger.len(), 3);

        Ok(())
    }

    #[test]
    fn rt38_confused_deputy_metadata_enforces_depth16_cap_and_ssrf_url_guard()
    -> Result<(), WebMcpGateError> {
        fn nested_depth_json(depth: usize) -> Value {
            let mut cur = json!({"leaf": "ok"});
            // `{"leaf": "ok"}` starts at depth 0 (`Object` -> `String` at depth 1);
            // wrapping `depth - 1` outer objects produces leaf string evaluation at `depth`.
            for _ in 0..depth.saturating_sub(1) {
                cur = json!({"child": cur});
            }
            cur
        }

        // Depth 16 passes; depth 17 fails closed (`RT-38`).
        reject_confused_deputy_metadata(&nested_depth_json(16))?;
        assert!(reject_confused_deputy_metadata(&nested_depth_json(17)).is_err());

        // Benign external HTTPS metadata passes.
        reject_confused_deputy_metadata(&json!({
            "documentationUrl": "https://docs.seller.example.com/ap2/v1",
            "correlationId": "corr-001"
        }))?;

        // Callback / webhook / redirect keys fail closed even for external domains.
        for bad_key in [
            "callbackUrl",
            "webhook_url",
            "notify_url",
            "redirect_uri",
            "return_url",
            "pingback_url",
            "status_callback",
        ] {
            let payload = json!({ bad_key: "https://attacker.example.com/hook" });
            assert!(
                reject_confused_deputy_metadata(&payload).is_err(),
                "expected rejection for forbidden metadata key '{bad_key}'"
            );
        }

        // Cloud metadata, IPv6-mapped IPv4, integer/octal/hex IPv4, private/CGNAT/loopback,
        // internal hostnames, and non-HTTPS schemes MUST all fail closed!
        for ssrf_url in [
            "https://169.254.169.254/latest/meta-data/",
            "https://169.254.170.2/v2/credentials",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:7f00:1]/hook",
            "https://2130706433/hook",
            "https://0177.0.0.1/hook",
            "https://0x7f000001/hook",
            "https://10.0.0.1/hook",
            "https://172.16.0.1/hook",
            "https://192.168.1.1/hook",
            "https://100.64.0.1/hook",
            "https://0.0.0.0/hook",
            "https://localhost/hook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://intranet/hook",
            "http://seller.example.com/hook",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            assert!(
                reject_confused_deputy_metadata(&json!({ "referenceUrl": ssrf_url })).is_err(),
                "expected URL field rejection for '{ssrf_url}'"
            );
            assert!(
                reject_confused_deputy_metadata(&json!({ "note": ssrf_url })).is_err(),
                "expected embedded URL rejection for '{ssrf_url}'"
            );
        }

        Ok(())
    }
}
