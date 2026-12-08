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

use serde_json::Value;

pub use crate::a2a::{MidChainFailureTaint, validate_external_https_url};
pub use crate::attestation::WebAuthnPasskeyRecord;
use crate::error::WebMcpGateError;
use crate::types::{CanonicalHex64, CurrencySpec};
use crate::verified_kernel::tokenize_tool_identifier;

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

/// Strict maximum TTL (`24` hours = `86_400` seconds) for AP2 Intent/Cart/Payment mandates (`RT2-28`).
pub const MAX_MANDATE_TTL_SECS: u64 = 86_400;

/// Strict maximum TTL (`1` hour = `3_600` seconds) for `X402Challenge` and `X402PaymentProof` (`RT2-48`).
pub const MAX_X402_CHALLENGE_TTL_SECS: u64 = 3_600;

/// Minimum base64url character count for 128-bit `SD-JWT-VC` disclosure salts (`ceil(16 * 4 / 3) = 22`, `RT2-48`).
pub const MIN_SD_JWT_SALT_128BIT_B64URL_LEN: usize = 22;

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

mod gate;
mod hitl;
mod mandates;
mod x402;

pub use gate::*;
pub use hitl::*;
pub use mandates::*;
pub use x402::*;

#[cfg(test)]
mod tests;
