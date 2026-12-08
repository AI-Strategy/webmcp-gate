//! KYA (`KnowYourAgent`) Principal Binding, ERC-8004-Compatible Receipt-Backed Buyer & Seller
//! Reputation Ledger, Dual-Signed Epoch Transfers, Gate-Signed Security Slashing, Anti-Sybil
//! Pairwise Dampening, Time-Windowed Micro-USD `2 <= k <= 6` Flow-Conserving Wash-Trading Cycle
//! Detection, Anduin / TraceRank Dinic Max-Flow Min-Cut Sybil Trust Bounding, and Dynamic Commerce
//! Policy Gates (`RT-05`, `RT-06`, `RT-29`, `RT-30`, `RT-35`, `RT-40`, `SOTA-01`, `SOTA-12`).
//!
//! # Architectural Rationale & Decision Record (`v0.3.0` -> `v0.4.0`)
//! - **Deterministic Bounded State & $O(V + E)$ Directed 2-Core Wash Pruning (`RT-35`):**
//!   [`ReputationLedger`] enforces hard fail-closed memory ceilings ([`MAX_REGISTERED_PRINCIPALS`] =
//!   `16_384`, [`MAX_ATTESTATIONS_TOTAL`] = `65_536`, [`MAX_ATTESTATIONS_PER_SUBJECT`] = `2_048`,
//!   [`MAX_SECURITY_SLASHES`] = `16_384`, returning [`WebMcpGateError::CapacityExceeded`]) across
//!   both live mutation APIs and upfront `serde::Deserialize` snapshot ingestion (prior to running
//!   any Ed25519 signature verification loops). Wash-trading cycle detection first peels all
//!   vertices with `in_degree == 0 || out_degree == 0` into the exact directed 2-core in $O(V + E)$
//!   time, checks closing cycle edges directly via binary search, and enforces deterministic
//!   per-vertex branching (`MAX_WASH_DFS_BRANCH_FACTOR`) and per-call total DFS step ceilings
//!   (`MAX_WASH_TOTAL_DFS_STEPS`) so dense adversarial cliques cannot trigger quadratic or
//!   exponential CPU stalls.
//! - **Rule #1 — Gate-Signed Production Receipt & Registered KYA Attestor (`RT-05`, `RT-30`):**
//!   Unanchored or caller-forged social reviews are trivially Sybil-farmed by LLM swarms.
//!   [`ReputationLedger::record_receipt_backed_attestation`] fails closed with
//!   [`WebMcpGateError::UnverifiedReceiptRejected`] unless `trusted_gate_verifying_keys` contains
//!   `receipt.audit_receipt.signer_kid`, verifies `receipt.audit_receipt` against that pinned gate
//!   Ed25519 verifying key with explicit JOSE `typ` [`JwsArtifactTyp::WebMcpAuditReceipt`]
//!   (rejecting `WebMcpSimulationReceipt` and unsigned/forged JWS), recomputes the exact 14-field
//!   canonical AP2 settlement `audit_payload` JSON (`payload_sha256` + `payload_blake3`) and
//!   `transaction_id == BASE64URL_NO_PAD(hex_decode(checkout_hash_sha256))`, enforces
//!   `attestation.issued_at_unix >= receipt.audit_receipt.issued_at_unix`, requires the attestor
//!   to be a registered, non-revoked, non-quarantined KYA principal from a **distinct**
//!   [`CompanyId`] (`subject_company != attestor_company`), pins `attestor_vk` to the registered
//!   KYA public key, and verifies the attestation signature with
//!   [`JwsArtifactTyp::Erc8004ReputationAttestation`].
//! - **Complete-Mediation Capability Witnesses (`SOTA-01`):** Every mutation of
//!   `ReputationLedger::attestations` or `ReputationLedger::security_slashes` requires an
//!   unforgeable [`VerifiedReputationMutation`] witness minted solely by
//!   [`crate::verified_kernel::decide_reputation_mutation`].
//! - **Fail-Closed Quotient Identifiers Across Read, Write & Deserialization (`RT-06`):**
//!   Asymmetric `.trim()` on write paired with raw lookups on read permitted 100% quarantine slash
//!   evasion (`"seller-1 "` vs `"seller-1"`), case-split Sybil buckets, and currency graph
//!   partitioning. Every read, write, signing, verification, and `serde::Deserialize` snapshot
//!   boundary validates agent/merchant IDs via [`PrincipalId::parse`], company IDs via
//!   [`CompanyId::parse`], and currencies via [`CurrencyCode::from_registry`] without silent
//!   trimming or case folding.
//! - **1:1 Verifying-Key Uniqueness, Multi-Index Revocations & Dual-Signed Epoch Transfers (`RT-29`):**
//!   Global 1:1 `[u8; 32]` Ed25519 verifying-key uniqueness prevents key-sharing aliases from
//!   evading pairwise Sybil dampening, while [`RevokedAgentRegistry`] indexes revocations across
//!   `(PrincipalId, [u8; 32], Option<CompanyId>)`. Ownership transfers via
//!   [`OwnerEpochTransferProof`] (`JwsArtifactTyp::Erc8004EpochTransfer`, dual-signed by both
//!   `old_vk` and `new_vk`) and [`ReputationLedger::transfer_principal_owner`] reject quarantined
//!   or revoked principals, reset `kya_tier` to [`KyaVerificationTier::Unverified`], isolate prior
//!   positive score boosts, and carry forward all negative ratings, `DisputeLost`/`SlaBreach`
//!   penalties, and wash-trading flags across epochs so bad debt can never be laundered.
//! - **Anti-Reputation-Armor, Gate-Only Quarantine Slashes & Tag Deduplication (`RT-29`):**
//!   Counterparty [`ReputationAttestation`]s are strictly forbidden from carrying
//!   `SecurityViolation*` quarantine tags (preventing `$0.01` rival quarantine DoS); quarantine
//!   slashes enter exclusively through [`ReputationLedger::record_security_slash`] /
//!   [`ReputationLedger::record_signed_security_slash`] verified against
//!   `trusted_gate_verifying_keys` with [`JwsArtifactTyp::WebMcpSecuritySlash`]. Attestation tags
//!   are deduplicated into a `BTreeSet` prior to scoring, and
//!   [`crate::verified_kernel::compute_bounded_reputation_score`] clamps
//!   `(base_prior + flow_bounded_positive).min(100)` **before** subtracting penalties while
//!   enforcing unconditional `quarantined = true, score = 0` dominance (`TrustGateDecision::HardBlocked`)
//!   on any gate security slash across all `principal_owner_epoch`s.
//! - **Time-Windowed Micro-USD `2 <= k <= 6` Flow Wash Detector & `SOTA-12` Dinic Max-Flow Cap:**
//!   Settlements below [`MIN_TRUST_SETTLEMENT_MICRO_USD`] (`$10.00` = `10_000_000` micro-USD) yield
//!   zero positive score gain, zero counterparty diversity, and zero trust-flow capacity. Parallel
//!   edges `(A -> B)` are aggregated over rolling `30d` (`2_592_000s`) windows in normalized
//!   micro-USD (unifying 1:1 pegged `USD` and `USDC`), and bounded depth-limited DFS flags simple
//!   cycles `2 <= k <= 6` conserving flow within `25%` (`min_flow * 10_000 >= max_flow * 7_500`).
//!   Finally, [`ReputationLedger::compute_max_flow_trust_cap`] solves a deterministic `BTreeMap`
//!   **Dinic Max-Flow Min-Cut** over the non-wash settlement payment graph rooted at verified KYA
//!   anchors, ensuring unanchored sockpuppet clusters earn **`0`** positive reputation gain above
//!   their base prior (`arXiv:2611.05586`, Anduin / TraceRank).

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;

use crate::attestation::{
    Ed25519Identity, JwsArtifactTyp, base64url_encode, verify_detached_jws_with_typ,
};
use crate::error::WebMcpGateError;
use crate::jcs::{jcs_blake3_hex, jcs_sha256_hex};
use crate::sales::{SalesPaymentRail, SalesSettlementReceipt};
use crate::types::{
    CanonicalHex64, CanonicalOrigin, CompanyId, CurrencyCode, MAX_CANONICAL_ID_BYTES, PrincipalId,
};
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};
use crate::verified_kernel::{
    KernelErrorClass, capabilities::VerifiedReputationMutation, compute_bounded_reputation_score,
    decide_reputation_mutation,
};
use crate::yaml_safe::GovernanceYamlRules;

/// JOSE `typ` header emitted on [`ReputationAttestation`] detached Ed25519 JWS signatures.
pub const REPUTATION_ATTESTATION_JWS_TYP: &str = "erc8004-reputation+jws";

/// JOSE `typ` header emitted on dual-signed [`OwnerEpochTransferProof`] detached Ed25519 JWS signatures.
pub const EPOCH_TRANSFER_JWS_TYP: &str = "erc8004-epoch-transfer+jws";

/// JOSE `typ` header emitted on gate-signed [`SignedSecuritySlash`] detached Ed25519 JWS signatures.
pub const SECURITY_SLASH_JWS_TYP: &str = "webmcp-security-slash+jws";

/// Maximum permitted `rating_bps` (`10_000` = `100.00%`).
pub const MAX_RATING_BPS: u16 = 10_000;

/// Neutral `rating_bps` midpoint (`5_000` = `50.00%`); ratings above add score, below subtract.
pub const NEUTRAL_RATING_BPS: u16 = 5_000;

/// Minimum normalized settlement value (`$10.00` = `10_000_000` micro-USD = `1_000` minor USD cents)
/// required to earn positive score points, counterparty diversity, or Dinic trust flow (`RT-29`, `SOTA-12`).
pub const MIN_TRUST_SETTLEMENT_MICRO_USD: u128 = 10_000_000;

/// Rolling `30d` (`2_592_000s`) time window used for parallel split-edge flow aggregation in `k <= 6`
/// wash-trading cycle detection and Dinic settlement trust flow (`RT-29`, `SOTA-12`).
pub const WASH_ROLLING_WINDOW_SECS: u64 = 2_592_000;

/// Maximum simple-cycle length (`2 <= k <= 6`) inspected by the bounded depth-limited wash detector (`RT-29`).
pub const MAX_WASH_CYCLE_LEN: usize = 6;

/// Micro-USD trust flow scaling unit (`1_000_000` micro-USD = `$1.00` per `1` reputation score point
/// above `base_prior_score()`, gated by [`MIN_TRUST_SETTLEMENT_MICRO_USD`], `SOTA-12`).
pub const FLOW_PER_POINT_USD_MICRO: u128 = 1_000_000;

/// Maximum Dinic trust-flow capacity transmitted across any single `(from_company, to_company)` pair
/// (`25_000_000` micro-USD = `25` score points, `SOTA-12`).
pub const MAX_COMPANY_PAIR_FLOW_MICRO_USD: u128 = 25_000_000;

/// Maximum freshness TTL (`86_400s` = `24h`) permitted on a dual-signed [`OwnerEpochTransferProof`].
pub const MAX_EPOCH_TRANSFER_PROOF_TTL_SECS: u64 = 86_400;

/// Hard maximum number of registered KYA principal bindings in a [`ReputationLedger`] (`RT-35`).
pub const MAX_REGISTERED_PRINCIPALS: usize = 16_384;

/// Hard maximum total verified attestations and settlement edges in a [`ReputationLedger`] (`RT-35`).
pub const MAX_ATTESTATIONS_TOTAL: usize = 65_536;

/// Hard maximum verified attestations recorded against any single subject principal (`RT-35`).
pub const MAX_ATTESTATIONS_PER_SUBJECT: usize = 2_048;

/// Hard maximum gate-signed security quarantine slashes stored in a [`ReputationLedger`] (`RT-35`).
pub const MAX_SECURITY_SLASHES: usize = 16_384;

/// Hard maximum trusted gate verifying keys pinned on a [`ReputationLedger`] (`RT-35`).
pub const MAX_TRUSTED_GATE_KEYS: usize = 256;

/// Hard maximum entries per index inside [`RevokedAgentRegistry`] (`RT-35`).
pub const MAX_REVOKED_ENTRIES: usize = 16_384;

/// Hard maximum historical rotated Ed25519 verifying keys retained per principal (`RT-35`).
pub const MAX_HISTORICAL_KEYS_PER_PRINCIPAL: usize = 64;

/// Hard maximum performance tags attached to a single [`ReputationAttestation`] (`RT-35`).
pub const MAX_ATTESTATION_TAGS: usize = 16;

/// Hard maximum byte length for optional KYA metadata strings (`a2a_card_url`, `mcp_endpoint`,
/// `x402_address`, `revocation_reason`) on [`AgentPrincipalBinding`] (`RT-35`).
pub const MAX_BINDING_METADATA_BYTES: usize = 512;

/// Integer scaling denominator converting accumulated `(rating_delta * weight_pct * 2)` to score points.
/// At `rating_bps = 10_000` and `weight_pct = 100`, `(5_000 * 100 * 2) / 100_000 = 10` points.
const SCORE_UNIT_SCALE: i64 = 100_000;

/// Wash-trading 2-node reciprocal amount similarity numerator (`8_000 / 10_000 = 80%`).
#[cfg(test)]
const WASH_TRADING_SIMILARITY_MIN_BPS: u128 = 8_000;
#[cfg(test)]
const WASH_TRADING_SIMILARITY_DENOM_BPS: u128 = 10_000;

/// Flow-conserving `2 <= k <= 6` cycle tolerance (`7_500 / 10_000 = 75%`, within 25% conservation).
const WASH_FLOW_CONSERVATION_MIN_BPS: u128 = 7_500;
const WASH_FLOW_CONSERVATION_DENOM_BPS: u128 = 10_000;

/// Hard step ceiling bounding depth-limited `k <= 6` wash DFS work per window (`RT-35`).
const MAX_WASH_DFS_STEPS_PER_WINDOW: usize = 2_048;

/// Hard total DFS step ceiling across all rolling windows in a single wash-detection query (`RT-35`).
const MAX_WASH_TOTAL_DFS_STEPS: usize = 8_192;

/// Maximum reachable flow-compatible child branches explored per DFS node (`RT-35`).
const MAX_WASH_DFS_BRANCH_FACTOR: usize = 32;

/// Maximum distinct canonical wash cycles collected per agent evaluation (`RT-35`).
const MAX_REPORTED_WASH_CYCLES: usize = 32;

/// Maximum distinct incident rolling-window endpoints evaluated per agent (`RT-35`).
const MAX_WASH_WINDOW_ANCHORS: usize = 24;

/// Asymmetric integrity penalties (score points deducted in `0..=100` space).
const PENALTY_SECURITY_VIOLATION: i64 = 45;
const PENALTY_DISPUTE_LOST: i64 = 25;
const PENALTY_WASH_TRADING: i64 = 20;
const PENALTY_SLA_BREACH: i64 = 15;

/// Validates a non-empty single-line printable ASCII token (such as `attestation_id`, `slash_id`,
/// `gate_signer_kid`, `transaction_id`, `idempotency_key`, or `evidence_hash`) without silent
/// whitespace trimming (`RT-06`).
fn validate_strict_ascii_token(kind: &'static str, raw: &str) -> Result<(), WebMcpGateError> {
    if raw.is_empty() {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: "token must not be empty".to_string(),
        });
    }
    if raw.len() > MAX_CANONICAL_ID_BYTES {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: format!(
                "token length {} exceeds maximum {} bytes",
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
    if !raw.is_ascii()
        || has_invisible_bidi_or_control(raw)
        || raw
            .chars()
            .any(|c| is_any_control_char(c) || c.is_ascii_whitespace())
    {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: kind.to_string(),
            reason: "token must be single-line printable ASCII without whitespace or control chars"
                .to_string(),
        });
    }
    Ok(())
}

/// Validates and decodes a 64-character hex-encoded 32-byte Ed25519 public verifying key,
/// rejecting leading/trailing whitespace and small-order weak Ed25519 points (`RT-06`, `RT-44`).
fn decode_ed25519_verifying_key_hex(vk_hex: &str) -> Result<([u8; 32], String), WebMcpGateError> {
    if vk_hex != vk_hex.trim() {
        return Err(WebMcpGateError::CanonicalIdentifierInvalid {
            kind: "Ed25519VerifyingKeyHex".to_string(),
            reason: "verifying_key_hex must not contain leading or trailing whitespace".to_string(),
        });
    }
    if vk_hex.len() != 64 || !vk_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(WebMcpGateError::ReputationIntegrityViolation {
            reason: format!(
                "verifying_key_hex must be exactly 64 hex characters (32-byte Ed25519 public key), found length {}",
                vk_hex.len()
            ),
        });
    }
    let decoded =
        hex::decode(vk_hex).map_err(|e| WebMcpGateError::ReputationIntegrityViolation {
            reason: format!("invalid hex in verifying_key_hex: {e}"),
        })?;
    let bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        WebMcpGateError::ReputationIntegrityViolation {
            reason: "verifying_key_hex did not decode to 32 bytes".to_string(),
        }
    })?;
    let vk = VerifyingKey::from_bytes(&bytes).map_err(|e| {
        WebMcpGateError::ReputationIntegrityViolation {
            reason: format!("verifying_key_hex is not a valid Ed25519 public key: {e}"),
        }
    })?;
    if vk.is_weak() {
        return Err(WebMcpGateError::ReputationIntegrityViolation {
            reason: "verifying_key_hex is a small-order / weak Ed25519 public key".to_string(),
        });
    }
    Ok((bytes, vk_hex.to_ascii_lowercase()))
}

/// Validates a 32-byte trusted gate Ed25519 verifying key and its `kid` identifier (`RT-05`).
fn validate_trusted_gate_key(kid: &str, vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
    validate_strict_ascii_token("GateSignerKid", kid)?;
    let parsed = VerifyingKey::from_bytes(vk).map_err(|e| {
        WebMcpGateError::AttestationError(format!(
            "invalid trusted gate Ed25519 verifying key for kid '{kid}': {e}"
        ))
    })?;
    if parsed.is_weak() {
        return Err(WebMcpGateError::AttestationError(format!(
            "rejected small-order / weak trusted gate Ed25519 verifying key for kid '{kid}'"
        )));
    }
    Ok(())
}

/// Recomputes the exact 14-field canonical AP2 settlement `audit_payload` JSON sealed by
/// [`crate::sales::verify_ap2_checkout_gate`] (`src/sales.rs:1497-1512`, `RT-05`).
#[must_use]
pub fn canonical_settlement_audit_payload(receipt: &SalesSettlementReceipt) -> serde_json::Value {
    json!({
        "transactionId": receipt.transaction_id,
        "intentHashSha256": receipt.intent_hash_sha256,
        "checkoutHashSha256": receipt.checkout_hash_sha256,
        "paymentHashSha256": receipt.payment_hash_sha256,
        "hitlTicketHashSha256": receipt.hitl_ticket_hash_sha256,
        "merchantId": receipt.merchant_id,
        "merchantOrigin": receipt.merchant_origin,
        "buyerAgentId": receipt.buyer_agent_id,
        "buyerCompanyId": receipt.buyer_company_id,
        "stateVersion": receipt.state_version,
        "totalAmountMinor": receipt.total_amount_minor,
        "currency": receipt.currency,
        "paymentRail": receipt.payment_rail,
        "idempotencyKey": receipt.idempotency_key,
    })
}

/// Pairwise anti-Sybil diminishing weight in integer percent for the `occurrence` (1-indexed)
/// trade between the same `(attestor_company, subject_agent_id)` pair.
///
/// 1st trade = `100%`, 2nd = `50%`, 3rd = `25%`, 4th = `10%`, 5th+ = `0%` (hard mathematical ceiling).
#[must_use]
pub const fn pairwise_sybil_weight_pct(occurrence: u64) -> i64 {
    match occurrence {
        1 => 100,
        2 => 50,
        3 => 25,
        4 => 10,
        _ => 0,
    }
}

/// Returns `true` when two positive settlement amounts are within `20%` of each other
/// (`min / max >= 80%`) using exact `u128` integer multiplication.
#[cfg(test)]
#[must_use]
const fn amounts_within_wash_tolerance(a: u64, b: u64) -> bool {
    let min_v = if a < b { a } else { b };
    let max_v = if a > b { a } else { b };
    if max_v == 0 {
        return false;
    }
    (min_v as u128) * WASH_TRADING_SIMILARITY_DENOM_BPS
        >= (max_v as u128) * WASH_TRADING_SIMILARITY_MIN_BPS
}

/// Returns `true` when minimum and maximum cycle edge flows satisfy 25% flow conservation
/// (`min_edge_flow * 10_000 >= max_edge_flow * 7_500`) without overflow (`RT-29`).
#[must_use]
pub const fn flows_within_conservation_tolerance(min_edge_flow: u128, max_edge_flow: u128) -> bool {
    if min_edge_flow == 0 || max_edge_flow == 0 || min_edge_flow > max_edge_flow {
        return false;
    }
    min_edge_flow.saturating_mul(WASH_FLOW_CONSERVATION_DENOM_BPS)
        >= max_edge_flow.saturating_mul(WASH_FLOW_CONSERVATION_MIN_BPS)
}

/// Normalizes a minor-unit settlement amount into exact `u128` micro-USD equivalents (`10^-6 USD`)
/// without floating-point arithmetic (`RT-29`, `SOTA-12`):
/// - `USD` (`2` decimals): `* 10_000` (`1_000` cents = `$10.00` -> `10_000_000` micro-USD)
/// - `USDC` (`6` decimals): `* 1` (`10_000_000` micro-USDC = `$10.00` -> `10_000_000` micro-USD)
/// - Non-USD fiat (`EUR`, `GBP`, `JPY`, `KWD`): converted deterministically via fixed integer factors.
#[must_use]
pub const fn settlement_to_micro_usd(amount_minor: u64, currency: CurrencyCode) -> u128 {
    let amt = amount_minor as u128;
    match currency {
        CurrencyCode::USD => amt * 10_000,
        CurrencyCode::USDC => amt,
        CurrencyCode::EUR => amt * 10_800,
        CurrencyCode::GBP => amt * 12_500,
        CurrencyCode::JPY => amt * 6_700,
        CurrencyCode::KWD => amt * 3_250,
    }
}

/// Equivalence bucket grouping 1:1 USD-pegged rails (`USD` + `USDC`) into a unified micro-USD
/// flow graph so cross-currency `USD <-> USDC` wash rings cannot evade detection (`RT-29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum WashCurrencyBucket {
    UsdPegged,
    NonUsdFiat(CurrencyCode),
}

impl WashCurrencyBucket {
    #[must_use]
    const fn from_currency(code: CurrencyCode) -> Self {
        match code {
            CurrencyCode::USD | CurrencyCode::USDC => Self::UsdPegged,
            CurrencyCode::EUR | CurrencyCode::GBP | CurrencyCode::JPY | CurrencyCode::KWD => {
                Self::NonUsdFiat(code)
            }
        }
    }
}

/// Canonicalizes a `2 <= k <= 6` directed cycle by rotating so the lexicographically smallest
/// agent identifier is first, appending the start node at the end to close the loop.
fn canonicalize_cycle(nodes: &[&str]) -> Vec<String> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let mut min_idx = 0usize;
    for (idx, node) in nodes.iter().enumerate().skip(1) {
        if let Some(current_min) = nodes.get(min_idx)
            && *node < *current_min
        {
            min_idx = idx;
        }
    }
    let mut out = Vec::with_capacity(nodes.len() + 1);
    for offset in 0..nodes.len() {
        if let Some(node) = nodes.get((min_idx + offset) % nodes.len()) {
            out.push((*node).to_string());
        }
    }
    if let Some(first) = out.first().cloned() {
        out.push(first);
    }
    out
}

// ============================================================================
// 1. KYA (`KnowYourAgent`) Principal Binding & ERC-8004 Identity Model
// ============================================================================

/// Know-Your-Agent (`KYA`) cryptographic identity verification tier establishing a deterministic
/// initial prior score before receipt-backed settlement history accumulates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KyaVerificationTier {
    /// Ephemeral or unverified agent identity without domain or enterprise binding (`prior = 35`).
    #[serde(alias = "Unverified")]
    Unverified,
    /// Agent bound to a DNS/HTTPS-verified `did:web` domain (`prior = 50`).
    #[serde(alias = "DomainVerifiedDidWeb", alias = "domainVerifiedDidWeb")]
    DomainVerifiedDidWeb,
    /// Agent bound to a verified enterprise legal entity (`KYB`) (`prior = 60`).
    #[serde(alias = "VerifiedEnterpriseKyb", alias = "verifiedEnterpriseKyb")]
    VerifiedEnterpriseKyb,
    /// Agent backed by an institutional tokenized payment network credential such as Visa TAP or
    /// Mastercard Agent Pay (`prior = 65`).
    #[serde(alias = "NetworkTokenizedTap", alias = "networkTokenizedTap")]
    NetworkTokenizedTap,
}

impl KyaVerificationTier {
    /// Returns the deterministic integer prior score (`0..=100`) assigned to this KYA tier.
    #[must_use]
    pub const fn base_prior_score(self) -> u8 {
        match self {
            Self::Unverified => 35,
            Self::DomainVerifiedDidWeb => 50,
            Self::VerifiedEnterpriseKyb => 60,
            Self::NetworkTokenizedTap => 65,
        }
    }

    /// Returns `true` for any tier above [`KyaVerificationTier::Unverified`].
    #[must_use]
    pub const fn is_verified(self) -> bool {
        !matches!(self, Self::Unverified)
    }

    /// Returns the Dinic super-source (`S -> anchor_company`) trust-flow capacity in micro-USD
    /// assigned to a verified, non-revoked, non-quarantined, non-wash KYA anchor (`SOTA-12`).
    #[must_use]
    pub const fn anchor_flow_capacity_micro_usd(self) -> u128 {
        match self {
            Self::Unverified => 0,
            Self::DomainVerifiedDidWeb => 20 * FLOW_PER_POINT_USD_MICRO,
            Self::VerifiedEnterpriseKyb => 45 * FLOW_PER_POINT_USD_MICRO,
            Self::NetworkTokenizedTap => 65 * FLOW_PER_POINT_USD_MICRO,
        }
    }
}

/// Canonical alias for [`KyaVerificationTier`] (`RT-29`).
pub type KyaAssuranceTier = KyaVerificationTier;

/// ERC-8004-compatible KYA binding linking a canonical [`PrincipalId`] (`agent_id`) to its Ed25519
/// public verifying key, legal [`CompanyId`] (`principal_company_id`), anti-transfer
/// `principal_owner_epoch`, discovery URLs, and kill-switch revocation status (`RT-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPrincipalBinding {
    pub agent_id: String,
    pub verifying_key_hex: String,
    pub principal_company_id: String,
    pub principal_owner_epoch: u64,
    pub kya_tier: KyaVerificationTier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a2a_card_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x402_address: Option<String>,
    pub created_at_unix: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
}

impl AgentPrincipalBinding {
    /// Validates strict canonical [`PrincipalId`] / [`CompanyId`] identifiers and decodes
    /// `verifying_key_hex` as a valid non-weak 32-byte Ed25519 public key (`RT-06`).
    pub fn validate(&self) -> Result<[u8; 32], WebMcpGateError> {
        let _ = PrincipalId::parse(&self.agent_id)?;
        let _ = CompanyId::parse(&self.principal_company_id)?;
        for (field, maybe_val) in [
            ("a2a_card_url", self.a2a_card_url.as_deref()),
            ("mcp_endpoint", self.mcp_endpoint.as_deref()),
            ("x402_address", self.x402_address.as_deref()),
            ("revocation_reason", self.revocation_reason.as_deref()),
        ] {
            if let Some(val) = maybe_val {
                if val.len() > MAX_BINDING_METADATA_BYTES {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: format!("AgentPrincipalBinding::{field}"),
                        limit: MAX_BINDING_METADATA_BYTES,
                    });
                }
                if has_invisible_bidi_or_control(val) || val.chars().any(is_any_control_char) {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "AgentPrincipalBinding {field} must not contain invisible or control characters"
                        ),
                    });
                }
            }
        }
        if let Some(reason) = self.revocation_reason.as_deref()
            && reason.trim().is_empty()
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "AgentPrincipalBinding revocation_reason must be non-empty without invisible/control chars".to_string(),
            });
        }
        let (bytes, _) = decode_ed25519_verifying_key_hex(&self.verifying_key_hex)?;
        Ok(bytes)
    }

    /// Parses and returns the canonical [`PrincipalId`] for this binding.
    pub fn principal_id(&self) -> Result<PrincipalId, WebMcpGateError> {
        PrincipalId::parse(&self.agent_id)
    }

    /// Parses and returns the canonical [`CompanyId`] for this binding.
    pub fn company_id(&self) -> Result<CompanyId, WebMcpGateError> {
        CompanyId::parse(&self.principal_company_id)
    }

    /// Returns the decoded 32-byte Ed25519 verifying key bytes for this agent binding.
    pub fn verifying_key_bytes(&self) -> Result<[u8; 32], WebMcpGateError> {
        let (bytes, _) = decode_ed25519_verifying_key_hex(&self.verifying_key_hex)?;
        Ok(bytes)
    }

    /// Computes the deterministic 64-character hex RFC 8785 JCS BLAKE3 digest of this binding.
    pub fn binding_jcs_blake3(&self) -> Result<String, WebMcpGateError> {
        self.validate()?;
        jcs_blake3_hex(self)
    }
}

impl<'de> Deserialize<'de> for AgentPrincipalBinding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawAgentPrincipalBinding {
            #[serde(alias = "agent_id")]
            agent_id: String,
            #[serde(alias = "verifying_key_hex")]
            verifying_key_hex: String,
            #[serde(alias = "principal_company_id")]
            principal_company_id: String,
            #[serde(alias = "principal_owner_epoch")]
            principal_owner_epoch: u64,
            #[serde(alias = "kya_tier")]
            kya_tier: KyaVerificationTier,
            #[serde(default, alias = "a2a_card_url")]
            a2a_card_url: Option<String>,
            #[serde(default, alias = "mcp_endpoint")]
            mcp_endpoint: Option<String>,
            #[serde(default, alias = "x402_address")]
            x402_address: Option<String>,
            #[serde(alias = "created_at_unix")]
            created_at_unix: u64,
            #[serde(default)]
            revoked: bool,
            #[serde(default, alias = "revocation_reason")]
            revocation_reason: Option<String>,
        }

        let raw = RawAgentPrincipalBinding::deserialize(deserializer)?;
        let (_, normalized_vk_hex) = decode_ed25519_verifying_key_hex(&raw.verifying_key_hex)
            .map_err(serde::de::Error::custom)?;
        let binding = Self {
            agent_id: raw.agent_id,
            verifying_key_hex: normalized_vk_hex,
            principal_company_id: raw.principal_company_id,
            principal_owner_epoch: raw.principal_owner_epoch,
            kya_tier: raw.kya_tier,
            a2a_card_url: raw.a2a_card_url,
            mcp_endpoint: raw.mcp_endpoint,
            x402_address: raw.x402_address,
            created_at_unix: raw.created_at_unix,
            revoked: raw.revoked,
            revocation_reason: raw.revocation_reason,
        };
        binding.validate().map_err(serde::de::Error::custom)?;
        Ok(binding)
    }
}

/// Immediate cryptographic kill-switch registry indexing revocations across
/// `(PrincipalId, [u8; 32] /* verifying_key */, Option<CompanyId>)` with mandatory audit reasons
/// so a revoked key, revoked principal, or sanctioned company cannot re-register under a fresh
/// alias (`RT-06`, `RT-29`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokedAgentRegistry {
    revoked_agents: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    revoked_verifying_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    revoked_companies: BTreeMap<String, String>,
}

fn validate_revocation_reason(context: &str, raw_reason: &str) -> Result<String, WebMcpGateError> {
    if raw_reason.len() > MAX_BINDING_METADATA_BYTES {
        return Err(WebMcpGateError::CapacityExceeded {
            container: format!("{context}::reason"),
            limit: MAX_BINDING_METADATA_BYTES,
        });
    }
    let trimmed = raw_reason.trim();
    if trimmed.is_empty()
        || has_invisible_bidi_or_control(raw_reason)
        || raw_reason.chars().any(is_any_control_char)
    {
        return Err(WebMcpGateError::ReputationIntegrityViolation {
            reason: format!(
                "{context} requires non-empty audit reason without invisible/control characters"
            ),
        });
    }
    Ok(trimmed.to_string())
}

impl RevokedAgentRegistry {
    /// Creates an empty [`RevokedAgentRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Permanently revokes canonical `agent_id` (`PrincipalId::parse`) with a mandatory
    /// human-readable audit `reason` (`RT-06`).
    pub fn revoke_agent(
        &mut self,
        agent_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let id_raw = agent_id.into();
        let canonical_id = PrincipalId::parse(&id_raw)?;
        let why = reason.into();
        let trimmed_reason = validate_revocation_reason("revoke_agent", &why)?;
        if !self.revoked_agents.contains_key(canonical_id.as_str())
            && self.revoked_agents.len() >= MAX_REVOKED_ENTRIES
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "RevokedAgentRegistry::revoked_agents".to_string(),
                limit: MAX_REVOKED_ENTRIES,
            });
        }
        self.revoked_agents
            .insert(canonical_id.into_inner(), trimmed_reason);
        Ok(())
    }

    /// Permanently revokes a raw 32-byte Ed25519 verifying key so it can never re-register or
    /// receive an epoch transfer under a fresh principal alias (`RT-29`).
    pub fn revoke_verifying_key(
        &mut self,
        verifying_key: &[u8; 32],
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let vk = VerifyingKey::from_bytes(verifying_key).map_err(|e| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("cannot revoke invalid Ed25519 public key: {e}"),
            }
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "cannot revoke small-order / weak Ed25519 public key".to_string(),
            });
        }
        let why = reason.into();
        let trimmed_reason = validate_revocation_reason("revoke_verifying_key", &why)?;
        let hex_key = hex::encode(verifying_key);
        if !self.revoked_verifying_keys.contains_key(&hex_key)
            && self.revoked_verifying_keys.len() >= MAX_REVOKED_ENTRIES
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "RevokedAgentRegistry::revoked_verifying_keys".to_string(),
                limit: MAX_REVOKED_ENTRIES,
            });
        }
        self.revoked_verifying_keys.insert(hex_key, trimmed_reason);
        Ok(())
    }

    /// Permanently revokes a 64-character hex Ed25519 verifying key so a revoked key cannot be
    /// re-registered under a fresh principal alias (`RT-29`).
    pub fn revoke_verifying_key_hex(
        &mut self,
        verifying_key_hex: &str,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let (bytes, _) = decode_ed25519_verifying_key_hex(verifying_key_hex)?;
        self.revoke_verifying_key(&bytes, reason)
    }

    /// Permanently revokes an entire [`CompanyId`] organization so no principal under that company
    /// can register, transfer in, attest, or transact (`RT-29`).
    pub fn revoke_company(
        &mut self,
        company_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let raw_co = company_id.into();
        let canonical_co = CompanyId::parse(&raw_co)?;
        let why = reason.into();
        let trimmed_reason = validate_revocation_reason("revoke_company", &why)?;
        if !self.revoked_companies.contains_key(canonical_co.as_str())
            && self.revoked_companies.len() >= MAX_REVOKED_ENTRIES
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "RevokedAgentRegistry::revoked_companies".to_string(),
                limit: MAX_REVOKED_ENTRIES,
            });
        }
        self.revoked_companies
            .insert(canonical_co.into_inner(), trimmed_reason);
        Ok(())
    }

    /// Atomically indexes a revocation across `(PrincipalId, [u8; 32] /* verifying_key */, Option<CompanyId>)`
    /// (`RT-29`).
    pub fn revoke_tuple(
        &mut self,
        principal: &PrincipalId,
        verifying_key: &[u8; 32],
        company: Option<&CompanyId>,
        reason: impl Into<String>,
    ) -> Result<(), WebMcpGateError> {
        let why = reason.into();
        let trimmed = validate_revocation_reason("revoke_tuple", &why)?;
        self.revoke_verifying_key(verifying_key, trimmed.clone())?;
        self.revoked_agents
            .insert(principal.as_str().to_string(), trimmed.clone());
        if let Some(co) = company {
            self.revoked_companies
                .insert(co.as_str().to_string(), trimmed);
        }
        Ok(())
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns `Ok(true)` if revoked (`RT-06`).
    pub fn is_revoked(&self, agent_id: &str) -> Result<bool, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.is_principal_revoked(&pid))
    }

    /// Infallible revocation lookup for an already-validated [`PrincipalId`].
    #[must_use]
    pub fn is_principal_revoked(&self, agent_id: &PrincipalId) -> bool {
        self.revoked_agents.contains_key(agent_id.as_str())
    }

    /// Returns `true` if `verifying_key` (`[u8; 32]`) is revoked (`RT-29`).
    #[must_use]
    pub fn is_verifying_key_revoked(&self, verifying_key: &[u8; 32]) -> bool {
        self.verifying_key_bytes_revocation_reason(verifying_key)
            .is_some()
    }

    /// Returns `true` if `company_id` is revoked (`RT-29`).
    #[must_use]
    pub fn is_company_revoked(&self, company_id: &CompanyId) -> bool {
        self.revoked_companies.contains_key(company_id.as_str())
    }

    /// Returns the revocation reason if `verifying_key_hex` (lowercase 64-hex) is revoked.
    #[must_use]
    pub fn verifying_key_revocation_reason(&self, normalized_vk_hex: &str) -> Option<&str> {
        self.revoked_verifying_keys
            .get(normalized_vk_hex)
            .map(String::as_str)
    }

    /// Returns the revocation reason if `verifying_key` (`[u8; 32]`) is revoked (`RT-29`).
    #[must_use]
    pub fn verifying_key_bytes_revocation_reason(&self, verifying_key: &[u8; 32]) -> Option<&str> {
        let hex_key = hex::encode(verifying_key);
        self.revoked_verifying_keys
            .get(&hex_key)
            .map(String::as_str)
    }

    /// Returns the revocation reason if `company_id` is revoked (`RT-29`).
    #[must_use]
    pub fn company_revocation_reason(&self, company_id: &CompanyId) -> Option<&str> {
        self.revoked_companies
            .get(company_id.as_str())
            .map(String::as_str)
    }

    /// Checks all three revocation indices `(PrincipalId, Option<&[u8; 32]>, Option<&CompanyId>)`
    /// and returns the first matching audit reason (`RT-29`).
    #[must_use]
    pub fn tuple_revocation_reason(
        &self,
        principal: &PrincipalId,
        verifying_key: Option<&[u8; 32]>,
        company: Option<&CompanyId>,
    ) -> Option<String> {
        if let Some(r) = self.principal_revocation_reason(principal) {
            return Some(r.to_string());
        }
        if let Some(vk) = verifying_key
            && let Some(r) = self.verifying_key_bytes_revocation_reason(vk)
        {
            return Some(r.to_string());
        }
        if let Some(co) = company
            && let Some(r) = self.company_revocation_reason(co)
        {
            return Some(r.to_string());
        }
        None
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns the recorded
    /// revocation reason, if revoked (`RT-06`).
    pub fn revocation_reason(&self, agent_id: &str) -> Result<Option<&str>, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.principal_revocation_reason(&pid))
    }

    #[must_use]
    pub fn principal_revocation_reason(&self, agent_id: &PrincipalId) -> Option<&str> {
        self.revoked_agents
            .get(agent_id.as_str())
            .map(String::as_str)
    }

    /// Fail-closed assertion validating `agent_id` via [`PrincipalId::parse`] and returning
    /// [`WebMcpGateError::AgentKeyRevoked`] if `agent_id` is revoked (`RT-06`).
    pub fn ensure_not_revoked(&self, agent_id: &str) -> Result<(), WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        if let Some(reason) = self.principal_revocation_reason(&pid) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: pid.into_inner(),
                reason: reason.to_string(),
            });
        }
        Ok(())
    }

    /// Number of revoked agent identifiers recorded in this registry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.revoked_agents.len()
    }

    /// Returns `true` when no agents, verifying keys, or companies have been revoked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.revoked_agents.is_empty()
            && self.revoked_verifying_keys.is_empty()
            && self.revoked_companies.is_empty()
    }
}

impl<'de> Deserialize<'de> for RevokedAgentRegistry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawRevokedAgentRegistry {
            revoked_agents: BTreeMap<String, String>,
            #[serde(default, alias = "revoked_verifying_keys")]
            revoked_verifying_keys: BTreeMap<String, String>,
            #[serde(default, alias = "revoked_companies")]
            revoked_companies: BTreeMap<String, String>,
        }

        let raw = RawRevokedAgentRegistry::deserialize(deserializer)?;
        let mut reg = Self::new();
        for (agent_id, reason) in raw.revoked_agents {
            reg.revoke_agent(agent_id, reason)
                .map_err(serde::de::Error::custom)?;
        }
        for (vk_hex, reason) in raw.revoked_verifying_keys {
            reg.revoke_verifying_key_hex(&vk_hex, reason)
                .map_err(serde::de::Error::custom)?;
        }
        for (co_id, reason) in raw.revoked_companies {
            reg.revoke_company(co_id, reason)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(reg)
    }
}

// ============================================================================
// 2. ERC-8004-Compatible Receipt-Backed `ReputationAttestation` & Gate Slashes
// ============================================================================

/// Commercial role played by the subject agent in the attested settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationRole {
    #[serde(alias = "Buyer")]
    Buyer,
    #[serde(alias = "Seller")]
    Seller,
}

/// Structured commercial performance or gate-only security-violation tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationTag {
    #[serde(alias = "FulfillmentOnTime", alias = "fulfillmentOnTime")]
    FulfillmentOnTime,
    #[serde(alias = "PriceIntegrity", alias = "priceIntegrity")]
    PriceIntegrity,
    #[serde(alias = "PaymentSettledOnTime", alias = "paymentSettledOnTime")]
    PaymentSettledOnTime,
    #[serde(alias = "SlaBreach", alias = "slaBreach")]
    SlaBreach,
    #[serde(alias = "DisputeLost", alias = "disputeLost")]
    DisputeLost,
    #[serde(alias = "SecurityViolationRugPull", alias = "securityViolationRugPull")]
    SecurityViolationRugPull,
    #[serde(
        alias = "SecurityViolationInjection",
        alias = "securityViolationInjection"
    )]
    SecurityViolationInjection,
}

impl ReputationTag {
    /// Returns `true` for severe gate-only security-violation tags that trigger immediate quarantine.
    #[must_use]
    pub const fn is_security_quarantine_tag(self) -> bool {
        matches!(
            self,
            Self::SecurityViolationRugPull | Self::SecurityViolationInjection
        )
    }

    /// Returns `true` for any negative / slashable tag (`SlaBreach`, `DisputeLost`, or security violations).
    #[must_use]
    pub const fn is_negative(self) -> bool {
        matches!(
            self,
            Self::SlaBreach
                | Self::DisputeLost
                | Self::SecurityViolationRugPull
                | Self::SecurityViolationInjection
        )
    }

    /// Returns the deterministic asymmetric penalty (in `0..=100` score points) for this tag.
    #[must_use]
    pub const fn penalty_points(self) -> i64 {
        match self {
            Self::SecurityViolationRugPull | Self::SecurityViolationInjection => {
                PENALTY_SECURITY_VIOLATION
            }
            Self::DisputeLost => PENALTY_DISPUTE_LOST,
            Self::SlaBreach => PENALTY_SLA_BREACH,
            Self::FulfillmentOnTime | Self::PriceIntegrity | Self::PaymentSettledOnTime => 0,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedReputationAttestationClaims<'a> {
    attestation_id: &'a str,
    subject_agent_id: &'a str,
    subject_role: ReputationRole,
    subject_owner_epoch: u64,
    attestor_agent_id: &'a str,
    transaction_id: &'a str,
    receipt_checkout_hash_sha256: &'a str,
    settlement_amount_minor: u64,
    currency: &'a str,
    rating_bps: u16,
    tags: &'a [ReputationTag],
    issued_at_unix: u64,
    attestor_kid: &'a str,
}

/// ERC-8004-compatible bilateral reputation attestation cryptographically bound to a gate-signed
/// [`SalesSettlementReceipt`] and signed via RFC 7515 Appendix F detached Ed25519 JWS with explicit
/// JOSE `typ` [`JwsArtifactTyp::Erc8004ReputationAttestation`] (`RT-05`, `RT-06`, `RT-30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReputationAttestation {
    pub attestation_id: String,
    pub subject_agent_id: String,
    pub subject_role: ReputationRole,
    pub subject_owner_epoch: u64,
    pub attestor_agent_id: String,
    pub transaction_id: String,
    pub receipt_checkout_hash_sha256: String,
    pub settlement_amount_minor: u64,
    pub currency: String,
    pub rating_bps: u16,
    #[serde(default)]
    pub tags: Vec<ReputationTag>,
    pub issued_at_unix: u64,
    #[serde(default)]
    pub attestor_kid: String,
    #[serde(default)]
    pub attestor_detached_jws: String,
}

impl ReputationAttestation {
    fn unsigned_claims(&self) -> UnsignedReputationAttestationClaims<'_> {
        UnsignedReputationAttestationClaims {
            attestation_id: &self.attestation_id,
            subject_agent_id: &self.subject_agent_id,
            subject_role: self.subject_role,
            subject_owner_epoch: self.subject_owner_epoch,
            attestor_agent_id: &self.attestor_agent_id,
            transaction_id: &self.transaction_id,
            receipt_checkout_hash_sha256: &self.receipt_checkout_hash_sha256,
            settlement_amount_minor: self.settlement_amount_minor,
            currency: &self.currency,
            rating_bps: self.rating_bps,
            tags: &self.tags,
            issued_at_unix: self.issued_at_unix,
            attestor_kid: &self.attestor_kid,
        }
    }

    fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        if self.tags.len() > MAX_ATTESTATION_TAGS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationAttestation::tags".to_string(),
                limit: MAX_ATTESTATION_TAGS,
            });
        }
        if self.rating_bps > MAX_RATING_BPS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "rating_bps ({}) exceeds maximum {MAX_RATING_BPS}",
                    self.rating_bps
                ),
            });
        }
        validate_strict_ascii_token("AttestationId", &self.attestation_id)?;
        let _ = PrincipalId::parse(&self.subject_agent_id)?;
        let _ = PrincipalId::parse(&self.attestor_agent_id)?;
        validate_strict_ascii_token("TransactionId", &self.transaction_id)?;
        let _ = CanonicalHex64::parse(&self.receipt_checkout_hash_sha256)?;
        let _ = CurrencyCode::from_str(&self.currency)?;
        Ok(())
    }

    /// Computes the deterministic 64-character lowercase hex SHA-256 digest over the RFC 8785 JCS
    /// unsigned attestation claims.
    pub fn compute_attestation_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        jcs_sha256_hex(&self.unsigned_claims())
    }

    /// Validates canonical fields, sets `attestor_kid`, signs the RFC 8785 JCS unsigned claims as
    /// a detached Ed25519 JWS with [`JwsArtifactTyp::Erc8004ReputationAttestation`], and returns
    /// the 64-hex SHA-256 attestation digest.
    pub fn sign_with(&mut self, identity: &Ed25519Identity) -> Result<String, WebMcpGateError> {
        self.validate_canonical_fields()?;
        self.attestor_kid = identity.kid().to_string();
        self.attestor_detached_jws = identity.sign_detached_jws_typed(
            &self.unsigned_claims(),
            JwsArtifactTyp::Erc8004ReputationAttestation,
        )?;
        self.compute_attestation_hash_sha256()
    }

    /// Verifies canonical identifier/currency bounds, `rating_bps <= 10_000`, non-empty
    /// `attestor_kid`, Ed25519 detached JWS signature against `attestor_vk` with explicit JOSE
    /// `typ` [`JwsArtifactTyp::Erc8004ReputationAttestation`], and exact `kid` alignment (`RT-30`).
    pub fn verify_signature(&self, attestor_vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
        self.validate_canonical_fields()?;
        if self.attestor_kid.trim().is_empty() || self.attestor_kid != self.attestor_kid.trim() {
            return Err(WebMcpGateError::AttestationError(
                "ReputationAttestation attestor_kid must be non-empty without surrounding whitespace"
                    .to_string(),
            ));
        }
        let header = verify_detached_jws_with_typ(
            &self.attestor_detached_jws,
            &self.unsigned_claims(),
            attestor_vk,
            JwsArtifactTyp::Erc8004ReputationAttestation,
        )?;
        if header.kid != self.attestor_kid {
            return Err(WebMcpGateError::AttestationError(format!(
                "ReputationAttestation JWS header kid '{}' != attestor_kid '{}'",
                header.kid, self.attestor_kid
            )));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ReputationAttestation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawReputationAttestation {
            #[serde(alias = "attestation_id")]
            attestation_id: String,
            #[serde(alias = "subject_agent_id")]
            subject_agent_id: String,
            #[serde(alias = "subject_role")]
            subject_role: ReputationRole,
            #[serde(alias = "subject_owner_epoch")]
            subject_owner_epoch: u64,
            #[serde(alias = "attestor_agent_id")]
            attestor_agent_id: String,
            #[serde(alias = "transaction_id")]
            transaction_id: String,
            #[serde(alias = "receipt_checkout_hash_sha256")]
            receipt_checkout_hash_sha256: String,
            #[serde(alias = "settlement_amount_minor")]
            settlement_amount_minor: u64,
            currency: String,
            #[serde(alias = "rating_bps")]
            rating_bps: u16,
            #[serde(default)]
            tags: Vec<ReputationTag>,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(default, alias = "attestor_kid")]
            attestor_kid: String,
            #[serde(default, alias = "attestor_detached_jws")]
            attestor_detached_jws: String,
        }

        let raw = RawReputationAttestation::deserialize(deserializer)?;
        let att = Self {
            attestation_id: raw.attestation_id,
            subject_agent_id: raw.subject_agent_id,
            subject_role: raw.subject_role,
            subject_owner_epoch: raw.subject_owner_epoch,
            attestor_agent_id: raw.attestor_agent_id,
            transaction_id: raw.transaction_id,
            receipt_checkout_hash_sha256: raw.receipt_checkout_hash_sha256,
            settlement_amount_minor: raw.settlement_amount_minor,
            currency: raw.currency,
            rating_bps: raw.rating_bps,
            tags: raw.tags,
            issued_at_unix: raw.issued_at_unix,
            attestor_kid: raw.attestor_kid,
            attestor_detached_jws: raw.attestor_detached_jws,
        };
        att.validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        if att.tags.iter().any(|t| t.is_security_quarantine_tag()) {
            return Err(serde::de::Error::custom(
                "counterparty ReputationAttestation must not contain security quarantine tags",
            ));
        }
        Ok(att)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedEpochTransferClaims<'a> {
    agent_id: &'a str,
    old_epoch: u64,
    new_epoch: u64,
    new_company_id: &'a str,
    old_kid: &'a str,
    new_kid: &'a str,
    new_verifying_key_hex: &'a str,
    issued_at_unix: u64,
}

/// Dual-signed ERC-8004 principal ownership & Ed25519 key rotation proof verified with
/// [`JwsArtifactTyp::Erc8004EpochTransfer`] against **BOTH** the currently pinned `old_vk` and the
/// incoming `new_vk` (`RT-29`, `RT-30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerEpochTransferProof {
    pub agent_id: String,
    pub old_epoch: u64,
    pub new_epoch: u64,
    pub new_company_id: String,
    pub old_kid: String,
    pub new_kid: String,
    pub new_verifying_key_hex: String,
    pub issued_at_unix: u64,
    pub old_owner_detached_jws: String,
    pub new_owner_detached_jws: String,
}

impl OwnerEpochTransferProof {
    fn unsigned_claims<'a>(
        &'a self,
        normalized_new_vk_hex: &'a str,
    ) -> UnsignedEpochTransferClaims<'a> {
        UnsignedEpochTransferClaims {
            agent_id: &self.agent_id,
            old_epoch: self.old_epoch,
            new_epoch: self.new_epoch,
            new_company_id: &self.new_company_id,
            old_kid: &self.old_kid,
            new_kid: &self.new_kid,
            new_verifying_key_hex: normalized_new_vk_hex,
            issued_at_unix: self.issued_at_unix,
        }
    }

    fn validate_canonical_fields(&self) -> Result<([u8; 32], String), WebMcpGateError> {
        let _ = PrincipalId::parse(&self.agent_id)?;
        let _ = CompanyId::parse(&self.new_company_id)?;
        validate_strict_ascii_token("OldSignerKid", &self.old_kid)?;
        validate_strict_ascii_token("NewSignerKid", &self.new_kid)?;
        let expected_new_epoch = self.old_epoch.checked_add(1).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "old_epoch ({}) overflow in OwnerEpochTransferProof",
                    self.old_epoch
                ),
            }
        })?;
        if self.new_epoch != expected_new_epoch {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "OwnerEpochTransferProof new_epoch ({}) != old_epoch + 1 ({expected_new_epoch})",
                    self.new_epoch
                ),
            });
        }
        if self.issued_at_unix == 0 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "OwnerEpochTransferProof issued_at_unix must be non-zero".to_string(),
            });
        }
        decode_ed25519_verifying_key_hex(&self.new_verifying_key_hex)
    }

    /// Constructs and dual-signs an [`OwnerEpochTransferProof`] with both `old_signer` and
    /// `new_signer` using [`JwsArtifactTyp::Erc8004EpochTransfer`] (`RT-29`).
    pub fn seal_dual_signed(
        agent_id: impl Into<String>,
        old_epoch: u64,
        new_company_id: impl Into<String>,
        issued_at_unix: u64,
        old_signer: &Ed25519Identity,
        new_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        if old_signer.verifying_key_bytes() == new_signer.verifying_key_bytes() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "OwnerEpochTransferProof requires a distinct new Ed25519 verifying key (no-op same-key epoch bump rejected)".to_string(),
            });
        }
        let new_epoch = old_epoch.checked_add(1).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("old_epoch ({old_epoch}) overflow in OwnerEpochTransferProof"),
            }
        })?;
        let new_vk_hex = new_signer.verifying_key_hex();
        let mut proof = Self {
            agent_id: agent_id.into(),
            old_epoch,
            new_epoch,
            new_company_id: new_company_id.into(),
            old_kid: old_signer.kid().to_string(),
            new_kid: new_signer.kid().to_string(),
            new_verifying_key_hex: new_vk_hex,
            issued_at_unix,
            old_owner_detached_jws: String::new(),
            new_owner_detached_jws: String::new(),
        };
        let (_, normalized_hex) = proof.validate_canonical_fields()?;
        proof.new_verifying_key_hex = normalized_hex.clone();
        let claims = proof.unsigned_claims(&normalized_hex);
        let old_jws =
            old_signer.sign_detached_jws_typed(&claims, JwsArtifactTyp::Erc8004EpochTransfer)?;
        let new_jws =
            new_signer.sign_detached_jws_typed(&claims, JwsArtifactTyp::Erc8004EpochTransfer)?;
        proof.old_owner_detached_jws = old_jws;
        proof.new_owner_detached_jws = new_jws;
        Ok(proof)
    }

    /// Computes the deterministic 64-character hex SHA-256 digest of the unsigned transfer claims.
    pub fn compute_proof_hash_sha256(&self) -> Result<String, WebMcpGateError> {
        let (_, normalized_hex) = self.validate_canonical_fields()?;
        jcs_sha256_hex(&self.unsigned_claims(&normalized_hex))
    }

    /// Verifies canonical fields, `new_epoch == old_epoch + 1`, non-future/non-expired
    /// `issued_at_unix <= now_unix`, distinct `new_vk != pinned_old_vk`, and BOTH detached Ed25519
    /// JWS signatures (`old_vk` + `new_vk`) with [`JwsArtifactTyp::Erc8004EpochTransfer`] (`RT-29`).
    pub fn verify_signatures(
        &self,
        pinned_old_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<([u8; 32], String), WebMcpGateError> {
        let (new_vk_bytes, normalized_hex) = self.validate_canonical_fields()?;
        if &new_vk_bytes == pinned_old_vk {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "OwnerEpochTransferProof new_verifying_key_hex must differ from current pinned key".to_string(),
            });
        }
        if self.issued_at_unix > now_unix {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "OwnerEpochTransferProof is future-dated (issued_at_unix {} > now_unix {})",
                    self.issued_at_unix, now_unix
                ),
            });
        }
        if now_unix.saturating_sub(self.issued_at_unix) > MAX_EPOCH_TRANSFER_PROOF_TTL_SECS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "OwnerEpochTransferProof expired (issued_at_unix {}, now_unix {}, max TTL {}s)",
                    self.issued_at_unix, now_unix, MAX_EPOCH_TRANSFER_PROOF_TTL_SECS
                ),
            });
        }

        let claims = self.unsigned_claims(&normalized_hex);
        let old_hdr = verify_detached_jws_with_typ(
            &self.old_owner_detached_jws,
            &claims,
            pinned_old_vk,
            JwsArtifactTyp::Erc8004EpochTransfer,
        )?;
        if old_hdr.kid != self.old_kid {
            return Err(WebMcpGateError::AttestationError(format!(
                "OwnerEpochTransferProof old JWS header kid '{}' != old_kid '{}'",
                old_hdr.kid, self.old_kid
            )));
        }

        let new_hdr = verify_detached_jws_with_typ(
            &self.new_owner_detached_jws,
            &claims,
            &new_vk_bytes,
            JwsArtifactTyp::Erc8004EpochTransfer,
        )?;
        if new_hdr.kid != self.new_kid {
            return Err(WebMcpGateError::AttestationError(format!(
                "OwnerEpochTransferProof new JWS header kid '{}' != new_kid '{}'",
                new_hdr.kid, self.new_kid
            )));
        }

        Ok((new_vk_bytes, normalized_hex))
    }
}

impl<'de> Deserialize<'de> for OwnerEpochTransferProof {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawOwnerEpochTransferProof {
            #[serde(alias = "agent_id")]
            agent_id: String,
            #[serde(alias = "old_epoch")]
            old_epoch: u64,
            #[serde(alias = "new_epoch")]
            new_epoch: u64,
            #[serde(alias = "new_company_id")]
            new_company_id: String,
            #[serde(alias = "old_kid")]
            old_kid: String,
            #[serde(alias = "new_kid")]
            new_kid: String,
            #[serde(alias = "new_verifying_key_hex")]
            new_verifying_key_hex: String,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(alias = "old_owner_detached_jws")]
            old_owner_detached_jws: String,
            #[serde(alias = "new_owner_detached_jws")]
            new_owner_detached_jws: String,
        }

        let raw = RawOwnerEpochTransferProof::deserialize(deserializer)?;
        let mut proof = Self {
            agent_id: raw.agent_id,
            old_epoch: raw.old_epoch,
            new_epoch: raw.new_epoch,
            new_company_id: raw.new_company_id,
            old_kid: raw.old_kid,
            new_kid: raw.new_kid,
            new_verifying_key_hex: raw.new_verifying_key_hex,
            issued_at_unix: raw.issued_at_unix,
            old_owner_detached_jws: raw.old_owner_detached_jws,
            new_owner_detached_jws: raw.new_owner_detached_jws,
        };
        let (_, normalized_hex) = proof
            .validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        proof.new_verifying_key_hex = normalized_hex;
        Ok(proof)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedSecuritySlashClaims<'a> {
    slash_id: &'a str,
    subject_agent_id: &'a str,
    subject_owner_epoch: u64,
    tag: ReputationTag,
    evidence_hash: &'a str,
    occurred_at_unix: u64,
    gate_signer_kid: &'a str,
}

/// Cryptographically gate-signed security quarantine slash verified against
/// [`ReputationLedger::trusted_gate_verifying_keys`] using [`JwsArtifactTyp::WebMcpSecuritySlash`]
/// (`RT-05`, `RT-06`, `RT-29`, `RT-30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedSecuritySlash {
    pub slash_id: String,
    pub subject_agent_id: String,
    pub subject_owner_epoch: u64,
    pub tag: ReputationTag,
    pub evidence_hash: String,
    pub occurred_at_unix: u64,
    pub gate_signer_kid: String,
    pub gate_detached_jws: String,
}

impl SignedSecuritySlash {
    fn unsigned_claims(&self) -> UnsignedSecuritySlashClaims<'_> {
        UnsignedSecuritySlashClaims {
            slash_id: &self.slash_id,
            subject_agent_id: &self.subject_agent_id,
            subject_owner_epoch: self.subject_owner_epoch,
            tag: self.tag,
            evidence_hash: &self.evidence_hash,
            occurred_at_unix: self.occurred_at_unix,
            gate_signer_kid: &self.gate_signer_kid,
        }
    }

    fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        validate_strict_ascii_token("SlashId", &self.slash_id)?;
        let _ = PrincipalId::parse(&self.subject_agent_id)?;
        validate_strict_ascii_token("EvidenceHash", &self.evidence_hash)?;
        validate_strict_ascii_token("GateSignerKid", &self.gate_signer_kid)?;
        if !self.tag.is_security_quarantine_tag() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "SignedSecuritySlash requires a security quarantine tag (SecurityViolationRugPull or SecurityViolationInjection), got {:?}",
                    self.tag
                ),
            });
        }
        Ok(())
    }

    /// Constructs and signs a [`SignedSecuritySlash`] with `gate_signer` using
    /// [`JwsArtifactTyp::WebMcpSecuritySlash`].
    pub fn seal_and_sign(
        slash_id: impl Into<String>,
        subject_agent_id: impl Into<String>,
        subject_owner_epoch: u64,
        tag: ReputationTag,
        evidence_hash: impl Into<String>,
        occurred_at_unix: u64,
        gate_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let mut slash = Self {
            slash_id: slash_id.into(),
            subject_agent_id: subject_agent_id.into(),
            subject_owner_epoch,
            tag,
            evidence_hash: evidence_hash.into(),
            occurred_at_unix,
            gate_signer_kid: gate_signer.kid().to_string(),
            gate_detached_jws: String::new(),
        };
        slash.validate_canonical_fields()?;
        slash.gate_detached_jws = gate_signer.sign_detached_jws_typed(
            &slash.unsigned_claims(),
            JwsArtifactTyp::WebMcpSecuritySlash,
        )?;
        Ok(slash)
    }

    /// Verifies canonical identifier bounds, quarantine-tag membership, and detached Ed25519 JWS
    /// signature against `gate_vk` with [`JwsArtifactTyp::WebMcpSecuritySlash`].
    pub fn verify_signature(&self, gate_vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
        self.validate_canonical_fields()?;
        let header = verify_detached_jws_with_typ(
            &self.gate_detached_jws,
            &self.unsigned_claims(),
            gate_vk,
            JwsArtifactTyp::WebMcpSecuritySlash,
        )?;
        if header.kid != self.gate_signer_kid {
            return Err(WebMcpGateError::AttestationError(format!(
                "SignedSecuritySlash JWS header kid '{}' != gate_signer_kid '{}'",
                header.kid, self.gate_signer_kid
            )));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SignedSecuritySlash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawSignedSecuritySlash {
            #[serde(alias = "slash_id")]
            slash_id: String,
            #[serde(alias = "subject_agent_id")]
            subject_agent_id: String,
            #[serde(alias = "subject_owner_epoch")]
            subject_owner_epoch: u64,
            tag: ReputationTag,
            #[serde(alias = "evidence_hash")]
            evidence_hash: String,
            #[serde(alias = "occurred_at_unix")]
            occurred_at_unix: u64,
            #[serde(alias = "gate_signer_kid")]
            gate_signer_kid: String,
            #[serde(alias = "gate_detached_jws")]
            gate_detached_jws: String,
        }

        let raw = RawSignedSecuritySlash::deserialize(deserializer)?;
        let slash = Self {
            slash_id: raw.slash_id,
            subject_agent_id: raw.subject_agent_id,
            subject_owner_epoch: raw.subject_owner_epoch,
            tag: raw.tag,
            evidence_hash: raw.evidence_hash,
            occurred_at_unix: raw.occurred_at_unix,
            gate_signer_kid: raw.gate_signer_kid,
            gate_detached_jws: raw.gate_detached_jws,
        };
        slash
            .validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        Ok(slash)
    }
}

/// Persisted gate-verified security slash record stored inside [`ReputationLedger`]
/// (e.g., immediate permanent quarantine on `ToolRugPullDetected` or prompt/secret injection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityIncidentSlash {
    pub subject_agent_id: String,
    pub subject_owner_epoch: u64,
    pub tag: ReputationTag,
    pub evidence_hash: String,
    pub occurred_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slash_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_signer_kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_detached_jws: Option<String>,
}

impl SecurityIncidentSlash {
    fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        let _ = PrincipalId::parse(&self.subject_agent_id)?;
        validate_strict_ascii_token("EvidenceHash", &self.evidence_hash)?;
        if !self.tag.is_security_quarantine_tag() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "SecurityIncidentSlash requires a security quarantine tag, got {:?}",
                    self.tag
                ),
            });
        }
        if let Some(slash_id) = self.slash_id.as_deref() {
            validate_strict_ascii_token("SlashId", slash_id)?;
        }
        if let Some(kid) = self.gate_signer_kid.as_deref() {
            validate_strict_ascii_token("GateSignerKid", kid)?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SecurityIncidentSlash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawSecurityIncidentSlash {
            #[serde(alias = "subject_agent_id")]
            subject_agent_id: String,
            #[serde(alias = "subject_owner_epoch")]
            subject_owner_epoch: u64,
            tag: ReputationTag,
            #[serde(alias = "evidence_hash")]
            evidence_hash: String,
            #[serde(alias = "occurred_at_unix")]
            occurred_at_unix: u64,
            #[serde(default, alias = "slash_id")]
            slash_id: Option<String>,
            #[serde(default, alias = "gate_signer_kid")]
            gate_signer_kid: Option<String>,
            #[serde(default, alias = "gate_detached_jws")]
            gate_detached_jws: Option<String>,
        }

        let raw = RawSecurityIncidentSlash::deserialize(deserializer)?;
        let slash = Self {
            subject_agent_id: raw.subject_agent_id,
            subject_owner_epoch: raw.subject_owner_epoch,
            tag: raw.tag,
            evidence_hash: raw.evidence_hash,
            occurred_at_unix: raw.occurred_at_unix,
            slash_id: raw.slash_id,
            gate_signer_kid: raw.gate_signer_kid,
            gate_detached_jws: raw.gate_detached_jws,
        };
        slash
            .validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        Ok(slash)
    }
}

/// Directed settlement trade edge (`buyer_agent_id -> seller_agent_id`) used for deterministic
/// rolling-window `2 <= k <= 6` flow-conserving wash-trading cycle detection and `SOTA-12` Dinic
/// Max-Flow Min-Cut Sybil trust bounding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct SettlementEdge {
    transaction_id: String,
    buyer_agent_id: String,
    seller_agent_id: String,
    buyer_owner_epoch: Option<u64>,
    seller_owner_epoch: Option<u64>,
    amount_minor: u64,
    currency: String,
    #[serde(default)]
    settled_at_unix: u64,
}

impl SettlementEdge {
    fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        validate_strict_ascii_token("TransactionId", &self.transaction_id)?;
        let _ = PrincipalId::parse(&self.buyer_agent_id)?;
        let _ = PrincipalId::parse(&self.seller_agent_id)?;
        let _ = CurrencyCode::from_str(&self.currency)?;
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SettlementEdge {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawSettlementEdge {
            #[serde(alias = "transaction_id")]
            transaction_id: String,
            #[serde(alias = "buyer_agent_id")]
            buyer_agent_id: String,
            #[serde(alias = "seller_agent_id")]
            seller_agent_id: String,
            #[serde(default, alias = "buyer_owner_epoch")]
            buyer_owner_epoch: Option<u64>,
            #[serde(default, alias = "seller_owner_epoch")]
            seller_owner_epoch: Option<u64>,
            #[serde(alias = "amount_minor")]
            amount_minor: u64,
            currency: String,
            #[serde(default, alias = "settled_at_unix")]
            settled_at_unix: u64,
        }

        let raw = RawSettlementEdge::deserialize(deserializer)?;
        let edge = Self {
            transaction_id: raw.transaction_id,
            buyer_agent_id: raw.buyer_agent_id,
            seller_agent_id: raw.seller_agent_id,
            buyer_owner_epoch: raw.buyer_owner_epoch,
            seller_owner_epoch: raw.seller_owner_epoch,
            amount_minor: raw.amount_minor,
            currency: raw.currency,
            settled_at_unix: raw.settled_at_unix,
        };
        edge.validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        Ok(edge)
    }
}

// ============================================================================
// 3. Anti-Sybil Pairwise Dampening, Wash-Trading Detector & `ReputationLedger`
// ============================================================================

/// Complete deterministic reputation score breakdown for an agent, exposing anti-Sybil dampening,
/// circular wash-trading diagnostics, owner-epoch isolation, and quarantine/revocation flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReputationScoreBreakdown {
    #[serde(alias = "agent_id")]
    pub agent_id: String,
    #[serde(alias = "owner_epoch")]
    pub owner_epoch: u64,
    pub score: u8,
    #[serde(alias = "kya_tier")]
    pub kya_tier: KyaVerificationTier,
    #[serde(alias = "verified_receipt_count")]
    pub verified_receipt_count: u64,
    #[serde(alias = "unique_counterparties")]
    pub unique_counterparties: u64,
    #[serde(alias = "pairwise_damped_count")]
    pub pairwise_damped_count: u64,
    #[serde(alias = "wash_trading_flagged")]
    pub wash_trading_flagged: bool,
    #[serde(alias = "wash_trading_cycles")]
    pub wash_trading_cycles: Vec<Vec<String>>,
    #[serde(alias = "security_incidents")]
    pub security_incidents: u64,
    pub quarantined: bool,
    pub revoked: bool,
}

/// Residual edge in the deterministic `BTreeMap`-indexed Dinic Max-Flow Min-Cut network (`SOTA-12`).
#[derive(Debug, Clone)]
struct DinicFlowEdge {
    to: usize,
    rev: usize,
    cap: u128,
}

/// Pure, deterministic Dinic Max-Flow Min-Cut solver ($O(E \sqrt{V})$ / $O(V^2 E)$) bounding
/// positive reputation gain by verified KYA anchor trust flow (`arXiv:2611.05586`, `SOTA-12`).
#[derive(Debug, Clone)]
struct DinicMaxFlow {
    adj: Vec<Vec<DinicFlowEdge>>,
}

impl DinicMaxFlow {
    #[must_use]
    fn with_nodes(node_count: usize) -> Self {
        Self {
            adj: vec![Vec::new(); node_count],
        }
    }

    fn add_directed_edge(&mut self, from: usize, to: usize, cap: u128) {
        if cap == 0 || from == to {
            return;
        }
        let Some(fwd_rev) = self.adj.get(to).map(Vec::len) else {
            return;
        };
        let Some(bwd_rev) = self.adj.get(from).map(Vec::len) else {
            return;
        };
        if let Some(from_edges) = self.adj.get_mut(from) {
            from_edges.push(DinicFlowEdge {
                to,
                rev: fwd_rev,
                cap,
            });
        }
        if let Some(to_edges) = self.adj.get_mut(to) {
            to_edges.push(DinicFlowEdge {
                to: from,
                rev: bwd_rev,
                cap: 0,
            });
        }
    }

    fn bfs_level_graph(&self, source: usize, sink: usize, level: &mut [i32]) -> bool {
        level.fill(-1);
        if let Some(src_lvl) = level.get_mut(source) {
            *src_lvl = 0;
        } else {
            return false;
        }
        let mut queue = VecDeque::new();
        queue.push_back(source);
        while let Some(u) = queue.pop_front() {
            let u_lvl = level.get(u).copied().unwrap_or(-1);
            let Some(edges) = self.adj.get(u) else {
                continue;
            };
            for edge in edges {
                if edge.cap > 0 && level.get(edge.to).copied().unwrap_or(0) < 0 {
                    if let Some(to_lvl) = level.get_mut(edge.to) {
                        *to_lvl = u_lvl.saturating_add(1);
                    }
                    queue.push_back(edge.to);
                }
            }
        }
        level.get(sink).copied().unwrap_or(-1) >= 0
    }

    fn dfs_blocking_flow(
        &mut self,
        u: usize,
        sink: usize,
        pushed: u128,
        level: &[i32],
        next_edge: &mut [usize],
    ) -> u128 {
        if pushed == 0 || u == sink {
            return pushed;
        }
        let u_level = level.get(u).copied().unwrap_or(-1);
        let edge_len = self.adj.get(u).map_or(0, Vec::len);
        while next_edge.get(u).copied().unwrap_or(edge_len) < edge_len {
            let cid = next_edge.get(u).copied().unwrap_or(edge_len);
            let Some((to, rev, cap)) = self
                .adj
                .get(u)
                .and_then(|edges| edges.get(cid))
                .map(|e| (e.to, e.rev, e.cap))
            else {
                break;
            };
            let to_level = level.get(to).copied().unwrap_or(-1);
            if u_level >= 0 && to_level == u_level.saturating_add(1) && cap > 0 {
                let tr = self.dfs_blocking_flow(to, sink, pushed.min(cap), level, next_edge);
                if tr > 0 {
                    if let Some(fwd) = self.adj.get_mut(u).and_then(|edges| edges.get_mut(cid)) {
                        fwd.cap = fwd.cap.saturating_sub(tr);
                    }
                    if let Some(bwd) = self.adj.get_mut(to).and_then(|edges| edges.get_mut(rev)) {
                        bwd.cap = bwd.cap.saturating_add(tr);
                    }
                    return tr;
                }
            }
            if let Some(slot) = next_edge.get_mut(u) {
                *slot = slot.saturating_add(1);
            } else {
                break;
            }
        }
        0
    }

    fn max_flow(&mut self, source: usize, sink: usize) -> u128 {
        if source == sink || source >= self.adj.len() || sink >= self.adj.len() {
            return 0;
        }
        let n = self.adj.len();
        let mut level = vec![-1_i32; n];
        let mut next_edge = vec![0_usize; n];
        let mut total_flow: u128 = 0;

        while self.bfs_level_graph(source, sink, &mut level) {
            next_edge.fill(0);
            loop {
                let pushed =
                    self.dfs_blocking_flow(source, sink, u128::MAX, &level, &mut next_edge);
                if pushed == 0 {
                    break;
                }
                total_flow = total_flow.saturating_add(pushed);
            }
        }
        total_flow
    }
}

/// Receipt-backed bilateral reputation ledger combining pinned gate verifying keys, KYA principal
/// bindings, 1:1 Ed25519 verifying-key uniqueness, multi-index kill-switch revocations, dual-signed
/// ERC-8004 anti-transfer epochs, Ed25519-verified attestations, gate-signed security quarantine
/// slashes, rolling-window `2 <= k <= 6` flow-conserving wash-trading cycle detection, and
/// `SOTA-12` Dinic Max-Flow Min-Cut Sybil trust bounding (`RT-05`, `RT-06`, `RT-29`, `SOTA-01`, `SOTA-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LedgerCapacityLimits {
    max_principals: usize,
    max_attestations_total: usize,
    max_attestations_per_subject: usize,
    max_security_slashes: usize,
}

impl Default for LedgerCapacityLimits {
    fn default() -> Self {
        Self {
            max_principals: MAX_REGISTERED_PRINCIPALS,
            max_attestations_total: MAX_ATTESTATIONS_TOTAL,
            max_attestations_per_subject: MAX_ATTESTATIONS_PER_SUBJECT,
            max_security_slashes: MAX_SECURITY_SLASHES,
        }
    }
}

/// Iteratively peels all vertices with `in_degree == 0 || out_degree == 0` in $O(V + E)$ time,
/// returning the exact directed 2-core `(core_outgoing, core_reverse_adj)` (`RT-35`).
///
/// No vertex outside the directed 2-core can participate in any simple directed cycle of any length.
#[allow(clippy::type_complexity)]
fn prune_directed_2_core<'a>(
    outgoing: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
) -> (
    BTreeMap<&'a str, Vec<(&'a str, u128)>>,
    BTreeMap<&'a str, Vec<&'a str>>,
) {
    let mut in_deg: BTreeMap<&'a str, usize> = BTreeMap::new();
    let mut out_deg: BTreeMap<&'a str, usize> = BTreeMap::new();
    let mut raw_rev: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();

    for (&u, nbrs) in outgoing {
        in_deg.entry(u).or_insert(0);
        out_deg.entry(u).or_insert(0);
        for &(v, flow) in nbrs {
            if u == v || flow == 0 {
                continue;
            }
            *out_deg.entry(u).or_insert(0) += 1;
            *in_deg.entry(v).or_insert(0) += 1;
            out_deg.entry(v).or_insert(0);
            raw_rev.entry(v).or_default().push(u);
        }
    }

    let mut removed: BTreeSet<&'a str> = BTreeSet::new();
    let mut queue: VecDeque<&'a str> = VecDeque::new();
    for (&node, &i_d) in &in_deg {
        let o_d = out_deg.get(node).copied().unwrap_or(0);
        if i_d == 0 || o_d == 0 {
            removed.insert(node);
            queue.push_back(node);
        }
    }

    while let Some(dead) = queue.pop_front() {
        if let Some(nbrs) = outgoing.get(dead) {
            for &(v, flow) in nbrs {
                if dead == v || flow == 0 || removed.contains(v) {
                    continue;
                }
                if let Some(slot) = in_deg.get_mut(v) {
                    *slot = slot.saturating_sub(1);
                    if *slot == 0 {
                        removed.insert(v);
                        queue.push_back(v);
                    }
                }
            }
        }
        if let Some(preds) = raw_rev.get(dead) {
            for &u in preds {
                if dead == u || removed.contains(u) {
                    continue;
                }
                if let Some(slot) = out_deg.get_mut(u) {
                    *slot = slot.saturating_sub(1);
                    if *slot == 0 {
                        removed.insert(u);
                        queue.push_back(u);
                    }
                }
            }
        }
    }

    let mut core_out: BTreeMap<&'a str, Vec<(&'a str, u128)>> = BTreeMap::new();
    let mut core_rev: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();
    for (&u, nbrs) in outgoing {
        if removed.contains(u) {
            continue;
        }
        for &(v, flow) in nbrs {
            if u != v && flow > 0 && !removed.contains(v) {
                core_out.entry(u).or_default().push((v, flow));
                core_rev.entry(v).or_default().push(u);
            }
        }
    }
    (core_out, core_rev)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReputationLedger {
    #[serde(default)]
    trusted_gate_verifying_keys: BTreeMap<String, [u8; 32]>,
    bindings: BTreeMap<String, AgentPrincipalBinding>,
    #[serde(skip)]
    active_verifying_keys: BTreeMap<[u8; 32], String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    historical_verifying_keys: BTreeMap<String, BTreeSet<String>>,
    revoked_registry: RevokedAgentRegistry,
    attestations: Vec<ReputationAttestation>,
    #[serde(skip)]
    attestations_per_subject: BTreeMap<String, usize>,
    seen_attestation_ids: BTreeSet<String>,
    seen_tx_subject_attestor: BTreeSet<(String, String, String)>,
    settlement_edges: BTreeMap<String, SettlementEdge>,
    security_slashes: Vec<SecurityIncidentSlash>,
    seen_slash_keys: BTreeSet<(String, ReputationTag, String)>,
    #[serde(skip)]
    capacity_limits: LedgerCapacityLimits,
}

impl ReputationLedger {
    /// Creates an empty [`ReputationLedger`] with zero trusted gate keys (fail-closed on receipt
    /// or slash ingestion until [`Self::register_trusted_gate_key`] is called).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures stricter in-memory capacity limits clamped at or below the hard architectural
    /// ceilings ([`MAX_REGISTERED_PRINCIPALS`], [`MAX_ATTESTATIONS_TOTAL`],
    /// [`MAX_ATTESTATIONS_PER_SUBJECT`], [`MAX_SECURITY_SLASHES`], `RT-35`).
    #[must_use]
    pub fn with_capacity_limits(
        mut self,
        max_principals: usize,
        max_attestations_total: usize,
        max_attestations_per_subject: usize,
        max_security_slashes: usize,
    ) -> Self {
        self.capacity_limits = LedgerCapacityLimits {
            max_principals: max_principals.min(MAX_REGISTERED_PRINCIPALS),
            max_attestations_total: max_attestations_total.min(MAX_ATTESTATIONS_TOTAL),
            max_attestations_per_subject: max_attestations_per_subject
                .min(MAX_ATTESTATIONS_PER_SUBJECT),
            max_security_slashes: max_security_slashes.min(MAX_SECURITY_SLASHES),
        };
        self
    }

    /// Pins a trusted gate `SignedAuditReceipt` / `SignedSecuritySlash` Ed25519 verifying key by
    /// JOSE `kid`, rejecting empty/whitespace `kid`s, invalid/weak Ed25519 keys, and conflicting
    /// key re-registrations (`RT-05`).
    pub fn register_trusted_gate_key(
        &mut self,
        kid: impl Into<String>,
        vk: [u8; 32],
    ) -> Result<(), WebMcpGateError> {
        let kid_str = kid.into();
        validate_trusted_gate_key(&kid_str, &vk)?;
        if let Some(existing) = self.trusted_gate_verifying_keys.get(&kid_str) {
            if existing != &vk {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "trusted gate kid '{kid_str}' is already registered with a different Ed25519 verifying key"
                    ),
                });
            }
            return Ok(());
        }
        if self.trusted_gate_verifying_keys.len() >= MAX_TRUSTED_GATE_KEYS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::trusted_gate_verifying_keys".to_string(),
                limit: MAX_TRUSTED_GATE_KEYS,
            });
        }
        self.trusted_gate_verifying_keys.insert(kid_str, vk);
        Ok(())
    }

    /// Builder variant of [`Self::register_trusted_gate_key`] returning `Result<Self, WebMcpGateError>`.
    pub fn with_trusted_gate_key(
        mut self,
        kid: impl Into<String>,
        vk: [u8; 32],
    ) -> Result<Self, WebMcpGateError> {
        self.register_trusted_gate_key(kid, vk)?;
        Ok(self)
    }

    /// Convenience helper pinning `gate_identity.kid()` -> `gate_identity.verifying_key_bytes()`.
    pub fn register_trusted_gate_identity(
        &mut self,
        gate_identity: &Ed25519Identity,
    ) -> Result<(), WebMcpGateError> {
        self.register_trusted_gate_key(gate_identity.kid(), gate_identity.verifying_key_bytes())
    }

    /// Builder convenience helper pinning `gate_identity`.
    pub fn with_trusted_gate_identity(
        self,
        gate_identity: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        self.with_trusted_gate_key(gate_identity.kid(), gate_identity.verifying_key_bytes())
    }

    /// Returns a read-only view of pinned gate Ed25519 verifying keys indexed by JOSE `kid`.
    #[must_use]
    pub fn trusted_gate_verifying_keys(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.trusted_gate_verifying_keys
    }

    /// Registers a new KYA [`AgentPrincipalBinding`] after validating strict canonical
    /// [`PrincipalId`] / [`CompanyId`] identifiers, non-weak 32-byte Ed25519 verifying key,
    /// multi-index `(PrincipalId, [u8; 32], Option<CompanyId>)` revocation status, and global 1:1
    /// public-key uniqueness across active bindings (`RT-06`, `RT-29`).
    pub fn register_agent(
        &mut self,
        mut binding: AgentPrincipalBinding,
    ) -> Result<(), WebMcpGateError> {
        let (vk_bytes, normalized_vk_hex) =
            decode_ed25519_verifying_key_hex(&binding.verifying_key_hex)?;
        binding.validate()?;
        binding.verifying_key_hex = normalized_vk_hex;

        let agent_pid = PrincipalId::parse(&binding.agent_id)?;
        let company_id = CompanyId::parse(&binding.principal_company_id)?;
        self.ensure_principal_not_revoked(&agent_pid)?;
        if let Some(reason) = self.revoked_registry.tuple_revocation_reason(
            &agent_pid,
            Some(&vk_bytes),
            Some(&company_id),
        ) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: binding.agent_id,
                reason,
            });
        }

        if self.bindings.contains_key(agent_pid.as_str()) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "agent '{}' is already registered; use transfer_principal_owner_signed for key or owner rotation",
                    binding.agent_id
                ),
            });
        }
        if let Some(existing_owner) = self.active_verifying_keys.get(&vk_bytes).or_else(|| {
            self.bindings.values().find_map(|b| {
                (b.verifying_key_hex == binding.verifying_key_hex).then_some(&b.agent_id)
            })
        }) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "verifying_key_hex for '{}' is already bound to registered principal '{existing_owner}' (1:1 key uniqueness required)",
                    binding.agent_id
                ),
            });
        }
        if self.bindings.len() >= self.capacity_limits.max_principals {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::bindings".to_string(),
                limit: self.capacity_limits.max_principals,
            });
        }

        if binding.revoked {
            let reason = binding
                .revocation_reason
                .clone()
                .unwrap_or_else(|| "registered in revoked state".to_string());
            self.revoked_registry
                .revoke_tuple(&agent_pid, &vk_bytes, None, reason)?;
        }

        let key_str = agent_pid.into_inner();
        self.active_verifying_keys.insert(vk_bytes, key_str.clone());
        self.bindings.insert(key_str, binding);
        Ok(())
    }

    /// Canonical alias for [`Self::register_agent`] (`RT-06`).
    pub fn register_principal_binding(
        &mut self,
        binding: AgentPrincipalBinding,
    ) -> Result<(), WebMcpGateError> {
        self.register_agent(binding)
    }

    /// Fallible canonical lookup validating `agent_id` via [`PrincipalId::parse`] fail-closed (`RT-06`).
    pub fn try_get_binding(
        &self,
        agent_id: &str,
    ) -> Result<Option<&AgentPrincipalBinding>, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.bindings.get(pid.as_str()))
    }

    /// Looks up the registered [`AgentPrincipalBinding`] for canonical `agent_id`, returning `None`
    /// if unregistered or non-canonical (never silently trimming, `RT-06`).
    #[must_use]
    pub fn get_binding(&self, agent_id: &str) -> Option<&AgentPrincipalBinding> {
        self.try_get_binding(agent_id).ok().flatten()
    }

    /// Returns a read-only reference to the embedded [`RevokedAgentRegistry`].
    #[must_use]
    pub fn revoked_registry(&self) -> &RevokedAgentRegistry {
        &self.revoked_registry
    }

    /// Immediately revokes canonical `agent_id` (`PrincipalId::parse`) via the kill switch (even
    /// if not yet registered) and revokes any bound Ed25519 verifying key (`RT-06`, `RT-29`).
    pub fn revoke_agent(&mut self, agent_id: &str, reason: &str) -> Result<(), WebMcpGateError> {
        self.revoke_agent_with_company_option(agent_id, false, reason)
    }

    /// Multi-index revocation helper revoking `(PrincipalId, [u8; 32], Option<CompanyId>)` (`RT-29`).
    /// When `revoke_company` is `true`, the principal's entire [`CompanyId`] is also permanently
    /// revoked so no fresh alias under that company can re-register.
    pub fn revoke_agent_with_company_option(
        &mut self,
        agent_id: &str,
        revoke_company: bool,
        reason: &str,
    ) -> Result<(), WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        self.revoked_registry.revoke_agent(pid.as_str(), reason)?;
        let trimmed_reason = validate_revocation_reason("revoke_agent", reason)?;
        let maybe_company_to_revoke = if let Some(binding) = self.bindings.get_mut(pid.as_str()) {
            binding.revoked = true;
            binding.revocation_reason = Some(trimmed_reason.clone());
            self.revoked_registry
                .revoke_verifying_key_hex(&binding.verifying_key_hex, trimmed_reason.clone())?;
            revoke_company.then(|| binding.principal_company_id.clone())
        } else {
            None
        };
        if let Some(co_str) = maybe_company_to_revoke {
            self.revoke_company(&co_str, &trimmed_reason)?;
        }
        Ok(())
    }

    /// Permanently revokes a raw 32-byte Ed25519 verifying key across the ledger (`RT-29`).
    pub fn revoke_verifying_key(
        &mut self,
        verifying_key: &[u8; 32],
        reason: &str,
    ) -> Result<(), WebMcpGateError> {
        let trimmed_reason = validate_revocation_reason("revoke_verifying_key", reason)?;
        self.revoked_registry
            .revoke_verifying_key(verifying_key, trimmed_reason.clone())?;
        if let Some(owner_id) = self.active_verifying_keys.get(verifying_key).cloned() {
            self.revoked_registry
                .revoke_agent(&owner_id, trimmed_reason.clone())?;
            if let Some(binding) = self.bindings.get_mut(&owner_id) {
                binding.revoked = true;
                binding.revocation_reason = Some(trimmed_reason);
            }
        }
        Ok(())
    }

    /// Permanently revokes an entire [`CompanyId`] organization and all registered principals and
    /// verifying keys currently bound to that company (`RT-29`).
    pub fn revoke_company(
        &mut self,
        company_id: &str,
        reason: &str,
    ) -> Result<(), WebMcpGateError> {
        let co = CompanyId::parse(company_id)?;
        let trimmed_reason = validate_revocation_reason("revoke_company", reason)?;
        self.revoked_registry
            .revoke_company(co.as_str(), trimmed_reason.clone())?;
        let matching_agents: Vec<(String, String)> = self
            .bindings
            .values()
            .filter(|b| b.principal_company_id == co.as_str())
            .map(|b| (b.agent_id.clone(), b.verifying_key_hex.clone()))
            .collect();
        for (aid, vk_hex) in matching_agents {
            self.revoked_registry
                .revoke_agent(&aid, trimmed_reason.clone())?;
            self.revoked_registry
                .revoke_verifying_key_hex(&vk_hex, trimmed_reason.clone())?;
            if let Some(b) = self.bindings.get_mut(&aid) {
                b.revoked = true;
                b.revocation_reason = Some(trimmed_reason.clone());
            }
        }
        Ok(())
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns `Ok(true)` if
    /// revoked via the kill switch (`PrincipalId`, bound `[u8; 32]` key, or `CompanyId`, `RT-06`, `RT-29`).
    pub fn is_revoked(&self, agent_id: &str) -> Result<bool, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.is_principal_revoked(&pid))
    }

    #[must_use]
    pub fn is_principal_revoked(&self, agent_id: &PrincipalId) -> bool {
        self.principal_revocation_reason(agent_id).is_some()
            || self
                .bindings
                .get(agent_id.as_str())
                .is_some_and(|b| b.revoked)
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns the recorded
    /// revocation reason, if revoked (`RT-06`, `RT-29`).
    pub fn revocation_reason(&self, agent_id: &str) -> Result<Option<&str>, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        Ok(self.principal_revocation_reason(&pid))
    }

    #[must_use]
    pub fn principal_revocation_reason(&self, agent_id: &PrincipalId) -> Option<&str> {
        if let Some(r) = self.revoked_registry.principal_revocation_reason(agent_id) {
            return Some(r);
        }
        let binding = self.bindings.get(agent_id.as_str())?;
        if let Some(r) = self
            .revoked_registry
            .verifying_key_revocation_reason(&binding.verifying_key_hex)
        {
            return Some(r);
        }
        if let Ok(co) = CompanyId::parse(&binding.principal_company_id)
            && let Some(r) = self.revoked_registry.company_revocation_reason(&co)
        {
            return Some(r);
        }
        if binding.revoked {
            return binding
                .revocation_reason
                .as_deref()
                .or(Some("agent key revoked"));
        }
        None
    }

    /// Returns `true` if `agent_id` has an active gate security quarantine slash across any epoch.
    #[must_use]
    pub fn is_principal_quarantined(&self, agent_id: &PrincipalId) -> bool {
        self.security_slashes
            .iter()
            .any(|s| s.subject_agent_id == agent_id.as_str() && s.tag.is_security_quarantine_tag())
    }

    fn apply_validated_epoch_transfer(
        &mut self,
        pid: &PrincipalId,
        company: CompanyId,
        new_vk_bytes: [u8; 32],
        normalized_vk_hex: String,
        expected_old_epoch: Option<u64>,
    ) -> Result<u64, WebMcpGateError> {
        self.ensure_principal_not_revoked(pid)?;
        if self.is_principal_quarantined(pid) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: pid.as_str().to_string(),
                reason: "quarantined principal is permanently barred from transferring ownership or incrementing principal_owner_epoch".to_string(),
            });
        }
        if let Some(reason) =
            self.revoked_registry
                .tuple_revocation_reason(pid, Some(&new_vk_bytes), Some(&company))
        {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: pid.as_str().to_string(),
                reason,
            });
        }
        if let Some(existing_owner) = self.active_verifying_keys.get(&new_vk_bytes).or_else(|| {
            self.bindings
                .values()
                .find_map(|b| (b.verifying_key_hex == normalized_vk_hex).then_some(&b.agent_id))
        }) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "new_vk_hex for '{pid}' is already bound to principal '{existing_owner}' (1:1 key uniqueness required)"
                ),
            });
        }

        if let Some(hist_set) = self.historical_verifying_keys.get(pid.as_str())
            && hist_set.len() >= MAX_HISTORICAL_KEYS_PER_PRINCIPAL
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::historical_verifying_keys".to_string(),
                limit: MAX_HISTORICAL_KEYS_PER_PRINCIPAL,
            });
        }

        let binding = self.bindings.get_mut(pid.as_str()).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("cannot transfer unregistered agent '{pid}'"),
            }
        })?;
        if let Some(expected_epoch) = expected_old_epoch
            && binding.principal_owner_epoch != expected_epoch
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "OwnerEpochTransferProof old_epoch ({expected_epoch}) != active principal_owner_epoch ({}) for '{pid}'",
                    binding.principal_owner_epoch
                ),
            });
        }
        let old_vk_bytes = binding.verifying_key_bytes()?;
        let old_vk_hex = binding.verifying_key_hex.clone();

        let next_epoch = binding
            .principal_owner_epoch
            .checked_add(1)
            .ok_or_else(|| WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("principal_owner_epoch overflow for agent '{pid}'"),
            })?;

        binding.principal_owner_epoch = next_epoch;
        binding.principal_company_id = company.into_inner();
        binding.verifying_key_hex = normalized_vk_hex;
        // RT-29: Reset KYA assurance tier to Unverified and clear prior owner's endpoints so an
        // unverified acquirer key can NEVER inherit VerifiedEnterpriseKyb / NetworkTokenizedTap!
        binding.kya_tier = KyaVerificationTier::Unverified;
        binding.a2a_card_url = None;
        binding.mcp_endpoint = None;
        binding.x402_address = None;

        self.active_verifying_keys.remove(&old_vk_bytes);
        self.active_verifying_keys
            .insert(new_vk_bytes, pid.as_str().to_string());
        self.historical_verifying_keys
            .entry(pid.as_str().to_string())
            .or_default()
            .insert(old_vk_hex);

        Ok(next_epoch)
    }

    /// Dual-signed `v0.4.0` ERC-8004 principal ownership transfer verifying [`OwnerEpochTransferProof`]
    /// (`JwsArtifactTyp::Erc8004EpochTransfer`) against **BOTH** the currently pinned `old_vk` and
    /// incoming `new_vk` (`RT-29`, `RT-30`).
    ///
    /// Rejects revoked or quarantined principals, resets `kya_tier` to
    /// [`KyaVerificationTier::Unverified`], isolates prior positive score boosts, and carries
    /// forward all negative ratings, `DisputeLost`/`SlaBreach` penalties, and wash-trading flags.
    pub fn transfer_principal_owner_signed(
        &mut self,
        proof: &OwnerEpochTransferProof,
        now_unix: u64,
    ) -> Result<u64, WebMcpGateError> {
        let pid = PrincipalId::parse(&proof.agent_id)?;
        let company = CompanyId::parse(&proof.new_company_id)?;
        self.ensure_principal_not_revoked(&pid)?;
        if self.is_principal_quarantined(&pid) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: pid.into_inner(),
                reason: "quarantined principal cannot execute OwnerEpochTransferProof".to_string(),
            });
        }
        let pinned_old_vk = self
            .bindings
            .get(pid.as_str())
            .ok_or_else(|| WebMcpGateError::ReputationIntegrityViolation {
                reason: format!("cannot transfer unregistered agent '{pid}'"),
            })?
            .verifying_key_bytes()?;
        let (new_vk_bytes, normalized_vk_hex) =
            proof.verify_signatures(&pinned_old_vk, now_unix)?;
        self.apply_validated_epoch_transfer(
            &pid,
            company,
            new_vk_bytes,
            normalized_vk_hex,
            Some(proof.old_epoch),
        )
    }

    /// Atomically transfers principal ownership of canonical `agent_id` (`PrincipalId::parse`) to
    /// `(new_company_id, new_vk_hex)` (`CompanyId::parse`), incrementing `principal_owner_epoch`,
    /// rejecting quarantined/revoked principals, resetting `kya_tier` to
    /// [`KyaVerificationTier::Unverified`], isolating prior positive score boosts, and carrying
    /// forward all negative/dispute/wash-trading debt (`RT-06`, `RT-29`).
    ///
    /// Prefer [`Self::transfer_principal_owner_signed`] in `v0.4.0` production paths to enforce
    /// cryptographic dual-key consent (`JwsArtifactTyp::Erc8004EpochTransfer`).
    pub fn transfer_principal_owner(
        &mut self,
        agent_id: &str,
        new_company_id: &str,
        new_vk_hex: &str,
    ) -> Result<u64, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        let company = CompanyId::parse(new_company_id)?;
        let (new_vk_bytes, normalized_vk_hex) = decode_ed25519_verifying_key_hex(new_vk_hex)?;
        self.apply_validated_epoch_transfer(&pid, company, new_vk_bytes, normalized_vk_hex, None)
    }

    /// Validates `agent_id` via [`PrincipalId::parse`] fail-closed and returns
    /// [`WebMcpGateError::AgentKeyRevoked`] if `agent_id` is revoked (`RT-06`).
    pub fn ensure_not_revoked(&self, agent_id: &str) -> Result<(), WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        self.ensure_principal_not_revoked(&pid)
    }

    fn ensure_principal_not_revoked(&self, agent_id: &PrincipalId) -> Result<(), WebMcpGateError> {
        if let Some(reason) = self.principal_revocation_reason(agent_id) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: agent_id.to_string(),
                reason: reason.to_string(),
            });
        }
        if self.is_principal_revoked(agent_id) {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: agent_id.to_string(),
                reason: "agent key revoked".to_string(),
            });
        }
        Ok(())
    }

    fn commit_verified_attestation(
        &mut self,
        _witness: VerifiedReputationMutation,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        dedup_key: (String, String, String),
    ) {
        self.seen_attestation_ids
            .insert(attestation.attestation_id.clone());
        self.seen_tx_subject_attestor.insert(dedup_key);

        let buyer_owner_epoch = self
            .bindings
            .get(&receipt.buyer_agent_id)
            .map(|b| b.principal_owner_epoch);
        let seller_owner_epoch = self
            .bindings
            .get(&receipt.merchant_id)
            .map(|b| b.principal_owner_epoch);
        let settled_at_unix = if receipt.audit_receipt.issued_at_unix > 0 {
            receipt.audit_receipt.issued_at_unix
        } else {
            attestation.issued_at_unix
        };
        self.settlement_edges
            .entry(receipt.transaction_id.clone())
            .and_modify(|existing| {
                if existing.settled_at_unix == 0
                    || (settled_at_unix > 0 && settled_at_unix < existing.settled_at_unix)
                {
                    existing.settled_at_unix = settled_at_unix;
                }
            })
            .or_insert_with(|| SettlementEdge {
                transaction_id: receipt.transaction_id.clone(),
                buyer_agent_id: receipt.buyer_agent_id.clone(),
                seller_agent_id: receipt.merchant_id.clone(),
                buyer_owner_epoch,
                seller_owner_epoch,
                amount_minor: receipt.total_amount_minor,
                currency: receipt.currency.clone(),
                settled_at_unix,
            });

        let subj_slot = self
            .attestations_per_subject
            .entry(attestation.subject_agent_id.clone())
            .or_insert(0);
        *subj_slot = subj_slot.saturating_add(1);
        self.attestations.push(attestation);
    }

    fn commit_verified_security_slash(
        &mut self,
        _witness: VerifiedReputationMutation,
        record: SecurityIncidentSlash,
        dedup_key: (String, ReputationTag, String),
    ) {
        self.seen_slash_keys.insert(dedup_key);
        self.security_slashes.push(record);
    }

    /// Convenience wrapper over [`Self::record_receipt_backed_attestation`] deriving the attestor's
    /// Ed25519 verifying key strictly from its registered KYA [`AgentPrincipalBinding`] (`RT-05`).
    pub fn record_verified_attestation(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
    ) -> Result<(), WebMcpGateError> {
        let attestor_id = PrincipalId::parse(&attestation.attestor_agent_id)?;
        let pinned_vk = self
            .bindings
            .get(attestor_id.as_str())
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "unregistered attestor '{attestor_id}' rejected (registered KYA binding required)"
                ))
            })?
            .verifying_key_bytes()?;
        self.record_receipt_backed_attestation(attestation, receipt, &pinned_vk)
    }

    /// **Rule #1: No Gate-Verified Production Settlement Receipt, No Reputation (`RT-05`, `RT-06`, `RT-29`).**
    ///
    /// Verifies and records a receipt-backed [`ReputationAttestation`] against a gate-signed
    /// AP2/UCP [`SalesSettlementReceipt`], enforcing:
    /// 1. Strict canonical [`PrincipalId`], [`CompanyId`], [`CurrencyCode`], [`CanonicalOrigin`],
    ///    and [`CanonicalHex64`] validation across every attestation and receipt field (`RT-06`).
    /// 2. Non-empty `trusted_gate_verifying_keys` lookup for `receipt.audit_receipt.signer_kid`,
    ///    Ed25519 verification with [`JwsArtifactTyp::WebMcpAuditReceipt`], `admitted == true`,
    ///    `operation == "invoke_gated_sales_tool"`, dual-digest verification against the recomputed
    ///    14-field canonical `audit_payload` JSON, and
    ///    `receipt.transaction_id == BASE64URL_NO_PAD(hex_decode(receipt.checkout_hash_sha256))` (`RT-05`).
    /// 3. Both subject and attestor exist in `self.bindings`, are neither revoked nor quarantined,
    ///    belong to distinct companies (`subject_company != attestor_company`), and
    ///    `attestor_vk == pinned_attestor_vk` (`RT-05`).
    /// 4. Zero `SecurityViolation*` quarantine tags inside counterparty attestations (`RT-29`).
    /// 5. Valid Ed25519 signature on `attestation` with
    ///    [`JwsArtifactTyp::Erc8004ReputationAttestation`] (`RT-30`), zero duplicate
    ///    `(transaction_id, subject_agent_id, attestor_agent_id)` or `attestation_id`, and complete
    ///    mediation via [`crate::verified_kernel::decide_reputation_mutation`] (`SOTA-01`).
    pub fn record_receipt_backed_attestation(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        attestor_vk: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        // 1. Canonical quotient identifier, currency, origin, and digest validation (RT-06).
        if attestation.tags.len() > MAX_ATTESTATION_TAGS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationAttestation::tags".to_string(),
                limit: MAX_ATTESTATION_TAGS,
            });
        }
        if attestation.rating_bps > MAX_RATING_BPS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "ReputationAttestation rating_bps ({}) exceeds maximum {MAX_RATING_BPS}",
                    attestation.rating_bps
                ),
            });
        }
        validate_strict_ascii_token("AttestationId", &attestation.attestation_id)?;
        let subject_id = PrincipalId::parse(&attestation.subject_agent_id)?;
        let attestor_id = PrincipalId::parse(&attestation.attestor_agent_id)?;
        validate_strict_ascii_token("TransactionId", &attestation.transaction_id)?;
        let _att_checkout_hex = CanonicalHex64::parse(&attestation.receipt_checkout_hash_sha256)?;
        let att_currency = CurrencyCode::from_str(&attestation.currency)?;

        validate_strict_ascii_token("TransactionId", &receipt.transaction_id)?;
        let receipt_checkout_hex = CanonicalHex64::parse(&receipt.checkout_hash_sha256)?;
        let _ = CanonicalHex64::parse(&receipt.intent_hash_sha256)?;
        let _ = CanonicalHex64::parse(&receipt.payment_hash_sha256)?;
        if let Some(hitl_hex) = receipt.hitl_ticket_hash_sha256.as_deref() {
            let _ = CanonicalHex64::parse(hitl_hex)?;
        }
        let receipt_merchant_id = PrincipalId::parse(&receipt.merchant_id)?;
        let receipt_buyer_id = PrincipalId::parse(&receipt.buyer_agent_id)?;
        let _receipt_buyer_company = CompanyId::parse(&receipt.buyer_company_id)?;
        let receipt_currency = CurrencyCode::from_str(&receipt.currency)?;
        let receipt_origin = CanonicalOrigin::parse(&receipt.merchant_origin)?;
        validate_strict_ascii_token("IdempotencyKey", &receipt.idempotency_key)?;

        if attestation.settlement_amount_minor == 0 || receipt.total_amount_minor == 0 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "zero-value settlement cannot mint reputation".to_string(),
            });
        }

        // 2. Kill-switch revocation check on both subject and attestor.
        self.ensure_principal_not_revoked(&subject_id)?;
        self.ensure_principal_not_revoked(&attestor_id)?;

        // 3. Zero self-rating invariant (fast-fail prior to crypto).
        if subject_id == attestor_id {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "self-rating rejected: subject_agent_id '{subject_id}' == attestor_agent_id"
                ),
            });
        }

        // 4. Fail-closed gate-signed production SalesSettlementReceipt verification (RT-05, RT-30).
        if self.trusted_gate_verifying_keys.is_empty() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "ReputationLedger has zero trusted_gate_verifying_keys configured (fail-closed)"
                    .to_string(),
            ));
        }
        let gate_vk = self
            .trusted_gate_verifying_keys
            .get(&receipt.audit_receipt.signer_kid)
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "untrusted SalesSettlementReceipt gate signer_kid '{}'",
                    receipt.audit_receipt.signer_kid
                ))
            })?;

        // Cryptographically verify SignedAuditReceipt JWS + WebMcpAuditReceipt typ first (rejecting
        // WebMcpSimulationReceipt and forged/unsigned JWS), then check admission, operation,
        // canonical 14-field payload digests, origin parity, and base64url(checkout_hash) tx_id.
        receipt
            .audit_receipt
            .verify_with_typ(gate_vk, JwsArtifactTyp::WebMcpAuditReceipt)?;

        if !receipt.audit_receipt.admitted {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "cannot record reputation against a non-admitted SalesSettlementReceipt"
                    .to_string(),
            ));
        }
        if receipt.audit_receipt.operation != "invoke_gated_sales_tool" {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt operation '{}' != required 'invoke_gated_sales_tool'",
                receipt.audit_receipt.operation
            )));
        }
        let audit_origin = CanonicalOrigin::parse(&receipt.audit_receipt.origin)?;
        if audit_origin != receipt_origin {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt origin mismatch: receipt '{}' != audit_receipt '{}'",
                receipt_origin, audit_origin
            )));
        }
        if receipt.audit_receipt.caller_id != receipt_buyer_id.as_str() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt audit_receipt caller_id '{}' != buyer_agent_id '{}'",
                receipt.audit_receipt.caller_id, receipt_buyer_id
            )));
        }

        let expected_tx_id = base64url_encode(&receipt_checkout_hex.to_bytes());
        if receipt.transaction_id != expected_tx_id {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt transaction_id '{}' != canonical BASE64URL(checkout_hash) '{}'",
                receipt.transaction_id, expected_tx_id
            )));
        }

        let expected_audit_payload = canonical_settlement_audit_payload(receipt);
        receipt
            .audit_receipt
            .verify_against_json_payload(&expected_audit_payload, gate_vk)?;

        // 5. Subject & Attestor mandatory KYA registration, epoch check, quarantine check,
        //    cross-company anti-self-dealing, and pinned verifying-key parity (RT-05, RT-29).
        let subject_binding = self.bindings.get(subject_id.as_str()).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "subject agent '{subject_id}' is not registered in ReputationLedger"
                ),
            }
        })?;
        if attestation.subject_owner_epoch != subject_binding.principal_owner_epoch {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "stale or mismatched subject_owner_epoch for '{subject_id}': attestation epoch {}, active epoch {}",
                    attestation.subject_owner_epoch, subject_binding.principal_owner_epoch
                ),
            });
        }
        let subject_company = subject_binding.company_id()?;

        let attestor_binding = self
            .bindings
            .get(attestor_id.as_str())
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "unregistered attestor '{attestor_id}' rejected (registered KYA principal binding required)"
                ))
            })?;
        let attestor_company = attestor_binding.company_id()?;
        let pinned_attestor_vk = attestor_binding.verifying_key_bytes()?;
        if &pinned_attestor_vk != attestor_vk {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestor '{attestor_id}' verifying key does not match registered KYA binding"
                ),
            });
        }

        if self.is_principal_quarantined(&attestor_id) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: attestor_id.into_inner(),
                reason: "quarantined attestor is barred from submitting reputation attestations"
                    .to_string(),
            });
        }
        let subject_already_quarantined = self.is_principal_quarantined(&subject_id);
        let has_security_quarantine_tag = attestation
            .tags
            .iter()
            .any(|t| t.is_security_quarantine_tag());

        // 6. Strict attestation-to-receipt field & party-role alignment.
        if attestation.transaction_id != receipt.transaction_id {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation transaction_id '{}' != receipt transaction_id '{}'",
                    attestation.transaction_id, receipt.transaction_id
                ),
            });
        }
        if attestation.receipt_checkout_hash_sha256 != receipt.checkout_hash_sha256 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation receipt_checkout_hash_sha256 '{}' != receipt checkout_hash_sha256 '{}'",
                    attestation.receipt_checkout_hash_sha256, receipt.checkout_hash_sha256
                ),
            });
        }
        if attestation.settlement_amount_minor != receipt.total_amount_minor {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation settlement_amount_minor ({}) != receipt total_amount_minor ({})",
                    attestation.settlement_amount_minor, receipt.total_amount_minor
                ),
            });
        }
        if att_currency != receipt_currency {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation currency '{}' != receipt currency '{}'",
                    att_currency, receipt_currency
                ),
            });
        }
        if attestation.issued_at_unix == 0
            || attestation.issued_at_unix < receipt.audit_receipt.issued_at_unix
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation issued_at_unix ({}) must be non-zero and >= receipt.audit_receipt.issued_at_unix ({})",
                    attestation.issued_at_unix, receipt.audit_receipt.issued_at_unix
                ),
            });
        }

        match attestation.subject_role {
            ReputationRole::Seller => {
                if subject_id != receipt_merchant_id || attestor_id != receipt_buyer_id {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "Seller attestation party mismatch: expected subject='{}' attestor='{}', got subject='{}' attestor='{}'",
                            receipt_merchant_id, receipt_buyer_id, subject_id, attestor_id
                        ),
                    });
                }
            }
            ReputationRole::Buyer => {
                if subject_id != receipt_buyer_id || attestor_id != receipt_merchant_id {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "Buyer attestation party mismatch: expected subject='{}' attestor='{}', got subject='{}' attestor='{}'",
                            receipt_buyer_id, receipt_merchant_id, subject_id, attestor_id
                        ),
                    });
                }
            }
        }

        // 7. Zero duplicate `(transaction_id, subject_agent_id, attestor_agent_id)` and unique `attestation_id`.
        if self
            .seen_attestation_ids
            .contains(&attestation.attestation_id)
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate attestation_id '{}' rejected",
                    attestation.attestation_id
                ),
            });
        }
        let dedup_key = (
            attestation.transaction_id.clone(),
            subject_id.as_str().to_string(),
            attestor_id.as_str().to_string(),
        );
        if self.seen_tx_subject_attestor.contains(&dedup_key) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate reputation attestation for transaction '{}' (subject='{}', attestor='{}')",
                    attestation.transaction_id, subject_id, attestor_id
                ),
            });
        }

        // 7b. Hard memory & per-subject cardinality caps (`RT-35`).
        if self.attestations.len() >= self.capacity_limits.max_attestations_total
            || self.seen_attestation_ids.len() >= self.capacity_limits.max_attestations_total
            || self.seen_tx_subject_attestor.len() >= self.capacity_limits.max_attestations_total
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::attestations".to_string(),
                limit: self.capacity_limits.max_attestations_total,
            });
        }
        if !self.settlement_edges.contains_key(&receipt.transaction_id)
            && self.settlement_edges.len() >= self.capacity_limits.max_attestations_total
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::settlement_edges".to_string(),
                limit: self.capacity_limits.max_attestations_total,
            });
        }
        let subject_att_count = self
            .attestations_per_subject
            .get(subject_id.as_str())
            .copied()
            .unwrap_or(0);
        if subject_att_count >= self.capacity_limits.max_attestations_per_subject {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::attestations_per_subject".to_string(),
                limit: self.capacity_limits.max_attestations_per_subject,
            });
        }

        // 8. Verify attestation Ed25519 signature against pinned KYA key with Erc8004ReputationAttestation typ.
        attestation.verify_signature(&pinned_attestor_vk)?;

        // 9. Mint complete-mediation capability witness via Stage 2 Verified Kernel (SOTA-01, RT-29).
        let witness = decide_reputation_mutation(
            subject_id.clone(),
            &subject_company,
            Some((attestor_id.clone(), &attestor_company)),
            true,
            has_security_quarantine_tag,
            false,
            subject_already_quarantined,
        )
        .map_err(|err_class| match err_class {
            KernelErrorClass::InvalidPolicy => WebMcpGateError::ReputationIntegrityViolation {
                reason: if has_security_quarantine_tag {
                    "counterparty ReputationAttestation must not carry SecurityViolation* quarantine tags (reserved strictly for gate-signed SignedSecuritySlash)".to_string()
                } else {
                    format!(
                        "same-company self-dealing rejected: subject '{subject_id}' and attestor '{attestor_id}' share company_id '{subject_company}'"
                    )
                },
            },
            other => other.into_gate_error(subject_id.as_str()),
        })?;

        self.commit_verified_attestation(witness, attestation, receipt, dedup_key);
        Ok(())
    }

    /// Verifies and records a gate-signed [`SignedSecuritySlash`] (`JwsArtifactTyp::WebMcpSecuritySlash`)
    /// against `self.trusted_gate_verifying_keys`, permanently quarantining `subject_agent_id`
    /// (`score = 0, quarantined = true`) across all ownership epochs (`RT-05`, `RT-06`, `RT-29`, `SOTA-01`).
    pub fn record_security_slash(
        &mut self,
        slash: impl Borrow<SignedSecuritySlash>,
    ) -> Result<(), WebMcpGateError> {
        self.record_signed_security_slash(slash.borrow())
    }

    /// Explicit reference-taking entrypoint for recording a gate-verified [`SignedSecuritySlash`] (`RT-29`).
    pub fn record_signed_security_slash(
        &mut self,
        slash: &SignedSecuritySlash,
    ) -> Result<(), WebMcpGateError> {
        let subject_id = PrincipalId::parse(&slash.subject_agent_id)?;
        validate_strict_ascii_token("SlashId", &slash.slash_id)?;
        validate_strict_ascii_token("EvidenceHash", &slash.evidence_hash)?;
        validate_strict_ascii_token("GateSignerKid", &slash.gate_signer_kid)?;

        if self.trusted_gate_verifying_keys.is_empty() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "ReputationLedger has zero trusted_gate_verifying_keys configured for SignedSecuritySlash"
                    .to_string(),
            ));
        }
        let gate_vk = self
            .trusted_gate_verifying_keys
            .get(&slash.gate_signer_kid)
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "untrusted SignedSecuritySlash gate_signer_kid '{}'",
                    slash.gate_signer_kid
                ))
            })?;

        slash.verify_signature(gate_vk)?;

        let dedup_key = (
            subject_id.as_str().to_string(),
            slash.tag,
            slash.evidence_hash.clone(),
        );
        if self.seen_slash_keys.contains(&dedup_key) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate security slash for '{}' ({:?}, evidence='{}')",
                    subject_id, slash.tag, slash.evidence_hash
                ),
            });
        }
        if self.security_slashes.len() >= self.capacity_limits.max_security_slashes
            || self.seen_slash_keys.len() >= self.capacity_limits.max_security_slashes
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::security_slashes".to_string(),
                limit: self.capacity_limits.max_security_slashes,
            });
        }

        let fallback_company = CompanyId::parse("unregistered-slashed-principal")?;
        let subject_company = match self.bindings.get(subject_id.as_str()) {
            Some(binding) => {
                if slash.subject_owner_epoch != binding.principal_owner_epoch {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "SignedSecuritySlash subject_owner_epoch ({}) != active principal_owner_epoch ({}) for '{}'",
                            slash.subject_owner_epoch, binding.principal_owner_epoch, subject_id
                        ),
                    });
                }
                binding.company_id()?
            }
            None => fallback_company,
        };

        let witness = decide_reputation_mutation(
            subject_id.clone(),
            &subject_company,
            None,
            true,
            slash.tag.is_security_quarantine_tag(),
            false,
            self.is_principal_quarantined(&subject_id),
        )
        .map_err(|err_class| match err_class {
            KernelErrorClass::InvalidPolicy => WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "gate security slash requires a security quarantine tag, got {:?}",
                    slash.tag
                ),
            },
            other => other.into_gate_error(subject_id.as_str()),
        })?;

        let record = SecurityIncidentSlash {
            subject_agent_id: subject_id.into_inner(),
            subject_owner_epoch: slash.subject_owner_epoch,
            tag: slash.tag,
            evidence_hash: slash.evidence_hash.clone(),
            occurred_at_unix: slash.occurred_at_unix,
            slash_id: Some(slash.slash_id.clone()),
            gate_signer_kid: Some(slash.gate_signer_kid.clone()),
            gate_detached_jws: Some(slash.gate_detached_jws.clone()),
        };
        self.commit_verified_security_slash(witness, record, dedup_key);
        Ok(())
    }

    /// Seals a [`SignedSecuritySlash`] with `gate_signer` (`JwsArtifactTyp::WebMcpSecuritySlash`)
    /// using the subject's active `principal_owner_epoch` (or `0` if unregistered) and records it
    /// via [`Self::record_signed_security_slash`].
    pub fn record_gate_signed_security_slash(
        &mut self,
        slash_id: impl Into<String>,
        subject_agent_id: &str,
        tag: ReputationTag,
        evidence_hash: &str,
        occurred_at_unix: u64,
        gate_signer: &Ed25519Identity,
    ) -> Result<SignedSecuritySlash, WebMcpGateError> {
        let subject_pid = PrincipalId::parse(subject_agent_id)?;
        let active_epoch = self
            .bindings
            .get(subject_pid.as_str())
            .map_or(0, |b| b.principal_owner_epoch);
        let signed = SignedSecuritySlash::seal_and_sign(
            slash_id,
            subject_pid.into_inner(),
            active_epoch,
            tag,
            evidence_hash,
            occurred_at_unix,
            gate_signer,
        )?;
        self.record_signed_security_slash(&signed)?;
        Ok(signed)
    }

    /// Legacy unsigned `v0.3.0` slash entrypoint: validates canonical identifiers (`RT-06`) and
    /// unconditionally fails closed via [`crate::verified_kernel::decide_reputation_mutation`]
    /// (`Err(WebMcpGateError::UnverifiedReceiptRejected(...))`) because all `v0.4.0` security
    /// quarantine slashes MUST carry a gate Ed25519 signature (`RT-05`, `RT-29`).
    pub fn record_security_incident_slash(
        &mut self,
        subject_agent_id: &str,
        tag: ReputationTag,
        evidence_hash: &str,
        _occurred_at_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let subject_id = PrincipalId::parse(subject_agent_id)?;
        validate_strict_ascii_token("EvidenceHash", evidence_hash)?;
        if !tag.is_security_quarantine_tag() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "security slash requires a security quarantine tag (SecurityViolationRugPull or SecurityViolationInjection), got {tag:?}"
                ),
            });
        }
        let fallback_company = CompanyId::parse("unregistered-slashed-principal")?;
        let witness_res = decide_reputation_mutation(
            subject_id.clone(),
            &fallback_company,
            None,
            false,
            tag.is_security_quarantine_tag(),
            false,
            self.is_principal_quarantined(&subject_id),
        );
        match witness_res {
            Ok(_) => Err(WebMcpGateError::UnverifiedReceiptRejected(
                "unsigned record_security_incident_slash is disabled in v0.4.0; submit SignedSecuritySlash via record_security_slash"
                    .to_string(),
            )),
            Err(err_class) => Err(err_class.into_gate_error(
                "unsigned record_security_incident_slash rejected; submit gate-signed SignedSecuritySlash via record_security_slash",
            )),
        }
    }

    /// Returns all recorded verified attestations in insertion order.
    #[must_use]
    pub fn attestations(&self) -> &[ReputationAttestation] {
        &self.attestations
    }

    /// Returns all recorded gate-verified security slashes.
    #[must_use]
    pub fn security_slashes(&self) -> &[SecurityIncidentSlash] {
        &self.security_slashes
    }

    /// Runs bounded depth-limited simple-cycle DFS (`2 <= k <= 6`) from `subject_node` over a
    /// `30d`-window-aggregated directed graph (`outgoing`), enforcing $O(V + E)$ iterative
    /// directed 2-core peeling, `25%` flow conservation (`min_edge_flow * 10_000 >= max_edge_flow * 7_500`),
    /// reverse-BFS reachability pruning, direct binary-search cycle closure, per-vertex branching
    /// caps, and a shared total DFS step budget (`RT-29`, `RT-35`).
    fn search_window_flow_conserving_cycles<'a>(
        subject_node: &'a str,
        outgoing: &BTreeMap<&'a str, Vec<(&'a str, u128)>>,
        pair_txs: &BTreeMap<(&'a str, &'a str), Vec<&'a str>>,
        cycles: &mut BTreeSet<Vec<String>>,
        circular_tx_ids: &mut BTreeSet<String>,
        total_dfs_steps: &mut usize,
    ) {
        if *total_dfs_steps >= MAX_WASH_TOTAL_DFS_STEPS
            || cycles.len() >= MAX_REPORTED_WASH_CYCLES
            || !outgoing.contains_key(subject_node)
        {
            return;
        }

        // 0. O(V + E) iterative directed 2-core pruning eliminates all trees/DAG leaves & roots.
        let (core_out, core_rev) = prune_directed_2_core(outgoing);
        if !core_out.contains_key(subject_node) || !core_rev.contains_key(subject_node) {
            return;
        }

        // 1. O(V + E) reverse BFS from `subject_node` up to depth `MAX_WASH_CYCLE_LEN - 1` (5).
        let max_rev_depth = MAX_WASH_CYCLE_LEN.saturating_sub(1);
        let mut dist_to_subject: BTreeMap<&'a str, usize> = BTreeMap::new();
        let mut queue: VecDeque<(&'a str, usize)> = VecDeque::new();
        if let Some(preds) = core_rev.get(subject_node) {
            for &pred in preds {
                if pred != subject_node && !dist_to_subject.contains_key(pred) {
                    dist_to_subject.insert(pred, 1);
                    queue.push_back((pred, 1));
                }
            }
        }
        while let Some((curr, dist)) = queue.pop_front() {
            if dist >= max_rev_depth {
                continue;
            }
            if let Some(preds) = core_rev.get(curr) {
                let next_dist = dist.saturating_add(1);
                for &pred in preds {
                    if pred != subject_node && !dist_to_subject.contains_key(pred) {
                        dist_to_subject.insert(pred, next_dist);
                        queue.push_back((pred, next_dist));
                    }
                }
            }
        }
        if dist_to_subject.is_empty() {
            return;
        }

        // 2. Flow-band-pruned, branch-capped depth-limited forward DFS (`2 <= k <= 6`).
        struct DfsCtx<'b, 'a> {
            subject_node: &'a str,
            outgoing: &'b BTreeMap<&'a str, Vec<(&'a str, u128)>>,
            dist_to_subject: &'b BTreeMap<&'a str, usize>,
            pair_txs: &'b BTreeMap<(&'a str, &'a str), Vec<&'a str>>,
            cycles: &'b mut BTreeSet<Vec<String>>,
            circular_tx_ids: &'b mut BTreeSet<String>,
            window_steps: usize,
            total_steps: &'b mut usize,
        }

        fn record_cycle<'a>(ctx: &mut DfsCtx<'_, 'a>, path: &[&'a str]) {
            ctx.cycles.insert(canonicalize_cycle(path));
            let len = path.len();
            for idx in 0..len {
                if let (Some(&u), Some(&v)) = (path.get(idx), path.get((idx + 1) % len))
                    && let Some(tx_list) = ctx.pair_txs.get(&(u, v))
                {
                    for &tx_id in tx_list {
                        ctx.circular_tx_ids.insert(tx_id.to_string());
                    }
                }
            }
        }

        fn dfs_visit<'a>(
            ctx: &mut DfsCtx<'_, 'a>,
            curr: &'a str,
            path: &mut Vec<&'a str>,
            visited: &mut BTreeSet<&'a str>,
            min_flow: u128,
            max_flow: u128,
        ) {
            if ctx.window_steps >= MAX_WASH_DFS_STEPS_PER_WINDOW
                || *ctx.total_steps >= MAX_WASH_TOTAL_DFS_STEPS
                || ctx.cycles.len() >= MAX_REPORTED_WASH_CYCLES
            {
                return;
            }
            let depth = path.len(); // 1..=MAX_WASH_CYCLE_LEN
            let Some(neighbors) = ctx.outgoing.get(curr) else {
                return;
            };

            // Direct O(log deg+(curr)) closing-edge lookup so high out-degree decoys never hide a closing arc.
            if depth >= 2
                && let Ok(pos) = neighbors.binary_search_by_key(&ctx.subject_node, |&(n, _)| n)
                && let Some(&(_, close_flow)) = neighbors.get(pos)
            {
                ctx.window_steps = ctx.window_steps.saturating_add(1);
                *ctx.total_steps = ctx.total_steps.saturating_add(1);
                if close_flow > 0 {
                    let close_min = min_flow.min(close_flow);
                    let close_max = max_flow.max(close_flow);
                    if flows_within_conservation_tolerance(close_min, close_max) {
                        record_cycle(ctx, path);
                    }
                }
            }

            if depth >= MAX_WASH_CYCLE_LEN || ctx.cycles.len() >= MAX_REPORTED_WASH_CYCLES {
                return;
            }

            let remaining_hops = MAX_WASH_CYCLE_LEN.saturating_sub(depth);
            let mut viable_children: Vec<(&'a str, u128, u128, u128)> = Vec::new();

            for &(next, edge_flow) in neighbors {
                if ctx.window_steps >= MAX_WASH_DFS_STEPS_PER_WINDOW
                    || *ctx.total_steps >= MAX_WASH_TOTAL_DFS_STEPS
                {
                    break;
                }
                ctx.window_steps = ctx.window_steps.saturating_add(1);
                *ctx.total_steps = ctx.total_steps.saturating_add(1);

                if next == curr
                    || next == ctx.subject_node
                    || edge_flow == 0
                    || visited.contains(next)
                {
                    continue;
                }
                let reachable = ctx
                    .dist_to_subject
                    .get(next)
                    .is_some_and(|&d| d <= remaining_hops);
                if !reachable {
                    continue;
                }
                let new_min = if depth == 1 {
                    edge_flow
                } else {
                    min_flow.min(edge_flow)
                };
                let new_max = if depth == 1 {
                    edge_flow
                } else {
                    max_flow.max(edge_flow)
                };
                if !flows_within_conservation_tolerance(new_min, new_max) {
                    continue;
                }
                viable_children.push((next, edge_flow, new_min, new_max));
            }

            // Sort deterministically by descending flow magnitude then canonical ID so $10.01 decoys
            // cannot crowd out high-value wash edges when `viable_children.len() > MAX_WASH_DFS_BRANCH_FACTOR`.
            viable_children.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

            for (next, _edge_flow, new_min, new_max) in
                viable_children.into_iter().take(MAX_WASH_DFS_BRANCH_FACTOR)
            {
                if ctx.window_steps >= MAX_WASH_DFS_STEPS_PER_WINDOW
                    || *ctx.total_steps >= MAX_WASH_TOTAL_DFS_STEPS
                    || ctx.cycles.len() >= MAX_REPORTED_WASH_CYCLES
                {
                    break;
                }
                visited.insert(next);
                path.push(next);
                dfs_visit(ctx, next, path, visited, new_min, new_max);
                path.pop();
                visited.remove(next);
            }
        }

        let mut path = Vec::with_capacity(MAX_WASH_CYCLE_LEN);
        path.push(subject_node);
        let mut visited = BTreeSet::new();
        visited.insert(subject_node);
        let mut ctx = DfsCtx {
            subject_node,
            outgoing: &core_out,
            dist_to_subject: &dist_to_subject,
            pair_txs,
            cycles,
            circular_tx_ids,
            window_steps: 0,
            total_steps: total_dfs_steps,
        };
        dfs_visit(&mut ctx, subject_node, &mut path, &mut visited, 0, 0);
    }

    /// Detects simple flow-conserving wash-trading cycles of length `2 <= k <= 6` involving
    /// `subject_agent_id` across all epochs `<= subject_owner_epoch` (preventing epoch-bump debt
    /// laundering), aggregating split parallel edges `(A -> B)` over rolling `30d` (`2_592_000s`)
    /// windows in normalized micro-USD (catching cross-currency `USD <-> USDC` rings, `RT-29`).
    ///
    /// Returns `(canonical_cycles, circular_transaction_ids)`.
    fn detect_wash_trading_for_agent(
        &self,
        subject_agent_id: &PrincipalId,
        subject_owner_epoch: u64,
    ) -> (Vec<Vec<String>>, BTreeSet<String>) {
        let subject_str = subject_agent_id.as_str();
        let subject_company = self
            .bindings
            .get(subject_str)
            .map(|b| b.principal_company_id.as_str());

        let active_edges: Vec<(&SettlementEdge, WashCurrencyBucket, u128)> = self
            .settlement_edges
            .values()
            .filter_map(|edge| {
                let buyer_ok = edge.buyer_agent_id != subject_str
                    || edge.buyer_owner_epoch.unwrap_or(0) <= subject_owner_epoch;
                let seller_ok = edge.seller_agent_id != subject_str
                    || edge.seller_owner_epoch.unwrap_or(0) <= subject_owner_epoch;
                if !buyer_ok || !seller_ok {
                    return None;
                }
                let code = CurrencyCode::from_str(&edge.currency).ok()?;
                let micro = settlement_to_micro_usd(edge.amount_minor, code);
                if micro == 0 {
                    return None;
                }
                Some((edge, WashCurrencyBucket::from_currency(code), micro))
            })
            .collect();

        let mut cycles: BTreeSet<Vec<String>> = BTreeSet::new();
        let mut circular_tx_ids: BTreeSet<String> = BTreeSet::new();
        let mut total_dfs_steps: usize = 0;

        let mut by_bucket: BTreeMap<WashCurrencyBucket, Vec<(&SettlementEdge, u128)>> =
            BTreeMap::new();
        for (edge, bucket, micro) in active_edges {
            by_bucket.entry(bucket).or_default().push((edge, micro));
        }

        let has_multi_agent_companies = {
            let mut seen_cos: BTreeSet<&str> = BTreeSet::new();
            self.bindings
                .values()
                .any(|b| !seen_cos.insert(b.principal_company_id.as_str()))
        };

        for bucket_edges in by_bucket.values() {
            let mut min_t = u64::MAX;
            let mut max_t = 0_u64;
            let mut incident_times: BTreeSet<u64> = BTreeSet::new();
            let mut all_times: BTreeSet<u64> = BTreeSet::new();

            for &(edge, _) in bucket_edges {
                min_t = min_t.min(edge.settled_at_unix);
                max_t = max_t.max(edge.settled_at_unix);
                all_times.insert(edge.settled_at_unix);
                let is_incident = edge.buyer_agent_id == subject_str
                    || edge.seller_agent_id == subject_str
                    || subject_company.is_some_and(|co| {
                        let b_co = self
                            .bindings
                            .get(edge.buyer_agent_id.as_str())
                            .map(|b| b.principal_company_id.as_str());
                        let s_co = self
                            .bindings
                            .get(edge.seller_agent_id.as_str())
                            .map(|b| b.principal_company_id.as_str());
                        b_co == Some(co) || s_co == Some(co)
                    });
                if is_incident {
                    incident_times.insert(edge.settled_at_unix);
                }
            }
            if incident_times.is_empty() {
                continue;
            }

            // Select deterministic rolling 30d window anchors `[win_start, win_end]`.
            let window_ends: Vec<u64> = if max_t.saturating_sub(min_t) <= WASH_ROLLING_WINDOW_SECS {
                vec![max_t]
            } else {
                let candidates: Vec<u64> = all_times
                    .into_iter()
                    .filter(|&t_end| {
                        let win_start = t_end.saturating_sub(WASH_ROLLING_WINDOW_SECS);
                        incident_times.range(win_start..=t_end).next().is_some()
                    })
                    .collect();
                if candidates.len() <= MAX_WASH_WINDOW_ANCHORS {
                    candidates
                } else {
                    candidates[candidates.len() - MAX_WASH_WINDOW_ANCHORS..].to_vec()
                }
            };

            for win_end in window_ends {
                let win_start = win_end.saturating_sub(WASH_ROLLING_WINDOW_SECS);
                let mut agg_flow: BTreeMap<(&str, &str), u128> = BTreeMap::new();
                let mut pair_txs: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();

                for &(edge, micro) in bucket_edges {
                    if edge.settled_at_unix < win_start || edge.settled_at_unix > win_end {
                        continue;
                    }
                    let u = edge.buyer_agent_id.as_str();
                    let v = edge.seller_agent_id.as_str();
                    if u == v {
                        continue;
                    }
                    let flow_slot = agg_flow.entry((u, v)).or_insert(0);
                    *flow_slot = flow_slot.saturating_add(micro);
                    pair_txs
                        .entry((u, v))
                        .or_default()
                        .push(edge.transaction_id.as_str());
                }

                let mut outgoing: BTreeMap<&str, Vec<(&str, u128)>> = BTreeMap::new();
                for (&(u, v), &flow) in &agg_flow {
                    outgoing.entry(u).or_default().push((v, flow));
                }

                Self::search_window_flow_conserving_cycles(
                    subject_str,
                    &outgoing,
                    &pair_txs,
                    &mut cycles,
                    &mut circular_tx_ids,
                    &mut total_dfs_steps,
                );

                // Defense-in-depth: also detect multi-principal same-company wash rings
                // (`co_a(a1) -> co_b(b1) -> co_a(a2)`).
                if has_multi_agent_companies && let Some(subj_co) = subject_company {
                    let mut co_agg_flow: BTreeMap<(&str, &str), u128> = BTreeMap::new();
                    let mut co_pair_txs: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
                    for &(edge, micro) in bucket_edges {
                        if edge.settled_at_unix < win_start || edge.settled_at_unix > win_end {
                            continue;
                        }
                        let u_co = self
                            .bindings
                            .get(edge.buyer_agent_id.as_str())
                            .map_or(edge.buyer_agent_id.as_str(), |b| {
                                b.principal_company_id.as_str()
                            });
                        let v_co = self
                            .bindings
                            .get(edge.seller_agent_id.as_str())
                            .map_or(edge.seller_agent_id.as_str(), |b| {
                                b.principal_company_id.as_str()
                            });
                        if u_co == v_co {
                            continue;
                        }
                        let flow_slot = co_agg_flow.entry((u_co, v_co)).or_insert(0);
                        *flow_slot = flow_slot.saturating_add(micro);
                        co_pair_txs
                            .entry((u_co, v_co))
                            .or_default()
                            .push(edge.transaction_id.as_str());
                    }
                    let mut co_out: BTreeMap<&str, Vec<(&str, u128)>> = BTreeMap::new();
                    for (&(u_co, v_co), &flow) in &co_agg_flow {
                        co_out.entry(u_co).or_default().push((v_co, flow));
                    }
                    Self::search_window_flow_conserving_cycles(
                        subj_co,
                        &co_out,
                        &co_pair_txs,
                        &mut cycles,
                        &mut circular_tx_ids,
                        &mut total_dfs_steps,
                    );
                }
            }
        }

        (cycles.into_iter().collect(), circular_tx_ids)
    }

    /// Computes the **`SOTA-12` Anduin / TraceRank Dinic Max-Flow Min-Cut** Sybil trust cap
    /// (`0..=100` positive score points above `base_prior_score()`) for `subject` as of `now_unix`
    /// (`arXiv:2611.05586`, `RT-29`).
    ///
    /// - Connects super-source `S` (`node 0`) to verified, non-revoked, non-quarantined, non-wash
    ///   anchor companies (`C != subject_company`) with capacity proportional to their KYA tier
    ///   ([`KyaVerificationTier::anchor_flow_capacity_micro_usd`]; `0` for `Unverified`).
    /// - Sizes directed company-level settlement edges by verified, non-wash, non-disputed
    ///   settlement volume (`>= $10.00` / [`MIN_TRUST_SETTLEMENT_MICRO_USD`]) within the rolling
    ///   `30d` window `[now_unix - 2_592_000, now_unix]`, capped per company-pair at
    ///   [`MAX_COMPANY_PAIR_FLOW_MICRO_USD`].
    /// - Ensures isolated sockpuppet clusters with zero flow from verified anchors earn **`0`**
    ///   positive reputation gain above their base prior.
    #[must_use]
    pub fn compute_max_flow_trust_cap(&self, subject: &PrincipalId, now_unix: u64) -> u32 {
        if self.settlement_edges.is_empty()
            || self.is_principal_revoked(subject)
            || self.is_principal_quarantined(subject)
        {
            return 0;
        }
        let Some(subject_binding) = self.bindings.get(subject.as_str()) else {
            return 0;
        };
        let sink_company = subject_binding.principal_company_id.as_str();

        // 1. Identify all wash-flagged principals and circular transaction IDs across the ledger.
        //    Pre-prune via O(V + E) directed 2-core over agent & company settlement graphs (`RT-35`)
        //    so idle registered principals or pure DAG buyers/sellers never invoke wash DFS!
        let mut global_agent_adj: BTreeMap<&str, Vec<(&str, u128)>> = BTreeMap::new();
        let mut global_company_adj: BTreeMap<&str, Vec<(&str, u128)>> = BTreeMap::new();
        for edge in self.settlement_edges.values() {
            if edge.amount_minor == 0 || edge.buyer_agent_id == edge.seller_agent_id {
                continue;
            }
            global_agent_adj
                .entry(edge.buyer_agent_id.as_str())
                .or_default()
                .push((edge.seller_agent_id.as_str(), 1));
            let u_co = self
                .bindings
                .get(edge.buyer_agent_id.as_str())
                .map_or(edge.buyer_agent_id.as_str(), |b| {
                    b.principal_company_id.as_str()
                });
            let v_co = self
                .bindings
                .get(edge.seller_agent_id.as_str())
                .map_or(edge.seller_agent_id.as_str(), |b| {
                    b.principal_company_id.as_str()
                });
            if u_co != v_co {
                global_company_adj.entry(u_co).or_default().push((v_co, 1));
            }
        }
        let (agent_2core, _) = prune_directed_2_core(&global_agent_adj);
        let (company_2core, _) = prune_directed_2_core(&global_company_adj);

        let mut wash_flagged_principals: BTreeSet<&str> = BTreeSet::new();
        let mut all_circular_tx_ids: BTreeSet<String> = BTreeSet::new();
        for (aid, binding) in &self.bindings {
            let in_2core = agent_2core.contains_key(aid.as_str())
                || company_2core.contains_key(binding.principal_company_id.as_str());
            if !in_2core {
                continue;
            }
            if let Ok(pid) = PrincipalId::parse(aid) {
                let (cyc, txs) =
                    self.detect_wash_trading_for_agent(&pid, binding.principal_owner_epoch);
                if !cyc.is_empty() {
                    wash_flagged_principals.insert(aid.as_str());
                    all_circular_tx_ids.extend(txs);
                }
            }
        }
        if wash_flagged_principals.contains(subject.as_str()) {
            return 0;
        }

        // Exclude transactions carrying negative tags (`SlaBreach`, `DisputeLost`) or negative
        // ratings (`< 5000 bps`) from transmitting positive trust flow downstream.
        let mut negative_tainted_txs: BTreeSet<&str> = BTreeSet::new();
        for att in &self.attestations {
            if att.rating_bps < NEUTRAL_RATING_BPS || att.tags.iter().any(|t| t.is_negative()) {
                negative_tainted_txs.insert(att.transaction_id.as_str());
            }
        }

        // 2. Collect anchor capacities per company (`C != sink_company`) and all company vertices.
        let mut company_set: BTreeSet<&str> = BTreeSet::new();
        company_set.insert(sink_company);
        let mut company_anchor_cap: BTreeMap<&str, u128> = BTreeMap::new();

        for (aid, binding) in &self.bindings {
            let co = binding.principal_company_id.as_str();
            company_set.insert(co);
            if co == sink_company || wash_flagged_principals.contains(aid.as_str()) {
                continue;
            }
            let Ok(pid) = PrincipalId::parse(aid) else {
                continue;
            };
            if self.is_principal_revoked(&pid) || self.is_principal_quarantined(&pid) {
                continue;
            }
            let tier_cap = binding.kya_tier.anchor_flow_capacity_micro_usd();
            if tier_cap > 0 {
                let slot = company_anchor_cap.entry(co).or_insert(0);
                if tier_cap > *slot {
                    *slot = tier_cap;
                }
            }
        }
        if company_anchor_cap.is_empty() {
            return 0;
        }

        // 3. Aggregate verified, non-wash, non-disputed directed trust-flow capacities >= $10.00
        //    within the active 30d rolling window, capped per `(from_company, to_company)` pair.
        let win_start = now_unix.saturating_sub(WASH_ROLLING_WINDOW_SECS);
        let mut pair_caps: BTreeMap<(&str, &str), u128> = BTreeMap::new();

        for edge in self.settlement_edges.values() {
            if all_circular_tx_ids.contains(&edge.transaction_id)
                || negative_tainted_txs.contains(edge.transaction_id.as_str())
            {
                continue;
            }
            if now_unix > 0
                && edge.settled_at_unix > 0
                && (edge.settled_at_unix > now_unix || edge.settled_at_unix < win_start)
            {
                continue;
            }
            let (Some(buyer_b), Some(seller_b)) = (
                self.bindings.get(edge.buyer_agent_id.as_str()),
                self.bindings.get(edge.seller_agent_id.as_str()),
            ) else {
                continue;
            };
            if edge.buyer_owner_epoch != Some(buyer_b.principal_owner_epoch)
                || edge.seller_owner_epoch != Some(seller_b.principal_owner_epoch)
            {
                continue;
            }
            let (Ok(buyer_pid), Ok(seller_pid)) = (
                PrincipalId::parse(&edge.buyer_agent_id),
                PrincipalId::parse(&edge.seller_agent_id),
            ) else {
                continue;
            };
            if self.is_principal_revoked(&buyer_pid)
                || self.is_principal_quarantined(&buyer_pid)
                || self.is_principal_revoked(&seller_pid)
                || self.is_principal_quarantined(&seller_pid)
            {
                continue;
            }
            let buyer_co = buyer_b.principal_company_id.as_str();
            let seller_co = seller_b.principal_company_id.as_str();
            if buyer_co == seller_co {
                continue;
            }
            let Ok(code) = CurrencyCode::from_str(&edge.currency) else {
                continue;
            };
            let micro_usd = settlement_to_micro_usd(edge.amount_minor, code);
            if micro_usd < MIN_TRUST_SETTLEMENT_MICRO_USD {
                continue;
            }
            company_set.insert(buyer_co);
            company_set.insert(seller_co);
            let slot = pair_caps.entry((buyer_co, seller_co)).or_insert(0);
            *slot = slot
                .saturating_add(micro_usd)
                .min(MAX_COMPANY_PAIR_FLOW_MICRO_USD);
        }

        // Bilateral Buyer-role trust flow: when a verified non-wash Seller explicitly signs a
        // positive `ReputationRole::Buyer` attestation (`rating_bps > 5000`, zero negative tags)
        // on a `>= $10.00` settlement, trust flows `seller_company -> buyer_company`.
        for att in &self.attestations {
            if att.subject_role != ReputationRole::Buyer
                || att.rating_bps <= NEUTRAL_RATING_BPS
                || att.tags.iter().any(|t| t.is_negative())
                || all_circular_tx_ids.contains(&att.transaction_id)
                || negative_tainted_txs.contains(att.transaction_id.as_str())
            {
                continue;
            }
            if now_unix > 0 && (att.issued_at_unix > now_unix || att.issued_at_unix < win_start) {
                continue;
            }
            let (Some(buyer_b), Some(seller_b)) = (
                self.bindings.get(att.subject_agent_id.as_str()),
                self.bindings.get(att.attestor_agent_id.as_str()),
            ) else {
                continue;
            };
            if att.subject_owner_epoch != buyer_b.principal_owner_epoch {
                continue;
            }
            let (Ok(buyer_pid), Ok(seller_pid)) = (
                PrincipalId::parse(&att.subject_agent_id),
                PrincipalId::parse(&att.attestor_agent_id),
            ) else {
                continue;
            };
            if self.is_principal_revoked(&buyer_pid)
                || self.is_principal_quarantined(&buyer_pid)
                || self.is_principal_revoked(&seller_pid)
                || self.is_principal_quarantined(&seller_pid)
            {
                continue;
            }
            let buyer_co = buyer_b.principal_company_id.as_str();
            let seller_co = seller_b.principal_company_id.as_str();
            if buyer_co == seller_co {
                continue;
            }
            let Ok(code) = CurrencyCode::from_str(&att.currency) else {
                continue;
            };
            let micro_usd = settlement_to_micro_usd(att.settlement_amount_minor, code);
            if micro_usd < MIN_TRUST_SETTLEMENT_MICRO_USD {
                continue;
            }
            company_set.insert(buyer_co);
            company_set.insert(seller_co);
            let slot = pair_caps.entry((seller_co, buyer_co)).or_insert(0);
            *slot = slot
                .saturating_add(micro_usd)
                .min(MAX_COMPANY_PAIR_FLOW_MICRO_USD);
        }

        if pair_caps.is_empty() {
            return 0;
        }

        // 4. Deterministic BTreeMap node indexing (`0 = SuperSource S`, `1..=N` sorted companies).
        let mut company_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
        for (offset, &co) in company_set.iter().enumerate() {
            company_to_idx.insert(co, offset + 1);
        }
        let Some(&sink_idx) = company_to_idx.get(sink_company) else {
            return 0;
        };

        let mut dinic = DinicMaxFlow::with_nodes(company_set.len() + 1);
        for (&co, &cap) in &company_anchor_cap {
            if let Some(&co_idx) = company_to_idx.get(co) {
                dinic.add_directed_edge(0, co_idx, cap);
            }
        }
        for (&(u_co, v_co), &cap) in &pair_caps {
            if let (Some(&u_idx), Some(&v_idx)) =
                (company_to_idx.get(u_co), company_to_idx.get(v_co))
            {
                dinic.add_directed_edge(u_idx, v_idx, cap);
            }
        }

        let max_flow_micro_usd = dinic.max_flow(0, sink_idx);
        let flow_points = (max_flow_micro_usd / FLOW_PER_POINT_USD_MICRO).min(100);
        u32::try_from(flow_points).unwrap_or(100)
    }

    fn latest_observed_unix(&self) -> u64 {
        let max_att = self
            .attestations
            .iter()
            .map(|a| a.issued_at_unix)
            .max()
            .unwrap_or(0);
        let max_edge = self
            .settlement_edges
            .values()
            .map(|e| e.settled_at_unix)
            .max()
            .unwrap_or(0);
        max_att.max(max_edge)
    }

    /// Fallible canonical reputation evaluation validating `agent_id` via [`PrincipalId::parse`]
    /// fail-closed (`Err(WebMcpGateError::CanonicalIdentifierInvalid)`) before computing the
    /// deterministic [`ReputationScoreBreakdown`] (`RT-06`, `RT-29`).
    pub fn evaluate_agent_reputation(
        &self,
        agent_id: &str,
    ) -> Result<ReputationScoreBreakdown, WebMcpGateError> {
        let principal = PrincipalId::parse(agent_id)?;
        Ok(self.compute_principal_score_breakdown(&principal))
    }

    /// Alias for [`Self::evaluate_agent_reputation`] returning `Err(CanonicalIdentifierInvalid)` on
    /// non-canonical `agent_id` inputs (`RT-06`).
    pub fn try_compute_score_breakdown(
        &self,
        agent_id: &str,
    ) -> Result<ReputationScoreBreakdown, WebMcpGateError> {
        self.evaluate_agent_reputation(agent_id)
    }

    /// Computes the deterministic [`ReputationScoreBreakdown`] for an already-validated
    /// [`PrincipalId`] using [`crate::verified_kernel::compute_bounded_reputation_score`] (`RT-29`).
    #[must_use]
    pub fn compute_principal_score_breakdown(
        &self,
        principal: &PrincipalId,
    ) -> ReputationScoreBreakdown {
        let agent_str = principal.as_str();
        let binding = self.bindings.get(agent_str);
        let owner_epoch = binding.map_or(0, |b| b.principal_owner_epoch);
        let kya_tier = binding.map_or(KyaVerificationTier::Unverified, |b| b.kya_tier);
        let revoked = self.is_principal_revoked(principal);

        let (wash_trading_cycles, circular_tx_ids) =
            self.detect_wash_trading_for_agent(principal, owner_epoch);
        let wash_trading_flagged = !wash_trading_cycles.is_empty();

        let mut subject_attestations: Vec<&ReputationAttestation> = self
            .attestations
            .iter()
            .filter(|att| att.subject_agent_id == agent_str)
            .collect();
        subject_attestations.sort_by(|a, b| {
            a.issued_at_unix
                .cmp(&b.issued_at_unix)
                .then_with(|| a.attestation_id.cmp(&b.attestation_id))
        });

        let mut verified_receipt_txs: BTreeSet<&str> = BTreeSet::new();
        let mut unique_counterparties_set: BTreeSet<&str> = BTreeSet::new();
        let mut pair_counts: BTreeMap<&str, u64> = BTreeMap::new();
        let mut pairwise_damped_count: u64 = 0;

        let mut positive_scaled: i64 = 0;
        let mut negative_rating_scaled: i64 = 0;
        let mut penalty_points: i64 = 0;
        let mut security_incidents: u64 = 0;
        let mut has_gate_security_slash = false;

        for att in subject_attestations {
            let in_current_epoch = att.subject_owner_epoch == owner_epoch;
            let in_active_or_prior_epoch = att.subject_owner_epoch <= owner_epoch;
            // Deduplicate tags into a BTreeSet so repeated tags in a Vec cannot multiply penalties (RT-29).
            let unique_tags: BTreeSet<ReputationTag> = att.tags.iter().copied().collect();

            for &tag in &unique_tags {
                // RT-29: DisputeLost and SlaBreach penalties persist across ALL epochs <= owner_epoch
                // so bad debt can NEVER be laundered via principal ownership transfer!
                if in_active_or_prior_epoch
                    && tag.is_negative()
                    && !tag.is_security_quarantine_tag()
                {
                    penalty_points = penalty_points.saturating_add(tag.penalty_points());
                }
            }

            if in_active_or_prior_epoch && att.rating_bps < NEUTRAL_RATING_BPS {
                // Negative ratings always apply at full weight across all epochs <= owner_epoch.
                let deficit = i64::from(NEUTRAL_RATING_BPS) - i64::from(att.rating_bps);
                negative_rating_scaled =
                    negative_rating_scaled.saturating_add(deficit.saturating_mul(200));
            }

            if !in_current_epoch {
                continue;
            }

            verified_receipt_txs.insert(att.transaction_id.as_str());

            let is_circular = circular_tx_ids.contains(&att.transaction_id);
            let has_negative_tag = unique_tags.iter().any(|t| t.is_negative());

            if att.rating_bps > NEUTRAL_RATING_BPS && !is_circular && !has_negative_tag {
                // RT-29: Enforce >= $10.00 (`10_000_000` micro-USD) settlement floor so $0.01 dust
                // trades cannot farm `unique_counterparties`, HNP multipliers, or positive score!
                let micro_usd = CurrencyCode::from_str(&att.currency).map_or(0, |code| {
                    settlement_to_micro_usd(att.settlement_amount_minor, code)
                });
                if micro_usd < MIN_TRUST_SETTLEMENT_MICRO_USD {
                    continue;
                }

                // Deduplicate counterparty diversity & pairwise Sybil weights by registered company_id.
                let counterparty_bucket = self
                    .bindings
                    .get(att.attestor_agent_id.as_str())
                    .map_or(att.attestor_agent_id.as_str(), |b| {
                        b.principal_company_id.as_str()
                    });
                unique_counterparties_set.insert(counterparty_bucket);
                let count_entry = pair_counts.entry(counterparty_bucket).or_insert(0);
                *count_entry = count_entry.saturating_add(1);
                let occurrence = *count_entry;
                if occurrence >= 2 {
                    pairwise_damped_count = pairwise_damped_count.saturating_add(1);
                }

                let surplus = i64::from(att.rating_bps) - i64::from(NEUTRAL_RATING_BPS);
                let weight_pct = pairwise_sybil_weight_pct(occurrence);
                let contrib = surplus.saturating_mul(weight_pct).saturating_mul(2);
                positive_scaled = positive_scaled.saturating_add(contrib);
            }
        }

        // Apply gate-verified security quarantine slashes across ALL owner_epochs (RT-29).
        for slash in &self.security_slashes {
            if slash.subject_agent_id != agent_str {
                continue;
            }
            if slash.tag.is_security_quarantine_tag() {
                has_gate_security_slash = true;
                security_incidents = security_incidents.saturating_add(1);
                penalty_points = penalty_points.saturating_add(slash.tag.penalty_points());
            }
        }

        if wash_trading_flagged {
            penalty_points = penalty_points.saturating_add(PENALTY_WASH_TRADING);
        }

        let positive_points =
            u32::try_from((positive_scaled / SCORE_UNIT_SCALE).max(0)).unwrap_or(u32::MAX);
        let negative_rating_points =
            u32::try_from((negative_rating_scaled / SCORE_UNIT_SCALE).max(0)).unwrap_or(u32::MAX);
        let penalty_points_u32 = u32::try_from(penalty_points.max(0)).unwrap_or(u32::MAX);

        // SOTA-12: Bound positive reputation gain by Dinic Max-Flow Min-Cut from verified anchors.
        let flow_cap = if positive_points == 0 || has_gate_security_slash || revoked {
            0
        } else {
            self.compute_max_flow_trust_cap(principal, self.latest_observed_unix())
        };

        let kernel_score = compute_bounded_reputation_score(
            kya_tier.base_prior_score(),
            positive_points,
            negative_rating_points,
            penalty_points_u32,
            has_gate_security_slash,
            Some(flow_cap),
        );

        let score = if revoked { 0 } else { kernel_score.score };

        ReputationScoreBreakdown {
            agent_id: agent_str.to_string(),
            owner_epoch,
            score,
            kya_tier,
            verified_receipt_count: u64::try_from(verified_receipt_txs.len()).unwrap_or(u64::MAX),
            unique_counterparties: u64::try_from(unique_counterparties_set.len())
                .unwrap_or(u64::MAX),
            pairwise_damped_count,
            wash_trading_flagged,
            wash_trading_cycles,
            security_incidents,
            quarantined: kernel_score.quarantined,
            revoked,
        }
    }

    /// Computes the deterministic [`ReputationScoreBreakdown`] for `agent_id`.
    ///
    /// Prefer [`Self::evaluate_agent_reputation`] in `v0.4.0` callers to propagate
    /// [`WebMcpGateError::CanonicalIdentifierInvalid`]. If `agent_id` fails [`PrincipalId::parse`]
    /// (e.g. trailing whitespace `"bad-seller "`), this method fails closed by returning a
    /// zero-score (`score = 0, quarantined = true, revoked = true`) hard-blocked breakdown (`RT-06`).
    #[must_use]
    pub fn compute_score_breakdown(&self, agent_id: &str) -> ReputationScoreBreakdown {
        let Ok(principal) = PrincipalId::parse(agent_id) else {
            return ReputationScoreBreakdown {
                agent_id: agent_id.to_string(),
                owner_epoch: 0,
                score: 0,
                kya_tier: KyaVerificationTier::Unverified,
                verified_receipt_count: 0,
                unique_counterparties: 0,
                pairwise_damped_count: 0,
                wash_trading_flagged: false,
                wash_trading_cycles: Vec::new(),
                security_incidents: 0,
                quarantined: true,
                revoked: true,
            };
        };
        self.compute_principal_score_breakdown(&principal)
    }
}

impl<'de> Deserialize<'de> for ReputationLedger {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawReputationLedger {
            #[serde(default, alias = "trusted_gate_verifying_keys")]
            trusted_gate_verifying_keys: BTreeMap<String, [u8; 32]>,
            bindings: BTreeMap<String, AgentPrincipalBinding>,
            #[serde(default, alias = "historical_verifying_keys")]
            historical_verifying_keys: BTreeMap<String, BTreeSet<String>>,
            #[serde(alias = "revoked_registry")]
            revoked_registry: RevokedAgentRegistry,
            attestations: Vec<ReputationAttestation>,
            #[serde(alias = "seen_attestation_ids")]
            seen_attestation_ids: BTreeSet<String>,
            #[serde(alias = "seen_tx_subject_attestor")]
            seen_tx_subject_attestor: BTreeSet<(String, String, String)>,
            #[serde(alias = "settlement_edges")]
            settlement_edges: BTreeMap<String, SettlementEdge>,
            #[serde(alias = "security_slashes")]
            security_slashes: Vec<SecurityIncidentSlash>,
            #[serde(alias = "seen_slash_keys")]
            seen_slash_keys: BTreeSet<(String, ReputationTag, String)>,
        }

        let raw = RawReputationLedger::deserialize(deserializer)?;

        // Upfront O(1) snapshot capacity enforcement BEFORE any signature verification loops (`RT-35`).
        if raw.trusted_gate_verifying_keys.len() > MAX_TRUSTED_GATE_KEYS {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::trusted_gate_verifying_keys".to_string(),
                    limit: MAX_TRUSTED_GATE_KEYS,
                },
            ));
        }
        if raw.bindings.len() > MAX_REGISTERED_PRINCIPALS {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::bindings".to_string(),
                    limit: MAX_REGISTERED_PRINCIPALS,
                },
            ));
        }
        if raw.historical_verifying_keys.len() > MAX_REGISTERED_PRINCIPALS {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::historical_verifying_keys".to_string(),
                    limit: MAX_REGISTERED_PRINCIPALS,
                },
            ));
        }
        if raw.attestations.len() > MAX_ATTESTATIONS_TOTAL
            || raw.seen_attestation_ids.len() > MAX_ATTESTATIONS_TOTAL
            || raw.seen_tx_subject_attestor.len() > MAX_ATTESTATIONS_TOTAL
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::attestations".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if raw.settlement_edges.len() > MAX_ATTESTATIONS_TOTAL {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::settlement_edges".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if raw.security_slashes.len() > MAX_SECURITY_SLASHES
            || raw.seen_slash_keys.len() > MAX_SECURITY_SLASHES
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::security_slashes".to_string(),
                    limit: MAX_SECURITY_SLASHES,
                },
            ));
        }

        let mut per_subject_counts: BTreeMap<String, usize> = BTreeMap::new();
        for att in &raw.attestations {
            let count = per_subject_counts
                .entry(att.subject_agent_id.clone())
                .or_insert(0);
            *count = count.saturating_add(1);
            if *count > MAX_ATTESTATIONS_PER_SUBJECT {
                return Err(serde::de::Error::custom(
                    WebMcpGateError::CapacityExceeded {
                        container: "ReputationLedger::attestations_per_subject".to_string(),
                        limit: MAX_ATTESTATIONS_PER_SUBJECT,
                    },
                ));
            }
        }

        let mut ledger = Self::new();

        for (kid, vk) in raw.trusted_gate_verifying_keys {
            ledger
                .register_trusted_gate_key(kid, vk)
                .map_err(serde::de::Error::custom)?;
        }

        ledger.revoked_registry = raw.revoked_registry;

        for (hist_pid, hist_vks) in raw.historical_verifying_keys {
            if hist_vks.len() > MAX_HISTORICAL_KEYS_PER_PRINCIPAL {
                return Err(serde::de::Error::custom(
                    WebMcpGateError::CapacityExceeded {
                        container: "ReputationLedger::historical_verifying_keys".to_string(),
                        limit: MAX_HISTORICAL_KEYS_PER_PRINCIPAL,
                    },
                ));
            }
            let pid = PrincipalId::parse(&hist_pid).map_err(serde::de::Error::custom)?;
            let mut normalized_set = BTreeSet::new();
            for vk_hex in hist_vks {
                let (_, norm) =
                    decode_ed25519_verifying_key_hex(&vk_hex).map_err(serde::de::Error::custom)?;
                normalized_set.insert(norm);
            }
            if !normalized_set.is_empty() {
                ledger
                    .historical_verifying_keys
                    .insert(pid.into_inner(), normalized_set);
            }
        }

        let mut seen_vks: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (key, binding) in raw.bindings {
            let key_pid = PrincipalId::parse(&key).map_err(serde::de::Error::custom)?;
            if key_pid.as_str() != binding.agent_id {
                return Err(serde::de::Error::custom(format!(
                    "bindings map key '{key}' != binding.agent_id '{}'",
                    binding.agent_id
                )));
            }
            let vk_bytes = binding.validate().map_err(serde::de::Error::custom)?;
            if !seen_vks.insert(vk_bytes) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate verifying_key_hex in ReputationLedger snapshot for '{}'",
                    binding.agent_id
                )));
            }
            if binding.revoked {
                let reason = binding
                    .revocation_reason
                    .clone()
                    .unwrap_or_else(|| "revoked in snapshot".to_string());
                ledger
                    .revoked_registry
                    .revoke_tuple(&key_pid, &vk_bytes, None, reason)
                    .map_err(serde::de::Error::custom)?;
            }
            ledger.active_verifying_keys.insert(vk_bytes, key.clone());
            ledger.bindings.insert(key, binding);
        }

        for id in &raw.seen_attestation_ids {
            validate_strict_ascii_token("AttestationId", id).map_err(serde::de::Error::custom)?;
        }
        for (tx, subj, att_id) in &raw.seen_tx_subject_attestor {
            validate_strict_ascii_token("TransactionId", tx).map_err(serde::de::Error::custom)?;
            PrincipalId::parse(subj).map_err(serde::de::Error::custom)?;
            PrincipalId::parse(att_id).map_err(serde::de::Error::custom)?;
        }
        for (tx_key, edge) in &raw.settlement_edges {
            validate_strict_ascii_token("TransactionId", tx_key)
                .map_err(serde::de::Error::custom)?;
            if tx_key != &edge.transaction_id {
                return Err(serde::de::Error::custom(format!(
                    "settlement_edges key '{tx_key}' != edge.transaction_id '{}'",
                    edge.transaction_id
                )));
            }
            edge.validate_canonical_fields()
                .map_err(serde::de::Error::custom)?;
        }

        let mut verified_seen_att_ids = raw.seen_attestation_ids;
        let mut verified_seen_tx_triples = raw.seen_tx_subject_attestor;
        let mut seen_in_vec_ids: BTreeSet<&str> = BTreeSet::new();
        let mut seen_in_vec_triples: BTreeSet<(&str, &str, &str)> = BTreeSet::new();

        for att in &raw.attestations {
            if !seen_in_vec_ids.insert(att.attestation_id.as_str()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate attestation_id '{}' in ReputationLedger snapshot",
                    att.attestation_id
                )));
            }
            if !seen_in_vec_triples.insert((
                att.transaction_id.as_str(),
                att.subject_agent_id.as_str(),
                att.attestor_agent_id.as_str(),
            )) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate (transaction_id, subject, attestor) tuple in ReputationLedger snapshot for '{}'",
                    att.transaction_id
                )));
            }
            verified_seen_att_ids.insert(att.attestation_id.clone());
            verified_seen_tx_triples.insert((
                att.transaction_id.clone(),
                att.subject_agent_id.clone(),
                att.attestor_agent_id.clone(),
            ));
            let subj =
                PrincipalId::parse(&att.subject_agent_id).map_err(serde::de::Error::custom)?;
            let attestor =
                PrincipalId::parse(&att.attestor_agent_id).map_err(serde::de::Error::custom)?;
            if subj == attestor {
                return Err(serde::de::Error::custom(
                    "self-rating attestation rejected in snapshot",
                ));
            }
            let attestor_binding = ledger.bindings.get(attestor.as_str()).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "unregistered attestor '{attestor}' in ReputationLedger snapshot"
                ))
            })?;
            let attestor_vk = attestor_binding
                .verifying_key_bytes()
                .map_err(serde::de::Error::custom)?;
            if let Err(primary_err) = att.verify_signature(&attestor_vk) {
                let verified_historical = ledger
                    .historical_verifying_keys
                    .get(attestor.as_str())
                    .is_some_and(|hist_set| {
                        hist_set.iter().any(|vk_hex| {
                            decode_ed25519_verifying_key_hex(vk_hex)
                                .is_ok_and(|(hist_vk, _)| att.verify_signature(&hist_vk).is_ok())
                        })
                    });
                if !verified_historical {
                    return Err(serde::de::Error::custom(primary_err));
                }
            }
        }

        for (subj, tag, ev) in &raw.seen_slash_keys {
            PrincipalId::parse(subj).map_err(serde::de::Error::custom)?;
            if !tag.is_security_quarantine_tag() {
                return Err(serde::de::Error::custom(
                    "non-quarantine tag in seen_slash_keys snapshot",
                ));
            }
            validate_strict_ascii_token("EvidenceHash", ev).map_err(serde::de::Error::custom)?;
        }

        let mut verified_seen_slashes = raw.seen_slash_keys;
        let mut seen_in_vec_slashes: BTreeSet<(&str, ReputationTag, &str)> = BTreeSet::new();

        for slash in &raw.security_slashes {
            slash
                .validate_canonical_fields()
                .map_err(serde::de::Error::custom)?;
            if !seen_in_vec_slashes.insert((
                slash.subject_agent_id.as_str(),
                slash.tag,
                slash.evidence_hash.as_str(),
            )) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate security slash in ReputationLedger snapshot for '{}'",
                    slash.subject_agent_id
                )));
            }
            verified_seen_slashes.insert((
                slash.subject_agent_id.clone(),
                slash.tag,
                slash.evidence_hash.clone(),
            ));
            let (Some(slash_id), Some(kid), Some(jws)) = (
                slash.slash_id.as_ref(),
                slash.gate_signer_kid.as_ref(),
                slash.gate_detached_jws.as_ref(),
            ) else {
                return Err(serde::de::Error::custom(
                    "unsigned SecurityIncidentSlash rejected in ReputationLedger snapshot",
                ));
            };
            let gate_vk = ledger.trusted_gate_verifying_keys.get(kid).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "SecurityIncidentSlash in snapshot references untrusted gate_signer_kid '{kid}'"
                ))
            })?;
            let signed = SignedSecuritySlash {
                slash_id: slash_id.clone(),
                subject_agent_id: slash.subject_agent_id.clone(),
                subject_owner_epoch: slash.subject_owner_epoch,
                tag: slash.tag,
                evidence_hash: slash.evidence_hash.clone(),
                occurred_at_unix: slash.occurred_at_unix,
                gate_signer_kid: kid.clone(),
                gate_detached_jws: jws.clone(),
            };
            signed
                .verify_signature(gate_vk)
                .map_err(serde::de::Error::custom)?;
        }

        if verified_seen_att_ids.len() > MAX_ATTESTATIONS_TOTAL
            || verified_seen_tx_triples.len() > MAX_ATTESTATIONS_TOTAL
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::attestations".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if verified_seen_slashes.len() > MAX_SECURITY_SLASHES {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::security_slashes".to_string(),
                    limit: MAX_SECURITY_SLASHES,
                },
            ));
        }

        ledger.attestations = raw.attestations;
        ledger.attestations_per_subject = per_subject_counts;
        ledger.seen_attestation_ids = verified_seen_att_ids;
        ledger.seen_tx_subject_attestor = verified_seen_tx_triples;
        ledger.settlement_edges = raw.settlement_edges;
        ledger.security_slashes = raw.security_slashes;
        ledger.seen_slash_keys = verified_seen_slashes;
        Ok(ledger)
    }
}

// ============================================================================
// 4. Dynamic Commerce Policy Gates (`ReputationTrustPolicy`)
// ============================================================================

const fn default_min_buyer_score_for_allowed() -> u8 {
    30
}

/// Dynamic commerce policy mapping verified buyer and seller [`ReputationScoreBreakdown`] metrics
/// to autonomous HNP authorization, HITL escalation, hard blocks, and `InvoiceNetTerms` credit
/// (`RT-29`, `RT-40`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReputationTrustPolicy {
    #[serde(alias = "min_seller_score_for_hnp")]
    pub min_seller_score_for_hnp: u8,
    #[serde(alias = "min_seller_unique_buyers_for_hnp")]
    pub min_seller_unique_buyers_for_hnp: u64,
    #[serde(alias = "min_seller_score_for_hitl_allowed")]
    pub min_seller_score_for_hitl_allowed: u8,
    #[serde(
        default = "default_min_buyer_score_for_allowed",
        alias = "min_buyer_score_for_allowed"
    )]
    pub min_buyer_score_for_allowed: u8,
    #[serde(alias = "min_buyer_score_for_net_terms")]
    pub min_buyer_score_for_net_terms: u8,
    #[serde(alias = "min_buyer_unique_sellers_for_net_terms")]
    pub min_buyer_unique_sellers_for_net_terms: u64,
    #[serde(alias = "max_autonomous_discount_for_unverified_buyer_bps")]
    pub max_autonomous_discount_for_unverified_buyer_bps: u16,
}

impl Default for ReputationTrustPolicy {
    fn default() -> Self {
        Self {
            min_seller_score_for_hnp: 80,
            min_seller_unique_buyers_for_hnp: 3,
            min_seller_score_for_hitl_allowed: 30,
            min_buyer_score_for_allowed: default_min_buyer_score_for_allowed(),
            min_buyer_score_for_net_terms: 80,
            min_buyer_unique_sellers_for_net_terms: 2,
            max_autonomous_discount_for_unverified_buyer_bps: 300,
        }
    }
}

/// Policy decision returned when evaluating a Seller agent for a Buyer's checkout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum SellerTrustDecision {
    /// Seller meets score, counterparty diversity, and integrity gates for autonomous HNP.
    AllowAutonomousHnp {
        score: u8,
        ceiling_multiplier_bps: u16,
    },
    /// Seller is not blocked, but explicit Human-In-The-Loop approval is required.
    RequireHitlApproval { score: u8, reason: String },
    /// Seller is quarantined (`score == 0`) or below minimum trust threshold and MUST be blocked.
    BlockSeller { score: u8, reason: String },
}

/// Policy decision returned when evaluating a Buyer agent's payment rail & credit eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum BuyerCreditDecision {
    /// Buyer has sufficient verified settlement history and diversity to unlock `InvoiceNetTerms`
    /// and standard negotiated discount bands.
    UnlockNetTermsAndDiscounts { score: u8, max_net_days: u16 },
    /// Buyer is permitted to transact only via upfront rails (Card / ACH / USDC x402) and cannot
    /// receive net-terms credit.
    RequireUpfrontRailOnly { score: u8, reason: String },
    /// Buyer is quarantined (`score == 0`) or below minimum trust threshold and MUST be blocked.
    BlockBuyer { score: u8, reason: String },
}

/// Unified role-dispatched trust-gate verdict exposing unconditional `HardBlocked` dominance on
/// gate security quarantine slashes (`RT-06`, `RT-29`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "camelCase")]
pub enum TrustGateDecision {
    /// Principal is authorized for autonomous HNP (Seller) or Net-Terms credit (Buyer).
    Admitted {
        role: ReputationRole,
        score: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        seller_decision: Option<SellerTrustDecision>,
        #[serde(skip_serializing_if = "Option::is_none")]
        buyer_decision: Option<BuyerCreditDecision>,
    },
    /// Principal requires HITL confirmation (Seller) or upfront payment rail only (Buyer).
    StepUpRequired {
        role: ReputationRole,
        score: u8,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        seller_decision: Option<SellerTrustDecision>,
        #[serde(skip_serializing_if = "Option::is_none")]
        buyer_decision: Option<BuyerCreditDecision>,
    },
    /// Principal is unconditionally blocked due to security quarantine (`score == 0`) or floor breach.
    HardBlocked {
        role: ReputationRole,
        score: u8,
        quarantined: bool,
        reason: String,
    },
}

impl ReputationTrustPolicy {
    /// Derives a [`ReputationTrustPolicy`] synchronized with [`GovernanceYamlRules`] thresholds.
    #[must_use]
    pub fn from_governance_yaml(rules: &GovernanceYamlRules) -> Self {
        let defaults = Self::default();
        Self {
            min_seller_score_for_hnp: rules.min_seller_reputation_for_hnp,
            min_seller_unique_buyers_for_hnp: defaults.min_seller_unique_buyers_for_hnp,
            min_seller_score_for_hitl_allowed: defaults.min_seller_score_for_hitl_allowed,
            min_buyer_score_for_allowed: defaults.min_buyer_score_for_allowed,
            min_buyer_score_for_net_terms: rules.min_buyer_reputation_for_net_terms,
            min_buyer_unique_sellers_for_net_terms: defaults.min_buyer_unique_sellers_for_net_terms,
            max_autonomous_discount_for_unverified_buyer_bps: rules
                .max_autonomous_discount_bps
                .min(defaults.max_autonomous_discount_for_unverified_buyer_bps),
        }
    }

    /// Evaluates whether a Buyer may transact with canonical `seller_id` (`PrincipalId::parse`)
    /// autonomously (`proposed_hnp = true`), must pause for HITL approval, or must block the
    /// Seller altogether (`RT-06`, `RT-29`).
    ///
    /// Fails closed with [`WebMcpGateError::CanonicalIdentifierInvalid`] on non-canonical
    /// `seller_id` and [`WebMcpGateError::AgentKeyRevoked`] if the Seller's KYA key is revoked.
    pub fn evaluate_seller_for_buyer(
        &self,
        seller_id: &str,
        proposed_hnp: bool,
        ledger: &ReputationLedger,
    ) -> Result<SellerTrustDecision, WebMcpGateError> {
        let seller_pid = PrincipalId::parse(seller_id)?;
        ledger.ensure_principal_not_revoked(&seller_pid)?;

        let breakdown = ledger.compute_principal_score_breakdown(&seller_pid);
        if breakdown.quarantined {
            return Ok(SellerTrustDecision::BlockSeller {
                score: 0,
                reason: format!(
                    "seller '{}' is quarantined due to {} security violation incident(s)",
                    seller_pid, breakdown.security_incidents
                ),
            });
        }
        if breakdown.score < self.min_seller_score_for_hitl_allowed {
            return Ok(SellerTrustDecision::BlockSeller {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' score {} is below minimum HITL-allowed floor {}",
                    seller_pid, breakdown.score, self.min_seller_score_for_hitl_allowed
                ),
            });
        }
        if breakdown.wash_trading_flagged {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' flagged for circular wash-trading ({} cycle(s)); autonomous HNP blocked",
                    seller_pid,
                    breakdown.wash_trading_cycles.len()
                ),
            });
        }

        if !proposed_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: "human-present checkout requested; HITL confirmation required".to_string(),
            });
        }

        if breakdown.score < self.min_seller_score_for_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' score {} is below autonomous HNP threshold {}",
                    seller_pid, breakdown.score, self.min_seller_score_for_hnp
                ),
            });
        }
        if breakdown.unique_counterparties < self.min_seller_unique_buyers_for_hnp {
            return Ok(SellerTrustDecision::RequireHitlApproval {
                score: breakdown.score,
                reason: format!(
                    "seller '{}' unique verified buyers ({}) is below minimum {} required for autonomous HNP",
                    seller_pid,
                    breakdown.unique_counterparties,
                    self.min_seller_unique_buyers_for_hnp
                ),
            });
        }

        let ceiling_multiplier_bps = if breakdown.score >= 95
            && breakdown.kya_tier >= KyaVerificationTier::VerifiedEnterpriseKyb
        {
            15_000
        } else if breakdown.score >= 90 {
            12_500
        } else {
            10_000
        };

        Ok(SellerTrustDecision::AllowAutonomousHnp {
            score: breakdown.score,
            ceiling_multiplier_bps,
        })
    }

    /// Evaluates whether a Seller may extend `InvoiceNetTerms` / full negotiated discounts to
    /// canonical `buyer_id` (`PrincipalId::parse`), must require an upfront payment rail only, or
    /// must block the Buyer altogether (`RT-06`, `RT-29`).
    ///
    /// Fails closed with [`WebMcpGateError::CanonicalIdentifierInvalid`] on non-canonical
    /// `buyer_id` and [`WebMcpGateError::AgentKeyRevoked`] if the Buyer's KYA key is revoked.
    pub fn evaluate_buyer_for_seller(
        &self,
        buyer_id: &str,
        requested_rail: SalesPaymentRail,
        ledger: &ReputationLedger,
    ) -> Result<BuyerCreditDecision, WebMcpGateError> {
        let buyer_pid = PrincipalId::parse(buyer_id)?;
        ledger.ensure_principal_not_revoked(&buyer_pid)?;

        let breakdown = ledger.compute_principal_score_breakdown(&buyer_pid);
        if breakdown.quarantined {
            return Ok(BuyerCreditDecision::BlockBuyer {
                score: 0,
                reason: format!(
                    "buyer '{}' is quarantined due to {} security violation incident(s)",
                    buyer_pid, breakdown.security_incidents
                ),
            });
        }
        if breakdown.score < self.min_buyer_score_for_allowed {
            return Ok(BuyerCreditDecision::BlockBuyer {
                score: breakdown.score,
                reason: format!(
                    "buyer '{}' score {} is below minimum allowed buyer trust floor {}",
                    buyer_pid, breakdown.score, self.min_buyer_score_for_allowed
                ),
            });
        }
        if breakdown.wash_trading_flagged {
            return Ok(BuyerCreditDecision::RequireUpfrontRailOnly {
                score: breakdown.score,
                reason: format!(
                    "buyer '{}' flagged for circular wash-trading ({} cycle(s)); net-terms credit denied",
                    buyer_pid,
                    breakdown.wash_trading_cycles.len()
                ),
            });
        }

        let qualifies_for_net_terms = breakdown.score >= self.min_buyer_score_for_net_terms
            && breakdown.unique_counterparties >= self.min_buyer_unique_sellers_for_net_terms;

        if qualifies_for_net_terms {
            let max_net_days = if breakdown.score >= 90
                && breakdown.kya_tier >= KyaVerificationTier::VerifiedEnterpriseKyb
            {
                60
            } else {
                30
            };
            return Ok(BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                score: breakdown.score,
                max_net_days,
            });
        }

        let reason = if breakdown.score < self.min_buyer_score_for_net_terms {
            format!(
                "buyer '{}' score {} is below net-terms threshold {} (requested rail: {:?}); upfront rail required",
                buyer_pid, breakdown.score, self.min_buyer_score_for_net_terms, requested_rail
            )
        } else {
            format!(
                "buyer '{}' unique verified sellers ({}) is below minimum {} for net-terms credit (requested rail: {:?}); upfront rail required",
                buyer_pid,
                breakdown.unique_counterparties,
                self.min_buyer_unique_sellers_for_net_terms,
                requested_rail
            )
        };

        Ok(BuyerCreditDecision::RequireUpfrontRailOnly {
            score: breakdown.score,
            reason,
        })
    }

    /// Unified trust-gate evaluation validating `agent_id` via [`PrincipalId::parse`] fail-closed
    /// and returning [`TrustGateDecision::HardBlocked`] (`score = 0, quarantined = true`) whenever
    /// a gate security slash is active (`RT-06`, `RT-29`).
    pub fn evaluate_trust_gate(
        &self,
        agent_id: &str,
        role: ReputationRole,
        proposed_hnp: bool,
        requested_rail: SalesPaymentRail,
        ledger: &ReputationLedger,
    ) -> Result<TrustGateDecision, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        let breakdown = ledger.compute_principal_score_breakdown(&pid);
        match role {
            ReputationRole::Seller => {
                let decision =
                    self.evaluate_seller_for_buyer(pid.as_str(), proposed_hnp, ledger)?;
                Ok(match decision {
                    SellerTrustDecision::AllowAutonomousHnp { score, .. } => {
                        TrustGateDecision::Admitted {
                            role,
                            score,
                            seller_decision: Some(decision),
                            buyer_decision: None,
                        }
                    }
                    SellerTrustDecision::RequireHitlApproval { score, ref reason } => {
                        let reason_str = reason.clone();
                        TrustGateDecision::StepUpRequired {
                            role,
                            score,
                            reason: reason_str,
                            seller_decision: Some(decision),
                            buyer_decision: None,
                        }
                    }
                    SellerTrustDecision::BlockSeller { score, reason } => {
                        TrustGateDecision::HardBlocked {
                            role,
                            score,
                            quarantined: breakdown.quarantined,
                            reason,
                        }
                    }
                })
            }
            ReputationRole::Buyer => {
                let decision =
                    self.evaluate_buyer_for_seller(pid.as_str(), requested_rail, ledger)?;
                Ok(match decision {
                    BuyerCreditDecision::UnlockNetTermsAndDiscounts { score, .. } => {
                        TrustGateDecision::Admitted {
                            role,
                            score,
                            seller_decision: None,
                            buyer_decision: Some(decision),
                        }
                    }
                    BuyerCreditDecision::RequireUpfrontRailOnly { score, ref reason } => {
                        let reason_str = reason.clone();
                        TrustGateDecision::StepUpRequired {
                            role,
                            score,
                            reason: reason_str,
                            seller_decision: None,
                            buyer_decision: Some(decision),
                        }
                    }
                    BuyerCreditDecision::BlockBuyer { score, reason } => {
                        TrustGateDecision::HardBlocked {
                            role,
                            score,
                            quarantined: breakdown.quarantined,
                            reason,
                        }
                    }
                })
            }
        }
    }

    /// Fallible variant of [`Self::effective_max_autonomous_discount_bps`] returning
    /// [`WebMcpGateError::CanonicalIdentifierInvalid`] on non-canonical `buyer_id` and `Ok(0)`
    /// whenever the agent is revoked, quarantined, wash-flagged, or [`TrustGateDecision::HardBlocked`]
    /// (`RT-06`, `RT-29`, `RT-40`).
    pub fn try_effective_max_autonomous_discount_bps(
        &self,
        buyer_id: &str,
        default_max_discount_bps: u16,
        ledger: &ReputationLedger,
    ) -> Result<u16, WebMcpGateError> {
        let buyer_pid = PrincipalId::parse(buyer_id)?;
        let breakdown = ledger.compute_principal_score_breakdown(&buyer_pid);
        if breakdown.revoked || breakdown.quarantined || breakdown.wash_trading_flagged {
            return Ok(0);
        }
        let hard_blocked = matches!(
            self.evaluate_trust_gate(
                buyer_pid.as_str(),
                ReputationRole::Buyer,
                false,
                SalesPaymentRail::CardNetworkAp2,
                ledger,
            ),
            Err(_) | Ok(TrustGateDecision::HardBlocked { .. })
        );
        if hard_blocked || breakdown.score < self.min_buyer_score_for_allowed {
            return Ok(0);
        }
        if !breakdown.kya_tier.is_verified() {
            return Ok(
                default_max_discount_bps.min(self.max_autonomous_discount_for_unverified_buyer_bps)
            );
        }
        Ok(default_max_discount_bps)
    }

    /// Computes the effective autonomous discount ceiling (in bps) for `buyer_id`, returning `0`
    /// fail-closed on non-canonical IDs, revoked/quarantined/wash-flagged principals, or scores
    /// below the allowed trust floor, and clamping `Unverified` buyers to
    /// `max_autonomous_discount_for_unverified_buyer_bps`.
    #[must_use]
    pub fn effective_max_autonomous_discount_bps(
        &self,
        buyer_id: &str,
        default_max_discount_bps: u16,
        ledger: &ReputationLedger,
    ) -> u16 {
        self.try_effective_max_autonomous_discount_bps(buyer_id, default_max_discount_bps, ledger)
            .unwrap_or(0)
    }

    /// Fail-closed helper validating `agent_id` via [`PrincipalId::parse`] and asserting that
    /// `agent_id` is not revoked, quarantined, or wash-trading flagged and meets `min_required`,
    /// returning [`WebMcpGateError::ReputationInsufficient`] otherwise (`RT-06`, `RT-29`).
    pub fn require_minimum_reputation(
        &self,
        agent_id: &str,
        min_required: u8,
        ledger: &ReputationLedger,
    ) -> Result<ReputationScoreBreakdown, WebMcpGateError> {
        let pid = PrincipalId::parse(agent_id)?;
        ledger.ensure_principal_not_revoked(&pid)?;
        let breakdown = ledger.compute_principal_score_breakdown(&pid);
        if breakdown.quarantined {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: pid.into_inner(),
                score: 0,
                min_required,
                reason: format!(
                    "agent is quarantined after {} security violation incident(s)",
                    breakdown.security_incidents
                ),
            });
        }
        if breakdown.wash_trading_flagged {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: pid.into_inner(),
                score: breakdown.score,
                min_required,
                reason: format!(
                    "agent is flagged for circular wash-trading ({} cycle(s))",
                    breakdown.wash_trading_cycles.len()
                ),
            });
        }
        if breakdown.score < min_required {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: pid.into_inner(),
                score: breakdown.score,
                min_required,
                reason: format!(
                    "computed score {} < required minimum {}",
                    breakdown.score, min_required
                ),
            });
        }
        Ok(breakdown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{Ed25519Identity, JwsArtifactTyp, SignedAuditReceipt};
    use serde_json::json;

    fn derive_identity(label: &str) -> Ed25519Identity {
        let seed = [0xA7_u8; 32];
        Ed25519Identity::derive_scoped("webmcp-gate.reputation.test.v1", label, &seed)
    }

    fn make_ledger_with_gate(gate: &Ed25519Identity) -> Result<ReputationLedger, WebMcpGateError> {
        ReputationLedger::new().with_trusted_gate_key(gate.kid(), gate.verifying_key_bytes())
    }

    fn make_binding(
        agent_id: &str,
        company_id: &str,
        kya_tier: KyaVerificationTier,
        identity: &Ed25519Identity,
    ) -> AgentPrincipalBinding {
        AgentPrincipalBinding {
            agent_id: agent_id.to_string(),
            verifying_key_hex: identity.verifying_key_hex(),
            principal_company_id: company_id.to_string(),
            principal_owner_epoch: 1,
            kya_tier,
            a2a_card_url: Some(format!(
                "https://{company_id}.example.com/.well-known/agent.json"
            )),
            mcp_endpoint: Some(format!("https://{company_id}.example.com/mcp")),
            x402_address: Some("0x1111111111111111111111111111111111111111".to_string()),
            created_at_unix: 1_700_000_000,
            revoked: false,
            revocation_reason: None,
        }
    }

    fn make_settlement_receipt(
        tx_seed: &str,
        buyer_agent_id: &str,
        merchant_id: &str,
        amount_minor: u64,
        currency: &str,
        gate_signer: &Ed25519Identity,
    ) -> Result<SalesSettlementReceipt, WebMcpGateError> {
        let checkout_hash = jcs_sha256_hex(&json!({
            "tx": tx_seed,
            "buyer": buyer_agent_id,
            "merchant": merchant_id,
            "amountMinor": amount_minor,
            "currency": currency,
        }))?;
        let checkout_bytes = CanonicalHex64::parse(&checkout_hash)?.to_bytes();
        let transaction_id = base64url_encode(&checkout_bytes);
        let intent_hash = jcs_sha256_hex(&json!({ "intentFor": tx_seed }))?;
        let payment_hash = jcs_sha256_hex(&json!({ "paymentFor": tx_seed }))?;
        let idempotency_key = format!("idem-{tx_seed}");
        let merchant_origin = "https://seller.example.com".to_string();
        let buyer_company_id = "buyer_corp".to_string();
        let state_version = 1_u64;
        let payment_rail = SalesPaymentRail::CardNetworkAp2;
        let hitl_ticket_hash_sha256: Option<String> = None;

        let audit_payload = json!({
            "transactionId": transaction_id,
            "intentHashSha256": intent_hash,
            "checkoutHashSha256": checkout_hash,
            "paymentHashSha256": payment_hash,
            "hitlTicketHashSha256": hitl_ticket_hash_sha256,
            "merchantId": merchant_id,
            "merchantOrigin": merchant_origin,
            "buyerAgentId": buyer_agent_id,
            "buyerCompanyId": buyer_company_id,
            "stateVersion": state_version,
            "totalAmountMinor": amount_minor,
            "currency": currency,
            "paymentRail": payment_rail,
            "idempotencyKey": idempotency_key,
        });
        let audit_receipt = SignedAuditReceipt::seal_json_and_sign(
            "invoke_gated_sales_tool",
            buyer_agent_id,
            &merchant_origin,
            Some("complete_checkout"),
            false,
            true,
            &audit_payload,
            None,
            gate_signer,
        )?;
        Ok(SalesSettlementReceipt {
            transaction_id,
            intent_hash_sha256: intent_hash,
            checkout_hash_sha256: checkout_hash,
            payment_hash_sha256: payment_hash,
            hitl_ticket_hash_sha256,
            merchant_id: merchant_id.to_string(),
            merchant_origin,
            buyer_agent_id: buyer_agent_id.to_string(),
            buyer_company_id,
            state_version,
            total_amount_minor: amount_minor,
            currency: currency.to_string(),
            payment_rail,
            idempotency_key,
            human_present: false,
            audit_receipt,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_attestation(
        attestation_id: &str,
        subject_agent_id: &str,
        subject_role: ReputationRole,
        subject_owner_epoch: u64,
        attestor_agent_id: &str,
        receipt: &SalesSettlementReceipt,
        rating_bps: u16,
        tags: Vec<ReputationTag>,
        issued_at_unix: u64,
        attestor_identity: &Ed25519Identity,
    ) -> Result<ReputationAttestation, WebMcpGateError> {
        let mut att = ReputationAttestation {
            attestation_id: attestation_id.to_string(),
            subject_agent_id: subject_agent_id.to_string(),
            subject_role,
            subject_owner_epoch,
            attestor_agent_id: attestor_agent_id.to_string(),
            transaction_id: receipt.transaction_id.clone(),
            receipt_checkout_hash_sha256: receipt.checkout_hash_sha256.clone(),
            settlement_amount_minor: receipt.total_amount_minor,
            currency: receipt.currency.clone(),
            rating_bps,
            tags,
            issued_at_unix,
            attestor_kid: String::new(),
            attestor_detached_jws: String::new(),
        };
        att.sign_with(attestor_identity)?;
        Ok(att)
    }

    #[test]
    fn kya_tiers_assign_deterministic_priors_and_kill_switch_revokes_immediately()
    -> Result<(), WebMcpGateError> {
        assert_eq!(KyaVerificationTier::Unverified.base_prior_score(), 35);
        assert_eq!(
            KyaVerificationTier::DomainVerifiedDidWeb.base_prior_score(),
            50
        );
        assert_eq!(
            KyaVerificationTier::VerifiedEnterpriseKyb.base_prior_score(),
            60
        );
        assert_eq!(
            KyaVerificationTier::NetworkTokenizedTap.base_prior_score(),
            65
        );

        let mut ledger = ReputationLedger::new();
        let seller_id = derive_identity("seller-kya-1");
        let binding = make_binding(
            "did:web:seller.example.com",
            "seller_corp",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &seller_id,
        );
        assert_eq!(binding.binding_jcs_blake3()?.len(), 64);
        ledger.register_principal_binding(binding)?;

        let pre = ledger.evaluate_agent_reputation("did:web:seller.example.com")?;
        assert_eq!(pre.score, 60);
        assert!(!pre.revoked);
        assert_eq!(pre.owner_epoch, 1);

        // Kill-switch revocation immediately zeroes score and blocks evaluation with AgentKeyRevoked.
        ledger.revoke_agent("did:web:seller.example.com", "compromised Ed25519 key")?;
        assert!(ledger.is_revoked("did:web:seller.example.com")?);
        let post = ledger.evaluate_agent_reputation("did:web:seller.example.com")?;
        assert_eq!(post.score, 0);
        assert!(post.revoked);

        let policy = ReputationTrustPolicy::default();
        assert!(matches!(
            policy.evaluate_seller_for_buyer("did:web:seller.example.com", true, &ledger),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "did:web:seller.example.com",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            ),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        Ok(())
    }

    #[test]
    fn receipt_backed_attestation_verifies_valid_and_rejects_tampered_self_and_duplicate()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let buyer = derive_identity("buyer-1");
        let seller = derive_identity("seller-1");
        let rogue = derive_identity("rogue-signer");

        ledger.register_agent(make_binding(
            "buyer-1",
            "buyer_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer,
        ))?;
        ledger.register_agent(make_binding(
            "seller-1",
            "seller_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller,
        ))?;

        let receipt =
            make_settlement_receipt("tx-001", "buyer-1", "seller-1", 12_500, "USD", &gate)?;

        // 1. Self-rating rejected.
        let self_att = make_signed_attestation(
            "att-self",
            "seller-1",
            ReputationRole::Seller,
            1,
            "seller-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &seller,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                self_att,
                &receipt,
                &seller.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 2. Mismatched checkout hash rejected.
        let mut bad_hash_att = make_signed_attestation(
            "att-bad-hash",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &buyer,
        )?;
        bad_hash_att.receipt_checkout_hash_sha256 = "0".repeat(64);
        bad_hash_att.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                bad_hash_att,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 3. Mismatched amount rejected.
        let mut bad_amt_att = make_signed_attestation(
            "att-bad-amt",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &buyer,
        )?;
        bad_amt_att.settlement_amount_minor = 99_999;
        bad_amt_att.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                bad_amt_att,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 4. Tampered signature rejected.
        let mut tampered_sig = make_signed_attestation(
            "att-bad-sig",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &rogue,
        )?;
        tampered_sig.attestor_kid = buyer.kid().to_string();
        assert!(
            ledger
                .record_receipt_backed_attestation(
                    tampered_sig,
                    &receipt,
                    &buyer.verifying_key_bytes()
                )
                .is_err()
        );

        // 5. Valid bilateral attestations (Buyer -> Seller AND Seller -> Buyer on same tx) succeed!
        let valid_for_seller = make_signed_attestation(
            "att-tx1-seller",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![
                ReputationTag::FulfillmentOnTime,
                ReputationTag::PriceIntegrity,
            ],
            1_700_000_100,
            &buyer,
        )?;
        ledger.record_receipt_backed_attestation(
            valid_for_seller,
            &receipt,
            &buyer.verifying_key_bytes(),
        )?;

        let valid_for_buyer = make_signed_attestation(
            "att-tx1-buyer",
            "buyer-1",
            ReputationRole::Buyer,
            1,
            "seller-1",
            &receipt,
            10_000,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_000_101,
            &seller,
        )?;
        ledger.record_verified_attestation(valid_for_buyer, &receipt)?;

        assert_eq!(ledger.evaluate_agent_reputation("seller-1")?.score, 60);
        assert_eq!(ledger.evaluate_agent_reputation("buyer-1")?.score, 60);

        // 6. Duplicate attestation for `(tx-001, seller-1, buyer-1)` rejected even with fresh ID!
        let dup_att = make_signed_attestation(
            "att-tx1-seller-dup",
            "seller-1",
            ReputationRole::Seller,
            1,
            "buyer-1",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_105,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                dup_att,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        Ok(())
    }

    #[test]
    fn erc8004_owner_epoch_transfer_resets_legacy_positive_score_and_blocks_stale_epoch_attestations()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let seller_orig = derive_identity("seller-orig");
        let seller_new_owner = derive_identity("seller-new-owner");

        ledger.register_agent(make_binding(
            "seller-erc8004",
            "honest_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller_orig,
        ))?;

        // Build high score (50 + 3*10 = 80) across 3 unique buyers during epoch 1.
        for idx in 1..=3_u64 {
            let buyer_name = format!("buyer-e1-{idx}");
            let buyer_id = derive_identity(&buyer_name);
            ledger.register_agent(make_binding(
                &buyer_name,
                &format!("corp_{idx}"),
                KyaVerificationTier::DomainVerifiedDidWeb,
                &buyer_id,
            ))?;
            let receipt = make_settlement_receipt(
                &format!("tx-e1-{idx}"),
                &buyer_name,
                "seller-erc8004",
                20_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-e1-{idx}"),
                "seller-erc8004",
                ReputationRole::Seller,
                1,
                &buyer_name,
                &receipt,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_000_100 + idx,
                &buyer_id,
            )?;
            ledger.record_receipt_backed_attestation(
                att,
                &receipt,
                &buyer_id.verifying_key_bytes(),
            )?;
        }

        let before = ledger.evaluate_agent_reputation("seller-erc8004")?;
        assert_eq!(before.owner_epoch, 1);
        assert_eq!(before.score, 80);
        assert_eq!(before.unique_counterparties, 3);

        // Transfer ownership to a new principal -> epoch atomically increments to 2 and KYA tier
        // resets to `Unverified` (prior 35) while clearing prior owner's discovery endpoints (`RT-29`).
        let new_epoch = ledger.transfer_principal_owner(
            "seller-erc8004",
            "acquirer_shell_llc",
            &seller_new_owner.verifying_key_hex(),
        )?;
        assert_eq!(new_epoch, 2);

        // Legacy epoch-1 positive attestations are strictly isolated; score resets to Unverified prior (35)!
        let after = ledger.evaluate_agent_reputation("seller-erc8004")?;
        assert_eq!(after.owner_epoch, 2);
        assert_eq!(after.kya_tier, KyaVerificationTier::Unverified);
        assert_eq!(after.score, 35);
        assert_eq!(after.verified_receipt_count, 0);
        assert_eq!(after.unique_counterparties, 0);

        // Stale epoch-1 attestation is rejected immediately.
        let buyer_4 = derive_identity("buyer-e1-4");
        ledger.register_agent(make_binding(
            "buyer-e1-4",
            "corp_4",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer_4,
        ))?;
        let stale_receipt = make_settlement_receipt(
            "tx-stale",
            "buyer-e1-4",
            "seller-erc8004",
            10_000,
            "USD",
            &gate,
        )?;
        let stale_att = make_signed_attestation(
            "att-stale",
            "seller-erc8004",
            ReputationRole::Seller,
            1,
            "buyer-e1-4",
            &stale_receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_500,
            &buyer_4,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                stale_att,
                &stale_receipt,
                &buyer_4.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        Ok(())
    }

    #[test]
    fn pairwise_sybil_dampening_imposes_hard_ceiling_for_repeat_counterparty()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let sybil_buyer = derive_identity("sybil-buyer");
        let seller = derive_identity("sybil-target-seller");

        ledger.register_agent(make_binding(
            "sybil-buyer",
            "sybil_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &sybil_buyer,
        ))?;
        ledger.register_agent(make_binding(
            "sybil-target-seller",
            "target_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller,
        ))?;

        // Spam 8 perfect 10_000-bps trades from the SAME counterparty.
        // Effective weights: 100% + 50% + 25% + 10% + 0% + 0% + 0% + 0% = 185% -> +18 pts max!
        for idx in 1..=8_u64 {
            let receipt = make_settlement_receipt(
                &format!("tx-sybil-{idx}"),
                "sybil-buyer",
                "sybil-target-seller",
                5_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-sybil-{idx}"),
                "sybil-target-seller",
                ReputationRole::Seller,
                1,
                "sybil-buyer",
                &receipt,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_000_100 + idx,
                &sybil_buyer,
            )?;
            ledger.record_receipt_backed_attestation(
                att,
                &receipt,
                &sybil_buyer.verifying_key_bytes(),
            )?;
        }

        let bd = ledger.evaluate_agent_reputation("sybil-target-seller")?;
        assert_eq!(bd.verified_receipt_count, 8);
        assert_eq!(bd.unique_counterparties, 1);
        assert_eq!(bd.pairwise_damped_count, 7);
        assert_eq!(bd.score, 50 + 18); // Hard ceiling = 68, cannot reach 80!

        let policy = ReputationTrustPolicy::default();
        assert!(matches!(
            policy.evaluate_seller_for_buyer("sybil-target-seller", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 68, .. }
        ));
        Ok(())
    }

    #[test]
    fn circular_wash_trading_detects_2node_reciprocal_and_3node_rings_while_allowing_asymmetric_trade()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate");

        // --- Case A: 2-node reciprocal wash-trading loop (`A -> B` $100, `B -> A` $95) ---
        let mut ledger_2 = make_ledger_with_gate(&gate)?;
        let a_id = derive_identity("wash-a");
        let b_id = derive_identity("wash-b");
        ledger_2.register_agent(make_binding(
            "wash-a",
            "a_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &a_id,
        ))?;
        ledger_2.register_agent(make_binding(
            "wash-b",
            "b_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &b_id,
        ))?;

        let r_ab = make_settlement_receipt("tx-ab", "wash-a", "wash-b", 10_000, "USD", &gate)?;
        let att_b = make_signed_attestation(
            "att-b",
            "wash-b",
            ReputationRole::Seller,
            1,
            "wash-a",
            &r_ab,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100,
            &a_id,
        )?;
        ledger_2.record_receipt_backed_attestation(att_b, &r_ab, &a_id.verifying_key_bytes())?;

        let r_ba = make_settlement_receipt("tx-ba", "wash-b", "wash-a", 9_500, "USD", &gate)?;
        let att_a = make_signed_attestation(
            "att-a",
            "wash-a",
            ReputationRole::Seller,
            1,
            "wash-b",
            &r_ba,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_200,
            &b_id,
        )?;
        ledger_2.record_receipt_backed_attestation(att_a, &r_ba, &b_id.verifying_key_bytes())?;

        let bd_a = ledger_2.evaluate_agent_reputation("wash-a")?;
        let bd_b = ledger_2.evaluate_agent_reputation("wash-b")?;
        assert!(bd_a.wash_trading_flagged);
        assert!(bd_b.wash_trading_flagged);
        assert_eq!(
            bd_a.wash_trading_cycles,
            vec![vec![
                "wash-a".to_string(),
                "wash-b".to_string(),
                "wash-a".to_string()
            ]]
        );
        // Circular edges excluded from positive gain (+0) and -20 integrity penalty applied (50 - 20 = 30).
        assert_eq!(bd_a.score, 30);
        assert_eq!(bd_b.score, 30);
        assert_eq!(bd_a.unique_counterparties, 0);

        // --- Case B: Legitimate asymmetric reciprocal commerce ($100 vs $50,000) NOT flagged ---
        let mut ledger_asym = make_ledger_with_gate(&gate)?;
        ledger_asym.register_agent(make_binding(
            "wash-a",
            "a_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &a_id,
        ))?;
        ledger_asym.register_agent(make_binding(
            "wash-b",
            "b_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &b_id,
        ))?;
        let r_small =
            make_settlement_receipt("tx-small", "wash-a", "wash-b", 10_000, "USD", &gate)?;
        let r_large =
            make_settlement_receipt("tx-large", "wash-b", "wash-a", 5_000_000, "USD", &gate)?;
        ledger_asym.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-asym-b",
                "wash-b",
                ReputationRole::Seller,
                1,
                "wash-a",
                &r_small,
                10_000,
                vec![],
                1_700_000_100,
                &a_id,
            )?,
            &r_small,
            &a_id.verifying_key_bytes(),
        )?;
        ledger_asym.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-asym-a",
                "wash-a",
                ReputationRole::Seller,
                1,
                "wash-b",
                &r_large,
                10_000,
                vec![],
                1_700_000_200,
                &b_id,
            )?,
            &r_large,
            &b_id.verifying_key_bytes(),
        )?;
        let bd_asym = ledger_asym.evaluate_agent_reputation("wash-a")?;
        assert!(!bd_asym.wash_trading_flagged);
        assert_eq!(bd_asym.score, 60);

        // --- Case C: 3-node circular wash-trading ring (`A -> B -> C -> A`) ---
        let mut ledger_3 = make_ledger_with_gate(&gate)?;
        let c_id = derive_identity("wash-c");
        for (name, id) in [("ring-a", &a_id), ("ring-b", &b_id), ("ring-c", &c_id)] {
            ledger_3.register_agent(make_binding(
                name,
                name,
                KyaVerificationTier::VerifiedEnterpriseKyb,
                id,
            ))?;
        }
        let edges = [
            ("tx-3-1", "att-3-1", "ring-a", &a_id, "ring-b", 50_000_u64),
            ("tx-3-2", "att-3-2", "ring-b", &b_id, "ring-c", 49_500_u64),
            ("tx-3-3", "att-3-3", "ring-c", &c_id, "ring-a", 49_000_u64),
        ];
        for (idx, (tx, att_id, buyer, buyer_id, seller, amt)) in edges.iter().enumerate() {
            let r = make_settlement_receipt(tx, buyer, seller, *amt, "USD", &gate)?;
            let att = make_signed_attestation(
                att_id,
                seller,
                ReputationRole::Seller,
                1,
                buyer,
                &r,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_000_100 + u64::try_from(idx).unwrap_or(0),
                buyer_id,
            )?;
            ledger_3.record_receipt_backed_attestation(att, &r, &buyer_id.verifying_key_bytes())?;
        }

        for member in ["ring-a", "ring-b", "ring-c"] {
            let bd = ledger_3.evaluate_agent_reputation(member)?;
            assert!(bd.wash_trading_flagged);
            assert_eq!(
                bd.wash_trading_cycles,
                vec![vec![
                    "ring-a".to_string(),
                    "ring-b".to_string(),
                    "ring-c".to_string(),
                    "ring-a".to_string()
                ]]
            );
            // 60 prior + 0 circular gain - 20 wash-trading penalty = 40.
            assert_eq!(bd.score, 40);
        }
        Ok(())
    }

    #[test]
    fn security_incident_rug_pull_slash_quarantines_and_persists_across_owner_transfer()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let seller_id = derive_identity("rugpull-seller");
        let shell_owner = derive_identity("shell-owner");
        ledger.register_agent(make_binding(
            "rugpull-seller",
            "shady_corp",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &seller_id,
        ))?;

        // Immediate gate-signed rug-pull slash unconditionally forces quarantined=true, score=0!
        let slash = SignedSecuritySlash::seal_and_sign(
            "slash-rugpull-001",
            "rugpull-seller",
            1,
            ReputationTag::SecurityViolationRugPull,
            "blake3:deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd",
            1_700_000_999,
            &gate,
        )?;
        ledger.record_security_slash(&slash)?;

        let bd = ledger.evaluate_agent_reputation("rugpull-seller")?;
        assert!(bd.quarantined);
        assert_eq!(bd.security_incidents, 1);
        assert_eq!(bd.score, 0);

        let policy = ReputationTrustPolicy::default();
        assert!(matches!(
            policy.evaluate_seller_for_buyer("rugpull-seller", true, &ledger)?,
            SellerTrustDecision::BlockSeller { score: 0, .. }
        ));
        assert!(matches!(
            policy.evaluate_trust_gate(
                "rugpull-seller",
                ReputationRole::Seller,
                true,
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            )?,
            TrustGateDecision::HardBlocked {
                score: 0,
                quarantined: true,
                ..
            }
        ));
        assert!(matches!(
            policy.require_minimum_reputation("rugpull-seller", 50, &ledger),
            Err(WebMcpGateError::ReputationInsufficient { score: 0, .. })
        ));

        // RT-29: Bad actor attempting to escape/launder quarantine via principal ownership transfer
        // (unsigned or dual-signed) is REJECTED fail-closed with `SecurityQuarantineActive`, and
        // remains permanently quarantined at score 0!
        assert!(matches!(
            ledger.transfer_principal_owner(
                "rugpull-seller",
                "new_shell_co",
                &shell_owner.verifying_key_hex(),
            ),
            Err(WebMcpGateError::SecurityQuarantineActive { .. })
        ));
        let signed_escape_attempt = OwnerEpochTransferProof::seal_dual_signed(
            "rugpull-seller",
            1,
            "new_shell_co",
            1_700_001_000,
            &seller_id,
            &shell_owner,
        )?;
        assert!(matches!(
            ledger.transfer_principal_owner_signed(&signed_escape_attempt, 1_700_001_005),
            Err(WebMcpGateError::SecurityQuarantineActive { .. })
        ));
        let bd_after = ledger.evaluate_agent_reputation("rugpull-seller")?;
        assert_eq!(bd_after.owner_epoch, 1);
        assert!(bd_after.quarantined);
        assert_eq!(bd_after.security_incidents, 1);
        assert_eq!(bd_after.score, 0);
        assert!(matches!(
            policy.evaluate_seller_for_buyer("rugpull-seller", false, &ledger)?,
            SellerTrustDecision::BlockSeller { score: 0, .. }
        ));
        Ok(())
    }

    #[test]
    fn dynamic_commerce_policy_gates_seller_hnp_and_buyer_invoice_net_terms()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let seller = derive_identity("trusted-seller");
        let buyer_kyb = derive_identity("trusted-buyer");
        let buyer_unverified = derive_identity("unverified-buyer");

        ledger.register_agent(make_binding(
            "trusted-seller",
            "seller_ent",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &seller,
        ))?;
        ledger.register_agent(make_binding(
            "trusted-buyer",
            "buyer_ent",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &buyer_kyb,
        ))?;
        ledger.register_agent(make_binding(
            "unverified-buyer",
            "anon_shop",
            KyaVerificationTier::Unverified,
            &buyer_unverified,
        ))?;

        let policy = ReputationTrustPolicy::default();

        // Initially: seller (score 60, 0 buyers) requires HITL; buyer (score 60, 0 sellers) requires upfront rail.
        assert!(matches!(
            policy.evaluate_seller_for_buyer("trusted-seller", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 60, .. }
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "trusted-buyer",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::RequireUpfrontRailOnly { score: 60, .. }
        ));
        // Unverified buyer autonomous discount is capped at 300 bps even when governance permits 1000 bps.
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("unverified-buyer", 1_000, &ledger),
            300
        );
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("trusted-buyer", 1_000, &ledger),
            1_000
        );

        // Give `trusted-seller` 3 unique verified buyers -> score = 60 + 30 = 90 -> AllowAutonomousHnp (1.25x)!
        for idx in 1..=3_u64 {
            let b_name = format!("hnp-buyer-{idx}");
            let b_id = derive_identity(&b_name);
            ledger.register_agent(make_binding(
                &b_name,
                &format!("b_co_{idx}"),
                KyaVerificationTier::DomainVerifiedDidWeb,
                &b_id,
            ))?;
            let r = make_settlement_receipt(
                &format!("tx-hnp-{idx}"),
                &b_name,
                "trusted-seller",
                30_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-hnp-{idx}"),
                "trusted-seller",
                ReputationRole::Seller,
                1,
                &b_name,
                &r,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_000_100 + idx,
                &b_id,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &b_id.verifying_key_bytes())?;
        }
        assert_eq!(
            policy.evaluate_seller_for_buyer("trusted-seller", true, &ledger)?,
            SellerTrustDecision::AllowAutonomousHnp {
                score: 90,
                ceiling_multiplier_bps: 12_500,
            }
        );

        // Give `trusted-buyer` 2 unique verified sellers -> score = 60 + 20 = 80 -> UnlockNetTermsAndDiscounts (30 days)!
        for idx in 1..=2_u64 {
            let s_name = format!("net-seller-{idx}");
            let s_id = derive_identity(&s_name);
            ledger.register_agent(make_binding(
                &s_name,
                &format!("s_co_{idx}"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &s_id,
            ))?;
            let r = make_settlement_receipt(
                &format!("tx-net-{idx}"),
                "trusted-buyer",
                &s_name,
                40_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-net-{idx}"),
                "trusted-buyer",
                ReputationRole::Buyer,
                1,
                &s_name,
                &r,
                10_000,
                vec![ReputationTag::PaymentSettledOnTime],
                1_700_000_200 + idx,
                &s_id,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &s_id.verifying_key_bytes())?;
        }
        assert_eq!(
            policy.evaluate_buyer_for_seller(
                "trusted-buyer",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                score: 80,
                max_net_days: 30,
            }
        );

        // Verify `from_governance_yaml` synchronization with `GovernanceYamlRules`.
        let gov = GovernanceYamlRules {
            min_seller_reputation_for_hnp: 75,
            min_buyer_reputation_for_net_terms: 70,
            max_autonomous_discount_bps: 250,
            ..GovernanceYamlRules::default()
        }
        .with_computed_digest()?;
        let synced = ReputationTrustPolicy::from_governance_yaml(&gov);
        assert_eq!(synced.min_seller_score_for_hnp, 75);
        assert_eq!(synced.min_buyer_score_for_net_terms, 70);
        assert_eq!(synced.max_autonomous_discount_for_unverified_buyer_bps, 250);
        Ok(())
    }

    #[test]
    fn asymmetric_sla_breach_and_dispute_lost_penalties_reduce_score_without_quarantine()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let buyer = derive_identity("dispute-buyer");
        let seller = derive_identity("dispute-seller");

        ledger.register_agent(make_binding(
            "dispute-buyer",
            "buyer_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer,
        ))?;
        ledger.register_agent(make_binding(
            "dispute-seller",
            "seller_co",
            KyaVerificationTier::NetworkTokenizedTap,
            &seller,
        ))?;

        let r1 = make_settlement_receipt(
            "tx-sla",
            "dispute-buyer",
            "dispute-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att1 = make_signed_attestation(
            "att-sla",
            "dispute-seller",
            ReputationRole::Seller,
            1,
            "dispute-buyer",
            &r1,
            5_000,
            vec![ReputationTag::SlaBreach],
            1_700_000_100,
            &buyer,
        )?;
        ledger.record_receipt_backed_attestation(att1, &r1, &buyer.verifying_key_bytes())?;
        let bd1 = ledger.evaluate_agent_reputation("dispute-seller")?;
        assert_eq!(bd1.score, 50); // 65 - 15 = 50
        assert!(!bd1.quarantined);

        let r2 = make_settlement_receipt(
            "tx-dispute",
            "dispute-buyer",
            "dispute-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att2 = make_signed_attestation(
            "att-dispute",
            "dispute-seller",
            ReputationRole::Seller,
            1,
            "dispute-buyer",
            &r2,
            5_000,
            vec![ReputationTag::DisputeLost],
            1_700_000_200,
            &buyer,
        )?;
        ledger.record_receipt_backed_attestation(att2, &r2, &buyer.verifying_key_bytes())?;
        let bd2 = ledger.evaluate_agent_reputation("dispute-seller")?;
        assert_eq!(bd2.score, 25); // 65 - 15 - 25 = 25 (< 30 HITL floor!)
        assert!(!bd2.quarantined);

        let policy = ReputationTrustPolicy::default();
        assert!(matches!(
            policy.evaluate_seller_for_buyer("dispute-seller", false, &ledger)?,
            SellerTrustDecision::BlockSeller { score: 25, .. }
        ));
        Ok(())
    }

    #[test]
    fn helpers_cover_exact_boundaries_overflow_safety_and_cycle_canonicalization() {
        // Pairwise anti-Sybil weight schedule boundaries.
        assert_eq!(pairwise_sybil_weight_pct(0), 0);
        assert_eq!(pairwise_sybil_weight_pct(1), 100);
        assert_eq!(pairwise_sybil_weight_pct(2), 50);
        assert_eq!(pairwise_sybil_weight_pct(3), 25);
        assert_eq!(pairwise_sybil_weight_pct(4), 10);
        assert_eq!(pairwise_sybil_weight_pct(5), 0);
        assert_eq!(pairwise_sybil_weight_pct(u64::MAX), 0);

        // Wash-trading amount similarity boundaries (exact 80.00% threshold & u64::MAX safety).
        assert!(!amounts_within_wash_tolerance(0, 0));
        assert!(!amounts_within_wash_tolerance(0, 10_000));
        assert!(!amounts_within_wash_tolerance(10_000, 0));
        assert!(amounts_within_wash_tolerance(8_000, 10_000));
        assert!(amounts_within_wash_tolerance(10_000, 8_000));
        assert!(!amounts_within_wash_tolerance(7_999, 10_000));
        assert!(!amounts_within_wash_tolerance(10_000, 7_999));
        assert!(amounts_within_wash_tolerance(u64::MAX, u64::MAX));

        // Canonical cycle rotation and empty slice guard.
        assert!(canonicalize_cycle(&[]).is_empty());
        assert_eq!(
            canonicalize_cycle(&["z", "a"]),
            vec!["a".to_string(), "z".to_string(), "a".to_string()]
        );
        assert_eq!(
            canonicalize_cycle(&["c", "a", "b"]),
            vec![
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "a".to_string()
            ]
        );

        // KYA tier verification predicates and ordering.
        assert!(!KyaVerificationTier::Unverified.is_verified());
        assert!(KyaVerificationTier::DomainVerifiedDidWeb.is_verified());
        assert!(KyaVerificationTier::VerifiedEnterpriseKyb.is_verified());
        assert!(KyaVerificationTier::NetworkTokenizedTap.is_verified());
        assert!(KyaVerificationTier::Unverified < KyaVerificationTier::DomainVerifiedDidWeb);
        assert!(
            KyaVerificationTier::DomainVerifiedDidWeb < KyaVerificationTier::VerifiedEnterpriseKyb
        );
        assert!(
            KyaVerificationTier::VerifiedEnterpriseKyb < KyaVerificationTier::NetworkTokenizedTap
        );

        // Tag classification & penalty matrix for all 7 variants.
        for tag in [
            ReputationTag::FulfillmentOnTime,
            ReputationTag::PriceIntegrity,
            ReputationTag::PaymentSettledOnTime,
        ] {
            assert!(!tag.is_negative());
            assert!(!tag.is_security_quarantine_tag());
            assert_eq!(tag.penalty_points(), 0);
        }
        assert!(ReputationTag::SlaBreach.is_negative());
        assert!(!ReputationTag::SlaBreach.is_security_quarantine_tag());
        assert_eq!(ReputationTag::SlaBreach.penalty_points(), 15);
        assert!(ReputationTag::DisputeLost.is_negative());
        assert!(!ReputationTag::DisputeLost.is_security_quarantine_tag());
        assert_eq!(ReputationTag::DisputeLost.penalty_points(), 25);
        for sec_tag in [
            ReputationTag::SecurityViolationRugPull,
            ReputationTag::SecurityViolationInjection,
        ] {
            assert!(sec_tag.is_negative());
            assert!(sec_tag.is_security_quarantine_tag());
            assert_eq!(sec_tag.penalty_points(), 45);
        }
    }

    #[test]
    fn binding_validation_key_decoding_revocation_registry_and_epoch_overflow_guards()
    -> Result<(), WebMcpGateError> {
        let valid_id = derive_identity("valid-agent");
        let born_revoked_id = derive_identity("born-revoked-agent");
        let max_epoch_id = derive_identity("max-epoch-agent-key");
        let valid_hex_upper = valid_id.verifying_key_hex().to_ascii_uppercase();

        // Short hex, non-hex, leading/trailing whitespace, and invalid Ed25519 curve point are all rejected.
        assert!(matches!(
            decode_ed25519_verifying_key_hex(&format!("{} ", valid_id.verifying_key_hex())),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            decode_ed25519_verifying_key_hex("abcd"),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            decode_ed25519_verifying_key_hex(&"z".repeat(64)),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        // `y = 2` (0x02, 0x00, ...) is not a valid compressed Edwards Y coordinate in Ed25519.
        let non_curve_hex = format!("02{}", "00".repeat(31));
        assert!(matches!(
            decode_ed25519_verifying_key_hex(&non_curve_hex),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Non-canonical agent_id and principal_company_id rejected by validate() with CanonicalIdentifierInvalid.
        let mut bad_agent = make_binding(
            "   ",
            "acme",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &valid_id,
        );
        assert!(matches!(
            bad_agent.validate(),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        bad_agent.agent_id = "agent-ok".to_string();
        bad_agent.principal_company_id = "  ".to_string();
        assert!(matches!(
            bad_agent.validate(),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));

        // Standalone RevokedAgentRegistry edge cases.
        let mut rev_reg = RevokedAgentRegistry::new();
        assert!(rev_reg.is_empty());
        assert_eq!(rev_reg.len(), 0);
        assert!(rev_reg.ensure_not_revoked("clean-agent").is_ok());
        assert!(matches!(
            rev_reg.revoke_agent("", "reason"),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            rev_reg.revoke_agent("agent-x", "   "),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        rev_reg.revoke_agent("agent-x", "key leak")?;
        assert!(!rev_reg.is_empty());
        assert_eq!(rev_reg.len(), 1);
        assert!(rev_reg.is_revoked("agent-x")?);
        assert_eq!(rev_reg.revocation_reason("agent-x")?, Some("key leak"));
        assert!(matches!(
            rev_reg.ensure_not_revoked("agent-x"),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));

        // Ledger registration normalization, duplicate agent/key rejection, pre-revocation, and epoch overflow.
        let mut ledger = ReputationLedger::new();
        let mut upper_binding = make_binding(
            "upper-agent",
            "corp_a",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &valid_id,
        );
        upper_binding.verifying_key_hex = valid_hex_upper;
        ledger.register_agent(upper_binding.clone())?;
        let stored = ledger.try_get_binding("upper-agent")?;
        assert!(stored.is_some());
        if let Some(b) = stored {
            assert_eq!(b.verifying_key_hex, valid_id.verifying_key_hex());
            assert_eq!(b.verifying_key_bytes()?, valid_id.verifying_key_bytes());
        }
        // Duplicate agent_id registration rejected.
        assert!(matches!(
            ledger.register_agent(upper_binding),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        // Duplicate Ed25519 verifying_key_hex under a different agent_id rejected (1:1 key uniqueness!).
        assert!(matches!(
            ledger.register_agent(make_binding(
                "shared-key-alias",
                "corp_alias",
                KyaVerificationTier::DomainVerifiedDidWeb,
                &valid_id,
            )),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Pre-revoked agent cannot register later.
        let pre_rev_key = derive_identity("pre-rev-key");
        ledger.revoke_agent("pre-revoked", "sanctioned")?;
        assert!(ledger.revoked_registry().is_revoked("pre-revoked")?);
        assert_eq!(ledger.revocation_reason("pre-revoked")?, Some("sanctioned"));
        assert!(matches!(
            ledger.register_agent(make_binding(
                "pre-revoked",
                "corp_b",
                KyaVerificationTier::Unverified,
                &pre_rev_key
            )),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));

        // Registering a binding already marked `revoked: true` populates both principal & key kill switches.
        let mut already_revoked = make_binding(
            "born-revoked",
            "corp_c",
            KyaVerificationTier::Unverified,
            &born_revoked_id,
        );
        already_revoked.revoked = true;
        ledger.register_agent(already_revoked)?;
        assert!(ledger.is_revoked("born-revoked")?);
        assert!(matches!(
            ledger.register_agent(make_binding(
                "born-revoked-rebind",
                "corp_d",
                KyaVerificationTier::Unverified,
                &born_revoked_id,
            )),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));

        // `transfer_principal_owner` rejects revoked, unregistered, non-canonical company, bad vk, and u64::MAX overflow.
        let new_id = derive_identity("new-key");
        assert!(matches!(
            ledger.transfer_principal_owner("born-revoked", "co2", &new_id.verifying_key_hex()),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner("ghost-agent", "co2", &new_id.verifying_key_hex()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner("upper-agent", "  ", &new_id.verifying_key_hex()),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner("upper-agent", "co2", "badhex"),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        let mut max_epoch_binding = make_binding(
            "max-epoch-agent",
            "corp_max",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &max_epoch_id,
        );
        max_epoch_binding.principal_owner_epoch = u64::MAX;
        ledger.register_agent(max_epoch_binding)?;
        assert!(matches!(
            ledger.transfer_principal_owner("max-epoch-agent", "co2", &new_id.verifying_key_hex()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        Ok(())
    }

    #[test]
    fn record_attestation_and_slash_reject_every_malformed_or_violating_branch()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate-err");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let buyer = derive_identity("buyer-err");
        let seller = derive_identity("seller-err");
        let external_buyer = derive_identity("ext-buyer-err");
        let wrong_key = derive_identity("wrong-key-err");

        ledger.register_agent(make_binding(
            "buyer-err",
            "buyer_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer,
        ))?;
        ledger.register_agent(make_binding(
            "seller-err",
            "seller_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller,
        ))?;

        let receipt =
            make_settlement_receipt("tx-err-1", "buyer-err", "seller-err", 15_000, "USD", &gate)?;

        // 1. sign_with & verify_signature reject rating_bps > 10_000 and empty attestor_kid.
        let mut over_rating = make_signed_attestation(
            "att-over",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert_eq!(over_rating.compute_attestation_hash_sha256()?.len(), 64);
        over_rating.rating_bps = 10_001;
        assert!(matches!(
            over_rating.sign_with(&buyer),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            over_rating.verify_signature(&buyer.verifying_key_bytes()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                over_rating,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        let mut empty_kid = make_signed_attestation(
            "att-empty-kid",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        empty_kid.attestor_kid.clear();
        assert!(matches!(
            empty_kid.verify_signature(&buyer.verifying_key_bytes()),
            Err(WebMcpGateError::AttestationError(_))
        ));

        // 2. Whitespace/empty required field & zero settlement amount rejected.
        let mut ws_id = make_signed_attestation(
            "att-ws",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        ws_id.attestation_id = " ".to_string();
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                ws_id.clone(),
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        ws_id.attestation_id = "att-zero-amt".to_string();
        ws_id.settlement_amount_minor = 0;
        ws_id.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(ws_id, &receipt, &buyer.verifying_key_bytes()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 3. Unregistered subject rejected.
        let unreg_receipt =
            make_settlement_receipt("tx-unreg", "buyer-err", "ghost-seller", 5_000, "USD", &gate)?;
        let unreg_att = make_signed_attestation(
            "att-unreg",
            "ghost-seller",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &unreg_receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                unreg_att,
                &unreg_receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 4. Registered attestor key mismatch rejected.
        let wrong_vk_att = make_signed_attestation(
            "att-wrong-vk",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &wrong_key,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_vk_att,
                &receipt,
                &wrong_key.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 5. Non-admitted audit receipt (re-signed by gate with admitted=false) rejected with UnverifiedReceiptRejected!
        let mut unadmitted = receipt.clone();
        let unadmitted_payload = canonical_settlement_audit_payload(&unadmitted);
        unadmitted.audit_receipt = SignedAuditReceipt::seal_json_and_sign(
            "invoke_gated_sales_tool",
            &unadmitted.buyer_agent_id,
            &unadmitted.merchant_origin,
            Some("complete_checkout"),
            false,
            false,
            &unadmitted_payload,
            None,
            &gate,
        )?;
        let att_unadmitted = make_signed_attestation(
            "att-unadmitted",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &unadmitted,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                att_unadmitted,
                &unadmitted,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        // 6. Mismatched transaction_id, mismatched currency, and wrong party for both Seller & Buyer roles.
        let mut wrong_tx = make_signed_attestation(
            "att-wrong-tx",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        wrong_tx.transaction_id = "tx-other".to_string();
        wrong_tx.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_tx,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        let mut wrong_curr = make_signed_attestation(
            "att-wrong-curr",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        wrong_curr.currency = "EUR".to_string();
        wrong_curr.sign_with(&buyer)?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_curr,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Role swap: rating `seller-err` as Buyer on a receipt where `seller-err` was Merchant.
        let wrong_role_buyer = make_signed_attestation(
            "att-wrong-role-buyer",
            "seller-err",
            ReputationRole::Buyer,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_role_buyer,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Role swap: rating `buyer-err` as Seller on a receipt where `buyer-err` was Buyer.
        let wrong_role_seller = make_signed_attestation(
            "att-wrong-role-seller",
            "buyer-err",
            ReputationRole::Seller,
            1,
            "seller-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_100,
            &seller,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_role_seller,
                &receipt,
                &seller.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 7. Unregistered external attestor is now REJECTED fail-closed (RT-05); once registered,
        //    valid attestation succeeds and duplicate attestation_id across txs fails.
        let ext_r1 =
            make_settlement_receipt("tx-ext-1", "ext-buyer", "seller-err", 10_000, "USD", &gate)?;
        let ext_r2 =
            make_settlement_receipt("tx-ext-2", "ext-buyer", "seller-err", 10_000, "USD", &gate)?;
        let ext_att1 = make_signed_attestation(
            "att-dup-id-global",
            "seller-err",
            ReputationRole::Seller,
            1,
            "ext-buyer",
            &ext_r1,
            10_000,
            vec![],
            1_700_000_100,
            &external_buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                ext_att1.clone(),
                &ext_r1,
                &external_buyer.verifying_key_bytes(),
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        ledger.register_agent(make_binding(
            "ext-buyer",
            "ext_buyer_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &external_buyer,
        ))?;
        ledger.record_receipt_backed_attestation(
            ext_att1,
            &ext_r1,
            &external_buyer.verifying_key_bytes(),
        )?;
        assert_eq!(ledger.attestations().len(), 1);

        let ext_att2_dup_id = make_signed_attestation(
            "att-dup-id-global",
            "seller-err",
            ReputationRole::Seller,
            1,
            "ext-buyer",
            &ext_r2,
            10_000,
            vec![],
            1_700_000_101,
            &external_buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                ext_att2_dup_id,
                &ext_r2,
                &external_buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 8. Legacy unsigned `record_security_incident_slash` rejects malformed IDs/tags and fails closed,
        //    while `record_signed_security_slash` quarantines even unregistered principals and rejects duplicates.
        assert!(matches!(
            ledger.record_security_incident_slash(
                "",
                ReputationTag::SecurityViolationInjection,
                "blake3:abc",
                1_700_000_100
            ),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.record_security_incident_slash(
                "seller-err",
                ReputationTag::SecurityViolationInjection,
                "   ",
                1_700_000_100
            ),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.record_security_incident_slash(
                "seller-err",
                ReputationTag::FulfillmentOnTime,
                "blake3:abc",
                1_700_000_100
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.record_security_incident_slash(
                "unknown-attacker",
                ReputationTag::SecurityViolationInjection,
                "blake3:inj001",
                1_700_000_200,
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        let signed_unreg_slash = ledger.record_gate_signed_security_slash(
            "slash-unreg-001",
            "unknown-attacker",
            ReputationTag::SecurityViolationInjection,
            "blake3:inj001",
            1_700_000_200,
            &gate,
        )?;
        assert_eq!(ledger.security_slashes().len(), 1);
        // Duplicate signed slash rejected.
        assert!(matches!(
            ledger.record_signed_security_slash(&signed_unreg_slash),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        let unreg_slashed = ledger.evaluate_agent_reputation("unknown-attacker")?;
        assert!(unreg_slashed.quarantined);
        assert_eq!(unreg_slashed.score, 0);

        // Revoked attestor or subject cannot record attestations.
        ledger.revoke_agent("buyer-err", "compromised")?;
        let rev_att = make_signed_attestation(
            "att-rev-attestor",
            "seller-err",
            ReputationRole::Seller,
            1,
            "buyer-err",
            &receipt,
            10_000,
            vec![],
            1_700_000_300,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                rev_att,
                &receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        Ok(())
    }

    #[test]
    fn scoring_handles_negative_ratings_clamping_currency_separation_and_policy_tiers()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate-pol");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let policy = ReputationTrustPolicy::default();

        // Non-canonical whitespace seller_id / buyer_id fail closed with CanonicalIdentifierInvalid.
        assert!(matches!(
            policy.evaluate_seller_for_buyer("  ", true, &ledger),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller("  ", SalesPaymentRail::CardNetworkAp2, &ledger),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));

        // Unregistered agent starts at Unverified prior 35, requires HITL / upfront rail.
        let unreg = ledger.evaluate_agent_reputation("brand-new-agent")?;
        assert_eq!(unreg.score, 35);
        assert_eq!(unreg.kya_tier, KyaVerificationTier::Unverified);
        assert!(matches!(
            policy.require_minimum_reputation("brand-new-agent", 50, &ledger),
            Err(WebMcpGateError::ReputationInsufficient { score: 35, .. })
        ));
        assert!(
            policy
                .require_minimum_reputation("brand-new-agent", 35, &ledger)
                .is_ok()
        );

        // 1. High-score TAP seller with ONLY 1 counterparty (score 65 + 18 = 83 >= 80, but unique_buyers = 1 < 3)
        //    MUST still RequireHitlApproval (counterparty diversity gate!).
        let tap_seller = derive_identity("tap-seller");
        let single_buyer = derive_identity("single-buyer");
        ledger.register_agent(make_binding(
            "tap-seller",
            "tap_co",
            KyaVerificationTier::NetworkTokenizedTap,
            &tap_seller,
        ))?;
        ledger.register_agent(make_binding(
            "single-buyer",
            "sb_co",
            KyaVerificationTier::NetworkTokenizedTap,
            &single_buyer,
        ))?;
        for i in 1..=4_u64 {
            let r = make_settlement_receipt(
                &format!("tx-tap-{i}"),
                "single-buyer",
                "tap-seller",
                10_000,
                "USD",
                &gate,
            )?;
            let att_s = make_signed_attestation(
                &format!("att-tap-s-{i}"),
                "tap-seller",
                ReputationRole::Seller,
                1,
                "single-buyer",
                &r,
                10_000,
                vec![],
                1_700_000_100 + i,
                &single_buyer,
            )?;
            ledger.record_receipt_backed_attestation(
                att_s,
                &r,
                &single_buyer.verifying_key_bytes(),
            )?;
            let att_b = make_signed_attestation(
                &format!("att-tap-b-{i}"),
                "single-buyer",
                ReputationRole::Buyer,
                1,
                "tap-seller",
                &r,
                10_000,
                vec![],
                1_700_000_100 + i,
                &tap_seller,
            )?;
            ledger.record_receipt_backed_attestation(
                att_b,
                &r,
                &tap_seller.verifying_key_bytes(),
            )?;
        }
        assert!(matches!(
            policy.evaluate_seller_for_buyer("tap-seller", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 83, .. }
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "single-buyer",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::RequireUpfrontRailOnly { score: 83, .. }
        ));
        // Human-present checkout (`proposed_hnp = false`) always requires HITL even for healthy sellers.
        assert!(matches!(
            policy.evaluate_seller_for_buyer("tap-seller", false, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { .. }
        ));

        // 2. Add 3 more unique buyers -> score reaches 100 (clamped!), ceiling_multiplier_bps = 15_000 (1.50x)!
        for i in 1..=3_u64 {
            let bn = format!("div-buyer-{i}");
            let bid = derive_identity(&bn);
            ledger.register_agent(make_binding(
                &bn,
                &bn,
                KyaVerificationTier::DomainVerifiedDidWeb,
                &bid,
            ))?;
            let r = make_settlement_receipt(
                &format!("tx-div-{i}"),
                &bn,
                "tap-seller",
                10_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-div-{i}"),
                "tap-seller",
                ReputationRole::Seller,
                1,
                &bn,
                &r,
                10_000,
                vec![],
                1_700_000_200 + i,
                &bid,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &bid.verifying_key_bytes())?;
        }
        assert_eq!(
            policy.evaluate_seller_for_buyer("tap-seller", true, &ledger)?,
            SellerTrustDecision::AllowAutonomousHnp {
                score: 100,
                ceiling_multiplier_bps: 15_000,
            }
        );

        // 3. Add 1 more unique seller for `single-buyer` (TAP, score 65 + 18 + 10 = 93 >= 90) -> 60 net days!
        let second_seller = derive_identity("second-seller");
        ledger.register_agent(make_binding(
            "second-seller",
            "ss_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &second_seller,
        ))?;
        let r_ss = make_settlement_receipt(
            "tx-ss-1",
            "single-buyer",
            "second-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att_ss = make_signed_attestation(
            "att-ss-1",
            "single-buyer",
            ReputationRole::Buyer,
            1,
            "second-seller",
            &r_ss,
            10_000,
            vec![],
            1_700_000_300,
            &second_seller,
        )?;
        ledger.record_receipt_backed_attestation(
            att_ss,
            &r_ss,
            &second_seller.verifying_key_bytes(),
        )?;
        assert_eq!(
            policy.evaluate_buyer_for_seller(
                "single-buyer",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                score: 93,
                max_net_days: 60,
            }
        );

        // 4. Negative rating_bps (< 5000) reduces score; quarantined / revoked discount ceiling = 0.
        let low_rating_seller = derive_identity("low-rating-seller");
        ledger.register_agent(make_binding(
            "low-rating-seller",
            "lr_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &low_rating_seller,
        ))?;
        let r_bad = make_settlement_receipt(
            "tx-low-rating",
            "single-buyer",
            "low-rating-seller",
            10_000,
            "EUR",
            &gate,
        )?;
        let att_bad = make_signed_attestation(
            "att-low-rating",
            "low-rating-seller",
            ReputationRole::Seller,
            1,
            "single-buyer",
            &r_bad,
            0, // 0 bps -> -10 pts (50 - 10 = 40)
            vec![],
            1_700_000_400,
            &single_buyer,
        )?;
        ledger.record_receipt_backed_attestation(
            att_bad,
            &r_bad,
            &single_buyer.verifying_key_bytes(),
        )?;
        assert_eq!(
            ledger.evaluate_agent_reputation("low-rating-seller")?.score,
            40
        );

        // Quarantined buyer -> BlockBuyer (score = 0) & effective discount = 0.
        let bad_buyer = derive_identity("bad-buyer");
        ledger.register_agent(make_binding(
            "bad-buyer",
            "bb_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &bad_buyer,
        ))?;
        ledger.record_gate_signed_security_slash(
            "slash-bad-buyer-1",
            "bad-buyer",
            ReputationTag::SecurityViolationInjection,
            "blake3:prompt-inj-999",
            1_700_000_500,
            &gate,
        )?;
        assert!(matches!(
            policy.evaluate_buyer_for_seller("bad-buyer", SalesPaymentRail::UsdcX402, &ledger)?,
            BuyerCreditDecision::BlockBuyer { score: 0, .. }
        ));
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("bad-buyer", 1_000, &ledger),
            0
        );

        // Wash-trading flagged seller & buyer get downgraded to HITL / upfront rail only & 0 discount!
        let wt_a = derive_identity("wt-pol-a");
        let wt_b = derive_identity("wt-pol-b");
        ledger.register_agent(make_binding(
            "wt-pol-a",
            "wt_a",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &wt_a,
        ))?;
        ledger.register_agent(make_binding(
            "wt-pol-b",
            "wt_b",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &wt_b,
        ))?;
        let r_w1 =
            make_settlement_receipt("tx-wp-1", "wt-pol-a", "wt-pol-b", 10_000, "USD", &gate)?;
        let r_w2 =
            make_settlement_receipt("tx-wp-2", "wt-pol-b", "wt-pol-a", 10_000, "USD", &gate)?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-wp-1",
                "wt-pol-b",
                ReputationRole::Seller,
                1,
                "wt-pol-a",
                &r_w1,
                10_000,
                vec![],
                1_700_000_600,
                &wt_a,
            )?,
            &r_w1,
            &wt_a.verifying_key_bytes(),
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-wp-2",
                "wt-pol-a",
                ReputationRole::Seller,
                1,
                "wt-pol-b",
                &r_w2,
                10_000,
                vec![],
                1_700_000_601,
                &wt_b,
            )?,
            &r_w2,
            &wt_b.verifying_key_bytes(),
        )?;
        // Score is 60 - 20 = 40 (>= 30 HITL floor, but wash_trading_flagged = true).
        assert!(matches!(
            policy.evaluate_seller_for_buyer("wt-pol-a", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 40, .. }
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "wt-pol-a",
                SalesPaymentRail::InvoiceNetTerms,
                &ledger
            )?,
            BuyerCreditDecision::RequireUpfrontRailOnly { score: 40, .. }
        ));
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("wt-pol-a", 1_000, &ledger),
            0
        );

        // Non-quarantined buyer below score 30 (35 prior - 15 SlaBreach attestation = 20) -> BlockBuyer!
        let low_buyer = derive_identity("low-buyer");
        ledger.register_agent(make_binding(
            "low-buyer",
            "lb_co",
            KyaVerificationTier::Unverified,
            &low_buyer,
        ))?;
        let r_sla = make_settlement_receipt(
            "tx-low-buyer-sla",
            "low-buyer",
            "second-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att_sla_buyer = make_signed_attestation(
            "att-low-buyer-sla",
            "low-buyer",
            ReputationRole::Buyer,
            1,
            "second-seller",
            &r_sla,
            5_000,
            vec![ReputationTag::SlaBreach],
            1_700_000_700,
            &second_seller,
        )?;
        ledger.record_receipt_backed_attestation(
            att_sla_buyer,
            &r_sla,
            &second_seller.verifying_key_bytes(),
        )?;
        assert!(matches!(
            policy.evaluate_buyer_for_seller(
                "low-buyer",
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            )?,
            BuyerCreditDecision::BlockBuyer { score: 20, .. }
        ));

        // Base HNP tier (80..90 -> 10_000 bps = 1.00x multiplier) and DomainVerifiedDidWeb seller.
        let base_hnp_seller = derive_identity("base-hnp-seller");
        ledger.register_agent(make_binding(
            "base-hnp-seller",
            "bh_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &base_hnp_seller,
        ))?;
        for i in 1..=3_u64 {
            let bn = format!("bh-buyer-{i}");
            let bid = derive_identity(&bn);
            ledger.register_agent(make_binding(
                &bn,
                &format!("bh_buyer_co_{i}"),
                KyaVerificationTier::DomainVerifiedDidWeb,
                &bid,
            ))?;
            let r = make_settlement_receipt(
                &format!("tx-bh-{i}"),
                &bn,
                "base-hnp-seller",
                10_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-bh-{i}"),
                "base-hnp-seller",
                ReputationRole::Seller,
                1,
                &bn,
                &r,
                10_000,
                vec![],
                1_700_000_800 + i,
                &bid,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &bid.verifying_key_bytes())?;
        }
        assert_eq!(
            policy.evaluate_seller_for_buyer("base-hnp-seller", true, &ledger)?,
            SellerTrustDecision::AllowAutonomousHnp {
                score: 80,
                ceiling_multiplier_bps: 10_000,
            }
        );

        // Serde JSON roundtrip for ReputationLedger & GovernanceYamlRules > 300 bps clamping.
        let serialized = serde_json::to_string(&ledger)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let restored: ReputationLedger = serde_json::from_str(&serialized)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            restored.evaluate_agent_reputation("base-hnp-seller")?,
            ledger.evaluate_agent_reputation("base-hnp-seller")?
        );

        let gov_default = GovernanceYamlRules::default();
        let synced_default = ReputationTrustPolicy::from_governance_yaml(&gov_default);
        assert_eq!(synced_default.min_seller_score_for_hnp, 70);
        assert_eq!(synced_default.min_buyer_score_for_net_terms, 60);
        assert_eq!(
            synced_default.max_autonomous_discount_for_unverified_buyer_bps,
            300
        );
        Ok(())
    }

    #[test]
    fn non_circular_and_cross_currency_trades_are_clean_while_counterparty_security_tags_fail_closed()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("gate-sec");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let a = derive_identity("chain-a");
        let b = derive_identity("chain-b");
        let c = derive_identity("chain-c");
        for (name, id) in [("chain-a", &a), ("chain-b", &b), ("chain-c", &c)] {
            ledger.register_agent(make_binding(
                name,
                name,
                KyaVerificationTier::DomainVerifiedDidWeb,
                id,
            ))?;
        }

        // Non-circular chain `A -> B -> C` (no `C -> A`) plus cross-currency `B -> A` in EUR: NOT wash trading!
        let r_ab_usd =
            make_settlement_receipt("tx-c-1", "chain-a", "chain-b", 10_000, "USD", &gate)?;
        let r_bc_usd =
            make_settlement_receipt("tx-c-2", "chain-b", "chain-c", 10_000, "USD", &gate)?;
        let r_ba_eur =
            make_settlement_receipt("tx-c-3", "chain-b", "chain-a", 10_000, "EUR", &gate)?;

        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-c-1",
                "chain-b",
                ReputationRole::Seller,
                1,
                "chain-a",
                &r_ab_usd,
                10_000,
                vec![],
                1_700_000_100,
                &a,
            )?,
            &r_ab_usd,
            &a.verifying_key_bytes(),
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-c-2",
                "chain-c",
                ReputationRole::Seller,
                1,
                "chain-b",
                &r_bc_usd,
                10_000,
                vec![],
                1_700_000_101,
                &b,
            )?,
            &r_bc_usd,
            &b.verifying_key_bytes(),
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-c-3",
                "chain-a",
                ReputationRole::Seller,
                1,
                "chain-b",
                &r_ba_eur,
                10_000,
                vec![],
                1_700_000_102,
                &b,
            )?,
            &r_ba_eur,
            &b.verifying_key_bytes(),
        )?;

        for name in ["chain-a", "chain-b", "chain-c"] {
            let bd = ledger.evaluate_agent_reputation(name)?;
            assert!(!bd.wash_trading_flagged);
            assert!(bd.wash_trading_cycles.is_empty());
            assert_eq!(bd.score, 60);
        }

        // RT-29: Counterparty attestation attempting to attach `SecurityViolationInjection` is REJECTED fail-closed!
        let r_inj = make_settlement_receipt("tx-inj", "chain-a", "chain-c", 5_000, "USD", &gate)?;
        let rival_quarantine_att = make_signed_attestation(
            "att-inj",
            "chain-c",
            ReputationRole::Seller,
            1,
            "chain-a",
            &r_inj,
            10_000,
            vec![ReputationTag::SecurityViolationInjection],
            1_700_000_200,
            &a,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                rival_quarantine_att,
                &r_inj,
                &a.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        let bd_c = ledger.evaluate_agent_reputation("chain-c")?;
        assert!(!bd_c.quarantined);
        assert_eq!(bd_c.score, 60);
        Ok(())
    }

    // ========================================================================
    // v0.4.0 Wave 1 Negative-Path Security Regression Tests (RT-05, RT-06, RT-29)
    // ========================================================================

    #[test]
    fn rt05_rejects_empty_gate_keys_forged_unsigned_receipt_tampered_payload_and_simulation_typ()
    -> Result<(), WebMcpGateError> {
        let trusted_gate = derive_identity("trusted-gate");
        let rogue_gate = derive_identity("rogue-gate");
        let buyer = derive_identity("rt05-buyer");
        let seller = derive_identity("rt05-seller");

        let valid_receipt = make_settlement_receipt(
            "rt05-tx-1",
            "rt05-buyer",
            "rt05-seller",
            25_000,
            "USD",
            &trusted_gate,
        )?;
        let valid_att = make_signed_attestation(
            "rt05-att-1",
            "rt05-seller",
            ReputationRole::Seller,
            1,
            "rt05-buyer",
            &valid_receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_100_000,
            &buyer,
        )?;

        // (a) Ledger with empty `trusted_gate_verifying_keys` MUST fail closed.
        let mut unconfigured_ledger = ReputationLedger::new();
        unconfigured_ledger.register_agent(make_binding(
            "rt05-buyer",
            "rt05_buyer_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer,
        ))?;
        unconfigured_ledger.register_agent(make_binding(
            "rt05-seller",
            "rt05_seller_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &seller,
        ))?;
        assert!(matches!(
            unconfigured_ledger.record_receipt_backed_attestation(
                valid_att.clone(),
                &valid_receipt,
                &buyer.verifying_key_bytes(),
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        let mut ledger = unconfigured_ledger
            .with_trusted_gate_key(trusted_gate.kid(), trusted_gate.verifying_key_bytes())?;
        // Conflicting gate key re-registration for the same `kid` MUST fail closed.
        assert!(matches!(
            ledger.register_trusted_gate_key(trusted_gate.kid(), rogue_gate.verifying_key_bytes()),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // (b) Receipt signed by an untrusted rogue gate key (`signer_kid` unknown) -> UnverifiedReceiptRejected.
        let rogue_receipt = make_settlement_receipt(
            "rt05-tx-rogue",
            "rt05-buyer",
            "rt05-seller",
            25_000,
            "USD",
            &rogue_gate,
        )?;
        let rogue_att = make_signed_attestation(
            "rt05-att-rogue",
            "rt05-seller",
            ReputationRole::Seller,
            1,
            "rt05-buyer",
            &rogue_receipt,
            10_000,
            vec![],
            1_700_100_001,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                rogue_att,
                &rogue_receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        // (c) Forged unsigned receipt (`admitted: true`, empty detached JWS) -> rejected!
        let mut unsigned_receipt = valid_receipt.clone();
        unsigned_receipt.audit_receipt.ed25519_detached_jws.clear();
        assert!(
            ledger
                .record_receipt_backed_attestation(
                    valid_att.clone(),
                    &unsigned_receipt,
                    &buyer.verifying_key_bytes()
                )
                .is_err()
        );

        // (d) Sandbox `WebMcpSimulationReceipt` JOSE `typ` signed by the real trusted gate key -> JwsTypMismatch!
        let mut sim_receipt = valid_receipt.clone();
        let sim_payload = canonical_settlement_audit_payload(&sim_receipt);
        sim_receipt.audit_receipt = SignedAuditReceipt::seal_json_and_sign_typed(
            0,
            1_700_100_000,
            "invoke_gated_sales_tool",
            "rt05-buyer",
            &sim_receipt.merchant_origin,
            Some("complete_checkout"),
            false,
            true,
            &sim_payload,
            None,
            JwsArtifactTyp::WebMcpSimulationReceipt,
            &trusted_gate,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                valid_att.clone(),
                &sim_receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::JwsTypMismatch { .. })
        ));

        // (e) Wrong audit receipt `operation` (even when signed by trusted gate) -> UnverifiedReceiptRejected!
        let mut wrong_op_receipt = valid_receipt.clone();
        wrong_op_receipt.audit_receipt = SignedAuditReceipt::seal_json_and_sign(
            "historical_ap2_settlement",
            "rt05-buyer",
            &wrong_op_receipt.merchant_origin,
            Some("complete_checkout"),
            false,
            true,
            &sim_payload,
            None,
            &trusted_gate,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                valid_att,
                &wrong_op_receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        // (f) Mutated receipt field (`total_amount_minor` inflated after gate sealed `audit_receipt`) -> UnverifiedReceiptRejected!
        let mut tampered_amount_receipt = valid_receipt.clone();
        tampered_amount_receipt.total_amount_minor = 999_999;
        let tampered_amount_att = make_signed_attestation(
            "rt05-att-tampered-amt",
            "rt05-seller",
            ReputationRole::Seller,
            1,
            "rt05-buyer",
            &tampered_amount_receipt,
            10_000,
            vec![],
            1_700_100_002,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                tampered_amount_att,
                &tampered_amount_receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        // (g) Non-canonical `transaction_id != BASE64URL(checkout_hash)` (even if re-signed by gate!) -> UnverifiedReceiptRejected!
        let mut fake_txid_receipt = valid_receipt;
        fake_txid_receipt.transaction_id = "forged-tx-id-not-base64url-checkout-hash".to_string();
        let fake_txid_payload = canonical_settlement_audit_payload(&fake_txid_receipt);
        fake_txid_receipt.audit_receipt = SignedAuditReceipt::seal_json_and_sign(
            "invoke_gated_sales_tool",
            "rt05-buyer",
            &fake_txid_receipt.merchant_origin,
            Some("complete_checkout"),
            false,
            true,
            &fake_txid_payload,
            None,
            &trusted_gate,
        )?;
        let fake_txid_att = make_signed_attestation(
            "rt05-att-fake-txid",
            "rt05-seller",
            ReputationRole::Seller,
            1,
            "rt05-buyer",
            &fake_txid_receipt,
            10_000,
            vec![],
            1_700_100_003,
            &buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                fake_txid_att,
                &fake_txid_receipt,
                &buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));
        assert!(ledger.attestations().is_empty());
        Ok(())
    }

    #[test]
    fn rt05_rejects_unregistered_sockpuppet_attestor_same_company_self_dealing_and_wrong_jws_typ()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("rt05-gate-2");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let seller = derive_identity("rt05-target-seller");
        let sockpuppet = derive_identity("rt05-sockpuppet");
        let sister_agent = derive_identity("rt05-sister-agent");

        ledger.register_agent(make_binding(
            "rt05-target-seller",
            "shared_holding_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &seller,
        ))?;

        // 1. Unregistered sockpuppet attestor MUST fail closed with UnverifiedReceiptRejected.
        let sock_receipt = make_settlement_receipt(
            "rt05-sock-tx",
            "rt05-sockpuppet",
            "rt05-target-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let sock_att = make_signed_attestation(
            "rt05-sock-att",
            "rt05-target-seller",
            ReputationRole::Seller,
            1,
            "rt05-sockpuppet",
            &sock_receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_100_100,
            &sockpuppet,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                sock_att,
                &sock_receipt,
                &sockpuppet.verifying_key_bytes()
            ),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        // 2. Registered attestor belonging to the SAME `CompanyId` (`shared_holding_co`) MUST fail closed!
        ledger.register_agent(make_binding(
            "rt05-sister-agent",
            "shared_holding_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &sister_agent,
        ))?;
        let self_deal_receipt = make_settlement_receipt(
            "rt05-selfdeal-tx",
            "rt05-sister-agent",
            "rt05-target-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let self_deal_att = make_signed_attestation(
            "rt05-selfdeal-att",
            "rt05-target-seller",
            ReputationRole::Seller,
            1,
            "rt05-sister-agent",
            &self_deal_receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_100_101,
            &sister_agent,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                self_deal_att,
                &self_deal_receipt,
                &sister_agent.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // 3. Attestation signed with wrong JOSE `typ` (`Ap2IntentMandate` instead of `Erc8004ReputationAttestation`) -> JwsTypMismatch!
        ledger.register_agent(make_binding(
            "rt05-sockpuppet",
            "independent_buyer_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &sockpuppet,
        ))?;
        let mut wrong_typ_att = make_signed_attestation(
            "rt05-wrong-typ-att",
            "rt05-target-seller",
            ReputationRole::Seller,
            1,
            "rt05-sockpuppet",
            &sock_receipt,
            10_000,
            vec![],
            1_700_100_102,
            &sockpuppet,
        )?;
        wrong_typ_att.attestor_detached_jws = sockpuppet.sign_detached_jws_typed(
            &wrong_typ_att.unsigned_claims(),
            JwsArtifactTyp::Ap2IntentMandate,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                wrong_typ_att,
                &sock_receipt,
                &sockpuppet.verifying_key_bytes()
            ),
            Err(WebMcpGateError::JwsTypMismatch { .. })
        ));

        // 4. Quarantined attestor is barred from submitting attestations (`SecurityQuarantineActive`).
        ledger.record_gate_signed_security_slash(
            "slash-sockpuppet-1",
            "rt05-sockpuppet",
            ReputationTag::SecurityViolationInjection,
            "blake3:sockpuppet-injection",
            1_700_100_103,
            &gate,
        )?;
        let quarantined_att = make_signed_attestation(
            "rt05-quarantined-attestor",
            "rt05-target-seller",
            ReputationRole::Seller,
            1,
            "rt05-sockpuppet",
            &sock_receipt,
            10_000,
            vec![],
            1_700_100_104,
            &sockpuppet,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                quarantined_att,
                &sock_receipt,
                &sockpuppet.verifying_key_bytes()
            ),
            Err(WebMcpGateError::SecurityQuarantineActive { .. })
        ));
        Ok(())
    }

    #[test]
    fn rt06_rejects_whitespace_uppercase_unicode_and_noncanonical_currency_on_all_rw_and_deserialization_paths()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("rt06-gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let policy = ReputationTrustPolicy::default();
        let bad_seller_key = derive_identity("bad-seller");
        let new_key = derive_identity("rt06-new-key");

        ledger.register_agent(make_binding(
            "bad-seller",
            "bad_corp",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &bad_seller_key,
        ))?;
        ledger.record_gate_signed_security_slash(
            "rt06-slash-1",
            "bad-seller",
            ReputationTag::SecurityViolationRugPull,
            "blake3:rt06-rugpull-evidence",
            1_700_200_000,
            &gate,
        )?;

        // Canonical lookup sees quarantined=true, score=0, BlockSeller / HardBlocked.
        assert_eq!(ledger.evaluate_agent_reputation("bad-seller")?.score, 0);
        assert!(matches!(
            policy.evaluate_seller_for_buyer("bad-seller", true, &ledger)?,
            SellerTrustDecision::BlockSeller { score: 0, .. }
        ));

        // Every non-canonical evasion alias ("bad-seller ", " bad-seller", "Bad-Seller", invisible ZWSP, "")
        // MUST fail closed with CanonicalIdentifierInvalid across EVERY read and write API!
        for alias in [
            "bad-seller ",
            " bad-seller",
            "Bad-Seller",
            "bad-seller\u{200B}",
            "",
        ] {
            let alias_key = derive_identity(&format!("k-{alias}"));
            assert!(matches!(
                ledger.register_principal_binding(make_binding(
                    alias,
                    "valid_co",
                    KyaVerificationTier::Unverified,
                    &alias_key,
                )),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.register_principal_binding(make_binding(
                    "valid-agent",
                    alias,
                    KyaVerificationTier::Unverified,
                    &alias_key,
                )),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.transfer_principal_owner(alias, "valid_co", &new_key.verifying_key_hex()),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.transfer_principal_owner("bad-seller", alias, &new_key.verifying_key_hex()),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.revoke_agent(alias, "evasion attempt"),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.is_revoked(alias),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.revocation_reason(alias),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.ensure_not_revoked(alias),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.try_get_binding(alias),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(ledger.get_binding(alias).is_none());
            assert!(matches!(
                SignedSecuritySlash::seal_and_sign(
                    "slash-alias",
                    alias,
                    1,
                    ReputationTag::SecurityViolationRugPull,
                    "blake3:ev",
                    1_700_200_001,
                    &gate,
                ),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.evaluate_agent_reputation(alias),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                policy.evaluate_seller_for_buyer(alias, true, &ledger),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                policy.evaluate_buyer_for_seller(alias, SalesPaymentRail::CardNetworkAp2, &ledger),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                policy.evaluate_trust_gate(
                    alias,
                    ReputationRole::Seller,
                    true,
                    SalesPaymentRail::CardNetworkAp2,
                    &ledger
                ),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                policy.require_minimum_reputation(alias, 1, &ledger),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                policy.try_effective_max_autonomous_discount_bps(alias, 1_000, &ledger),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            // Legacy non-Result shims also fail closed to score=0 / quarantined=true / discount=0!
            let legacy_bd = ledger.compute_score_breakdown(alias);
            assert_eq!(legacy_bd.score, 0);
            assert!(legacy_bd.quarantined);
            assert!(legacy_bd.revoked);
            assert_eq!(
                policy.effective_max_autonomous_discount_bps(alias, 1_000, &ledger),
                0
            );
        }

        // Non-canonical currencies ("usd", "USD ", "BTC") fail closed with CanonicalIdentifierInvalid!
        let buyer_key = derive_identity("rt06-buyer");
        let clean_seller_key = derive_identity("rt06-clean-seller");
        ledger.register_agent(make_binding(
            "rt06-buyer",
            "rt06_buyer_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer_key,
        ))?;
        ledger.register_agent(make_binding(
            "rt06-clean-seller",
            "rt06_seller_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &clean_seller_key,
        ))?;
        for bad_curr in ["usd", "USD ", "BTC", ""] {
            let rec = make_settlement_receipt(
                "rt06-curr-tx",
                "rt06-buyer",
                "rt06-clean-seller",
                10_000,
                bad_curr,
                &gate,
            )?;
            let mut att = ReputationAttestation {
                attestation_id: "rt06-curr-att".to_string(),
                subject_agent_id: "rt06-clean-seller".to_string(),
                subject_role: ReputationRole::Seller,
                subject_owner_epoch: 1,
                attestor_agent_id: "rt06-buyer".to_string(),
                transaction_id: rec.transaction_id.clone(),
                receipt_checkout_hash_sha256: rec.checkout_hash_sha256.clone(),
                settlement_amount_minor: 10_000,
                currency: bad_curr.to_string(),
                rating_bps: 10_000,
                tags: vec![],
                issued_at_unix: 1_700_200_100,
                attestor_kid: buyer_key.kid().to_string(),
                attestor_detached_jws: String::new(),
            };
            assert!(matches!(
                att.sign_with(&buyer_key),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert!(matches!(
                ledger.record_receipt_backed_attestation(
                    att,
                    &rec,
                    &buyer_key.verifying_key_bytes()
                ),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
        }

        // Snapshot deserialization MUST also reject trailing-space agent IDs and tampered unsigned slashes!
        let snapshot_json = serde_json::to_string(&ledger)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let tampered_whitespace_snapshot =
            snapshot_json.replace("\"bad-seller\"", "\"bad-seller \"");
        assert!(serde_json::from_str::<ReputationLedger>(&tampered_whitespace_snapshot).is_err());

        let tampered_uppercase_snapshot = snapshot_json.replace("\"bad-seller\"", "\"Bad-Seller\"");
        assert!(serde_json::from_str::<ReputationLedger>(&tampered_uppercase_snapshot).is_err());
        Ok(())
    }

    #[test]
    fn rt29_blocks_rival_1cent_quarantine_dos_dedups_tags_and_enforces_signed_gate_slash()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("rt29-gate");
        let rogue_gate = derive_identity("rt29-rogue-gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let rival_buyer = derive_identity("rival-buyer");
        let honest_seller = derive_identity("honest-seller");

        ledger.register_agent(make_binding(
            "rival-buyer",
            "rival_llc",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &rival_buyer,
        ))?;
        ledger.register_agent(make_binding(
            "honest-seller",
            "honest_inc",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &honest_seller,
        ))?;

        // 1. Rival executes a $0.01 (`amount_minor = 1`) settlement and attaches `SecurityViolationRugPull` /
        //    `SecurityViolationInjection` -> REJECTED fail-closed; honest seller stays unquarantined!
        for (idx, q_tag) in [
            ReputationTag::SecurityViolationRugPull,
            ReputationTag::SecurityViolationInjection,
        ]
        .into_iter()
        .enumerate()
        {
            let r_cent = make_settlement_receipt(
                &format!("rt29-1cent-{idx}"),
                "rival-buyer",
                "honest-seller",
                1,
                "USD",
                &gate,
            )?;
            let malicious_att = make_signed_attestation(
                &format!("rt29-rival-q-{idx}"),
                "honest-seller",
                ReputationRole::Seller,
                1,
                "rival-buyer",
                &r_cent,
                0,
                vec![q_tag],
                1_700_300_000 + idx as u64,
                &rival_buyer,
            )?;
            assert!(matches!(
                ledger.record_receipt_backed_attestation(
                    malicious_att,
                    &r_cent,
                    &rival_buyer.verifying_key_bytes()
                ),
                Err(WebMcpGateError::ReputationIntegrityViolation { .. })
            ));
        }
        let clean_bd = ledger.evaluate_agent_reputation("honest-seller")?;
        assert!(!clean_bd.quarantined);
        assert_eq!(clean_bd.score, 60);

        // 2. Duplicate tags in `Vec` (`vec![DisputeLost; 10]`) are deduplicated into a `BTreeSet` before scoring:
        //    deducts -25 ONCE (60 - 25 = 35), NOT -250 (0)!
        let r_dup_tags = make_settlement_receipt(
            "rt29-dup-tags-tx",
            "rival-buyer",
            "honest-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let dup_tags_att = make_signed_attestation(
            "rt29-dup-tags-att",
            "honest-seller",
            ReputationRole::Seller,
            1,
            "rival-buyer",
            &r_dup_tags,
            5_000,
            vec![ReputationTag::DisputeLost; 10],
            1_700_300_050,
            &rival_buyer,
        )?;
        ledger.record_receipt_backed_attestation(
            dup_tags_att,
            &r_dup_tags,
            &rival_buyer.verifying_key_bytes(),
        )?;
        let dedup_bd = ledger.evaluate_agent_reputation("honest-seller")?;
        assert!(!dedup_bd.quarantined);
        assert_eq!(dedup_bd.score, 35); // 60 - 25 = 35 (NOT 0!)

        // 3. Untrusted-gate `SignedSecuritySlash`, wrong-`typ` JWS, and non-quarantine `SlaBreach` slash all fail closed!
        assert!(matches!(
            SignedSecuritySlash::seal_and_sign(
                "slash-non-quarantine",
                "honest-seller",
                1,
                ReputationTag::SlaBreach,
                "blake3:not-a-quarantine-tag",
                1_700_300_100,
                &gate,
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        let rogue_slash = SignedSecuritySlash::seal_and_sign(
            "slash-rogue-gate",
            "honest-seller",
            1,
            ReputationTag::SecurityViolationRugPull,
            "blake3:rogue-slash",
            1_700_300_101,
            &rogue_gate,
        )?;
        assert!(matches!(
            ledger.record_security_slash(&rogue_slash),
            Err(WebMcpGateError::UnverifiedReceiptRejected(_))
        ));

        let mut wrong_typ_slash = SignedSecuritySlash::seal_and_sign(
            "slash-wrong-typ",
            "honest-seller",
            1,
            ReputationTag::SecurityViolationRugPull,
            "blake3:wrong-typ-slash",
            1_700_300_102,
            &gate,
        )?;
        wrong_typ_slash.gate_detached_jws = gate.sign_detached_jws_typed(
            &wrong_typ_slash.unsigned_claims(),
            JwsArtifactTyp::WebMcpAuditReceipt,
        )?;
        assert!(matches!(
            ledger.record_signed_security_slash(&wrong_typ_slash),
            Err(WebMcpGateError::JwsTypMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn rt29_kills_reputation_armor_and_enforces_unconditional_gate_slash_zero_dominance()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("rt29-armor-gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let policy = ReputationTrustPolicy::default();
        let armored_seller = derive_identity("armored-seller");

        ledger.register_agent(make_binding(
            "armored-seller",
            "armored_seller_co",
            KyaVerificationTier::VerifiedEnterpriseKyb, // base_prior = 60
            &armored_seller,
        ))?;

        // Farm 20 distinct verified buyer companies (+200 raw positive points; under v0.3.0 raw_pre = 260!).
        for idx in 1..=20_u64 {
            let b_name = format!("armor-buyer-{idx}");
            let b_co = format!("armor_buyer_co_{idx}");
            let b_key = derive_identity(&b_name);
            ledger.register_agent(make_binding(
                &b_name,
                &b_co,
                KyaVerificationTier::DomainVerifiedDidWeb,
                &b_key,
            ))?;
            let r = make_settlement_receipt(
                &format!("rt29-armor-tx-{idx}"),
                &b_name,
                "armored-seller",
                50_000,
                "USD",
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("rt29-armor-att-{idx}"),
                "armored-seller",
                ReputationRole::Seller,
                1,
                &b_name,
                &r,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_400_000 + idx,
                &b_key,
            )?;
            ledger.record_receipt_backed_attestation(att, &r, &b_key.verifying_key_bytes())?;
        }

        assert_eq!(
            ledger.evaluate_agent_reputation("armored-seller")?.score,
            100
        );
        assert!(matches!(
            policy.evaluate_seller_for_buyer("armored-seller", true, &ledger)?,
            SellerTrustDecision::AllowAutonomousHnp { score: 100, .. }
        ));

        // 1. Single lost dispute (`DisputeLost` = -25) MUST deduct from capped `100` -> `75` (< 80 HNP floor!),
        //    proving +200 raw positive points CANNOT armor the seller at 100!
        let dispute_buyer = derive_identity("dispute-victim-buyer");
        ledger.register_agent(make_binding(
            "dispute-victim-buyer",
            "dispute_victim_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &dispute_buyer,
        ))?;
        let r_dispute = make_settlement_receipt(
            "rt29-armor-dispute-tx",
            "dispute-victim-buyer",
            "armored-seller",
            50_000,
            "USD",
            &gate,
        )?;
        let dispute_att = make_signed_attestation(
            "rt29-armor-dispute-att",
            "armored-seller",
            ReputationRole::Seller,
            1,
            "dispute-victim-buyer",
            &r_dispute,
            5_000,
            vec![ReputationTag::DisputeLost],
            1_700_400_500,
            &dispute_buyer,
        )?;
        ledger.record_receipt_backed_attestation(
            dispute_att,
            &r_dispute,
            &dispute_buyer.verifying_key_bytes(),
        )?;

        let post_dispute = ledger.evaluate_agent_reputation("armored-seller")?;
        assert_eq!(post_dispute.score, 75);
        assert!(matches!(
            policy.evaluate_seller_for_buyer("armored-seller", true, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 75, .. }
        ));

        // 2. Single gate-signed `SignedSecuritySlash` unconditionally forces `quarantined = true`, `score = 0`,
        //    and `TrustGateDecision::HardBlocked` regardless of prior +200 positive points!
        let gate_slash = SignedSecuritySlash::seal_and_sign(
            "rt29-armor-kill-slash",
            "armored-seller",
            1,
            ReputationTag::SecurityViolationRugPull,
            "blake3:armored-rugpull-caught",
            1_700_400_600,
            &gate,
        )?;
        ledger.record_security_slash(gate_slash)?;

        let post_slash = ledger.evaluate_agent_reputation("armored-seller")?;
        assert!(post_slash.quarantined);
        assert_eq!(post_slash.score, 0);
        assert!(matches!(
            policy.evaluate_trust_gate(
                "armored-seller",
                ReputationRole::Seller,
                true,
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            )?,
            TrustGateDecision::HardBlocked {
                role: ReputationRole::Seller,
                score: 0,
                quarantined: true,
                ..
            }
        ));
        Ok(())
    }

    // ========================================================================
    // v0.4.0 Wave 2 Security & SOTA Hardening Tests (RT-29, RT-40, SOTA-12)
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    fn make_sequenced_settlement_receipt(
        tx_seed: &str,
        buyer_agent_id: &str,
        buyer_company_id: &str,
        merchant_id: &str,
        amount_minor: u64,
        currency: &str,
        issued_at_unix: u64,
        gate_signer: &Ed25519Identity,
    ) -> Result<SalesSettlementReceipt, WebMcpGateError> {
        let checkout_hash = jcs_sha256_hex(&json!({
            "tx": tx_seed,
            "buyer": buyer_agent_id,
            "merchant": merchant_id,
            "amountMinor": amount_minor,
            "currency": currency,
            "iat": issued_at_unix,
        }))?;
        let checkout_bytes = CanonicalHex64::parse(&checkout_hash)?.to_bytes();
        let transaction_id = base64url_encode(&checkout_bytes);
        let intent_hash = jcs_sha256_hex(&json!({ "intentFor": tx_seed, "iat": issued_at_unix }))?;
        let payment_hash =
            jcs_sha256_hex(&json!({ "paymentFor": tx_seed, "iat": issued_at_unix }))?;
        let idempotency_key = format!("idem-{tx_seed}");
        let merchant_origin = "https://seller.example.com".to_string();
        let state_version = 1_u64;
        let payment_rail = if currency == "USDC" {
            SalesPaymentRail::UsdcX402
        } else {
            SalesPaymentRail::CardNetworkAp2
        };
        let hitl_ticket_hash_sha256: Option<String> = None;

        let audit_payload = json!({
            "transactionId": transaction_id,
            "intentHashSha256": intent_hash,
            "checkoutHashSha256": checkout_hash,
            "paymentHashSha256": payment_hash,
            "hitlTicketHashSha256": hitl_ticket_hash_sha256,
            "merchantId": merchant_id,
            "merchantOrigin": merchant_origin,
            "buyerAgentId": buyer_agent_id,
            "buyerCompanyId": buyer_company_id,
            "stateVersion": state_version,
            "totalAmountMinor": amount_minor,
            "currency": currency,
            "paymentRail": payment_rail,
            "idempotencyKey": idempotency_key,
        });
        let audit_receipt = SignedAuditReceipt::seal_json_and_sign_sequenced(
            1,
            issued_at_unix,
            "invoke_gated_sales_tool",
            buyer_agent_id,
            &merchant_origin,
            Some("complete_checkout"),
            false,
            true,
            &audit_payload,
            None,
            gate_signer,
        )?;
        Ok(SalesSettlementReceipt {
            transaction_id,
            intent_hash_sha256: intent_hash,
            checkout_hash_sha256: checkout_hash,
            payment_hash_sha256: payment_hash,
            hitl_ticket_hash_sha256,
            merchant_id: merchant_id.to_string(),
            merchant_origin,
            buyer_agent_id: buyer_agent_id.to_string(),
            buyer_company_id: buyer_company_id.to_string(),
            state_version,
            total_amount_minor: amount_minor,
            currency: currency.to_string(),
            payment_rail,
            idempotency_key,
            human_present: false,
            audit_receipt,
        })
    }

    #[test]
    fn rt29_detects_4node_and_6node_wash_rings_and_respects_30d_window_and_25pct_conservation()
    -> Result<(), WebMcpGateError> {
        // Exact 75.00% (`min * 10_000 >= max * 7_500`) flow-conservation helper boundaries.
        assert!(!flows_within_conservation_tolerance(0, 10_000));
        assert!(!flows_within_conservation_tolerance(10_000, 0));
        assert!(flows_within_conservation_tolerance(7_500, 10_000));
        assert!(!flows_within_conservation_tolerance(7_499, 10_000));
        assert!(flows_within_conservation_tolerance(
            u128::from(u64::MAX),
            u128::from(u64::MAX)
        ));

        let gate = derive_identity("rt29-k6-gate");
        let policy = ReputationTrustPolicy::default();

        // 1. 4-Node Wash Ring (`w4-a -> w4-b -> w4-c -> w4-d -> w4-a`, $1000 -> $950 -> $900 -> $850).
        let mut ledger_4 = make_ledger_with_gate(&gate)?;
        let n4 = ["w4-a", "w4-b", "w4-c", "w4-d"];
        let mut k4 = Vec::new();
        for name in n4 {
            let key = derive_identity(name);
            ledger_4.register_agent(make_binding(
                name,
                &format!("{name}_co"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &key,
            ))?;
            k4.push(key);
        }
        let amounts_4 = [100_000_u64, 95_000, 90_000, 85_000];
        for idx in 0..4_usize {
            let buyer = n4[idx];
            let seller = n4[(idx + 1) % 4];
            let rec = make_sequenced_settlement_receipt(
                &format!("tx-w4-{idx}"),
                buyer,
                &format!("{buyer}_co"),
                seller,
                amounts_4[idx],
                "USD",
                1_700_500_000 + (idx as u64) * 60,
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-w4-{idx}"),
                seller,
                ReputationRole::Seller,
                1,
                buyer,
                &rec,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_500_000 + (idx as u64) * 60 + 5,
                &k4[idx],
            )?;
            ledger_4.record_receipt_backed_attestation(
                att,
                &rec,
                &k4[idx].verifying_key_bytes(),
            )?;
        }
        for name in n4 {
            let bd = ledger_4.evaluate_agent_reputation(name)?;
            assert!(bd.wash_trading_flagged);
            assert_eq!(
                bd.wash_trading_cycles,
                vec![vec![
                    "w4-a".to_string(),
                    "w4-b".to_string(),
                    "w4-c".to_string(),
                    "w4-d".to_string(),
                    "w4-a".to_string(),
                ]]
            );
            assert_eq!(bd.score, 40); // 60 KYB prior + 0 circular gain - 20 wash penalty
            assert_eq!(
                policy.effective_max_autonomous_discount_bps(name, 1_000, &ledger_4),
                0
            );
            assert!(matches!(
                policy.require_minimum_reputation(name, 10, &ledger_4),
                Err(WebMcpGateError::ReputationInsufficient { .. })
            ));
        }

        // 2. 6-Node Wash Ring (`w6-1 -> w6-2 -> w6-3 -> w6-4 -> w6-5 -> w6-6 -> w6-1`, 80% flow conserved).
        let mut ledger_6 = make_ledger_with_gate(&gate)?;
        let n6 = ["w6-1", "w6-2", "w6-3", "w6-4", "w6-5", "w6-6"];
        let mut k6 = Vec::new();
        for name in n6 {
            let key = derive_identity(name);
            ledger_6.register_agent(make_binding(
                name,
                &format!("{name}_co"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &key,
            ))?;
            k6.push(key);
        }
        let amounts_6 = [50_000_u64, 48_000, 46_000, 44_000, 42_000, 40_000];
        for idx in 0..6_usize {
            let buyer = n6[idx];
            let seller = n6[(idx + 1) % 6];
            let rec = make_sequenced_settlement_receipt(
                &format!("tx-w6-{idx}"),
                buyer,
                &format!("{buyer}_co"),
                seller,
                amounts_6[idx],
                "USD",
                1_700_600_000 + (idx as u64) * 300,
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-w6-{idx}"),
                seller,
                ReputationRole::Seller,
                1,
                buyer,
                &rec,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_600_000 + (idx as u64) * 300 + 10,
                &k6[idx],
            )?;
            ledger_6.record_receipt_backed_attestation(
                att,
                &rec,
                &k6[idx].verifying_key_bytes(),
            )?;
        }
        for name in n6 {
            let bd = ledger_6.evaluate_agent_reputation(name)?;
            assert!(bd.wash_trading_flagged);
            assert_eq!(bd.wash_trading_cycles.len(), 1);
            assert_eq!(bd.wash_trading_cycles[0].len(), 7); // 6 unique nodes + closing start node
            assert_eq!(bd.score, 40);
        }

        // 3. Legitimate 3-node commerce spaced 45 days apart (> 30d = 2_592_000s window) is NOT flagged!
        let mut ledger_spaced = make_ledger_with_gate(&gate)?;
        let ns = ["legit-a", "legit-b", "legit-c"];
        let mut ks = Vec::new();
        for name in ns {
            let key = derive_identity(name);
            ledger_spaced.register_agent(make_binding(
                name,
                &format!("{name}_co"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &key,
            ))?;
            ks.push(key);
        }
        let forty_five_days = 45 * 86_400_u64;
        for idx in 0..3_usize {
            let buyer = ns[idx];
            let seller = ns[(idx + 1) % 3];
            let ts = 1_700_000_000 + (idx as u64) * forty_five_days;
            let rec = make_sequenced_settlement_receipt(
                &format!("tx-spaced-{idx}"),
                buyer,
                &format!("{buyer}_co"),
                seller,
                50_000,
                "USD",
                ts,
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-spaced-{idx}"),
                seller,
                ReputationRole::Seller,
                1,
                buyer,
                &rec,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                ts + 10,
                &ks[idx],
            )?;
            ledger_spaced.record_receipt_backed_attestation(
                att,
                &rec,
                &ks[idx].verifying_key_bytes(),
            )?;
        }
        for name in ns {
            let bd = ledger_spaced.evaluate_agent_reputation(name)?;
            assert!(!bd.wash_trading_flagged);
            assert!(bd.wash_trading_cycles.is_empty());
        }
        Ok(())
    }

    #[test]
    fn rt29_catches_split_parallel_5x200_vs_1000_wash_cross_currency_usd_usdc_and_backdated_attestations()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("rt29-split-gate");

        // 1. Split parallel edges: `split-a -> split-b` sends 5 x $200.00 (`20_000` minor USD) within 30d
        //    while `split-b -> split-a` returns 1 x $1,000.00 (`100_000` minor USD) -> CAUGHT!
        let mut split_ledger = make_ledger_with_gate(&gate)?;
        let ka = derive_identity("split-a");
        let kb = derive_identity("split-b");
        split_ledger.register_agent(make_binding(
            "split-a",
            "split_a_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &ka,
        ))?;
        split_ledger.register_agent(make_binding(
            "split-b",
            "split_b_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &kb,
        ))?;
        for part in 1..=5_u64 {
            let rec = make_sequenced_settlement_receipt(
                &format!("tx-split-ab-{part}"),
                "split-a",
                "split_a_co",
                "split-b",
                20_000, // $200.00
                "USD",
                1_700_700_000 + part * 120,
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-split-ab-{part}"),
                "split-b",
                ReputationRole::Seller,
                1,
                "split-a",
                &rec,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                1_700_700_000 + part * 120 + 5,
                &ka,
            )?;
            split_ledger.record_receipt_backed_attestation(att, &rec, &ka.verifying_key_bytes())?;
        }
        let rec_return = make_sequenced_settlement_receipt(
            "tx-split-ba-return",
            "split-b",
            "split_b_co",
            "split-a",
            100_000, // $1,000.00
            "USD",
            1_700_701_000,
            &gate,
        )?;
        let att_return = make_signed_attestation(
            "att-split-ba-return",
            "split-a",
            ReputationRole::Seller,
            1,
            "split-b",
            &rec_return,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_701_010,
            &kb,
        )?;
        split_ledger.record_receipt_backed_attestation(
            att_return,
            &rec_return,
            &kb.verifying_key_bytes(),
        )?;

        let bd_split_a = split_ledger.evaluate_agent_reputation("split-a")?;
        let bd_split_b = split_ledger.evaluate_agent_reputation("split-b")?;
        assert!(bd_split_a.wash_trading_flagged);
        assert!(bd_split_b.wash_trading_flagged);
        assert_eq!(bd_split_a.score, 40);
        assert_eq!(bd_split_b.score, 40);

        // 2. Cross-currency `USD -> USDC -> USD` 3-node wash ring + timestamp backdating rejection!
        let mut xcurr_ledger = make_ledger_with_gate(&gate)?;
        let xc_a = derive_identity("xc-a");
        let xc_b = derive_identity("xc-b");
        let xc_c = derive_identity("xc-c");
        for (name, key) in [("xc-a", &xc_a), ("xc-b", &xc_b), ("xc-c", &xc_c)] {
            xcurr_ledger.register_agent(make_binding(
                name,
                &format!("{name}_co"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                key,
            ))?;
        }
        // Leg 1: xc-a -> xc-b $1,000.00 USD (`100_000` minor cents = 1_000_000_000 micro-USD)
        let r_usd_1 = make_sequenced_settlement_receipt(
            "tx-xc-1",
            "xc-a",
            "xc-a_co",
            "xc-b",
            100_000,
            "USD",
            1_700_800_100,
            &gate,
        )?;
        // Backdated attestation (`issued_at_unix = 1_700_800_099 < receipt 1_700_800_100`) MUST fail closed!
        let backdated_att = make_signed_attestation(
            "att-xc-backdated",
            "xc-b",
            ReputationRole::Seller,
            1,
            "xc-a",
            &r_usd_1,
            10_000,
            vec![],
            1_700_800_099,
            &xc_a,
        )?;
        assert!(matches!(
            xcurr_ledger.record_receipt_backed_attestation(
                backdated_att,
                &r_usd_1,
                &xc_a.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        xcurr_ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-xc-1",
                "xc-b",
                ReputationRole::Seller,
                1,
                "xc-a",
                &r_usd_1,
                10_000,
                vec![],
                1_700_800_100,
                &xc_a,
            )?,
            &r_usd_1,
            &xc_a.verifying_key_bytes(),
        )?;
        // Leg 2: xc-b -> xc-c 950.000000 USDC (`950_000_000` minor micro-USDC = 950_000_000 micro-USD)
        let r_usdc_2 = make_sequenced_settlement_receipt(
            "tx-xc-2",
            "xc-b",
            "xc-b_co",
            "xc-c",
            950_000_000,
            "USDC",
            1_700_800_200,
            &gate,
        )?;
        xcurr_ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-xc-2",
                "xc-c",
                ReputationRole::Seller,
                1,
                "xc-b",
                &r_usdc_2,
                10_000,
                vec![],
                1_700_800_205,
                &xc_b,
            )?,
            &r_usdc_2,
            &xc_b.verifying_key_bytes(),
        )?;
        // Leg 3: xc-c -> xc-a $900.00 USD (`90_000` minor cents = 900_000_000 micro-USD; 900/1000 = 90% >= 75%)
        let r_usd_3 = make_sequenced_settlement_receipt(
            "tx-xc-3",
            "xc-c",
            "xc-c_co",
            "xc-a",
            90_000,
            "USD",
            1_700_800_300,
            &gate,
        )?;
        xcurr_ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-xc-3",
                "xc-a",
                ReputationRole::Seller,
                1,
                "xc-c",
                &r_usd_3,
                10_000,
                vec![],
                1_700_800_305,
                &xc_c,
            )?,
            &r_usd_3,
            &xc_c.verifying_key_bytes(),
        )?;

        for member in ["xc-a", "xc-b", "xc-c"] {
            let bd = xcurr_ledger.evaluate_agent_reputation(member)?;
            assert!(bd.wash_trading_flagged);
            assert_eq!(bd.score, 40);
        }

        // 3. Multi-agent same-company wash evasion (`co_a(a1) -> co_b(b1) -> co_a(a2)` in USD/USDC) CAUGHT!
        let mut co_wash_ledger = make_ledger_with_gate(&gate)?;
        let a1 = derive_identity("shell-a1");
        let a2 = derive_identity("shell-a2");
        let b1 = derive_identity("shell-b1");
        co_wash_ledger.register_agent(make_binding(
            "shell-a1",
            "shell_co_a",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &a1,
        ))?;
        co_wash_ledger.register_agent(make_binding(
            "shell-a2",
            "shell_co_a",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &a2,
        ))?;
        co_wash_ledger.register_agent(make_binding(
            "shell-b1",
            "shell_co_b",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &b1,
        ))?;
        let r_ca1 = make_sequenced_settlement_receipt(
            "tx-coa-1",
            "shell-a1",
            "shell_co_a",
            "shell-b1",
            50_000,
            "USD",
            1_700_850_000,
            &gate,
        )?;
        let r_ca2 = make_sequenced_settlement_receipt(
            "tx-coa-2",
            "shell-b1",
            "shell_co_b",
            "shell-a2",
            500_000_000,
            "USDC",
            1_700_850_100,
            &gate,
        )?;
        co_wash_ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-coa-1",
                "shell-b1",
                ReputationRole::Seller,
                1,
                "shell-a1",
                &r_ca1,
                10_000,
                vec![],
                1_700_850_010,
                &a1,
            )?,
            &r_ca1,
            &a1.verifying_key_bytes(),
        )?;
        co_wash_ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-coa-2",
                "shell-a2",
                ReputationRole::Seller,
                1,
                "shell-b1",
                &r_ca2,
                10_000,
                vec![],
                1_700_850_110,
                &b1,
            )?,
            &r_ca2,
            &b1.verifying_key_bytes(),
        )?;
        assert!(
            co_wash_ledger
                .evaluate_agent_reputation("shell-a2")?
                .wash_trading_flagged
        );
        assert!(
            co_wash_ledger
                .evaluate_agent_reputation("shell-b1")?
                .wash_trading_flagged
        );
        Ok(())
    }

    #[test]
    fn sota12_dinic_max_flow_min_cut_and_10usd_floor_block_dust_and_unanchored_sybil_clusters()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("sota12-gate");
        let policy = ReputationTrustPolicy::default();
        let now = 1_700_900_000_u64;

        // 1. $0.01 (`1` cent) and $9.99 (`999` cents) dust settlements are blocked by the $10.00
        //    (`10_000_000` micro-USD) floor even when paid by VerifiedEnterpriseKyb buyers!
        let mut dust_ledger = make_ledger_with_gate(&gate)?;
        let dust_seller = derive_identity("dust-seller");
        dust_ledger.register_agent(make_binding(
            "dust-seller",
            "dust_seller_co",
            KyaVerificationTier::VerifiedEnterpriseKyb, // prior 60
            &dust_seller,
        ))?;
        for idx in 1..=5_u64 {
            let bn = format!("dust-kyb-buyer-{idx}");
            let bk = derive_identity(&bn);
            dust_ledger.register_agent(make_binding(
                &bn,
                &format!("dust_kyb_co_{idx}"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &bk,
            ))?;
            let cents = if idx == 5 { 999 } else { 1 }; // $0.01 and $9.99 (< $10.00 floor!)
            let r = make_sequenced_settlement_receipt(
                &format!("tx-dust-{idx}"),
                &bn,
                &format!("dust_kyb_co_{idx}"),
                "dust-seller",
                cents,
                "USD",
                now + idx,
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-dust-{idx}"),
                "dust-seller",
                ReputationRole::Seller,
                1,
                &bn,
                &r,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                now + idx + 1,
                &bk,
            )?;
            dust_ledger.record_receipt_backed_attestation(att, &r, &bk.verifying_key_bytes())?;
        }
        let dust_pid = PrincipalId::parse("dust-seller")?;
        assert_eq!(
            dust_ledger.compute_max_flow_trust_cap(&dust_pid, now + 100),
            0
        );
        let dust_bd = dust_ledger.evaluate_agent_reputation("dust-seller")?;
        assert_eq!(dust_bd.score, 60); // 0 gain above prior!
        assert_eq!(dust_bd.unique_counterparties, 0); // 0 diversity farmed!
        assert!(matches!(
            policy.evaluate_seller_for_buyer("dust-seller", true, &dust_ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 60, .. }
        ));

        // 2. Unanchored Sybil DAG: 5 distinct `Unverified` sockpuppet companies trade $50,000 (`5_000_000` minor)
        //    non-circularly into `sybil-boss` -> Dinic Max-Flow = 0 -> ZERO positive gain (`score == 35`)!
        let mut sybil_ledger = make_ledger_with_gate(&gate)?;
        let boss_key = derive_identity("sybil-boss");
        sybil_ledger.register_agent(make_binding(
            "sybil-boss",
            "sybil_boss_co",
            KyaVerificationTier::Unverified, // prior 35
            &boss_key,
        ))?;
        for idx in 1..=5_u64 {
            let sn = format!("sockpuppet-{idx}");
            let sk = derive_identity(&sn);
            sybil_ledger.register_agent(make_binding(
                &sn,
                &format!("sockpuppet_co_{idx}"),
                KyaVerificationTier::Unverified,
                &sk,
            ))?;
            let r = make_sequenced_settlement_receipt(
                &format!("tx-sock-{idx}"),
                &sn,
                &format!("sockpuppet_co_{idx}"),
                "sybil-boss",
                1_000_000, // $10,000.00 each ($50,000 total!)
                "USD",
                now + idx * 10,
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-sock-{idx}"),
                "sybil-boss",
                ReputationRole::Seller,
                1,
                &sn,
                &r,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                now + idx * 10 + 2,
                &sk,
            )?;
            sybil_ledger.record_receipt_backed_attestation(att, &r, &sk.verifying_key_bytes())?;
        }
        let boss_pid = PrincipalId::parse("sybil-boss")?;
        assert_eq!(
            sybil_ledger.compute_max_flow_trust_cap(&boss_pid, now + 200),
            0
        );
        let unanchored_bd = sybil_ledger.evaluate_agent_reputation("sybil-boss")?;
        assert_eq!(unanchored_bd.score, 35); // ZERO gain above Unverified base prior 35!

        // 3. Min-Cut Bottleneck Proof: Connect a real `VerifiedEnterpriseKyb` anchor paying ONLY $12.00
        //    (`1_200` minor USD = `12_000_000` micro-USD) into `sybil-hub` (`Unverified`), which fans out
        //    $5,000 each through `sockpuppet-1..5 -> sybil-boss`.
        //    By Max-Flow Min-Cut, flow into `sybil-boss` is strictly bounded by the $12.00 (`12`-point)
        //    cut `(anchor -> sybil-hub)`, yielding `score = 35 + 12 = 47` (< 80 HNP threshold)!
        let anchor_key = derive_identity("kyb-anchor");
        let hub_key = derive_identity("sybil-hub");
        sybil_ledger.register_agent(make_binding(
            "kyb-anchor",
            "kyb_anchor_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &anchor_key,
        ))?;
        sybil_ledger.register_agent(make_binding(
            "sybil-hub",
            "sybil_hub_co",
            KyaVerificationTier::Unverified,
            &hub_key,
        ))?;
        let r_bottleneck = make_sequenced_settlement_receipt(
            "tx-anchor-bottleneck",
            "kyb-anchor",
            "kyb_anchor_co",
            "sybil-hub",
            1_200, // $12.00 (`12_000_000` micro-USD -> 12 points max!)
            "USD",
            now + 300,
            &gate,
        )?;
        sybil_ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-anchor-bottleneck",
                "sybil-hub",
                ReputationRole::Seller,
                1,
                "kyb-anchor",
                &r_bottleneck,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                now + 301,
                &anchor_key,
            )?,
            &r_bottleneck,
            &anchor_key.verifying_key_bytes(),
        )?;
        for idx in 1..=5_u64 {
            let sn = format!("sockpuppet-{idx}");
            let r_fan = make_sequenced_settlement_receipt(
                &format!("tx-hub-fan-{idx}"),
                "sybil-hub",
                "sybil_hub_co",
                &sn,
                500_000, // $5,000.00 each
                "USD",
                now + 310 + idx,
                &gate,
            )?;
            sybil_ledger.record_receipt_backed_attestation(
                make_signed_attestation(
                    &format!("att-hub-fan-{idx}"),
                    &sn,
                    ReputationRole::Seller,
                    1,
                    "sybil-hub",
                    &r_fan,
                    10_000,
                    vec![],
                    now + 320 + idx,
                    &hub_key,
                )?,
                &r_fan,
                &hub_key.verifying_key_bytes(),
            )?;
        }
        assert_eq!(
            sybil_ledger.compute_max_flow_trust_cap(&boss_pid, now + 400),
            12
        );
        let bottlenecked_bd = sybil_ledger.evaluate_agent_reputation("sybil-boss")?;
        assert_eq!(bottlenecked_bd.score, 35 + 12); // Strictly capped at 47 by $12 min-cut!

        // 4. Direct KYB-anchored commerce: `honest-kyb-seller` funded by 3 independent KYB/TAP buyers
        //    achieves full positive gain (60 + 30 = 90) and unlocks AllowAutonomousHnp!
        let mut honest_ledger = make_ledger_with_gate(&gate)?;
        let honest_seller = derive_identity("honest-kyb-seller");
        honest_ledger.register_agent(make_binding(
            "honest-kyb-seller",
            "honest_kyb_seller_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &honest_seller,
        ))?;
        for idx in 1..=3_u64 {
            let an = format!("enterprise-anchor-{idx}");
            let ak = derive_identity(&an);
            honest_ledger.register_agent(make_binding(
                &an,
                &format!("enterprise_anchor_co_{idx}"),
                KyaVerificationTier::NetworkTokenizedTap,
                &ak,
            ))?;
            let r = make_sequenced_settlement_receipt(
                &format!("tx-honest-flow-{idx}"),
                &an,
                &format!("enterprise_anchor_co_{idx}"),
                "honest-kyb-seller",
                100_000, // $1,000.00
                "USD",
                now + idx,
                &gate,
            )?;
            let att = make_signed_attestation(
                &format!("att-honest-flow-{idx}"),
                "honest-kyb-seller",
                ReputationRole::Seller,
                1,
                &an,
                &r,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                now + idx + 5,
                &ak,
            )?;
            honest_ledger.record_receipt_backed_attestation(att, &r, &ak.verifying_key_bytes())?;
        }
        let honest_pid = PrincipalId::parse("honest-kyb-seller")?;
        assert!(honest_ledger.compute_max_flow_trust_cap(&honest_pid, now + 50) >= 75);
        assert_eq!(
            policy.evaluate_seller_for_buyer("honest-kyb-seller", true, &honest_ledger)?,
            SellerTrustDecision::AllowAutonomousHnp {
                score: 90,
                ceiling_multiplier_bps: 12_500,
            }
        );
        Ok(())
    }

    #[test]
    fn rt29_dual_signed_owner_epoch_transfer_proof_resets_kya_tier_and_preserves_wash_and_dispute_debt()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("rt29-xfer-gate");
        let mut ledger = make_ledger_with_gate(&gate)?;
        let policy = ReputationTrustPolicy::default();
        let now = 1_701_000_000_u64;

        let old_owner = derive_identity("merchant-epoch1-key");
        let new_owner = derive_identity("merchant-epoch2-key");
        let rogue_signer = derive_identity("rogue-xfer-key");
        let buyer_1 = derive_identity("xfer-buyer-1");
        let buyer_2 = derive_identity("xfer-buyer-2");
        let wash_peer = derive_identity("xfer-wash-peer");

        ledger.register_agent(make_binding(
            "debt-merchant",
            "debt_merchant_v1_co",
            KyaVerificationTier::VerifiedEnterpriseKyb, // prior 60
            &old_owner,
        ))?;
        for (name, key) in [
            ("xfer-buyer-1", &buyer_1),
            ("xfer-buyer-2", &buyer_2),
            ("xfer-wash-peer", &wash_peer),
        ] {
            ledger.register_agent(make_binding(
                name,
                &format!("{name}_co"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                key,
            ))?;
        }

        // Accumulate +10 positive boost from `xfer-buyer-1`, a -25 `DisputeLost` from `xfer-buyer-2`,
        // AND a 2-node reciprocal wash trade (-20) with `xfer-wash-peer` during epoch 1!
        let r_pos = make_sequenced_settlement_receipt(
            "tx-xf-pos",
            "xfer-buyer-1",
            "xfer-buyer-1_co",
            "debt-merchant",
            50_000,
            "USD",
            now + 10,
            &gate,
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-xf-pos",
                "debt-merchant",
                ReputationRole::Seller,
                1,
                "xfer-buyer-1",
                &r_pos,
                10_000,
                vec![ReputationTag::FulfillmentOnTime],
                now + 12,
                &buyer_1,
            )?,
            &r_pos,
            &buyer_1.verifying_key_bytes(),
        )?;

        let r_disp = make_sequenced_settlement_receipt(
            "tx-xf-disp",
            "xfer-buyer-2",
            "xfer-buyer-2_co",
            "debt-merchant",
            50_000,
            "USD",
            now + 20,
            &gate,
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-xf-disp",
                "debt-merchant",
                ReputationRole::Seller,
                1,
                "xfer-buyer-2",
                &r_disp,
                2_500, // negative rating (-5 pts) + DisputeLost (-25 pts) = -30 pts!
                vec![ReputationTag::DisputeLost],
                now + 22,
                &buyer_2,
            )?,
            &r_disp,
            &buyer_2.verifying_key_bytes(),
        )?;

        let r_w1 = make_sequenced_settlement_receipt(
            "tx-xf-w1",
            "debt-merchant",
            "debt_merchant_v1_co",
            "xfer-wash-peer",
            40_000,
            "USD",
            now + 30,
            &gate,
        )?;
        let r_w2 = make_sequenced_settlement_receipt(
            "tx-xf-w2",
            "xfer-wash-peer",
            "xfer-wash-peer_co",
            "debt-merchant",
            40_000,
            "USD",
            now + 35,
            &gate,
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-xf-w1",
                "xfer-wash-peer",
                ReputationRole::Seller,
                1,
                "debt-merchant",
                &r_w1,
                10_000,
                vec![],
                now + 31,
                &old_owner,
            )?,
            &r_w1,
            &old_owner.verifying_key_bytes(),
        )?;
        ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                "att-xf-w2",
                "debt-merchant",
                ReputationRole::Seller,
                1,
                "xfer-wash-peer",
                &r_w2,
                10_000,
                vec![],
                now + 36,
                &wash_peer,
            )?,
            &r_w2,
            &wash_peer.verifying_key_bytes(),
        )?;

        let pre_xfer = ledger.evaluate_agent_reputation("debt-merchant")?;
        assert!(pre_xfer.wash_trading_flagged);
        // Epoch 1: wash-flagged principal has flow_cap == 0 -> pre_penalty = 60, minus (5 + 25 + 20 = 50) = 10!
        assert_eq!(pre_xfer.score, 10);

        // Negative transfer proof validation checks:
        // (a) Same-key no-op bump rejected.
        assert!(matches!(
            OwnerEpochTransferProof::seal_dual_signed(
                "debt-merchant",
                1,
                "debt_merchant_v2_co",
                now + 100,
                &old_owner,
                &old_owner,
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        // (b) Forged old_owner signature rejected.
        let forged_old = OwnerEpochTransferProof::seal_dual_signed(
            "debt-merchant",
            1,
            "debt_merchant_v2_co",
            now + 100,
            &rogue_signer,
            &new_owner,
        )?;
        assert!(
            ledger
                .transfer_principal_owner_signed(&forged_old, now + 105)
                .is_err()
        );
        // (c) Wrong JWS `typ` on new_owner signature rejected with `JwsTypMismatch`.
        let mut wrong_typ_proof = OwnerEpochTransferProof::seal_dual_signed(
            "debt-merchant",
            1,
            "debt_merchant_v2_co",
            now + 100,
            &old_owner,
            &new_owner,
        )?;
        assert_eq!(wrong_typ_proof.compute_proof_hash_sha256()?.len(), 64);
        wrong_typ_proof.new_owner_detached_jws = new_owner.sign_detached_jws_typed(
            &wrong_typ_proof.unsigned_claims(&wrong_typ_proof.new_verifying_key_hex),
            JwsArtifactTyp::Erc8004ReputationAttestation,
        )?;
        assert!(matches!(
            ledger.transfer_principal_owner_signed(&wrong_typ_proof, now + 105),
            Err(WebMcpGateError::JwsTypMismatch { .. })
        ));
        // (d) Future-dated and expired proofs rejected.
        let valid_proof = OwnerEpochTransferProof::seal_dual_signed(
            "debt-merchant",
            1,
            "debt_merchant_v2_co",
            now + 100,
            &old_owner,
            &new_owner,
        )?;
        assert!(matches!(
            ledger.transfer_principal_owner_signed(&valid_proof, now + 99),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner_signed(
                &valid_proof,
                now + 100 + MAX_EPOCH_TRANSFER_PROOF_TTL_SECS + 1
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Execute valid dual-signed transfer (`epoch 1 -> 2`):
        let proof_json = serde_json::to_string(&valid_proof)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let parsed_proof: OwnerEpochTransferProof = serde_json::from_str(&proof_json)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let epoch_2 = ledger.transfer_principal_owner_signed(&parsed_proof, now + 110)?;
        assert_eq!(epoch_2, 2);

        // Replay of the exact same epoch-1 proof fails closed (`old_epoch 1 != active 2`).
        assert!(matches!(
            ledger.transfer_principal_owner_signed(&parsed_proof, now + 115),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        let updated_binding = ledger
            .try_get_binding("debt-merchant")?
            .ok_or_else(|| WebMcpGateError::EvalFailure("missing binding".to_string()))?;
        assert_eq!(updated_binding.kya_tier, KyaAssuranceTier::Unverified);
        assert!(updated_binding.a2a_card_url.is_none());
        assert!(updated_binding.mcp_endpoint.is_none());
        assert!(updated_binding.x402_address.is_none());

        // Post-transfer evaluation: positive boost reset (`verified_receipt_count = 0`), KYA reset to
        // Unverified (`35`), AND DisputeLost (-25) + negative rating (-5) + wash flag (-20) PERSIST!
        let post_xfer = ledger.evaluate_agent_reputation("debt-merchant")?;
        assert_eq!(post_xfer.owner_epoch, 2);
        assert_eq!(post_xfer.kya_tier, KyaAssuranceTier::Unverified);
        assert_eq!(post_xfer.verified_receipt_count, 0);
        assert_eq!(post_xfer.unique_counterparties, 0);
        assert!(post_xfer.wash_trading_flagged);
        assert_eq!(post_xfer.score, 0); // 35 - 5 - 25 - 20 -> clamped at 0!
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("debt-merchant", 1_000, &ledger),
            0
        );

        // Snapshot serde roundtrip after key rotation verifies historical epoch-1 attestations via `historical_verifying_keys`!
        let snap = serde_json::to_string(&ledger)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let restored: ReputationLedger =
            serde_json::from_str(&snap).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            restored.evaluate_agent_reputation("debt-merchant")?,
            post_xfer
        );
        Ok(())
    }

    #[test]
    fn rt29_enforces_1to1_verifying_key_uniqueness_and_multi_index_tuple_revocation()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let k1 = derive_identity("uniq-k1");
        let k2 = derive_identity("uniq-k2");
        let k3 = derive_identity("uniq-k3");
        let k4 = derive_identity("uniq-k4");

        ledger.register_agent(make_binding(
            "agent-alpha",
            "alpha_corp",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &k1,
        ))?;
        ledger.register_agent(make_binding(
            "agent-beta",
            "beta_corp",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &k2,
        ))?;

        // 1:1 key uniqueness: `agent-gamma` cannot register with `k1`, and `agent-beta` cannot
        // transfer to `k1` via either `transfer_principal_owner` or `transfer_principal_owner_signed`!
        assert!(matches!(
            ledger.register_agent(make_binding(
                "agent-gamma",
                "gamma_corp",
                KyaVerificationTier::Unverified,
                &k1,
            )),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
        let collide_proof = OwnerEpochTransferProof::seal_dual_signed(
            "agent-beta",
            1,
            "beta_corp_v2",
            1_701_100_000,
            &k2,
            &k1,
        )?;
        assert!(matches!(
            ledger.transfer_principal_owner_signed(&collide_proof, 1_701_100_005),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));

        // Multi-index revocation (1): revoking raw `[u8; 32]` key `k2` revokes `agent-beta` AND
        // blocks re-registering `k2` under a fresh principal/company alias!
        ledger.revoke_verifying_key(&k2.verifying_key_bytes(), "hsm key compromise")?;
        assert!(ledger.is_revoked("agent-beta")?);
        assert!(
            ledger
                .revoked_registry()
                .is_verifying_key_revoked(&k2.verifying_key_bytes())
        );
        assert!(matches!(
            ledger.register_agent(make_binding(
                "fresh-alias-for-k2",
                "fresh_corp_k2",
                KyaVerificationTier::Unverified,
                &k2,
            )),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));

        // Multi-index revocation (2): revoking `(agent-alpha, k1, Some(alpha_corp))` via
        // `revoke_agent_with_company_option(..., true, ...)` blocks ANY new key `k3` from
        // registering under `alpha_corp` OR transferring into `alpha_corp`!
        ledger.register_agent(make_binding(
            "clean-delta",
            "delta_corp",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &k3,
        ))?;
        ledger.revoke_agent_with_company_option(
            "agent-alpha",
            true,
            "sanctioned shell organization",
        )?;
        assert!(ledger.is_revoked("agent-alpha")?);
        assert!(
            ledger
                .revoked_registry()
                .is_company_revoked(&CompanyId::parse("alpha_corp")?)
        );
        assert!(matches!(
            ledger.register_agent(make_binding(
                "alpha-phoenix-agent",
                "alpha_corp",
                KyaVerificationTier::Unverified,
                &k4,
            )),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));
        let into_sanctioned_co = OwnerEpochTransferProof::seal_dual_signed(
            "clean-delta",
            1,
            "alpha_corp",
            1_701_100_100,
            &k3,
            &k4,
        )?;
        assert!(matches!(
            ledger.transfer_principal_owner_signed(&into_sanctioned_co, 1_701_100_105),
            Err(WebMcpGateError::AgentKeyRevoked { .. })
        ));

        // Snapshot serde roundtrip preserves all 3 revocation indices (`agents`, `verifying_keys`, `companies`).
        let snap = serde_json::to_string(&ledger)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let restored: ReputationLedger =
            serde_json::from_str(&snap).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert!(
            restored
                .revoked_registry()
                .is_company_revoked(&CompanyId::parse("alpha_corp")?)
        );
        assert!(
            restored
                .revoked_registry()
                .is_verifying_key_revoked(&k2.verifying_key_bytes())
        );
        Ok(())
    }

    #[test]
    fn rt40_decouples_min_buyer_score_for_allowed_and_zeroes_discount_on_blocked_or_wash_agents()
    -> Result<(), WebMcpGateError> {
        let mut ledger = ReputationLedger::new();
        let mid_agent_key = derive_identity("rt40-mid-agent");
        ledger.register_agent(make_binding(
            "rt40-mid-agent",
            "rt40_mid_co",
            KyaVerificationTier::DomainVerifiedDidWeb, // score = 50
            &mid_agent_key,
        ))?;

        let custom_policy = ReputationTrustPolicy {
            min_seller_score_for_hitl_allowed: 25,
            min_buyer_score_for_allowed: 55, // Decoupled buyer floor > 50!
            ..ReputationTrustPolicy::default()
        };

        // As Seller (score 50 >= 25 seller HITL floor): RequireHitlApproval (`StepUpRequired`).
        assert!(matches!(
            custom_policy.evaluate_seller_for_buyer("rt40-mid-agent", false, &ledger)?,
            SellerTrustDecision::RequireHitlApproval { score: 50, .. }
        ));
        // As Buyer (score 50 < 55 buyer allowed floor): BlockBuyer (`TrustGateDecision::HardBlocked`)
        // AND autonomous discount MUST be 0 bps!
        assert!(matches!(
            custom_policy.evaluate_buyer_for_seller(
                "rt40-mid-agent",
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            )?,
            BuyerCreditDecision::BlockBuyer { score: 50, .. }
        ));
        assert!(matches!(
            custom_policy.evaluate_trust_gate(
                "rt40-mid-agent",
                ReputationRole::Buyer,
                false,
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            )?,
            TrustGateDecision::HardBlocked {
                role: ReputationRole::Buyer,
                score: 50,
                ..
            }
        ));
        assert_eq!(
            custom_policy.try_effective_max_autonomous_discount_bps(
                "rt40-mid-agent",
                1_000,
                &ledger
            )?,
            0
        );
        assert_eq!(
            custom_policy.effective_max_autonomous_discount_bps("rt40-mid-agent", 1_000, &ledger),
            0
        );

        // Revoked agent also gets 0 autonomous discount.
        ledger.revoke_agent("rt40-mid-agent", "policy violation")?;
        assert_eq!(
            ReputationTrustPolicy::default().try_effective_max_autonomous_discount_bps(
                "rt40-mid-agent",
                1_000,
                &ledger
            )?,
            0
        );
        Ok(())
    }

    #[test]
    fn rt35_reputation_ledger_enforces_capacity_caps_snapshot_bounds_and_dense_wash_dfs_budget()
    -> Result<(), WebMcpGateError> {
        assert_eq!(MAX_REGISTERED_PRINCIPALS, 16_384);
        assert_eq!(MAX_ATTESTATIONS_TOTAL, 65_536);
        assert_eq!(MAX_ATTESTATIONS_PER_SUBJECT, 2_048);
        assert_eq!(MAX_SECURITY_SLASHES, 16_384);

        let gate = derive_identity("rt35-gate");
        let mut capped = ReputationLedger::new()
            .with_capacity_limits(3, 3, 2, 1)
            .with_trusted_gate_key(gate.kid(), gate.verifying_key_bytes())?;

        // Trusted gate key cap (`MAX_TRUSTED_GATE_KEYS = 256`).
        let mut key_cap_ledger = ReputationLedger::new();
        for idx in 0..MAX_TRUSTED_GATE_KEYS {
            let gk = derive_identity(&format!("rt35-gk-{idx}"));
            key_cap_ledger
                .register_trusted_gate_key(format!("gk-{idx}"), gk.verifying_key_bytes())?;
        }
        let gk_over = derive_identity("rt35-gk-over");
        assert!(matches!(
            key_cap_ledger.register_trusted_gate_key("gk-over", gk_over.verifying_key_bytes()),
            Err(WebMcpGateError::CapacityExceeded {
                ref container,
                limit: MAX_TRUSTED_GATE_KEYS
            }) if container == "ReputationLedger::trusted_gate_verifying_keys"
        ));

        let k_a = derive_identity("rt35-a");
        let k_b = derive_identity("rt35-b");
        let k_c = derive_identity("rt35-c");
        let k_d = derive_identity("rt35-d");

        // Oversize metadata URL (> 512 bytes) fails closed with CapacityExceeded.
        let mut oversize_binding = make_binding(
            "rt35-oversize",
            "rt35_co_over",
            KyaVerificationTier::Unverified,
            &k_d,
        );
        oversize_binding.a2a_card_url = Some(format!("https://example.com/{}", "a".repeat(520)));
        assert!(matches!(
            capped.register_agent(oversize_binding),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_BINDING_METADATA_BYTES,
                ..
            })
        ));

        capped.register_agent(make_binding(
            "rt35-a",
            "rt35_co_a",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &k_a,
        ))?;
        capped.register_agent(make_binding(
            "rt35-b",
            "rt35_co_b",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &k_b,
        ))?;
        capped.register_agent(make_binding(
            "rt35-c",
            "rt35_co_c",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &k_c,
        ))?;
        assert!(matches!(
            capped.register_agent(make_binding(
                "rt35-d",
                "rt35_co_d",
                KyaVerificationTier::Unverified,
                &k_d,
            )),
            Err(WebMcpGateError::CapacityExceeded {
                ref container,
                limit: 3
            }) if container == "ReputationLedger::bindings"
        ));

        // Per-subject attestation cap (`max_attestations_per_subject = 2`) and total cap (`3`).
        let r1 = make_settlement_receipt("rt35-tx-1", "rt35-b", "rt35-a", 5_000, "USD", &gate)?;
        let a1 = make_signed_attestation(
            "rt35-att-1",
            "rt35-a",
            ReputationRole::Seller,
            1,
            "rt35-b",
            &r1,
            9_000,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_000_100,
            &k_b,
        )?;

        // Oversize tag vector (`> MAX_ATTESTATION_TAGS`) fails closed with CapacityExceeded.
        let mut many_tags_att = a1.clone();
        many_tags_att.attestation_id = "rt35-att-tags".to_string();
        many_tags_att.tags = vec![ReputationTag::PaymentSettledOnTime; MAX_ATTESTATION_TAGS + 1];
        assert!(matches!(
            many_tags_att.validate_canonical_fields(),
            Err(WebMcpGateError::CapacityExceeded {
                limit: MAX_ATTESTATION_TAGS,
                ..
            })
        ));

        capped.record_receipt_backed_attestation(a1, &r1, &k_b.verifying_key_bytes())?;

        let r2 = make_settlement_receipt("rt35-tx-2", "rt35-c", "rt35-a", 6_000, "USD", &gate)?;
        let a2 = make_signed_attestation(
            "rt35-att-2",
            "rt35-a",
            ReputationRole::Seller,
            1,
            "rt35-c",
            &r2,
            9_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_200,
            &k_c,
        )?;
        capped.record_receipt_backed_attestation(a2, &r2, &k_c.verifying_key_bytes())?;

        let r3 = make_settlement_receipt("rt35-tx-3", "rt35-b", "rt35-a", 7_000, "USD", &gate)?;
        let a3_over_subj = make_signed_attestation(
            "rt35-att-3",
            "rt35-a",
            ReputationRole::Seller,
            1,
            "rt35-b",
            &r3,
            9_000,
            vec![ReputationTag::PriceIntegrity],
            1_700_000_300,
            &k_b,
        )?;
        assert!(matches!(
            capped.record_receipt_backed_attestation(a3_over_subj, &r3, &k_b.verifying_key_bytes()),
            Err(WebMcpGateError::CapacityExceeded {
                ref container,
                limit: 2
            }) if container == "ReputationLedger::attestations_per_subject"
        ));

        // 3rd total attestation on a different subject (`rt35-b`) succeeds, then 4th total fails!
        let r4 = make_settlement_receipt("rt35-tx-4", "rt35-a", "rt35-b", 5_500, "USD", &gate)?;
        let a4_ok = make_signed_attestation(
            "rt35-att-4",
            "rt35-b",
            ReputationRole::Seller,
            1,
            "rt35-a",
            &r4,
            9_200,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_000_400,
            &k_a,
        )?;
        capped.record_receipt_backed_attestation(a4_ok, &r4, &k_a.verifying_key_bytes())?;

        let r5 = make_settlement_receipt("rt35-tx-5", "rt35-c", "rt35-b", 6_500, "USD", &gate)?;
        let a5_over_total = make_signed_attestation(
            "rt35-att-5",
            "rt35-b",
            ReputationRole::Seller,
            1,
            "rt35-c",
            &r5,
            9_200,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_000_500,
            &k_c,
        )?;
        assert!(matches!(
            capped.record_receipt_backed_attestation(a5_over_total, &r5, &k_c.verifying_key_bytes()),
            Err(WebMcpGateError::CapacityExceeded {
                ref container,
                limit: 3
            }) if container == "ReputationLedger::attestations"
        ));

        // Security slash cap (`max_security_slashes = 1`).
        let _ = capped.record_gate_signed_security_slash(
            "rt35-slash-1",
            "rt35-c",
            ReputationTag::SecurityViolationInjection,
            "ev-hash-1",
            1_700_000_600,
            &gate,
        )?;
        assert!(matches!(
            capped.record_gate_signed_security_slash(
                "rt35-slash-2",
                "rt35-b",
                ReputationTag::SecurityViolationRugPull,
                "ev-hash-2",
                1_700_000_700,
                &gate,
            ),
            Err(WebMcpGateError::CapacityExceeded {
                ref container,
                limit: 1
            }) if container == "ReputationLedger::security_slashes"
        ));

        // Valid snapshot round-trips cleanly and reconstructs per-subject attestation indices.
        let mut clean_snap_ledger = make_ledger_with_gate(&gate)?;
        clean_snap_ledger.register_agent(make_binding(
            "rt35-a",
            "rt35_co_a",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &k_a,
        ))?;
        clean_snap_ledger.register_agent(make_binding(
            "rt35-b",
            "rt35_co_b",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &k_b,
        ))?;
        let r_snap =
            make_settlement_receipt("rt35-snap-1", "rt35-b", "rt35-a", 5_000, "USD", &gate)?;
        let a_snap = make_signed_attestation(
            "rt35-snap-att-1",
            "rt35-a",
            ReputationRole::Seller,
            1,
            "rt35-b",
            &r_snap,
            9_100,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_000_100,
            &k_b,
        )?;
        clean_snap_ledger.record_receipt_backed_attestation(
            a_snap.clone(),
            &r_snap,
            &k_b.verifying_key_bytes(),
        )?;
        let snap_json = serde_json::to_string(&clean_snap_ledger)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let restored: ReputationLedger = serde_json::from_str(&snap_json)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(restored, clean_snap_ledger);

        // Snapshot deserialization MUST fail closed with CapacityExceeded when exceeding hard caps:
        let empty_snap = serde_json::to_value(ReputationLedger::new())
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

        // (a) `seenAttestationIds` > MAX_ATTESTATIONS_TOTAL (65,536)
        let mut over_att_val = empty_snap.clone();
        over_att_val["seenAttestationIds"] = serde_json::Value::Array(
            (0..=MAX_ATTESTATIONS_TOTAL)
                .map(|idx| serde_json::Value::String(format!("id-{idx}")))
                .collect(),
        );
        let err_att_total = serde_json::from_value::<ReputationLedger>(over_att_val)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err_att_total.contains("capacity exceeded") || err_att_total.contains("65536"),
            "expected CapacityExceeded for >65536 attestation IDs, got: {err_att_total}"
        );

        // (b) `attestations` per subject > MAX_ATTESTATIONS_PER_SUBJECT (2,048)
        let single_att_val = serde_json::to_value(&a_snap)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let mut over_per_subj_val = empty_snap.clone();
        over_per_subj_val["attestations"] = serde_json::Value::Array(
            (0..=MAX_ATTESTATIONS_PER_SUBJECT)
                .map(|_| single_att_val.clone())
                .collect(),
        );
        let err_per_subj = serde_json::from_value::<ReputationLedger>(over_per_subj_val)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err_per_subj.contains("attestations_per_subject") || err_per_subj.contains("2048"),
            "expected CapacityExceeded for >2048 per-subject attestations, got: {err_per_subj}"
        );

        // (c) `seenSlashKeys` > MAX_SECURITY_SLASHES (16,384)
        let mut over_slashes_val = empty_snap.clone();
        over_slashes_val["seenSlashKeys"] = serde_json::Value::Array(
            (0..=MAX_SECURITY_SLASHES)
                .map(|idx| {
                    json!([
                        "subj-a",
                        "security_violation_injection",
                        format!("ev-{idx}")
                    ])
                })
                .collect(),
        );
        let err_slashes = serde_json::from_value::<ReputationLedger>(over_slashes_val)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err_slashes.contains("security_slashes") || err_slashes.contains("16384"),
            "expected CapacityExceeded for >16384 slashes, got: {err_slashes}"
        );

        // (d) `bindings` > MAX_REGISTERED_PRINCIPALS (16,384)
        let sample_binding_val = serde_json::to_value(make_binding(
            "rt35-a",
            "rt35_co_a",
            KyaVerificationTier::Unverified,
            &k_a,
        ))
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let mut over_bindings_map = serde_json::Map::new();
        for idx in 0..=MAX_REGISTERED_PRINCIPALS {
            over_bindings_map.insert(format!("p-{idx}"), sample_binding_val.clone());
        }
        let mut over_bindings_val = empty_snap;
        over_bindings_val["bindings"] = serde_json::Value::Object(over_bindings_map);
        let err_bindings = serde_json::from_value::<ReputationLedger>(over_bindings_val)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err_bindings.contains("bindings") || err_bindings.contains("16384"),
            "expected CapacityExceeded for >16384 principals, got: {err_bindings}"
        );

        // Dense adversarial wash-trading settlement clique (`14` clique nodes + `16` DAG decoy leaves):
        // Deterministic 2-core peeling + branch/step bounds finish rapidly without combinatorial blowup!
        let mut dense_ledger = make_ledger_with_gate(&gate)?;
        let clique_n = 14_usize;
        let mut clique_keys = Vec::with_capacity(clique_n);
        for i in 0..clique_n {
            let key = derive_identity(&format!("rt35-clique-{i:02}"));
            dense_ledger.register_agent(make_binding(
                &format!("clique-{i:02}"),
                &format!("clique_co_{i:02}"),
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &key,
            ))?;
            clique_keys.push(key);
        }
        for d in 0..16_usize {
            let d_key = derive_identity(&format!("rt35-decoy-{d:02}"));
            dense_ledger.register_agent(make_binding(
                &format!("decoy-{d:02}"),
                &format!("decoy_co_{d:02}"),
                KyaVerificationTier::Unverified,
                &d_key,
            ))?;
            // Pure DAG sink edge (`clique-00 -> decoy-d`) peeled in O(V + E) by 2-core pruning.
            dense_ledger.settlement_edges.insert(
                format!("tx-decoy-{d:02}"),
                SettlementEdge {
                    transaction_id: format!("tx-decoy-{d:02}"),
                    buyer_agent_id: "clique-00".to_string(),
                    seller_agent_id: format!("decoy-{d:02}"),
                    buyer_owner_epoch: Some(1),
                    seller_owner_epoch: Some(1),
                    amount_minor: 10_000,
                    currency: "USD".to_string(),
                    settled_at_unix: 1_700_050_000,
                },
            );
        }
        for u in 0..clique_n {
            for v in 0..clique_n {
                if u == v {
                    continue;
                }
                let tx_id = format!("tx-clq-{u:02}-{v:02}");
                dense_ledger.settlement_edges.insert(
                    tx_id.clone(),
                    SettlementEdge {
                        transaction_id: tx_id,
                        buyer_agent_id: format!("clique-{u:02}"),
                        seller_agent_id: format!("clique-{v:02}"),
                        buyer_owner_epoch: Some(1),
                        seller_owner_epoch: Some(1),
                        amount_minor: 10_000,
                        currency: "USD".to_string(),
                        settled_at_unix: 1_700_050_000,
                    },
                );
            }
        }
        let breakdown = dense_ledger.evaluate_agent_reputation("clique-00")?;
        assert!(breakdown.wash_trading_flagged);
        assert!(!breakdown.wash_trading_cycles.is_empty());
        assert!(breakdown.wash_trading_cycles.len() <= MAX_REPORTED_WASH_CYCLES);
        assert_eq!(
            dense_ledger
                .compute_max_flow_trust_cap(&PrincipalId::parse("clique-00")?, 1_700_050_100),
            0
        );
        Ok(())
    }

    #[test]
    fn rt40_complete_branch_coverage_discount_minimum_reputation_and_decoupled_floors()
    -> Result<(), WebMcpGateError> {
        let gate = derive_identity("rt40-full-gate");
        let mut ledger = make_ledger_with_gate(&gate)?;

        let wash_a_key = derive_identity("rt40-wash-a");
        let wash_b_key = derive_identity("rt40-wash-b");
        let slashed_key = derive_identity("rt40-slashed");
        let unverified_key = derive_identity("rt40-unverified");
        let clean_kyb_key = derive_identity("rt40-clean-kyb");
        let mid_did_key = derive_identity("rt40-mid-did");

        for (id, co, tier, key) in [
            (
                "rt40-wash-a",
                "rt40_wash_co_a",
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &wash_a_key,
            ),
            (
                "rt40-wash-b",
                "rt40_wash_co_b",
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &wash_b_key,
            ),
            (
                "rt40-slashed",
                "rt40_slashed_co",
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &slashed_key,
            ),
            (
                "rt40-unverified",
                "rt40_unv_co",
                KyaVerificationTier::Unverified,
                &unverified_key,
            ),
            (
                "rt40-clean-kyb",
                "rt40_clean_co",
                KyaVerificationTier::VerifiedEnterpriseKyb,
                &clean_kyb_key,
            ),
            (
                "rt40-mid-did",
                "rt40_mid_did_co",
                KyaVerificationTier::DomainVerifiedDidWeb,
                &mid_did_key,
            ),
        ] {
            ledger.register_agent(make_binding(id, co, tier, key))?;
        }

        // Reciprocal 2-node wash trade between VerifiedEnterpriseKyb `rt40-wash-a` and `rt40-wash-b`:
        // Post-penalty score remains 40 (>= default buyer floor 30), yet wash flag MUST force
        // 0 autonomous discount AND `require_minimum_reputation` rejection!
        let r_ab = make_settlement_receipt(
            "rt40-wash-ab",
            "rt40-wash-a",
            "rt40-wash-b",
            50_000,
            "USD",
            &gate,
        )?;
        let a_ab = make_signed_attestation(
            "rt40-att-ab",
            "rt40-wash-b",
            ReputationRole::Seller,
            1,
            "rt40-wash-a",
            &r_ab,
            9_500,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_010_000,
            &wash_a_key,
        )?;
        ledger.record_receipt_backed_attestation(a_ab, &r_ab, &wash_a_key.verifying_key_bytes())?;

        let r_ba = make_settlement_receipt(
            "rt40-wash-ba",
            "rt40-wash-b",
            "rt40-wash-a",
            50_000,
            "USD",
            &gate,
        )?;
        let a_ba = make_signed_attestation(
            "rt40-att-ba",
            "rt40-wash-a",
            ReputationRole::Seller,
            1,
            "rt40-wash-b",
            &r_ba,
            9_500,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_010_100,
            &wash_b_key,
        )?;
        ledger.record_receipt_backed_attestation(a_ba, &r_ba, &wash_b_key.verifying_key_bytes())?;

        let policy = ReputationTrustPolicy::default();
        let wash_breakdown = ledger.evaluate_agent_reputation("rt40-wash-a")?;
        assert!(wash_breakdown.wash_trading_flagged);
        assert!(wash_breakdown.score >= policy.min_buyer_score_for_allowed);
        assert_eq!(
            policy.try_effective_max_autonomous_discount_bps("rt40-wash-a", 1_200, &ledger)?,
            0
        );
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("rt40-wash-a", 1_200, &ledger),
            0
        );
        assert!(matches!(
            policy.require_minimum_reputation("rt40-wash-a", 30, &ledger),
            Err(WebMcpGateError::ReputationInsufficient { .. })
        ));

        // Quarantined buyer (`SignedSecuritySlash`) gets 0 autonomous discount and fails `require_minimum_reputation`.
        let _ = ledger.record_gate_signed_security_slash(
            "rt40-slash-1",
            "rt40-slashed",
            ReputationTag::SecurityViolationRugPull,
            "rt40-evidence-1",
            1_700_010_200,
            &gate,
        )?;
        assert_eq!(
            policy.try_effective_max_autonomous_discount_bps("rt40-slashed", 1_200, &ledger)?,
            0
        );
        assert_eq!(
            policy.effective_max_autonomous_discount_bps("rt40-slashed", 1_200, &ledger),
            0
        );
        assert!(matches!(
            policy.require_minimum_reputation("rt40-slashed", 10, &ledger),
            Err(WebMcpGateError::ReputationInsufficient { score: 0, .. })
        ));

        // Clean Unverified buyer (score 35 >= 30) is clamped to `max_autonomous_discount_for_unverified_buyer_bps` (300),
        // while clean VerifiedEnterpriseKyb buyer (score 60) receives full `1_200` bps.
        assert_eq!(
            policy.try_effective_max_autonomous_discount_bps("rt40-unverified", 1_200, &ledger)?,
            300
        );
        assert_eq!(
            policy.try_effective_max_autonomous_discount_bps("rt40-clean-kyb", 1_200, &ledger)?,
            1_200
        );
        assert_eq!(
            policy
                .require_minimum_reputation("rt40-clean-kyb", 60, &ledger)?
                .score,
            60
        );

        // Non-canonical / whitespace / uppercase agent IDs fail closed across all entrypoints.
        for bad_id in ["", "   ", "rt40-clean-kyb ", "RT40_UPPER"] {
            assert!(matches!(
                policy.try_effective_max_autonomous_discount_bps(bad_id, 1_200, &ledger),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
            assert_eq!(
                policy.effective_max_autonomous_discount_bps(bad_id, 1_200, &ledger),
                0
            );
            assert!(matches!(
                policy.require_minimum_reputation(bad_id, 30, &ledger),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ));
        }

        // Opposite direction of decoupled floors: higher seller HITL floor (60) vs lower buyer floor (30).
        let strict_seller_policy = ReputationTrustPolicy {
            min_seller_score_for_hitl_allowed: 60,
            min_buyer_score_for_allowed: 30,
            ..ReputationTrustPolicy::default()
        };
        assert!(matches!(
            strict_seller_policy.evaluate_trust_gate(
                "rt40-mid-did",
                ReputationRole::Seller,
                false,
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            )?,
            TrustGateDecision::HardBlocked {
                role: ReputationRole::Seller,
                score: 50,
                ..
            }
        ));
        assert!(matches!(
            strict_seller_policy.evaluate_trust_gate(
                "rt40-mid-did",
                ReputationRole::Buyer,
                false,
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            )?,
            TrustGateDecision::StepUpRequired {
                role: ReputationRole::Buyer,
                score: 50,
                ..
            }
        ));
        assert_eq!(
            strict_seller_policy.try_effective_max_autonomous_discount_bps(
                "rt40-mid-did",
                1_000,
                &ledger
            )?,
            1_000
        );
        Ok(())
    }
}
