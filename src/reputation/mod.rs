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

use ed25519_dalek::VerifyingKey;
use serde_json::json;

use crate::error::WebMcpGateError;
use crate::sales::SalesSettlementReceipt;
use crate::types::{CurrencyCode, MAX_CANONICAL_ID_BYTES};
use crate::unicode_guard::{has_invisible_bidi_or_control, is_any_control_char};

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
/// wash-trading cycle detection and Dinic settlement trust flow (`RT-29`, `SOTA-12`, `RT2-30`).
pub const WASH_ROLLING_WINDOW_SECS: u64 = 2_592_000;

/// Rolling `90d` (`7_776_000s`) macro time window used for Tarjan SCC slow-burn and long-cycle
/// (`k > 6`) wash-trading ring detection (`RT2-30`).
pub const WASH_MACRO_WINDOW_SECS: u64 = 90 * 24 * 60 * 60;

/// Maximum simple-cycle length (`2 <= k <= 6`) inspected by the bounded depth-limited wash detector
/// before Tarjan SCC screens arbitrary-length (`k > 6`) and diamond split-flow rings (`RT-29`, `RT2-30`).
pub const MAX_WASH_CYCLE_LEN: usize = 6;

/// Minimum vertex flow-conservation ratio (`5_000 / 10_000 = 50%`) required inside a Tarjan SCC
/// (`min(in_scc, out_scc) * 10_000 >= max(in_scc, out_scc) * 5_000`) to detect `k > 6`, diamond
/// split-flow, and up-to-50% kickback rings while permitting legitimate asymmetric commerce (`RT2-30`).
pub const SCC_VERTEX_FLOW_CONSERVATION_MIN_BPS: u128 = 5_000;

/// Minimum internal-to-total incident volume ratio (`5_000 / 10_000 = 50%`) for a Tarjan SCC to be
/// flagged as a circular wash-trading ring (`RT2-30`).
pub const SCC_INTERNAL_VOLUME_RATIO_MIN_BPS: u128 = 5_000;

/// Per-hop multiplicative decay (`5_000 / 10_000 = 50%`) applied beyond hop 1 in Dinic max-flow
/// trust bounding (`RT2-30`).
pub const DINIC_HOP_DECAY_BPS: u128 = 5_000;

/// Basis-point denominator (`10_000 = 100%`) for Dinic hop decay and SCC conservation checks.
pub const DINIC_BPS_DENOM: u128 = 10_000;

/// Maximum transitive hop depth from strong KYA anchors (`VerifiedEnterpriseKyb` /
/// `NetworkTokenizedTap`) permitted to transmit Dinic trust flow (`RT2-30`).
/// `DomainVerifiedDidWeb` anchors are strictly capped at `1` hop.
pub const DINIC_MAX_TRUST_HOPS: usize = 3;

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

/// Returns the deterministic Dinic trust-flow retention factor in basis points (`0..=10_000`) for
/// a vertex at shortest hop distance `hop_distance` from strong KYA anchors (`RT2-30`):
/// - `hop == 0` (anchor) or `hop == 1` (direct counterparty): `10_000` (`100%`)
/// - `hop == 2`: `5_000` (`50%`)
/// - `hop == 3`: `2_500` (`25%`)
/// - `hop > DINIC_MAX_TRUST_HOPS` (`>= 4`): `0` (`0%`)
#[must_use]
pub const fn dinic_hop_decay_bps(hop_distance: usize) -> u128 {
    match hop_distance {
        0 | 1 => DINIC_BPS_DENOM,
        2 => DINIC_HOP_DECAY_BPS,
        3 => (DINIC_HOP_DECAY_BPS * DINIC_HOP_DECAY_BPS) / DINIC_BPS_DENOM,
        _ => 0,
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

mod attestations;
mod fx;
mod kya;
mod ledger;
mod policy_gate;

pub use attestations::*;
pub use fx::*;
pub use kya::*;
pub use ledger::*;
pub use policy_gate::*;

#[cfg(test)]
mod tests;
