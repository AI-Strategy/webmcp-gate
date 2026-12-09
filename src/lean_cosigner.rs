//! Optional high-value runtime Lean 4 co-signer sidecar and Cedar-style Differential Random
//! Testing (DRT) JSONL wire contract (`SOTA-01`).
//!
//! # Architectural Rationale & Decision Record (`v0.4.0`)
//! - **Shared JSONL Wire Schema (`src/lean_cosigner.rs` <-> `proofs/WebMcpKernel/OracleMain.lean`):**
//!   Both CI differential testing (`10,000+` `proptest` vectors) and the optional live runtime
//!   co-signer communicate with `webmcp-spec-oracle --batch-jsonl` over a single deterministic
//!   stdin/stdout JSONL schema ([`KernelOracleRequest`] -> [`KernelOracleResponse`]).
//! - **Descriptor-Pinned Pre-Spawn SHA-256 Gate:** [`LeanSpecSidecar::spawn_verified`] refuses
//!   bare `PATH`-resolved executable names, rejects symlinks via `fs::symlink_metadata`, opens the
//!   target binary file handle once, verifies its streamed SHA-256 digest in constant time against
//!   the configured [`CanonicalHex64`] pin before spawning `--batch-jsonl` with a scrubbed
//!   environment, and fails closed in [`LeanCosignerMode::EnforceHighValue`] on any timeout, I/O
//!   error, or Rust-vs-Lean verdict divergence.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::WebMcpGateError;
use crate::types::{
    CanonicalCallerId, CanonicalHex64, CanonicalOrigin, CompanyId, CurrencySpec, PrincipalId,
};
pub use crate::verified_kernel::KernelErrorClass;
use crate::verified_kernel::{
    KernelA2aTaskLifecycle, KernelDoaPolicy, KernelSafetyTier, KernelToolSourceKind,
    NetTermsCreditExposureInput, OwaspGuardDecisionInput, ThreeTierHnpBudgetInput,
    ToolInvocationDecisionInput, X402SettlementDecisionInput, canonicalize_and_classify_route_path,
    ceil_div_u128_to_u64, check_hnp_three_tier_budget, check_net_terms_credit_exposure,
    checked_add_u64, checked_sub_u64, compute_bounded_reputation_score, compute_gross_deal_minor,
    decide_a2a_completion, decide_ap2_settlement, decide_bilateral_deal_compilation_checked,
    decide_negotiation_move, decide_owasp_guard_admission, decide_reputation_mutation,
    decide_tool_invocation, decide_x402_settlement, mint_sanitized_output_envelope,
    u128_anchor_70_pct,
};

/// Default high-value commercial threshold (`1,000,000` minor units == `$10,000.00` USD) above
/// which [`LeanCosignerMode::EnforceHighValue`] requires live Lean 4 sidecar co-evaluation.
pub const DEFAULT_COSIGN_THRESHOLD_MINOR: u64 = 1_000_000;

/// Default currency-normalized high-value threshold in micro-USD (`10_000_000_000` == `$10,000.00`
/// USD, where `1 USD == 1_000_000 micro-USD`) (`RT2-35`).
pub const DEFAULT_COSIGN_THRESHOLD_MICRO_USD: u64 = 10_000_000_000;

/// Default wall-clock timeout for a single Lean 4 sidecar JSONL co-evaluation (`2,000 ms`) (`RT2-35`).
pub const DEFAULT_SIDECAR_TIMEOUT_MS: u64 = 2_000;

/// Minimum allowed wall-clock timeout for `WEBMCP_GATE_LEAN_COSIGNER_TIMEOUT_MS` (`100 ms`).
const MIN_SIDECAR_TIMEOUT_MS: u64 = 100;

/// Maximum allowed wall-clock timeout for `WEBMCP_GATE_LEAN_COSIGNER_TIMEOUT_MS` (`30,000 ms`).
const MAX_SIDECAR_TIMEOUT_MS: u64 = 30_000;

/// Maximum JSONL response line length accepted from `webmcp-spec-oracle` (`64 KiB`).
const MAX_ORACLE_JSONL_BYTES: usize = 65_536;

/// Runtime operating mode for the Lean 4 `webmcp-spec-oracle` co-signer sidecar (`SOTA-01`, `RT2-35`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeanCosignerMode {
    #[default]
    Off,
    ShadowLog,
    EnforceHighValue,
    /// Enforces live Lean 4 co-signing across every kernel decision domain regardless of amount (`RT2-35`).
    EnforceAll,
}

impl LeanCosignerMode {
    /// Parses a mode token (`"off"`, `"shadow_log"`, `"enforce_high_value"`, or `"enforce_all"`) fail-closed.
    pub fn parse(raw: &str) -> Result<Self, WebMcpGateError> {
        match raw.trim() {
            "off" => Ok(Self::Off),
            "shadow_log" => Ok(Self::ShadowLog),
            "enforce_high_value" => Ok(Self::EnforceHighValue),
            "enforce_all" => Ok(Self::EnforceAll),
            other => Err(WebMcpGateError::LeanCosignerError(format!(
                "invalid WEBMCP_GATE_LEAN_COSIGNER_MODE '{other}' (expected 'off', 'shadow_log', 'enforce_high_value', or 'enforce_all')"
            ))),
        }
    }

    /// Reads `WEBMCP_GATE_LEAN_COSIGNER_MODE` from the process environment, defaulting to [`Self::Off`].
    pub fn from_env() -> Result<Self, WebMcpGateError> {
        let Some(val) = std::env::var_os("WEBMCP_GATE_LEAN_COSIGNER_MODE") else {
            return Ok(Self::Off);
        };
        let raw = val.into_string().map_err(|_| {
            WebMcpGateError::LeanCosignerError(
                "WEBMCP_GATE_LEAN_COSIGNER_MODE contains invalid UTF-8".to_string(),
            )
        })?;
        Self::parse(&raw)
    }
}

/// Reads `WEBMCP_GATE_COSIGN_THRESHOLD_MINOR` from the environment, defaulting to `1_000_000`.
pub fn cosign_threshold_minor_from_env() -> Result<u64, WebMcpGateError> {
    let Some(val) = std::env::var_os("WEBMCP_GATE_COSIGN_THRESHOLD_MINOR") else {
        return Ok(DEFAULT_COSIGN_THRESHOLD_MINOR);
    };
    let raw = val.into_string().map_err(|_| {
        WebMcpGateError::LeanCosignerError(
            "WEBMCP_GATE_COSIGN_THRESHOLD_MINOR contains invalid UTF-8".to_string(),
        )
    })?;
    raw.trim().parse::<u64>().map_err(|e| {
        WebMcpGateError::LeanCosignerError(format!(
            "invalid WEBMCP_GATE_COSIGN_THRESHOLD_MINOR '{raw}': {e}"
        ))
    })
}

/// Reads `WEBMCP_GATE_COSIGN_THRESHOLD_MICRO_USD` from the environment, defaulting to
/// [`DEFAULT_COSIGN_THRESHOLD_MICRO_USD`] (`$10,000.00` USD in micro-USD) (`RT2-35`).
pub fn cosign_threshold_micro_usd_from_env() -> Result<u64, WebMcpGateError> {
    let Some(val) = std::env::var_os("WEBMCP_GATE_COSIGN_THRESHOLD_MICRO_USD") else {
        return Ok(DEFAULT_COSIGN_THRESHOLD_MICRO_USD);
    };
    let raw = val.into_string().map_err(|_| {
        WebMcpGateError::LeanCosignerError(
            "WEBMCP_GATE_COSIGN_THRESHOLD_MICRO_USD contains invalid UTF-8".to_string(),
        )
    })?;
    raw.trim().parse::<u64>().map_err(|e| {
        WebMcpGateError::LeanCosignerError(format!(
            "invalid WEBMCP_GATE_COSIGN_THRESHOLD_MICRO_USD '{raw}': {e}"
        ))
    })
}

/// Reads `WEBMCP_GATE_LEAN_COSIGNER_TIMEOUT_MS` from the environment, clamped to `[100, 30_000]` ms (`RT2-35`).
pub fn sidecar_timeout_from_env() -> Result<Duration, WebMcpGateError> {
    let Some(val) = std::env::var_os("WEBMCP_GATE_LEAN_COSIGNER_TIMEOUT_MS") else {
        return Ok(Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS));
    };
    let raw = val.into_string().map_err(|_| {
        WebMcpGateError::LeanCosignerError(
            "WEBMCP_GATE_LEAN_COSIGNER_TIMEOUT_MS contains invalid UTF-8".to_string(),
        )
    })?;
    let parsed = raw.trim().parse::<u64>().map_err(|e| {
        WebMcpGateError::LeanCosignerError(format!(
            "invalid WEBMCP_GATE_LEAN_COSIGNER_TIMEOUT_MS '{raw}': {e}"
        ))
    })?;
    if !(MIN_SIDECAR_TIMEOUT_MS..=MAX_SIDECAR_TIMEOUT_MS).contains(&parsed) {
        return Err(WebMcpGateError::LeanCosignerError(format!(
            "WEBMCP_GATE_LEAN_COSIGNER_TIMEOUT_MS={parsed} outside [{MIN_SIDECAR_TIMEOUT_MS}, {MAX_SIDECAR_TIMEOUT_MS}] ms"
        )));
    }
    Ok(Duration::from_millis(parsed))
}

/// Converts a currency-specific minor-unit amount into FX-normalized micro-USD (`1 USD = 1_000_000`)
/// using checked integer `u128` arithmetic (`RT2-35`).
///
/// `usd_rate_micro_per_unit` is the value of `1.0` major unit of `currency` in micro-USD
/// (e.g., `1_000_000` for USD/USDC, `1_080_000` for EUR at $1.08, `6_700` for JPY at $0.0067).
pub fn minor_to_micro_usd_with_rate(
    amount_minor: u64,
    minor_decimals: u8,
    usd_rate_micro_per_unit: u64,
) -> Result<u64, WebMcpGateError> {
    if minor_decimals > 12 || usd_rate_micro_per_unit == 0 {
        return Err(WebMcpGateError::LeanCosignerError(format!(
            "invalid FX conversion parameters: minor_decimals={minor_decimals}, usd_rate_micro_per_unit={usd_rate_micro_per_unit}"
        )));
    }
    let scale: u128 = 10_u128.pow(u32::from(minor_decimals));
    let num = (amount_minor as u128) * (usd_rate_micro_per_unit as u128);
    // Ceiling division ensures small non-zero amounts never round down to 0 micro-USD.
    let micro_usd = if num == 0 {
        0
    } else {
        (num / scale) + u128::from(!num.is_multiple_of(scale))
    };
    u64::try_from(micro_usd).map_err(|_| {
        WebMcpGateError::ArithmeticOverflow("micro-USD conversion overflowed u64".to_string())
    })
}

/// Reads an optional 64-hex SHA-256 oracle binary pin from `WEBMCP_GATE_LEAN_ORACLE_SHA256`
/// (or `WEBMCP_LEAN_ORACLE_SHA256`), failing closed on non-UTF-8 or malformed hex (`SOTA-01`).
pub fn oracle_sha256_pin_from_env() -> Result<Option<CanonicalHex64>, WebMcpGateError> {
    let os_val = std::env::var_os("WEBMCP_GATE_LEAN_ORACLE_SHA256")
        .or_else(|| std::env::var_os("WEBMCP_LEAN_ORACLE_SHA256"));
    let Some(val) = os_val else {
        return Ok(None);
    };
    let raw = val.into_string().map_err(|_| {
        WebMcpGateError::LeanCosignerError(
            "WEBMCP_GATE_LEAN_ORACLE_SHA256 contains invalid UTF-8".to_string(),
        )
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    CanonicalHex64::parse(trimmed).map(Some).map_err(|e| {
        WebMcpGateError::LeanCosignerError(format!(
            "invalid WEBMCP_GATE_LEAN_ORACLE_SHA256 '{trimmed}': {e}"
        ))
    })
}

/// Resolves the explicit Lean 4 `webmcp-spec-oracle` binary path from `WEBMCP_GATE_LEAN_ORACLE_BIN`
/// (or `WEBMCP_LEAN_ORACLE_BIN`), or probes ONLY the absolute sibling next to `current_exe()`.
///
/// CWD-relative workspace fallbacks (`proofs/.lake/build/bin/...`) are strictly forbidden to
/// eliminate untrusted-repository binary-planting RCE (`RT2-05`).
pub fn oracle_binary_path_from_env() -> Result<(Option<PathBuf>, bool), WebMcpGateError> {
    let explicit_os = std::env::var_os("WEBMCP_GATE_LEAN_ORACLE_BIN")
        .or_else(|| std::env::var_os("WEBMCP_LEAN_ORACLE_BIN"));
    if let Some(val) = explicit_os {
        let raw = val.into_string().map_err(|_| {
            WebMcpGateError::LeanCosignerError(
                "WEBMCP_GATE_LEAN_ORACLE_BIN contains invalid UTF-8".to_string(),
            )
        })?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok((Some(PathBuf::from(trimmed)), true));
        }
    }

    let bin_name = if cfg!(windows) {
        "webmcp-spec-oracle.exe"
    } else {
        "webmcp-spec-oracle"
    };
    if let Ok(curr_exe) = std::env::current_exe()
        && curr_exe.is_absolute()
        && let Some(exe_dir) = curr_exe.parent()
    {
        let sibling = exe_dir.join(bin_name);
        if sibling.is_file() {
            return Ok((Some(sibling), false));
        }
    }
    Ok((None, false))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EnvCosignerCacheKey {
    mode: LeanCosignerMode,
    threshold_minor: u64,
    threshold_micro_usd: u64,
    timeout: Duration,
    binary_path: Option<PathBuf>,
    sha256_pin: Option<CanonicalHex64>,
}

static WARM_ENV_COSIGNER: Mutex<Option<(EnvCosignerCacheKey, LeanSpecSidecar)>> = Mutex::new(None);

/// Zero-filled 64-hex placeholder digest matching `WebMcpKernel.OracleMain.zeroDigestHex` on
/// Wave 0 `health` and `types_probe` requests.
pub const ZERO_DECISION_DIGEST_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Foundational machine-integer, quotient-identifier, and currency probe operations matching
/// `proofs/WebMcpKernel/OracleMain.lean` (`"domain": "types_probe"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TypesProbeKernelInput {
    Ping,
    PrincipalId {
        raw: String,
    },
    CallerId {
        raw: String,
    },
    Currency {
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decimals: Option<u8>,
    },
    CheckedAddU64 {
        a: u64,
        b: u64,
    },
    CheckedSubU64 {
        a: u64,
        b: u64,
    },
    CeilDivU128 {
        num: u128,
        denom: u128,
    },
    #[serde(rename = "anchor_70_pct", alias = "anchor70_pct")]
    Anchor70Pct {
        list_unit: u64,
    },
    GrossDeal {
        list_unit: u64,
        qty: u64,
        tax: u64,
    },
}

/// Wire payload for `ToolAndOriginGuard` (`domain = "tool_guard"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInvocationKernelInput {
    pub caller_id: String,
    pub forbidden_callers: Vec<String>,
    pub requested_origin: String,
    pub pinned_origin: String,
    pub live_origin: String,
    pub tool_name: String,
    pub expected_schema_jcs_blake3_hex: String,
    pub pinned_schema_jcs_blake3_hex: String,
    pub live_schema_jcs_blake3_hex: String,
    pub pinned_nav_epoch: u64,
    pub live_nav_epoch: u64,
    pub source_kind: KernelToolSourceKind,
    pub read_only_hint: bool,
    pub consequential_hint: bool,
    pub debugging: bool,
    pub annotation_autosubmit: Option<bool>,
    pub include_debugging_tools: bool,
    pub read_only_only_mvp: bool,
    pub enable_ap2_gated_sales: bool,
    pub has_verified_ap2_settlement: bool,
}

/// Wire payload for `SanitizerOrdering` (`domain = "sanitizer"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizerKernelInput {
    pub sanitized_text: String,
    pub nonce_hex: String,
    pub require_spotlight_wrapper: bool,
    pub max_total_chars: usize,
    #[serde(default)]
    pub enforce_zero_html: bool,
}

/// Wire payload for `MandateAndA2aGate` (`domain = "mandate_a2a"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ap2AndA2aKernelInput {
    pub task_id: String,
    pub current_state: KernelA2aTaskLifecycle,
    pub prior_security_locked: bool,
    pub request_enables_security_extension: bool,
    pub require_auth: bool,
    pub has_verified_auth: bool,
    pub target_tier: KernelSafetyTier,
    pub checkout_hash_hex: String,
    pub signatures_and_kids_verified: bool,
    pub intent_max_amount_minor: u64,
    pub cart_total_minor: u64,
    pub rolling_hnp_spent_minor: u64,
    pub max_per_tx_minor: u64,
    pub max_rolling_window_minor: u64,
    pub has_unacknowledged_failure_taint: bool,
    pub has_verified_hitl_ticket: bool,
    pub has_verified_x402: bool,
}

/// Wire payload for `NegotiationNonInterference` (`domain = "negotiation"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiationMoveKernelInput {
    pub current_round: u32,
    pub proposal_round: u32,
    pub max_rounds: u32,
    pub list_unit_price_minor: u64,
    pub net_unit_price_minor: u64,
    pub quantity: u64,
    pub tax_minor: u64,
    pub discount_bps: u16,
    pub initial_concession_cap_bps: u16,
    pub concession_decay_bps: u16,
    pub seller_cost_and_min_margin_bps: Option<(u64, u16)>,
    pub buyer_max_total_minor: Option<u64>,
    pub seller_min_unit_price_minor: Option<u64>,
    pub doa_policy: KernelDoaPolicy,
}

/// Wire payload for `SybilAndSlashing` (`domain = "reputation"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationMutationKernelInput {
    pub subject_id: String,
    pub subject_company_id: String,
    pub attestor_id_and_company: Option<(String, String)>,
    pub has_gate_verified_production_receipt: bool,
    pub has_security_quarantine_tag: bool,
    pub any_party_key_revoked: bool,
    pub subject_already_quarantined: bool,
    pub base_prior: u8,
    pub positive_points: u32,
    pub negative_points: u32,
    pub penalty_points: u32,
    pub has_gate_security_slash: bool,
    pub max_flow_cap: Option<u32>,
}

/// Wire payload for `CompiledBilateralDeal` (`domain = "bilateral_deal"`, `RT2-37`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BilateralDealKernelInput {
    pub accepted_proposal_hash_hex: String,
    pub offer_and_accept_signatures_verified: bool,
    pub roles_are_distinct: bool,
    pub offer_is_offer: bool,
    pub accept_is_accept: bool,
    pub offer_round: u32,
    pub accept_round: u32,
    pub parameters_equal: bool,
    pub unit_price_minor: u64,
    pub quantity: u64,
    pub discount_minor: u64,
    pub tax_minor: u64,
    pub offer_expires_unix: u64,
    pub accept_expires_unix: u64,
    pub now_unix: u64,
    pub already_spent: bool,
}

/// Wire payload for `AdmittedOwaspGuard` (`domain = "owasp_guard"`, `RT2-01`, `RT2-02`, `RT2-36`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwaspGuardKernelInput {
    pub caller_id: String,
    pub forbidden_callers: Vec<String>,
    pub circuit_key: String,
    pub emergency_halted: bool,
    pub caller_quarantined: bool,
    pub table_saturated: bool,
    pub circuit_open: bool,
    pub rate_count: u32,
    pub rate_limit: u32,
    pub consecutive_failures: u32,
    pub max_consecutive_failures: u32,
}

/// Wire payload for `CanonicalRoutePath` (`domain = "route_path"`, `RT2-04`, `RT2-36`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePathKernelInput {
    pub raw_path: String,
    pub locked_down_prefixes: Vec<String>,
}

/// Wire payload for `AdmittedX402Settlement` (`domain = "x402_settlement"`, `RT2-11`, `RT2-34`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402SettlementKernelInput {
    pub checkout_hash_hex: String,
    pub expected_checkout_hash_hex: String,
    pub payee_destination_hash_hex: String,
    pub allowed_payee_destination_hash_hex: String,
    pub asset_and_network_hash_hex: String,
    pub expected_asset_and_network_hash_hex: String,
    pub amount_minor: u64,
    pub expected_cart_total_minor: u64,
    pub now_unix: u64,
    pub expires_at_unix: u64,
    pub signature_and_receipt_verified: bool,
    pub already_replayed_or_settled_on_other_rail: bool,
}

/// Deterministic JSONL request union shared by Rust `proptest` DRT and `LeanSpecSidecar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "domain", rename_all = "snake_case")]
pub enum KernelOracleRequest {
    Health,
    TypesProbe(TypesProbeKernelInput),
    ToolGuard(ToolInvocationKernelInput),
    Sanitizer(SanitizerKernelInput),
    MandateA2a(Ap2AndA2aKernelInput),
    Negotiation(NegotiationMoveKernelInput),
    Reputation(ReputationMutationKernelInput),
    BilateralDeal(BilateralDealKernelInput),
    OwaspGuard(OwaspGuardKernelInput),
    RoutePath(RoutePathKernelInput),
    X402Settlement(X402SettlementKernelInput),
    HnpThreeTier(ThreeTierHnpBudgetInput),
    NetTermsCredit(NetTermsCreditExposureInput),
}

/// Deterministic JSONL verdict returned by both Rust [`evaluate_rust_kernel_oracle_request`] and
/// Lean 4 `webmcp-spec-oracle --batch-jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum KernelOracleResponse {
    Admit {
        decision_digest_hex: String,
        normalized_code: String,
    },
    Reject {
        error_class: KernelErrorClass,
    },
}

fn admit_with_code(domain: &str, normalized_code: String) -> KernelOracleResponse {
    let preimage = format!("{domain}:{normalized_code}");
    let digest: [u8; 32] = Sha256::digest(preimage.as_bytes()).into();
    let decision_digest_hex = hex::encode(digest);
    KernelOracleResponse::Admit {
        decision_digest_hex,
        normalized_code,
    }
}

/// Evaluates `req` strictly inside the pure Rust `verified_kernel` using the exact JSONL wire
/// semantics shared with `proofs/WebMcpKernel/OracleMain.lean`.
#[must_use]
pub fn evaluate_rust_kernel_oracle_request(req: &KernelOracleRequest) -> KernelOracleResponse {
    match req {
        KernelOracleRequest::Health => KernelOracleResponse::Admit {
            decision_digest_hex: ZERO_DECISION_DIGEST_HEX.to_string(),
            normalized_code: "ok".to_string(),
        },
        KernelOracleRequest::TypesProbe(probe) => {
            let admit_zero = |code: String| KernelOracleResponse::Admit {
                decision_digest_hex: ZERO_DECISION_DIGEST_HEX.to_string(),
                normalized_code: code,
            };
            match probe {
                TypesProbeKernelInput::Ping => admit_zero("types_probe_ok".to_string()),
                TypesProbeKernelInput::PrincipalId { raw } => match PrincipalId::parse(raw) {
                    Ok(pid) => admit_zero(pid.into_inner()),
                    Err(_) => KernelOracleResponse::Reject {
                        error_class: KernelErrorClass::CanonicalIdInvalid,
                    },
                },
                TypesProbeKernelInput::CallerId { raw } => match CanonicalCallerId::parse(raw) {
                    Ok(cid) => admit_zero(cid.into_inner()),
                    Err(_) => KernelOracleResponse::Reject {
                        error_class: KernelErrorClass::CanonicalIdInvalid,
                    },
                },
                TypesProbeKernelInput::Currency { code, decimals } => {
                    let Ok(spec) = CurrencySpec::from_registry(code) else {
                        return KernelOracleResponse::Reject {
                            error_class: KernelErrorClass::CurrencyMismatch,
                        };
                    };
                    if let Some(expected_dec) = decimals
                        && spec.minor_decimals != *expected_dec
                    {
                        return KernelOracleResponse::Reject {
                            error_class: KernelErrorClass::CurrencyMismatch,
                        };
                    }
                    admit_zero(spec.code.as_str().to_string())
                }
                TypesProbeKernelInput::CheckedAddU64 { a, b } => match checked_add_u64(*a, *b) {
                    Ok(v) => admit_zero(v.to_string()),
                    Err(error_class) => KernelOracleResponse::Reject { error_class },
                },
                TypesProbeKernelInput::CheckedSubU64 { a, b } => match checked_sub_u64(*a, *b) {
                    Ok(v) => admit_zero(v.to_string()),
                    Err(error_class) => KernelOracleResponse::Reject { error_class },
                },
                TypesProbeKernelInput::CeilDivU128 { num, denom } => {
                    match ceil_div_u128_to_u64(*num, *denom) {
                        Ok(v) => admit_zero(v.to_string()),
                        Err(error_class) => KernelOracleResponse::Reject { error_class },
                    }
                }
                TypesProbeKernelInput::Anchor70Pct { list_unit } => {
                    admit_zero(u128_anchor_70_pct(*list_unit).to_string())
                }
                TypesProbeKernelInput::GrossDeal {
                    list_unit,
                    qty,
                    tax,
                } => match compute_gross_deal_minor(*list_unit, *qty, *tax) {
                    Ok(v) => admit_zero(v.to_string()),
                    Err(error_class) => KernelOracleResponse::Reject { error_class },
                },
            }
        }
        KernelOracleRequest::ToolGuard(t) => {
            let Ok(caller_id) = CanonicalCallerId::parse(&t.caller_id) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::CanonicalIdInvalid,
                };
            };
            let mut forbidden_set = BTreeSet::new();
            for raw_fc in &t.forbidden_callers {
                let Ok(fc) = CanonicalCallerId::parse(raw_fc) else {
                    return KernelOracleResponse::Reject {
                        error_class: KernelErrorClass::CanonicalIdInvalid,
                    };
                };
                forbidden_set.insert(fc);
            }
            let Ok(requested_origin) = CanonicalOrigin::parse(&t.requested_origin) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::OriginInvalid,
                };
            };
            let Ok(pinned_origin) = CanonicalOrigin::parse(&t.pinned_origin) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::OriginInvalid,
                };
            };
            let Ok(live_origin) = CanonicalOrigin::parse(&t.live_origin) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::OriginInvalid,
                };
            };
            let (Ok(exp_h), Ok(pin_h), Ok(live_h)) = (
                CanonicalHex64::parse(&t.expected_schema_jcs_blake3_hex),
                CanonicalHex64::parse(&t.pinned_schema_jcs_blake3_hex),
                CanonicalHex64::parse(&t.live_schema_jcs_blake3_hex),
            ) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::CanonicalIdInvalid,
                };
            };

            match decide_tool_invocation(ToolInvocationDecisionInput {
                caller_id: &caller_id,
                forbidden_callers: &forbidden_set,
                requested_origin,
                pinned_origin: &pinned_origin,
                live_origin: &live_origin,
                tool_name: t.tool_name.clone(),
                expected_schema_jcs_blake3: exp_h.to_bytes(),
                pinned_schema_jcs_blake3: pin_h.to_bytes(),
                live_schema_jcs_blake3: live_h.to_bytes(),
                pinned_nav_epoch: t.pinned_nav_epoch,
                live_nav_epoch: t.live_nav_epoch,
                source_kind: t.source_kind,
                read_only_hint: t.read_only_hint,
                consequential_hint: t.consequential_hint,
                debugging: t.debugging,
                annotation_autosubmit: t.annotation_autosubmit,
                include_debugging_tools: t.include_debugging_tools,
                read_only_only_mvp: t.read_only_only_mvp,
                enable_ap2_gated_sales: t.enable_ap2_gated_sales,
                has_verified_ap2_settlement: t.has_verified_ap2_settlement,
            }) {
                Ok(w) => admit_with_code(
                    "tool_guard",
                    format!(
                        "origin={};tool={};epoch={};tier={:?}",
                        w.canonical_origin(),
                        w.tool_name(),
                        w.nav_epoch(),
                        w.tier()
                    ),
                ),
                Err(error_class) => KernelOracleResponse::Reject { error_class },
            }
        }
        KernelOracleRequest::Sanitizer(s) => {
            let Ok(nonce_arr): Result<[u8; 32], _> = s.nonce_hex.as_bytes().try_into() else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::InvalidJson,
                };
            };
            // Pure pass-through to verified_kernel::mint_sanitized_output_envelope (`RT2-33`).
            match mint_sanitized_output_envelope(
                s.sanitized_text.clone(),
                nonce_arr,
                s.require_spotlight_wrapper,
                s.max_total_chars,
            ) {
                Ok(env) => admit_with_code("sanitizer", format!("len={}", env.text().len())),
                Err(error_class) => KernelOracleResponse::Reject { error_class },
            }
        }
        KernelOracleRequest::MandateA2a(m) => {
            let Ok(ch_hex) = CanonicalHex64::parse(&m.checkout_hash_hex) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::CanonicalIdInvalid,
                };
            };
            let ap2_witness = if m.has_verified_x402 {
                None
            } else {
                match decide_ap2_settlement(
                    ch_hex.to_bytes(),
                    m.signatures_and_kids_verified,
                    m.intent_max_amount_minor,
                    m.cart_total_minor,
                    m.rolling_hnp_spent_minor,
                    m.max_per_tx_minor,
                    m.max_rolling_window_minor,
                    m.has_unacknowledged_failure_taint,
                    m.has_verified_hitl_ticket,
                ) {
                    Ok(w) => Some(w),
                    Err(error_class) => return KernelOracleResponse::Reject { error_class },
                }
            };

            match decide_a2a_completion(
                m.task_id.clone(),
                m.current_state,
                m.prior_security_locked,
                m.request_enables_security_extension,
                m.require_auth,
                m.has_verified_auth,
                m.target_tier,
                ap2_witness.as_ref(),
                m.has_verified_x402,
            ) {
                Ok(done) => admit_with_code(
                    "mandate_a2a",
                    format!(
                        "task={};hnp_after={}",
                        done.task_id(),
                        ap2_witness
                            .as_ref()
                            .map_or(m.rolling_hnp_spent_minor, |w| w.rolling_hnp_after_minor())
                    ),
                ),
                Err(error_class) => KernelOracleResponse::Reject { error_class },
            }
        }
        KernelOracleRequest::Negotiation(n) => match decide_negotiation_move(
            n.current_round,
            n.proposal_round,
            n.max_rounds,
            n.list_unit_price_minor,
            n.net_unit_price_minor,
            n.quantity,
            n.tax_minor,
            n.discount_bps,
            n.initial_concession_cap_bps,
            n.concession_decay_bps,
            n.seller_cost_and_min_margin_bps,
            n.buyer_max_total_minor,
            n.seller_min_unit_price_minor,
            &n.doa_policy,
        ) {
            Ok(mv) => admit_with_code(
                "negotiation",
                format!("round={};doa={:?}", mv.round(), mv.doa_tier()),
            ),
            Err(error_class) => KernelOracleResponse::Reject { error_class },
        },
        KernelOracleRequest::Reputation(r) => {
            let (Ok(subj), Ok(subj_co)) = (
                PrincipalId::parse(&r.subject_id),
                CompanyId::parse(&r.subject_company_id),
            ) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::CanonicalIdInvalid,
                };
            };

            let parsed_attestor = match &r.attestor_id_and_company {
                Some((aid, aco)) => {
                    let (Ok(pid), Ok(cid)) = (PrincipalId::parse(aid), CompanyId::parse(aco))
                    else {
                        return KernelOracleResponse::Reject {
                            error_class: KernelErrorClass::CanonicalIdInvalid,
                        };
                    };
                    Some((pid, cid))
                }
                None => None,
            };

            let att_ref = parsed_attestor
                .as_ref()
                .map(|(pid, cid)| (pid.clone(), cid));
            match decide_reputation_mutation(
                subj,
                &subj_co,
                att_ref,
                r.has_gate_verified_production_receipt,
                r.has_security_quarantine_tag,
                r.any_party_key_revoked,
                r.subject_already_quarantined,
            ) {
                Ok(_) => {
                    let score = compute_bounded_reputation_score(
                        r.base_prior,
                        r.positive_points,
                        r.negative_points,
                        r.penalty_points,
                        r.has_gate_security_slash,
                        r.max_flow_cap,
                    );
                    admit_with_code(
                        "reputation",
                        format!(
                            "score={};gain={};quarantined={}",
                            score.score, score.effective_positive_gain, score.quarantined
                        ),
                    )
                }
                Err(error_class) => KernelOracleResponse::Reject { error_class },
            }
        }
        KernelOracleRequest::BilateralDeal(b) => {
            let Ok(h) = CanonicalHex64::parse(&b.accepted_proposal_hash_hex) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::CanonicalIdInvalid,
                };
            };
            match decide_bilateral_deal_compilation_checked(
                h.to_bytes(),
                b.offer_and_accept_signatures_verified,
                b.roles_are_distinct,
                b.offer_is_offer,
                b.accept_is_accept,
                b.offer_round,
                b.accept_round,
                b.parameters_equal,
                b.unit_price_minor,
                b.quantity,
                b.discount_minor,
                b.tax_minor,
                b.offer_expires_unix,
                b.accept_expires_unix,
                b.now_unix,
                b.already_spent,
            ) {
                Ok(deal) => admit_with_code(
                    "bilateral_deal",
                    format!("hash={}", hex::encode(deal.accepted_proposal_hash())),
                ),
                Err(error_class) => KernelOracleResponse::Reject { error_class },
            }
        }
        KernelOracleRequest::OwaspGuard(o) => {
            let Ok(caller_id) = CanonicalCallerId::parse(&o.caller_id) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::CanonicalIdInvalid,
                };
            };
            let mut forbidden_set = BTreeSet::new();
            for raw_fc in &o.forbidden_callers {
                let Ok(fc) = CanonicalCallerId::parse(raw_fc) else {
                    return KernelOracleResponse::Reject {
                        error_class: KernelErrorClass::CanonicalIdInvalid,
                    };
                };
                forbidden_set.insert(fc);
            }
            match decide_owasp_guard_admission(OwaspGuardDecisionInput {
                caller_id: &caller_id,
                forbidden_callers: &forbidden_set,
                circuit_key: o.circuit_key.clone(),
                emergency_halted: o.emergency_halted,
                caller_quarantined: o.caller_quarantined,
                table_saturated: o.table_saturated,
                circuit_open: o.circuit_open,
                rate_count: o.rate_count,
                rate_limit: o.rate_limit,
                consecutive_failures: o.consecutive_failures,
                max_consecutive_failures: o.max_consecutive_failures,
            }) {
                Ok(w) => admit_with_code(
                    "owasp_guard",
                    format!(
                        "caller={};rem={};fails={}",
                        w.caller_id().as_str(),
                        w.rate_remaining(),
                        w.consecutive_failures()
                    ),
                ),
                Err(error_class) => KernelOracleResponse::Reject { error_class },
            }
        }
        KernelOracleRequest::RoutePath(rp) => {
            let prefix_refs: Vec<&str> =
                rp.locked_down_prefixes.iter().map(String::as_str).collect();
            match canonicalize_and_classify_route_path(&rp.raw_path, &prefix_refs) {
                Ok(w) => admit_with_code(
                    "route_path",
                    format!("path={};locked={}", w.as_str(), w.is_locked_down()),
                ),
                Err(error_class) => KernelOracleResponse::Reject { error_class },
            }
        }
        KernelOracleRequest::X402Settlement(x) => {
            let (Ok(ch), Ok(ech), Ok(pd), Ok(apd), Ok(an), Ok(ean)) = (
                CanonicalHex64::parse(&x.checkout_hash_hex),
                CanonicalHex64::parse(&x.expected_checkout_hash_hex),
                CanonicalHex64::parse(&x.payee_destination_hash_hex),
                CanonicalHex64::parse(&x.allowed_payee_destination_hash_hex),
                CanonicalHex64::parse(&x.asset_and_network_hash_hex),
                CanonicalHex64::parse(&x.expected_asset_and_network_hash_hex),
            ) else {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::CanonicalIdInvalid,
                };
            };
            match decide_x402_settlement(X402SettlementDecisionInput {
                checkout_hash: ch.to_bytes(),
                expected_checkout_hash: ech.to_bytes(),
                payee_destination_hash: pd.to_bytes(),
                allowed_payee_destination_hash: apd.to_bytes(),
                asset_and_network_hash: an.to_bytes(),
                expected_asset_and_network_hash: ean.to_bytes(),
                amount_minor: x.amount_minor,
                expected_cart_total_minor: x.expected_cart_total_minor,
                now_unix: x.now_unix,
                expires_at_unix: x.expires_at_unix,
                signature_and_receipt_verified: x.signature_and_receipt_verified,
                already_replayed_or_settled_on_other_rail: x
                    .already_replayed_or_settled_on_other_rail,
            }) {
                Ok(w) => admit_with_code(
                    "x402_settlement",
                    format!(
                        "amount={};settled={}",
                        w.amount_minor(),
                        w.settled_at_unix()
                    ),
                ),
                Err(error_class) => KernelOracleResponse::Reject { error_class },
            }
        }
        KernelOracleRequest::HnpThreeTier(h) => match check_hnp_three_tier_budget(*h) {
            Ok(after) => admit_with_code(
                "hnp_three_tier",
                format!(
                    "t1={};t2={};t3={}",
                    after.tier1_after_minor,
                    after.tier2_agent_after_micro_usd,
                    after.tier3_company_after_micro_usd
                ),
            ),
            Err(error_class) => KernelOracleResponse::Reject { error_class },
        },
        KernelOracleRequest::NetTermsCredit(nt) => match check_net_terms_credit_exposure(*nt) {
            Ok(after) => admit_with_code(
                "net_terms_credit",
                format!(
                    "pair={};global={};cap={}",
                    after.pair_after_micro_usd,
                    after.global_after_micro_usd,
                    after.effective_credit_cap_micro_usd
                ),
            ),
            Err(error_class) => KernelOracleResponse::Reject { error_class },
        },
    }
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Verifies that `binary_path` is strictly an absolute path with zero `..` traversal components,
/// walks root-to-leaf rejecting symlinked or world-writable ancestors and symlinked/writable leaf
/// binaries, requires a mandatory 64-hex SHA-256 pin (`RT2-05`), opens the target binary once
/// with `O_NOFOLLOW` (Unix) or read-only sharing (Windows), verifies `fstat` `(dev, ino)` parity
/// on Unix, and verifies the streamed SHA-256 digest in constant time. Returns the open [`File`]
/// handle so callers keep the verified file descriptor pinned across child creation.
pub fn verify_pinned_oracle_binary(
    binary_path: &Path,
    expected_sha256: Option<&CanonicalHex64>,
) -> Result<File, WebMcpGateError> {
    if !binary_path.is_absolute() {
        return Err(WebMcpGateError::LeanCosignerError(format!(
            "refusing non-absolute oracle binary path '{}': absolute path required (RT2-05)",
            binary_path.display()
        )));
    }
    if binary_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(WebMcpGateError::LeanCosignerError(format!(
            "refusing oracle binary path '{}' containing '..' traversal component (RT2-05)",
            binary_path.display()
        )));
    }
    let Some(expected_hex) = expected_sha256 else {
        return Err(WebMcpGateError::LeanCosignerError(
            "mandatory 64-hex SHA-256 pin required for Lean spec oracle binary (RT2-05)"
                .to_string(),
        ));
    };

    // Walk every ancestor component root-to-leaf to reject symlinked or world-writable directories.
    let mut prefix = PathBuf::new();
    let components: Vec<Component<'_>> = binary_path.components().collect();
    for (idx, comp) in components.iter().enumerate() {
        prefix.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        let is_leaf = idx + 1 == components.len();
        let meta = fs::symlink_metadata(&prefix).map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!(
                "failed to stat oracle binary path component '{}': {e}",
                prefix.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(WebMcpGateError::LeanCosignerError(format!(
                "refusing symlinked path component '{}' in oracle binary path (RT2-05)",
                prefix.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            if is_leaf {
                if mode & 0o022 != 0 {
                    return Err(WebMcpGateError::LeanCosignerError(format!(
                        "refusing group/world-writable oracle binary '{}' (mode {:o}, RT2-05)",
                        prefix.display(),
                        mode & 0o7777
                    )));
                }
            } else if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                return Err(WebMcpGateError::LeanCosignerError(format!(
                    "refusing world-writable ancestor directory '{}' for oracle binary (mode {:o}, RT2-05)",
                    prefix.display(),
                    mode & 0o7777
                )));
            }
        }
        if is_leaf && !meta.file_type().is_file() {
            return Err(WebMcpGateError::LeanCosignerError(format!(
                "oracle binary '{}' must be a regular non-symlink file",
                binary_path.display()
            )));
        }
    }

    let sym_meta = fs::symlink_metadata(binary_path).map_err(|e| {
        WebMcpGateError::LeanCosignerError(format!(
            "failed to stat oracle binary '{}': {e}",
            binary_path.display()
        ))
    })?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(WebMcpGateError::LeanCosignerError(format!(
            "oracle binary '{}' must be a regular non-symlink file",
            binary_path.display()
        )));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0o400000;
        open_opts.custom_flags(O_NOFOLLOW);
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0o100000;
        open_opts.custom_flags(O_NOFOLLOW);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x0100;
        open_opts.custom_flags(O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ (1): prevents concurrent write/delete replacement while held open.
        open_opts.share_mode(1);
    }

    let mut file = open_opts.open(binary_path).map_err(|e| {
        WebMcpGateError::LeanCosignerError(format!(
            "failed to open oracle binary '{}': {e}",
            binary_path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let fd_meta = file.metadata().map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!(
                "failed to fstat opened oracle binary '{}': {e}",
                binary_path.display()
            ))
        })?;
        if !fd_meta.file_type().is_file()
            || fd_meta.dev() != sym_meta.dev()
            || fd_meta.ino() != sym_meta.ino()
        {
            return Err(WebMcpGateError::LeanCosignerError(format!(
                "oracle binary '{}' changed inode/device during open (TOCTOU detected, RT2-05)",
                binary_path.display()
            )));
        }
    }

    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 16_384];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!(
                "failed reading oracle binary '{}' for SHA-256 verification: {e}",
                binary_path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual_digest: [u8; 32] = hasher.finalize().into();
    let expected_digest = expected_hex.to_bytes();
    if !constant_time_eq_32(&actual_digest, &expected_digest) {
        return Err(WebMcpGateError::LeanCosignerError(format!(
            "oracle binary '{}' SHA-256 mismatch (expected {expected_hex}, observed {})",
            binary_path.display(),
            hex::encode(actual_digest)
        )));
    }

    Ok(file)
}

struct SidecarPipe {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    line_rx: Receiver<Result<Vec<u8>, std::io::Error>>,
    healthy: bool,
}

impl SidecarPipe {
    fn terminate(&mut self) {
        self.healthy = false;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for SidecarPipe {
    fn drop(&mut self) {
        let _ = self.stdin.flush();
        self.terminate();
    }
}

/// Mutex-guarded warm `webmcp-spec-oracle --batch-jsonl` stdio co-signer sidecar (`SOTA-01`).
/// Structured telemetry counters recorded by [`LeanCosignerMode::ShadowLog`] (`M-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowCosignerMetrics {
    pub evaluations: u64,
    pub agreements: u64,
    pub divergences: u64,
    pub errors: u64,
    pub skipped_unattached: u64,
}

pub struct LeanSpecSidecar {
    mode: LeanCosignerMode,
    threshold_minor: u64,
    threshold_micro_usd: u64,
    timeout: Duration,
    binary_path: Option<PathBuf>,
    pipe: Option<Mutex<SidecarPipe>>,
    shadow_evaluations: std::sync::atomic::AtomicU64,
    shadow_agreements: std::sync::atomic::AtomicU64,
    shadow_divergences: std::sync::atomic::AtomicU64,
    shadow_errors: std::sync::atomic::AtomicU64,
    shadow_skipped_unattached: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for LeanSpecSidecar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeanSpecSidecar")
            .field("mode", &self.mode)
            .field("threshold_minor", &self.threshold_minor)
            .field("threshold_micro_usd", &self.threshold_micro_usd)
            .field("timeout_ms", &self.timeout.as_millis())
            .field("binary_path", &self.binary_path)
            .field("active_pipe", &self.pipe.is_some())
            .finish()
    }
}

impl LeanSpecSidecar {
    /// Creates an in-process-only (`Off` or unattached) co-signer handle without spawning a subprocess.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            mode: LeanCosignerMode::Off,
            threshold_minor: DEFAULT_COSIGN_THRESHOLD_MINOR,
            threshold_micro_usd: DEFAULT_COSIGN_THRESHOLD_MICRO_USD,
            timeout: Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS),
            binary_path: None,
            pipe: None,
            shadow_evaluations: std::sync::atomic::AtomicU64::new(0),
            shadow_agreements: std::sync::atomic::AtomicU64::new(0),
            shadow_divergences: std::sync::atomic::AtomicU64::new(0),
            shadow_errors: std::sync::atomic::AtomicU64::new(0),
            shadow_skipped_unattached: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Constructs a configured co-signer without an attached subprocess (useful for testing
    /// fail-closed behavior in [`LeanCosignerMode::EnforceHighValue`] and [`LeanCosignerMode::EnforceAll`]).
    #[must_use]
    pub const fn unattached(mode: LeanCosignerMode, threshold_minor: u64) -> Self {
        Self {
            mode,
            threshold_minor,
            threshold_micro_usd: DEFAULT_COSIGN_THRESHOLD_MICRO_USD,
            timeout: Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS),
            binary_path: None,
            pipe: None,
            shadow_evaluations: std::sync::atomic::AtomicU64::new(0),
            shadow_agreements: std::sync::atomic::AtomicU64::new(0),
            shadow_divergences: std::sync::atomic::AtomicU64::new(0),
            shadow_errors: std::sync::atomic::AtomicU64::new(0),
            shadow_skipped_unattached: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Configures the currency-normalized micro-USD co-signing threshold (`RT2-35`).
    #[must_use]
    pub const fn with_threshold_micro_usd(mut self, threshold_micro_usd: u64) -> Self {
        self.threshold_micro_usd = threshold_micro_usd;
        self
    }

    /// Configures the wall-clock timeout per sidecar JSONL evaluation (`RT2-35`).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns `true` if no subprocess is attached or the attached subprocess is still live and
    /// desync-free (`RT2-35`).
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        let Some(pipe_mutex) = &self.pipe else {
            return true;
        };
        let Ok(mut guard) = pipe_mutex.lock() else {
            return false;
        };
        if !guard.healthy {
            return false;
        }
        match guard.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) | Err(_) => {
                guard.healthy = false;
                false
            }
        }
    }

    /// Snapshot of structured [`ShadowCosignerMetrics`] recorded in [`LeanCosignerMode::ShadowLog`] (`M-6`).
    #[must_use]
    pub fn shadow_metrics(&self) -> ShadowCosignerMetrics {
        use std::sync::atomic::Ordering::Relaxed;
        ShadowCosignerMetrics {
            evaluations: self.shadow_evaluations.load(Relaxed),
            agreements: self.shadow_agreements.load(Relaxed),
            divergences: self.shadow_divergences.load(Relaxed),
            errors: self.shadow_errors.load(Relaxed),
            skipped_unattached: self.shadow_skipped_unattached.load(Relaxed),
        }
    }

    /// Verifies `binary_path` (strictly absolute path + mandatory SHA-256 pin + `O_NOFOLLOW`) and
    /// spawns `webmcp-spec-oracle --batch-jsonl` over timeout-supervised stdio pipes with a
    /// scrubbed environment (`RT2-05`, `RT2-35`).
    pub fn spawn_verified(
        binary_path: impl AsRef<Path>,
        expected_sha256: Option<&CanonicalHex64>,
        mode: LeanCosignerMode,
        threshold_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        let path_ref = binary_path.as_ref();
        let locked_fd = verify_pinned_oracle_binary(path_ref, expected_sha256)?;

        #[cfg(target_os = "linux")]
        let spawn_target: PathBuf = {
            use std::os::unix::io::AsRawFd;
            let proc_fd = PathBuf::from(format!("/proc/self/fd/{}", locked_fd.as_raw_fd()));
            if proc_fd.exists() {
                proc_fd
            } else {
                path_ref.to_path_buf()
            }
        };
        #[cfg(not(target_os = "linux"))]
        let spawn_target: PathBuf = path_ref.to_path_buf();

        let mut cmd = Command::new(&spawn_target);
        cmd.arg("--batch-jsonl")
            .env_clear()
            .env("NoDefaultCurrentDirectoryInExePath", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", sys_root);
        }

        let mut child = cmd.spawn().map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!(
                "failed to spawn Lean spec oracle '{}': {e}",
                path_ref.display()
            ))
        })?;
        // Hold `locked_fd` open until after `spawn()` completes to prevent pre-spawn replacement.
        drop(locked_fd);

        let stdin = child.stdin.take().ok_or_else(|| {
            WebMcpGateError::LeanCosignerError("failed to capture oracle stdin pipe".to_string())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            WebMcpGateError::LeanCosignerError("failed to capture oracle stdout pipe".to_string())
        })?;

        let (line_tx, line_rx) = mpsc::sync_channel::<Result<Vec<u8>, std::io::Error>>(1);
        let _reader_thread = thread::Builder::new()
            .name("webmcp-lean-cosigner-reader".to_string())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let mut buf = Vec::new();
                    let read_res = (&mut reader)
                        .take((MAX_ORACLE_JSONL_BYTES + 1) as u64)
                        .read_until(b'\n', &mut buf);
                    match read_res {
                        Ok(0) => {
                            let _ = line_tx.send(Ok(Vec::new()));
                            break;
                        }
                        Ok(_) => {
                            let oversized = buf.len() > MAX_ORACLE_JSONL_BYTES;
                            if line_tx.send(Ok(buf)).is_err() || oversized {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = line_tx.send(Err(err));
                            break;
                        }
                    }
                }
            })
            .map_err(|e| {
                let _ = child.kill();
                let _ = child.wait();
                WebMcpGateError::LeanCosignerError(format!(
                    "failed spawning Lean cosigner stdout supervisor thread: {e}"
                ))
            })?;

        Ok(Self {
            mode,
            threshold_minor,
            threshold_micro_usd: DEFAULT_COSIGN_THRESHOLD_MICRO_USD,
            timeout: Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS),
            binary_path: Some(path_ref.to_path_buf()),
            pipe: Some(Mutex::new(SidecarPipe {
                child,
                stdin: BufWriter::new(stdin),
                line_rx,
                healthy: true,
            })),
            shadow_evaluations: std::sync::atomic::AtomicU64::new(0),
            shadow_agreements: std::sync::atomic::AtomicU64::new(0),
            shadow_divergences: std::sync::atomic::AtomicU64::new(0),
            shadow_errors: std::sync::atomic::AtomicU64::new(0),
            shadow_skipped_unattached: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Constructs a [`LeanSpecSidecar`] according to `WEBMCP_GATE_LEAN_COSIGNER_MODE` (`off`,
    /// `shadow_log`, `enforce_high_value`, or `enforce_all`), `WEBMCP_GATE_COSIGN_THRESHOLD_MINOR`,
    /// `WEBMCP_GATE_COSIGN_THRESHOLD_MICRO_USD`, `WEBMCP_GATE_LEAN_COSIGNER_TIMEOUT_MS`,
    /// `WEBMCP_GATE_LEAN_ORACLE_BIN`, and mandatory `WEBMCP_GATE_LEAN_ORACLE_SHA256` (`RT2-05`, `RT2-35`).
    pub fn from_env() -> Result<Self, WebMcpGateError> {
        let mode = LeanCosignerMode::from_env()?;
        if mode == LeanCosignerMode::Off {
            return Ok(Self::disabled());
        }
        let threshold_minor = cosign_threshold_minor_from_env()?;
        let threshold_micro_usd = cosign_threshold_micro_usd_from_env()?;
        let timeout = sidecar_timeout_from_env()?;
        let expected_sha256 = oracle_sha256_pin_from_env()?;
        let (resolved_bin, explicit_bin) = oracle_binary_path_from_env()?;

        match (mode, resolved_bin) {
            (LeanCosignerMode::EnforceHighValue | LeanCosignerMode::EnforceAll, Some(bin_path)) => {
                let sidecar = Self::spawn_verified(
                    bin_path,
                    expected_sha256.as_ref(),
                    mode,
                    threshold_minor,
                )?;
                Ok(sidecar
                    .with_threshold_micro_usd(threshold_micro_usd)
                    .with_timeout(timeout))
            }
            (LeanCosignerMode::EnforceHighValue | LeanCosignerMode::EnforceAll, None) => {
                Err(WebMcpGateError::LeanCosignerError(
                    "enforced Lean cosigner mode requires an absolute webmcp-spec-oracle binary (set WEBMCP_GATE_LEAN_ORACLE_BIN and WEBMCP_GATE_LEAN_ORACLE_SHA256)"
                        .to_string(),
                ))
            }
            (LeanCosignerMode::ShadowLog, Some(bin_path)) => {
                match Self::spawn_verified(
                    bin_path,
                    expected_sha256.as_ref(),
                    mode,
                    threshold_minor,
                ) {
                    Ok(sidecar) => Ok(sidecar
                        .with_threshold_micro_usd(threshold_micro_usd)
                        .with_timeout(timeout)),
                    Err(e) if explicit_bin || expected_sha256.is_some() => Err(e),
                    Err(_) => Ok(Self::unattached(mode, threshold_minor)
                        .with_threshold_micro_usd(threshold_micro_usd)
                        .with_timeout(timeout)),
                }
            }
            (LeanCosignerMode::ShadowLog, None) => {
                if expected_sha256.is_some() {
                    return Err(WebMcpGateError::LeanCosignerError(
                        "WEBMCP_GATE_LEAN_ORACLE_SHA256 is set without an available webmcp-spec-oracle binary"
                            .to_string(),
                    ));
                }
                Ok(Self::unattached(mode, threshold_minor)
                    .with_threshold_micro_usd(threshold_micro_usd)
                    .with_timeout(timeout))
            }
            (LeanCosignerMode::Off, _) => Ok(Self::disabled()),
        }
    }

    /// Validates environment configuration and warms (or respawns if crashed/timed-out) the
    /// process-wide `--batch-jsonl` co-signer pipe when enabled (`SOTA-01`, `RT2-35`).
    pub fn ensure_warm_from_env() -> Result<LeanCosignerMode, WebMcpGateError> {
        let mode = LeanCosignerMode::from_env()?;
        if mode == LeanCosignerMode::Off {
            return Ok(LeanCosignerMode::Off);
        }
        let threshold_minor = cosign_threshold_minor_from_env()?;
        let threshold_micro_usd = cosign_threshold_micro_usd_from_env()?;
        let timeout = sidecar_timeout_from_env()?;
        let sha256_pin = oracle_sha256_pin_from_env()?;
        let (binary_path, _) = oracle_binary_path_from_env()?;
        let key = EnvCosignerCacheKey {
            mode,
            threshold_minor,
            threshold_micro_usd,
            timeout,
            binary_path,
            sha256_pin,
        };
        let mut guard = WARM_ENV_COSIGNER.lock().map_err(|_| {
            WebMcpGateError::LeanCosignerError("WARM_ENV_COSIGNER mutex poisoned".to_string())
        })?;
        let needs_respawn = match guard.as_ref() {
            Some((cached_key, sidecar)) => cached_key != &key || !sidecar.is_healthy(),
            None => true,
        };
        if needs_respawn {
            let sidecar = Self::from_env()?;
            *guard = Some((key, sidecar));
        }
        Ok(mode)
    }

    /// Co-evaluates `req` against the pure Rust verified kernel and, when
    /// `WEBMCP_GATE_LEAN_COSIGNER_MODE` is active in the environment, the warm verified
    /// `webmcp-spec-oracle --batch-jsonl` sidecar (`SOTA-01`).
    pub fn co_evaluate_from_env(
        req: &KernelOracleRequest,
        deal_amount_minor: u64,
    ) -> Result<KernelOracleResponse, WebMcpGateError> {
        let mode = LeanCosignerMode::from_env()?;
        if mode == LeanCosignerMode::Off {
            return Ok(evaluate_rust_kernel_oracle_request(req));
        }
        let _ = Self::ensure_warm_from_env()?;
        let guard = WARM_ENV_COSIGNER.lock().map_err(|_| {
            WebMcpGateError::LeanCosignerError("WARM_ENV_COSIGNER mutex poisoned".to_string())
        })?;
        let Some((_, ref sidecar)) = *guard else {
            return Err(WebMcpGateError::LeanCosignerError(
                "warm LeanSpecSidecar failed to initialize".to_string(),
            ));
        };
        sidecar.co_evaluate(req, deal_amount_minor)
    }

    /// Currency-normalized micro-USD variant of [`Self::co_evaluate_from_env`] (`RT2-35`).
    pub fn co_evaluate_from_env_micro_usd(
        req: &KernelOracleRequest,
        deal_amount_micro_usd: u64,
    ) -> Result<KernelOracleResponse, WebMcpGateError> {
        let mode = LeanCosignerMode::from_env()?;
        if mode == LeanCosignerMode::Off {
            return Ok(evaluate_rust_kernel_oracle_request(req));
        }
        let _ = Self::ensure_warm_from_env()?;
        let guard = WARM_ENV_COSIGNER.lock().map_err(|_| {
            WebMcpGateError::LeanCosignerError("WARM_ENV_COSIGNER mutex poisoned".to_string())
        })?;
        let Some((_, ref sidecar)) = *guard else {
            return Err(WebMcpGateError::LeanCosignerError(
                "warm LeanSpecSidecar failed to initialize".to_string(),
            ));
        };
        sidecar.co_evaluate_micro_usd(req, deal_amount_micro_usd)
    }

    #[must_use]
    pub const fn mode(&self) -> LeanCosignerMode {
        self.mode
    }

    #[must_use]
    pub const fn threshold_minor(&self) -> u64 {
        self.threshold_minor
    }

    #[must_use]
    pub const fn threshold_micro_usd(&self) -> u64 {
        self.threshold_micro_usd
    }

    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Sends one JSONL [`KernelOracleRequest`] directly to the warm Lean 4 subprocess under strict
    /// wall-clock timeout supervision and parses its [`KernelOracleResponse`]. On timeout, EOF,
    /// crash, or `>64 KiB` line overflow, terminates the sidecar process to prevent pipe desync (`RT2-35`).
    pub fn evaluate_sidecar_jsonl(
        &self,
        req: &KernelOracleRequest,
    ) -> Result<KernelOracleResponse, WebMcpGateError> {
        let Some(pipe_mutex) = &self.pipe else {
            return Err(WebMcpGateError::LeanCosignerError(
                "LeanSpecSidecar subprocess is not attached".to_string(),
            ));
        };
        let mut guard = pipe_mutex.lock().map_err(|_| {
            WebMcpGateError::LeanCosignerError("LeanSpecSidecar pipe mutex poisoned".to_string())
        })?;

        if !guard.healthy {
            return Err(WebMcpGateError::LeanCosignerError(
                "LeanSpecSidecar pipe is unhealthy (terminated after prior error/timeout)"
                    .to_string(),
            ));
        }
        if let Ok(Some(status)) = guard.child.try_wait() {
            guard.healthy = false;
            return Err(WebMcpGateError::LeanCosignerError(format!(
                "Lean spec oracle exited unexpectedly before evaluation ({status})"
            )));
        }

        let encoded = serde_json::to_string(req).map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!("failed encoding oracle request: {e}"))
        })?;
        if let Err(e) = guard
            .stdin
            .write_all(encoded.as_bytes())
            .and_then(|()| guard.stdin.write_all(b"\n"))
            .and_then(|()| guard.stdin.flush())
        {
            guard.terminate();
            return Err(WebMcpGateError::LeanCosignerError(format!(
                "oracle stdin write/flush failed (sidecar terminated): {e}"
            )));
        }

        let line = match guard.line_rx.recv_timeout(self.timeout) {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                guard.terminate();
                return Err(WebMcpGateError::LeanCosignerError(format!(
                    "oracle stdout read failed (sidecar terminated): {e}"
                )));
            }
            Err(RecvTimeoutError::Timeout) => {
                guard.terminate();
                return Err(WebMcpGateError::LeanCosignerError(format!(
                    "Lean spec oracle timed out after {} ms (sidecar terminated, RT2-35)",
                    self.timeout.as_millis()
                )));
            }
            Err(RecvTimeoutError::Disconnected) => {
                guard.terminate();
                return Err(WebMcpGateError::LeanCosignerError(
                    "Lean spec oracle stdout supervisor disconnected (EOF)".to_string(),
                ));
            }
        };

        if line.is_empty() {
            guard.terminate();
            return Err(WebMcpGateError::LeanCosignerError(
                "Lean spec oracle closed stdout unexpectedly (EOF)".to_string(),
            ));
        }
        if line.len() > MAX_ORACLE_JSONL_BYTES {
            guard.terminate();
            return Err(WebMcpGateError::LeanCosignerError(format!(
                "Lean spec oracle response exceeded {MAX_ORACLE_JSONL_BYTES} byte cap (sidecar terminated to prevent desync, RT2-35)"
            )));
        }

        serde_json::from_slice::<KernelOracleResponse>(&line).map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!(
                "invalid JSONL response from Lean spec oracle: {e}"
            ))
        })
    }

    fn co_evaluate_with_trigger(
        &self,
        req: &KernelOracleRequest,
        amount_value: u64,
        threshold: u64,
        unit_label: &'static str,
    ) -> Result<KernelOracleResponse, WebMcpGateError> {
        let rust_out = evaluate_rust_kernel_oracle_request(req);
        match self.mode {
            LeanCosignerMode::Off => Ok(rust_out),
            LeanCosignerMode::ShadowLog => {
                use std::sync::atomic::Ordering::Relaxed;
                if amount_value >= threshold {
                    if self.pipe.is_some() {
                        self.shadow_evaluations.fetch_add(1, Relaxed);
                        match self.evaluate_sidecar_jsonl(req) {
                            Ok(lean_out) if lean_out != rust_out => {
                                self.shadow_divergences.fetch_add(1, Relaxed);
                                eprintln!(
                                    "{}",
                                    serde_json::json!({
                                        "event": "lean_cosigner_shadow_divergence",
                                        "amount": amount_value,
                                        "unit": unit_label,
                                        "rustVerdict": rust_out,
                                        "leanVerdict": lean_out,
                                    })
                                );
                            }
                            Ok(_) => {
                                self.shadow_agreements.fetch_add(1, Relaxed);
                            }
                            Err(err) => {
                                self.shadow_errors.fetch_add(1, Relaxed);
                                eprintln!(
                                    "{}",
                                    serde_json::json!({
                                        "event": "lean_cosigner_shadow_error",
                                        "amount": amount_value,
                                        "unit": unit_label,
                                        "error": err.to_string(),
                                    })
                                );
                            }
                        }
                    } else {
                        self.shadow_skipped_unattached.fetch_add(1, Relaxed);
                        eprintln!(
                            "{}",
                            serde_json::json!({
                                "event": "lean_cosigner_shadow_unattached",
                                "amount": amount_value,
                                "threshold": threshold,
                                "unit": unit_label,
                            })
                        );
                    }
                }
                Ok(rust_out)
            }
            LeanCosignerMode::EnforceHighValue => {
                if amount_value < threshold {
                    return Ok(rust_out);
                }
                let lean_out = self.evaluate_sidecar_jsonl(req)?;
                if lean_out != rust_out {
                    return Err(WebMcpGateError::LeanCosignerError(format!(
                        "Rust kernel verdict ({rust_out:?}) diverged from Lean 4 spec oracle ({lean_out:?})"
                    )));
                }
                Ok(rust_out)
            }
            LeanCosignerMode::EnforceAll => {
                let lean_out = self.evaluate_sidecar_jsonl(req)?;
                if lean_out != rust_out {
                    return Err(WebMcpGateError::LeanCosignerError(format!(
                        "Rust kernel verdict ({rust_out:?}) diverged from Lean 4 spec oracle ({lean_out:?})"
                    )));
                }
                Ok(rust_out)
            }
        }
    }

    /// Co-evaluates `req` across the pure Rust verified kernel and (depending on `mode` and
    /// `deal_amount_minor >= threshold_minor`) the live Lean 4 spec-oracle sidecar.
    pub fn co_evaluate(
        &self,
        req: &KernelOracleRequest,
        deal_amount_minor: u64,
    ) -> Result<KernelOracleResponse, WebMcpGateError> {
        self.co_evaluate_with_trigger(req, deal_amount_minor, self.threshold_minor, "minor")
    }

    /// Co-evaluates `req` across the pure Rust verified kernel and the live Lean 4 spec-oracle
    /// sidecar using a currency-normalized micro-USD threshold (`RT2-35`).
    pub fn co_evaluate_micro_usd(
        &self,
        req: &KernelOracleRequest,
        deal_amount_micro_usd: u64,
    ) -> Result<KernelOracleResponse, WebMcpGateError> {
        self.co_evaluate_with_trigger(
            req,
            deal_amount_micro_usd,
            self.threshold_micro_usd,
            "micro_usd",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_schema_roundtrips_and_evaluates_all_kernel_domains() -> Result<(), WebMcpGateError> {
        let health = KernelOracleRequest::Health;
        let json_line = serde_json::to_string(&health)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert!(json_line.contains(r#""domain":"health""#));
        let resp = evaluate_rust_kernel_oracle_request(&health);
        assert!(matches!(resp, KernelOracleResponse::Admit { .. }));

        let probe = KernelOracleRequest::TypesProbe(TypesProbeKernelInput::CallerId {
            raw: "System-1.Agent:Alpha".to_string(),
        });
        let probe_resp = evaluate_rust_kernel_oracle_request(&probe);
        assert_eq!(
            probe_resp,
            KernelOracleResponse::Admit {
                decision_digest_hex: ZERO_DECISION_DIGEST_HEX.to_string(),
                normalized_code: "system_1_agent_alpha".to_string(),
            }
        );

        let cur_mismatch = KernelOracleRequest::TypesProbe(TypesProbeKernelInput::Currency {
            code: "USDC".to_string(),
            decimals: Some(2),
        });
        assert_eq!(
            evaluate_rust_kernel_oracle_request(&cur_mismatch),
            KernelOracleResponse::Reject {
                error_class: KernelErrorClass::CurrencyMismatch
            }
        );

        let bad_probe = KernelOracleRequest::TypesProbe(TypesProbeKernelInput::CheckedAddU64 {
            a: u64::MAX,
            b: 1,
        });
        assert_eq!(
            evaluate_rust_kernel_oracle_request(&bad_probe),
            KernelOracleResponse::Reject {
                error_class: KernelErrorClass::ArithmeticOverflow
            }
        );
        Ok(())
    }

    #[test]
    fn verify_pinned_oracle_binary_enforces_explicit_path_and_sha256() -> Result<(), WebMcpGateError>
    {
        // Bare binary name rejected (blocks PATH hijacking).
        assert!(verify_pinned_oracle_binary(Path::new("webmcp-spec-oracle.exe"), None).is_err());

        // Verify against Cargo.toml as an existing regular file fixture (read-only).
        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let bytes =
            fs::read(&cargo_toml).map_err(|e| WebMcpGateError::LeanCosignerError(e.to_string()))?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let good_pin = CanonicalHex64::from_bytes(&digest);
        assert!(verify_pinned_oracle_binary(&cargo_toml, Some(&good_pin)).is_ok());

        let mut wrong = digest;
        wrong[0] ^= 0xFF;
        let bad_pin = CanonicalHex64::from_bytes(&wrong);
        assert!(verify_pinned_oracle_binary(&cargo_toml, Some(&bad_pin)).is_err());
        Ok(())
    }

    #[test]
    fn enforce_high_value_mode_fails_closed_above_threshold_when_sidecar_missing()
    -> Result<(), WebMcpGateError> {
        assert_eq!(LeanCosignerMode::parse("off")?, LeanCosignerMode::Off);
        assert_eq!(
            LeanCosignerMode::parse("shadow_log")?,
            LeanCosignerMode::ShadowLog
        );
        assert_eq!(
            LeanCosignerMode::parse("enforce_high_value")?,
            LeanCosignerMode::EnforceHighValue
        );
        assert!(LeanCosignerMode::parse("permissive").is_err());

        let sidecar = LeanSpecSidecar::unattached(LeanCosignerMode::EnforceHighValue, 1_000_000);
        // Below $10k threshold: pure Rust kernel verdict returned directly.
        assert!(
            sidecar
                .co_evaluate(&KernelOracleRequest::Health, 999_999)
                .is_ok()
        );
        // At/above $10k threshold without verified sidecar process: MUST fail closed!
        assert!(matches!(
            sidecar.co_evaluate(&KernelOracleRequest::Health, 1_000_000),
            Err(WebMcpGateError::LeanCosignerError(_))
        ));
        Ok(())
    }

    #[test]
    fn verify_pinned_oracle_binary_blocks_relative_paths_and_missing_sha256_rt2_05()
    -> Result<(), WebMcpGateError> {
        let cargo_toml = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let bytes =
            fs::read(&cargo_toml).map_err(|e| WebMcpGateError::LeanCosignerError(e.to_string()))?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let good_pin = CanonicalHex64::from_bytes(&digest);

        // Multi-component CWD-relative path MUST be rejected even with a valid SHA-256 pin!
        assert!(
            verify_pinned_oracle_binary(
                Path::new("proofs/.lake/build/bin/webmcp-spec-oracle"),
                Some(&good_pin)
            )
            .is_err()
        );

        // Absolute path with `..` traversal component MUST be rejected!
        let traversal = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("..")
            .join("Cargo.toml");
        assert!(verify_pinned_oracle_binary(&traversal, Some(&good_pin)).is_err());

        // Missing SHA-256 pin MUST be rejected even for a valid absolute regular file!
        assert!(verify_pinned_oracle_binary(&cargo_toml, None).is_err());
        Ok(())
    }

    #[test]
    fn cosigner_micro_usd_enforce_all_and_r2_domains_rt2_35_36_37() -> Result<(), WebMcpGateError> {
        assert_eq!(
            LeanCosignerMode::parse("enforce_all")?,
            LeanCosignerMode::EnforceAll
        );

        // Currency-normalized micro-USD conversion:
        // $10,000.00 USD (2 decimals, $1 = 1_000_000 micro-USD) == 10_000_000_000 micro-USD
        assert_eq!(
            minor_to_micro_usd_with_rate(1_000_000, 2, 1_000_000)?,
            10_000_000_000
        );
        // $1.00 USDC (6 decimals, $1 = 1_000_000 micro-USD) == 1_000_000 micro-USD (NOT $10k!)
        assert_eq!(
            minor_to_micro_usd_with_rate(1_000_000, 6, 1_000_000)?,
            1_000_000
        );
        // 1,000,000 JPY (0 decimals, 1 JPY = 6_700 micro-USD) == 6_700_000_000 micro-USD
        assert_eq!(
            minor_to_micro_usd_with_rate(1_000_000, 0, 6_700)?,
            6_700_000_000
        );

        let high_val = LeanSpecSidecar::unattached(LeanCosignerMode::EnforceHighValue, 1_000_000)
            .with_threshold_micro_usd(10_000_000_000);
        // $1 USDC (1_000_000 micro-USD) is below $10k micro-USD threshold
        assert!(
            high_val
                .co_evaluate_micro_usd(&KernelOracleRequest::Health, 1_000_000)
                .is_ok()
        );
        // $10,000 USD (10_000_000_000 micro-USD) fails closed when unattached
        assert!(
            high_val
                .co_evaluate_micro_usd(&KernelOracleRequest::Health, 10_000_000_000)
                .is_err()
        );

        // EnforceAll fails closed even for 0 micro-USD when unattached!
        let enforce_all = LeanSpecSidecar::unattached(LeanCosignerMode::EnforceAll, 1_000_000);
        assert!(
            enforce_all
                .co_evaluate_micro_usd(&KernelOracleRequest::Health, 0)
                .is_err()
        );

        // New R2 kernel domains evaluate cleanly in Rust oracle
        let route_req = KernelOracleRequest::RoutePath(RoutePathKernelInput {
            raw_path: "/%61dmin/keys".to_string(),
            locked_down_prefixes: vec!["/admin".to_string()],
        });
        assert!(matches!(
            evaluate_rust_kernel_oracle_request(&route_req),
            KernelOracleResponse::Admit { normalized_code, .. } if normalized_code == "path=/admin/keys;locked=true"
        ));

        let deal_req = KernelOracleRequest::BilateralDeal(BilateralDealKernelInput {
            accepted_proposal_hash_hex: "aa".repeat(32),
            offer_and_accept_signatures_verified: true,
            roles_are_distinct: true,
            offer_is_offer: true,
            accept_is_accept: true,
            offer_round: 1,
            accept_round: 2,
            parameters_equal: true,
            unit_price_minor: 1_000,
            quantity: 2,
            discount_minor: 0,
            tax_minor: 0,
            offer_expires_unix: 2_000,
            accept_expires_unix: 2_000,
            now_unix: 2_000, // Exact boundary MUST reject (RT2-37)!
            already_spent: false,
        });
        assert_eq!(
            evaluate_rust_kernel_oracle_request(&deal_req),
            KernelOracleResponse::Reject {
                error_class: KernelErrorClass::OutsideAdmissibleEnvelope
            }
        );

        Ok(())
    }
}
