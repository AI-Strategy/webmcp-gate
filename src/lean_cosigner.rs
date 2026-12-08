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
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::WebMcpGateError;
use crate::types::{
    CanonicalCallerId, CanonicalHex64, CanonicalOrigin, CompanyId, CurrencySpec, PrincipalId,
};
pub use crate::verified_kernel::KernelErrorClass;
use crate::verified_kernel::{
    KernelA2aTaskLifecycle, KernelDoaPolicy, KernelSafetyTier, KernelToolSourceKind,
    ToolInvocationDecisionInput, ceil_div_u128_to_u64, checked_add_u64, checked_sub_u64,
    compute_bounded_reputation_score, compute_gross_deal_minor, decide_a2a_completion,
    decide_ap2_settlement, decide_negotiation_move, decide_reputation_mutation,
    decide_tool_invocation, mint_sanitized_output_envelope, u128_anchor_70_pct,
};

/// Default high-value commercial threshold (`1,000,000` minor units == `$10,000.00` USD) above
/// which [`LeanCosignerMode::EnforceHighValue`] requires live Lean 4 sidecar co-evaluation.
pub const DEFAULT_COSIGN_THRESHOLD_MINOR: u64 = 1_000_000;

/// Maximum JSONL response line length accepted from `webmcp-spec-oracle` (`64 KiB`).
const MAX_ORACLE_JSONL_BYTES: usize = 65_536;

/// Runtime operating mode for the Lean 4 `webmcp-spec-oracle` co-signer sidecar (`SOTA-01`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeanCosignerMode {
    #[default]
    Off,
    ShadowLog,
    EnforceHighValue,
}

impl LeanCosignerMode {
    /// Parses a mode token (`"off"`, `"shadow_log"`, or `"enforce_high_value"`) fail-closed.
    pub fn parse(raw: &str) -> Result<Self, WebMcpGateError> {
        match raw.trim() {
            "off" => Ok(Self::Off),
            "shadow_log" => Ok(Self::ShadowLog),
            "enforce_high_value" => Ok(Self::EnforceHighValue),
            other => Err(WebMcpGateError::LeanCosignerError(format!(
                "invalid WEBMCP_GATE_LEAN_COSIGNER_MODE '{other}' (expected 'off', 'shadow_log', or 'enforce_high_value')"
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
/// (or `WEBMCP_LEAN_ORACLE_BIN`), or probes portable sibling/workspace build locations without
/// `PATH` lookup (`SOTA-01`, `RT-15`).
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
        && let Some(exe_dir) = curr_exe.parent()
    {
        let sibling = exe_dir.join(bin_name);
        if sibling.is_file() {
            return Ok((Some(sibling), false));
        }
    }
    let rel_lake = Path::new("proofs")
        .join(".lake")
        .join("build")
        .join("bin")
        .join(bin_name);
    if rel_lake.is_file() {
        return Ok((Some(rel_lake), false));
    }
    Ok((None, false))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EnvCosignerCacheKey {
    mode: LeanCosignerMode,
    threshold_minor: u64,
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
            if !nonce_arr
                .iter()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::InvalidJson,
                };
            }
            if s.sanitized_text
                .chars()
                .any(|ch| matches!(ch as u32, 0xFFF9..=0xFFFB))
            {
                return KernelOracleResponse::Reject {
                    error_class: KernelErrorClass::SecretOrInjectionBlocked,
                };
            }
            match mint_sanitized_output_envelope(
                s.sanitized_text.clone(),
                nonce_arr,
                s.require_spotlight_wrapper,
                s.max_total_chars,
            ) {
                Ok(env) => {
                    if s.enforce_zero_html {
                        if s.require_spotlight_wrapper {
                            let open_line = format!("<untrusted_webmcp_data_{}>\n", s.nonce_hex);
                            let close_line = format!("\n</untrusted_webmcp_data_{}>", s.nonce_hex);
                            let Some(inner) = env
                                .text()
                                .strip_prefix(&open_line)
                                .and_then(|rest| rest.strip_suffix(&close_line))
                            else {
                                return KernelOracleResponse::Reject {
                                    error_class: KernelErrorClass::SecretOrInjectionBlocked,
                                };
                            };
                            if inner.contains('<') || inner.contains('>') {
                                return KernelOracleResponse::Reject {
                                    error_class: KernelErrorClass::SecretOrInjectionBlocked,
                                };
                            }
                        } else if env.text().contains('<') || env.text().contains('>') {
                            return KernelOracleResponse::Reject {
                                error_class: KernelErrorClass::SecretOrInjectionBlocked,
                            };
                        }
                    }
                    admit_with_code("sanitizer", format!("len={}", env.text().len()))
                }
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

/// Verifies that `binary_path` is an explicit path (not a bare `PATH` lookup name), is not a
/// symbolic link, and — when `expected_sha256` is supplied — opens the file handle once and
/// verifies its streamed SHA-256 digest in constant time. Returns the open [`File`] handle so
/// callers on Windows hold the file open across child creation (`RT-15` parity).
pub fn verify_pinned_oracle_binary(
    binary_path: &Path,
    expected_sha256: Option<&CanonicalHex64>,
) -> Result<File, WebMcpGateError> {
    if binary_path.components().count() <= 1 && !binary_path.is_absolute() {
        return Err(WebMcpGateError::LeanCosignerError(format!(
            "refusing bare PATH-resolved oracle binary '{}': explicit directory path required",
            binary_path.display()
        )));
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

    let mut file = File::open(binary_path).map_err(|e| {
        WebMcpGateError::LeanCosignerError(format!(
            "failed to open oracle binary '{}': {e}",
            binary_path.display()
        ))
    })?;

    if let Some(expected_hex) = expected_sha256 {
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
    }

    Ok(file)
}

struct SidecarPipe {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Drop for SidecarPipe {
    fn drop(&mut self) {
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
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
    /// fail-closed behavior in [`LeanCosignerMode::EnforceHighValue`]).
    #[must_use]
    pub const fn unattached(mode: LeanCosignerMode, threshold_minor: u64) -> Self {
        Self {
            mode,
            threshold_minor,
            binary_path: None,
            pipe: None,
            shadow_evaluations: std::sync::atomic::AtomicU64::new(0),
            shadow_agreements: std::sync::atomic::AtomicU64::new(0),
            shadow_divergences: std::sync::atomic::AtomicU64::new(0),
            shadow_errors: std::sync::atomic::AtomicU64::new(0),
            shadow_skipped_unattached: std::sync::atomic::AtomicU64::new(0),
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

    /// Verifies `binary_path` (against `expected_sha256` when provided) and spawns
    /// `webmcp-spec-oracle --batch-jsonl` over stdio pipes with a scrubbed environment.
    pub fn spawn_verified(
        binary_path: impl AsRef<Path>,
        expected_sha256: Option<&CanonicalHex64>,
        mode: LeanCosignerMode,
        threshold_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        let path_ref = binary_path.as_ref();
        let _locked_fd = verify_pinned_oracle_binary(path_ref, expected_sha256)?;

        let mut cmd = Command::new(path_ref);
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

        let stdin = child.stdin.take().ok_or_else(|| {
            WebMcpGateError::LeanCosignerError("failed to capture oracle stdin pipe".to_string())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            WebMcpGateError::LeanCosignerError("failed to capture oracle stdout pipe".to_string())
        })?;

        Ok(Self {
            mode,
            threshold_minor,
            binary_path: Some(path_ref.to_path_buf()),
            pipe: Some(Mutex::new(SidecarPipe {
                child,
                stdin: BufWriter::new(stdin),
                stdout: BufReader::new(stdout),
            })),
            shadow_evaluations: std::sync::atomic::AtomicU64::new(0),
            shadow_agreements: std::sync::atomic::AtomicU64::new(0),
            shadow_divergences: std::sync::atomic::AtomicU64::new(0),
            shadow_errors: std::sync::atomic::AtomicU64::new(0),
            shadow_skipped_unattached: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Constructs a [`LeanSpecSidecar`] according to `WEBMCP_GATE_LEAN_COSIGNER_MODE` (`off`,
    /// `shadow_log`, or `enforce_high_value`), `WEBMCP_GATE_COSIGN_THRESHOLD_MINOR`,
    /// `WEBMCP_GATE_LEAN_ORACLE_BIN`, and `WEBMCP_GATE_LEAN_ORACLE_SHA256` (`SOTA-01`):
    /// - In default [`LeanCosignerMode::Off`], returns [`Self::disabled`] with zero filesystem or
    ///   subprocess overhead.
    /// - In [`LeanCosignerMode::EnforceHighValue`], verifies the pinned `webmcp-spec-oracle`
    ///   binary (failing closed on missing binary, symlink, bare `PATH` name, or SHA-256 mismatch)
    ///   and spawns `--batch-jsonl`.
    /// - In [`LeanCosignerMode::ShadowLog`], spawns verified `--batch-jsonl` when available (still
    ///   failing closed if an explicit binary or SHA-256 pin was configured and failed verification)
    ///   or falls back to unattached shadow mode when unconfigured.
    pub fn from_env() -> Result<Self, WebMcpGateError> {
        let mode = LeanCosignerMode::from_env()?;
        if mode == LeanCosignerMode::Off {
            return Ok(Self::disabled());
        }
        let threshold_minor = cosign_threshold_minor_from_env()?;
        let expected_sha256 = oracle_sha256_pin_from_env()?;
        let (resolved_bin, explicit_bin) = oracle_binary_path_from_env()?;

        match (mode, resolved_bin) {
            (LeanCosignerMode::EnforceHighValue, Some(bin_path)) => {
                Self::spawn_verified(bin_path, expected_sha256.as_ref(), mode, threshold_minor)
            }
            (LeanCosignerMode::EnforceHighValue, None) => Err(WebMcpGateError::LeanCosignerError(
                "WEBMCP_GATE_LEAN_COSIGNER_MODE=enforce_high_value requires webmcp-spec-oracle binary (set WEBMCP_GATE_LEAN_ORACLE_BIN)"
                    .to_string(),
            )),
            (LeanCosignerMode::ShadowLog, Some(bin_path)) => {
                match Self::spawn_verified(
                    bin_path,
                    expected_sha256.as_ref(),
                    mode,
                    threshold_minor,
                ) {
                    Ok(sidecar) => Ok(sidecar),
                    Err(e) if explicit_bin || expected_sha256.is_some() => Err(e),
                    Err(_) => Ok(Self::unattached(mode, threshold_minor)),
                }
            }
            (LeanCosignerMode::ShadowLog, None) => {
                if expected_sha256.is_some() {
                    return Err(WebMcpGateError::LeanCosignerError(
                        "WEBMCP_GATE_LEAN_ORACLE_SHA256 is set without an available webmcp-spec-oracle binary"
                            .to_string(),
                    ));
                }
                Ok(Self::unattached(mode, threshold_minor))
            }
            (LeanCosignerMode::Off, _) => Ok(Self::disabled()),
        }
    }

    /// Validates environment configuration (`WEBMCP_GATE_LEAN_COSIGNER_MODE`, threshold, binary,
    /// and SHA-256 pin) and warms the process-wide `--batch-jsonl` co-signer pipe when enabled (`SOTA-01`).
    pub fn ensure_warm_from_env() -> Result<LeanCosignerMode, WebMcpGateError> {
        let mode = LeanCosignerMode::from_env()?;
        if mode == LeanCosignerMode::Off {
            return Ok(LeanCosignerMode::Off);
        }
        let threshold_minor = cosign_threshold_minor_from_env()?;
        let sha256_pin = oracle_sha256_pin_from_env()?;
        let (binary_path, _) = oracle_binary_path_from_env()?;
        let key = EnvCosignerCacheKey {
            mode,
            threshold_minor,
            binary_path,
            sha256_pin,
        };
        let mut guard = WARM_ENV_COSIGNER.lock().map_err(|_| {
            WebMcpGateError::LeanCosignerError("WARM_ENV_COSIGNER mutex poisoned".to_string())
        })?;
        let needs_respawn = match guard.as_ref() {
            Some((cached_key, _)) => cached_key != &key,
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

    #[must_use]
    pub const fn mode(&self) -> LeanCosignerMode {
        self.mode
    }

    #[must_use]
    pub const fn threshold_minor(&self) -> u64 {
        self.threshold_minor
    }

    /// Sends one JSONL [`KernelOracleRequest`] directly to the warm Lean 4 subprocess and parses
    /// its [`KernelOracleResponse`].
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

        let encoded = serde_json::to_string(req).map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!("failed encoding oracle request: {e}"))
        })?;
        guard.stdin.write_all(encoded.as_bytes()).map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!("oracle stdin write failed: {e}"))
        })?;
        guard.stdin.write_all(b"\n").map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!("oracle stdin newline write failed: {e}"))
        })?;
        guard.stdin.flush().map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!("oracle stdin flush failed: {e}"))
        })?;

        let mut line = Vec::new();
        let mut limited = (&mut guard.stdout).take((MAX_ORACLE_JSONL_BYTES + 1) as u64);
        let bytes_read = limited.read_until(b'\n', &mut line).map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!("oracle stdout read failed: {e}"))
        })?;
        if bytes_read == 0 {
            return Err(WebMcpGateError::LeanCosignerError(
                "Lean spec oracle closed stdout unexpectedly (EOF)".to_string(),
            ));
        }
        if line.len() > MAX_ORACLE_JSONL_BYTES {
            return Err(WebMcpGateError::LeanCosignerError(format!(
                "Lean spec oracle response exceeded {MAX_ORACLE_JSONL_BYTES} byte cap"
            )));
        }

        serde_json::from_slice::<KernelOracleResponse>(&line).map_err(|e| {
            WebMcpGateError::LeanCosignerError(format!(
                "invalid JSONL response from Lean spec oracle: {e}"
            ))
        })
    }

    /// Co-evaluates `req` across the pure Rust verified kernel and (depending on `mode` and
    /// `deal_amount_minor >= threshold_minor`) the live Lean 4 spec-oracle sidecar.
    pub fn co_evaluate(
        &self,
        req: &KernelOracleRequest,
        deal_amount_minor: u64,
    ) -> Result<KernelOracleResponse, WebMcpGateError> {
        let rust_out = evaluate_rust_kernel_oracle_request(req);
        match self.mode {
            LeanCosignerMode::Off => Ok(rust_out),
            LeanCosignerMode::ShadowLog => {
                use std::sync::atomic::Ordering::Relaxed;
                if deal_amount_minor >= self.threshold_minor {
                    if self.pipe.is_some() {
                        self.shadow_evaluations.fetch_add(1, Relaxed);
                        match self.evaluate_sidecar_jsonl(req) {
                            Ok(lean_out) if lean_out != rust_out => {
                                self.shadow_divergences.fetch_add(1, Relaxed);
                                eprintln!(
                                    "{}",
                                    serde_json::json!({
                                        "event": "lean_cosigner_shadow_divergence",
                                        "dealAmountMinor": deal_amount_minor,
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
                                        "dealAmountMinor": deal_amount_minor,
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
                                "dealAmountMinor": deal_amount_minor,
                                "thresholdMinor": self.threshold_minor,
                            })
                        );
                    }
                }
                Ok(rust_out)
            }
            LeanCosignerMode::EnforceHighValue => {
                if deal_amount_minor < self.threshold_minor {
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
        }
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
}
