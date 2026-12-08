//! OWASP GenAI Security Project (`LLM01`–`LLM10` & `ASI01`–`ASI10`) Runtime Hardening Guards (`v0.5.0`).
//!
//! # Architectural Rationale & Decision Record (`OWASP-01` – `OWASP-05`)
//! Closes the remaining partial OWASP GenAI 2026 coverage gaps with zero new core dependencies
//! (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`, checked integer arithmetic):
//! - **`OWASP-01` (`LLM06`, `ASI08`):** [`CallerRateLimiter`] (per-caller/per-origin fixed-window
//!   rate limiter), [`DecisionCallBudget`] (session call cap for `gemini-decision-1` or System-1
//!   classifiers), and [`SecurityCircuitBreaker`] (consecutive-violation `CircuitOpen` latch plus
//!   operator `trigger_emergency_halt` kill switch).
//! - **`OWASP-02` (`ASI09`):** [`WysiwysHitlSummary`] — canonical, gate-authored What-You-See-Is-
//!   What-You-Sign structured confirmation summary that strips LLM-authored persuasive prose from
//!   HITL prompts and binds approval tickets to `blake3(jcs(summary))`.
//! - **`OWASP-03` (`ASI10`):** [`RogueAgentWatchdog`] — cross-tool sliding-window violation scorer
//!   per [`CanonicalCallerId`] that automatically transitions probing callers into
//!   `CallerAutoQuarantined` and emits a deterministic [`QuarantineEvent`] for Merkle WORM logging.
//! - **`OWASP-04` (`ASI06`, `LLM09`):** [`MemorySourceClass`] & [`validate_memory_write_provenance`]
//!   — taint-provenance write gate preventing unsanitized webpage (`UntrustedWebMcp`) or external
//!   RAG (`ExternalRagChunk`) payloads from promoting into persistent `TrustedPolicy` memory.
//! - **Editable Markdown Settings (`OwaspGuardSettings::from_markdown_settings_doc`):** Parses the
//!   user-editable fenced `yaml` configuration block directly from
//!   `docs/forms/OWASP_SECURITY_SETTINGS_FORM.md` so operators can tune defaults in Markdown.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::jcs::canonicalize_jcs;
use crate::types::CanonicalCallerId;

/// Maximum tracked `(caller, origin)` buckets inside [`CallerRateLimiter`] (memory DoS ceiling).
pub const MAX_RATE_LIMIT_BUCKETS: usize = 2_048;
/// Maximum tracked `(origin / session)` keys inside [`SecurityCircuitBreaker`].
pub const MAX_CIRCUIT_KEYS: usize = 1_024;
/// Maximum tracked callers inside [`RogueAgentWatchdog`].
pub const MAX_WATCHDOG_CALLERS: usize = 1_024;
/// Maximum retained violation events per caller inside [`RogueAgentWatchdog`] (`RT-OWASP-06`).
pub const MAX_WATCHDOG_EVENTS_PER_CALLER: usize = 256;
/// Maximum byte length of an editable OWASP Markdown settings document (`64 KiB`, `RT-OWASP-03`).
pub const MAX_OWASP_SETTINGS_MD_BYTES: usize = 65_536;

/// User-editable default OWASP GenAI guard settings (loaded from `docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwaspGuardSettings {
    /// Maximum MCP tool calls per `(caller_id, origin)` per window (`OWASP-01` / `LLM06`).
    pub rate_limit_max_calls_per_window: u32,
    /// Fixed rate-limit window duration in seconds (`OWASP-01` / `LLM06`).
    pub rate_limit_window_secs: u64,
    /// Maximum `gemini-decision-1` API calls permitted per session (`OWASP-01` / `LLM06`).
    pub gemini_decision_max_calls_per_session: u32,
    /// Consecutive security violations before tripping `CircuitOpen` (`OWASP-01` / `ASI08`).
    pub circuit_breaker_consecutive_failures: u32,
    /// Weighted violation score threshold across all 15 tools to auto-quarantine a caller (`OWASP-03` / `ASI10`).
    pub rogue_watchdog_violation_threshold: u32,
    /// Sliding window (seconds) for cross-tool rogue-agent violation scoring (`OWASP-03` / `ASI10`).
    pub rogue_watchdog_window_secs: u64,
    /// Require canonical WYSIWYS structured summary digest binding on HITL approvals (`OWASP-02` / `ASI09`).
    pub require_wysiwys_hitl_binding: bool,
    /// Allow sanitized untrusted webpage / RAG data to be persisted as downgraded data memory (`OWASP-04` / `ASI06`).
    pub allow_tainted_memory_persistence: bool,
    /// Maximum TTL in seconds for downgraded tainted memory entries (`OWASP-04` / `ASI06`).
    pub max_tainted_memory_ttl_secs: u64,
    /// Maximum acceptable Expected Calibration Error in basis points (`default: 500` = 0.05, `OWASP-05` / `LLM05`).
    pub calibration_max_ece_bps: u16,
    /// Maximum acceptable false-pass rate in basis points (`default: 50` = 0.5%, `OWASP-05` / `LLM05`).
    pub calibration_max_false_pass_bps: u16,
}

impl Default for OwaspGuardSettings {
    fn default() -> Self {
        Self {
            rate_limit_max_calls_per_window: 60,
            rate_limit_window_secs: 60,
            gemini_decision_max_calls_per_session: 100,
            circuit_breaker_consecutive_failures: 3,
            rogue_watchdog_violation_threshold: 5,
            rogue_watchdog_window_secs: 300,
            require_wysiwys_hitl_binding: true,
            allow_tainted_memory_persistence: false,
            max_tainted_memory_ttl_secs: 900,
            calibration_max_ece_bps: 500,
            calibration_max_false_pass_bps: 50,
        }
    }
}

impl OwaspGuardSettings {
    /// Validates that all configured thresholds are non-zero and fail-closed.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.rate_limit_max_calls_per_window == 0 || self.rate_limit_window_secs == 0 {
            return Err(WebMcpGateError::InvalidGovernancePolicy(
                "rate_limit_max_calls_per_window and rate_limit_window_secs must be >= 1"
                    .to_string(),
            ));
        }
        if self.gemini_decision_max_calls_per_session == 0 {
            return Err(WebMcpGateError::InvalidGovernancePolicy(
                "gemini_decision_max_calls_per_session must be >= 1".to_string(),
            ));
        }
        if self.circuit_breaker_consecutive_failures == 0 {
            return Err(WebMcpGateError::InvalidGovernancePolicy(
                "circuit_breaker_consecutive_failures must be >= 1".to_string(),
            ));
        }
        if self.rogue_watchdog_violation_threshold == 0 || self.rogue_watchdog_window_secs == 0 {
            return Err(WebMcpGateError::InvalidGovernancePolicy(
                "rogue_watchdog_violation_threshold and rogue_watchdog_window_secs must be >= 1"
                    .to_string(),
            ));
        }
        if self.max_tainted_memory_ttl_secs == 0 || self.max_tainted_memory_ttl_secs > 86_400 {
            return Err(WebMcpGateError::InvalidGovernancePolicy(
                "max_tainted_memory_ttl_secs must be in 1..=86400".to_string(),
            ));
        }
        if self.calibration_max_ece_bps == 0 || self.calibration_max_ece_bps > 10_000 {
            return Err(WebMcpGateError::InvalidGovernancePolicy(
                "calibration_max_ece_bps must be in 1..=10000".to_string(),
            ));
        }
        if self.calibration_max_false_pass_bps > 10_000 {
            return Err(WebMcpGateError::InvalidGovernancePolicy(
                "calibration_max_false_pass_bps must be <= 10000".to_string(),
            ));
        }
        Ok(())
    }

    /// Parses user-edited OWASP guard settings from the first fenced `yaml` block in a Markdown
    /// settings document (such as `docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`), rejecting
    /// oversized documents, unknown keys, duplicate keys, YAML anchors/aliases, invisible/Bidi
    /// Unicode characters, and invalid values fail-closed (`RT-OWASP-03`).
    pub fn from_markdown_settings_doc(markdown: &str) -> Result<Self, WebMcpGateError> {
        if markdown.len() > MAX_OWASP_SETTINGS_MD_BYTES {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "OWASP settings Markdown exceeds maximum budget ({} > {} bytes)",
                markdown.len(),
                MAX_OWASP_SETTINGS_MD_BYTES
            )));
        }
        let yaml_block = extract_first_yaml_fence(markdown).ok_or_else(|| {
            WebMcpGateError::SafeYamlError(
                "No fenced ```yaml settings block found in OWASP settings Markdown document"
                    .to_string(),
            )
        })?;
        let flat = parse_flat_safe_yaml_map(&yaml_block)?;
        let mut settings = Self::default();

        for (key, value) in &flat {
            match key.as_str() {
                "rate_limit_max_calls_per_window" => {
                    settings.rate_limit_max_calls_per_window = parse_u32_setting(value, key)?;
                }
                "rate_limit_window_secs" => {
                    settings.rate_limit_window_secs = parse_u64_setting(value, key)?;
                }
                "gemini_decision_max_calls_per_session" => {
                    settings.gemini_decision_max_calls_per_session = parse_u32_setting(value, key)?;
                }
                "circuit_breaker_consecutive_failures" => {
                    settings.circuit_breaker_consecutive_failures = parse_u32_setting(value, key)?;
                }
                "rogue_watchdog_violation_threshold" => {
                    settings.rogue_watchdog_violation_threshold = parse_u32_setting(value, key)?;
                }
                "rogue_watchdog_window_secs" => {
                    settings.rogue_watchdog_window_secs = parse_u64_setting(value, key)?;
                }
                "require_wysiwys_hitl_binding" => {
                    settings.require_wysiwys_hitl_binding = parse_bool_setting(value, key)?;
                }
                "allow_tainted_memory_persistence" => {
                    settings.allow_tainted_memory_persistence = parse_bool_setting(value, key)?;
                }
                "max_tainted_memory_ttl_secs" => {
                    settings.max_tainted_memory_ttl_secs = parse_u64_setting(value, key)?;
                }
                "calibration_max_ece_bps" => {
                    settings.calibration_max_ece_bps = parse_u16_setting(value, key)?;
                }
                "calibration_max_false_pass_bps" => {
                    settings.calibration_max_false_pass_bps = parse_u16_setting(value, key)?;
                }
                unknown => {
                    return Err(WebMcpGateError::SafeYamlError(format!(
                        "Unknown OWASP setting key '{unknown}' rejected fail-closed (RT-OWASP-03)"
                    )));
                }
            }
        }

        settings.validate()?;
        Ok(settings)
    }
}

fn contains_forbidden_display_unicode(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c as u32,
                0x061C
                    | 0x200B..=0x200F
                    | 0x202A..=0x202E
                    | 0x2066..=0x2069
                    | 0xFEFF
                    | 0xE0000..=0xE007F
            )
    })
}

fn canonicalize_scope_key(raw: &str) -> String {
    let mut normalized = raw.trim().to_ascii_lowercase();
    while normalized.ends_with('/') {
        normalized.pop();
    }
    if let Some(stripped) = normalized.strip_suffix(":443")
        && stripped.starts_with("https://")
    {
        normalized = stripped.to_string();
    } else if let Some(stripped) = normalized.strip_suffix(":80")
        && stripped.starts_with("http://")
    {
        normalized = stripped.to_string();
    }
    normalized
}

fn constant_time_eq_64_ascii_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != 64 || bb.len() != 64 {
        return false;
    }
    if !ab.iter().all(|c| c.is_ascii_hexdigit()) || !bb.iter().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

fn parse_flat_safe_yaml_map(yaml: &str) -> Result<BTreeMap<String, String>, WebMcpGateError> {
    let mut map = BTreeMap::new();
    for raw_line in yaml.lines() {
        let clean = raw_line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        if contains_forbidden_display_unicode(clean) {
            return Err(WebMcpGateError::SafeYamlError(
                "Control, Bidi, or invisible Unicode characters are forbidden in OWASP settings"
                    .to_string(),
            ));
        }
        if clean.contains('&') || clean.contains('*') || clean.starts_with("<<") {
            return Err(WebMcpGateError::SafeYamlError(
                "YAML anchors, aliases, and merge keys are forbidden in OWASP settings".to_string(),
            ));
        }
        let Some((k, v)) = clean.split_once(':') else {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "Expected 'key: value' entry in OWASP settings YAML, got '{clean}'"
            )));
        };
        let key = k.trim().to_string();
        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
        if key.is_empty() || val.is_empty() {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "Empty key or value in OWASP settings YAML line '{clean}'"
            )));
        }
        if map.insert(key.clone(), val).is_some() {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "Duplicate OWASP setting key '{key}' rejected fail-closed"
            )));
        }
    }
    Ok(map)
}

fn extract_first_yaml_fence(markdown: &str) -> Option<String> {
    let mut in_yaml = false;
    let mut lines = Vec::new();
    for raw_line in markdown.lines() {
        let trimmed = raw_line.trim();
        if !in_yaml {
            if trimmed == "```yaml" || trimmed == "```yml" {
                in_yaml = true;
            }
        } else if trimmed == "```" {
            return Some(lines.join("\n"));
        } else {
            lines.push(raw_line);
        }
    }
    None
}

fn parse_u16_setting(raw: &str, key: &str) -> Result<u16, WebMcpGateError> {
    raw.trim().parse::<u16>().map_err(|_| {
        WebMcpGateError::SafeYamlError(format!("Invalid u16 value '{raw}' for setting '{key}'"))
    })
}

fn parse_u32_setting(raw: &str, key: &str) -> Result<u32, WebMcpGateError> {
    raw.trim().parse::<u32>().map_err(|_| {
        WebMcpGateError::SafeYamlError(format!("Invalid u32 value '{raw}' for setting '{key}'"))
    })
}

fn parse_u64_setting(raw: &str, key: &str) -> Result<u64, WebMcpGateError> {
    raw.trim().parse::<u64>().map_err(|_| {
        WebMcpGateError::SafeYamlError(format!("Invalid u64 value '{raw}' for setting '{key}'"))
    })
}

fn parse_bool_setting(raw: &str, key: &str) -> Result<bool, WebMcpGateError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(WebMcpGateError::SafeYamlError(format!(
            "Invalid boolean '{other}' for setting '{key}' (expected true/false)"
        ))),
    }
}

// ============================================================================
// OWASP-01 (LLM06 + ASI08): Rate Limiter, Decision Call Budget & Circuit Breaker
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RateBucket {
    window_start_unix: u64,
    count: u32,
}

/// Deterministic per-`(caller_id, origin)` fixed-window rate limiter (`OWASP-01` / `LLM06`).
#[derive(Debug, Clone)]
pub struct CallerRateLimiter {
    max_calls: u32,
    window_secs: u64,
    buckets: BTreeMap<(String, String), RateBucket>,
}

impl CallerRateLimiter {
    pub fn from_settings(settings: &OwaspGuardSettings) -> Self {
        Self {
            max_calls: settings.rate_limit_max_calls_per_window,
            window_secs: settings.rate_limit_window_secs,
            buckets: BTreeMap::new(),
        }
    }

    /// Checks and consumes 1 call token for `(caller, origin)` at `now_unix`, canonically
    /// normalizing `origin`, evicting expired buckets before hitting `MAX_RATE_LIMIT_BUCKETS`,
    /// and failing closed when the bucket exceeds `max_calls` (`RT-OWASP-04`).
    pub fn check_and_record(
        &mut self,
        caller: &CanonicalCallerId,
        origin: &str,
        now_unix: u64,
    ) -> Result<u32, WebMcpGateError> {
        let key = (caller.as_str().to_string(), canonicalize_scope_key(origin));
        if !self.buckets.contains_key(&key) && self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            let window_secs = self.window_secs;
            self.buckets
                .retain(|_, b| now_unix.saturating_sub(b.window_start_unix) < window_secs);
            if self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "owasp_rate_limiter_buckets".to_string(),
                    limit: MAX_RATE_LIMIT_BUCKETS,
                });
            }
        }
        let bucket = self.buckets.entry(key).or_insert(RateBucket {
            window_start_unix: now_unix,
            count: 0,
        });
        if now_unix.saturating_sub(bucket.window_start_unix) >= self.window_secs {
            bucket.window_start_unix = now_unix;
            bucket.count = 0;
        }
        if bucket.count >= self.max_calls {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "RateLimitExceeded (OWASP-01/LLM06): caller '{}' exceeded {} calls per {}s on '{}'",
                    caller.as_str(),
                    self.max_calls,
                    self.window_secs,
                    origin
                ),
            });
        }
        bucket.count = bucket.count.saturating_add(1);
        Ok(self.max_calls.saturating_sub(bucket.count))
    }
}

/// Thread-safe per-session call cap for `gemini-decision-1` / System-1 API calls (`OWASP-01` / `LLM06`).
#[derive(Debug)]
pub struct DecisionCallBudget {
    max_calls: u32,
    used_calls: AtomicU32,
}

impl DecisionCallBudget {
    pub fn new(max_calls: u32) -> Self {
        Self {
            max_calls,
            used_calls: AtomicU32::new(0),
        }
    }

    pub fn from_settings(settings: &OwaspGuardSettings) -> Self {
        Self::new(settings.gemini_decision_max_calls_per_session)
    }

    /// Atomically reserves 1 call slot, failing closed when the session cap is exhausted.
    pub fn try_consume(&self) -> Result<u32, WebMcpGateError> {
        let mut current = self.used_calls.load(Ordering::Acquire);
        loop {
            if current >= self.max_calls {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: format!(
                        "DecisionCallBudgetExhausted (OWASP-01/LLM06): reached session cap of {} gemini-decision-1 calls",
                        self.max_calls
                    ),
                });
            }
            match self.used_calls.compare_exchange_weak(
                current,
                current.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(self.max_calls.saturating_sub(current.saturating_add(1))),
                Err(observed) => current = observed,
            }
        }
    }

    pub fn used(&self) -> u32 {
        self.used_calls.load(Ordering::Acquire)
    }
}

/// Wraps any [`crate::gemini_decision::GeminiDecisionTransport`] with a fail-closed
/// [`DecisionCallBudget`] (`OWASP-01` / `LLM06`).
#[cfg(feature = "gemini-decision-core")]
pub struct BudgetedGeminiDecisionTransport<T: crate::gemini_decision::GeminiDecisionTransport> {
    inner: T,
    budget: DecisionCallBudget,
}

#[cfg(feature = "gemini-decision-core")]
impl<T: crate::gemini_decision::GeminiDecisionTransport> BudgetedGeminiDecisionTransport<T> {
    pub fn new(inner: T, max_calls_per_session: u32) -> Self {
        Self {
            inner,
            budget: DecisionCallBudget::new(max_calls_per_session),
        }
    }

    pub fn used_calls(&self) -> u32 {
        self.budget.used()
    }
}

#[cfg(feature = "gemini-decision-core")]
impl<T: crate::gemini_decision::GeminiDecisionTransport>
    crate::gemini_decision::GeminiDecisionTransport for BudgetedGeminiDecisionTransport<T>
{
    fn post_decision(
        &self,
        request: &crate::gemini_decision::CreateDecisionRequest,
        timeout: std::time::Duration,
    ) -> Result<crate::gemini_decision::CreateDecisionResponse, WebMcpGateError> {
        self.budget.try_consume()?;
        self.inner.post_decision(request, timeout)
    }
}

/// Circuit breaker state for a tracked origin or session (`OWASP-01` / `ASI08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CircuitState {
    Closed { consecutive_failures: u32 },
    Open { opened_at_unix: u64, reason: String },
}

/// Cross-tool security circuit breaker + global emergency kill switch (`OWASP-01` / `ASI08`).
#[derive(Debug, Clone)]
pub struct SecurityCircuitBreaker {
    threshold: u32,
    emergency_halt_reason: Option<String>,
    circuits: BTreeMap<String, CircuitState>,
}

impl SecurityCircuitBreaker {
    pub fn from_settings(settings: &OwaspGuardSettings) -> Self {
        Self {
            threshold: settings.circuit_breaker_consecutive_failures,
            emergency_halt_reason: None,
            circuits: BTreeMap::new(),
        }
    }

    /// Operator emergency kill switch (`webmcp_emergency_halt`) — halts all tool/checkout execution.
    pub fn trigger_emergency_halt(&mut self, reason: impl Into<String>) {
        self.emergency_halt_reason = Some(reason.into());
    }

    /// Returns `true` if the global emergency kill switch is latched.
    pub fn is_emergency_halted(&self) -> bool {
        self.emergency_halt_reason.is_some()
    }

    /// Fails closed if either the global kill switch or the canonically normalized scope circuit is open.
    pub fn check_admitted(&self, scope_key: &str) -> Result<(), WebMcpGateError> {
        if let Some(reason) = &self.emergency_halt_reason {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!("EmergencyHaltActive (OWASP-01/ASI08): {reason}"),
            });
        }
        let key = canonicalize_scope_key(scope_key);
        if let Some(CircuitState::Open { reason, .. }) = self.circuits.get(&key) {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!("CircuitOpen (OWASP-01/ASI08) for '{key}': {reason}"),
            });
        }
        Ok(())
    }

    /// Records a clean verified execution, resetting consecutive failure count when `Closed`.
    /// An already `Open` circuit requires explicit operator reset (`reset_scope`).
    pub fn record_success(&mut self, scope_key: &str) {
        let key = canonicalize_scope_key(scope_key);
        if let Some(state) = self.circuits.get_mut(&key)
            && matches!(state, CircuitState::Closed { .. })
        {
            *state = CircuitState::Closed {
                consecutive_failures: 0,
            };
        }
    }

    /// Records a security violation and trips `CircuitState::Open` once `threshold` is reached.
    pub fn record_security_failure(
        &mut self,
        scope_key: &str,
        now_unix: u64,
        reason: impl Into<String>,
    ) -> Result<CircuitState, WebMcpGateError> {
        let key = canonicalize_scope_key(scope_key);
        if !self.circuits.contains_key(&key) && self.circuits.len() >= MAX_CIRCUIT_KEYS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "owasp_circuit_breaker_keys".to_string(),
                limit: MAX_CIRCUIT_KEYS,
            });
        }
        let reason_str = reason.into();
        let entry = self.circuits.entry(key).or_insert(CircuitState::Closed {
            consecutive_failures: 0,
        });
        match entry {
            CircuitState::Open { .. } => Ok(entry.clone()),
            CircuitState::Closed {
                consecutive_failures,
            } => {
                *consecutive_failures = consecutive_failures.saturating_add(1);
                if *consecutive_failures >= self.threshold {
                    *entry = CircuitState::Open {
                        opened_at_unix: now_unix,
                        reason: reason_str,
                    };
                }
                Ok(entry.clone())
            }
        }
    }

    /// Operator-only explicit reset of an existing tripped circuit scope (`RT-OWASP-09`: never inserts unknown keys).
    pub fn reset_scope(&mut self, scope_key: &str) {
        let key = canonicalize_scope_key(scope_key);
        if let Some(state) = self.circuits.get_mut(&key) {
            *state = CircuitState::Closed {
                consecutive_failures: 0,
            };
        }
    }
}

// ============================================================================
// OWASP-02 (ASI09): Unspoofable WYSIWYS HITL Approval Summary
// ============================================================================

/// Canonical, gate-authored What-You-See-Is-What-You-Sign (WYSIWYS) HITL confirmation summary
/// (`OWASP-02` / `ASI09`). Contains strictly verified machine fields and zero LLM prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WysiwysHitlSummary {
    pub schema_version: String,
    pub merchant_id: String,
    pub sku: String,
    pub quantity: u64,
    pub total_minor: u64,
    pub currency: String,
    pub payment_rail: String,
    pub discount_bps: u16,
    pub active_risk_flags: Vec<String>,
}

impl WysiwysHitlSummary {
    /// Builds a validated WYSIWYS summary, rejecting control characters or empty identifiers.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        merchant_id: impl Into<String>,
        sku: impl Into<String>,
        quantity: u64,
        total_minor: u64,
        currency: impl Into<String>,
        payment_rail: impl Into<String>,
        discount_bps: u16,
        mut active_risk_flags: Vec<String>,
    ) -> Result<Self, WebMcpGateError> {
        let merchant_id = merchant_id.into().trim().to_string();
        let sku = sku.into().trim().to_string();
        let currency = currency.into().trim().to_ascii_uppercase();
        let payment_rail = payment_rail.into().trim().to_string();
        if merchant_id.is_empty()
            || sku.is_empty()
            || currency.is_empty()
            || payment_rail.is_empty()
        {
            return Err(WebMcpGateError::SalesMandateError(
                "WYSIWYS HITL summary requires non-empty merchant_id, sku, currency, and payment_rail"
                    .to_string(),
            ));
        }
        if quantity == 0 {
            return Err(WebMcpGateError::SalesMandateError(
                "WYSIWYS HITL summary quantity must be >= 1".to_string(),
            ));
        }
        for field in [&merchant_id, &sku, &currency, &payment_rail] {
            if contains_forbidden_display_unicode(field) {
                return Err(WebMcpGateError::SalesMandateError(
                    "WYSIWYS HITL summary fields must not contain control, Bidi, or invisible Unicode characters (RT-OWASP-05)".to_string(),
                ));
            }
        }
        for flag in &active_risk_flags {
            let trimmed = flag.trim();
            if trimmed.is_empty() || contains_forbidden_display_unicode(trimmed) {
                return Err(WebMcpGateError::SalesMandateError(
                    "WYSIWYS HITL active_risk_flags must be non-empty and free of control, Bidi, or invisible Unicode characters (RT-OWASP-05)".to_string(),
                ));
            }
        }
        active_risk_flags.sort();
        active_risk_flags.dedup();
        Ok(Self {
            schema_version: "webmcp.wysiwys_hitl.v1".to_string(),
            merchant_id,
            sku,
            quantity,
            total_minor,
            currency,
            payment_rail,
            discount_bps,
            active_risk_flags,
        })
    }

    /// Computes domain-separated `blake3("webmcp-gate.wysiwys_hitl.v1\0" || jcs(self))`.
    pub fn canonical_digest_hex(&self) -> Result<String, WebMcpGateError> {
        let val = serde_json::to_value(self).map_err(|err| {
            WebMcpGateError::InvalidJson(format!("Failed serializing WysiwysHitlSummary: {err}"))
        })?;
        let canonical = canonicalize_jcs(&val)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"webmcp-gate.wysiwys_hitl.v1\0");
        hasher.update(&canonical);
        Ok(hasher.finalize().to_hex().to_string())
    }

    /// Renders a deterministic, plain-text human approval prompt containing zero agent-authored prose.
    pub fn render_plain_prompt(&self) -> Result<String, WebMcpGateError> {
        let digest = self.canonical_digest_hex()?;
        let flags = if self.active_risk_flags.is_empty() {
            "none".to_string()
        } else {
            self.active_risk_flags.join(", ")
        };
        Ok(format!(
            "APPROVAL REQUIRED (WYSIWYS)\nMerchant: {}\nSKU: {} x {}\nTotal (minor units): {} {}\nDiscount: {} bps\nRail: {}\nRisk Flags: {}\nBinding Digest (BLAKE3): {}",
            self.merchant_id,
            self.sku,
            self.quantity,
            self.total_minor,
            self.currency,
            self.discount_bps,
            self.payment_rail,
            flags,
            digest
        ))
    }

    /// Verifies that a human-signed 64-hex approval ticket digest matches this exact summary in
    /// constant time (`OWASP-02` / `RT-OWASP-05`).
    pub fn verify_ticket_binding(&self, ticket_digest_hex: &str) -> Result<(), WebMcpGateError> {
        let expected = self.canonical_digest_hex()?;
        if !constant_time_eq_64_ascii_hex(ticket_digest_hex.trim(), &expected) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WysiwysBindingMismatch (OWASP-02/ASI09): signed approval digest '{ticket_digest_hex}' does not match canonical summary '{expected}'"
            )));
        }
        Ok(())
    }

    /// Builds a normative MCP `2025-11-25` `elicitation/create` JSON-RPC 2.0 request carrying
    /// strictly the gate-authored WYSIWYS plain-text summary (zero LLM prose) and binding the
    /// human confirmation schema to `bindingDigestBlake3` (`OWASP-02` / `ASI09`).
    pub fn to_mcp_elicitation_create_request(
        &self,
        request_id: &str,
    ) -> Result<serde_json::Value, WebMcpGateError> {
        let prompt = self.render_plain_prompt()?;
        let digest = self.canonical_digest_hex()?;
        Ok(serde_json::json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "elicitation/create",
            "params": {
                "message": prompt,
                "requestedSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["approved", "bindingDigestBlake3"],
                    "properties": {
                        "approved": {
                            "type": "boolean",
                            "description": "Explicit human approval of the exact WYSIWYS terms shown above."
                        },
                        "bindingDigestBlake3": {
                            "type": "string",
                            "const": digest,
                            "description": "Canonical BLAKE3 digest binding this approval to the exact WYSIWYS summary."
                        }
                    }
                }
            }
        }))
    }
}

// ============================================================================
// OWASP-03 (ASI10): Cross-Tool Rogue-Agent Behavioral Watchdog
// ============================================================================

/// Categorized security violations observed across any of the 15 MCP tools (`OWASP-03` / `ASI10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityViolationKind {
    ToolPoisoning,
    RugPull,
    ReservationLeak,
    DpopFailure,
    OriginDenied,
    RateLimitAbuse,
    MemoryTaintViolation,
    CircuitTrip,
}

impl SecurityViolationKind {
    /// Severity weight contributed toward auto-quarantine threshold.
    pub const fn weight(self) -> u32 {
        match self {
            Self::RugPull | Self::DpopFailure => 3,
            Self::ToolPoisoning | Self::ReservationLeak | Self::MemoryTaintViolation => 2,
            Self::OriginDenied | Self::RateLimitAbuse | Self::CircuitTrip => 1,
        }
    }
}

/// Deterministic audit record emitted when a caller is auto-quarantined (`OWASP-03` / `ASI10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEvent {
    pub caller_id: String,
    pub quarantined_at_unix: u64,
    pub window_score: u32,
    pub threshold: u32,
    pub triggering_tool: String,
    pub triggering_violation: SecurityViolationKind,
}

/// Cross-tool sliding-window behavioral watchdog auto-quarantining rogue callers (`ASI10`).
#[derive(Debug, Clone)]
pub struct RogueAgentWatchdog {
    threshold: u32,
    window_secs: u64,
    events: BTreeMap<String, VecDeque<(u64, u32)>>,
    quarantined: BTreeMap<String, QuarantineEvent>,
}

impl RogueAgentWatchdog {
    pub fn from_settings(settings: &OwaspGuardSettings) -> Self {
        Self {
            threshold: settings.rogue_watchdog_violation_threshold,
            window_secs: settings.rogue_watchdog_window_secs,
            events: BTreeMap::new(),
            quarantined: BTreeMap::new(),
        }
    }

    /// Rejects any caller already in `CallerAutoQuarantined` state.
    pub fn check_caller(&self, caller: &CanonicalCallerId) -> Result<(), WebMcpGateError> {
        if let Some(ev) = self.quarantined.get(caller.as_str()) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: ev.caller_id.clone(),
                reason: format!(
                    "CallerAutoQuarantined (OWASP-03/ASI10): score {} >= {} triggered on '{}'",
                    ev.window_score, ev.threshold, ev.triggering_tool
                ),
            });
        }
        Ok(())
    }

    /// Records a security violation and returns `Some(QuarantineEvent)` when the caller crosses
    /// the auto-quarantine threshold.
    pub fn record_violation(
        &mut self,
        caller: &CanonicalCallerId,
        tool_name: &str,
        kind: SecurityViolationKind,
        now_unix: u64,
    ) -> Result<Option<QuarantineEvent>, WebMcpGateError> {
        let key = caller.as_str().to_string();
        if let Some(existing) = self.quarantined.get(&key) {
            return Ok(Some(existing.clone()));
        }
        let cutoff = now_unix.saturating_sub(self.window_secs);
        if !self.events.contains_key(&key) && self.events.len() >= MAX_WATCHDOG_CALLERS {
            let quarantined = &self.quarantined;
            self.events.retain(|k, q| {
                if quarantined.contains_key(k) {
                    return true;
                }
                while let Some(&(ts, _)) = q.front() {
                    if ts < cutoff {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if self.events.len() >= MAX_WATCHDOG_CALLERS {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "owasp_watchdog_callers".to_string(),
                    limit: MAX_WATCHDOG_CALLERS,
                });
            }
        }
        let queue = self.events.entry(key.clone()).or_default();
        while let Some(&(ts, _)) = queue.front() {
            if ts < cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= MAX_WATCHDOG_EVENTS_PER_CALLER {
            queue.pop_front();
        }
        queue.push_back((now_unix, kind.weight()));
        let total_score: u32 = queue
            .iter()
            .map(|&(_, w)| w)
            .fold(0u32, u32::saturating_add);
        if total_score >= self.threshold {
            let event = QuarantineEvent {
                caller_id: key.clone(),
                quarantined_at_unix: now_unix,
                window_score: total_score,
                threshold: self.threshold,
                triggering_tool: tool_name.to_string(),
                triggering_violation: kind,
            };
            self.quarantined.insert(key, event.clone());
            return Ok(Some(event));
        }
        Ok(None)
    }
}

// ============================================================================
// OWASP-04 (ASI06 + LLM09): Tainted Memory & External RAG Provenance Write Gate
// ============================================================================

/// Provenance source classification for persistent agent memory writes (`OWASP-04` / `ASI06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemorySourceClass {
    TrustedPolicy,
    HumanDirect,
    PeerAgentA2a,
    UntrustedWebMcp,
    ExternalRagChunk,
}

impl MemorySourceClass {
    /// External webpages, external RAG chunks, AND peer A2A counterparty agents are all untrusted
    /// taint sources (`RT-OWASP-02` / `ASI06` + `ASI07`).
    pub const fn is_untrusted_taint(self) -> bool {
        matches!(
            self,
            Self::UntrustedWebMcp | Self::ExternalRagChunk | Self::PeerAgentA2a
        )
    }
}

/// Target memory trust plane for a proposed cross-session write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryTargetPlane {
    /// Policy rules, instructions, or system prompts (strictly off-limits to tainted sources).
    TrustedPolicy,
    /// Non-instructional data cache (allowed for tainted sources only when enabled, sanitized & TTL-capped).
    DowngradedDataOnly,
}

/// Request audited by [`validate_memory_write_provenance`] before persisting agent memory (`ASI06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryWriteRequest {
    pub source_class: MemorySourceClass,
    pub target_plane: MemoryTargetPlane,
    pub sanitized_by_gate: bool,
    pub ttl_secs: u64,
    pub tenant_id: String,
}

/// Enforces `OWASP-04` (`ASI06` + `LLM09`) tainted-memory and external-RAG write boundaries.
pub fn validate_memory_write_provenance(
    req: &MemoryWriteRequest,
    settings: &OwaspGuardSettings,
) -> Result<(), WebMcpGateError> {
    if req.tenant_id.trim().is_empty() {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason:
                "MemoryWriteRejected (OWASP-04/LLM09): tenant_id is required for memory isolation"
                    .to_string(),
        });
    }
    if req.source_class.is_untrusted_taint() {
        if req.target_plane == MemoryTargetPlane::TrustedPolicy {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "MemoryPoisoningBlocked (OWASP-04/ASI06): {:?} cannot promote into TrustedPolicy memory",
                    req.source_class
                ),
            });
        }
        if !settings.allow_tainted_memory_persistence {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "MemoryPoisoningBlocked (OWASP-04/ASI06): tainted persistence disabled for {:?}",
                    req.source_class
                ),
            });
        }
        if !req.sanitized_by_gate {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "MemoryPoisoningBlocked (OWASP-04/ASI06): tainted memory write must be sanitized by webmcp-gate first".to_string(),
            });
        }
        if req.ttl_secs == 0 || req.ttl_secs > settings.max_tainted_memory_ttl_secs {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "MemoryPoisoningBlocked (OWASP-04/ASI06): ttl_secs {} exceeds max_tainted_memory_ttl_secs {}",
                    req.ttl_secs, settings.max_tainted_memory_ttl_secs
                ),
            });
        }
    }
    Ok(())
}

// ============================================================================
// OWASP-05 (LLM05): Pure-Rust Integer-BPS Calibration Drift Canary
// ============================================================================

/// Single shadow-mode observation for `gemini-decision-1` calibration auditing (`OWASP-05` / `LLM05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationShadowRecord {
    /// Model's predicted adverse probability in integer basis points (`0..=10_000`).
    pub predicted_adverse_prob_bps: u16,
    /// Ground-truth human/audit label (`true` if actually adverse/risky).
    pub actual_adverse: bool,
    /// Whether the gate allowed the transaction to pass autonomously (`true` on an adverse case = false pass).
    pub passed_gate: bool,
}

/// Deterministic integer-bps calibration audit summary (`OWASP-05` / `LLM05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationAuditReport {
    pub total_records: usize,
    pub adverse_records: usize,
    pub false_passes: usize,
    /// Expected Calibration Error in integer basis points (`0..=10_000`).
    pub ece_bps: u16,
    /// Adverse false-pass rate in integer basis points (`0..=10_000`).
    pub false_pass_rate_bps: u16,
}

/// Evaluates a slice of shadow-mode `gemini-decision-1` records using 10-bin checked integer ECE
/// and false-pass rate, failing closed if either exceeds [`OwaspGuardSettings`] caps (`OWASP-05`).
pub fn evaluate_decision_calibration(
    records: &[CalibrationShadowRecord],
    settings: &OwaspGuardSettings,
) -> Result<CalibrationAuditReport, WebMcpGateError> {
    if records.is_empty() {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CalibrationAuditFailed (OWASP-05/LLM05): shadow log is empty".to_string(),
        });
    }

    let mut bin_counts = [0u64; 10];
    let mut bin_conf_sum = [0u64; 10];
    let mut bin_acc_sum = [0u64; 10];
    let mut adverse_records: usize = 0;
    let mut false_passes: usize = 0;

    for rec in records {
        if rec.predicted_adverse_prob_bps > 10_000 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "CalibrationAuditFailed (OWASP-05/LLM05): predicted_adverse_prob_bps {} > 10000",
                    rec.predicted_adverse_prob_bps
                ),
            });
        }
        let prob = u64::from(rec.predicted_adverse_prob_bps);
        let conf = prob.max(10_000u64.saturating_sub(prob));
        let pred_adverse = prob >= 5_000;
        let correct_bps: u64 = if pred_adverse == rec.actual_adverse {
            10_000
        } else {
            0
        };
        let bin_idx = usize::try_from((conf / 1_000).min(9)).unwrap_or(9);
        bin_counts[bin_idx] = bin_counts[bin_idx].saturating_add(1);
        bin_conf_sum[bin_idx] = bin_conf_sum[bin_idx].saturating_add(conf);
        bin_acc_sum[bin_idx] = bin_acc_sum[bin_idx].saturating_add(correct_bps);

        if rec.actual_adverse {
            adverse_records = adverse_records.saturating_add(1);
            if rec.passed_gate {
                false_passes = false_passes.saturating_add(1);
            }
        }
    }

    if adverse_records == 0 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CalibrationAuditFailed (RT-OWASP-08/LLM05): shadow log must contain at least 1 adverse ground-truth record".to_string(),
        });
    }

    let total_u64 = u64::try_from(records.len()).unwrap_or(u64::MAX);
    let mut weighted_err_sum: u64 = 0;
    for i in 0..10 {
        if let (Some(avg_conf), Some(avg_acc)) = (
            bin_conf_sum[i].checked_div(bin_counts[i]),
            bin_acc_sum[i].checked_div(bin_counts[i]),
        ) {
            let diff = avg_acc.abs_diff(avg_conf);
            weighted_err_sum = weighted_err_sum.saturating_add(bin_counts[i].saturating_mul(diff));
        }
    }
    // RT-OWASP-08: Conservative ceiling division (`div_ceil`) prevents borderline failures from rounding down to pass.
    let ece_bps = u16::try_from(weighted_err_sum.div_ceil(total_u64).min(10_000)).unwrap_or(10_000);
    let fp_u64 = u64::try_from(false_passes).unwrap_or(0);
    let adv_u64 = u64::try_from(adverse_records).unwrap_or(1);
    let false_pass_rate_bps =
        u16::try_from(fp_u64.saturating_mul(10_000).div_ceil(adv_u64).min(10_000))
            .unwrap_or(10_000);

    let report = CalibrationAuditReport {
        total_records: records.len(),
        adverse_records,
        false_passes,
        ece_bps,
        false_pass_rate_bps,
    };

    if ece_bps > settings.calibration_max_ece_bps
        || false_pass_rate_bps > settings.calibration_max_false_pass_bps
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "CalibrationDriftDetected (OWASP-05/LLM05): ece_bps={ece_bps} (max {}), false_pass_rate_bps={false_pass_rate_bps} (max {})",
                settings.calibration_max_ece_bps, settings.calibration_max_false_pass_bps
            ),
        });
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owasp01_rate_limiter_budget_and_circuit_breaker_fail_closed() {
        let settings = OwaspGuardSettings {
            rate_limit_max_calls_per_window: 2,
            rate_limit_window_secs: 60,
            circuit_breaker_consecutive_failures: 2,
            gemini_decision_max_calls_per_session: 2,
            ..Default::default()
        };

        let caller = CanonicalCallerId::parse("agent-alpha");
        assert!(caller.is_ok());
        if let Ok(c) = caller {
            let mut limiter = CallerRateLimiter::from_settings(&settings);
            assert_eq!(
                limiter.check_and_record(&c, "https://shop.example", 1_000),
                Ok(1)
            );
            assert_eq!(
                limiter.check_and_record(&c, "https://shop.example", 1_005),
                Ok(0)
            );
            assert!(
                limiter
                    .check_and_record(&c, "https://shop.example", 1_010)
                    .is_err()
            );
            // Window rollover resets cleanly.
            assert_eq!(
                limiter.check_and_record(&c, "https://shop.example", 1_061),
                Ok(1)
            );
        }

        let budget = DecisionCallBudget::from_settings(&settings);
        assert_eq!(budget.try_consume(), Ok(1));
        assert_eq!(budget.try_consume(), Ok(0));
        assert!(budget.try_consume().is_err());

        let mut breaker = SecurityCircuitBreaker::from_settings(&settings);
        assert!(breaker.check_admitted("https://shop.example").is_ok());
        assert!(
            breaker
                .record_security_failure("https://shop.example", 1_000, "rug pull 1")
                .is_ok()
        );
        assert!(breaker.check_admitted("https://shop.example").is_ok());
        let tripped = breaker.record_security_failure("https://shop.example", 1_001, "rug pull 2");
        assert!(matches!(tripped, Ok(CircuitState::Open { .. })));
        assert!(breaker.check_admitted("https://shop.example").is_err());

        breaker.reset_scope("https://shop.example");
        assert!(breaker.check_admitted("https://shop.example").is_ok());
        breaker.trigger_emergency_halt("operator panic");
        assert!(breaker.is_emergency_halted());
        assert!(breaker.check_admitted("https://shop.example").is_err());
    }

    #[test]
    fn owasp02_wysiwys_hitl_summary_binds_canonical_digest_without_llm_prose() {
        let summary = WysiwysHitlSummary::new(
            "merchant-acme",
            "SKU-GPU-4090",
            2,
            320_000,
            "usd",
            "stripe_ap2",
            500,
            vec!["above_hnp_ceiling".to_string()],
        );
        assert!(summary.is_ok());
        if let Ok(s) = summary {
            let digest = s.canonical_digest_hex();
            assert!(digest.is_ok());
            if let Ok(d) = digest {
                assert!(s.verify_ticket_binding(&d).is_ok());
                assert!(s.verify_ticket_binding(&"0".repeat(64)).is_err());
                let prompt = s.render_plain_prompt();
                assert!(prompt.is_ok());
                if let Ok(p) = prompt {
                    assert!(p.contains("merchant-acme"));
                    assert!(p.contains("320000 USD"));
                    assert!(p.contains(&d));
                }
            }
        }
    }

    #[test]
    fn owasp03_rogue_agent_watchdog_auto_quarantines_cross_tool_probing() {
        let settings = OwaspGuardSettings {
            rogue_watchdog_violation_threshold: 5,
            ..Default::default()
        };
        let mut watchdog = RogueAgentWatchdog::from_settings(&settings);
        let caller = CanonicalCallerId::parse("drifted-agent");
        assert!(caller.is_ok());
        if let Ok(c) = caller {
            assert!(watchdog.check_caller(&c).is_ok());
            assert_eq!(
                watchdog.record_violation(
                    &c,
                    "webmcp_invoke_readonly_tool",
                    SecurityViolationKind::ToolPoisoning,
                    1_000
                ),
                Ok(None)
            );
            let tripped = watchdog.record_violation(
                &c,
                "webmcp_a2a_rpc",
                SecurityViolationKind::DpopFailure,
                1_010,
            );
            assert!(matches!(tripped, Ok(Some(_))));
            assert!(matches!(
                watchdog.check_caller(&c),
                Err(WebMcpGateError::SecurityQuarantineActive { .. })
            ));
        }
    }

    #[test]
    fn owasp04_tainted_memory_and_rag_write_gate_enforces_isolation() {
        let mut settings = OwaspGuardSettings::default();
        let promote_attempt = MemoryWriteRequest {
            source_class: MemorySourceClass::UntrustedWebMcp,
            target_plane: MemoryTargetPlane::TrustedPolicy,
            sanitized_by_gate: true,
            ttl_secs: 60,
            tenant_id: "acme-corp".to_string(),
        };
        assert!(validate_memory_write_provenance(&promote_attempt, &settings).is_err());

        let rag_disabled = MemoryWriteRequest {
            source_class: MemorySourceClass::ExternalRagChunk,
            target_plane: MemoryTargetPlane::DowngradedDataOnly,
            sanitized_by_gate: true,
            ttl_secs: 300,
            tenant_id: "acme-corp".to_string(),
        };
        assert!(validate_memory_write_provenance(&rag_disabled, &settings).is_err());

        settings.allow_tainted_memory_persistence = true;
        assert!(validate_memory_write_provenance(&rag_disabled, &settings).is_ok());

        let unsanitized = MemoryWriteRequest {
            sanitized_by_gate: false,
            ..rag_disabled.clone()
        };
        assert!(validate_memory_write_provenance(&unsanitized, &settings).is_err());

        let excessive_ttl = MemoryWriteRequest {
            ttl_secs: 99_999,
            ..rag_disabled
        };
        assert!(validate_memory_write_provenance(&excessive_ttl, &settings).is_err());
    }
}
