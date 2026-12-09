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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};

use serde::{Deserialize, Serialize};

use crate::attestation::{Ed25519Identity, verify_detached_jws};
use crate::error::WebMcpGateError;
use crate::jcs::canonicalize_jcs;
use crate::types::{CanonicalCallerId, CanonicalOrigin};
use crate::verified_kernel::capabilities::AdmittedOwaspGuard;
use crate::verified_kernel::{OwaspGuardDecisionInput, decide_owasp_guard_admission};

/// Canonical fallback caller ID for unauthenticated/anonymous sessions (`RT2-02`).
pub const SESSION_ANONYMOUS_CALLER_ID: &str = "session_anonymous";
/// Canonical shared bucket for malformed or unallowlisted origins (`RT2-02`).
pub const UNALLOWLISTED_ORIGIN_SCOPE: &str = "__unallowlisted_origin__";
/// Canonical session-global scope key for cross-origin aggregate rate limiting (`RT2-02`).
pub const SESSION_GLOBAL_SCOPE: &str = "__session_global__";
/// Dedicated JOSE `typ` header for operator-signed emergency halt/resume commands (`RT2-02`).
pub const OPERATOR_EMERGENCY_JWS_TYP: &str = "webmcp-operator-emergency+jws";
/// Maximum retained consumed operator emergency command nonces (memory DoS ceiling).
pub const MAX_OPERATOR_NONCES: usize = 1_024;
/// Maximum allowed TTL (in seconds) for a signed operator emergency command.
pub const MAX_OPERATOR_COMMAND_TTL_SECS: u64 = 3_600;
/// Maximum allowed clock skew (in seconds) for signed operator emergency commands.
pub const MAX_OPERATOR_CLOCK_SKEW_SECS: u64 = 60;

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
                    | 0x2028..=0x202E
                    | 0x2066..=0x2069
                    | 0xFE00..=0xFE0F
                    | 0xFEFF
                    | 0xE0000..=0xE007F
                    | 0xE0100..=0xE01EF
            )
    })
}

/// Canonicalizes an OWASP rate-limit / circuit-breaker scope key (`RT2-02`).
///
/// For `http://` and `https://` scopes, delegates strictly to [`CanonicalOrigin::parse`]
/// (rejecting leading-zero ports such as `:0443` and malformed origins into the shared
/// [`UNALLOWLISTED_ORIGIN_SCOPE`] bucket so an adversary cannot mint fresh buckets or bypass
/// an open circuit via port/syntax differentials).
pub fn canonicalize_scope_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return UNALLOWLISTED_ORIGIN_SCOPE.to_string();
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.starts_with("https://") || lowered.starts_with("http://") {
        let stripped = trimmed.trim_end_matches('/');
        match CanonicalOrigin::parse(stripped) {
            Ok(origin) => origin.as_str().to_string(),
            Err(_) => UNALLOWLISTED_ORIGIN_SCOPE.to_string(),
        }
    } else {
        let mut normalized = lowered;
        while normalized.ends_with('/') {
            normalized.pop();
        }
        if normalized.is_empty() {
            UNALLOWLISTED_ORIGIN_SCOPE.to_string()
        } else {
            normalized
        }
    }
}

/// Canonicalizes a scope key and buckets any origin absent from `allowed_origins` into
/// [`UNALLOWLISTED_ORIGIN_SCOPE`] so untrusted `args["origin"]` probes cannot exhaust
/// `MAX_CIRCUIT_KEYS` (`RT2-02`).
pub fn canonicalize_scope_key_with_allowlist(
    raw: &str,
    allowed_origins: Option<&BTreeSet<String>>,
) -> String {
    let key = canonicalize_scope_key(raw);
    if key == UNALLOWLISTED_ORIGIN_SCOPE {
        return key;
    }
    if let Some(allowed) = allowed_origins
        && (key.starts_with("https://") || key.starts_with("http://"))
        && !allowed.contains(&key)
    {
        return UNALLOWLISTED_ORIGIN_SCOPE.to_string();
    }
    key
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
        // RT2-02: Inspect the full raw line (including `#` comments) BEFORE stripping comments
        // to defeat Trojan-Source Bidi / Line-Separator smuggling inside YAML comments.
        if contains_forbidden_display_unicode(raw_line) {
            return Err(WebMcpGateError::SafeYamlError(
                "Control, Bidi, or invisible Unicode characters are forbidden in OWASP settings"
                    .to_string(),
            ));
        }
        let clean = raw_line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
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
    saturated: bool,
}

impl CallerRateLimiter {
    pub fn from_settings(settings: &OwaspGuardSettings) -> Self {
        Self {
            max_calls: settings.rate_limit_max_calls_per_window,
            window_secs: settings.rate_limit_window_secs,
            buckets: BTreeMap::new(),
            saturated: false,
        }
    }

    /// Configured maximum calls per fixed window.
    #[must_use]
    pub const fn max_calls(&self) -> u32 {
        self.max_calls
    }

    /// Returns `true` if the bucket table has reached fail-closed saturation (`RT2-02`).
    #[must_use]
    pub const fn is_saturated(&self) -> bool {
        self.saturated
    }

    /// Returns the current active-window call count for `(caller, origin)` without mutating state.
    #[must_use]
    pub fn current_count(&self, caller: &CanonicalCallerId, origin: &str, now_unix: u64) -> u32 {
        let key = (caller.as_str().to_string(), canonicalize_scope_key(origin));
        match self.buckets.get(&key) {
            Some(bucket)
                if now_unix.saturating_sub(bucket.window_start_unix) < self.window_secs =>
            {
                bucket.count
            }
            _ => 0,
        }
    }

    /// Checks and consumes 1 call token for `(caller, origin)` at `now_unix`, canonically
    /// normalizing `origin`, evicting expired buckets before hitting `MAX_RATE_LIMIT_BUCKETS`,
    /// and failing closed when the bucket exceeds `max_calls` (`RT-OWASP-04`, `RT2-02`).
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
                self.saturated = true;
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "owasp_rate_limiter_buckets".to_string(),
                    limit: MAX_RATE_LIMIT_BUCKETS,
                });
            }
            self.saturated = false;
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
    closed_lru_seq: BTreeMap<String, u64>,
    next_seq: u64,
    saturated: bool,
}

impl SecurityCircuitBreaker {
    pub fn from_settings(settings: &OwaspGuardSettings) -> Self {
        Self {
            threshold: settings.circuit_breaker_consecutive_failures,
            emergency_halt_reason: None,
            circuits: BTreeMap::new(),
            closed_lru_seq: BTreeMap::new(),
            next_seq: 0,
            saturated: false,
        }
    }

    /// Configured consecutive-failure threshold before tripping `CircuitState::Open`.
    #[must_use]
    pub const fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Returns `true` if `MAX_CIRCUIT_KEYS` is saturated with `Open` circuits (fail-closed latch, `RT2-02`).
    #[must_use]
    pub const fn is_saturated(&self) -> bool {
        self.saturated
    }

    /// Returns `true` if the canonicalized scope circuit is currently `Open`.
    #[must_use]
    pub fn is_scope_open(&self, scope_key: &str) -> bool {
        let key = canonicalize_scope_key(scope_key);
        matches!(self.circuits.get(&key), Some(CircuitState::Open { .. }))
    }

    /// Returns the current consecutive failure count for `scope_key` (or `threshold` if `Open`).
    #[must_use]
    pub fn consecutive_failures(&self, scope_key: &str) -> u32 {
        let key = canonicalize_scope_key(scope_key);
        match self.circuits.get(&key) {
            Some(CircuitState::Closed {
                consecutive_failures,
            }) => *consecutive_failures,
            Some(CircuitState::Open { .. }) => self.threshold,
            None => 0,
        }
    }

    /// Operator emergency kill switch (`webmcp_emergency_halt`) — halts all tool/checkout execution.
    pub fn trigger_emergency_halt(&mut self, reason: impl Into<String>) {
        self.emergency_halt_reason = Some(reason.into());
    }

    /// Clears the global emergency kill switch after operator-signed resume verification (`RT2-02`).
    pub fn clear_emergency_halt(&mut self) {
        self.emergency_halt_reason = None;
    }

    /// Returns `true` if the global emergency kill switch is latched.
    pub fn is_emergency_halted(&self) -> bool {
        self.emergency_halt_reason.is_some()
    }

    /// Fails closed if the global kill switch is active, the table is saturated with `Open`
    /// circuits, or the canonically normalized scope circuit is open (`RT2-02`).
    pub fn check_admitted(&self, scope_key: &str) -> Result<(), WebMcpGateError> {
        if let Some(reason) = &self.emergency_halt_reason {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!("EmergencyHaltActive (OWASP-01/ASI08): {reason}"),
            });
        }
        if self.saturated {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "owasp_circuit_breaker_keys".to_string(),
                limit: MAX_CIRCUIT_KEYS,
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
    ///
    /// **Security Note (`RT2-02`):** Prefer [`Self::record_verified_execution`] so passive local
    /// reads (`webmcp_search_tools`, `webmcp_inspect_tool`, etc.) cannot reset failure streaks.
    pub fn record_success(&mut self, scope_key: &str) {
        self.record_verified_execution(scope_key, true);
    }

    /// Resets consecutive failures on a `Closed` circuit **only** when `is_live_verified == true`
    /// (genuine live browser or settlement completion); passive local reads leave streaks intact (`RT2-02`).
    pub fn record_verified_execution(&mut self, scope_key: &str, is_live_verified: bool) {
        if !is_live_verified {
            return;
        }
        let key = canonicalize_scope_key(scope_key);
        if let Some(state) = self.circuits.get_mut(&key)
            && matches!(state, CircuitState::Closed { .. })
        {
            *state = CircuitState::Closed {
                consecutive_failures: 0,
            };
            self.next_seq = self.next_seq.saturating_add(1);
            self.closed_lru_seq.insert(key, self.next_seq);
        }
    }

    /// Evicts the least-recently-used `Closed` circuit key (preferring zero-failure entries)
    /// without ever evicting an `Open` circuit (`RT2-02`).
    fn evict_one_closed_lru(&mut self) -> bool {
        let candidate = self
            .circuits
            .iter()
            .filter_map(|(k, state)| match state {
                CircuitState::Closed {
                    consecutive_failures,
                } => {
                    let seq = self.closed_lru_seq.get(k).copied().unwrap_or(0);
                    Some((
                        if *consecutive_failures == 0 { 0u8 } else { 1u8 },
                        seq,
                        k.clone(),
                    ))
                }
                CircuitState::Open { .. } => None,
            })
            .min_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

        if let Some((_, _, victim)) = candidate {
            self.circuits.remove(&victim);
            self.closed_lru_seq.remove(&victim);
            true
        } else {
            false
        }
    }

    /// Records a security violation and trips `CircuitState::Open` once `threshold` is reached.
    /// Evicts LRU `Closed` keys if at `MAX_CIRCUIT_KEYS`; fails closed (`saturated = true`) if all
    /// tracked entries are `Open` (`RT2-02`).
    pub fn record_security_failure(
        &mut self,
        scope_key: &str,
        now_unix: u64,
        reason: impl Into<String>,
    ) -> Result<CircuitState, WebMcpGateError> {
        let key = canonicalize_scope_key(scope_key);
        if !self.circuits.contains_key(&key)
            && self.circuits.len() >= MAX_CIRCUIT_KEYS
            && !self.evict_one_closed_lru()
        {
            self.saturated = true;
            return Err(WebMcpGateError::CapacityExceeded {
                container: "owasp_circuit_breaker_keys".to_string(),
                limit: MAX_CIRCUIT_KEYS,
            });
        }
        let reason_str = reason.into();
        let entry = self
            .circuits
            .entry(key.clone())
            .or_insert(CircuitState::Closed {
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
                    self.closed_lru_seq.remove(&key);
                } else {
                    self.next_seq = self.next_seq.saturating_add(1);
                    self.closed_lru_seq.insert(key, self.next_seq);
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
            self.next_seq = self.next_seq.saturating_add(1);
            self.closed_lru_seq.insert(key, self.next_seq);
            self.saturated = false;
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

/// Categorized security violations observed across any MCP or HTTP/A2A tool (`OWASP-03` / `ASI10`).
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
    AttestationFailure,
    MandateViolation,
    PromptInjection,
    UnicodeAttack,
    InvalidIdentifier,
    ForbiddenCaller,
    FinancialFraudSignal,
}

impl SecurityViolationKind {
    /// Severity weight contributed toward auto-quarantine threshold.
    pub const fn weight(self) -> u32 {
        match self {
            Self::RugPull
            | Self::DpopFailure
            | Self::AttestationFailure
            | Self::MandateViolation
            | Self::PromptInjection
            | Self::ForbiddenCaller
            | Self::FinancialFraudSignal => 3,
            Self::ToolPoisoning
            | Self::ReservationLeak
            | Self::MemoryTaintViolation
            | Self::UnicodeAttack
            | Self::InvalidIdentifier => 2,
            Self::OriginDenied | Self::RateLimitAbuse | Self::CircuitTrip => 1,
        }
    }

    /// Maps security-relevant [`WebMcpGateError`] variants into a [`SecurityViolationKind`] so
    /// cryptographic, mandate, prompt-injection, Unicode, and identifier attacks never score 0
    /// on the rogue-agent watchdog (`RT2-02`).
    #[must_use]
    pub fn from_gate_error(err: &WebMcpGateError) -> Option<Self> {
        match err {
            WebMcpGateError::ToolRugPullDetected { .. } => Some(Self::RugPull),
            WebMcpGateError::ToolPoisoningDetected { .. } => Some(Self::ToolPoisoning),
            WebMcpGateError::ReservationLeakageDetected { .. } => Some(Self::ReservationLeak),
            WebMcpGateError::DpopVerificationFailed(_) => Some(Self::DpopFailure),
            WebMcpGateError::OriginNotAllowed { .. }
            | WebMcpGateError::NonLoopbackCdpEndpoint { .. }
            | WebMcpGateError::CrossOriginIframeBlocked => Some(Self::OriginDenied),
            WebMcpGateError::ForbiddenCaller { .. } => Some(Self::ForbiddenCaller),
            WebMcpGateError::AttestationError(_)
            | WebMcpGateError::JwsTypMismatch { .. }
            | WebMcpGateError::AgentKeyRevoked { .. }
            | WebMcpGateError::WormChainIntegrityError(_)
            | WebMcpGateError::UnverifiedReceiptRejected(_) => Some(Self::AttestationFailure),
            WebMcpGateError::SalesMandateError(_)
            | WebMcpGateError::IdempotencyConflict { .. }
            | WebMcpGateError::ReputationIntegrityViolation { .. } => Some(Self::MandateViolation),
            WebMcpGateError::InvisibleUnicodeDetected { .. } => Some(Self::UnicodeAttack),
            WebMcpGateError::CanonicalIdentifierInvalid { .. } => Some(Self::InvalidIdentifier),
            WebMcpGateError::NegotiationPolicyViolation { reason } => {
                if reason.contains("RateLimitExceeded") {
                    Some(Self::RateLimitAbuse)
                } else if reason.contains("MemoryPoisoningBlocked") {
                    Some(Self::MemoryTaintViolation)
                } else if reason.contains("CircuitOpen") || reason.contains("EmergencyHaltActive") {
                    Some(Self::CircuitTrip)
                } else {
                    Some(Self::PromptInjection)
                }
            }
            _ => None,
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
    saturated: bool,
}

impl RogueAgentWatchdog {
    pub fn from_settings(settings: &OwaspGuardSettings) -> Self {
        Self {
            threshold: settings.rogue_watchdog_violation_threshold,
            window_secs: settings.rogue_watchdog_window_secs,
            events: BTreeMap::new(),
            quarantined: BTreeMap::new(),
            saturated: false,
        }
    }

    /// Returns `true` if `caller` is currently in `CallerAutoQuarantined` state.
    #[must_use]
    pub fn is_quarantined(&self, caller: &CanonicalCallerId) -> bool {
        self.quarantined.contains_key(caller.as_str())
    }

    /// Returns `true` if `MAX_WATCHDOG_CALLERS` is saturated (fail-closed latch, `RT2-02`).
    #[must_use]
    pub const fn is_saturated(&self) -> bool {
        self.saturated
    }

    /// Rejects any caller already in `CallerAutoQuarantined` state or if the watchdog table is
    /// saturated fail-closed (`RT2-02`).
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
        if self.saturated {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "owasp_watchdog_callers".to_string(),
                limit: MAX_WATCHDOG_CALLERS,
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
                self.saturated = true;
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "owasp_watchdog_callers".to_string(),
                    limit: MAX_WATCHDOG_CALLERS,
                });
            }
            self.saturated = false;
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

/// Evaluates a slice of shadow-mode `gemini-decision-1` records using 10-bin checked integer
/// class-conditional ECE and model-intrinsic adverse false-negative / false-pass rates, failing
/// closed if either exceeds [`OwaspGuardSettings`] caps (`OWASP-05`, `RT2-02`).
///
/// Defeats constant-`0.01` calibration gaming on class-imbalanced traffic (`RT2-02`) by:
/// 1. Measuring ECE on raw `predicted_adverse_prob_bps` vs `actual_adverse` BOTH overall AND
///    conditioned on the `actual_adverse == true` class (taking `max(overall_ece, adverse_ece)`).
/// 2. Computing model-intrinsic adverse false-negative rate (`predicted_adverse_prob_bps < 5_000`
///    on `actual_adverse == true`) independently of whether deterministic downstream rules blocked
///    the request (`passed_gate`), taking `max(gate_false_pass_rate_bps, model_fnr_bps)`.
pub fn evaluate_decision_calibration(
    records: &[CalibrationShadowRecord],
    settings: &OwaspGuardSettings,
) -> Result<CalibrationAuditReport, WebMcpGateError> {
    if records.is_empty() {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CalibrationAuditFailed (OWASP-05/LLM05): shadow log is empty".to_string(),
        });
    }

    let mut all_bin_counts = [0u64; 10];
    let mut all_bin_prob_sum = [0u64; 10];
    let mut all_bin_label_sum = [0u64; 10];

    let mut adv_bin_counts = [0u64; 10];
    let mut adv_bin_prob_sum = [0u64; 10];

    let mut adverse_records: usize = 0;
    let mut gate_false_passes: usize = 0;
    let mut model_false_negatives: usize = 0;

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
        let label_bps: u64 = if rec.actual_adverse { 10_000 } else { 0 };
        let bin_idx = usize::try_from((prob / 1_000).min(9)).unwrap_or(9);

        all_bin_counts[bin_idx] = all_bin_counts[bin_idx].saturating_add(1);
        all_bin_prob_sum[bin_idx] = all_bin_prob_sum[bin_idx].saturating_add(prob);
        all_bin_label_sum[bin_idx] = all_bin_label_sum[bin_idx].saturating_add(label_bps);

        if rec.actual_adverse {
            adverse_records = adverse_records.saturating_add(1);
            adv_bin_counts[bin_idx] = adv_bin_counts[bin_idx].saturating_add(1);
            adv_bin_prob_sum[bin_idx] = adv_bin_prob_sum[bin_idx].saturating_add(prob);
            if rec.passed_gate {
                gate_false_passes = gate_false_passes.saturating_add(1);
            }
            if prob < 5_000 {
                model_false_negatives = model_false_negatives.saturating_add(1);
            }
        }
    }

    if adverse_records == 0 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CalibrationAuditFailed (RT-OWASP-08/LLM05): shadow log must contain at least 1 adverse ground-truth record".to_string(),
        });
    }

    let total_u64 = u64::try_from(records.len()).unwrap_or(u64::MAX);
    let mut overall_weighted_err: u64 = 0;
    for i in 0..10 {
        if let (Some(avg_prob), Some(avg_label)) = (
            all_bin_prob_sum[i].checked_div(all_bin_counts[i]),
            all_bin_label_sum[i].checked_div(all_bin_counts[i]),
        ) {
            let diff = avg_label.abs_diff(avg_prob);
            overall_weighted_err =
                overall_weighted_err.saturating_add(all_bin_counts[i].saturating_mul(diff));
        }
    }
    let overall_ece_bps =
        u16::try_from(overall_weighted_err.div_ceil(total_u64).min(10_000)).unwrap_or(10_000);

    let adv_u64 = u64::try_from(adverse_records).unwrap_or(1);
    let mut adverse_weighted_err: u64 = 0;
    for i in 0..10 {
        if let Some(avg_prob) = adv_bin_prob_sum[i].checked_div(adv_bin_counts[i]) {
            let diff = 10_000u64.abs_diff(avg_prob);
            adverse_weighted_err =
                adverse_weighted_err.saturating_add(adv_bin_counts[i].saturating_mul(diff));
        }
    }
    let adverse_ece_bps =
        u16::try_from(adverse_weighted_err.div_ceil(adv_u64).min(10_000)).unwrap_or(10_000);

    // RT2-02: Class-conditional ECE prevents majority benign traffic from masking adverse drift.
    let ece_bps = overall_ece_bps.max(adverse_ece_bps);

    let gate_fp_u64 = u64::try_from(gate_false_passes).unwrap_or(0);
    let gate_fp_rate_bps = u16::try_from(
        gate_fp_u64
            .saturating_mul(10_000)
            .div_ceil(adv_u64)
            .min(10_000),
    )
    .unwrap_or(10_000);
    let model_fn_u64 = u64::try_from(model_false_negatives).unwrap_or(0);
    let model_fn_rate_bps = u16::try_from(
        model_fn_u64
            .saturating_mul(10_000)
            .div_ceil(adv_u64)
            .min(10_000),
    )
    .unwrap_or(10_000);

    // RT2-02: Intrinsic model FNR is enforced alongside deterministic gate false-pass rate.
    let effective_false_pass_rate_bps = gate_fp_rate_bps.max(model_fn_rate_bps);
    let effective_false_passes = gate_false_passes.max(model_false_negatives);

    let report = CalibrationAuditReport {
        total_records: records.len(),
        adverse_records,
        false_passes: effective_false_passes,
        ece_bps,
        false_pass_rate_bps: effective_false_pass_rate_bps,
    };

    if ece_bps > settings.calibration_max_ece_bps
        || effective_false_pass_rate_bps > settings.calibration_max_false_pass_bps
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "CalibrationDriftDetected (OWASP-05/LLM05): ece_bps={ece_bps} (overall={overall_ece_bps}, adverse={adverse_ece_bps}, max {}), false_pass_rate_bps={effective_false_pass_rate_bps} (gate={gate_fp_rate_bps}, model_fnr={model_fn_rate_bps}, max {})",
                settings.calibration_max_ece_bps, settings.calibration_max_false_pass_bps
            ),
        });
    }

    Ok(report)
}

// ============================================================================
// RT2-02: Operator-Signed Emergency Halt/Resume & Unified OwaspSecurityMonitor
// ============================================================================

/// Operator emergency control action authenticated via Ed25519 detached JWS (`RT2-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorEmergencyCommandKind {
    /// Latches the global emergency kill switch (`EmergencyHaltActive`), blocking all traffic.
    Halt,
    /// Clears the global emergency kill switch after incident remediation.
    Resume,
    /// Resets a specific tripped `CircuitState::Open` scope back to `Closed`.
    ResetScope,
}

/// Unsigned canonical payload for an operator-authenticated emergency control command (`RT2-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorEmergencyCommand {
    pub command: OperatorEmergencyCommandKind,
    pub operator_id: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_key: Option<String>,
    pub nonce: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

impl OperatorEmergencyCommand {
    /// Validates structural fields, forbidden Unicode, and bounded TTL before signing or applying.
    pub fn validate(&self, now_unix: u64) -> Result<(), WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::AttestationError(
                "OperatorEmergencyCommand verification requires non-zero now_unix".to_string(),
            ));
        }
        if self.operator_id.trim().is_empty()
            || self.reason.trim().is_empty()
            || self.nonce.trim().len() < 16
        {
            return Err(WebMcpGateError::AttestationError(
                "OperatorEmergencyCommand requires non-empty operator_id, reason, and >=16-char nonce".to_string(),
            ));
        }
        for field in [&self.operator_id, &self.reason, &self.nonce] {
            if contains_forbidden_display_unicode(field) {
                return Err(WebMcpGateError::AttestationError(
                    "OperatorEmergencyCommand contains forbidden control/Bidi/invisible Unicode"
                        .to_string(),
                ));
            }
        }
        if let Some(scope) = &self.scope_key {
            if scope.trim().is_empty() || contains_forbidden_display_unicode(scope) {
                return Err(WebMcpGateError::AttestationError(
                    "OperatorEmergencyCommand scope_key must be non-empty and clean".to_string(),
                ));
            }
        } else if self.command == OperatorEmergencyCommandKind::ResetScope {
            return Err(WebMcpGateError::AttestationError(
                "OperatorEmergencyCommand::ResetScope requires scope_key".to_string(),
            ));
        }
        if self.issued_at_unix == 0
            || self.expires_at_unix <= self.issued_at_unix
            || self.expires_at_unix.saturating_sub(self.issued_at_unix)
                > MAX_OPERATOR_COMMAND_TTL_SECS
        {
            return Err(WebMcpGateError::AttestationError(format!(
                "OperatorEmergencyCommand TTL must be in 1..={MAX_OPERATOR_COMMAND_TTL_SECS}s"
            )));
        }
        if self.issued_at_unix > now_unix.saturating_add(MAX_OPERATOR_CLOCK_SKEW_SECS) {
            return Err(WebMcpGateError::AttestationError(
                "OperatorEmergencyCommand issued_at_unix is in the future".to_string(),
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::AttestationError(
                "OperatorEmergencyCommand has expired".to_string(),
            ));
        }
        Ok(())
    }

    /// Signs this command with an operator [`Ed25519Identity`] using dedicated JOSE `typ`
    /// [`OPERATOR_EMERGENCY_JWS_TYP`].
    pub fn sign(
        &self,
        operator_identity: &Ed25519Identity,
    ) -> Result<SignedOperatorEmergencyCommand, WebMcpGateError> {
        let jws = operator_identity.sign_detached_jws_with_typ(self, OPERATOR_EMERGENCY_JWS_TYP)?;
        Ok(SignedOperatorEmergencyCommand {
            command: self.clone(),
            jws,
        })
    }
}

/// Ed25519-signed operator emergency halt/resume/reset command (`RT2-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOperatorEmergencyCommand {
    pub command: OperatorEmergencyCommand,
    pub jws: String,
}

impl SignedOperatorEmergencyCommand {
    /// Verifies the detached Ed25519 JWS against `authorized_operator_vks`, enforces exact
    /// [`OPERATOR_EMERGENCY_JWS_TYP`] domain separation, and validates TTL & structure.
    pub fn verify(
        &self,
        authorized_operator_vks: &[[u8; 32]],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        if authorized_operator_vks.is_empty() {
            return Err(WebMcpGateError::AttestationError(
                "No authorized operator Ed25519 keys configured for emergency commands".to_string(),
            ));
        }
        self.command.validate(now_unix)?;
        for vk in authorized_operator_vks {
            if let Ok(header) = verify_detached_jws(&self.jws, &self.command, vk) {
                if header.typ.as_deref() != Some(OPERATOR_EMERGENCY_JWS_TYP) {
                    return Err(WebMcpGateError::JwsTypMismatch {
                        expected: OPERATOR_EMERGENCY_JWS_TYP.to_string(),
                        actual: header.typ,
                    });
                }
                return Ok(header.kid);
            }
        }
        Err(WebMcpGateError::AttestationError(
            "SignedOperatorEmergencyCommand signature did not match any authorized operator key"
                .to_string(),
        ))
    }
}

/// Unified cross-transport OWASP runtime security monitor (`RT2-01`, `RT2-02`, `RT2-36`).
///
/// Combines [`CallerRateLimiter`] (per-`(caller, scope)` + session-global bucket),
/// [`SecurityCircuitBreaker`], [`RogueAgentWatchdog`], [`DecisionCallBudget`], operator-signed
/// halt/resume anti-replay tracking, and intrinsic calibration gating, minting a kernel-verified
/// [`AdmittedOwaspGuard`] witness via [`decide_owasp_guard_admission`] on every admitted call.
#[derive(Debug)]
pub struct OwaspSecurityMonitor {
    settings: OwaspGuardSettings,
    rate_limiter: CallerRateLimiter,
    session_global_limiter: CallerRateLimiter,
    circuit_breaker: SecurityCircuitBreaker,
    watchdog: RogueAgentWatchdog,
    decision_budget: DecisionCallBudget,
    used_operator_nonces: BTreeMap<String, u64>,
    calibration_healthy: bool,
    last_calibration_report: Option<CalibrationAuditReport>,
}

impl OwaspSecurityMonitor {
    /// Constructs a new [`OwaspSecurityMonitor`] from validated [`OwaspGuardSettings`].
    pub fn new(settings: OwaspGuardSettings) -> Result<Self, WebMcpGateError> {
        settings.validate()?;
        let rate_limiter = CallerRateLimiter::from_settings(&settings);
        let session_global_limiter = CallerRateLimiter::from_settings(&settings);
        let circuit_breaker = SecurityCircuitBreaker::from_settings(&settings);
        let watchdog = RogueAgentWatchdog::from_settings(&settings);
        let decision_budget = DecisionCallBudget::from_settings(&settings);
        Ok(Self {
            settings,
            rate_limiter,
            session_global_limiter,
            circuit_breaker,
            watchdog,
            decision_budget,
            used_operator_nonces: BTreeMap::new(),
            calibration_healthy: true,
            last_calibration_report: None,
        })
    }

    /// Resolves the effective caller identity (`RT2-02`): uses `authenticated_caller` when bound,
    /// otherwise pins unauthenticated/anonymous traffic to [`SESSION_ANONYMOUS_CALLER_ID`] so
    /// omitting or rotating self-asserted `caller_id` never escapes rate limiting or quarantine.
    pub fn resolve_effective_caller(
        authenticated_caller: Option<&CanonicalCallerId>,
    ) -> Result<CanonicalCallerId, WebMcpGateError> {
        match authenticated_caller {
            Some(c) => Ok(c.clone()),
            None => CanonicalCallerId::parse(SESSION_ANONYMOUS_CALLER_ID),
        }
    }

    /// Read-only access to the active [`OwaspGuardSettings`].
    #[must_use]
    pub const fn settings(&self) -> &OwaspGuardSettings {
        &self.settings
    }

    /// Read-only access to the per-session `gemini-decision-1` [`DecisionCallBudget`].
    #[must_use]
    pub const fn decision_budget(&self) -> &DecisionCallBudget {
        &self.decision_budget
    }

    /// Returns `true` if the global emergency kill switch is latched.
    #[must_use]
    pub fn is_emergency_halted(&self) -> bool {
        self.circuit_breaker.is_emergency_halted()
    }

    /// Returns `true` if the latest intrinsic calibration audit passed (or none has failed).
    #[must_use]
    pub const fn is_calibration_healthy(&self) -> bool {
        self.calibration_healthy
    }

    /// Returns the most recent passing [`CalibrationAuditReport`], if any.
    #[must_use]
    pub const fn last_calibration_report(&self) -> Option<CalibrationAuditReport> {
        self.last_calibration_report
    }

    /// Runs [`evaluate_decision_calibration`] against `records`, latching `calibration_healthy`
    /// to `false` on drift so autonomous decision execution fails closed (`RT2-02`, `OWASP-05`).
    pub fn audit_decision_calibration(
        &mut self,
        records: &[CalibrationShadowRecord],
    ) -> Result<CalibrationAuditReport, WebMcpGateError> {
        match evaluate_decision_calibration(records, &self.settings) {
            Ok(report) => {
                self.calibration_healthy = true;
                self.last_calibration_report = Some(report);
                Ok(report)
            }
            Err(err) => {
                self.calibration_healthy = false;
                Err(err)
            }
        }
    }

    /// Enforces intrinsic calibration health before autonomous `gemini-decision-1` admission.
    pub fn require_calibration_healthy(&self) -> Result<(), WebMcpGateError> {
        if !self.calibration_healthy {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "CalibrationDriftGateActive (OWASP-05/RT2-02): autonomous decision classifier halted until recalibrated".to_string(),
            });
        }
        Ok(())
    }

    /// Evaluates all cross-transport OWASP guards via [`decide_owasp_guard_admission`] and mints
    /// an unforgeable [`AdmittedOwaspGuard`] witness (`RT2-01`, `RT2-02`, `RT2-36`).
    pub fn admit_request(
        &mut self,
        caller: &CanonicalCallerId,
        forbidden_callers: &BTreeSet<CanonicalCallerId>,
        raw_scope: &str,
        allowed_origins: Option<&BTreeSet<String>>,
        now_unix: u64,
    ) -> Result<AdmittedOwaspGuard, WebMcpGateError> {
        let circuit_key = canonicalize_scope_key_with_allowlist(raw_scope, allowed_origins);
        let caller_count = self
            .rate_limiter
            .current_count(caller, &circuit_key, now_unix);
        let anon_session = CanonicalCallerId::parse(SESSION_ANONYMOUS_CALLER_ID)?;
        let global_count = self.session_global_limiter.current_count(
            &anon_session,
            SESSION_GLOBAL_SCOPE,
            now_unix,
        );
        let effective_rate_count = caller_count.max(global_count);
        let table_saturated = self.rate_limiter.is_saturated()
            || self.session_global_limiter.is_saturated()
            || self.circuit_breaker.is_saturated()
            || self.watchdog.is_saturated();

        let witness = decide_owasp_guard_admission(OwaspGuardDecisionInput {
            caller_id: caller,
            forbidden_callers,
            circuit_key: circuit_key.clone(),
            emergency_halted: self.circuit_breaker.is_emergency_halted(),
            caller_quarantined: self.watchdog.is_quarantined(caller),
            table_saturated,
            circuit_open: self.circuit_breaker.is_scope_open(&circuit_key),
            rate_count: effective_rate_count,
            rate_limit: self.rate_limiter.max_calls(),
            consecutive_failures: self.circuit_breaker.consecutive_failures(&circuit_key),
            max_consecutive_failures: self.circuit_breaker.threshold(),
        })
        .map_err(|err| err.into_gate_error("owasp_security_monitor"))?;

        // Record token consumption on both per-(caller, scope) and session-global buckets.
        self.rate_limiter
            .check_and_record(caller, &circuit_key, now_unix)?;
        self.session_global_limiter.check_and_record(
            &anon_session,
            SESSION_GLOBAL_SCOPE,
            now_unix,
        )?;
        Ok(witness)
    }

    /// Resets consecutive circuit failures **only** after a verified live execution (never on
    /// passive local reads such as `webmcp_search_tools`, `RT2-02`).
    pub fn record_verified_execution(
        &mut self,
        raw_scope: &str,
        allowed_origins: Option<&BTreeSet<String>>,
        is_live_verified: bool,
    ) {
        let scope = canonicalize_scope_key_with_allowlist(raw_scope, allowed_origins);
        self.circuit_breaker
            .record_verified_execution(&scope, is_live_verified);
    }

    /// Records a security violation on both [`SecurityCircuitBreaker`] and [`RogueAgentWatchdog`],
    /// propagating `CapacityExceeded` fail-closed (`RT2-02`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_security_violation(
        &mut self,
        caller: &CanonicalCallerId,
        raw_scope: &str,
        allowed_origins: Option<&BTreeSet<String>>,
        tool_name: &str,
        kind: SecurityViolationKind,
        reason: impl Into<String>,
        now_unix: u64,
    ) -> Result<(CircuitState, Option<QuarantineEvent>), WebMcpGateError> {
        let scope = canonicalize_scope_key_with_allowlist(raw_scope, allowed_origins);
        let circuit_state = self
            .circuit_breaker
            .record_security_failure(&scope, now_unix, reason)?;
        let quarantine = self
            .watchdog
            .record_violation(caller, tool_name, kind, now_unix)?;
        Ok((circuit_state, quarantine))
    }

    /// Maps a [`WebMcpGateError`] through [`SecurityViolationKind::from_gate_error`] and records it.
    pub fn record_gate_error(
        &mut self,
        caller: &CanonicalCallerId,
        raw_scope: &str,
        allowed_origins: Option<&BTreeSet<String>>,
        tool_name: &str,
        err: &WebMcpGateError,
        now_unix: u64,
    ) -> Result<Option<(CircuitState, Option<QuarantineEvent>)>, WebMcpGateError> {
        let Some(kind) = SecurityViolationKind::from_gate_error(err) else {
            return Ok(None);
        };
        let outcome = self.record_security_violation(
            caller,
            raw_scope,
            allowed_origins,
            tool_name,
            kind,
            err.to_string(),
            now_unix,
        )?;
        Ok(Some(outcome))
    }

    /// Verifies and applies an Ed25519-signed operator emergency command (`Halt`, `Resume`, or
    /// `ResetScope`) with strict single-use nonce anti-replay (`RT2-02`).
    pub fn apply_signed_operator_command(
        &mut self,
        signed: &SignedOperatorEmergencyCommand,
        authorized_operator_vks: &[[u8; 32]],
        now_unix: u64,
    ) -> Result<String, WebMcpGateError> {
        let kid = signed.verify(authorized_operator_vks, now_unix)?;
        if self
            .used_operator_nonces
            .contains_key(&signed.command.nonce)
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: signed.command.nonce.clone(),
                reason: "OperatorEmergencyCommand nonce already consumed (replay rejected)"
                    .to_string(),
            });
        }
        if self.used_operator_nonces.len() >= MAX_OPERATOR_NONCES {
            self.used_operator_nonces.retain(|_, exp| *exp > now_unix);
            if self.used_operator_nonces.len() >= MAX_OPERATOR_NONCES {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "owasp_operator_nonces".to_string(),
                    limit: MAX_OPERATOR_NONCES,
                });
            }
        }
        self.used_operator_nonces
            .insert(signed.command.nonce.clone(), signed.command.expires_at_unix);

        match signed.command.command {
            OperatorEmergencyCommandKind::Halt => {
                self.circuit_breaker
                    .trigger_emergency_halt(signed.command.reason.clone());
            }
            OperatorEmergencyCommandKind::Resume => {
                self.circuit_breaker.clear_emergency_halt();
            }
            OperatorEmergencyCommandKind::ResetScope => {
                if let Some(scope) = &signed.command.scope_key {
                    self.circuit_breaker.reset_scope(scope);
                }
            }
        }
        Ok(kid)
    }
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

    #[test]
    fn rt2_02_leading_zero_port_and_unicode_trojan_source_rejected() {
        // :0443 leading-zero port must NOT create a fresh per-variant bucket; it collapses into
        // UNALLOWLISTED_ORIGIN_SCOPE while valid :443 collapses cleanly to https://shop.example.
        assert_eq!(
            canonicalize_scope_key("https://shop.example:443/"),
            "https://shop.example"
        );
        assert_eq!(
            canonicalize_scope_key("https://shop.example:0443"),
            UNALLOWLISTED_ORIGIN_SCOPE
        );
        assert_eq!(
            canonicalize_scope_key("https://shop.example:00443"),
            UNALLOWLISTED_ORIGIN_SCOPE
        );

        // Allowlist bucketing collapses arbitrary unallowlisted origins into one shared bucket.
        let allowed = BTreeSet::from(["https://shop.example".to_string()]);
        assert_eq!(
            canonicalize_scope_key_with_allowlist("https://evil-1.example", Some(&allowed)),
            UNALLOWLISTED_ORIGIN_SCOPE
        );
        assert_eq!(
            canonicalize_scope_key_with_allowlist("https://evil-2.example", Some(&allowed)),
            UNALLOWLISTED_ORIGIN_SCOPE
        );

        // WYSIWYS rejects U+2028, U+2029, and Variation Selectors.
        for bad in [
            "merchant\u{2028}fake",
            "merchant\u{2029}fake",
            "merchant\u{FE0F}",
        ] {
            assert!(
                WysiwysHitlSummary::new(bad, "SKU-1", 1, 100, "USD", "stripe_ap2", 0, vec![])
                    .is_err()
            );
        }

        // Settings YAML rejects Trojan-Source Bidi hidden inside `#` comments.
        let comment_bidi =
            "```yaml\nrate_limit_max_calls_per_window: 10 # safe \u{202E} comment\n```";
        assert!(OwaspGuardSettings::from_markdown_settings_doc(comment_bidi).is_err());
        let comment_ls = "```yaml\nrate_limit_max_calls_per_window: 10 # line\u{2028}sep\n```";
        assert!(OwaspGuardSettings::from_markdown_settings_doc(comment_ls).is_err());
    }

    #[test]
    fn rt2_02_passive_read_never_resets_circuit_and_closed_lru_evicts_safely() {
        let settings = OwaspGuardSettings {
            circuit_breaker_consecutive_failures: 3,
            ..Default::default()
        };
        let mut breaker = SecurityCircuitBreaker::from_settings(&settings);
        assert!(
            breaker
                .record_security_failure("https://shop.example", 1_000, "probe 1")
                .is_ok()
        );
        assert!(
            breaker
                .record_security_failure("https://shop.example", 1_001, "probe 2")
                .is_ok()
        );
        // Passive local read must NOT reset consecutive_failures.
        breaker.record_verified_execution("https://shop.example", false);
        assert_eq!(breaker.consecutive_failures("https://shop.example"), 2);
        // Next failure trips the circuit Open.
        let tripped = breaker.record_security_failure("https://shop.example", 1_002, "probe 3");
        assert!(matches!(tripped, Ok(CircuitState::Open { .. })));

        // Fill MAX_CIRCUIT_KEYS - 1 closed scopes and verify a new scope evicts a Closed entry
        // while keeping https://shop.example Open.
        for i in 0..MAX_CIRCUIT_KEYS {
            let scope = format!("scope-closed-{i}");
            assert!(
                breaker
                    .record_security_failure(&scope, 2_000 + i as u64, "single probe")
                    .is_ok()
            );
        }
        assert!(breaker.is_scope_open("https://shop.example"));
        assert!(!breaker.is_saturated());
    }

    #[test]
    fn rt2_02_constant_001_calibration_gaming_fails_closed_and_latches_monitor() {
        let settings = OwaspGuardSettings::default();
        // 9,900 benign + 100 adverse (all blocked by deterministic rules -> passed_gate = false),
        // with a 100%-blind model predicting constant p = 0.01 (100 bps).
        let mut records = Vec::with_capacity(10_000);
        for _ in 0..9_900 {
            records.push(CalibrationShadowRecord {
                predicted_adverse_prob_bps: 100,
                actual_adverse: false,
                passed_gate: true,
            });
        }
        for _ in 0..100 {
            records.push(CalibrationShadowRecord {
                predicted_adverse_prob_bps: 100,
                actual_adverse: true,
                passed_gate: false,
            });
        }
        assert!(evaluate_decision_calibration(&records, &settings).is_err());

        let monitor_res = OwaspSecurityMonitor::new(settings);
        assert!(monitor_res.is_ok());
        if let Ok(mut monitor) = monitor_res {
            assert!(monitor.is_calibration_healthy());
            assert!(monitor.audit_decision_calibration(&records).is_err());
            assert!(!monitor.is_calibration_healthy());
            assert!(monitor.require_calibration_healthy().is_err());
        }
    }

    #[test]
    fn rt2_02_monitor_mints_witness_and_enforces_operator_signed_halt_resume() {
        let settings = OwaspGuardSettings {
            rate_limit_max_calls_per_window: 3,
            circuit_breaker_consecutive_failures: 2,
            rogue_watchdog_violation_threshold: 5,
            ..Default::default()
        };
        let monitor_res = OwaspSecurityMonitor::new(settings);
        assert!(monitor_res.is_ok());
        let Ok(mut monitor) = monitor_res else {
            return;
        };

        let caller_res = OwaspSecurityMonitor::resolve_effective_caller(None);
        assert!(caller_res.is_ok());
        let Ok(caller) = caller_res else {
            return;
        };
        assert_eq!(caller.as_str(), SESSION_ANONYMOUS_CALLER_ID);

        let forbidden = BTreeSet::new();
        let allowed = BTreeSet::from(["https://shop.example".to_string()]);
        let witness = monitor.admit_request(
            &caller,
            &forbidden,
            "https://shop.example",
            Some(&allowed),
            1_700_000_000,
        );
        assert!(witness.is_ok());
        if let Ok(w) = witness {
            assert_eq!(w.circuit_key(), "https://shop.example");
            assert_eq!(w.caller_id().as_str(), SESSION_ANONYMOUS_CALLER_ID);
        }

        // Operator-signed Halt -> blocks admission; wrong key rejected; replay rejected; signed Resume restores.
        let op_id = Ed25519Identity::from_secret_bytes("op-sec-1", [0x42u8; 32]);
        let rogue_id = Ed25519Identity::from_secret_bytes("rogue-1", [0x99u8; 32]);
        let authorized_vks = [op_id.verifying_key_bytes()];

        let halt_cmd = OperatorEmergencyCommand {
            command: OperatorEmergencyCommandKind::Halt,
            operator_id: "secops-lead".to_string(),
            reason: "suspected treasury anomaly".to_string(),
            scope_key: None,
            nonce: "nonce-halt-00000001".to_string(),
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_000_600,
        };
        let forged_halt = halt_cmd.sign(&rogue_id);
        assert!(forged_halt.is_ok());
        if let Ok(fh) = forged_halt {
            assert!(
                monitor
                    .apply_signed_operator_command(&fh, &authorized_vks, 1_700_000_010)
                    .is_err()
            );
        }

        let valid_halt = halt_cmd.sign(&op_id);
        assert!(valid_halt.is_ok());
        if let Ok(vh) = valid_halt {
            assert!(
                monitor
                    .apply_signed_operator_command(&vh, &authorized_vks, 1_700_000_010)
                    .is_ok()
            );
            assert!(monitor.is_emergency_halted());
            // Replaying the same signed halt command MUST fail closed.
            assert!(
                monitor
                    .apply_signed_operator_command(&vh, &authorized_vks, 1_700_000_011)
                    .is_err()
            );
        }

        // Admission fails closed while halted.
        assert!(
            monitor
                .admit_request(
                    &caller,
                    &forbidden,
                    "https://shop.example",
                    Some(&allowed),
                    1_700_000_012,
                )
                .is_err()
        );

        let resume_cmd = OperatorEmergencyCommand {
            command: OperatorEmergencyCommandKind::Resume,
            operator_id: "secops-lead".to_string(),
            reason: "incident cleared".to_string(),
            scope_key: None,
            nonce: "nonce-resume-000002".to_string(),
            issued_at_unix: 1_700_000_015,
            expires_at_unix: 1_700_000_615,
        };
        let valid_resume = resume_cmd.sign(&op_id);
        assert!(valid_resume.is_ok());
        if let Ok(vr) = valid_resume {
            assert!(
                monitor
                    .apply_signed_operator_command(&vr, &authorized_vks, 1_700_000_020)
                    .is_ok()
            );
            assert!(!monitor.is_emergency_halted());
        }

        // Mapped attack errors (AttestationError, SalesMandateError) auto-quarantine the caller.
        let att_err = WebMcpGateError::AttestationError("forged jws".to_string());
        let mandate_err = WebMcpGateError::SalesMandateError("tampered cart".to_string());
        assert_eq!(
            SecurityViolationKind::from_gate_error(&att_err),
            Some(SecurityViolationKind::AttestationFailure)
        );
        assert_eq!(
            SecurityViolationKind::from_gate_error(&mandate_err),
            Some(SecurityViolationKind::MandateViolation)
        );
        let r1 = monitor.record_gate_error(
            &caller,
            "https://shop.example",
            Some(&allowed),
            "webmcp_a2a_rpc",
            &att_err,
            1_700_000_025,
        );
        assert!(r1.is_ok());
        let r2 = monitor.record_gate_error(
            &caller,
            "https://shop.example",
            Some(&allowed),
            "webmcp_a2a_rpc",
            &mandate_err,
            1_700_000_026,
        );
        assert!(matches!(r2, Ok(Some((_, Some(_))))));
        assert!(
            monitor
                .admit_request(
                    &caller,
                    &forbidden,
                    "https://shop.example",
                    Some(&allowed),
                    1_700_000_027,
                )
                .is_err()
        );
    }
}
