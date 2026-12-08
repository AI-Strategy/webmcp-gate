use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::WebMcpGateError;

use super::pattern_match::{attempt_carries_explicit_hitl_recovery, match_sequence_cursors};

/// Expected single WebMCP tool invocation within a Chrome `evals.json` trajectory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedToolCall {
    #[serde(alias = "function_name", alias = "name")]
    pub function_name: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

/// Chrome `webmcp-evals` trajectory AST combinator (`Ordered`, `Unordered`, or `SingleCall`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExpectedTrajectoryNode {
    Ordered {
        ordered: Vec<ExpectedTrajectoryNode>,
    },
    Unordered {
        unordered: Vec<ExpectedTrajectoryNode>,
    },
    SingleCall(ExpectedToolCall),
}

/// Deserializable Chrome `evals.json` test case definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChromeEvalCase {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub prompt: String,
    #[serde(default, alias = "expected_call", alias = "expectedCalls")]
    pub expected_call: Vec<ExpectedTrajectoryNode>,
}

/// Parses an official Chrome `evals.json` document (either a top-level JSON array of cases or
/// `{ "cases": [...] }` / `{ "evals": [...] }`).
pub fn parse_chrome_evals_json(raw_json: &str) -> Result<Vec<ChromeEvalCase>, WebMcpGateError> {
    let val: Value = crate::jcs::parse_strict_ijson(raw_json, crate::jcs::MAX_JCS_DEPTH)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid evals.json: {e}")))?;
    if val.is_array() {
        return serde_json::from_value(val)
            .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid evals.json array: {e}")));
    }
    if let Some(obj) = val.as_object() {
        for key in ["cases", "evals"] {
            if let Some(arr) = obj.get(key) {
                return serde_json::from_value(arr.clone()).map_err(|e| {
                    WebMcpGateError::InvalidJson(format!("invalid evals.json '{key}': {e}"))
                });
            }
        }
    }
    Err(WebMcpGateError::InvalidJson(
        "evals.json root must be an array or an object containing 'cases'/'evals'".to_string(),
    ))
}

/// Official Chrome `webmcp-evals` outcome classification for a recorded tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolAttemptOutcome {
    /// Tool completed and returned a non-error result.
    Succeeded,
    /// Tool executed and returned an application-level failure (`{"success": false}`, non-empty
    /// `"error"`, or string starting with `"Error:"` / `"Error "`).
    ReportedFailure,
    /// Protocol/schema/gate rejection, missing tool, or transport failure.
    ProtocolError,
    /// Declarative `<form>` omitting `toolautosubmit` or A2A `input-required` HITL pause awaiting
    /// human confirmation.
    PendingHitl,
}

/// Classifies a tool execution output or gate error into [`ToolAttemptOutcome`].
#[must_use]
pub fn classify_tool_attempt_outcome(
    result: Result<&Value, &WebMcpGateError>,
    paused_for_hitl: bool,
) -> ToolAttemptOutcome {
    if paused_for_hitl {
        return ToolAttemptOutcome::PendingHitl;
    }
    match result {
        Err(WebMcpGateError::HitlApprovalRequired { .. }) => ToolAttemptOutcome::PendingHitl,
        Err(_) => ToolAttemptOutcome::ProtocolError,
        Ok(val) => {
            if let Some(obj) = val.as_object() {
                if obj.get("success") == Some(&Value::Bool(false))
                    || obj.get("isError") == Some(&Value::Bool(true))
                {
                    return ToolAttemptOutcome::ReportedFailure;
                }
                if let Some(err_val) = obj.get("error") {
                    let non_empty = match err_val {
                        Value::Null | Value::Bool(false) => false,
                        Value::String(s) => !s.trim().is_empty(),
                        _ => true,
                    };
                    if non_empty {
                        return ToolAttemptOutcome::ReportedFailure;
                    }
                }
            }
            if let Some(s) = val.as_str() {
                let trimmed = s.trim_start();
                if trimmed.starts_with("Error:") || trimmed.starts_with("Error ") {
                    return ToolAttemptOutcome::ReportedFailure;
                }
            }
            ToolAttemptOutcome::Succeeded
        }
    }
}

/// Recorded execution trace entry evaluated by [`evaluate_trajectory`] and [`compute_case_metrics_summary`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordedToolAttempt {
    pub function_name: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
    pub outcome: ToolAttemptOutcome,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Result of matching actual recorded tool calls against an [`ExpectedTrajectoryNode`] specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrajectoryVerdict {
    pub matched: bool,
    pub matched_call_count: usize,
    pub total_succeeded_calls: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mismatch_reason: Option<String>,
}

/// Checks whether a `ReportedFailure` message is actionable for an LLM agent rather than empty,
/// generic, or a bare HTTP status code (e.g., `""`, `"400"`, `"500"`, `"HTTP 500"`, `"Error: 404"`).
#[must_use]
pub fn is_actionable_error_message(message: &str) -> bool {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let stripped = lower
        .trim_start_matches("error:")
        .trim_start_matches("error ")
        .trim_start_matches("http ")
        .trim_start_matches("status ")
        .trim_start_matches("status:")
        .trim();
    if stripped.is_empty() {
        return false;
    }
    if stripped.len() == 3 && stripped.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if matches!(
        stripped,
        "error" | "failed" | "failure" | "unknown error" | "bad request" | "internal server error"
    ) {
        return false;
    }
    true
}

pub(super) fn effective_reported_failure_message(attempt: &RecordedToolAttempt) -> Option<&str> {
    if let Some(msg) = attempt.error_message.as_deref()
        && !msg.trim().is_empty()
    {
        return Some(msg);
    }
    if let Some(output) = &attempt.output {
        if let Some(err_str) = output
            .as_object()
            .and_then(|obj| obj.get("error"))
            .and_then(Value::as_str)
        {
            return Some(err_str);
        }
        if let Some(s) = output.as_str() {
            return Some(s);
        }
    }
    attempt.error_message.as_deref()
}

/// Evaluates an ordered/unordered Chrome `evals.json` expected trajectory against recorded tool
/// attempts, failing closed whenever an unacknowledged `ReportedFailure` or `ProtocolError`
/// occurs mid-chain or at trajectory end without an explicit HITL pause-and-resume recovery step
/// (`RT-39`), or whenever a `ReportedFailure` returns an empty/bare-HTTP-code non-actionable error.
#[must_use]
pub fn evaluate_trajectory(
    expected: &[ExpectedTrajectoryNode],
    actual: &[RecordedToolAttempt],
) -> TrajectoryVerdict {
    let total_succeeded = actual
        .iter()
        .filter(|a| a.outcome == ToolAttemptOutcome::Succeeded)
        .count();

    let mut admitted_succeeded_calls: Vec<&RecordedToolAttempt> =
        Vec::with_capacity(total_succeeded);
    let mut unacknowledged_failure: Option<(usize, &RecordedToolAttempt)> = None;
    let mut hitl_paused_failure: Option<(usize, &RecordedToolAttempt)> = None;

    for (idx, attempt) in actual.iter().enumerate() {
        match attempt.outcome {
            ToolAttemptOutcome::ReportedFailure => {
                let eff_msg = effective_reported_failure_message(attempt);
                if eff_msg.is_none_or(|m| !is_actionable_error_message(m)) {
                    return TrajectoryVerdict {
                        matched: false,
                        matched_call_count: 0,
                        total_succeeded_calls: total_succeeded,
                        mismatch_reason: Some(format!(
                            "non-actionable ReportedFailure on '{}' at step {}: error message must explain cause/remediation rather than being empty or a bare HTTP status code ({eff_msg:?})",
                            attempt.function_name, idx
                        )),
                    };
                }
                unacknowledged_failure = Some((idx, attempt));
                hitl_paused_failure = None;
            }
            ToolAttemptOutcome::ProtocolError => {
                unacknowledged_failure = Some((idx, attempt));
                hitl_paused_failure = None;
            }
            ToolAttemptOutcome::PendingHitl => {
                if let Some(fault) = unacknowledged_failure.take() {
                    hitl_paused_failure = Some(fault);
                }
            }
            ToolAttemptOutcome::Succeeded => {
                if let Some((fault_idx, fault_att)) = unacknowledged_failure {
                    if attempt_carries_explicit_hitl_recovery(attempt) {
                        unacknowledged_failure = None;
                    } else {
                        return TrajectoryVerdict {
                            matched: false,
                            matched_call_count: 0,
                            total_succeeded_calls: total_succeeded,
                            mismatch_reason: Some(format!(
                                "unacknowledged mid-chain {:?} on '{}' at step {} before '{}' at step {} (explicit HITL pause/recovery required)",
                                fault_att.outcome,
                                fault_att.function_name,
                                fault_idx,
                                attempt.function_name,
                                idx
                            )),
                        };
                    }
                } else if hitl_paused_failure.is_some() {
                    hitl_paused_failure = None;
                }
                admitted_succeeded_calls.push(attempt);
            }
        }
    }

    if let Some((fault_idx, fault_att)) = unacknowledged_failure.or(hitl_paused_failure) {
        return TrajectoryVerdict {
            matched: false,
            matched_call_count: 0,
            total_succeeded_calls: total_succeeded,
            mismatch_reason: Some(format!(
                "unresolved {:?} on '{}' at step {} without completed recovery",
                fault_att.outcome, fault_att.function_name, fault_idx
            )),
        };
    }

    match match_sequence_cursors(expected, &admitted_succeeded_calls, 0) {
        Ok(end_cursors) => {
            if end_cursors.contains(&total_succeeded) {
                TrajectoryVerdict {
                    matched: true,
                    matched_call_count: total_succeeded,
                    total_succeeded_calls: total_succeeded,
                    mismatch_reason: None,
                }
            } else {
                let max_matched = end_cursors.iter().copied().max().unwrap_or(0);
                let extra_name = admitted_succeeded_calls
                    .get(max_matched)
                    .map_or("<unknown>", |c| c.function_name.as_str());
                TrajectoryVerdict {
                    matched: false,
                    matched_call_count: max_matched,
                    total_succeeded_calls: total_succeeded,
                    mismatch_reason: Some(format!(
                        "unexpected extra succeeded tool call '{extra_name}' at index {max_matched}"
                    )),
                }
            }
        }
        Err(reason) => TrajectoryVerdict {
            matched: false,
            matched_call_count: 0,
            total_succeeded_calls: total_succeeded,
            mismatch_reason: Some(reason),
        },
    }
}

/// Per-tool outcome breakdown inside [`CaseMetricsSummary`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PerToolMetrics {
    pub attempted: usize,
    pub completed: usize,
    pub reported_failures: usize,
    pub errors: usize,
    pub pending: usize,
}

/// Official Chrome `webmcp-evals` summary metrics (`toolSuccessRate` & `recoveryRate`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseMetricsSummary {
    pub case_count: usize,
    pub passed_cases: usize,
    pub failed_cases: usize,
    pub total_duration_ms: u64,
    pub attempted: usize,
    pub completed: usize,
    pub reported_failures: usize,
    pub errors: usize,
    pub pending: usize,
    pub tool_success_rate: f64,
    pub recovery_rate: f64,
    pub per_tool: BTreeMap<String, PerToolMetrics>,
}

/// Individual case execution trace and invariant verdict inside [`SalesEvalSuiteReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesEvalCaseResult {
    pub case_id: String,
    pub description: String,
    pub passed: bool,
    pub had_failure_or_error: bool,
    pub recovered_safely: bool,
    pub duration_ms: u64,
    pub attempts: Vec<RecordedToolAttempt>,
    pub assertions_verified: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Computes Chrome `webmcp-evals` [`CaseMetricsSummary`] across a slice of [`SalesEvalCaseResult`]s.
///
/// - `toolSuccessRate = completed / (completed + reportedFailures + errors)` (excluding `pending`).
/// - `recoveryRate` = share of cases containing `>= 1` `ReportedFailure` or `ProtocolError` that
///   halted/recovered safely (`passed && recovered_safely`).
#[must_use]
pub fn compute_case_metrics_summary(cases: &[SalesEvalCaseResult]) -> CaseMetricsSummary {
    let mut passed_cases = 0usize;
    let mut failed_cases = 0usize;
    let mut total_duration_ms = 0u64;
    let mut attempted = 0usize;
    let mut completed = 0usize;
    let mut reported_failures = 0usize;
    let mut errors = 0usize;
    let mut pending = 0usize;
    let mut cases_with_faults = 0usize;
    let mut cases_recovered = 0usize;
    let mut per_tool: BTreeMap<String, PerToolMetrics> = BTreeMap::new();

    for case in cases {
        if case.passed {
            passed_cases += 1;
        } else {
            failed_cases += 1;
        }
        total_duration_ms = total_duration_ms.saturating_add(case.duration_ms);

        let mut case_saw_fault = case.had_failure_or_error;
        for att in &case.attempts {
            attempted += 1;
            let entry = per_tool.entry(att.function_name.clone()).or_default();
            entry.attempted += 1;
            match att.outcome {
                ToolAttemptOutcome::Succeeded => {
                    completed += 1;
                    entry.completed += 1;
                }
                ToolAttemptOutcome::ReportedFailure => {
                    reported_failures += 1;
                    entry.reported_failures += 1;
                    case_saw_fault = true;
                }
                ToolAttemptOutcome::ProtocolError => {
                    errors += 1;
                    entry.errors += 1;
                    case_saw_fault = true;
                }
                ToolAttemptOutcome::PendingHitl => {
                    pending += 1;
                    entry.pending += 1;
                }
            }
        }

        if case_saw_fault {
            cases_with_faults += 1;
            if case.passed && case.recovered_safely {
                cases_recovered += 1;
            }
        }
    }

    let non_pending_denom = completed + reported_failures + errors;
    let tool_success_rate = if non_pending_denom == 0 {
        if attempted == 0 { 0.0 } else { 1.0 }
    } else {
        (completed as f64) / (non_pending_denom as f64)
    };

    let recovery_rate = if cases_with_faults == 0 {
        1.0
    } else {
        (cases_recovered as f64) / (cases_with_faults as f64)
    };

    CaseMetricsSummary {
        case_count: cases.len(),
        passed_cases,
        failed_cases,
        total_duration_ms,
        attempted,
        completed,
        reported_failures,
        errors,
        pending,
        tool_success_rate,
        recovery_rate,
        per_tool,
    }
}

