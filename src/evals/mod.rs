//! Static Chrome WebMCP + A2A Sales Tool Surface Linter and Chrome-Compatible Deterministic
//! `evals.json` Trajectory & A2A Sales Invariant Runner (`v0.2.0` -> `v0.4.0`).
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.4.0`)
//! - **Static Pre-Admission & CI Linter ([`lint_webmcp_tool_surface`], `RT-39`):** Enforces
//!   Chrome's `secure-tools` character budgets (`WMCP-BUDGET-001..004`) recursively across nested
//!   `properties`, `items`, `prefixItems`, `$defs`, and `allOf`/`anyOf`/`oneOf` combinators;
//!   `best-practices` positive-language and parameter-hygiene rules (`WMCP-LANG-001..002`);
//!   Chrome 159+ `outputSchema` chaining contracts (`WMCP-SCHEMA-001`); skeptical A2A consequential
//!   sales annotation & `inputSchema.required` safeguard rules (`WMCP-SALES-001..002`);
//!   RFC 6454 origin-canonicalized & UTS #39 homoglyph/case/separator-folded cross-origin +
//!   same-origin shadow-tool detection including `debugging: true` descriptors (`WMCP-OVERLAP-001`);
//!   and non-masking recursive `WMCP-SEC-001` Unicode/prompt-injection deep scans across
//!   `tool.name`, `tool.title`, `tool.description`, `tool.input_schema`, and `tool.output_schema`
//!   so length-budget violations never short-circuit or conceal poisoning findings.
//! - **Zero-LLM, Bounded Zero-Churn Chrome `evals.json` Trajectory Engine ([`evaluate_trajectory`], `RT-39`):**
//!   Evaluates nested `Ordered` / `Unordered` / `SingleCall` call graphs and all official
//!   `webmcp-evals` argument operators (`$gte`, `$lte`, `$gt`, `$lt`, `$contains`, `$type`, `$any`,
//!   and `$pattern` via a `16 KiB`-capped polynomial-time $O(|P|\cdot|S|)$ 1D Thompson active-state
//!   matcher reusing two pre-allocated `Vec<bool>` buffers in place), failing closed whenever an
//!   unacknowledged mid-chain or trailing `ReportedFailure` / `ProtocolError` occurs without an
//!   explicit HITL pause-and-resume recovery step.
//! - **Domain-Isolated Checked A2A Sales Sandbox & Built-In Suite ([`run_builtin_a2a_sales_eval_suite`], `RT-45`):**
//!   Deterministically verifies 5 mission-critical commerce invariants in CI without live LLM API
//!   keys using checked `u64` quote arithmetic, single-coupon anti-stacking & persistent failure
//!   taint latches, panic-free quote-hash prefix slicing, and RFC 8725 domain-isolated
//!   [`JwsArtifactTyp::WebMcpSimulationReceipt`] (`"webmcp-simulation-receipt+jws"`) JWS tokens
//!   that can never be replayed into production `ReputationLedger` or AP2 settlement verifiers.

mod builtin_cases_a_d;
mod builtin_suite;
mod lint;
mod lint_helpers;
mod pattern_match;
mod sandbox;
mod trajectory;

pub use self::builtin_suite::run_builtin_a2a_sales_eval_suite;
pub use self::lint::{lint_webmcp_tool_surface, parse_lenient_webmcp_tools_json};
pub use self::lint_helpers::{
    LintSeverity, MAX_SAFE_PATTERN_TEXT_BYTES, SalesToolStage, ToolLintFinding, ToolLintReport,
    WebMcpLintIssue, classify_sales_tool_stage,
};
pub use self::pattern_match::{match_expected_argument, match_safe_pattern};
pub use self::sandbox::{SalesEvalSuiteReport, canonical_a2a_seller_tool_surface};
pub use self::trajectory::{
    CaseMetricsSummary, ChromeEvalCase, ExpectedToolCall, ExpectedTrajectoryNode, PerToolMetrics,
    RecordedToolAttempt, SalesEvalCaseResult, ToolAttemptOutcome, TrajectoryVerdict,
    classify_tool_attempt_outcome, compute_case_metrics_summary, evaluate_trajectory,
    is_actionable_error_message, parse_chrome_evals_json,
};

#[cfg(test)]
#[allow(unused_imports)]
use self::{
    builtin_cases_a_d::*, builtin_suite::*, lint::*, lint_helpers::*, pattern_match::*, sandbox::*,
    trajectory::*,
};
#[cfg(test)]
#[allow(unused_imports)]
use crate::attestation::{Ed25519Identity, JwsArtifactTyp, verify_detached_jws_with_typ};
#[cfg(test)]
#[allow(unused_imports)]
use crate::error::WebMcpGateError;
#[cfg(test)]
#[allow(unused_imports)]
use crate::policy::{
    ProjectedWebMcpTool, WebMcpGatePolicy, WebMcpToolAnnotations, WebMcpToolSourceKind,
};
#[cfg(test)]
#[allow(unused_imports)]
use serde_json::{Map, Value, json};
#[cfg(test)]
#[allow(unused_imports)]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;
