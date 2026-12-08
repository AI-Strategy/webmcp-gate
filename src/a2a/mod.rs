//! Google A2A Protocol v1.0 discovery (`/.well-known/agent-card.json`), fail-closed extension
//! negotiation (`X-A2A-Extensions` / `A2A-Extensions`), Chrome WebMCP skill projection, and
//! deterministic 8-state JSON-RPC 2.0 task lifecycle machine.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0`)
//! - **Normative v1.0 `AgentCard` + Legacy v0.3 Ingest Fallback:** Google A2A v1.0 replaces the
//!   legacy top-level `url` endpoint string with `supported_interfaces: Vec<AgentInterface>`
//!   carrying explicit `ProtocolBinding` (`"JSONRPC"`, `"HTTP+JSON"`, `"GRPC"`) and
//!   `protocol_version: "1.0"`. [`AgentCard`] serializes pure v1.0 `camelCase` ProtoJSON by
//!   default while retaining an optional `#[serde(default)]` top-level `url` fallback so external
//!   v0.3 cards can be ingested and normalized via [`AgentCard::effective_interfaces`].
//! - **Downgrade-Proof UCP/AP2 Extension Lock (`UCP-E-000006`):** Declaring an [`AgentExtension`]
//!   in an `AgentCard` only advertises capability; extensions are activated per session via
//!   `X-A2A-Extensions` / `A2A-Extensions`. [`negotiate_a2a_extensions`] rejects missing
//!   `required: true` extensions fail-closed and latches `security_locked = true` whenever an AP2
//!   Mandate extension is active, preventing silent downgrades to unsigned checkout.
//! - **Deterministic 8-State Lifecycle & Absorbing Terminal States:** [`TaskState`] enforces exact
//!   state transitions across `submitted`, `working`, `input-required` (HITL approval challenge
//!   pauses), `auth-required` (`x402` / Bearer challenges), and the four irreversible terminal
//!   states (`completed`, `failed`, `rejected`, `canceled`), serializing canonical kebab-case
//!   while accepting v1.0 ProtoJSON `TASK_STATE_*` enum names on deserialization.
//! - **Cryptographically Wired Complete Mediation (`v0.4.0` — `RT-01`, `RT-16`, `RT-17`, `RT-21`, `RT-38`, `SOTA-09`):**
//!   JSON-presence and self-asserted `"hitlApproved": true` shortcuts are eliminated. Consequential
//!   and authenticated A2A transitions require [`handle_a2a_jsonrpc_with_context`] carrying an
//!   [`A2aExecutionContext`] that verifies RFC 9449 DPoP / `x402` caller proofs, enforces strict
//!   tenant/principal `(CompanyId, PrincipalId)` task ownership (`RT-16`), persists monotonic
//!   `UCP-E-000006` `security_locked` latches across snapshot deserialization and RPC calls (`RT-17`),
//!   propagates mid-chain workflow failure taints ("Pizza Coupon Guard", `RT-21`), signs/verifies
//!   `AgentCard` detached JWS signatures (`SOTA-09`), isolates control metadata from untrusted
//!   `A2aPart::Data` overrides, classifies actions fail-closed through the verified kernel safety
//!   lattice, and requires an [`AdmittedAp2Settlement`] + [`AdmittedA2aCompletion`] kernel witness
//!   before entering `TaskState::Completed`.
//! - **Wave 3 Task/Pause Bounds, `x402` Header Parity & SSRF/Header Guards (`v0.4.0` — `RT-35`, `RT-36`, `RT-38`):**
//!   - `RT-35`: [`A2aTaskStore`] enforces [`MAX_A2A_TASKS`] (`4,096`, with true monotonic-sequence
//!     LRU eviction of terminal tasks and fail-closed [`WebMcpGateError::CapacityExceeded`] when
//!     all slots are non-terminal), [`MAX_A2A_TASK_HISTORY`] (`64` messages/task),
//!     [`MAX_A2A_TASK_ARTIFACTS`] (`32` artifacts/task), [`MAX_A2A_PAUSE_CYCLES`] (`8`
//!     `InputRequired`/`AuthRequired` pauses/task, preventing infinite pause-resume loops), and
//!     zero-clone `historyLength` view slicing on `tasks/get`.
//!   - `RT-36`: Inline A2A `x402` authentication enforces `paymentSignature` <-> `V2` and
//!     `xPayment` <-> `V1` header/field parity and routes proofs through
//!     [`X402PaymentProof::verify_against_challenge_with_ledger`].
//!   - `RT-38`: [`validate_external_https_url`] blocks non-HTTPS schemes, userinfo, backslashes,
//!     control/whitespace chars, single-label internal hosts, pure-integer/octal/hex/shorthand IPv4,
//!     and all loopback, RFC 1918, link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), CGNAT
//!     (`100.64.0.0/10`), ULA (`fc00::/7`), unspecified, multicast, and `::ffff:...` IPv6-mapped
//!     IPv4 literals across [`AgentCard::validate`], [`A2aPart::File`], and metadata; [`A2aMessage`]
//!     enforces strict `user`/`agent` [`A2aRole`]s; [`A2aPart`] rejects unknown fields and multi-arm
//!     oneof polyglots; and [`negotiate_a2a_extensions`] rejects raw C0/C1 control characters
//!     (`\r`, `\n`) *before* `.trim()`.
//! - **Round-2 Hardening (`v0.5.1` — `RT2-11`, `RT2-17`, `RT2-29`, `RT2-34`):**
//!   - `RT2-11`: [`A2aServerX402Tariff`] + [`ServerSealedX402Challenge`] enforce server-sealed
//!     `x402` challenge issuance (rejecting caller-supplied `payeeAddress`/`amountMinor`/`caip2Network`
//!     directives), keyed-BLAKE3 server seal verification, and cross-rail mutual exclusion via
//!     [`X402ReplayLedger::verify_and_record_proof_with_cross_rail`] against
//!     [`IdempotencyLedger::settled_checkouts_mut`].
//!   - `RT2-17`: [`A2aExecutionContext::authenticate_dpop_caller_for_uri`] enforces exact-URI
//!     canonicalized DPoP `htu` validation (same-origin against `AgentCard` + `verify_dpop_proof`
//!     canonicalization), `webmcp_policy.validate_caller`, and separate unowned non-terminal task
//!     capacity/TTL bounds so unauthenticated requests cannot brick the task store.
//!   - `RT2-29`: [`A2aContextScope`] namespaces `security_locked` (`UCP-E-000006`) and
//!     [`MidChainFailureTaint`] (`RT-21`) by `(CompanyId, PrincipalId, context_id)`, partitions
//!     DPoP `jti` anti-replay per `(CompanyId, jkt)` with `try_insert_no_live_eviction`, and
//!     requires a constant-time CSPRNG `resume_token` capability to resume unowned `AuthRequired` tasks.
//!   - `RT2-34`: [`A2aTask::complete`] consumes [`AdmittedA2aCompletion`] by value (rejecting
//!     witness-free `transition_to(TaskState::Completed, ...)`), and A2A completion gates invoke
//!     [`verified_kernel::decide_a2a_completion_with_witnesses`] with unforgeable
//!     [`AdmittedAp2Settlement`] / [`AdmittedX402Settlement`] witnesses.

/// Canonical Google A2A protocol version string.
pub const A2A_PROTOCOL_VERSION_V1: &str = "1.0";

/// Standard well-known HTTP discovery path for Google A2A v1.0 agent cards.
pub const WELL_KNOWN_AGENT_CARD_PATH: &str = "/.well-known/agent-card.json";

/// Canonical UCP `2026-08-25` reference specification extension URI.
pub const EXT_UCP_REFERENCE_2026: &str = "https://ucp.dev/2026-08-25/specification/reference";

/// Canonical UCP `2026-08-25` AP2 Mandates payment extension URI.
pub const EXT_UCP_AP2_MANDATE: &str =
    "https://ucp.dev/2026-08-25/specification/payment/extensions/ap2-mandates";

/// Canonical AP2-over-A2A v1 specification extension URI.
pub const EXT_AP2_A2A_V1: &str = "https://ap2-protocol.org/specs/a2a/v1";

/// Canonical UCP AP2 Mandate capability identifier (`UCP-E-000006`).
pub const UCP_CAPABILITY_AP2_MANDATE: &str = "dev.ucp.common.payment.ap2_mandate";

/// Backward-compatible UCP shopping AP2 Mandate capability alias.
pub const UCP_CAPABILITY_SHOPPING_AP2_ALIAS: &str = "dev.ucp.shopping.ap2_mandate";

/// Registered UCP extension identifier for AP2 cryptographic payment mandates.
pub const UCP_REGISTRY_ID_AP2: &str = "UCP-E-000006";

/// Canonical UCP `2026-08-25` JSON Schema URI for AP2 payment mandates.
pub const UCP_SCHEMA_AP2_MANDATE_2026: &str =
    "https://ucp.dev/2026-08-25/schemas/common/payment_ap2_mandate.json";

/// Canonical `x402` v2 A2A M2M micropayment settlement extension URI.
pub const EXT_X402_V2: &str = "https://x402.org/a2a/v2";

/// Backward-compatible `x402/v1` M2M negotiation extension identifier.
pub const EXT_X402_V1: &str = "x402/v1";

/// Maximum tasks retained simultaneously in [`A2aTaskStore`] (`RT-35`).
pub const MAX_A2A_TASKS: usize = 4_096;

/// Maximum conversational history messages retained on a single [`A2aTask`] (`RT-35`).
pub const MAX_A2A_TASK_HISTORY: usize = 64;

/// Maximum artifacts retained on a single [`A2aTask`] (`RT-35`).
pub const MAX_A2A_TASK_ARTIFACTS: usize = 32;

/// Maximum `InputRequired` / `AuthRequired` pause cycles allowed on a single [`A2aTask`] (`RT-35`).
pub const MAX_A2A_PAUSE_CYCLES: usize = 8;

/// Maximum state transition records allowed on a single [`A2aTask`] (`RT-35`).
pub const MAX_A2A_STATE_TRANSITIONS: usize = 64;

mod agent_card;
mod extensions;
mod store;
mod task_model;

pub use agent_card::*;
pub use extensions::*;
pub use store::*;
pub use task_model::*;

#[cfg(test)]
mod tests;
