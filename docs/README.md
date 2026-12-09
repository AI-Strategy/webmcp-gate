# `webmcp-gate` Documentation Hub (`v0.6.1`)

All project documentation is organized under `docs/` by domain. Standard GitHub community files ([`README.md`](../README.md), [`CHANGELOG.md`](../CHANGELOG.md), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`SECURITY.md`](../SECURITY.md)), formal proofs ([`proofs/README.md`](../proofs/README.md)), companion crate READMEs ([`crates/webmcp-gate-middleware/README.md`](../crates/webmcp-gate-middleware/README.md), [`crates/webmcp-gate-wasm/README.md`](../crates/webmcp-gate-wasm/README.md)), and the Antigravity plugin bundle ([`plugin/README.md`](../plugin/README.md)) remain at their tool-required locations.

---

## 1. Getting Started & Implementation Guides ([`docs/guides/`](./guides))
- **[`ONBOARDING.md`](./guides/ONBOARDING.md)** — New user onboarding guide: 5-minute first run, CLI/MCP/HTTP modes, live browser WebMCP setup, governance configuration, and troubleshooting.
- **[`PREREQUISITES_AND_LIBRARIES.md`](./guides/PREREQUISITES_AND_LIBRARIES.md)** — Complete OS, toolchain, Rust crate, Cargo feature-flag, WASM, Lean 4, Kani, and optional library reference.
- **[`AGENT_ARCHITECTURE_GUIDE.md`](./guides/AGENT_ARCHITECTURE_GUIDE.md)** — Sales Agent progressive-disclosure architecture guide.
- **[`DETERMINISTIC_SALES_PROCESS.md`](./guides/DETERMINISTIC_SALES_PROCESS.md)** — End-to-end deterministic AP2 sales process guide.
- **[`GEMINI_DECISION_INTEGRATION_GUIDE.md`](./guides/GEMINI_DECISION_INTEGRATION_GUIDE.md)** — Google `gemini-decision-1` (`v1beta/decisions`) calibrated System-1 classifier and one-way safety ratchet integration guide.
- **[`LEAN4_VERIFICATION_GUIDE.md`](./guides/LEAN4_VERIFICATION_GUIDE.md)** — Lean 4, Charon/Aeneas, and Kani formal verification guide.

## 2. Architecture & Decisions ([`docs/architecture/`](./architecture) & [`docs/decisions/`](./decisions))
- **[`ARCHITECTURE_v5.0.md`](./architecture/ARCHITECTURE_v5.0.md)** — Current `v0.5.x` ecosystem architecture: loopback `webmcp-gate serve` (HTTP/A2A/SSE/MCP), zero-bloat workspace split (`webmcp-gate-middleware`, `webmcp-gate-wasm`), `gemini-decision-1` adapter, unified 48-variant error taxonomy, and `ADR-16`–`ADR-19`.
- **[`ARCHITECTURE_v4.0.md`](./architecture/ARCHITECTURE_v4.0.md)** — `v0.4.0` Two-Stage Imperative Cryptographic Shell + Pure Verified Security Kernel architecture, 252-theorem Lean 4 inventory, and `v0.3.0 -> v0.4.0` migration guide.
- **[`ARCHITECTURE_v3.0.md`](./architecture/ARCHITECTURE_v3.0.md)** — Historical `v0.3.0` architecture & ADRs (`ADR-11`–`ADR-15`).
- **[`ARCHITECTURE_v2.0.md`](./architecture/ARCHITECTURE_v2.0.md)** — Historical `v0.2.0` architecture & ADRs (`ADR-01`–`ADR-10`).
- **[`ARCHITECTURE_v1.0.md`](./architecture/ARCHITECTURE_v1.0.md)** — Historical `v0.1.0` baseline architecture.
- **[`ADR-001-stateless-gate-sales-payment-endpoints.md`](./decisions/ADR-001-stateless-gate-sales-payment-endpoints.md)** — Architectural decision record for stateless gate sales & payment endpoints.

## 3. Security Audits & Hardening ([`docs/security/`](./security))
- **[`POST_REMEDIATION_AUDIT_ROUND2.md`](./security/POST_REMEDIATION_AUDIT_ROUND2.md)** — Round-2 post-remediation security audit and formal assurance sign-off (`53/53` `RT2-01`–`RT2-53` remediated, 6 2024–2026 financial fraud defenses + Gemini Decision 1 Batch 7 `FinancialFraudTriage`, `269` exported / `282` mechanized Lean 4.20 theorems, `5,277` `.olean`-audited constants, `15` Kani harnesses, `15,000+` 13-domain DRT vectors).
- **[`RED_TEAM_AUDIT_ROUND2_v0.5.1.md`](./security/RED_TEAM_AUDIT_ROUND2_v0.5.1.md)** — Round-2 6-track autonomous AI zero-day & financial fraud red-team audit (`53/53` findings `RT2-01`–`RT2-53`, all marked REMEDIATED).
- **[`ERROR_HANDLING_AUDIT_v0.5.0.md`](./security/ERROR_HANDLING_AUDIT_v0.5.0.md)** — Project-wide `v0.5.0` error-handling, panic-surface, and 48-variant `WebMcpGateError` remediation audit (`EH-01`–`EH-12`).
- **[`OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md`](./security/OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md)** — OWASP GenAI 2026 (`LLM01`–`LLM10` & `ASI01`–`ASI10`) coverage matrix and `OWASP-01`–`OWASP-05` hardening implementation (`19/19` applicable controls STRONG).
- **[`POST_REMEDIATION_AUDIT_v0.4.0.md`](./security/POST_REMEDIATION_AUDIT_v0.4.0.md)** — Independent 5-axis post-remediation security audit and `v0.4.0` release sign-off (`49/49` findings closed, `12/12` SOTA upgrades wired, `8/8` RC runtime gaps remediated).
- **[`REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md`](./security/REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md)** — 49-finding remediation blueprint and 12 net-new 2025–2026 SOTA agentic security enhancements (`SOTA-01`–`SOTA-12`).
- **[`RED_TEAM_AUDIT_v0.3.0.md`](./security/RED_TEAM_AUDIT_v0.3.0.md)** — Pre-remediation 5-track adversarial red-team audit report (`RT-01`–`RT-49`) and 5 cross-module attack chains.
- **[`WEBMCP_COMPLIANCE_AUDIT.md`](./security/WEBMCP_COMPLIANCE_AUDIT.md)** — Chrome 149–162 WebMCP & protocol compliance audit matrix.

## 4. Testing, Verification & Simulation Reports ([`docs/testing/`](./testing))
- **[`PERFORMANCE_AND_RATE_LIMIT_RANKING_v0.5.1.md`](./testing/PERFORMANCE_AND_RATE_LIMIT_RANKING_v0.5.1.md)** — `v0.5.1` performance & AI/API rate-limit tier ranking report (release hotpath microbenchmarks, multi-threaded negotiation throughput, `SEP-2640` TPM savings, `18× -> 1×` classifier batching, `OWASP-01`–`03` rate-limit controls, and deployment tuning profiles).
- **[`TEST_LOG_v5.0.md`](./testing/TEST_LOG_v5.0.md)** — `v0.5.0` workspace verification ledger (`406/406` workspace tests across 23 targets + `WEBMCP_REQUIRE_LEAN_ORACLE=1`, `wasm32` cross-compile checks, and CLI smoke gates).
- **[`TEST_LOG_v4.0.md`](./testing/TEST_LOG_v4.0.md)** — `v0.4.0` verification ledger (`252/252` `#print axioms`-audited Lean 4 theorems, `10,500` Rust-vs-Lean JSONL differential vectors, and `RT-01`–`RT-49` + `GAP-1`–`GAP-6` regression traceability).
- **[`TEST_LOG_v3.0.md`](./testing/TEST_LOG_v3.0.md)** & **[`TEST_LOG_v2.0.md`](./testing/TEST_LOG_v2.0.md)** — Historical verification logs.
- **[`GEMINI_DECISION_STRESS_REPORT.md`](./testing/GEMINI_DECISION_STRESS_REPORT.md)** — `gemini-decision-1` System-1 classifier 6-harness stress-test report (active semantic closure, one-way ratchet, fault injection, and 8-thread throughput).
- **[`NEGOTIATION_ADVANCED_STRESS_REPORT.md`](./testing/NEGOTIATION_ADVANCED_STRESS_REPORT.md)** — Advanced negotiation red-team & stress report (`14/14` harnesses, `2,816+` fuzz cases, adaptive BATNA oracle defense, 6-node wash-ring defense).
- **[`NEGOTIATION_AGENT_STRESS_REPORT.md`](./testing/NEGOTIATION_AGENT_STRESS_REPORT.md)** — Baseline Two-Brain zero-knowledge negotiation agent stress-test report.
- **[`A2A_SIMULATION_MATRIX_REPORT.md`](./testing/A2A_SIMULATION_MATRIX_REPORT.md)** — 32-scenario A2A commerce & negotiation stress-simulation report with visual charts.
- **[`A2A_COMMERCE_INTEGRATION_REPORT.md`](./testing/A2A_COMMERCE_INTEGRATION_REPORT.md)** — Visual A2A commerce integration report.

## 5. Configuration Forms & Company Examples ([`docs/forms/`](./forms) & [`docs/examples/`](./examples))
- **[`docs/examples/README.md`](./examples/README.md)** — 3 fully configured simulated company blueprints (**Apex Robotics Manufacturing**, **Solstice Cloud & Hardware Supply**, **Meridian MedTech Diagnostics**).
- **[`OWASP_SECURITY_SETTINGS_FORM.md`](./forms/OWASP_SECURITY_SETTINGS_FORM.md)** — Editable Markdown default settings page for OWASP GenAI guards (`rate_limit`, `circuit_breaker`, `rogue_watchdog`, `WYSIWYS`, `tainted_memory`, `calibration`).
- **[`AGENT_CONFIG_FORM.md`](./forms/AGENT_CONFIG_FORM.md)** — Sales Agent configuration form.
- **[`CLIENT_SALES_RULES_FORM.md`](./forms/CLIENT_SALES_RULES_FORM.md)** — Editable client sales governance intake form.
- **[`GEMINI_DECISION_RULES_FORM.md`](./forms/GEMINI_DECISION_RULES_FORM.md)** — Google `gemini-decision-1` (`noul` / `choice` / `score`) confidence-band configuration form.
- **[`LEAN4_INVARIANTS_FORM.md`](./forms/LEAN4_INVARIANTS_FORM.md)** — Lean 4 proof-obligation specification form.

## 6. Release Notes & Visual Assets ([`docs/release_notes/`](./release_notes) & [`docs/assets/`](./assets))
- **[`docs/release_notes/README.md`](./release_notes/README.md)** — Release history index ([`v0.6.1`](./release_notes/v0.6.1.md), [`v0.6.0`](./release_notes/v0.6.0.md), [`v0.5.1`](./release_notes/v0.5.1.md), [`v0.5.0`](./release_notes/v0.5.0.md)).
- **[`docs/assets/`](./assets)** — Architecture diagrams and simulation charts referenced by the documentation and plugin READMEs.
