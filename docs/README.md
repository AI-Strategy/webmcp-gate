# `webmcp-gate` Documentation Hub (`v0.4.0`)

All project documentation is organized under `docs/` by domain. Standard GitHub community files ([`README.md`](../README.md), [`CHANGELOG.md`](../CHANGELOG.md), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`SECURITY.md`](../SECURITY.md)), formal proofs ([`proofs/README.md`](../proofs/README.md)), and the Antigravity plugin bundle ([`plugin/README.md`](../plugin/README.md)) remain at their tool-required locations.

---

## 1. Architecture & ADRs ([`docs/architecture/`](./architecture))
- **[`ARCHITECTURE_v4.0.md`](./architecture/ARCHITECTURE_v4.0.md)** — Current `v0.4.0` Two-Stage Imperative Cryptographic Shell + Pure Verified Security Kernel architecture, 21-module / 252-theorem / 10-target inventory, formal ADRs (`ADR-16`–`ADR-22`), and `v0.3.0 -> v0.4.0` breaking migration guide.
- **[`ARCHITECTURE_v3.0.md`](./architecture/ARCHITECTURE_v3.0.md)** — Historical `v0.3.0` architecture & ADRs (`ADR-11`–`ADR-15`).
- **[`ARCHITECTURE_v2.0.md`](./architecture/ARCHITECTURE_v2.0.md)** — Historical `v0.2.0` architecture & ADRs (`ADR-01`–`ADR-10`).
- **[`ARCHITECTURE_v1.0.md`](./architecture/ARCHITECTURE_v1.0.md)** — Historical `v0.1.0` baseline architecture.

## 2. Security Audits & Hardening ([`docs/security/`](./security))
- **[`OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md`](./security/OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md)** — OWASP GenAI 2026 (`LLM01`–`LLM10` & `ASI01`–`ASI10`) coverage matrix and `OWASP-01`–`OWASP-05` hardening implementation (`19/19` applicable controls STRONG).
- **[`POST_REMEDIATION_AUDIT_v0.4.0.md`](./security/POST_REMEDIATION_AUDIT_v0.4.0.md)** — Independent 5-axis post-remediation security audit and `v0.4.0` release sign-off (`49/49` findings closed, `12/12` SOTA upgrades wired, `8/8` RC runtime gaps remediated).
- **[`REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md`](./security/REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md)** — 49-finding remediation blueprint and 12 net-new 2025–2026 SOTA agentic security enhancements (`SOTA-01`–`SOTA-12`).
- **[`RED_TEAM_AUDIT_v0.3.0.md`](./security/RED_TEAM_AUDIT_v0.3.0.md)** — Pre-remediation 5-track adversarial red-team audit report (`RT-01`–`RT-49`) and 5 cross-module attack chains.
- **[`WEBMCP_COMPLIANCE_AUDIT.md`](./security/WEBMCP_COMPLIANCE_AUDIT.md)** — Chrome 149–162 WebMCP & protocol compliance audit matrix.

## 3. Testing, Verification & Simulation Reports ([`docs/testing/`](./testing))
- **[`TEST_LOG_v4.0.md`](./testing/TEST_LOG_v4.0.md)** — Formal `v0.4.0` verification ledger (`252/252` `#print axioms`-audited Lean 4 theorems, `299/299` Cargo tests across 10 targets, `10,500` Rust-vs-Lean JSONL differential vectors, and `RT-01`–`RT-49` + `GAP-1`–`GAP-6` regression traceability).
- **[`TEST_LOG_v3.0.md`](./testing/TEST_LOG_v3.0.md)** & **[`TEST_LOG_v2.0.md`](./testing/TEST_LOG_v2.0.md)** — Historical verification logs.
- **[`A2A_SIMULATION_MATRIX_REPORT.md`](./testing/A2A_SIMULATION_MATRIX_REPORT.md)** — 32-scenario A2A commerce & negotiation stress-simulation report with visual charts.
- **[`A2A_COMMERCE_INTEGRATION_REPORT.md`](./testing/A2A_COMMERCE_INTEGRATION_REPORT.md)** — Visual A2A commerce integration report.
- **[`NEGOTIATION_AGENT_STRESS_REPORT.md`](./testing/NEGOTIATION_AGENT_STRESS_REPORT.md)** — Two-Brain zero-knowledge negotiation agent stress-test report.

## 4. Implementation & Verification Guides ([`docs/guides/`](./guides))
- **[`AGENT_ARCHITECTURE_GUIDE.md`](./guides/AGENT_ARCHITECTURE_GUIDE.md)** — Sales Agent progressive-disclosure architecture guide.
- **[`DETERMINISTIC_SALES_PROCESS.md`](./guides/DETERMINISTIC_SALES_PROCESS.md)** — End-to-end deterministic AP2 sales process guide.
- **[`GEMINI_DECISION_INTEGRATION_GUIDE.md`](./guides/GEMINI_DECISION_INTEGRATION_GUIDE.md)** — Google `gemini-decision-1` (`v1beta/decisions`) calibrated System-1 classifier and one-way safety ratchet integration guide.
- **[`LEAN4_VERIFICATION_GUIDE.md`](./guides/LEAN4_VERIFICATION_GUIDE.md)** — Lean 4, Charon/Aeneas, and Kani formal verification guide.

## 5. Configuration & Intake Forms ([`docs/forms/`](./forms))
- **[`OWASP_SECURITY_SETTINGS_FORM.md`](./forms/OWASP_SECURITY_SETTINGS_FORM.md)** — Editable Markdown default settings page for OWASP GenAI guards (`rate_limit`, `circuit_breaker`, `rogue_watchdog`, `WYSIWYS`, `tainted_memory`, `calibration`).
- **[`AGENT_CONFIG_FORM.md`](./forms/AGENT_CONFIG_FORM.md)** — Sales Agent configuration form.
- **[`CLIENT_SALES_RULES_FORM.md`](./forms/CLIENT_SALES_RULES_FORM.md)** — Editable client sales governance intake form.
- **[`GEMINI_DECISION_RULES_FORM.md`](./forms/GEMINI_DECISION_RULES_FORM.md)** — Google `gemini-decision-1` (`noul` / `choice` / `score`) confidence-band configuration form.
- **[`LEAN4_INVARIANTS_FORM.md`](./forms/LEAN4_INVARIANTS_FORM.md)** — Lean 4 proof-obligation specification form.

## 6. Visual Assets ([`docs/assets/`](./assets))
- Architecture diagrams and simulation charts referenced by the documentation and plugin READMEs.
