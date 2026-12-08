# Sales Agent Configuration — Meridian MedTech Diagnostics GmbH

- **Template Source:** [`docs/forms/AGENT_CONFIG_FORM.md`](../../forms/AGENT_CONFIG_FORM.md)
- **Bound Rules:** [`sales-rules.md`](./sales-rules.md) (`tenant_meridian_medtech_eu`)

---

## Section 1: Agent Identity & Runtime Host

| Field | Agent Setting |
| :--- | :--- |
| **Agent Display Name** | `Meridian Clinical Supply & Quote Preparation Assistant` |
| **Immutable Caller / Agent ID** | `meridian_clinical_buyer_v1` |
| **Bound Tenant / Company ID** | `tenant_meridian_medtech_eu` |
| **Agent Role** | `Buyer Agent (Quote Preparation & HITL Submission Only)` |
| **Runtime Host** | `EU-Hosted Rust Harness + webmcp-gate mcp stdio (127.0.0.1)` |
| **Primary Model** | `Gemini 2.5 Pro (EU Region)` (temperature `0.0`) |
| **Config Version & Date** | `v1.0 — 2026-12-08` |

## Section 2: Strict Regulated Authority Boundaries
- [x] **Discover & Search Catalogs (`ReadOnlyDiscovery`)** — strictly on EU-allowlisted certified suppliers.
- [x] **Compare Lots, Expiry Dates & Stage Quotes (`HumanStagedFormOrCartDraft`)**
- [x] **Submit Human-Present Gated Checkouts (`ConsequentialMandateGated`)** — **100% paused** in `TaskState::InputRequired` until eIDAS/FIDO2 `HitlApprovalTicket` is attached.
- [ ] **Autonomous HNP Execution:** Permanently **DISABLED**.
- [x] **Spotlighting Mode:** `Base64` *(maximum prompt-injection isolation for external supplier pages)*.

## Section 3 & 4: Allowed Tools, Communication & Escalation
- **Enabled Tools:** `webmcp_doctor`, `webmcp_status`, `webmcp_discover_tools`, `webmcp_search_tools` (`names_only` / `summary`), `webmcp_inspect_tool`, `webmcp_invoke_readonly_tool`, `webmcp_agent_card`, `webmcp_a2a_rpc`.
- **Default `CatalogFilterSpec`:** `in_stock_only: true`, `limit: 8`, `select_fields: ["sku", "name", "category", "ce_mark", "lot_expiry", "price_minor", "currency"]`.
- **Max Negotiation Rounds:** `4` rounds (no autonomous discount promises; purely gathering firm written quotes).
- **Mandatory HITL Summary Fields:** Pause reason, `checkout_hash_sha256`, `state_version`, supplier KYA ID, CE/ISO-13485 compliance status, cold-chain requirement, exact EUR minor-unit total, and 10-minute UTC expiry.

## Section 5 & 6: Privacy, Audit & Sign-Off
- **Session Memory:** Ephemeral session-only; zero patient/PHI data ever touches procurement prompts (`BG-18` scrubbed).
- **CI Gates:** `webmcp-gate eval`, `webmcp-gate simulate all`, `lean -D warningAsError=true proofs/ArbiterInvariants.lean`.
- **Sign-Off:** Dr. Lukas Weber, Clinical IT Validation, Dr. Sofia Lindqvist (`2026-12-08`).
