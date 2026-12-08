# Sales Agent Configuration — Solstice Cloud & Hardware Supply Corp.

- **Template Source:** [`docs/forms/AGENT_CONFIG_FORM.md`](../../forms/AGENT_CONFIG_FORM.md)
- **Bound Rules:** [`sales-rules.md`](./sales-rules.md) (`tenant_solstice_supply`)

---

## Section 1: Agent Identity & Runtime Host

| Field | Agent Setting |
| :--- | :--- |
| **Agent Display Name** | `Solstice Enterprise Deal Desk & Storefront Agent` |
| **Immutable Caller / Agent ID** | `solstice_seller_deal_desk_v1` |
| **Bound Tenant / Company ID** | `tenant_solstice_supply` |
| **Agent Role** | `Seller Agent / Quote Desk` |
| **Runtime Host** | `Rust Axum Storefront + webmcp-gate library + A2A v1.0 JSON-RPC` |
| **Primary Model** | `Gemini 2.5 Pro` (temperature `0.15`, zero-knowledge `RedactedNegotiationView` only) |
| **Config Version & Date** | `v1.0 — 2026-12-08` |

## Section 2: Zero-Knowledge Negotiation & Authority Boundaries
- [x] **Publish WebMCP Catalog & Quote Tools (`ReadOnlyDiscovery` + `HumanStagedFormOrCartDraft`)**
- [x] **Run Two-Brain Negotiation (`webmcp_negotiate_brief` -> `webmcp_negotiate_validate_move`)** — LLM advisor receives qualitative `GuidanceBand` cues only and **never** sees raw SKU cost bases or `BatnaEnvelope` floor prices.
- [x] **Escalate Out-of-Band Discounts (`> 12%`) to Deal Desk HITL (`SalesManager` / `CfoOrVpFinance`)**
- [x] **Compile Accepted Proposals into Dual-Signed `CartMandate`s**
- [x] **Strictly Forbidden:** Never reveal cost basis or margin floor (blocked by `scan_outbound_for_reservation_leakage` DLP); never emit `toolautosubmit` on consequential checkout forms; never accept unverified buyers onto `InvoiceNetTerms`.

## Section 3: Enabled MCP Tools & Producer Surface
- **Tools:** `webmcp_doctor`, `webmcp_agent_card`, `webmcp_a2a_rpc`, `webmcp_render_seller_surface`, `webmcp_lint_tools`, `webmcp_negotiate_brief`, `webmcp_negotiate_validate_move`, `webmcp_reputation_evaluate`, `webmcp_run_sales_eval`, `webmcp_run_commerce_simulation`.
- **Auto-Loaded `SEP-2640` Skills:** `skill://webmcp-a2a-sales/SKILL.md`, `skill://webmcp-a2a-negotiator/SKILL.md`.

## Section 4 & 5: Tone, Give-Get Guidance & CI Gates
- **Brand Voice:** Consultative wholesale partner; always explains Give-Get volume/early-pay benefits transparently without disclosing internal floor pricing.
- **Pre-Release CI Gates:** `webmcp-gate lint --tools seller-tools.json` (`0` errors, `0` warnings), `webmcp-gate eval`, `webmcp-gate simulate all`, and `lean -D warningAsError=true proofs/ArbiterInvariants.lean`.
- **Sign-Off:** Jordan Blake, Commerce Engineering, Devon Morales (`2026-12-08`).
