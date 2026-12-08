# Simulated Company Examples (`webmcp-gate v0.3.0`)

This directory contains **three fully configured, realistic simulated companies** demonstrating how different organizations complete the entire 4-layer `webmcp-gate` deterministic sales stack:

1. **Deterministic Sales Rules** ([`CLIENT_SALES_RULES_FORM.md`](../forms/CLIENT_SALES_RULES_FORM.md))
2. **Sales Agent Configuration** ([`AGENT_CONFIG_FORM.md`](../forms/AGENT_CONFIG_FORM.md))
3. **System-One Decision Rules** ([`GEMINI_DECISION_RULES_FORM.md`](../forms/GEMINI_DECISION_RULES_FORM.md))
4. **Lean 4 Formal Proof Obligations** ([`LEAN4_INVARIANTS_FORM.md`](../forms/LEAN4_INVARIANTS_FORM.md))

Every example uses **exact integer minor units (`u64`)**, **tokenized vault references only (`BG-18`)**, **public Ed25519 key IDs (`kid`)**, and a ready-to-parse **`GovernanceYamlRules`** Safe YAML block.

---

## Side-by-Side Comparison Matrix

| Attribute | 1. [Apex Robotics Manufacturing](./apex-robotics-mfg/README.md) | 2. [Solstice Cloud & Hardware Supply](./solstice-cloud-supply/README.md) | 3. [Meridian MedTech Diagnostics](./meridian-medtech-eu/README.md) |
| :--- | :--- | :--- | :--- |
| **Directory** | [`docs/examples/apex-robotics-mfg/`](./apex-robotics-mfg/) | [`docs/examples/solstice-cloud-supply/`](./solstice-cloud-supply/) | [`docs/examples/meridian-medtech-eu/`](./meridian-medtech-eu/) |
| **Industry & Region** | Industrial Automation (US) | Wholesale Cloud Hardware & SaaS (US / Global) | Regulated Clinical Diagnostics (Germany / EU) |
| **Operating Role** | **Buyer / Procurement** | **Seller / Storefront** | **Buyer / Regulated Procurement** |
| **Rollout Stage** | **Phase 2B** — Bounded Autonomous HNP + Multi-Tier HITL | **Phase 2A** — Two-Brain Negotiation + DoA HITL | **Phase 2A (Strict)** — Zero-HNP, 100% Human-Present |
| **Primary Currency** | `USD` (+ `USDC` for `x402` v2) | `USD` | `EUR` (`€`) |
| **HNP Spend Ceiling** | `$500.00` (`50,000` minor USD/USDC) | `N/A` (Seller enforces buyer KYA >= `80` for HNP) | `€0.00` (`0` minor — HNP permanently disabled) |
| **Max Single-Intent Cap** | `$250,000.00` (`25,000,000` minor USD) | `$500,000.00` (`50,000,000` minor USD) | `€100,000.00` (`10,000,000` minor EUR) |
| **Payment Rails** | `usdc_x402`, `card_network_ap2`, `ach_wire_b2b`, `invoice_net_terms` | `card_network_ap2`, `ach_wire_b2b`, `usdc_x402`, `invoice_net_terms` | `ach_wire_b2b` (SEPA), `invoice_net_terms` |
| **Gemini Decision Mode** | **`Active`** (`gemini-decision-1` local, `250 ms` timeout) | **`Active`** (`GeminiDecisionsHttpTransport`, lead & concession triage) | **`Shadow`** (30-day calibration audit vs Clinical Ops) |
| **Lean 4 Custom Proofs** | `THM-APEX-01` (No HNP wires), `THM-DECISION-01` | `THM-MARGIN-01` (20% margin floor), `THM-SOLSTICE-01` | `THM-MERIDIAN-01` (100% mandatory HITL ticket) |

---

## How to Use These Examples

1. **Pick the profile closest to your organization** (autonomous buyer restocking, B2B seller storefront with negotiation, or strict zero-HNP regulated procurement).
2. **Copy the folder** into your private configuration repo and replace the tenant ID, allowlisted HTTPS domains, approved merchants/categories, tokenized payment aliases, and Ed25519 public key fingerprints.
3. **Run the verification gates** (`webmcp-gate doctor`, `lint`, `eval`, `simulate all`, and `lean -D warningAsError=true proofs/ArbiterInvariants.lean`) before activating live traffic.
