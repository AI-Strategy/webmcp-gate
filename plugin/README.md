# Plugging `webmcp-gate` (`v0.3.0`) into Antigravity Plugins

This guide explains how to install, configure, and verify **`webmcp-gate` `v0.3.0`** as a global cross-project plugin inside **Google Antigravity**. Once installed, every workspace automatically gains **2 dedicated custom agents** (`webmcp-negotiator` and `webmcp-sales-auditor`), all **15 MCP tools**, **3 `SEP-2640` MCP Skills**, **6 always-on zero-trust safety rules**, and **4 Ed25519-sealed A2A commerce & negotiation simulations**—with live toggle control in Antigravity's **Customizations -> Plugins** UI.

---

## Visual Walkthrough (`v0.3.0`)

### 1. Antigravity Customizations -> Plugins Manager
![Antigravity Plugins Manager showing WebMCP Gate v0.3.0 enabled with 15 MCP tools, bundled skill, and starter prompts](../docs/assets/antigravity_plugin_manager_v030.jpg)

### 2. Active Agent Session (`webmcp_doctor`, KYA Reputation, ZK Negotiation & 4/4 Simulations)
![Antigravity Agent workflow running WebMCP Gate v0.3.0 doctor, KYA/ERC-8004 reputation evaluation, ZK negotiation arbiter, and 4/4 Ed25519-attested simulations](../docs/assets/antigravity_agent_workflow_v030.jpg)

> *Note: Visual walkthrough graphics illustrate the `v0.3.0` Antigravity Plugin UI and verified runtime outputs with zero personal data.*

---

## What Ships Inside `plugin/`

The [`plugin/`](./) directory in this repository is a complete, self-contained Antigravity plugin bundle:

```text
~/.gemini/config/plugins/webmcp-gate/
├── plugin.json                         # Antigravity plugin manifest (v0.3.0, logo, 3 starter prompts)
├── README.md                           # User-facing plugin documentation (this file)
├── mcp_config.json                     # Stdio MCP server wiring via ${PLUGIN_ROOT}
├── agents/
│   ├── webmcp-negotiator.md            # Two-Brain ZK commercial negotiation subagent
│   └── webmcp-sales-auditor.md         # Zero-trust WebMCP, A2A/AP2 & receipt auditor subagent
├── assets/
│   └── logo.svg                        # High-contrast plugin icon for light/dark themes
├── rules/
│   └── AGENTS.md                       # 6 always-on zero-trust & A2A/negotiation safety invariants
├── scripts/
│   └── webmcp-gate-launcher.mjs        # Cross-platform zero-dependency Node ESM binary resolver
└── skills/
    └── webmcp-gate/
        └── SKILL.md                    # v0.3.0 playbook (WebMCP + SEP-2640 + A2A/AP2 + ZK Negotiation + ERC-8004)
```

---

## Prerequisites

> **Zero API Keys Required:** `webmcp-gate` runs 100% locally with zero external LLM API calls and zero cloud SDKs. You do **not** need to configure any OpenAI, Anthropic, Gemini, or cloud API keys to build, test, run simulations, or use this plugin in Antigravity.

1. **Rust Toolchain (`1.100+`, Edition `2024`)** — required to compile the pure-Rust `webmcp-gate` binary (`#![forbid(unsafe_code)]`).
2. **Node.js `18+`** — runs the zero-dependency cross-platform launcher (`scripts/webmcp-gate-launcher.mjs`).
3. **Google Chrome `149–162`** *(optional — only needed for live browser `document.modelContext` discovery)* launched with loopback-only DevTools debugging (`127.0.0.1` / `[::1]`).

---

## Step-by-Step Installation

### Step 1: Clone & Build the `webmcp-gate` Binary

Clone the repository and install the optimized release binary onto your `PATH` (into `~/.cargo/bin`):

```bash
git clone https://github.com/AI-Strategy/webmcp-gate.git
cd webmcp-gate
cargo install --path .
```

*(Alternatively, run `cargo build --release` and either place the binary in `~/.local/bin/webmcp-gate` on macOS/Linux, `%LOCALAPPDATA%\WebMcpGate\bin\webmcp-gate.exe` on Windows, `<plugin-root>/bin/`, or point `WEBMCP_GATE_BIN` at the compiled binary.)*

### Step 2: Copy the Plugin Bundle into Antigravity's Plugins Folder

Install the self-contained `plugin/` folder into your Antigravity user plugins directory (`~/.gemini/config/plugins/webmcp-gate`):

#### macOS / Linux
```bash
mkdir -p ~/.gemini/config/plugins
cp -R ./plugin ~/.gemini/config/plugins/webmcp-gate
```

#### Windows (PowerShell)
```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.gemini\config\plugins" | Out-Null
Copy-Item -Recurse -Force .\plugin "$env:USERPROFILE\.gemini\config\plugins\webmcp-gate"
```

### Step 3: Verify the Launcher Before Opening Antigravity

Run a quick smoke test through the plugin's Node launcher to verify it locates your compiled `v0.3.0` binary cleanly:

```bash
# macOS / Linux
node ~/.gemini/config/plugins/webmcp-gate/scripts/webmcp-gate-launcher.mjs doctor
node ~/.gemini/config/plugins/webmcp-gate/scripts/webmcp-gate-launcher.mjs simulate all
```

```powershell
# Windows (PowerShell)
node "$env:USERPROFILE\.gemini\config\plugins\webmcp-gate\scripts\webmcp-gate-launcher.mjs" doctor
node "$env:USERPROFILE\.gemini\config\plugins\webmcp-gate\scripts\webmcp-gate-launcher.mjs" simulate all
```

Expected `doctor` output (`v0.3.0`):

```json
{
  "a2a_agent_card_path": "/.well-known/agent-card.json",
  "a2a_protocol_version": "1.0",
  "a2a_task_count": 0,
  "allow_cross_origin_iframes": false,
  "allow_loopback_http_testing": false,
  "allowed_https_domains": [],
  "forbidden_callers_enforced": true,
  "forbidden_callers_count": 0,
  "cdp_endpoint_error": null,
  "cdp_endpoint_url": "ws://127.0.0.1:9222/devtools/browser",
  "cdp_endpoint_valid": true,
  "enable_ap2_gated_sales": false,
  "include_debugging_tools": false,
  "oversize_output_reject": true,
  "pinned_tool_count": 0,
  "read_only_only_mvp": true,
  "service": "webmcp-gate",
  "version": "0.3.0",
  "webmcp_api_target": "document.modelContext (Chrome 149-162 / Origin Trial 4163014905550602241)"
}
```

And `simulate all` should report `"allPassed": true`, `"passedCount": 4`, `"scenarioCount": 4`, sealed with an Ed25519 detached JWS receipt.

### Step 4: Enable & Manage in Antigravity Customizations

1. Open **Antigravity -> Customizations -> Plugins**.
2. Locate **WebMCP Gate (`v0.3.0`)** in your installed plugins list.
3. Ensure the **Enabled** toggle is switched on — Antigravity loads the MCP server, `webmcp-gate` skill, and `rules/AGENTS.md` safety invariants live with **no restart required**.
4. In any Antigravity chat, click one of the 3 starter prompts or ask:
   - *"Run `webmcp_doctor` to verify loopback Chrome CDP policy"*
   - *"Run `webmcp_run_commerce_simulation` (`all`) to verify all 4 Ed25519-sealed scenarios"*

> **Important:** Manage plugin enable/disable state exclusively from Antigravity's Customizations UI rather than hand-editing `~/.gemini/config/config.json`.

---

## Configuring Environment Variables & Chrome Loopback CDP

### 1. Plugin MCP Environment (`mcp_config.json`)

Edit `~/.gemini/config/plugins/webmcp-gate/mcp_config.json` to allowlist specific HTTPS domains or customize your CDP endpoint:

```json
{
  "mcpServers": {
    "webmcp-gate": {
      "command": "node",
      "args": [
        "${PLUGIN_ROOT}/scripts/webmcp-gate-launcher.mjs",
        "mcp"
      ],
      "env": {
        "WEBMCP_GATE_CDP_URL": "ws://127.0.0.1:9222/devtools/browser",
        "WEBMCP_GATE_ALLOWED_DOMAINS": "portal.example.com,seller.example.com",
        "WEBMCP_GATE_ENABLE_AP2_GATED_SALES": "false"
      }
    }
  }
}
```

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WEBMCP_GATE_CDP_URL` | `ws://127.0.0.1:9222/devtools/browser` | Loopback-only Chrome CDP WebSocket URL (`127.0.0.1` or `[::1]` only; ports `3000`, `5432`, `7474`, `7687`, `8080` are always rejected). |
| `WEBMCP_GATE_ALLOWED_DOMAINS` | *(empty — fail-closed)* | Comma-separated allowlist of `https://` hostnames permitted for WebMCP tool discovery and invocation. |
| `WEBMCP_GATE_FORBIDDEN_CALLERS` | *(built-in defaults)* | Optional comma-separated additional caller IDs permanently blocked from tool invocation. |
| `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING` | `false` | Set `true` only when testing local `http://127.0.0.1:<port>` or `http://[::1]:<port>` WebMCP harnesses. |
| `WEBMCP_GATE_ENABLE_AP2_GATED_SALES` | `false` | Fail-closed default; set `true` only to unlock Phase 2 AP2 mandate-gated sales execution. |
| `WEBMCP_GATE_BIN` | *(auto-discovered)* | Optional explicit path to the `webmcp-gate` executable if installed outside standard `PATH`/`~/.cargo/bin` locations. |

### 2. Launching Chrome 149–162 for Loopback-Only WebMCP

Never expose Chrome remote debugging to `0.0.0.0`. Always bind strictly to loopback `127.0.0.1`:

```bash
# macOS
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=9222 \
  --user-data-dir=/tmp/chrome-webmcp-dev
```

```bash
# Linux
google-chrome \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=9222 \
  --user-data-dir=/tmp/chrome-webmcp-dev
```

```powershell
# Windows (PowerShell)
& "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" `
  --remote-debugging-address=127.0.0.1 `
  --remote-debugging-port=9222 `
  --user-data-dir="$env:TEMP\chrome-webmcp-dev"
```

---

## Exposed `v0.3.0` Plugin Capabilities

### 2 Bundled Antigravity Subagents (`agents/`)
- **`webmcp-negotiator`** ([`agents/webmcp-negotiator.md`](./agents/webmcp-negotiator.md)) — Two-Brain zero-knowledge B2B commercial negotiation strategist constrained at every turn by `webmcp_reputation_evaluate`, `webmcp_negotiate_brief` (`RedactedNegotiationView`), `webmcp_negotiate_validate_move` (Safe YAML governance + outbound DLP + DoA HITL escalation), and atomic AP2 settlement.
- **`webmcp-sales-auditor`** ([`agents/webmcp-sales-auditor.md`](./agents/webmcp-sales-auditor.md)) — Independent zero-trust compliance & receipt verifier running `webmcp_doctor`, `webmcp_lint_tools`, progressive JCS+BLAKE3 rug-pull checks, `webmcp_run_sales_eval`, `webmcp_reputation_evaluate`, and all 4 Ed25519-sealed commerce simulations.

### 15 MCP Tools (`tools/list`)

| Domain | MCP Tools |
| :--- | :--- |
| **Diagnostics & Policy** | `webmcp_status`, `webmcp_doctor` |
| **Progressive WebMCP Consumer** | `webmcp_discover_tools`, `webmcp_search_tools`, `webmcp_inspect_tool`, `webmcp_invoke_readonly_tool` |
| **Static Linting & Deterministic Evals** | `webmcp_lint_tools`, `webmcp_run_sales_eval` |
| **Seller Surface & Google A2A v1.0** | `webmcp_render_seller_surface`, `webmcp_agent_card`, `webmcp_a2a_rpc` |
| **Zero-Knowledge Negotiation (`v0.3.0`)** | `webmcp_negotiate_brief`, `webmcp_negotiate_validate_move` |
| **KYA / ERC-8004 Reputation (`v0.3.0`)** | `webmcp_reputation_evaluate` |
| **Ed25519 Commerce Simulations** | `webmcp_run_commerce_simulation` (`b2b-rfp`, `hnp-restock`, `adversarial-defense`, `negotiated-reputation-trade`, `all`) |

### 3 `SEP-2640` MCP Skills (`skills/list` + `resources/*` + `prompts/*`)
- `skill://webmcp-gate/SKILL.md` — Zero-Trust Chrome 160 `document.modelContext` progressive discovery & rug-pull pinning.
- `skill://webmcp-a2a-sales/SKILL.md` — Google A2A v1.0 + `UCP-E-000006` + AP2 Mandate Triplet quote-to-close playbook.
- `skill://webmcp-a2a-negotiator/SKILL.md` — Two-Brain zero-knowledge B2B negotiator + `NegotiationArbiter` + KYA/ERC-8004 reputation gate.

---

## Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| `webmcp_doctor` returns `status: "binary_setup_required"` | The launcher could not locate `webmcp-gate` on `PATH`, `~/.cargo/bin`, `~/.local/bin`, or `%LOCALAPPDATA%\WebMcpGate\bin`. Run `cargo install --path .` or set `WEBMCP_GATE_BIN` in `mcp_config.json`. |
| `webmcp_discover_tools` rejects every origin | `WEBMCP_GATE_ALLOWED_DOMAINS` is empty (fail-closed by design). Add your target `https://` hostnames in `mcp_config.json`. |
| `cdp_endpoint_valid: false` | `WEBMCP_GATE_CDP_URL` points to a non-loopback host or a forbidden port (`3000`, `5432`, `7474`, `7687`, `8080`). Pin it to `ws://127.0.0.1:9222/devtools/browser` (or another safe loopback port). |
| Plugin does not appear in Antigravity Customizations | Verify `plugin.json` sits directly at `~/.gemini/config/plugins/webmcp-gate/plugin.json` (not nested one level deeper) and has valid JSON syntax. |
| Binary lookup order | `scripts/webmcp-gate-launcher.mjs` checks in order: `WEBMCP_GATE_BIN` -> `<plugin>/bin/` -> `%LOCALAPPDATA%\WebMcpGate\bin\` (Windows) or `~/.local/bin/` (Unix) -> `<plugin>/../target/release/` -> `~/.cargo/bin/` -> `PATH`. |

---

## Authors & License

- **Authors:** Crispin Courtenay and Gemini
- **License:** Licensed under the **Apache License, Version 2.0** ([LICENSE](../LICENSE)). See [NOTICE](../NOTICE) for attribution details.
