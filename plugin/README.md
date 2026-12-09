# Plugging `webmcp-gate` (`v0.6.0`) into Antigravity Plugins

This guide explains how to install, pin, configure, and verify **`webmcp-gate` `v0.6.0`** as a global cross-project plugin inside **Google Antigravity**. Once installed, every workspace automatically gains **2 dedicated custom agents** (`webmcp-negotiator` and `webmcp-sales-auditor`), all **17 hardened MCP tools** (including `webmcp_emergency_halt` with Ed25519 `SignedOperatorEmergencyCommand`), **3 `SEP-2640` MCP Skills**, **6 always-on zero-trust safety rules**, **4 Ed25519-sealed A2A commerce & negotiation simulations**, and complete mediation backed by a **282-theorem (269 exported) Lean 4 Verified Security Kernel**—with live toggle control in Antigravity's **Customizations -> Plugins** UI.

---

## Visual Walkthrough

### 1. Antigravity Customizations -> Plugins Manager
![Antigravity Plugins Manager showing WebMCP Gate enabled with 15 MCP tools, bundled skill, and starter prompts](../docs/assets/antigravity_plugin_manager_v030.jpg)

### 2. Active Agent Session (`webmcp_doctor`, KYA Reputation, ZK Negotiation & 4/4 Simulations)
![Antigravity Agent workflow running WebMCP Gate doctor, KYA/ERC-8004 reputation evaluation, ZK negotiation arbiter, and 4/4 Ed25519-attested simulations](../docs/assets/antigravity_agent_workflow_v030.jpg)

> *Note: Visual walkthrough screenshots show the Antigravity Plugins UI layout; runtime tool schemas, binary descriptor pinning, and version strings in this release operate under the `v0.6.0` Verified Security Kernel.*

---

## What Ships Inside `plugin/`

The [`plugin/`](./.) directory in this repository is a complete, self-contained Antigravity plugin bundle:

```text
~/.gemini/config/plugins/webmcp-gate/
├── plugin.json                         # Antigravity plugin manifest (v0.6.0, logo, 3 starter prompts)
├── README.md                           # User-facing plugin documentation (this file)
├── mcp_config.json                     # Stdio MCP server wiring via ${PLUGIN_ROOT}
├── agents/
│   ├── webmcp-negotiator.md            # Server-sealed Behavioral-DP ZK commercial negotiation subagent
│   └── webmcp-sales-auditor.md         # Zero-trust WebMCP, A2A/AP2 & Verified Kernel auditor subagent
├── assets/
│   └── logo.svg                        # High-contrast plugin icon for light/dark themes
├── bin/
│   └── webmcp-gate-manifest.json       # Cross-platform SHA-256 + Ed25519 release binary manifest (RT-15)
├── rules/
│   └── AGENTS.md                       # 6 always-on v0.6.0 zero-trust & Verified Kernel invariants
├── scripts/
│   └── webmcp-gate-launcher.mjs        # O_NOFOLLOW descriptor-pinned Ed25519 + SHA-256 Node ESM launcher
└── skills/
    └── webmcp-gate/
        └── SKILL.md                    # v0.6.0 playbook (pinned WebMCP + sealed ZK negotiation + Dinic KYA)
```

---

## Prerequisites

> **Zero API Keys Required:** `webmcp-gate` runs 100% locally with zero external LLM API calls and zero cloud SDKs. You do **not** need to configure any OpenAI, Anthropic, Gemini, or cloud API keys to build, test, run simulations, or use this plugin in Antigravity.

1. **Rust Toolchain (`1.100+`, Edition `2024`)** — required to compile the pure-Rust `webmcp-gate` binary (`#![forbid(unsafe_code)]`).
2. **Node.js `18+`** (`v22+` recommended) — runs the zero-dependency `O_NOFOLLOW` descriptor-pinned launcher (`scripts/webmcp-gate-launcher.mjs`).
3. **W3C WebMCP-capable Chromium browser** *(optional — only needed for live browser `document.modelContext` discovery: Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, or `@w3c/webmcp-polyfill`)* launched with loopback-only DevTools debugging (`127.0.0.1` / `[::1]`).

---

## Step-by-Step Installation (`v0.6.0` Descriptor-Pinned Binary Setup)

To close CWD/`PATH` binary-planting and symlink TOCTOU vectors (`RT-15`), `webmcp-gate v0.6.0` retires legacy unpinned `WEBMCP_GATE_BIN` and ambient `PATH` probing. Instead, the launcher verifies `${PLUGIN_ROOT}/bin/webmcp-gate[.exe]` via `O_NOFOLLOW` descriptor-streamed SHA-256 against `bin/webmcp-gate-manifest.json` (plus native Ed25519 manifest signature verification when configured).

### Step 1: Clone & Build the `webmcp-gate v0.6.0` Release Binary

```bash
git clone https://github.com/AI-Strategy/webmcp-gate.git
cd webmcp-gate
cargo build --release
```

### Step 2: Copy the Plugin Bundle & Stage the Verified Binary + SHA-256 Manifest

#### macOS / Linux
```bash
mkdir -p ~/.gemini/config/plugins
cp -R ./plugin ~/.gemini/config/plugins/webmcp-gate
cp ./target/release/webmcp-gate ~/.gemini/config/plugins/webmcp-gate/bin/webmcp-gate
chmod 755 ~/.gemini/config/plugins/webmcp-gate/bin/webmcp-gate

# Populate your platform target's sha256 and sizeBytes in webmcp-gate-manifest.json
node -e '
  const fs = require("node:fs");
  const crypto = require("node:crypto");
  const p = process.env.HOME + "/.gemini/config/plugins/webmcp-gate/bin";
  const bin = p + "/webmcp-gate";
  const mPath = p + "/webmcp-gate-manifest.json";
  const bytes = fs.readFileSync(bin);
  const sha = crypto.createHash("sha256").update(bytes).digest("hex");
  const m = JSON.parse(fs.readFileSync(mPath, "utf8"));
  const key = `${process.platform}-${process.arch}`;
  m.targets[key] = { binary: "webmcp-gate", sha256: sha, sizeBytes: bytes.length };
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2) + "\n");
'
```

#### Windows (PowerShell)
```powershell
$pluginDest = "$env:USERPROFILE\.gemini\config\plugins\webmcp-gate"
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.gemini\config\plugins" | Out-Null
Copy-Item -Recurse -Force .\plugin $pluginDest
Copy-Item -Force .\target\release\webmcp-gate.exe "$pluginDest\bin\webmcp-gate.exe"

# Populate win32-x64 (or win32-arm64) sha256 and sizeBytes in webmcp-gate-manifest.json
$binFile = Get-Item "$pluginDest\bin\webmcp-gate.exe"
$sha = (Get-FileHash -Algorithm SHA256 $binFile.FullName).Hash.ToLowerInvariant()
$manifestPath = "$pluginDest\bin\webmcp-gate-manifest.json"
$manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
$archKey = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "win32-arm64" } else { "win32-x64" }
$manifest.targets.$archKey.sha256 = $sha
$manifest.targets.$archKey.sizeBytes = [int64]$binFile.Length
$manifest | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 $manifestPath
```

### Step 3: Verify the Descriptor-Pinned Launcher Before Opening Antigravity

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

Expected `doctor` output (`v0.6.0`):

```json
{
  "a2a_agent_card_path": "/.well-known/agent-card.json",
  "a2a_protocol_version": "1.0",
  "a2a_task_count": 0,
  "allow_cross_origin_iframes": false,
  "allow_loopback_http_testing": false,
  "allowed_https_domains": [],
  "cdp_endpoint_error": null,
  "cdp_endpoint_url": "ws://127.0.0.1:9222/devtools/browser",
  "cdp_endpoint_valid": true,
  "chrome_origin_trial_id": "4163014905550602241",
  "edge_origin_trial_id": "0b76fe60-b266-458e-a285-04e375c0c31a",
  "enable_ap2_gated_sales": false,
  "forbidden_callers_count": 0,
  "forbidden_callers_enforced": true,
  "include_debugging_tools": false,
  "oversize_output_reject": true,
  "pinned_tool_count": 0,
  "read_only_only_mvp": true,
  "service": "webmcp-gate",
  "version": "0.6.0",
  "webmcp_api_target": "W3C WebMCP document.modelContext — Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, @w3c/webmcp-polyfill"
}
```

And `simulate all` reports `"allPassed": true`, `"passedCount": 4`, `"scenarioCount": 4`, sealed with domain-isolated `webmcp-simulation-receipt+jws` receipts.

### Step 4: Enable & Manage in Antigravity Customizations

1. Open **Antigravity -> Customizations -> Plugins**.
2. Locate **WebMCP Gate (`v0.6.0`)** in your installed plugins list.
3. Ensure the **Enabled** toggle is switched on — Antigravity loads the MCP server, `webmcp-gate` skill, custom subagents, and `rules/AGENTS.md` safety invariants live with **no restart required**.
4. In any Antigravity chat, click one of the 3 starter prompts or ask:
   - *"Run `webmcp_doctor` to verify loopback Chrome CDP policy"*
   - *"Run `webmcp_run_commerce_simulation` (`all`) to verify all 4 Ed25519-sealed scenarios"*

> **Important:** Manage plugin enable/disable state exclusively from Antigravity's Customizations UI rather than hand-editing `~/.gemini/config/config.json`.

---

## Configuring Environment Variables & Chrome Loopback CDP

### 1. Plugin MCP Environment (`mcp_config.json`)

Edit `~/.gemini/config/plugins/webmcp-gate/mcp_config.json` to allowlist specific HTTPS domains, bind an authenticated MCP caller principal, or configure server-sealed negotiation profiles:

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
| `WEBMCP_GATE_CDP_URL` | `ws://127.0.0.1:9222/devtools/browser` | Loopback-only Chrome CDP WebSocket URL (`127.0.0.1` or `[::1]` only; strict `/devtools/` path grammar; ports `3000`, `5432`, `7474`, `7687`, `8080` are always rejected). |
| `WEBMCP_GATE_ALLOWED_DOMAINS` | *(empty — fail-closed)* | Comma-separated RFC 6454 `https://` hostnames (or explicit `host:port`) permitted for WebMCP discovery and invocation. |
| `WEBMCP_GATE_FORBIDDEN_CALLERS` | *(empty)* | Comma-separated caller IDs permanently blocked across all 17 MCP tools and HTTP `/a2a*` (`CanonicalCallerId`). |
| `WEBMCP_GATE_AUTHENTICATED_CALLER` | *(unset)* | Host-attested MCP caller principal enforced across all 17 MCP tools and HTTP `/a2a*` (`SOTA-07`, `RT2-01`). |
| `WEBMCP_GATE_OPERATOR_VKS` | *(unset)* | Authorized Ed25519 operator verifying keys for `webmcp_emergency_halt` (`SignedOperatorEmergencyCommand`, `RT2-01`/`RT2-02`). |
| `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING` | `false` | Set `true` only when testing local `http://127.0.0.1:<port>` or `http://[::1]:<port>` harnesses (requires explicit `host:port` allowlisting). |
| `WEBMCP_GATE_ENABLE_AP2_GATED_SALES` | `false` | Fail-closed default; set `true` only to unlock Phase 2 AP2 mandate-gated sales execution. |
| `WEBMCP_GATE_KEY_FILE` / `WEBMCP_GATE_NEGOTIATION_PROFILES_FILE` | *(CSPRNG / built-in USD)* | Path to operator 32-byte Ed25519 master seed (`Zeroizing`) and server-sealed `SealedNegotiationProfile` JSON file (`RT-03`). |
| `WEBMCP_GATE_LEAN_COSIGNER_MODE` | `off` | Optional runtime Lean 4 sidecar mode (`off`, `shadow_log`, `enforce_high_value`) for deals `>= WEBMCP_GATE_COSIGN_THRESHOLD_MINOR` (`SOTA-01`). |
| `WEBMCP_GATE_PINNED_BINARY_PATH` + `WEBMCP_GATE_EXPECTED_SHA256` | `${PLUGIN_ROOT}/bin/...` | Optional explicit absolute binary override paired with mandatory 64-hex SHA-256 digest (`WEBMCP_GATE_BIN` is retired per `RT-15`). |
| `WEBMCP_GATE_RELEASE_PUBLIC_KEY_PEM` + `WEBMCP_GATE_REQUIRE_MANIFEST_SIGNATURE` | *(manifest / `0`)* | Ed25519 public key PEM and strict signature enforcement flag for `bin/webmcp-gate-manifest.json`. |

### 2. Launching a W3C WebMCP Browser (Chrome 149+ OT / Edge 150+ OT / Brave 1.102.2+) for Loopback-Only CDP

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

## Exposed `v0.6.0` Plugin Capabilities

### 2 Bundled Antigravity Subagents (`agents/`)
- **`webmcp-negotiator`** ([`agents/webmcp-negotiator.md`](./agents/webmcp-negotiator.md)) — Two-Brain zero-knowledge B2B commercial negotiation strategist constrained at every turn by gate-verified `webmcp_reputation_evaluate`, server-sealed `webmcp_negotiate_brief` (`policy_profile_id` -> `RedactedNegotiationView`), stateful `webmcp_negotiate_validate_move` (GAAP margin + gross-list DoA + Behavioral-DP anti-oracle + UTS #39 DLP), and split-key AP2 settlement.
- **`webmcp-sales-auditor`** ([`agents/webmcp-sales-auditor.md`](./agents/webmcp-sales-auditor.md)) — Independent zero-trust compliance & receipt verifier auditing `webmcp_doctor`, `webmcp_lint_tools`, pinned-only `webmcp_invoke_readonly_tool` rug-pull checks, `webmcp_run_sales_eval`, gate-verified `webmcp_reputation_evaluate`, and all 4 Ed25519-sealed commerce simulations.

### 17 Hardened MCP Tools (`tools/list`)

| Domain | MCP Tools (`v0.6.0`) |
| :--- | :--- |
| **Diagnostics, Policy & Kill Switch** | `webmcp_status`, `webmcp_doctor` *(supports CLI `--probe-cdp`)*, `webmcp_emergency_halt` *(Ed25519 `SignedOperatorEmergencyCommand` halt/resume/reset for unified `OwaspSecurityMonitor`)* |
| **Progressive Isolated-World WebMCP Consumer** | `webmcp_discover_tools`, `webmcp_repin_origin` *(controlled `toolchange` diff/re-pin)*, `webmcp_search_tools`, `webmcp_inspect_tool`, `webmcp_invoke_readonly_tool` *(pinned-only; legacy `"tool"` removed)* |
| **Static Linting & Deterministic Evals** | `webmcp_lint_tools`, `webmcp_run_sales_eval` |
| **Seller Surface & Authenticated Google A2A v1.0** | `webmcp_render_seller_surface`, `webmcp_agent_card`, `webmcp_a2a_rpc` *(DPoP / `x402` / AP2 witness-gated)* |
| **Server-Sealed Behavioral-DP Negotiation (`v0.6.0`)** | `webmcp_negotiate_brief` *(`policy_profile_id`)*, `webmcp_negotiate_validate_move` *(`policy_profile_id`, stateful session)* |
| **Gate-Verified Dinic KYA / ERC-8004 Reputation (`v0.6.0`)** | `webmcp_reputation_evaluate` *(gate-signed `{ settlement_receipt, attestation }` + Dinic max-flow)* |
| **Ed25519 Commerce Simulations** | `webmcp_run_commerce_simulation` (`b2b-rfp`, `hnp-restock`, `adversarial-defense`, `negotiated-reputation-trade`, `all`) |

### 3 `SEP-2640` MCP Skills (`skills/list` + `resources/*` + `prompts/*`)
- `skill://webmcp-gate/SKILL.md` — Zero-Trust Chrome 160 `document.modelContext` isolated-world discovery, pinned-only invocation & CSPRNG nonce spotlighting.
- `skill://webmcp-a2a-sales/SKILL.md` — Google A2A v1.0 + DPoP + `UCP-E-000006` + AP2 v0.2 Mandate Triplet quote-to-close playbook.
- `skill://webmcp-a2a-negotiator/SKILL.md` — Server-sealed Two-Brain B2B negotiator + Behavioral-DP `NegotiationArbiter` + Dinic max-flow KYA/ERC-8004 reputation gate.

---

## Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| `webmcp_doctor` returns `status: "binary_setup_required"` (`0.6.0-fallback`) | `${PLUGIN_ROOT}/bin/webmcp-gate[.exe]` is not staged yet. Copy the compiled release binary into `plugin/bin/` and populate its `sha256` & `sizeBytes` in `plugin/bin/webmcp-gate-manifest.json` (Step 2). |
| Launcher exits with `Legacy unpinned WEBMCP_GATE_BIN is retired (RT-15)` | Remove `WEBMCP_GATE_BIN` from your environment / `mcp_config.json`; stage into `${PLUGIN_ROOT}/bin/` or set both `WEBMCP_GATE_PINNED_BINARY_PATH` and 64-hex `WEBMCP_GATE_EXPECTED_SHA256`. |
| Launcher exits with `SHA-256 integrity verification FAILED` or `Refusing symbolic link` | The binary in `bin/` was rebuilt without updating `bin/webmcp-gate-manifest.json`, or a symlink/world-writable path (`0o022`) was detected. Re-run Step 2 to copy a regular file and refresh the manifest SHA-256. |
| `webmcp_discover_tools` rejects every origin | `WEBMCP_GATE_ALLOWED_DOMAINS` is empty (fail-closed by design). Add your target canonical `https://` hostnames in `mcp_config.json`. |
| `cdp_endpoint_valid: false` | `WEBMCP_GATE_CDP_URL` points to a non-loopback host, an invalid `/devtools/` path, or a forbidden port (`3000`, `5432`, `7474`, `7687`, `8080`). Pin it to `ws://127.0.0.1:9222/devtools/browser`. |

---

## Authors & License

- **Authors:** Crispin Courtenay and Gemini
- **License:** Licensed under the **Apache License, Version 2.0** ([LICENSE](../LICENSE)). See [NOTICE](../NOTICE) for attribution details.
