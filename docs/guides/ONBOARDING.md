# New User Onboarding Guide (`webmcp-gate v0.5.1`)

Welcome to **`webmcp-gate`** — a pure-Rust, zero-trust reference monitor and gateway for **W3C WebMCP (`document.modelContext`)**, **MCP Skills (`SEP-2640`)**, **Google A2A v1.0 / UCP / FIDO AP2 v0.2 commerce**, **Two-Brain Behavioral-DP Negotiation**, and **Dinic Max-Flow KYA/ERC-8004 Reputation**, backed by a **252-theorem Lean 4 Verified Security Kernel**.

> **Zero API Keys Required to Get Started:** Every core CLI subcommand, offline evaluation, Ed25519-sealed commerce simulation, stdio MCP server, and loopback HTTP server runs **100% locally** with zero external LLM API keys or cloud accounts.

For full system requirements, toolchains, and library inventories, see **[Prerequisites & Required Libraries](./PREREQUISITES_AND_LIBRARIES.md)**.

---

## 1. Choose Your Onboarding Path

| Goal | What You Need | Jump To |
| :--- | :--- | :--- |
| **Evaluate & explore locally** (CLI, simulations, evals, 6-stage demo) | Prebuilt binary *or* Rust `1.100+` | [Section 2: 5-Minute First Run](#2-5-minute-first-run) |
| **Use inside Google Antigravity** (16 MCP tools, 2 custom agents, 3 skills) | Binary + Node.js `18+` (`22+` recommended) | [Section 3: Antigravity Plugin & MCP Server](#3-antigravity-plugin--mcp-server) |
| **Discover & invoke live browser WebMCP tools** | Chrome `149+` / Edge `150+` / Brave `1.102.2+` | [Section 4: Connecting a Live WebMCP Browser](#4-connecting-a-live-webmcp-browser) |
| **Host a Seller Storefront / A2A / UCP / Edge Verifier** | Rust `1.100+` (+ `wasm32` target for edge) | [Section 5: HTTP Server, Middleware & WASM](#5-http-server-middleware--wasm) |
| **Configure company sales rules & OWASP guards** | Editable Markdown forms & YAML | [Section 6: Configuring Governance & Security](#6-configuring-governance--security) |
| **Contribute or run formal verification** | Rust `1.100+`, Lean `4.20.0`, Python `3.10+`, Docker (Kani) | [`CONTRIBUTING.md`](../../CONTRIBUTING.md) & [`LEAN4_VERIFICATION_GUIDE.md`](./LEAN4_VERIFICATION_GUIDE.md) |

---

## 2. 5-Minute First Run

### Step 1: Install `webmcp-gate`

Choose one of three installation methods:

1. **Prebuilt Release Binary (Fastest — no Rust toolchain required):**
   Download the archive for your platform (`win32-x64`, `linux-x64`, `darwin-arm64`, or `darwin-x64`) from [GitHub Releases](https://github.com/AI-Strategy/webmcp-gate/releases) and verify its digest against `SHA256SUMS.txt`.
2. **Install from `crates.io`:**
   ```bash
   cargo install webmcp-gate
   ```
3. **Build from Source:**
   ```bash
   git clone https://github.com/AI-Strategy/webmcp-gate.git
   cd webmcp-gate
   cargo build --release
   ```
   The compiled binary is at `./target/release/webmcp-gate` (or `.\target\release\webmcp-gate.exe` on Windows).

### Step 2: Run the Core Offline Smoke Checks

All commands below are deterministic and require no browser or API key:

```bash
# 1. Verify loopback CDP guardrails, forbidden host ports, and active policy
webmcp-gate doctor

# 2. Static-lint the canonical 5-tool A2A Seller WebMCP surface (or pass --tools <file>)
webmcp-gate lint

# 3. Run the built-in 5-case deterministic A2A sales & sanitizer eval suite
webmcp-gate eval

# 4. Emit a normative Google A2A v1.0 Seller AgentCard JSON
webmcp-gate agent-card

# 5. Execute all 4 Ed25519-sealed A2A commerce & negotiation simulations (17/17 steps)
webmcp-gate simulate all
```

If you cloned the repository, you can also run the 6-stage **Two-Brain Chrome 160 + Gemini A2A Negotiator** reference demo completely offline:

```bash
cargo run --example gemini_a2a_negotiator_demo
```

---

## 3. Antigravity Plugin & MCP Server

### Option A: Standalone Stdio MCP Server

Any MCP-compatible host (`2024-11-05`, `2025-03-26`, `2025-06-18`, or `2025-11-25`) can spawn `webmcp-gate` over stdio:

```bash
webmcp-gate mcp
```

This exposes **16 hardened MCP tools** (including `webmcp_discover_tools`, `webmcp_repin_origin`, `webmcp_invoke_readonly_tool`, `webmcp_a2a_rpc`, `webmcp_negotiate_brief`, `webmcp_negotiate_validate_move`, and `webmcp_reputation_evaluate`), **3 `SEP-2640` MCP Skills**, and **3 fallback prompts**, all behind a `4 MiB` JSON-RPC framing cap and universal caller gating.

### Option B: Google Antigravity Global Plugin (Recommended)

The [`plugin/`](../../plugin/README.md) bundle registers the MCP server via a zero-dependency `O_NOFOLLOW` descriptor-pinned Node.js launcher (`scripts/webmcp-gate-launcher.mjs`), along with:
- **2 Custom Agents:** `webmcp-negotiator` and `webmcp-sales-auditor`
- **6 Always-On Safety Rules:** `rules/AGENTS.md`
- **SHA-256 + Ed25519 Binary Pinning:** `bin/webmcp-gate-manifest.json`

Follow the step-by-step macOS, Linux, and Windows PowerShell setup instructions in **[`plugin/README.md`](../../plugin/README.md)**.

---

## 4. Connecting a Live WebMCP Browser

By default, `webmcp-gate` is **fail-closed**: it refuses to contact any browser origin until you explicitly allowlist it, and it **only** connects to loopback DevTools endpoints (`127.0.0.1` or `[::1]`).

### Step 1: Launch a WebMCP-Capable Browser on Loopback CDP

```bash
# macOS (Google Chrome 149+)
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
  --enable-features=WebMCP \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=9222 \
  --user-data-dir=/tmp/webmcp-dev-profile
```

```powershell
# Windows PowerShell (Google Chrome 149+)
& "C:\Program Files\Google\Chrome\Application\chrome.exe" `
  --enable-features=WebMCP `
  --remote-debugging-address=127.0.0.1 `
  --remote-debugging-port=9222 `
  --user-data-dir="$env:TEMP\webmcp-dev-profile"
```

> **Note:** For public HTTPS storefronts without the `--enable-features=WebMCP` flag, register for the Chrome (`4163014905550602241`) or Edge (`0b76fe60-b266-458e-a285-04e375c0c31a`) Origin Trial, or use `@w3c/webmcp-polyfill`.

### Step 2: Allowlist Target Origins & Probe CDP

```bash
# macOS / Linux
export WEBMCP_GATE_ALLOWED_DOMAINS="store.example.com"
webmcp-gate doctor --probe-cdp
```

```powershell
# Windows PowerShell
$env:WEBMCP_GATE_ALLOWED_DOMAINS = "store.example.com"
webmcp-gate doctor --probe-cdp
```

For local HTTP development harnesses (`http://127.0.0.1:4173`), explicitly opt in:
```bash
export WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING=1
export WEBMCP_GATE_ALLOWED_DOMAINS="127.0.0.1:4173"
```
*(Host ports `3000`, `5432`, `7474`, `7687`, and `8080` are permanently rejected by policy to protect local dev databases and control planes.)*

### Step 3: Progressive Disclosure Workflow

When invoking live browser tools via MCP, always follow the pinned 4-step sequence:
1. **`webmcp_discover_tools`** — Discovers `document.modelContext` tools inside an isolated world, pins 8-field JCS+BLAKE3 digests, and mints a `nav_epoch` capability token.
2. **`webmcp_search_tools`** — Searches pinned tools at `names_only` or `summary` detail to save context tokens.
3. **`webmcp_inspect_tool`** — Fetches the full `inputSchema`, `outputSchema`, and `schema_jcs_blake3` for one tool.
4. **`webmcp_invoke_readonly_tool`** — Passes `(caller_id, origin, tool_name, expected_schema_jcs_blake3, capability_token, input)`. Any 1-bit live schema drift fails closed with `ToolRugPullDetected`. For legitimate SPA `toolchange` updates, call **`webmcp_repin_origin`** (`allow_approved_repin: true`).

---

## 5. HTTP Server, Middleware & WASM

### Loopback HTTP / A2A / SSE / MCP Daemon (`webmcp-gate serve`)

Start the pure-Rust (`std::net::TcpListener`) loopback server:

```bash
webmcp-gate serve --bind 127.0.0.1:9440
```

Exposed routes:
- `GET /healthz` — Liveness check
- `GET /.well-known/agent-card.json` — Detached-JWS signed Google A2A v1.0 `AgentCard`
- `GET /.well-known/ucp` — Universal Commerce Protocol (`UCP-E-000006`) discovery manifest
- `POST /a2a` & `POST /a2a/stream` — Authenticated A2A v1.0 JSON-RPC (RFC 9449 `dpop+jwt` / `x402`)
- `GET /a2a/v1/tasks/{id}/events` — Authenticated Server-Sent Events (SSE) task stream
- `POST /mcp` — MCP Streamable HTTP sharing the exact caller-gating choke-point as `webmcp-gate mcp`

### Companion Crates

- **`webmcp-gate-middleware`** ([`crates/webmcp-gate-middleware/README.md`](../../crates/webmcp-gate-middleware/README.md)) — Framework-agnostic HTTP middleware for Axum, Actix, Rocket, Warp, or Hyper storefronts (Origin Trial headers, `Permissions-Policy: tools=(...)`, `/.well-known/agent-card.json`, `/.well-known/ucp`, and `X-A2A-Extensions`).
- **`webmcp-gate-wasm`** ([`crates/webmcp-gate-wasm/README.md`](../../crates/webmcp-gate-wasm/README.md)) — Zero-I/O cryptographic edge verifier compiled for `wasm32-wasip1` and `wasm32-unknown-unknown` (Cloudflare Workers, Fastly Compute, browser WebWorkers).

---

## 6. Configuring Governance & Security

### Essential Environment Variables

> **Copy-Paste Template:** See [`config/webmcp-gate.env.example`](../../config/webmcp-gate.env.example) for a complete, commented reference of every supported variable. Because `webmcp-gate` intentionally has no `dotenv` dependency, `.env` files are **not** auto-loaded — source them in your shell, pass `--env-file` to Docker/systemd, or copy values into [`plugin/mcp_config.json`](../../plugin/mcp_config.json).

| Category | Variables | Default | Notes |
| :--- | :--- | :--- | :--- |
| **Browser & Origin Safety** | `WEBMCP_GATE_CDP_URL`, `WEBMCP_GATE_ALLOWED_DOMAINS`, `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING` | `ws://127.0.0.1:9222/devtools/browser`, empty, `false` | Fail-closed; HTTPS origins required unless loopback testing is explicitly enabled. |
| **Caller Identity** | `WEBMCP_GATE_AUTHENTICATED_CALLER`, `WEBMCP_GATE_FORBIDDEN_CALLERS` | unset / empty | Enforced across all 16 MCP tools at the top dispatch choke-point. |
| **Keys & Sealed Profiles** | `WEBMCP_GATE_KEY_FILE` / `WEBMCP_GATE_KEY_HEX`, `WEBMCP_GATE_NEGOTIATION_PROFILES_FILE` / `_JSON` | Ephemeral CSPRNG / built-in USD profiles | Never pass raw BATNAs or cost bases over MCP; seal them server-side by `policy_profile_id`. |
| **AP2 Sales & KYA** | `WEBMCP_GATE_ENABLE_AP2_GATED_SALES`, `WEBMCP_GATE_SALES_KEYS_JSON`, `WEBMCP_GATE_KYA_BINDINGS_JSON`, `WEBMCP_GATE_TRUSTED_GATE_VKS` | `false` / session defaults | Unlock Phase 2 AP2 mandate-gated execution and persistent KYA reputation verification. |
| **Optional Integrations** | `GEMINI_API_KEY` *(requires `--features gemini-decisions`)*, `WEBMCP_GATE_LEAN_COSIGNER_MODE` (`off` / `shadow_log` / `enforce_high_value`) | unset / `off` | Opt-in live `gemini-decision-1` classifier and high-value Lean 4 runtime co-signer. |

### Ready-to-Use Company Blueprints & Forms

Start from one of the three complete reference configurations in [`docs/examples/README.md`](../examples/README.md):
- **[Apex Robotics Manufacturing](../examples/apex-robotics-mfg/README.md)** — US B2B Buyer (bounded HNP up to `$500` via `x402`, multi-tier HITL up to `$250k`).
- **[Solstice Cloud & Hardware Supply](../examples/solstice-cloud-supply/README.md)** — B2B Seller Storefront (Two-Brain negotiation, `20%` gross margin floor, Net-60 ERC-8004 credit gate).
- **[Meridian MedTech Diagnostics](../examples/meridian-medtech-eu/README.md)** — Regulated EU Buyer (strict `€0` zero-HNP, 100% HITL, 10-year WORM retention).

Customize your own rules using the editable intake forms in [`docs/forms/`](../forms/):
- [`CLIENT_SALES_RULES_FORM.md`](../forms/CLIENT_SALES_RULES_FORM.md)
- [`AGENT_CONFIG_FORM.md`](../forms/AGENT_CONFIG_FORM.md)
- [`OWASP_SECURITY_SETTINGS_FORM.md`](../forms/OWASP_SECURITY_SETTINGS_FORM.md)
- [`GEMINI_DECISION_RULES_FORM.md`](../forms/GEMINI_DECISION_RULES_FORM.md)
- [`LEAN4_INVARIANTS_FORM.md`](../forms/LEAN4_INVARIANTS_FORM.md)

---

## 7. Common Pitfalls & Quick Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `OriginNotAllowlisted` on discovery | `WEBMCP_GATE_ALLOWED_DOMAINS` is empty (fail-closed default) | Export `WEBMCP_GATE_ALLOWED_DOMAINS="your-domain.example"`. |
| `ForbiddenHostPort` on CDP or `serve` | Target uses reserved port `3000`, `5432`, `7474`, `7687`, or `8080` | Use another loopback port (e.g., `9222` for CDP, `9440` for `serve`). |
| Rust compile error on `edition = "2024"` | `rustc` older than MSRV `1.100` | Run `rustup update stable` and verify `rustc --version` is `>= 1.100`. |
| Antigravity launcher rejects binary | Binary SHA-256/size not recorded in `webmcp-gate-manifest.json` | Re-run the manifest update snippet in [`plugin/README.md`](../../plugin/README.md). |
| `ToolRugPullDetected` during invoke | Page mutated a tool schema or navigated after pinning | Re-inspect the site and call `webmcp_repin_origin` if the SPA update is legitimate. |
| `CallerImpersonation` / `ForbiddenCaller` | `caller_id` conflicts with `WEBMCP_GATE_AUTHENTICATED_CALLER` or `WEBMCP_GATE_FORBIDDEN_CALLERS` | Align the caller argument with your host-attested principal. |

---

## 8. Next Steps

- **[Prerequisites & Required Libraries](./PREREQUISITES_AND_LIBRARIES.md)** — Detailed breakdown of toolchains, system dependencies, Cargo crates, feature flags, and optional verification tools.
- **[Documentation Hub](../README.md)** — Full index of architecture records (`v1.0`–`v5.0`), security audits, OWASP GenAI 2026 coverage, and test logs.
- **[Deterministic Sales Process Guide](./DETERMINISTIC_SALES_PROCESS.md)** — Deep dive into the AP2 Mandate Triplet and quote-to-close lifecycle.
- **[Contributing Guide](../../CONTRIBUTING.md)** — Engineering invariants, local verification checklist, and PR workflow.
