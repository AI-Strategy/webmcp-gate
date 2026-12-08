# `webmcp-gate` Architecture & Decision Rationale (`v1.0`)

- **Report Version:** `v1.0`
- **Date:** `2026-12-07`
- **Standalone Project Root:** `https://github.com/AI-Strategy/webmcp-gate`
- **Global Antigravity Plugin:** `~/.gemini/config/plugins/webmcp-gate`
- **Staged Release Binary:** `<LOCALAPPDATA>/WebMcpGate/bin/webmcp-gate` (or `.exe` on Windows)

---

## 1. Why `webmcp-gate` Exists as a Standalone Cross-Project Plugin

Chrome WebMCP (Chrome 160 Origin Trial, `document.modelContext`) is a universal browser-agent transport applicable across any workspace. Packaging `webmcp-gate` as a standalone Rust repository + cross-project plugin achieves three goals:
1. **Cross-Project Reuse:** Any workspace immediately gains `webmcp_status`, `webmcp_doctor`, `webmcp_discover_tools`, and `webmcp_invoke_readonly_tool` without duplicating code or dependencies.
2. **Spec-Churn Isolation:** Chrome deprecated and removed `navigator.modelContext`, `provideContext()`, `clearContext()`, and `unregisterTool()` across Chrome 147–152 in favor of `document.modelContext` (`getTools({ fromOrigins })`, `executeTool(tool, inputObject)`). Keeping WebMCP in a dedicated standalone crate insulates larger multi-crate workspaces from W3C Community Group draft churn.
3. **Zero-Trust Security Boundary:** WebMCP tools execute inside the user's live authenticated browser tab/cookies, requiring strict loopback pinning, HTTPS origin allowlisting, prompt-injection defense, advisory-annotation skepticism, and pre-ingestion secret scrubbing.

---

## 2. Key Engineering Trade-Offs

| Decision | Chosen Design | Alternative Rejected & Rationale |
| :--- | :--- | :--- |
| **Loopback CDP Transport** | Pure-Rust `std::net::TcpStream` RFC 6455 WebSocket client (`src/cdp.rs`, `#![forbid(unsafe_code)]`) with only 4 crate deps (`blake3`, `serde`, `serde_json`, `thiserror`). | `tokio` + `tokio-tungstenite` + `rustls` was rejected because `webmcp-gate` strictly forbids non-loopback/remote WebSockets; pure `std` compiles in `20s`, produces a compact standalone binary, and minimizes supply-chain surface. |
| **Chrome 160 `Tool` Non-Serializability** | In-page JS wrapper (`build_chrome160_get_tools_js`) explicitly projects each `Tool` into `{ name, description, inputSchema, outputSchema, annotations, origin }`. | Calling `JSON.stringify(tools)` directly fails on Chrome 160's non-serializable `Tool` interface. |
| **Zero-Trust Annotation Defense (Phase 1 Read-Only MVP)** | Requires `readOnlyHint == true`, `consequentialHint == false`, allowlisted HTTPS origin, **and** rejects mutating tool verbs (`delete`, `pay`, `checkout`, `transfer`, `submit`, etc.) regardless of `readOnlyHint`. | Trusting `annotations.readOnlyHint` alone allows adversarial webpages to spoof read-only hints on destructive actions. |
| **Output Secret Scrubbing (Zero-Raw-Secret Alignment)** | Linear $O(N)$ prefix + credentialed-URI + Shannon entropy ($\ge 4.25\text{ bits/char}$) scrubber (`src/sanitizer.rs`) plus `<untrusted_webmcp_output>` XML delimiting. | Passing raw webpage tool outputs straight to LLM context risks leaking active browser session tokens or indirect prompt injection. |

---

## 3. Logged Verification Receipts (`2026-12-07`, `v0.1.0`)

| Check | Command | Run ID / Exit | Result |
| :--- | :--- | :--- | :--- |
| **Clippy** | `cargo clippy -p webmcp-gate --no-deps --all-targets -- -D warnings` | Exit `0` | `0` errors, `0` warnings (`0.86s`) |
| **Nextest** | `cargo nextest run -p webmcp-gate --lib` | `eed18c30-95bf-4e58-8126-56e9e413cdde` | **`6/6` passed** (`0.243s`, `0` failed) |
| **Release Build** | `cargo build -p webmcp-gate --release` | Exit `0` | Optimized binary built in `20.07s` |
| **Plugin Launcher Smoke Test** | `node "<plugin-root>/scripts/webmcp-gate-launcher.mjs" doctor` | Exit `0` | Verified live JSON output (`cdp_endpoint_valid: true`, `read_only_only_mvp: true`, `forbidden_callers_enforced: true`) |
