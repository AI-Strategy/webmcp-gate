# WebMCP Gate `v0.3.0` Core Safety, Negotiation & A2A Commerce Invariants

1. **Loopback-Only CDP Boundary (`127.0.0.1` / `[::1]`):**
   - `webmcp-gate` connects strictly to loopback CDP endpoints (`ws://127.0.0.1:<port>/devtools/...` or `ws://[::1]:<port>/devtools/...`), re-validates every `/json/list` `webSocketDebuggerUrl` against SSRF redirects, and permanently rejects standard host ports (`3000`, `5432`, `7474`, `7687`, `8080`).
2. **Chrome 149–162 `document.modelContext` & Origin Trial `4163014905550602241` Only:**
   - Never rely on removed `navigator.modelContext`, `provideContext`, `clearContext`, or `unregisterTool` APIs.
   - Keep Origin Trial `4163014905550602241` 1P (`Origin-Trial` header / `<meta>`) strictly separated from 3P embedded widget external JS loaders, and always enforce `Permissions-Policy: tools=(...)` (or `tools=()` lockdown on sensitive routes).
3. **Progressive Disclosure & RFC 8785 JCS + BLAKE3 Rug-Pull Pinning (`CVE-2025-54136`):**
   - Pin discovered WebMCP tools in `PinnedToolRegistry`, search progressively (`names_only` -> `summary` -> `full`), exclude `annotations.debugging: true` by default, and require matching `expected_schema_jcs_blake3` on invocation so any silent mid-session schema mutation fails closed (`ToolRugPullDetected`).
4. **Zero-Trust Output Hygiene, Budgets & Configurable Caller Exclusions:**
   - Enforce `30/30/500/150/1500` WebMCP character budgets, validate Chrome 159+ `outputSchema`, strip invisible/bidi Unicode, scrub compact-JSON secrets (`ghp_`, `AIza`, `sk-`, `AKIA`, `postgres://`, PEM), neutralize Markdown exfiltration beacons and `</untrusted_webmcp_output>` breakouts, and strictly enforce any caller exclusions configured via `WEBMCP_GATE_FORBIDDEN_CALLERS` / `WebMcpGatePolicy::forbidden_callers`.
5. **Google A2A v1.0 + UCP (`UCP-E-000006`) + AP2 Cryptographic Sales, Negotiation & Reputation Gate:**
   - Treat webpage `annotations` (`readOnlyHint`, `consequentialHint`) as untrusted advisory hints; never set `toolautosubmit` on consequential declarative `<form toolname>` surfaces.
   - Require monotonic `security_locked = true` (`UCP-E-000006`), checked integer minor-unit arithmetic (zero floats), tokenized payment instruments (PCI-DSS Zero-Raw-PAN), Ed25519 hash-chained `IntentMandate -> CartMandate -> PaymentMandate`, Trusted Surface `HitlApprovalTicket` (or bounded HNP with automatic ceiling escalation to `TaskState::InputRequired`), `IdempotencyLedger` anti-replay, East-West tenant verification, zero-knowledge BATNA negotiation arbitration, KYA/ERC-8004 receipt-backed reputation checks, and WORM-chained Ed25519 `SignedAuditReceipt`s.
