use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::SUPPORTED_MCP_PROTOCOL_VERSIONS;

pub(super) fn negotiate_protocol_version(req: &Value) -> &'static str {
    if let Some(requested) = req
        .pointer("/params/protocolVersion")
        .and_then(Value::as_str)
    {
        for &supported in SUPPORTED_MCP_PROTOCOL_VERSIONS {
            if supported == requested {
                return supported;
            }
        }
    }
    SUPPORTED_MCP_PROTOCOL_VERSIONS[0]
}

pub(super) fn build_mcp_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "webmcp_status",
                "description": "Inspect active WebMCP Gate loopback CDP policy, allowlisted HTTPS origins, pinned session tool count, and AP2/A2A security posture.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "service": { "type": "string", "description": "Service identifier." },
                        "version": { "type": "string", "description": "Crate semantic version." },
                        "cdp_endpoint_valid": { "type": "boolean", "description": "Whether the loopback CDP URL passed policy validation." },
                        "pinned_tool_count": { "type": "integer", "description": "Number of WebMCP tools pinned in the current MCP session." }
                    },
                    "required": ["service", "version", "cdp_endpoint_valid"]
                },
                "annotations": {
                    "title": "WebMCP Gate Status",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_doctor",
                "description": "Validate loopback CDP endpoint safety, forbidden host ports, and W3C WebMCP document.modelContext (Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, @w3c/webmcp-polyfill) guardrails.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "service": { "type": "string", "description": "Service identifier." },
                        "cdp_endpoint_valid": { "type": "boolean", "description": "Whether the configured loopback CDP endpoint is valid." },
                        "forbidden_callers_enforced": { "type": "boolean", "description": "Always true; configured WEBMCP_GATE_FORBIDDEN_CALLERS exclusions are strictly enforced." },
                        "forbidden_callers_count": { "type": "integer", "description": "Number of excluded caller identities configured in policy.forbidden_callers." }
                    },
                    "required": ["service", "cdp_endpoint_valid", "forbidden_callers_enforced"]
                },
                "annotations": {
                    "title": "WebMCP Gate Policy Doctor",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_discover_tools",
                "description": "Discover W3C WebMCP document.modelContext tools (Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, @w3c/webmcp-polyfill) on the active loopback CDP tab, validate schemas, and pin RFC 8785 JCS BLAKE3 digests in session memory.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Caller identity checked against configured forbidden_callers exclusion policy and recorded in the audit receipt."
                        },
                        "preferred_origin": {
                            "type": "string",
                            "description": "Optional allowlisted HTTPS origin to prefer when selecting a tab from /json/list."
                        }
                    },
                    "required": ["caller_id"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "pinned_tools": { "type": "array", "description": "Compact pinned tool summaries with schema_jcs_blake3 digests." },
                        "audit_receipt": { "type": "object", "description": "BLAKE3-sealed discovery audit receipt." }
                    },
                    "required": ["pinned_tools", "audit_receipt"]
                },
                "annotations": {
                    "title": "Discover & Pin Live WebMCP Tools",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            },
            {
                "name": "webmcp_repin_origin",
                "description": "Diff a newly observed W3C WebMCP tool surface for an allowlisted origin against the session PinnedToolRegistry and optionally re-pin atomically with a navigation epoch bump (failing closed with ToolRugPullDetected unless allow_approved_repin is explicitly true).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "origin": {
                            "type": "string",
                            "description": "Canonical HTTPS origin whose pinned WebMCP tool surface is being diffed or re-pinned."
                        },
                        "tools": {
                            "type": "array",
                            "items": { "type": "object" },
                            "description": "Observed ProjectedWebMcpTool array for the target origin."
                        },
                        "allow_approved_repin": {
                            "type": "boolean",
                            "description": "When true (requires a valid operator-signed repin_approval_jws and repin_approval_expires_at_unix), atomically replaces the origin's pinned tools and increments nav_epoch; when false (default), any added/removed/modified tool fails closed with ToolRugPullDetected."
                        },
                        "repin_approval_jws": {
                            "type": "string",
                            "description": "Detached Ed25519 JWS signed by a host-trusted gate/operator key (WEBMCP_GATE_TRUSTED_GATE_VKS) binding (origin, previousEpoch, surfaceDigestBlake3, expiresAtUnix); required whenever allow_approved_repin is true."
                        },
                        "repin_approval_expires_at_unix": {
                            "type": "integer",
                            "description": "Unix expiry timestamp bound inside repin_approval_jws (must be within (now_unix, now_unix + 3600]); required whenever allow_approved_repin is true."
                        },
                        "repin_approval_kid": {
                            "type": "string",
                            "description": "Key ID (kid) of the host-trusted gate/operator verifying key that signed repin_approval_jws; required whenever allow_approved_repin is true."
                        }
                    },
                    "required": ["caller_id", "origin", "tools"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "diff": { "type": "object", "description": "ToolSurfaceDiff detailing origin, added/removed/modified tool names, previous_epoch, and new_epoch." },
                        "pinned_tool_count": { "type": "integer", "description": "Total tools pinned in the session registry after diff/re-pin." }
                    },
                    "required": ["diff", "pinned_tool_count"]
                },
                "annotations": {
                    "title": "Diff & Controlled Re-Pin WebMCP Origin",
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_search_tools",
                "description": "Progressive-disclosure search over pinned session WebMCP tools (names_only, summary, or full schema) to minimize context token usage.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "query": {
                            "type": "string",
                            "description": "Optional case-insensitive substring filter over tool name, title, description, or origin."
                        },
                        "detail_level": {
                            "type": "string",
                            "enum": ["names_only", "summary", "full"],
                            "description": "Disclosure granularity: names_only, summary (default), or full."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "detail_level": { "type": "string", "description": "Applied progressive disclosure detail level." },
                        "total_pinned": { "type": "integer", "description": "Total tools pinned in the current session." },
                        "matches": { "type": "array", "description": "Matching pinned tool summaries at the requested granularity." }
                    },
                    "required": ["detail_level", "total_pinned", "matches"]
                },
                "annotations": {
                    "title": "Search Pinned WebMCP Tools",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_inspect_tool",
                "description": "Inspect the full schema, annotations, and pinned schema_jcs_blake3 digest for a single WebMCP tool in the session registry.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "origin": {
                            "type": "string",
                            "description": "Exact HTTPS origin of the pinned WebMCP tool."
                        },
                        "tool_name": {
                            "type": "string",
                            "description": "Exact name of the pinned WebMCP tool."
                        }
                    },
                    "required": ["origin", "tool_name"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "tool": { "type": "object", "description": "Full ProjectedWebMcpTool definition including schema_jcs_blake3." },
                        "capability_token": { "type": "object", "description": "Navigation-epoch-bound WebMcpCapabilityToken authorizing invocation of this pinned tool." }
                    },
                    "required": ["tool"]
                },
                "annotations": {
                    "title": "Inspect Pinned WebMCP Tool",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_invoke_readonly_tool",
                "description": "Invoke a pinned read-only WebMCP tool over loopback CDP with mandatory JCS-BLAKE3 rug-pull digest and navigation-epoch capability_token verification (origin + tool_name + expected_schema_jcs_blake3 + capability_token + optional catalog_filter).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Caller identity checked against configured forbidden_callers exclusion policy and recorded in the audit receipt."
                        },
                        "origin": {
                            "type": "string",
                            "description": "Pinned tool origin verified against the session PinnedToolRegistry."
                        },
                        "tool_name": {
                            "type": "string",
                            "description": "Pinned tool name verified against the session PinnedToolRegistry."
                        },
                        "expected_schema_jcs_blake3": {
                            "type": "string",
                            "description": "64-hex RFC 8785 JCS BLAKE3 schema digest pinned during discovery to prevent rug-pull attacks."
                        },
                        "capability_token": {
                            "type": "object",
                            "description": "Navigation-epoch-bound keyed-BLAKE3 WebMcpCapabilityToken issued by webmcp_discover_tools or webmcp_search_tools (SOTA-06)."
                        },
                        "catalog_filter": {
                            "type": "object",
                            "description": "Optional out-of-context CatalogFilterSpec (query, max_price_minor, in_stock_only, select_fields, limit)."
                        },
                        "input": {
                            "type": "object",
                            "description": "JSON object of arguments passed to the pinned read-only WebMCP tool."
                        }
                    },
                    "required": ["caller_id", "origin", "tool_name", "expected_schema_jcs_blake3", "capability_token", "input"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "output": { "type": "object", "description": "Sanitized, secret-scrubbed, and spotlighted tool output." },
                        "audit_receipt": { "type": "object", "description": "BLAKE3-sealed invocation audit receipt." }
                    },
                    "required": ["output", "audit_receipt"]
                },
                "annotations": {
                    "title": "Invoke Read-Only WebMCP Tool",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            },
            {
                "name": "webmcp_lint_tools",
                "description": "Run static W3C WebMCP document.modelContext (Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, @w3c/webmcp-polyfill) security, budget (30/500/150/1500), overlap, and A2A sales readiness linter with lenient future annotation parsing.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "tools": {
                            "type": "array",
                            "description": "Optional array of ProjectedWebMcpTool definitions to lint; defaults to canonical A2A seller tool surface."
                        },
                        "origin": {
                            "type": "string",
                            "description": "Optional HTTPS origin used when generating the default canonical A2A seller surface."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "passed": { "type": "boolean", "description": "True when zero error-severity lint findings were detected." },
                        "errorCount": { "type": "integer", "description": "Count of error-severity findings." },
                        "warningCount": { "type": "integer", "description": "Count of warning-severity findings." },
                        "findings": { "type": "array", "description": "Detailed rule findings." }
                    },
                    "required": ["passed", "errorCount", "warningCount", "findings"]
                },
                "annotations": {
                    "title": "Lint WebMCP Tool Surface",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_run_sales_eval",
                "description": "Execute the deterministic A2A Sales trajectory, mid-chain coupon failure halt, stale state_version, idempotency conflict, and sanitizer defense eval suite.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "evals_json": {
                            "type": "string",
                            "description": "Optional Chrome evals.json string to parse and validate alongside the built-in deterministic A2A sales eval suite."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "allPassed": { "type": "boolean", "description": "True when all deterministic sales evaluation invariants passed." },
                        "metrics": { "type": "object", "description": "Chrome-compatible CaseMetricsSummary breakdown." },
                        "cases": { "type": "array", "description": "Per-case verdict and trajectory details." }
                    },
                    "required": ["allPassed", "metrics", "cases"]
                },
                "annotations": {
                    "title": "Run Deterministic A2A Sales Evals",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_agent_card",
                "description": "Generate and validate a normative Google A2A v1.0 Seller AgentCard advertising UCP-E-000006 AP2 Mandate, x402, and projected WebMCP skills.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "seller_name": {
                            "type": "string",
                            "description": "Display name of the Seller Agent."
                        },
                        "seller_origin": {
                            "type": "string",
                            "description": "Canonical HTTPS origin of the Seller storefront."
                        },
                        "endpoint_url": {
                            "type": "string",
                            "description": "HTTPS JSON-RPC endpoint URL for A2A v1.0 invocations."
                        },
                        "require_ap2": {
                            "type": "boolean",
                            "description": "Whether UCP-E-000006 AP2 Mandate extension is marked required: true."
                        },
                        "enable_x402": {
                            "type": "boolean",
                            "description": "Whether to advertise x402 v2 and v1 M2M payment extensions."
                        },
                        "include_canonical_tools": {
                            "type": "boolean",
                            "description": "Whether to project canonical WebMCP sales tools as A2A AgentSkills."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Seller AgentCard name." },
                        "supportedInterfaces": { "type": "array", "description": "Normative A2A v1.0 protocol bindings." },
                        "skills": { "type": "array", "description": "Projected Seller sales skills." }
                    },
                    "required": ["name", "supportedInterfaces", "skills"]
                },
                "annotations": {
                    "title": "Generate Google A2A v1.0 Seller AgentCard",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_a2a_rpc",
                "description": "Route a Google A2A v1.0 JSON-RPC 2.0 request (message/send, tasks/get, tasks/cancel) through handle_a2a_jsonrpc_with_context with cryptographic DPoP/x402/AP2 mandate and HITL verification.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller principal identifier (verified when dpop_proof is supplied)."
                        },
                        "company_id": {
                            "type": "string",
                            "description": "Optional caller company identifier (verified when dpop_proof is supplied)."
                        },
                        "caller_kid": {
                            "type": "string",
                            "description": "Optional registered BuyerKeyRecord kid matching dpop_proof."
                        },
                        "dpop_proof": {
                            "type": "string",
                            "description": "Optional RFC 9449 Ed25519 DPoP compact JWS ('typ': 'dpop+jwt') authenticating the caller."
                        },
                        "extension_header": {
                            "type": "string",
                            "description": "Optional comma-separated X-A2A-Extensions header value (e.g. UCP-E-000006 AP2 Mandate URI)."
                        },
                        "request": {
                            "type": "object",
                            "description": "Complete Google A2A v1.0 JSON-RPC 2.0 request envelope (jsonrpc, id, method, params)."
                        }
                    },
                    "required": ["request"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "response": { "type": "object", "description": "Google A2A v1.0 JSON-RPC 2.0 response envelope." },
                        "session_task_count": { "type": "integer", "description": "Total A2A tasks tracked in the current session." }
                    },
                    "required": ["response", "session_task_count"]
                },
                "annotations": {
                    "title": "Execute Google A2A v1.0 JSON-RPC Request",
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_run_commerce_simulation",
                "description": "Execute one or all 4 reusable deterministic A2A Commerce simulations (b2b-rfp, hnp-restock, adversarial-defense, negotiated-reputation-trade, or all) sealed with Ed25519 SignedAuditReceipts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "scenario": {
                            "type": "string",
                            "enum": ["b2b-rfp", "hnp-restock", "adversarial-defense", "negotiated-reputation-trade", "all"],
                            "description": "Simulation scenario slug to execute (default: all)."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "summaryBlake3Hex": { "type": "string", "description": "64-hex RFC 8785 JCS BLAKE3 digest of the simulation outcome." },
                        "auditReceipt": { "type": "object", "description": "Ed25519-signed dual-hashed SignedAuditReceipt." }
                    },
                    "required": ["summaryBlake3Hex", "auditReceipt"]
                },
                "annotations": {
                    "title": "Run A2A Commerce Simulation",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_render_seller_surface",
                "description": "Render spec-compliant W3C WebMCP document.modelContext (Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, @w3c/webmcp-polyfill) Seller producer artifacts: Chrome/Edge Origin Trial headers/meta or 3P external loader JS, Permissions-Policy, declarative HITL <form toolname>, and imperative waitForToolsUntil JS.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against configured forbidden_callers exclusion policy and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "origin": {
                            "type": "string",
                            "description": "HTTPS origin of the Seller storefront (default: https://seller.webmcp-gate.example)."
                        },
                        "origin_trial_token": {
                            "type": "string",
                            "description": "Optional Chrome (4163014905550602241) or Edge (0b76fe60-b266-458e-a285-04e375c0c31a) WebMCP Origin Trial base64 token."
                        },
                        "third_party_widget": {
                            "type": "boolean",
                            "description": "When true, emits a 3P external JS Origin Trial loader instead of 1P HTTP headers / <meta> tags."
                        },
                        "delegated_iframe_origins": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional HTTPS iframe origins delegated via Permissions-Policy: tools=(self ...)."
                        },
                        "declarative_form": {
                            "type": "object",
                            "description": "Optional SellerDeclarativeFormSpec object; defaults to a consequential HITL B2B quote submission form."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "originTrialId": { "type": "string", "description": "Chrome WebMCP Origin Trial ID (4163014905550602241)." },
                        "edgeOriginTrialId": { "type": "string", "description": "Microsoft Edge WebMCP Origin Trial ID (0b76fe60-b266-458e-a285-04e375c0c31a)." },
                        "httpHeaders": { "type": "array", "description": "Validated HTTP response headers (Origin-Trial for 1P + Permissions-Policy)." },
                        "declarativeFormHtml": { "type": "string", "description": "XSS-escaped declarative <form toolname> HTML with HITL CSS and SubmitEvent wiring." },
                        "imperativeBundleJs": { "type": "string", "description": "W3C WebMCP document.modelContext.waitForToolsUntil imperative registration bundle." }
                    },
                    "required": ["originTrialId", "edgeOriginTrialId", "httpHeaders", "declarativeFormHtml", "imperativeBundleJs"]
                },
                "annotations": {
                    "title": "Render Seller WebMCP Producer Surface",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_negotiate_brief",
                "description": "Build a zero-knowledge RedactedNegotiationView for an LLM negotiating advisor from a server-sealed policy_profile_id, verifying inbound counterparty Ed25519 proposal signatures and sanitizing rationale via OWASP ASI07 while keeping BATNA prices and cost bases strictly sealed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Caller identity checked against forbidden_callers policy."
                        },
                        "negotiation_id": {
                            "type": "string",
                            "description": "Unique commercial negotiation session identifier."
                        },
                        "policy_profile_id": {
                            "type": "string",
                            "description": "Server-sealed negotiation policy & BATNA profile ID (e.g. 'default-buyer-usd', 'default-seller-usd')."
                        },
                        "role": {
                            "type": "string",
                            "enum": ["buyer", "seller"],
                            "description": "Optional role assertion verified against the sealed policy_profile_id."
                        },
                        "agent_id": {
                            "type": "string",
                            "description": "Local negotiating agent PrincipalId (default: 'negotiator-agent')."
                        },
                        "sku": {
                            "type": "string",
                            "description": "Optional SKU pinned for this negotiation session."
                        },
                        "counterparty_proposal": {
                            "type": "object",
                            "description": "Optional Ed25519-signed NegotiationProposal from a KYA-registered counterparty."
                        },
                        "counterparty_rationale": {
                            "type": "string",
                            "description": "Optional standalone counterparty rationale text sanitized through the OWASP ASI07 firewall."
                        }
                    },
                    "required": ["negotiation_id", "policy_profile_id"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "negotiationId": { "type": "string", "description": "Negotiation session identifier." },
                        "round": { "type": "integer", "description": "Current completed round count." },
                        "maxRoundsRemaining": { "type": "integer", "description": "Remaining rounds before walkaway." },
                        "guidanceBand": { "type": "string", "description": "Qualitative strategic guidance cue without leaking BATNA figures." },
                        "allowedTradeoffLevers": { "type": "array", "description": "Multi-attribute Give-Get levers permitted for counter-offers." }
                    },
                    "required": ["negotiationId", "round", "maxRoundsRemaining", "guidanceBand", "allowedTradeoffLevers"]
                },
                "annotations": {
                    "title": "Build Zero-Knowledge Negotiation Brief",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_negotiate_validate_move",
                "description": "Validate and sign a proposed GeminiAdvisorMove against a server-sealed policy_profile_id, stateful NegotiationSession, IdentityCustodyProvider key custody, and outbound DLP.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Caller identity checked against forbidden_callers policy."
                        },
                        "negotiation_id": {
                            "type": "string",
                            "description": "Negotiation session identifier."
                        },
                        "policy_profile_id": {
                            "type": "string",
                            "description": "Server-sealed negotiation policy & BATNA profile ID (e.g. 'default-buyer-usd', 'default-seller-usd')."
                        },
                        "role": {
                            "type": "string",
                            "enum": ["buyer", "seller"],
                            "description": "Optional role assertion verified against the sealed policy_profile_id."
                        },
                        "agent_id": {
                            "type": "string",
                            "description": "Local negotiating agent PrincipalId (default: 'negotiator-agent')."
                        },
                        "sku": {
                            "type": "string",
                            "description": "Optional SKU pinned for this negotiation session."
                        },
                        "counterparty_proposal": {
                            "type": "object",
                            "description": "Optional Ed25519-signed NegotiationProposal to record on the session before evaluating advisor_move."
                        },
                        "advisor_move": {
                            "type": "object",
                            "description": "Structured GeminiAdvisorMove ({ action, proposedParameters, rationale }) to validate and sign."
                        }
                    },
                    "required": ["negotiation_id", "policy_profile_id", "advisor_move"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "decision": { "type": "object", "description": "NegotiationDecision variant (signedProposal, escalateToHitl, or walkawayBatna)." },
                        "governancePolicyDigest": { "type": "string", "description": "64-hex RFC 8785 JCS BLAKE3 digest of the active SalesGovernancePolicy." }
                    },
                    "required": ["decision", "governancePolicyDigest"]
                },
                "annotations": {
                    "title": "Validate & Sign Negotiation Move",
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_reputation_evaluate",
                "description": "Evaluate KYA/ERC-8004 agent reputation score (0..=100) against the persistent gate-key-bound ReputationLedger, accepting only gate-signed SalesSettlementReceipts paired with counterparty-signed ReputationAttestations.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Caller identity checked against forbidden_callers policy."
                        },
                        "agent_id": {
                            "type": "string",
                            "description": "Registered KYA subject agent PrincipalId to evaluate."
                        },
                        "role": {
                            "type": "string",
                            "enum": ["buyer", "seller"],
                            "description": "Commercial role of the subject agent ('buyer' or 'seller')."
                        },
                        "proposed_hnp": {
                            "type": "boolean",
                            "description": "For Seller role, whether autonomous Human-Not-Present checkout is requested (default: true)."
                        },
                        "requested_rail": {
                            "type": "string",
                            "enum": ["card_network_ap2", "ach_wire_b2b", "usdc_x402", "invoice_net_terms"],
                            "description": "For Buyer role, requested payment rail (default: 'invoice_net_terms')."
                        },
                        "verified_attestations": {
                            "type": "array",
                            "items": { "type": "object" },
                            "description": "Optional list of cryptographically signed { settlement_receipt, attestation } bundles verified against trusted gate keys and registered KYA bindings."
                        }
                    },
                    "required": ["agent_id", "role"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "agentId": { "type": "string", "description": "Evaluated subject agent identifier." },
                        "role": { "type": "string", "description": "Evaluated role ('buyer' or 'seller')." },
                        "breakdown": { "type": "object", "description": "Deterministic integer ReputationScoreBreakdown." },
                        "policyDecision": { "type": "object", "description": "SellerTrustDecision or BuyerCreditDecision." },
                        "effectiveMaxAutonomousDiscountBps": { "type": "integer", "description": "Effective autonomous discount ceiling in bps for this counterparty." }
                    },
                    "required": ["agentId", "role", "breakdown", "policyDecision", "effectiveMaxAutonomousDiscountBps"]
                },
                "annotations": {
                    "title": "Evaluate KYA/ERC-8004 Agent Reputation",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_emergency_halt",
                "description": "Apply an Ed25519-signed OperatorEmergencyCommand (halt, resume, or reset_scope) to the unified OwaspSecurityMonitor kill switch and circuit breaker (RT2-01/RT2-02).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Optional caller identity checked against forbidden_callers and WEBMCP_GATE_AUTHENTICATED_CALLER."
                        },
                        "signed_command": {
                            "type": "object",
                            "description": "Ed25519 detached-JWS SignedOperatorEmergencyCommand ({ command, jws }) signed by an authorized operator key in WEBMCP_GATE_OPERATOR_VKS."
                        }
                    },
                    "required": ["signed_command"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "applied": { "type": "boolean", "description": "Whether the signed operator emergency command was verified and applied." },
                        "command": { "type": "string", "description": "Applied command kind ('halt', 'resume', or 'reset_scope')." },
                        "operator_kid": { "type": "string", "description": "Verified Ed25519 operator key identifier." },
                        "emergency_halted": { "type": "boolean", "description": "Current global emergency halt state after applying the command." }
                    },
                    "required": ["applied", "command", "operator_kid", "emergency_halted"]
                },
                "annotations": {
                    "title": "Operator-Signed Emergency Halt / Resume / Reset",
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "idempotentHint": false,
                    "openWorldHint": false
                }
            }
        ]
    })
}

pub(super) fn build_mcp_tools_list_for_version(protocol_version: &str) -> Value {
    let mut list = build_mcp_tools_list();
    let include_output_schema = protocol_version >= "2025-06-18";
    let include_annotations = protocol_version >= "2025-03-26";
    if (!include_output_schema || !include_annotations)
        && let Some(tools) = list.get_mut("tools").and_then(Value::as_array_mut)
    {
        for tool in tools {
            if let Some(obj) = tool.as_object_mut() {
                if !include_output_schema {
                    obj.remove("outputSchema");
                }
                if !include_annotations {
                    obj.remove("annotations");
                }
            }
        }
    }
    list
}

pub(super) fn mcp_tool_allowed_keys_registry() -> &'static BTreeMap<String, BTreeSet<String>> {
    static REGISTRY: std::sync::OnceLock<BTreeMap<String, BTreeSet<String>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut map = BTreeMap::new();
        let list = build_mcp_tools_list();
        if let Some(tools) = list.get("tools").and_then(Value::as_array) {
            for tool in tools {
                if let Some(name) = tool.get("name").and_then(Value::as_str) {
                    let mut keys = BTreeSet::new();
                    if let Some(props) = tool
                        .pointer("/inputSchema/properties")
                        .and_then(Value::as_object)
                    {
                        for key in props.keys() {
                            keys.insert(key.clone());
                        }
                    }
                    map.insert(name.to_string(), keys);
                }
            }
        }
        map
    })
}
