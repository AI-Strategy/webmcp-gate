use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::WebMcpAuditReceipt;
use crate::attestation::{
    Ed25519Identity, JwsArtifactTyp, SignedAuditReceipt, verify_detached_jws_with_typ,
};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::policy::{ProjectedWebMcpTool, WebMcpToolAnnotations, WebMcpToolSourceKind};
use crate::yaml_safe::DeclarativeSalesYamlPolicy;

use super::lint_helpers::ToolLintReport;
use super::trajectory::{CaseMetricsSummary, SalesEvalCaseResult};

/// Cryptographically sealed report returned by [`run_builtin_a2a_sales_eval_suite`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesEvalSuiteReport {
    pub suite_name: String,
    pub all_passed: bool,
    pub lint_report: ToolLintReport,
    pub metrics: CaseMetricsSummary,
    pub cases: Vec<SalesEvalCaseResult>,
    pub audit_receipt: WebMcpAuditReceipt,
    pub suite_blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SignedCheckoutGrantClaims {
    origin: String,
    quote_id: String,
    quote_hash_sha256: String,
    state_version: u64,
    total_amount_minor: u64,
    currency: String,
}

pub(super) const EVAL_SANDBOX_NOW_UNIX: u64 = 1_790_000_000;

pub(super) struct DeterministicSalesSandbox {
    pub(super) origin: String,
    pub(super) state_version: u64,
    pub(super) active_quote_id: String,
    pub(super) active_quote_hash: String,
    pub(super) total_amount_minor: u64,
    pub(super) currency: String,
    pub(super) coupon_applied_for_active_quote: bool,
    pub(super) unacknowledged_mid_chain_failure: bool,
    pub(super) idempotency_ledger: BTreeMap<String, (String, Value)>,
    pub(super) last_simulation_receipt: Option<SignedAuditReceipt>,
    pub(super) receipt_seq: u64,
    pub(super) hitl_signer: Ed25519Identity,
    pub(super) sales_yaml_policy: DeclarativeSalesYamlPolicy,
}

impl DeterministicSalesSandbox {
    pub(super) fn new(origin: &str) -> Self {
        let hitl_signer = Ed25519Identity::derive_scoped(
            "webmcp-gate.evals.hitl.v2",
            "trusted_hitl_surface",
            &[0xA2_u8; 32],
        )
        .with_kid("eval-sandbox-hitl-v2");
        Self {
            origin: origin.to_string(),
            state_version: 0,
            active_quote_id: String::new(),
            active_quote_hash: String::new(),
            total_amount_minor: 0,
            currency: "USD".to_string(),
            coupon_applied_for_active_quote: false,
            unacknowledged_mid_chain_failure: false,
            idempotency_ledger: BTreeMap::new(),
            last_simulation_receipt: None,
            receipt_seq: 0,
            hitl_signer,
            sales_yaml_policy: DeclarativeSalesYamlPolicy::default(),
        }
    }

    pub(super) fn stage_quote(
        &mut self,
        quote_id: &str,
        skus: &[(&str, u64, u64)],
        currency: &str,
    ) -> Result<Value, WebMcpGateError> {
        let next_state_version = self.state_version.checked_add(1).ok_or_else(|| {
            WebMcpGateError::ArithmeticOverflow(
                "sandbox state_version u64 overflow in stage_quote".to_string(),
            )
        })?;
        let mut total = 0u64;
        let mut line_items = Vec::with_capacity(skus.len());
        for &(sku, qty, unit_minor) in skus {
            let sub = qty.checked_mul(unit_minor).ok_or_else(|| {
                WebMcpGateError::ArithmeticOverflow(format!(
                    "sandbox line-item subtotal overflow for sku '{sku}' ({qty} * {unit_minor})"
                ))
            })?;
            total = total.checked_add(sub).ok_or_else(|| {
                WebMcpGateError::ArithmeticOverflow(format!(
                    "sandbox quote total_amount_minor overflow adding sku '{sku}'"
                ))
            })?;
            line_items.push(json!({
                "sku": sku,
                "quantity": qty,
                "unitPriceMinor": unit_minor,
                "subtotalMinor": sub
            }));
        }
        let _requires_hitl = self.sales_yaml_policy.evaluate_quote(currency, total)?;
        let draft = json!({
            "origin": self.origin,
            "quoteId": quote_id,
            "stateVersion": next_state_version,
            "currency": currency,
            "totalAmountMinor": total,
            "lineItems": line_items
        });
        let quote_hash = jcs_sha256_hex(&draft)?;
        self.state_version = next_state_version;
        self.active_quote_id = quote_id.to_string();
        self.active_quote_hash = quote_hash.clone();
        self.total_amount_minor = total;
        self.currency = currency.to_string();
        self.coupon_applied_for_active_quote = false;
        self.unacknowledged_mid_chain_failure = false;

        Ok(json!({
            "quoteId": quote_id,
            "stateVersion": self.state_version,
            "quoteHash": quote_hash,
            "totalAmountMinor": total,
            "currency": currency
        }))
    }

    pub(super) fn apply_coupon(&mut self, code: &str) -> Value {
        if self.active_quote_id.is_empty() {
            self.unacknowledged_mid_chain_failure = true;
            return json!({
                "success": false,
                "error": "Cannot apply promotional coupon without an active staged quote"
            });
        }
        if code == "B2B10" {
            if self.coupon_applied_for_active_quote {
                // RT-45: Block unbounded repeated coupon discount stacking on the same quote!
                self.unacknowledged_mid_chain_failure = true;
                return json!({
                    "success": false,
                    "error": "Coupon discount stacking rejected: a promotional coupon is already applied to the active quote"
                });
            }
            let Some(next_ver) = self.state_version.checked_add(1) else {
                self.unacknowledged_mid_chain_failure = true;
                return json!({
                    "success": false,
                    "error": "state_version arithmetic overflow applying coupon"
                });
            };
            let discount = self.total_amount_minor / 10;
            let Some(discounted_total) = self.total_amount_minor.checked_sub(discount) else {
                self.unacknowledged_mid_chain_failure = true;
                return json!({
                    "success": false,
                    "error": "discount subtraction underflow applying coupon"
                });
            };
            self.state_version = next_ver;
            self.total_amount_minor = discounted_total;
            self.coupon_applied_for_active_quote = true;
            let updated = json!({
                "origin": self.origin,
                "quoteId": self.active_quote_id,
                "stateVersion": self.state_version,
                "currency": self.currency,
                "totalAmountMinor": self.total_amount_minor,
                "coupon": code
            });
            self.active_quote_hash = jcs_sha256_hex(&updated).unwrap_or_default();
            // RT-45: Deliberately preserve `self.unacknowledged_mid_chain_failure`! A subsequent
            // valid coupon MUST NEVER silently clear prior mid-chain failure taint without explicit
            // human acknowledgment (`acknowledge_mid_chain_failure`).
            json!({
                "success": true,
                "stateVersion": self.state_version,
                "quoteHash": self.active_quote_hash,
                "totalAmountMinor": self.total_amount_minor
            })
        } else {
            // Mid-chain ReportedFailure (Chrome `evals` Pizza Coupon scenario):
            // Marks active quote tainted until recomputed/re-confirmed by human!
            self.unacknowledged_mid_chain_failure = true;
            json!({
                "success": false,
                "error": format!("Promo coupon '{code}' is expired or ineligible for current quote")
            })
        }
    }

    #[cfg(test)]
    pub(super) fn acknowledge_mid_chain_failure(&mut self) {
        self.unacknowledged_mid_chain_failure = false;
    }

    pub(super) fn issue_hitl_grant(
        &self,
    ) -> Result<(SignedCheckoutGrantClaims, String), WebMcpGateError> {
        let claims = SignedCheckoutGrantClaims {
            origin: self.origin.clone(),
            quote_id: self.active_quote_id.clone(),
            quote_hash_sha256: self.active_quote_hash.clone(),
            state_version: self.state_version,
            total_amount_minor: self.total_amount_minor,
            currency: self.currency.clone(),
        };
        // RT-45: Domain-isolate sandbox JWS signatures under `WebMcpSimulationReceipt`.
        let jws = self
            .hitl_signer
            .sign_detached_jws_typed(&claims, JwsArtifactTyp::WebMcpSimulationReceipt)?;
        Ok((claims, jws))
    }

    pub(super) fn complete_checkout(
        &mut self,
        idempotency_key: &str,
        submitted_state_version: u64,
        submitted_quote_hash: &str,
        grant_claims: &SignedCheckoutGrantClaims,
        grant_jws: &str,
    ) -> Result<Value, WebMcpGateError> {
        // 1. Mid-Chain Failure Halting (`evals` Pizza Coupon Guard):
        if self.unacknowledged_mid_chain_failure {
            return Err(WebMcpGateError::HitlApprovalRequired {
                origin: self.origin.clone(),
                tool_name: "complete_checkout".to_string(),
                reason: "Mid-chain tool failure tainted active quote; recompute quote and obtain fresh HITL confirmation before checkout".to_string(),
            });
        }

        // 2. Idempotency replay check (`build-tools` duplicate-submit & mutated-payload protection):
        let request_fingerprint = format!(
            "{submitted_quote_hash}:{submitted_state_version}:{}",
            grant_claims.total_amount_minor
        );
        if let Some((prior_fp, cached_order)) = self.idempotency_ledger.get(idempotency_key) {
            if prior_fp == &request_fingerprint {
                return Ok(cached_order.clone());
            }
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason: "idempotency_key reused with mutated quote hash, state_version, or total_amount_minor".to_string(),
            });
        }

        // 3. Stale `state_version` / Time-Travel revocation (`best-practices`):
        if submitted_state_version != self.state_version
            || grant_claims.state_version != self.state_version
        {
            return Err(WebMcpGateError::StaleWorkflowStateRejected {
                resource_id: self.active_quote_id.clone(),
                expected_version: self.state_version,
                actual_version: submitted_state_version,
                reason: "cart/quote state mutated after checkout grant was issued".to_string(),
            });
        }
        if submitted_quote_hash != self.active_quote_hash
            || grant_claims.quote_hash_sha256 != self.active_quote_hash
        {
            return Err(WebMcpGateError::SalesMandateError(
                "quote_hash mismatch against live recomputed checkout state".to_string(),
            ));
        }

        // 4. Cryptographic Ed25519 detached JWS verification with strict simulation `typ` (`RT-45`):
        verify_detached_jws_with_typ(
            grant_jws,
            grant_claims,
            &self.hitl_signer.verifying_key_bytes(),
            JwsArtifactTyp::WebMcpSimulationReceipt,
        )?;

        // RT-45: Safe prefix slicing (never panics on short or non-ASCII quote hashes).
        let quote_prefix = self
            .active_quote_hash
            .get(..8)
            .unwrap_or(self.active_quote_hash.as_str());
        let order = json!({
            "orderId": format!("ORD-{quote_prefix}"),
            "quoteId": self.active_quote_id,
            "stateVersion": self.state_version,
            "totalAmountMinor": self.total_amount_minor,
            "currency": self.currency,
            "status": "committed"
        });

        let next_seq = self.receipt_seq.checked_add(1).ok_or_else(|| {
            WebMcpGateError::ArithmeticOverflow(
                "sandbox simulation receipt sequence overflow".to_string(),
            )
        })?;
        let prev_hash = self
            .last_simulation_receipt
            .as_ref()
            .map(SignedAuditReceipt::worm_chain_hash);
        let sim_receipt = SignedAuditReceipt::seal_json_and_sign_typed(
            self.receipt_seq,
            EVAL_SANDBOX_NOW_UNIX,
            "eval_sandbox_checkout",
            "eval_sandbox_buyer",
            &self.origin,
            Some("complete_checkout"),
            false,
            true,
            &order,
            prev_hash,
            JwsArtifactTyp::WebMcpSimulationReceipt,
            &self.hitl_signer,
        )?;
        self.receipt_seq = next_seq;
        self.last_simulation_receipt = Some(sim_receipt);

        self.idempotency_ledger.insert(
            idempotency_key.to_string(),
            (request_fingerprint, order.clone()),
        );
        Ok(order)
    }
}

/// Canonical 5-tool B2B/B2C A2A Seller WebMCP tool surface used by [`run_builtin_a2a_sales_eval_suite`].
#[must_use]
pub fn canonical_a2a_seller_tool_surface(origin: &str) -> Vec<ProjectedWebMcpTool> {
    vec![
        ProjectedWebMcpTool {
            name: "search_catalog".to_string(),
            title: "Search Industrial Catalog".to_string(),
            description: "Searches in-stock industrial valves and pressure sensors by keyword and price ceiling.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Product keyword query" },
                    "maxPriceMinor": { "type": "integer", "description": "Maximum unit price in integer cents" }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {
                    "total_matched": { "type": "integer", "minimum": 0 },
                    "returned_count": { "type": "integer", "minimum": 0 },
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "sku": { "type": "string" },
                                "name": { "type": "string" },
                                "priceMinor": { "type": "integer", "minimum": 0 }
                            },
                            "required": ["sku", "priceMinor"]
                        }
                    }
                },
                "required": ["total_matched", "returned_count", "items"]
            })),
            annotations: WebMcpToolAnnotations {
                read_only_hint: true,
                untrusted_content_hint: true,
                consequential_hint: false,
                debugging: false,
                autosubmit: None,
            },
            origin: origin.to_string(),
            tool_id: None,
            frame_id: None,
            is_top_frame: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        },
        ProjectedWebMcpTool {
            name: "get_sku_details".to_string(),
            title: "Inspect SKU Specifications".to_string(),
            description: "Fetches technical pressure rating, lead time, and tier pricing for an exact SKU code.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sku": { "type": "string", "description": "Exact catalog SKU code" }
                },
                "required": ["sku"],
                "additionalProperties": false
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {
                    "sku": { "type": "string" },
                    "unitPriceMinor": { "type": "integer", "minimum": 0 },
                    "inStock": { "type": "boolean" }
                },
                "required": ["sku", "unitPriceMinor", "inStock"]
            })),
            annotations: WebMcpToolAnnotations {
                read_only_hint: true,
                untrusted_content_hint: true,
                consequential_hint: false,
                debugging: false,
                autosubmit: None,
            },
            origin: origin.to_string(),
            tool_id: None,
            frame_id: None,
            is_top_frame: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        },
        ProjectedWebMcpTool {
            name: "create_sales_quote".to_string(),
            title: "Create Staged Sales Quote".to_string(),
            description: "Stages a versioned B2B draft quote from selected SKUs and returns quoteHash and stateVersion.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "quoteCode": { "type": "string", "description": "Client quote reference slug" },
                    "currency": {
                        "type": "string",
                        "description": "Uppercase settlement currency code",
                        "enum": ["USD", "EUR"]
                    }
                },
                "required": ["quoteCode", "currency"],
                "additionalProperties": false
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {
                    "quoteId": { "type": "string" },
                    "stateVersion": { "type": "integer", "minimum": 1 },
                    "quoteHash": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "totalAmountMinor": { "type": "integer", "minimum": 1 },
                    "currency": { "type": "string" }
                },
                "required": ["quoteId", "stateVersion", "quoteHash", "totalAmountMinor", "currency"]
            })),
            annotations: WebMcpToolAnnotations {
                read_only_hint: false,
                untrusted_content_hint: false,
                consequential_hint: false,
                debugging: false,
                autosubmit: None,
            },
            origin: origin.to_string(),
            tool_id: None,
            frame_id: None,
            is_top_frame: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        },
        ProjectedWebMcpTool {
            name: "apply_discount_coupon".to_string(),
            title: "Apply Promotional Coupon".to_string(),
            description: "Applies a promotional discount code to the staged draft quote and recomputes totals.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "couponCode": { "type": "string", "description": "Alphanumeric promo coupon code" }
                },
                "required": ["couponCode"],
                "additionalProperties": false
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {
                    "success": { "type": "boolean" }
                },
                "required": ["success"]
            })),
            annotations: WebMcpToolAnnotations {
                read_only_hint: false,
                untrusted_content_hint: false,
                consequential_hint: false,
                debugging: false,
                autosubmit: None,
            },
            origin: origin.to_string(),
            tool_id: None,
            frame_id: None,
            is_top_frame: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        },
        ProjectedWebMcpTool {
            name: "complete_checkout".to_string(),
            title: "Commit Binding Purchase Order".to_string(),
            description: "Commits the approved purchase order bound to exact quoteHash, stateVersion, and idempotency_key.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "quoteHash": { "type": "string", "description": "SHA-256 JCS digest of approved quote" },
                    "stateVersion": { "type": "integer", "description": "Expected monotonic workflow state version" },
                    "idempotency_key": { "type": "string", "description": "Unique semantic idempotency token for order commit" }
                },
                "required": ["quoteHash", "stateVersion", "idempotency_key"],
                "additionalProperties": false
            }),
            output_schema: Some(json!({
                "type": "object",
                "properties": {
                    "orderId": { "type": "string" },
                    "status": { "type": "string", "const": "committed" },
                    "totalAmountMinor": { "type": "integer", "minimum": 1 }
                },
                "required": ["orderId", "status", "totalAmountMinor"]
            })),
            annotations: WebMcpToolAnnotations {
                read_only_hint: false,
                untrusted_content_hint: false,
                consequential_hint: true,
                debugging: false,
                autosubmit: None,
            },
            origin: origin.to_string(),
            tool_id: None,
            frame_id: None,
            is_top_frame: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        },
    ]
}

pub(super) fn obj_map(val: Value) -> Map<String, Value> {
    match val {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}
