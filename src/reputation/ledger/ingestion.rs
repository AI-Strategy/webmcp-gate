use std::borrow::Borrow;
use std::str::FromStr;

use crate::attestation::{Ed25519Identity, JwsArtifactTyp, base64url_encode};
use crate::error::WebMcpGateError;
use crate::sales::SalesSettlementReceipt;
use crate::types::{CanonicalHex64, CanonicalOrigin, CompanyId, CurrencyCode, PrincipalId};
use crate::verified_kernel::{KernelErrorClass, decide_reputation_mutation};

use crate::reputation::*;

impl ReputationLedger {
    /// Convenience wrapper over [`Self::record_receipt_backed_attestation`] deriving the attestor's
    /// Ed25519 verifying key strictly from its registered KYA [`AgentPrincipalBinding`] (`RT-05`).
    pub fn record_verified_attestation(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
    ) -> Result<(), WebMcpGateError> {
        let attestor_id = PrincipalId::parse(&attestation.attestor_agent_id)?;
        let pinned_vk = self
            .bindings
            .get(attestor_id.as_str())
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "unregistered attestor '{attestor_id}' rejected (registered KYA binding required)"
                ))
            })?
            .verifying_key_bytes()?;
        self.record_receipt_backed_attestation(attestation, receipt, &pinned_vk)
    }

    /// **Rule #1: No Gate-Verified Production Settlement Receipt, No Reputation (`RT-05`, `RT-06`, `RT-29`).**
    ///
    /// Verifies and records a receipt-backed [`ReputationAttestation`] against a gate-signed
    /// AP2/UCP [`SalesSettlementReceipt`], enforcing:
    /// 1. Strict canonical [`PrincipalId`], [`CompanyId`], [`CurrencyCode`], [`CanonicalOrigin`],
    ///    and [`CanonicalHex64`] validation across every attestation and receipt field (`RT-06`).
    /// 2. Non-empty `trusted_gate_verifying_keys` lookup for `receipt.audit_receipt.signer_kid`,
    ///    Ed25519 verification with [`JwsArtifactTyp::WebMcpAuditReceipt`], `admitted == true`,
    ///    `operation == "invoke_gated_sales_tool"`, dual-digest verification against the recomputed
    ///    14-field canonical `audit_payload` JSON, and
    ///    `receipt.transaction_id == BASE64URL_NO_PAD(hex_decode(receipt.checkout_hash_sha256))` (`RT-05`).
    /// 3. Both subject and attestor exist in `self.bindings`, are neither revoked nor quarantined,
    ///    belong to distinct companies (`subject_company != attestor_company`), and
    ///    `attestor_vk == pinned_attestor_vk` (`RT-05`).
    /// 4. Zero `SecurityViolation*` quarantine tags inside counterparty attestations (`RT-29`).
    /// 5. Valid Ed25519 signature on `attestation` with
    ///    [`JwsArtifactTyp::Erc8004ReputationAttestation`] (`RT-30`), zero duplicate
    ///    `(transaction_id, subject_agent_id, attestor_agent_id)` or `attestation_id`, and complete
    ///    mediation via [`crate::verified_kernel::decide_reputation_mutation`] (`SOTA-01`).
    pub fn record_receipt_backed_attestation(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        attestor_vk: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        self.record_receipt_backed_attestation_inner(attestation, receipt, attestor_vk, None)
    }

    /// Settlement-time `(company_id, owner_epoch)` bound variant of
    /// [`Self::record_receipt_backed_attestation`] enforcing exact settlement-time
    /// `(buyer_company_id, merchant_company_id, buyer_owner_epoch, seller_owner_epoch)` parity
    /// (`RT2-31`).
    pub fn record_receipt_backed_attestation_with_settlement_binding(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        attestor_vk: &[u8; 32],
        settlement_binding: &SettlementEpochBinding,
    ) -> Result<(), WebMcpGateError> {
        self.record_receipt_backed_attestation_inner(
            attestation,
            receipt,
            attestor_vk,
            Some(settlement_binding),
        )
    }

    fn record_receipt_backed_attestation_inner(
        &mut self,
        attestation: ReputationAttestation,
        receipt: &SalesSettlementReceipt,
        attestor_vk: &[u8; 32],
        settlement_binding: Option<&SettlementEpochBinding>,
    ) -> Result<(), WebMcpGateError> {
        // 1. Canonical quotient identifier, currency, origin, and digest validation (RT-06).
        if attestation.tags.len() > MAX_ATTESTATION_TAGS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationAttestation::tags".to_string(),
                limit: MAX_ATTESTATION_TAGS,
            });
        }
        if attestation.rating_bps > MAX_RATING_BPS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "ReputationAttestation rating_bps ({}) exceeds maximum {MAX_RATING_BPS}",
                    attestation.rating_bps
                ),
            });
        }
        validate_strict_ascii_token("AttestationId", &attestation.attestation_id)?;
        let subject_id = PrincipalId::parse(&attestation.subject_agent_id)?;
        let attestor_id = PrincipalId::parse(&attestation.attestor_agent_id)?;
        validate_strict_ascii_token("TransactionId", &attestation.transaction_id)?;
        let _att_checkout_hex = CanonicalHex64::parse(&attestation.receipt_checkout_hash_sha256)?;
        let att_currency = CurrencyCode::from_str(&attestation.currency)?;

        validate_strict_ascii_token("TransactionId", &receipt.transaction_id)?;
        let receipt_checkout_hex = CanonicalHex64::parse(&receipt.checkout_hash_sha256)?;
        let _ = CanonicalHex64::parse(&receipt.intent_hash_sha256)?;
        let _ = CanonicalHex64::parse(&receipt.payment_hash_sha256)?;
        if let Some(hitl_hex) = receipt.hitl_ticket_hash_sha256.as_deref() {
            let _ = CanonicalHex64::parse(hitl_hex)?;
        }
        let receipt_merchant_id = PrincipalId::parse(&receipt.merchant_id)?;
        let receipt_buyer_id = PrincipalId::parse(&receipt.buyer_agent_id)?;
        let receipt_buyer_company = CompanyId::parse(&receipt.buyer_company_id)?;
        let receipt_currency = CurrencyCode::from_str(&receipt.currency)?;
        let receipt_origin = CanonicalOrigin::parse(&receipt.merchant_origin)?;
        validate_strict_ascii_token("IdempotencyKey", &receipt.idempotency_key)?;

        if attestation.settlement_amount_minor == 0 || receipt.total_amount_minor == 0 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "zero-value settlement cannot mint reputation".to_string(),
            });
        }

        // 2. Kill-switch revocation check on both subject and attestor.
        self.ensure_principal_not_revoked(&subject_id)?;
        self.ensure_principal_not_revoked(&attestor_id)?;

        // 3. Zero self-rating invariant (fast-fail prior to crypto).
        if subject_id == attestor_id {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "self-rating rejected: subject_agent_id '{subject_id}' == attestor_agent_id"
                ),
            });
        }

        // 4. Fail-closed gate-signed production SalesSettlementReceipt verification (RT-05, RT-30).
        if self.trusted_gate_verifying_keys.is_empty() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "ReputationLedger has zero trusted_gate_verifying_keys configured (fail-closed)"
                    .to_string(),
            ));
        }
        let gate_vk = self
            .trusted_gate_verifying_keys
            .get(&receipt.audit_receipt.signer_kid)
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "untrusted SalesSettlementReceipt gate signer_kid '{}'",
                    receipt.audit_receipt.signer_kid
                ))
            })?;

        // Cryptographically verify SignedAuditReceipt JWS + WebMcpAuditReceipt typ first (rejecting
        // WebMcpSimulationReceipt and forged/unsigned JWS), then check admission, operation,
        // canonical 14-field payload digests, origin parity, and base64url(checkout_hash) tx_id.
        receipt
            .audit_receipt
            .verify_with_typ(gate_vk, JwsArtifactTyp::WebMcpAuditReceipt)?;

        if !receipt.audit_receipt.admitted {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "cannot record reputation against a non-admitted SalesSettlementReceipt"
                    .to_string(),
            ));
        }
        if receipt.audit_receipt.operation != "invoke_gated_sales_tool" {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt operation '{}' != required 'invoke_gated_sales_tool'",
                receipt.audit_receipt.operation
            )));
        }
        let audit_origin = CanonicalOrigin::parse(&receipt.audit_receipt.origin)?;
        if audit_origin != receipt_origin {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt origin mismatch: receipt '{}' != audit_receipt '{}'",
                receipt_origin, audit_origin
            )));
        }
        if receipt.audit_receipt.caller_id != receipt_buyer_id.as_str() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt audit_receipt caller_id '{}' != buyer_agent_id '{}'",
                receipt.audit_receipt.caller_id, receipt_buyer_id
            )));
        }

        let expected_tx_id = base64url_encode(&receipt_checkout_hex.to_bytes());
        if receipt.transaction_id != expected_tx_id {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(format!(
                "SalesSettlementReceipt transaction_id '{}' != canonical BASE64URL(checkout_hash) '{}'",
                receipt.transaction_id, expected_tx_id
            )));
        }

        let expected_audit_payload = canonical_settlement_audit_payload(receipt);
        receipt
            .audit_receipt
            .verify_against_json_payload(&expected_audit_payload, gate_vk)?;

        // 5. Subject & Attestor mandatory KYA registration, epoch check, quarantine check,
        //    cross-company anti-self-dealing (both current AND settlement-time), and pinned
        //    verifying-key parity (RT-05, RT-29, RT2-31).
        let subject_binding = self.bindings.get(subject_id.as_str()).ok_or_else(|| {
            WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "subject agent '{subject_id}' is not registered in ReputationLedger"
                ),
            }
        })?;
        let is_negative_or_dispute = attestation.rating_bps < NEUTRAL_RATING_BPS
            || attestation.tags.iter().any(|t| t.is_negative());
        if is_negative_or_dispute {
            // RT2-31: Accept negative/dispute attestations for `subject_owner_epoch <= active_epoch`
            // so a seller/buyer cannot front-run an incoming `DisputeLost` via epoch transfer!
            if attestation.subject_owner_epoch > subject_binding.principal_owner_epoch {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "future subject_owner_epoch for '{subject_id}': attestation epoch {} > active epoch {}",
                        attestation.subject_owner_epoch, subject_binding.principal_owner_epoch
                    ),
                });
            }
        } else {
            // Positive/neutral attestations strictly require current active epoch AND non-prior-epoch receipt.
            if attestation.subject_owner_epoch != subject_binding.principal_owner_epoch {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "stale or mismatched subject_owner_epoch for '{subject_id}': attestation epoch {}, active epoch {}",
                        attestation.subject_owner_epoch, subject_binding.principal_owner_epoch
                    ),
                });
            }
            let epoch_started = self.current_epoch_started_at_unix(
                subject_id.as_str(),
                subject_binding.principal_owner_epoch,
            );
            if epoch_started > 0
                && receipt.audit_receipt.issued_at_unix > 0
                && receipt.audit_receipt.issued_at_unix < epoch_started
            {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "held-back prior-epoch receipt rejected for positive boost on '{subject_id}': receipt issued_at_unix ({}) < current epoch start ({epoch_started})",
                        receipt.audit_receipt.issued_at_unix
                    ),
                });
            }
        }
        let subject_company = subject_binding.company_id()?;

        let attestor_binding = self
            .bindings
            .get(attestor_id.as_str())
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "unregistered attestor '{attestor_id}' rejected (registered KYA principal binding required)"
                ))
            })?;
        let attestor_company = attestor_binding.company_id()?;
        let pinned_attestor_vk = attestor_binding.verifying_key_bytes()?;
        if &pinned_attestor_vk != attestor_vk {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestor '{attestor_id}' verifying key does not match registered KYA binding"
                ),
            });
        }

        // RT2-31: Enforce settlement-time `receipt.buyer_company_id` cross-company invariant so
        // pre-transfer intra-company self-dealing receipts can never be laundered post-transfer!
        match attestation.subject_role {
            ReputationRole::Seller => {
                if receipt_buyer_company == subject_company {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "settlement-time same-company self-dealing rejected: receipt.buyer_company_id '{receipt_buyer_company}' == seller subject company '{subject_company}'"
                        ),
                    });
                }
            }
            ReputationRole::Buyer => {
                if receipt_buyer_company == attestor_company {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "settlement-time same-company self-dealing rejected: receipt.buyer_company_id '{receipt_buyer_company}' == seller attestor company '{attestor_company}'"
                        ),
                    });
                }
            }
        }

        if let Some(sb) = settlement_binding {
            let (sb_buyer_co, sb_merchant_co) = sb.validate()?;
            if sb_buyer_co != receipt_buyer_company {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "SettlementEpochBinding buyer_company_id '{sb_buyer_co}' != receipt.buyer_company_id '{receipt_buyer_company}'"
                    ),
                });
            }
            if sb_buyer_co == sb_merchant_co {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "settlement-time same-company self-dealing rejected: buyer_company_id '{sb_buyer_co}' == merchant_company_id '{sb_merchant_co}'"
                    ),
                });
            }
            let receipt_subject_epoch = match attestation.subject_role {
                ReputationRole::Seller => sb.seller_owner_epoch,
                ReputationRole::Buyer => sb.buyer_owner_epoch,
            };
            if attestation.subject_owner_epoch != receipt_subject_epoch {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "attestation subject_owner_epoch ({}) != settlement-time receipt epoch ({receipt_subject_epoch})",
                        attestation.subject_owner_epoch
                    ),
                });
            }
            if !is_negative_or_dispute
                && receipt_subject_epoch != subject_binding.principal_owner_epoch
            {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "positive boost rejected: settlement-time epoch ({receipt_subject_epoch}) != active epoch ({})",
                        subject_binding.principal_owner_epoch
                    ),
                });
            }
        }

        if self.is_principal_quarantined(&attestor_id) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: attestor_id.into_inner(),
                reason: "quarantined attestor is barred from submitting reputation attestations"
                    .to_string(),
            });
        }
        let subject_already_quarantined = self.is_principal_quarantined(&subject_id);
        let has_security_quarantine_tag = attestation
            .tags
            .iter()
            .any(|t| t.is_security_quarantine_tag());

        // 6. Strict attestation-to-receipt field & party-role alignment.
        if attestation.transaction_id != receipt.transaction_id {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation transaction_id '{}' != receipt transaction_id '{}'",
                    attestation.transaction_id, receipt.transaction_id
                ),
            });
        }
        if attestation.receipt_checkout_hash_sha256 != receipt.checkout_hash_sha256 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation receipt_checkout_hash_sha256 '{}' != receipt checkout_hash_sha256 '{}'",
                    attestation.receipt_checkout_hash_sha256, receipt.checkout_hash_sha256
                ),
            });
        }
        if attestation.settlement_amount_minor != receipt.total_amount_minor {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation settlement_amount_minor ({}) != receipt total_amount_minor ({})",
                    attestation.settlement_amount_minor, receipt.total_amount_minor
                ),
            });
        }
        if att_currency != receipt_currency {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation currency '{}' != receipt currency '{}'",
                    att_currency, receipt_currency
                ),
            });
        }
        // Bound attestation timestamp both below (at gate-attested receipt issuance) and above
        // so a malicious attestor cannot submit `issued_at_unix = u64::MAX` to poison time-window
        // calculations. When the receipt carries a non-zero `issued_at_unix`, cap attestation
        // issuance to +90 days; always reject timestamps beyond year 2100 (`4_102_444_800`).
        const MAX_ATTESTATION_POST_RECEIPT_WINDOW_SECS: u64 = 90 * 24 * 60 * 60;
        const MAX_VALID_ATTESTATION_UNIX_TS: u64 = 4_102_444_800; // 2100-01-01T00:00:00Z
        let max_allowed_att_ts = if receipt.audit_receipt.issued_at_unix > 0 {
            receipt
                .audit_receipt
                .issued_at_unix
                .saturating_add(MAX_ATTESTATION_POST_RECEIPT_WINDOW_SECS)
                .min(MAX_VALID_ATTESTATION_UNIX_TS)
        } else {
            MAX_VALID_ATTESTATION_UNIX_TS
        };
        if attestation.issued_at_unix == 0
            || attestation.issued_at_unix < receipt.audit_receipt.issued_at_unix
            || attestation.issued_at_unix > max_allowed_att_ts
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "attestation issued_at_unix ({}) must be within [{}, {}] relative to receipt.audit_receipt.issued_at_unix",
                    attestation.issued_at_unix,
                    receipt.audit_receipt.issued_at_unix,
                    max_allowed_att_ts
                ),
            });
        }

        match attestation.subject_role {
            ReputationRole::Seller => {
                if subject_id != receipt_merchant_id || attestor_id != receipt_buyer_id {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "Seller attestation party mismatch: expected subject='{}' attestor='{}', got subject='{}' attestor='{}'",
                            receipt_merchant_id, receipt_buyer_id, subject_id, attestor_id
                        ),
                    });
                }
            }
            ReputationRole::Buyer => {
                if subject_id != receipt_buyer_id || attestor_id != receipt_merchant_id {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "Buyer attestation party mismatch: expected subject='{}' attestor='{}', got subject='{}' attestor='{}'",
                            receipt_buyer_id, receipt_merchant_id, subject_id, attestor_id
                        ),
                    });
                }
            }
        }

        // 7. Zero duplicate `(transaction_id, subject_agent_id, attestor_agent_id)` and unique `attestation_id`.
        if self
            .seen_attestation_ids
            .contains(&attestation.attestation_id)
        {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate attestation_id '{}' rejected",
                    attestation.attestation_id
                ),
            });
        }
        let dedup_key = (
            attestation.transaction_id.clone(),
            subject_id.as_str().to_string(),
            attestor_id.as_str().to_string(),
        );
        if self.seen_tx_subject_attestor.contains(&dedup_key) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate reputation attestation for transaction '{}' (subject='{}', attestor='{}')",
                    attestation.transaction_id, subject_id, attestor_id
                ),
            });
        }

        // 7b. Hard memory & per-subject cardinality caps (`RT-35`).
        if self.attestations.len() >= self.capacity_limits.max_attestations_total
            || self.seen_attestation_ids.len() >= self.capacity_limits.max_attestations_total
            || self.seen_tx_subject_attestor.len() >= self.capacity_limits.max_attestations_total
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::attestations".to_string(),
                limit: self.capacity_limits.max_attestations_total,
            });
        }
        if !self.settlement_edges.contains_key(&receipt.transaction_id)
            && self.settlement_edges.len() >= self.capacity_limits.max_attestations_total
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::settlement_edges".to_string(),
                limit: self.capacity_limits.max_attestations_total,
            });
        }
        let subject_att_count = self
            .attestations_per_subject
            .get(subject_id.as_str())
            .copied()
            .unwrap_or(0);
        if subject_att_count >= self.capacity_limits.max_attestations_per_subject {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::attestations_per_subject".to_string(),
                limit: self.capacity_limits.max_attestations_per_subject,
            });
        }

        // 8. Verify attestation Ed25519 signature against pinned KYA key with Erc8004ReputationAttestation typ.
        attestation.verify_signature(&pinned_attestor_vk)?;

        // 9. Mint complete-mediation capability witness via Stage 2 Verified Kernel (SOTA-01, RT-29).
        let witness = decide_reputation_mutation(
            subject_id.clone(),
            &subject_company,
            Some((attestor_id.clone(), &attestor_company)),
            true,
            has_security_quarantine_tag,
            false,
            subject_already_quarantined,
        )
        .map_err(|err_class| match err_class {
            KernelErrorClass::InvalidPolicy => WebMcpGateError::ReputationIntegrityViolation {
                reason: if has_security_quarantine_tag {
                    "counterparty ReputationAttestation must not carry SecurityViolation* quarantine tags (reserved strictly for gate-signed SignedSecuritySlash)".to_string()
                } else {
                    format!(
                        "same-company self-dealing rejected: subject '{subject_id}' and attestor '{attestor_id}' share company_id '{subject_company}'"
                    )
                },
            },
            other => other.into_gate_error(subject_id.as_str()),
        })?;

        self.commit_verified_attestation(
            witness,
            attestation,
            receipt,
            dedup_key,
            settlement_binding,
        );
        Ok(())
    }

    /// Verifies and records a gate-signed [`SignedSecuritySlash`] (`JwsArtifactTyp::WebMcpSecuritySlash`)
    /// against `self.trusted_gate_verifying_keys`, permanently quarantining `subject_agent_id`
    /// (`score = 0, quarantined = true`) across all ownership epochs (`RT-05`, `RT-06`, `RT-29`, `SOTA-01`).
    pub fn record_security_slash(
        &mut self,
        slash: impl Borrow<SignedSecuritySlash>,
    ) -> Result<(), WebMcpGateError> {
        self.record_signed_security_slash(slash.borrow())
    }

    /// Explicit reference-taking entrypoint for recording a gate-verified [`SignedSecuritySlash`] (`RT-29`).
    pub fn record_signed_security_slash(
        &mut self,
        slash: &SignedSecuritySlash,
    ) -> Result<(), WebMcpGateError> {
        let subject_id = PrincipalId::parse(&slash.subject_agent_id)?;
        validate_strict_ascii_token("SlashId", &slash.slash_id)?;
        validate_strict_ascii_token("EvidenceHash", &slash.evidence_hash)?;
        validate_strict_ascii_token("GateSignerKid", &slash.gate_signer_kid)?;

        if self.trusted_gate_verifying_keys.is_empty() {
            return Err(WebMcpGateError::UnverifiedReceiptRejected(
                "ReputationLedger has zero trusted_gate_verifying_keys configured for SignedSecuritySlash"
                    .to_string(),
            ));
        }
        let gate_vk = self
            .trusted_gate_verifying_keys
            .get(&slash.gate_signer_kid)
            .ok_or_else(|| {
                WebMcpGateError::UnverifiedReceiptRejected(format!(
                    "untrusted SignedSecuritySlash gate_signer_kid '{}'",
                    slash.gate_signer_kid
                ))
            })?;

        slash.verify_signature(gate_vk)?;

        let dedup_key = (
            subject_id.as_str().to_string(),
            slash.tag,
            slash.evidence_hash.clone(),
        );
        if self.seen_slash_keys.contains(&dedup_key) {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "duplicate security slash for '{}' ({:?}, evidence='{}')",
                    subject_id, slash.tag, slash.evidence_hash
                ),
            });
        }
        if self.security_slashes.len() >= self.capacity_limits.max_security_slashes
            || self.seen_slash_keys.len() >= self.capacity_limits.max_security_slashes
        {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "ReputationLedger::security_slashes".to_string(),
                limit: self.capacity_limits.max_security_slashes,
            });
        }

        let fallback_company = CompanyId::parse("unregistered-slashed-principal")?;
        let subject_company = match self.bindings.get(subject_id.as_str()) {
            Some(binding) => {
                // RT2-31: Accept gate security slashes for `subject_owner_epoch <= active_epoch`
                // so a rogue principal can never front-run a quarantine slash via epoch transfer!
                if slash.subject_owner_epoch > binding.principal_owner_epoch {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "SignedSecuritySlash subject_owner_epoch ({}) > active principal_owner_epoch ({}) for '{}'",
                            slash.subject_owner_epoch, binding.principal_owner_epoch, subject_id
                        ),
                    });
                }
                binding.company_id()?
            }
            None => fallback_company,
        };

        let witness = decide_reputation_mutation(
            subject_id.clone(),
            &subject_company,
            None,
            true,
            slash.tag.is_security_quarantine_tag(),
            false,
            self.is_principal_quarantined(&subject_id),
        )
        .map_err(|err_class| match err_class {
            KernelErrorClass::InvalidPolicy => WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "gate security slash requires a security quarantine tag, got {:?}",
                    slash.tag
                ),
            },
            other => other.into_gate_error(subject_id.as_str()),
        })?;

        let record = SecurityIncidentSlash {
            subject_agent_id: subject_id.into_inner(),
            subject_owner_epoch: slash.subject_owner_epoch,
            tag: slash.tag,
            evidence_hash: slash.evidence_hash.clone(),
            occurred_at_unix: slash.occurred_at_unix,
            slash_id: Some(slash.slash_id.clone()),
            gate_signer_kid: Some(slash.gate_signer_kid.clone()),
            gate_detached_jws: Some(slash.gate_detached_jws.clone()),
        };
        self.commit_verified_security_slash(witness, record, dedup_key);
        Ok(())
    }

    /// Seals a [`SignedSecuritySlash`] with `gate_signer` (`JwsArtifactTyp::WebMcpSecuritySlash`)
    /// using the subject's active `principal_owner_epoch` (or `0` if unregistered) and records it
    /// via [`Self::record_signed_security_slash`].
    pub fn record_gate_signed_security_slash(
        &mut self,
        slash_id: impl Into<String>,
        subject_agent_id: &str,
        tag: ReputationTag,
        evidence_hash: &str,
        occurred_at_unix: u64,
        gate_signer: &Ed25519Identity,
    ) -> Result<SignedSecuritySlash, WebMcpGateError> {
        let subject_pid = PrincipalId::parse(subject_agent_id)?;
        let active_epoch = self
            .bindings
            .get(subject_pid.as_str())
            .map_or(0, |b| b.principal_owner_epoch);
        let signed = SignedSecuritySlash::seal_and_sign(
            slash_id,
            subject_pid.into_inner(),
            active_epoch,
            tag,
            evidence_hash,
            occurred_at_unix,
            gate_signer,
        )?;
        self.record_signed_security_slash(&signed)?;
        Ok(signed)
    }

    /// Legacy unsigned `v0.3.0` slash entrypoint: validates canonical identifiers (`RT-06`) and
    /// unconditionally fails closed via [`crate::verified_kernel::decide_reputation_mutation`]
    /// (`Err(WebMcpGateError::UnverifiedReceiptRejected(...))`) because all `v0.4.0` security
    /// quarantine slashes MUST carry a gate Ed25519 signature (`RT-05`, `RT-29`).
    pub fn record_security_incident_slash(
        &mut self,
        subject_agent_id: &str,
        tag: ReputationTag,
        evidence_hash: &str,
        _occurred_at_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let subject_id = PrincipalId::parse(subject_agent_id)?;
        validate_strict_ascii_token("EvidenceHash", evidence_hash)?;
        if !tag.is_security_quarantine_tag() {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "security slash requires a security quarantine tag (SecurityViolationRugPull or SecurityViolationInjection), got {tag:?}"
                ),
            });
        }
        let fallback_company = CompanyId::parse("unregistered-slashed-principal")?;
        let witness_res = decide_reputation_mutation(
            subject_id.clone(),
            &fallback_company,
            None,
            false,
            tag.is_security_quarantine_tag(),
            false,
            self.is_principal_quarantined(&subject_id),
        );
        match witness_res {
            Ok(_) => Err(WebMcpGateError::UnverifiedReceiptRejected(
                "unsigned record_security_incident_slash is disabled in v0.4.0; submit SignedSecuritySlash via record_security_slash"
                    .to_string(),
            )),
            Err(err_class) => Err(err_class.into_gate_error(
                "unsigned record_security_incident_slash rejected; submit gate-signed SignedSecuritySlash via record_security_slash",
            )),
        }
    }

    /// Returns all recorded verified attestations in insertion order.
    #[must_use]
    pub fn attestations(&self) -> &[ReputationAttestation] {
        &self.attestations
    }

    /// Returns all recorded gate-verified security slashes.
    #[must_use]
    pub fn security_slashes(&self) -> &[SecurityIncidentSlash] {
        &self.security_slashes
    }
}
