use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer};

use crate::types::{CompanyId, PrincipalId};

use crate::reputation::attestations::SettlementEdge;
use crate::reputation::fx::FxRateTable;
use crate::reputation::ledger::OwnerEpochRecord;
use crate::reputation::*;

impl<'de> Deserialize<'de> for ReputationLedger {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawReputationLedger {
            #[serde(default, alias = "trusted_gate_verifying_keys")]
            trusted_gate_verifying_keys: BTreeMap<String, [u8; 32]>,
            #[serde(default, alias = "fx_rate_table")]
            fx_rate_table: Option<FxRateTable>,
            bindings: BTreeMap<String, AgentPrincipalBinding>,
            #[serde(default, alias = "historical_verifying_keys")]
            historical_verifying_keys: BTreeMap<String, BTreeSet<String>>,
            #[serde(default, alias = "owner_epoch_history")]
            owner_epoch_history: BTreeMap<String, Vec<OwnerEpochRecord>>,
            #[serde(alias = "revoked_registry")]
            revoked_registry: RevokedAgentRegistry,
            attestations: Vec<ReputationAttestation>,
            #[serde(alias = "seen_attestation_ids")]
            seen_attestation_ids: BTreeSet<String>,
            #[serde(alias = "seen_tx_subject_attestor")]
            seen_tx_subject_attestor: BTreeSet<(String, String, String)>,
            #[serde(alias = "settlement_edges")]
            pub(super) settlement_edges: BTreeMap<String, SettlementEdge>,
            #[serde(alias = "security_slashes")]
            security_slashes: Vec<SecurityIncidentSlash>,
            #[serde(alias = "seen_slash_keys")]
            seen_slash_keys: BTreeSet<(String, ReputationTag, String)>,
        }

        let raw = RawReputationLedger::deserialize(deserializer)?;

        // Upfront O(1) snapshot capacity enforcement BEFORE any signature verification loops (`RT-35`).
        if raw.trusted_gate_verifying_keys.len() > MAX_TRUSTED_GATE_KEYS {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::trusted_gate_verifying_keys".to_string(),
                    limit: MAX_TRUSTED_GATE_KEYS,
                },
            ));
        }
        if raw.bindings.len() > MAX_REGISTERED_PRINCIPALS {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::bindings".to_string(),
                    limit: MAX_REGISTERED_PRINCIPALS,
                },
            ));
        }
        if raw.historical_verifying_keys.len() > MAX_REGISTERED_PRINCIPALS
            || raw.owner_epoch_history.len() > MAX_REGISTERED_PRINCIPALS
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::historical_verifying_keys".to_string(),
                    limit: MAX_REGISTERED_PRINCIPALS,
                },
            ));
        }
        if raw.attestations.len() > MAX_ATTESTATIONS_TOTAL
            || raw.seen_attestation_ids.len() > MAX_ATTESTATIONS_TOTAL
            || raw.seen_tx_subject_attestor.len() > MAX_ATTESTATIONS_TOTAL
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::attestations".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if raw.settlement_edges.len() > MAX_ATTESTATIONS_TOTAL {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::settlement_edges".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if raw.security_slashes.len() > MAX_SECURITY_SLASHES
            || raw.seen_slash_keys.len() > MAX_SECURITY_SLASHES
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::security_slashes".to_string(),
                    limit: MAX_SECURITY_SLASHES,
                },
            ));
        }

        let mut per_subject_counts: BTreeMap<String, usize> = BTreeMap::new();
        for att in &raw.attestations {
            let count = per_subject_counts
                .entry(att.subject_agent_id.clone())
                .or_insert(0);
            *count = count.saturating_add(1);
            if *count > MAX_ATTESTATIONS_PER_SUBJECT {
                return Err(serde::de::Error::custom(
                    WebMcpGateError::CapacityExceeded {
                        container: "ReputationLedger::attestations_per_subject".to_string(),
                        limit: MAX_ATTESTATIONS_PER_SUBJECT,
                    },
                ));
            }
        }

        let mut ledger = Self::new();

        for (kid, vk) in raw.trusted_gate_verifying_keys {
            ledger
                .register_trusted_gate_key(kid, vk)
                .map_err(serde::de::Error::custom)?;
        }

        if let Some(fx_table) = raw.fx_rate_table {
            let gate_vk = ledger
                .trusted_gate_verifying_keys
                .get(&fx_table.gate_signer_kid)
                .ok_or_else(|| {
                    serde::de::Error::custom(format!(
                        "FxRateTable in snapshot references untrusted gate_signer_kid '{}'",
                        fx_table.gate_signer_kid
                    ))
                })?;
            fx_table
                .verify_signature_structure(gate_vk)
                .map_err(serde::de::Error::custom)?;
            ledger.fx_rate_table = Some(fx_table);
        }

        ledger.revoked_registry = raw.revoked_registry;

        // RT2-31: Enforce global 1:1 `[u8; 32]` verifying-key uniqueness across BOTH
        // `historical_verifying_keys` AND active `bindings`!
        let mut seen_vks: BTreeSet<[u8; 32]> = BTreeSet::new();

        for (hist_pid, hist_vks) in raw.historical_verifying_keys {
            if hist_vks.len() > MAX_HISTORICAL_KEYS_PER_PRINCIPAL {
                return Err(serde::de::Error::custom(
                    WebMcpGateError::CapacityExceeded {
                        container: "ReputationLedger::historical_verifying_keys".to_string(),
                        limit: MAX_HISTORICAL_KEYS_PER_PRINCIPAL,
                    },
                ));
            }
            let pid = PrincipalId::parse(&hist_pid).map_err(serde::de::Error::custom)?;
            let mut normalized_set = BTreeSet::new();
            for vk_hex in hist_vks {
                let (vk_bytes, norm) =
                    decode_ed25519_verifying_key_hex(&vk_hex).map_err(serde::de::Error::custom)?;
                if !seen_vks.insert(vk_bytes) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate historical verifying_key_hex in ReputationLedger snapshot for '{pid}'"
                    )));
                }
                normalized_set.insert(norm);
            }
            if !normalized_set.is_empty() {
                ledger
                    .historical_verifying_keys
                    .insert(pid.into_inner(), normalized_set);
            }
        }

        for (hist_pid, records) in raw.owner_epoch_history {
            if records.len() > MAX_HISTORICAL_KEYS_PER_PRINCIPAL.saturating_add(1) {
                return Err(serde::de::Error::custom(
                    WebMcpGateError::CapacityExceeded {
                        container: "ReputationLedger::owner_epoch_history".to_string(),
                        limit: MAX_HISTORICAL_KEYS_PER_PRINCIPAL.saturating_add(1),
                    },
                ));
            }
            let pid = PrincipalId::parse(&hist_pid).map_err(serde::de::Error::custom)?;
            for rec in &records {
                CompanyId::parse(&rec.company_id).map_err(serde::de::Error::custom)?;
            }
            if !records.is_empty() {
                ledger
                    .owner_epoch_history
                    .insert(pid.into_inner(), records);
            }
        }

        for (key, binding) in raw.bindings {
            let key_pid = PrincipalId::parse(&key).map_err(serde::de::Error::custom)?;
            if key_pid.as_str() != binding.agent_id {
                return Err(serde::de::Error::custom(format!(
                    "bindings map key '{key}' != binding.agent_id '{}'",
                    binding.agent_id
                )));
            }
            let vk_bytes = binding.validate().map_err(serde::de::Error::custom)?;
            if !seen_vks.insert(vk_bytes) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate verifying_key_hex (active or historical) in ReputationLedger snapshot for '{}'",
                    binding.agent_id
                )));
            }
            if binding.revoked {
                let reason = binding
                    .revocation_reason
                    .clone()
                    .unwrap_or_else(|| "revoked in snapshot".to_string());
                ledger
                    .revoked_registry
                    .revoke_tuple(&key_pid, &vk_bytes, None, reason)
                    .map_err(serde::de::Error::custom)?;
            }
            ledger.active_verifying_keys.insert(vk_bytes, key.clone());
            ledger.bindings.insert(key, binding);
        }

        for id in &raw.seen_attestation_ids {
            validate_strict_ascii_token("AttestationId", id).map_err(serde::de::Error::custom)?;
        }
        for (tx, subj, att_id) in &raw.seen_tx_subject_attestor {
            validate_strict_ascii_token("TransactionId", tx).map_err(serde::de::Error::custom)?;
            PrincipalId::parse(subj).map_err(serde::de::Error::custom)?;
            PrincipalId::parse(att_id).map_err(serde::de::Error::custom)?;
        }
        for (tx_key, edge) in &raw.settlement_edges {
            validate_strict_ascii_token("TransactionId", tx_key)
                .map_err(serde::de::Error::custom)?;
            if tx_key != &edge.transaction_id {
                return Err(serde::de::Error::custom(format!(
                    "settlement_edges key '{tx_key}' != edge.transaction_id '{}'",
                    edge.transaction_id
                )));
            }
            edge.validate_canonical_fields()
                .map_err(serde::de::Error::custom)?;
        }

        let mut verified_seen_att_ids = raw.seen_attestation_ids;
        let mut verified_seen_tx_triples = raw.seen_tx_subject_attestor;
        let mut seen_in_vec_ids: BTreeSet<&str> = BTreeSet::new();
        let mut seen_in_vec_triples: BTreeSet<(&str, &str, &str)> = BTreeSet::new();

        for att in &raw.attestations {
            if !seen_in_vec_ids.insert(att.attestation_id.as_str()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate attestation_id '{}' in ReputationLedger snapshot",
                    att.attestation_id
                )));
            }
            if !seen_in_vec_triples.insert((
                att.transaction_id.as_str(),
                att.subject_agent_id.as_str(),
                att.attestor_agent_id.as_str(),
            )) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate (transaction_id, subject, attestor) tuple in ReputationLedger snapshot for '{}'",
                    att.transaction_id
                )));
            }
            verified_seen_att_ids.insert(att.attestation_id.clone());
            verified_seen_tx_triples.insert((
                att.transaction_id.clone(),
                att.subject_agent_id.clone(),
                att.attestor_agent_id.clone(),
            ));
            let subj =
                PrincipalId::parse(&att.subject_agent_id).map_err(serde::de::Error::custom)?;
            let attestor =
                PrincipalId::parse(&att.attestor_agent_id).map_err(serde::de::Error::custom)?;
            if subj == attestor {
                return Err(serde::de::Error::custom(
                    "self-rating attestation rejected in snapshot",
                ));
            }
            if att.tags.len() > MAX_ATTESTATION_TAGS {
                return Err(serde::de::Error::custom(format!(
                    "attestation '{}' exceeds MAX_ATTESTATION_TAGS ({MAX_ATTESTATION_TAGS})",
                    att.attestation_id
                )));
            }
            if att.rating_bps > MAX_RATING_BPS {
                return Err(serde::de::Error::custom(format!(
                    "attestation '{}' rating_bps ({}) exceeds MAX_RATING_BPS ({MAX_RATING_BPS})",
                    att.attestation_id, att.rating_bps
                )));
            }
            let subject_binding = ledger.bindings.get(subj.as_str()).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "unregistered subject '{subj}' in ReputationLedger snapshot"
                ))
            })?;
            let attestor_binding = ledger.bindings.get(attestor.as_str()).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "unregistered attestor '{attestor}' in ReputationLedger snapshot"
                ))
            })?;
            if subject_binding.principal_company_id == attestor_binding.principal_company_id {
                return Err(serde::de::Error::custom(
                    "same-company self-attestation rejected in ReputationLedger snapshot",
                ));
            }
            let attestor_vk = attestor_binding
                .verifying_key_bytes()
                .map_err(serde::de::Error::custom)?;
            if let Err(primary_err) = att.verify_signature(&attestor_vk) {
                let verified_historical = ledger
                    .historical_verifying_keys
                    .get(attestor.as_str())
                    .is_some_and(|hist_set| {
                        hist_set.iter().any(|vk_hex| {
                            decode_ed25519_verifying_key_hex(vk_hex)
                                .is_ok_and(|(hist_vk, _)| att.verify_signature(&hist_vk).is_ok())
                        })
                    });
                if !verified_historical {
                    return Err(serde::de::Error::custom(primary_err));
                }
            }
        }

        // RT2-31: Verify every `settlement_edges` record is backed by at least one cryptographically
        // verified attestation in `raw.attestations` with matching `(transaction_id, amount_minor,
        // currency)` and party pair `(buyer_agent_id, seller_agent_id)`.
        for (tx_key, edge) in &raw.settlement_edges {
            let backed = raw.attestations.iter().any(|att| {
                att.transaction_id == *tx_key
                    && att.settlement_amount_minor == edge.amount_minor
                    && att.currency == edge.currency
                    && match att.subject_role {
                        ReputationRole::Seller => {
                            att.subject_agent_id == edge.seller_agent_id
                                && att.attestor_agent_id == edge.buyer_agent_id
                        }
                        ReputationRole::Buyer => {
                            att.subject_agent_id == edge.buyer_agent_id
                                && att.attestor_agent_id == edge.seller_agent_id
                        }
                    }
            });
            if !backed {
                return Err(serde::de::Error::custom(format!(
                    "unbacked settlement_edges entry '{tx_key}' rejected in ReputationLedger snapshot"
                )));
            }
        }

        for (subj, tag, ev) in &raw.seen_slash_keys {
            PrincipalId::parse(subj).map_err(serde::de::Error::custom)?;
            if !tag.is_security_quarantine_tag() {
                return Err(serde::de::Error::custom(
                    "non-quarantine tag in seen_slash_keys snapshot",
                ));
            }
            validate_strict_ascii_token("EvidenceHash", ev).map_err(serde::de::Error::custom)?;
        }

        let mut verified_seen_slashes = raw.seen_slash_keys;
        let mut seen_in_vec_slashes: BTreeSet<(&str, ReputationTag, &str)> = BTreeSet::new();

        for slash in &raw.security_slashes {
            slash
                .validate_canonical_fields()
                .map_err(serde::de::Error::custom)?;
            if !seen_in_vec_slashes.insert((
                slash.subject_agent_id.as_str(),
                slash.tag,
                slash.evidence_hash.as_str(),
            )) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate security slash in ReputationLedger snapshot for '{}'",
                    slash.subject_agent_id
                )));
            }
            verified_seen_slashes.insert((
                slash.subject_agent_id.clone(),
                slash.tag,
                slash.evidence_hash.clone(),
            ));
            let (Some(slash_id), Some(kid), Some(jws)) = (
                slash.slash_id.as_ref(),
                slash.gate_signer_kid.as_ref(),
                slash.gate_detached_jws.as_ref(),
            ) else {
                return Err(serde::de::Error::custom(
                    "unsigned SecurityIncidentSlash rejected in ReputationLedger snapshot",
                ));
            };
            let gate_vk = ledger.trusted_gate_verifying_keys.get(kid).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "SecurityIncidentSlash in snapshot references untrusted gate_signer_kid '{kid}'"
                ))
            })?;
            let signed = SignedSecuritySlash {
                slash_id: slash_id.clone(),
                subject_agent_id: slash.subject_agent_id.clone(),
                subject_owner_epoch: slash.subject_owner_epoch,
                tag: slash.tag,
                evidence_hash: slash.evidence_hash.clone(),
                occurred_at_unix: slash.occurred_at_unix,
                gate_signer_kid: kid.clone(),
                gate_detached_jws: jws.clone(),
            };
            signed
                .verify_signature(gate_vk)
                .map_err(serde::de::Error::custom)?;
        }

        if verified_seen_att_ids.len() > MAX_ATTESTATIONS_TOTAL
            || verified_seen_tx_triples.len() > MAX_ATTESTATIONS_TOTAL
        {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::attestations".to_string(),
                    limit: MAX_ATTESTATIONS_TOTAL,
                },
            ));
        }
        if verified_seen_slashes.len() > MAX_SECURITY_SLASHES {
            return Err(serde::de::Error::custom(
                WebMcpGateError::CapacityExceeded {
                    container: "ReputationLedger::security_slashes".to_string(),
                    limit: MAX_SECURITY_SLASHES,
                },
            ));
        }

        ledger.attestations = raw.attestations;
        ledger.attestations_per_subject = per_subject_counts;
        ledger.seen_attestation_ids = verified_seen_att_ids;
        ledger.seen_tx_subject_attestor = verified_seen_tx_triples;
        ledger.settlement_edges = raw.settlement_edges;
        ledger.security_slashes = raw.security_slashes;
        ledger.seen_slash_keys = verified_seen_slashes;
        Ok(ledger)
    }
}
