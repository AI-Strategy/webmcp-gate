use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use webmcp_gate::a2a::A2aTaskStore;
use webmcp_gate::attestation::{
    CheckpointedMerkleWormLog, Ed25519Identity, IdentityCustodyProvider,
};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::lean_cosigner::LeanSpecSidecar;
use webmcp_gate::negotiation::{NegotiationSession, SpentDealLedger};
use webmcp_gate::owasp_guard::{OwaspGuardSettings, OwaspSecurityMonitor};
use webmcp_gate::policy::PinnedToolRegistry;
use webmcp_gate::reputation::{AgentPrincipalBinding, ReputationLedger, ReputationTrustPolicy};
use webmcp_gate::sales::{IdempotencyLedger, SalesGatePolicy, X402ReplayLedger};
use webmcp_gate::types::{BoundedLruMap, CanonicalHex64, PrincipalId};

use super::env_config::{HostAuthenticatedPrincipal, parse_authenticated_caller_env_os};
use super::profiles::{
    RawSalesKeysConfig, SealedNegotiationProfile, load_negotiation_profiles_from_env,
};
use super::{
    DEFAULT_SELLER_ORIGIN, MAX_CONFIG_FILE_BYTES, MAX_MCP_NEGOTIATION_SESSIONS,
    MCP_NEGOTIATION_SESSION_TTL_SECS, SUPPORTED_MCP_PROTOCOL_VERSIONS, parse_strict_ijson_config,
    read_bounded_utf8_file,
};

pub(super) struct McpSessionState {
    pub(super) custody: IdentityCustodyProvider,
    pub(super) gate_signer: Ed25519Identity,
    pub(super) trusted_gate_verifying_keys: BTreeMap<String, [u8; 32]>,
    pub(super) authorized_operator_vks: Vec<[u8; 32]>,
    pub(super) authenticated_caller: Option<HostAuthenticatedPrincipal>,
    pub(super) client_supports_elicitation: bool,
    pub(super) initialize_locked: bool,
    pub(super) registry: PinnedToolRegistry,
    pub(super) a2a_store: A2aTaskStore,
    pub(super) sales_policy: SalesGatePolicy,
    pub(super) idempotency_ledger: IdempotencyLedger,
    pub(super) x402_replay_ledger: X402ReplayLedger,
    pub(super) worm_log: CheckpointedMerkleWormLog,
    pub(super) negotiation_sessions: BoundedLruMap<String, NegotiationSession>,
    pub(super) negotiation_profiles: BTreeMap<String, SealedNegotiationProfile>,
    pub(super) trusted_counterparty_verifying_keys: BTreeMap<String, [u8; 32]>,
    pub(super) spent_deals: SpentDealLedger,
    pub(super) reputation_ledger: ReputationLedger,
    pub(super) reputation_policy: ReputationTrustPolicy,
    pub(super) owasp_monitor: OwaspSecurityMonitor,
    pub(super) negotiated_protocol_version: &'static str,
    pub(super) now_unix_override: Option<u64>,
}

pub(super) fn current_server_now_unix(session: &McpSessionState) -> Result<u64, WebMcpGateError> {
    if let Some(ts) = session.now_unix_override {
        return Ok(ts);
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "system clock precedes UNIX_EPOCH (fail-closed): {e}"
            ))
        })
}

impl McpSessionState {
    pub(super) fn try_new() -> Result<Self, WebMcpGateError> {
        let custody = IdentityCustodyProvider::from_env_or_csprng()?;
        Self::with_custody(custody)
    }

    pub(super) fn with_custody(custody: IdentityCustodyProvider) -> Result<Self, WebMcpGateError> {
        let gate_principal = PrincipalId::parse("webmcp-gate-signer")?;
        let gate_signer = custody
            .derive_scoped_identity("webmcp-gate.mcp.gate-signer.v0.4", &gate_principal)?
            .with_kid("mcp-gate-signer-v1");
        let mut trusted_gate_verifying_keys = BTreeMap::from([(
            gate_signer.kid().to_string(),
            gate_signer.verifying_key_bytes(),
        )]);

        if let Some(os_extra_vks) = std::env::var_os("WEBMCP_GATE_TRUSTED_GATE_VKS") {
            let raw_vks = os_extra_vks.into_string().map_err(|_| {
                WebMcpGateError::AttestationError(
                    "WEBMCP_GATE_TRUSTED_GATE_VKS contains invalid UTF-8".to_string(),
                )
            })?;
            for entry in raw_vks.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let Some((kid, hex_vk)) = entry.split_once('=') else {
                    return Err(WebMcpGateError::AttestationError(format!(
                        "invalid WEBMCP_GATE_TRUSTED_GATE_VKS entry '{entry}' (expected kid=64hex)"
                    )));
                };
                let parsed = CanonicalHex64::parse(hex_vk.trim())?;
                trusted_gate_verifying_keys.insert(kid.trim().to_string(), parsed.to_bytes());
            }
        }

        let mut authorized_operator_vks: Vec<[u8; 32]> = Vec::new();
        if let Some(os_op_vks) = std::env::var_os("WEBMCP_GATE_OPERATOR_VKS") {
            let raw_op_vks = os_op_vks.into_string().map_err(|_| {
                WebMcpGateError::AttestationError(
                    "WEBMCP_GATE_OPERATOR_VKS contains invalid UTF-8".to_string(),
                )
            })?;
            for entry in raw_op_vks
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let hex_part = entry.split_once('=').map_or(entry, |(_, v)| v.trim());
                let parsed = CanonicalHex64::parse(hex_part)?;
                authorized_operator_vks.push(parsed.to_bytes());
            }
        }

        let negotiation_profiles = load_negotiation_profiles_from_env()?;
        let mut reputation_ledger = ReputationLedger::new();
        for (kid, vk) in &trusted_gate_verifying_keys {
            reputation_ledger.register_trusted_gate_key(kid.clone(), *vk)?;
        }
        let mut trusted_counterparty_verifying_keys = BTreeMap::new();

        if let Some(os_kya) = std::env::var_os("WEBMCP_GATE_KYA_BINDINGS_JSON") {
            let raw_kya = os_kya.into_string().map_err(|_| {
                WebMcpGateError::InvalidJson(
                    "WEBMCP_GATE_KYA_BINDINGS_JSON contains invalid UTF-8".to_string(),
                )
            })?;
            let bindings: Vec<AgentPrincipalBinding> = parse_strict_ijson_config(
                &raw_kya,
                MAX_CONFIG_FILE_BYTES,
                "WEBMCP_GATE_KYA_BINDINGS_JSON",
            )?;
            let mut seen_agents = BTreeSet::new();
            for b in bindings {
                if !seen_agents.insert(b.agent_id.clone()) {
                    return Err(WebMcpGateError::InvalidJson(format!(
                        "duplicate agent_id '{}' in WEBMCP_GATE_KYA_BINDINGS_JSON (RT2-42)",
                        b.agent_id
                    )));
                }
                let vk = CanonicalHex64::parse(&b.verifying_key_hex)?.to_bytes();
                trusted_counterparty_verifying_keys.insert(b.agent_id.clone(), vk);
                reputation_ledger.register_agent(b)?;
            }
        }

        let mut sales_policy = SalesGatePolicy {
            enable_ap2_gated_sales: true,
            require_security_locked_ucp: true,
            allow_autonomous_hnp: false,
            hnp_spend_ceiling_minor: 0,
            ..SalesGatePolicy::default()
        };
        if let Some(os_sales_keys) = std::env::var_os("WEBMCP_GATE_SALES_KEYS_JSON") {
            let raw_keys = os_sales_keys.into_string().map_err(|_| {
                WebMcpGateError::InvalidJson(
                    "WEBMCP_GATE_SALES_KEYS_JSON contains invalid UTF-8".to_string(),
                )
            })?;
            let cfg: RawSalesKeysConfig = parse_strict_ijson_config(
                &raw_keys,
                MAX_CONFIG_FILE_BYTES,
                "WEBMCP_GATE_SALES_KEYS_JSON",
            )?;
            let mut seen_buyer_kids = BTreeSet::new();
            for rec in cfg.buyer_keys {
                if !seen_buyer_kids.insert(rec.kid.clone()) {
                    return Err(WebMcpGateError::InvalidJson(format!(
                        "duplicate buyer key kid '{}' in WEBMCP_GATE_SALES_KEYS_JSON (RT2-42)",
                        rec.kid
                    )));
                }
                sales_policy.register_buyer_key_record(rec);
            }
            let mut seen_merchant_kids = BTreeSet::new();
            for rec in cfg.merchant_keys {
                if !seen_merchant_kids.insert(rec.kid.clone()) {
                    return Err(WebMcpGateError::InvalidJson(format!(
                        "duplicate merchant key kid '{}' in WEBMCP_GATE_SALES_KEYS_JSON (RT2-42)",
                        rec.kid
                    )));
                }
                sales_policy.register_merchant_key_record(rec);
            }
            let mut seen_hitl_kids = BTreeSet::new();
            for rec in cfg.hitl_surface_keys {
                if !seen_hitl_kids.insert(rec.kid.clone()) {
                    return Err(WebMcpGateError::InvalidJson(format!(
                        "duplicate hitl_surface key kid '{}' in WEBMCP_GATE_SALES_KEYS_JSON (RT2-42)",
                        rec.kid
                    )));
                }
                sales_policy.register_hitl_surface_key_record(rec);
            }
        }

        let authenticated_caller = match std::env::var_os("WEBMCP_GATE_AUTHENTICATED_CALLER") {
            Some(os_auth) => parse_authenticated_caller_env_os(&os_auth)?,
            None => None,
        };

        // SOTA-01: Validate and warm optional Lean 4 co-signer sidecar (`WEBMCP_GATE_LEAN_COSIGNER_MODE`).
        let _ = LeanSpecSidecar::ensure_warm_from_env()?;

        // RT-OWASP-01 & RT2-42: Load user-editable OWASP guard settings (`WEBMCP_GATE_OWASP_SETTINGS_MD`)
        // with a strict bounded read cap (`MAX_CONFIG_FILE_BYTES`).
        let owasp_settings = match std::env::var_os("WEBMCP_GATE_OWASP_SETTINGS_MD") {
            Some(path) if !path.is_empty() => {
                let raw_md = read_bounded_utf8_file(
                    Path::new(&path),
                    MAX_CONFIG_FILE_BYTES,
                    "WEBMCP_GATE_OWASP_SETTINGS_MD",
                )?;
                OwaspGuardSettings::from_markdown_settings_doc(&raw_md)?
            }
            _ => OwaspGuardSettings::default(),
        };
        let owasp_monitor = OwaspSecurityMonitor::new(owasp_settings)?;

        Ok(Self {
            custody,
            gate_signer,
            trusted_gate_verifying_keys,
            authorized_operator_vks,
            authenticated_caller,
            client_supports_elicitation: false,
            initialize_locked: false,
            registry: PinnedToolRegistry::try_new_csprng()?,
            a2a_store: A2aTaskStore::new(),
            sales_policy,
            idempotency_ledger: IdempotencyLedger::new(),
            x402_replay_ledger: X402ReplayLedger::new(),
            worm_log: CheckpointedMerkleWormLog::new(DEFAULT_SELLER_ORIGIN),
            negotiation_sessions: BoundedLruMap::new(
                MAX_MCP_NEGOTIATION_SESSIONS,
                MCP_NEGOTIATION_SESSION_TTL_SECS,
            ),
            negotiation_profiles,
            trusted_counterparty_verifying_keys,
            spent_deals: SpentDealLedger::new(),
            reputation_ledger,
            reputation_policy: ReputationTrustPolicy::default(),
            owasp_monitor,
            negotiated_protocol_version: SUPPORTED_MCP_PROTOCOL_VERSIONS[0],
            now_unix_override: None,
        })
    }

    pub(super) fn resolve_counterparty_verifying_key(
        &self,
        agent_id: &str,
    ) -> Result<[u8; 32], WebMcpGateError> {
        if let Some(vk) = self.trusted_counterparty_verifying_keys.get(agent_id) {
            return Ok(*vk);
        }
        if let Some(binding) = self.reputation_ledger.get_binding(agent_id) {
            if binding.revoked {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: format!("counterparty agent '{agent_id}' is revoked in KYA registry"),
                });
            }
            let parsed = CanonicalHex64::parse(&binding.verifying_key_hex)?;
            return Ok(parsed.to_bytes());
        }
        Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "unregistered counterparty agent '{agent_id}': Ed25519 verifying key not bound in server KYA registry (RT-03)"
            ),
        })
    }
}
