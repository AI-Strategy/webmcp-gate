//! Cryptographically gate-signed, TTL-bounded [`FxRateTable`] for deterministic integer
//! multi-currency micro-USD (`10^-6 USD`) conversion (`RT2-49`).
//!
//! # Architectural Rationale & Decision Record (`v0.5.1` -> `v0.5.2`)
//! - **Eliminating Compile-Time Static FX Arbitrage (`RT2-49`):** Compile-time hardcoded FX
//!   multipliers (`EUR = 10_800`, `GBP = 12_500`, `JPY = 6_700`, `KWD = 3_250`) drift from spot
//!   FX markets over time, enabling devalued-currency threshold and reputation arbitrage across
//!   wash detection, Dinic max-flow, and HNP spending ceilings.
//! - **Gate-Signed RFC 7515 Detached JWS & Strict Expiry:** [`FxRateTable`] carries explicit
//!   `issued_at_unix` and `expires_at_unix` bounds (`expires_at_unix - issued_at_unix <= 86_400s`),
//!   is signed by a pinned gate [`Ed25519Identity`] with explicit JOSE `typ`
//!   [`FX_RATE_TABLE_JWS_TYP`] (`"webmcp-fx-rate-table+jws"`), and fails closed on non-USD
//!   conversions whenever the table is missing, untrusted, future-dated, or expired
//!   (`now_unix >= expires_at_unix`).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::attestation::{Ed25519Identity, verify_detached_jws};
use crate::error::WebMcpGateError;
use crate::types::CurrencyCode;

use super::validate_strict_ascii_token;

/// Explicit JOSE `typ` header emitted on gate-signed [`FxRateTable`] detached Ed25519 JWS signatures (`RT2-49`).
pub const FX_RATE_TABLE_JWS_TYP: &str = "webmcp-fx-rate-table+jws";

/// Maximum freshness TTL (`86_400s` = `24h`) permitted on a gate-signed [`FxRateTable`] (`RT2-49`).
pub const MAX_FX_RATE_TABLE_TTL_SECS: u64 = 86_400;

/// Maximum permitted micro-USD multiplier per minor currency unit (`$1,000,000` per minor unit)
/// to bound integer multiplication and prevent adversarial overflow (`RT2-49`).
pub const MAX_FX_RATE_MULTIPLIER_MICRO_USD: u128 = 1_000_000_000_000;

/// Hard maximum currency entries permitted inside a single [`FxRateTable`].
pub const MAX_FX_RATE_ENTRIES: usize = 32;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedFxRateTableClaims<'a> {
    table_id: &'a str,
    minor_unit_to_micro_usd: &'a BTreeMap<CurrencyCode, u128>,
    issued_at_unix: u64,
    expires_at_unix: u64,
    gate_signer_kid: &'a str,
}

/// Cryptographically gate-signed, TTL-bounded FX rate table mapping non-USD currency minor units
/// to exact integer micro-USD (`10^-6 USD`) multipliers (`RT2-49`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FxRateTable {
    pub table_id: String,
    /// Exact integer micro-USD (`10^-6 USD`) per `1` minor unit of each currency.
    /// `USD` (`10_000` micro-USD per cent) and `USDC` (`1` micro-USD per micro-USDC) are
    /// always 1:1 pegged to USD and do not require an entry in this table.
    pub minor_unit_to_micro_usd: BTreeMap<CurrencyCode, u128>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub gate_signer_kid: String,
    pub gate_detached_jws: String,
}

impl FxRateTable {
    fn unsigned_claims(&self) -> UnsignedFxRateTableClaims<'_> {
        UnsignedFxRateTableClaims {
            table_id: &self.table_id,
            minor_unit_to_micro_usd: &self.minor_unit_to_micro_usd,
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
            gate_signer_kid: &self.gate_signer_kid,
        }
    }

    /// Validates canonical token fields, positive bounded multipliers, and TTL bounds (`RT2-49`).
    pub fn validate_canonical_fields(&self) -> Result<(), WebMcpGateError> {
        validate_strict_ascii_token("FxRateTableId", &self.table_id)?;
        validate_strict_ascii_token("GateSignerKid", &self.gate_signer_kid)?;
        if self.minor_unit_to_micro_usd.len() > MAX_FX_RATE_ENTRIES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "FxRateTable::minor_unit_to_micro_usd".to_string(),
                limit: MAX_FX_RATE_ENTRIES,
            });
        }
        if self.issued_at_unix == 0 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "FxRateTable issued_at_unix must be non-zero".to_string(),
            });
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "FxRateTable expires_at_unix ({}) must be strictly greater than issued_at_unix ({})",
                    self.expires_at_unix, self.issued_at_unix
                ),
            });
        }
        let ttl = self.expires_at_unix.saturating_sub(self.issued_at_unix);
        if ttl > MAX_FX_RATE_TABLE_TTL_SECS {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "FxRateTable TTL ({ttl}s) exceeds maximum allowed {MAX_FX_RATE_TABLE_TTL_SECS}s"
                ),
            });
        }
        for (&currency, &multiplier) in &self.minor_unit_to_micro_usd {
            if multiplier == 0 || multiplier > MAX_FX_RATE_MULTIPLIER_MICRO_USD {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "FxRateTable multiplier for {currency} ({multiplier}) must be in 1..={MAX_FX_RATE_MULTIPLIER_MICRO_USD}"
                    ),
                });
            }
            if currency == CurrencyCode::USD && multiplier != 10_000 {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "FxRateTable USD multiplier must be fixed at 10_000 micro-USD/cent, got {multiplier}"
                    ),
                });
            }
            if currency == CurrencyCode::USDC && multiplier != 1 {
                return Err(WebMcpGateError::ReputationIntegrityViolation {
                    reason: format!(
                        "FxRateTable USDC multiplier must be fixed at 1 micro-USD/micro-USDC, got {multiplier}"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Constructs and signs a TTL-bounded [`FxRateTable`] with `gate_signer` using explicit JOSE
    /// `typ` [`FX_RATE_TABLE_JWS_TYP`] (`RT2-49`).
    pub fn seal_and_sign(
        table_id: impl Into<String>,
        minor_unit_to_micro_usd: BTreeMap<CurrencyCode, u128>,
        issued_at_unix: u64,
        expires_at_unix: u64,
        gate_signer: &Ed25519Identity,
    ) -> Result<Self, WebMcpGateError> {
        let mut table = Self {
            table_id: table_id.into(),
            minor_unit_to_micro_usd,
            issued_at_unix,
            expires_at_unix,
            gate_signer_kid: gate_signer.kid().to_string(),
            gate_detached_jws: String::new(),
        };
        table.validate_canonical_fields()?;
        table.gate_detached_jws = gate_signer
            .sign_detached_jws_with_typ(&table.unsigned_claims(), FX_RATE_TABLE_JWS_TYP)?;
        Ok(table)
    }

    /// Verifies canonical fields, detached Ed25519 JWS signature against `gate_vk`, explicit
    /// `typ == FX_RATE_TABLE_JWS_TYP`, and exact `kid` alignment (without checking wall-clock
    /// expiry; call [`Self::verify_signature_at`] for live freshness enforcement).
    pub fn verify_signature_structure(&self, gate_vk: &[u8; 32]) -> Result<(), WebMcpGateError> {
        self.validate_canonical_fields()?;
        let header =
            verify_detached_jws(&self.gate_detached_jws, &self.unsigned_claims(), gate_vk)?;
        if header.typ.as_deref() != Some(FX_RATE_TABLE_JWS_TYP) {
            return Err(WebMcpGateError::JwsTypMismatch {
                expected: FX_RATE_TABLE_JWS_TYP.to_string(),
                actual: header.typ,
            });
        }
        if header.kid != self.gate_signer_kid {
            return Err(WebMcpGateError::AttestationError(format!(
                "FxRateTable JWS header kid '{}' != gate_signer_kid '{}'",
                header.kid, self.gate_signer_kid
            )));
        }
        Ok(())
    }

    /// Verifies cryptographic signature, `typ`/`kid` alignment, and strict wall-clock freshness
    /// (`issued_at_unix <= now_unix < expires_at_unix`, failing closed when stale or future-dated, `RT2-49`).
    pub fn verify_signature_at(
        &self,
        gate_vk: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.verify_signature_structure(gate_vk)?;
        self.ensure_fresh_at(now_unix)
    }

    /// Enforces `now_unix > 0` and `issued_at_unix <= now_unix < expires_at_unix` fail-closed.
    pub fn ensure_fresh_at(&self, now_unix: u64) -> Result<(), WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: "FxRateTable freshness check requires non-zero now_unix".to_string(),
            });
        }
        if now_unix < self.issued_at_unix {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "FxRateTable '{}' is future-dated (issued_at_unix {} > now_unix {})",
                    self.table_id, self.issued_at_unix, now_unix
                ),
            });
        }
        if now_unix >= self.expires_at_unix {
            return Err(WebMcpGateError::ReputationIntegrityViolation {
                reason: format!(
                    "FxRateTable '{}' expired (expires_at_unix {} <= now_unix {})",
                    self.table_id, self.expires_at_unix, now_unix
                ),
            });
        }
        Ok(())
    }

    /// Deterministically converts `amount_minor` in `currency` to exact integer micro-USD
    /// (`10^-6 USD`) as of `now_unix`, failing closed whenever a non-USD currency requires a
    /// missing or expired rate (`RT2-49`).
    pub fn convert_to_micro_usd(
        &self,
        amount_minor: u64,
        currency: CurrencyCode,
        now_unix: u64,
    ) -> Result<u128, WebMcpGateError> {
        let amt = u128::from(amount_minor);
        match currency {
            CurrencyCode::USD => Ok(amt.saturating_mul(10_000)),
            CurrencyCode::USDC => Ok(amt),
            non_usd => {
                self.ensure_fresh_at(now_unix)?;
                let multiplier =
                    self.minor_unit_to_micro_usd
                        .get(&non_usd)
                        .copied()
                        .ok_or_else(|| WebMcpGateError::ReputationIntegrityViolation {
                            reason: format!(
                                "FxRateTable '{}' has no rate configured for non-USD currency {non_usd}",
                                self.table_id
                            ),
                        })?;
                if multiplier == 0 || multiplier > MAX_FX_RATE_MULTIPLIER_MICRO_USD {
                    return Err(WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "FxRateTable '{}' has invalid multiplier ({multiplier}) for {non_usd}",
                            self.table_id
                        ),
                    });
                }
                amt.checked_mul(multiplier).ok_or_else(|| {
                    WebMcpGateError::ReputationIntegrityViolation {
                        reason: format!(
                            "FxRateTable micro-USD conversion overflow for {amount_minor} {non_usd}"
                        ),
                    }
                })
            }
        }
    }

    /// Converts `amount_minor` using the verified table's multipliers without checking `now_unix`
    /// (for historical graph replay on already-verified tables; live paths should call
    /// [`Self::convert_to_micro_usd`]).
    #[must_use]
    pub(super) fn convert_unchecked_expiry(
        &self,
        amount_minor: u64,
        currency: CurrencyCode,
    ) -> Option<u128> {
        let amt = u128::from(amount_minor);
        match currency {
            CurrencyCode::USD => Some(amt.saturating_mul(10_000)),
            CurrencyCode::USDC => Some(amt),
            non_usd => self
                .minor_unit_to_micro_usd
                .get(&non_usd)
                .copied()
                .and_then(|mult| amt.checked_mul(mult)),
        }
    }
}

impl<'de> Deserialize<'de> for FxRateTable {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawFxRateTable {
            #[serde(alias = "table_id")]
            table_id: String,
            #[serde(alias = "minor_unit_to_micro_usd")]
            minor_unit_to_micro_usd: BTreeMap<CurrencyCode, u128>,
            #[serde(alias = "issued_at_unix")]
            issued_at_unix: u64,
            #[serde(alias = "expires_at_unix")]
            expires_at_unix: u64,
            #[serde(alias = "gate_signer_kid")]
            gate_signer_kid: String,
            #[serde(alias = "gate_detached_jws")]
            gate_detached_jws: String,
        }

        let raw = RawFxRateTable::deserialize(deserializer)?;
        let table = Self {
            table_id: raw.table_id,
            minor_unit_to_micro_usd: raw.minor_unit_to_micro_usd,
            issued_at_unix: raw.issued_at_unix,
            expires_at_unix: raw.expires_at_unix,
            gate_signer_kid: raw.gate_signer_kid,
            gate_detached_jws: raw.gate_detached_jws,
        };
        table
            .validate_canonical_fields()
            .map_err(serde::de::Error::custom)?;
        Ok(table)
    }
}
