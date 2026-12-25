//! Bank-grade refinement newtypes making illegal domain states unrepresentable.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("tenant_id must be non-empty, <= 128 chars, and contain no whitespace or control chars")]
    InvalidTenantId,
    #[error("key_id must match ^[a-zA-Z0-9._-]{{1,64}}$")]
    InvalidKeyId,
    #[error("evidence weight must be finite and within [0.0, 1.0]")]
    InvalidEvidenceWeight,
    #[error("micros arithmetic overflow")]
    MicrosOverflow,
    #[error("basis points must be within [0, 10000]")]
    InvalidBasisPoints,
}

/// Validated canonical tenant identifier (immutable `res.company.legacy_uuid` or validated tenant slug).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TenantId(String);

impl TenantId {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed != raw {
            return Err(DomainError::InvalidTenantId);
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '|')
        {
            return Err(DomainError::InvalidTenantId);
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for TenantId {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<TenantId> for String {
    fn from(value: TenantId) -> Self {
        value.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated BYOK encryption key version identifier (`kid`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeyId(String);

impl KeyId {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.is_empty() || raw.len() > 64 {
            return Err(DomainError::InvalidKeyId);
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(DomainError::InvalidKeyId);
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for KeyId {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<KeyId> for String {
    fn from(value: KeyId) -> Self {
        value.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Exact 64-bit integer monetary amount in micros (`1 unit = 1_000_000 micros`).
/// Uses 128-bit intermediate integer math for basis-point weighting so values
/// above 2^53 (~$9B) never suffer IEEE-754 float64 precision loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Micros(pub i64);

impl Micros {
    pub const ZERO: Self = Self(0);

    pub const fn new(raw: i64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> i64 {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, DomainError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(DomainError::MicrosOverflow)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, DomainError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or(DomainError::MicrosOverflow)
    }

    /// Exact half-up multiplication by basis points (`0..=10_000`) via `i128`.
    pub fn checked_mul_bps(self, bps: u32) -> Result<Self, DomainError> {
        if bps > 10_000 {
            return Err(DomainError::InvalidBasisPoints);
        }
        let numerator = (self.0 as i128)
            .checked_mul(bps as i128)
            .ok_or(DomainError::MicrosOverflow)?;
        let rounded = if numerator >= 0 {
            (numerator + 5_000) / 10_000
        } else {
            (numerator - 5_000) / 10_000
        };
        i64::try_from(rounded)
            .map(Self)
            .map_err(|_| DomainError::MicrosOverflow)
    }
}

/// Validated finite evidence weight in `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EvidenceWeight(f64);

impl EvidenceWeight {
    pub fn new(raw: f64) -> Result<Self, DomainError> {
        if !raw.is_finite() || !(0.0..=1.0).contains(&raw) {
            return Err(DomainError::InvalidEvidenceWeight);
        }
        Ok(Self(raw))
    }

    pub const fn raw(self) -> f64 {
        self.0
    }
}

/// Ordered 4-tier confidentiality lattice (`Public < Standard < Strict < TierDNoAi`).
/// Unknown or empty values ALWAYS fail closed to [`NdaTier::TierDNoAi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NdaTier {
    Public = 0,
    Standard = 1,
    Strict = 2,
    TierDNoAi = 3,
}

impl NdaTier {
    /// Parse a wire string fail-closed: unknown/empty inputs map to `TierDNoAi`.
    pub fn parse_fail_closed(raw: Option<&str>) -> Self {
        let Some(v) = raw else {
            return Self::TierDNoAi;
        };
        match v.trim().to_ascii_lowercase().as_str() {
            "public" | "tier_a" | "a" => Self::Public,
            "standard" | "tier_b" | "b" => Self::Standard,
            "strict" | "tier_c" | "c" | "private_llm_only" => Self::Strict,
            _ => Self::TierDNoAi,
        }
    }

    pub const fn allows_public_cloud_ai(self) -> bool {
        matches!(self, Self::Public | Self::Standard)
    }

    pub const fn allows_onprem_local_ai(self) -> bool {
        !matches!(self, Self::TierDNoAi)
    }
}

/// Bank deployment topology mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    SaasPooled,
    SaasSilo,
    OnpremAirgapped,
}

impl DeploymentMode {
    pub fn from_env() -> Self {
        match std::env::var("POLO_DEPLOYMENT_MODE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "saas_silo" | "silo" => Self::SaasSilo,
            "onprem_airgapped" | "airgapped" | "onprem" => Self::OnpremAirgapped,
            _ => Self::SaasPooled,
        }
    }
}
