//! Shared HTTP 402 domain primitives, request binding, secret redaction, and BOLT11 helpers.

pub mod binding;
pub mod bolt11;
pub mod headers;
pub mod secret;

pub use binding::{RequestSnapshot, content_digest_sha256, validate_url_tls, verify_content_digest};
pub use bolt11::{Bolt11Details, DEFAULT_CLOCK_SKEW_SECS, parse_and_verify_bolt11};
pub use headers::HeaderMap;
pub use secret::{Redacted, ct_eq, ct_eq_str, hmac_sha256, verify_hmac_sha256};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Core errors shared across server, client, and protocol codecs.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid HTTP header: {0}")]
    InvalidHeader(String),
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("TLS is required (https://) for {0}")]
    TlsRequired(String),
    #[error("invalid BOLT11 invoice: {0}")]
    InvalidBolt11(String),
    #[error("amount overflow")]
    AmountOverflow,
    #[error("invalid protocol payload: {0}")]
    InvalidPayload(String),
    #[error("cryptographic verification failed: {0}")]
    CryptoError(String),
}

/// Supported HTTP 402 payment protocols.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolId {
    X402,
    L402,
    Mpp,
    Cashu,
    Custom(String),
}

impl std::fmt::Display for ProtocolId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::X402 => f.write_str("x402"),
            Self::L402 => f.write_str("l402"),
            Self::Mpp => f.write_str("mpp"),
            Self::Cashu => f.write_str("cashu"),
            Self::Custom(s) => f.write_str(s),
        }
    }
}

/// Payment unit in integer base units (never floating point).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Sat,
    Msat,
    UsdMicros,
    Custom(String),
}

impl Unit {
    /// Canonical wire string for the unit.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Sat => "sat",
            Self::Msat => "msat",
            Self::UsdMicros => "usd_micros",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Parses a unit string.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "sat" | "sats" => Self::Sat,
            "msat" | "msats" => Self::Msat,
            "usd_micros" => Self::UsdMicros,
            other => Self::Custom(other.to_string()),
        }
    }
}

impl std::fmt::Display for Unit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Network identifier (Bitcoin Lightning CAIP-2, EVM EIP-155, Solana, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Network {
    BitcoinMainnet,
    BitcoinTestnet3,
    BitcoinSignet,
    BitcoinRegtest,
    Eip155(u64),
    Solana(String),
    Custom(String),
}

impl Network {
    /// CAIP-2 `lnbtc:` prefix for Bitcoin Lightning mainnet.
    pub const LNBTC_MAINNET: &'static str = "lnbtc:000000000019d6689c085ae165831e93";
    /// CAIP-2 `lnbtc:` prefix for Bitcoin Lightning testnet3.
    pub const LNBTC_TESTNET3: &'static str = "lnbtc:000000000933ea01ad0ee984209779ba";
    /// CAIP-2 `lnbtc:` prefix for Bitcoin Lightning signet.
    pub const LNBTC_SIGNET: &'static str = "lnbtc:00000008819873e925422c1ff0f99f7c";
    /// CAIP-2 `lnbtc:` prefix for Bitcoin Lightning regtest.
    pub const LNBTC_REGTEST: &'static str = "lnbtc:0f9188f13cb7b2c71f2a335e3a4fc328";

    /// Returns the CAIP-2 string representation.
    #[must_use]
    pub fn to_caip2(&self) -> String {
        match self {
            Self::BitcoinMainnet => Self::LNBTC_MAINNET.to_string(),
            Self::BitcoinTestnet3 => Self::LNBTC_TESTNET3.to_string(),
            Self::BitcoinSignet => Self::LNBTC_SIGNET.to_string(),
            Self::BitcoinRegtest => Self::LNBTC_REGTEST.to_string(),
            Self::Eip155(chain_id) => format!("eip155:{chain_id}"),
            Self::Solana(ref_id) => format!("solana:{ref_id}"),
            Self::Custom(s) => s.clone(),
        }
    }

    /// Parses a CAIP-2 network string.
    #[must_use]
    pub fn from_caip2(s: &str) -> Self {
        match s.trim() {
            Self::LNBTC_MAINNET | "mainnet" | "bitcoin" => Self::BitcoinMainnet,
            Self::LNBTC_TESTNET3 | "testnet" | "testnet3" => Self::BitcoinTestnet3,
            Self::LNBTC_SIGNET | "signet" => Self::BitcoinSignet,
            Self::LNBTC_REGTEST | "regtest" => Self::BitcoinRegtest,
            other => {
                if let Some(id_str) = other.strip_prefix("eip155:") {
                    if let Ok(id) = id_str.parse::<u64>() {
                        return Self::Eip155(id);
                    }
                }
                if let Some(sol_ref) = other.strip_prefix("solana:") {
                    return Self::Solana(sol_ref.to_string());
                }
                Self::Custom(other.to_string())
            }
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_caip2())
    }
}

/// Integer amount in base units (sats, msats, minor token units — never floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Amount(pub u64);

impl Amount {
    /// Creates an `Amount` from integer base units.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the underlying integer value.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Checked addition.
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Checked subtraction.
    #[must_use]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Converts satoshis to millisatoshis with overflow protection.
    #[must_use]
    pub const fn sats_to_msat(self) -> Option<u64> {
        self.0.checked_mul(1_000)
    }

    /// Converts millisatoshis to satoshis (rounding up).
    #[must_use]
    pub const fn msat_to_sats_ceil(msat: u64) -> u64 {
        msat.div_ceil(1_000)
    }
}

/// Payment terms configured by a server for a protected resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentTerms {
    /// Price in integer base units.
    pub amount: Amount,
    /// Unit of `amount` (e.g. `Unit::Sat`, `Unit::Msat`, `Unit::UsdMicros`).
    pub unit: Unit,
    /// Challenge / invoice time-to-live in seconds.
    pub ttl_secs: i64,
    /// Whether the credential may be reused across multiple requests (e.g. L402 session)
    /// vs. one-shot consumption.
    pub reusable: bool,
    /// Optional scope or capability string.
    pub scope: Option<String>,
    /// Optional authentication realm (used by MPP).
    pub realm: Option<String>,
    /// Optional human-readable resource description.
    pub resource: Option<String>,
}

impl PaymentTerms {
    /// Creates one-shot payment terms in satoshis.
    #[must_use]
    pub fn one_shot_sats(sats: u64, ttl_secs: i64) -> Self {
        Self {
            amount: Amount::new(sats),
            unit: Unit::Sat,
            ttl_secs,
            reusable: false,
            scope: None,
            realm: None,
            resource: None,
        }
    }
}

/// A parsed payment challenge from an HTTP `402` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedChallenge {
    /// Protocol that issued this challenge.
    pub protocol: ProtocolId,
    /// Specific rail/scheme identifier (e.g. `"lnbtc"`, `"eip155:84532"`, `"lightning"`, `"cashu"`).
    pub rail: String,
    /// Required amount in base units.
    pub amount: Amount,
    /// Payment unit.
    pub unit: Unit,
    /// Network, if applicable.
    pub network: Option<Network>,
    /// Expiration timestamp (Unix seconds), if specified.
    pub expires_at: Option<i64>,
    /// Protocol-specific structured payload for execution.
    pub raw: serde_json::Value,
}

/// An opaque, redacted payment credential extracted from a client request.
#[derive(Debug, Clone)]
pub struct PaymentCredential {
    pub protocol: ProtocolId,
    pub header_name: String,
    pub raw_value: Redacted<String>,
}

/// Settlement receipt returned by the server after verifying/settling a payment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PaymentReceipt {
    pub protocol: ProtocolId,
    pub network: Option<Network>,
    /// Unique settlement reference (e.g. payment_hash hex, tx hash, or proof key).
    pub reference: String,
    pub amount: Option<Amount>,
    pub unit: Option<Unit>,
    pub settled_at: i64,
    #[serde(default)]
    pub details: serde_json::Value,
}

/// RFC 9457 Problem Details payload (`application/problem+json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub r#type: String,
    pub title: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

impl ProblemDetails {
    /// Media type for RFC 9457 Problem Details.
    pub const CONTENT_TYPE: &'static str = "application/problem+json";

    /// Creates a new `ProblemDetails` with HTTP status 402.
    #[must_use]
    pub fn payment_required(title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            r#type: "https://paymentauth.org/problems/payment-required".to_string(),
            title: title.into(),
            status: 402,
            detail: Some(detail.into()),
            instance: None,
        }
    }

    /// Serializes to JSON bytes.
    #[must_use]
    pub fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| b"{}".to_vec())
    }
}
