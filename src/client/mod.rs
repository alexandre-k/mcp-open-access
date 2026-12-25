//! Transport-agnostic HTTP 402 client (`PaymentClient`), fail-closed `SpendingPolicy`,
//! rail selection, and pluggable wallet traits.

#[cfg(feature = "reqwest")]
pub mod reqwest;

#[cfg(any(feature = "x402", feature = "mpp"))]
use serde_json::json;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;

use crate::BoxFuture;
#[cfg(any(feature = "x402", feature = "l402", feature = "mpp"))]
use crate::core::parse_and_verify_bolt11;
use crate::core::{
    DEFAULT_CLOCK_SKEW_SECS, HeaderMap, Network, ParsedChallenge, ProtocolId, Redacted,
    RequestSnapshot, Unit, validate_url_tls,
};
use crate::protocols::{ChallengeParser, ProtocolError};

#[cfg(feature = "cashu")]
use crate::protocols::cashu::{
    CashuChallengeParser, CashuPaymentRequest, HEADER_X_CASHU, validate_client_nut10_lock,
};
#[cfg(feature = "l402")]
use crate::protocols::l402::{L402ChallengeParser, format_authorization_header};
#[cfg(feature = "mpp")]
use crate::protocols::mpp::{
    HEADER_AUTHORIZATION, HEADER_PAYMENT_AUTHORIZATION, MppChallengeParser, MppCredentialPayload,
    encode_payment_authorization,
};
#[cfg(feature = "x402")]
use crate::protocols::x402::{
    HEADER_PAYMENT_SIGNATURE, X402ChallengeParser, encode_payment_signature,
};

/// Client-side errors.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("policy rejected payment: {0}")]
    PolicyRejected(String),
    #[error("no compatible payment rail found")]
    NoCompatibleRail,
    #[error("wallet execution failed: {0}")]
    Wallet(String),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("core error: {0}")]
    Core(#[from] crate::core::CoreError),
}

/// Priority selector for matching parsed challenges against registered wallets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RailPreference {
    MppLightning,
    MppMethod(String),
    X402Lnbtc,
    X402Network(String),
    L402,
    Cashu,
}

impl RailPreference {
    /// Default priority order: `[MppLightning, X402Lnbtc, L402, Cashu]`.
    #[must_use]
    pub fn default_order() -> Vec<Self> {
        vec![
            Self::MppLightning,
            Self::X402Lnbtc,
            Self::L402,
            Self::Cashu,
        ]
    }

    #[must_use]
    pub fn matches(&self, ch: &ParsedChallenge) -> bool {
        match (self, &ch.protocol) {
            (Self::MppLightning, ProtocolId::Mpp) => ch.rail == "lightning",
            (Self::MppMethod(m), ProtocolId::Mpp) => ch.rail == *m,
            (Self::X402Lnbtc, ProtocolId::X402) => ch.rail == "lnbtc",
            (Self::X402Network(net), ProtocolId::X402) => ch.rail == *net,
            (Self::L402, ProtocolId::L402) => true,
            (Self::Cashu, ProtocolId::Cashu) => true,
            _ => false,
        }
    }
}

/// Pluggable Lightning wallet for paying BOLT11 invoices.
pub trait LightningWallet: Send + Sync {
    /// Pays `bolt11` and returns the 64-character lowercase hex preimage.
    fn pay_invoice<'a>(&'a self, bolt11: &'a str) -> BoxFuture<'a, Result<Redacted<String>, ClientError>>;
}

/// Pluggable signer for EVM/Solana x402 facilitator-backed rails.
pub trait X402Signer: Send + Sync {
    /// Returns `true` if this signer supports the given CAIP-2 network (e.g. `"eip155:84532"`).
    fn supports_network(&self, network: &str) -> bool;
    /// Signs a payment payload for the given x402 `ParsedChallenge`.
    fn sign_payment<'a>(&'a self, challenge: &'a ParsedChallenge) -> BoxFuture<'a, Result<Value, ClientError>>;
}

/// Pluggable Cashu wallet for querying mint info and creating `cashuB` tokens.
pub trait CashuWallet: Send + Sync {
    /// Fetches `/v1/info` JSON from `mint_url` (used for NUT-10/11 verification).
    fn mint_info<'a>(&'a self, mint_url: &'a str) -> BoxFuture<'a, Result<Value, ClientError>>;
    /// Creates a `cashuB...` token satisfying `request`.
    #[cfg(feature = "cashu")]
    fn create_token<'a>(&'a self, request: &'a CashuPaymentRequest) -> BoxFuture<'a, Result<String, ClientError>>;
}

/// Pluggable wallet for non-Lightning MPP methods (e.g. `tempo`, `usdc`, `card`).
pub trait MppWallet: Send + Sync {
    fn method(&self) -> &str;
    fn pay<'a>(&'a self, challenge: &'a ParsedChallenge) -> BoxFuture<'a, Result<Value, ClientError>>;
}

/// Fail-closed spending policy checked before any wallet is invoked.
#[derive(Debug, Clone)]
pub struct SpendingPolicy {
    /// Reject non-HTTPS URLs unless explicitly set to `true` (for local tests only).
    pub allow_insecure_http_for_tests: bool,
    /// Maximum amount allowed per single request, keyed by [`Unit`].
    pub max_per_request: HashMap<Unit, u64>,
    /// Maximum cumulative spend allowed per domain, keyed by [`Unit`].
    pub max_per_domain: HashMap<Unit, u64>,
    /// Maximum global cumulative spend allowed across all domains, keyed by [`Unit`].
    pub max_global: HashMap<Unit, u64>,
    /// Optional allowlist of accepted networks. `None` allows all networks.
    pub allowed_networks: Option<Vec<Network>>,
    /// Optional allowlist of accepted units. `None` allows all units.
    pub allowed_units: Option<Vec<Unit>>,
    /// Optional allowlist of Cashu mint URLs. `None` allows all mints advertised by the server.
    pub allowed_cashu_mints: Option<Vec<String>>,
    /// Minimum remaining TTL (seconds) required on an invoice/challenge before paying.
    pub min_ttl_secs: i64,
    /// Clock skew tolerance (seconds) when validating timestamps.
    pub max_clock_skew_secs: i64,
}

impl Default for SpendingPolicy {
    /// Fail-closed defaults: HTTPS required, zero spend allowed until limits are configured.
    fn default() -> Self {
        Self {
            allow_insecure_http_for_tests: false,
            max_per_request: HashMap::new(),
            max_per_domain: HashMap::new(),
            max_global: HashMap::new(),
            allowed_networks: None,
            allowed_units: None,
            allowed_cashu_mints: None,
            min_ttl_secs: 5,
            max_clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
        }
    }
}

/// Thread-safe cumulative spend tracker enforcing per-domain and global caps.
#[derive(Debug, Default)]
struct SpendTracker {
    global: Mutex<HashMap<Unit, u64>>,
    per_domain: Mutex<HashMap<(String, Unit), u64>>,
}

impl SpendTracker {
    fn check_and_reserve(
        &self,
        domain: &str,
        unit: &Unit,
        amount: u64,
        policy: &SpendingPolicy,
    ) -> Result<(), ClientError> {
        let mut g = self.global.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut d = self.per_domain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(&cap) = policy.max_global.get(unit) {
            let cur = g.get(unit).copied().unwrap_or(0);
            let next = cur
                .checked_add(amount)
                .ok_or_else(|| ClientError::PolicyRejected("global spend overflow".into()))?;
            if next > cap {
                return Err(ClientError::PolicyRejected(format!(
                    "global cap exceeded for {unit}: {next} > {cap}"
                )));
            }
        }

        if let Some(&cap) = policy.max_per_domain.get(unit) {
            let key = (domain.to_string(), unit.clone());
            let cur = d.get(&key).copied().unwrap_or(0);
            let next = cur
                .checked_add(amount)
                .ok_or_else(|| ClientError::PolicyRejected("domain spend overflow".into()))?;
            if next > cap {
                return Err(ClientError::PolicyRejected(format!(
                    "domain cap exceeded for {domain} ({unit}): {next} > {cap}"
                )));
            }
        }

        // Reserve atomically.
        *g.entry(unit.clone()).or_insert(0) += amount;
        *d.entry((domain.to_string(), unit.clone())).or_insert(0) += amount;
        Ok(())
    }
}

/// Transport-agnostic multi-protocol HTTP 402 client.
pub struct PaymentClient {
    policy: SpendingPolicy,
    priority: Vec<RailPreference>,
    parsers: Vec<Box<dyn ChallengeParser>>,
    lightning: Option<Arc<dyn LightningWallet>>,
    x402_signer: Option<Arc<dyn X402Signer>>,
    cashu: Option<Arc<dyn CashuWallet>>,
    mpp_wallets: Vec<Arc<dyn MppWallet>>,
    tracker: SpendTracker,
}

impl PaymentClient {
    /// Creates a new [`PaymentClient`] with the given [`SpendingPolicy`] and priority order.
    #[must_use]
    pub fn new(policy: SpendingPolicy, priority: Vec<RailPreference>) -> Self {
        let mut parsers: Vec<Box<dyn ChallengeParser>> = Vec::new();
        #[cfg(feature = "x402")]
        parsers.push(Box::new(X402ChallengeParser));
        #[cfg(feature = "mpp")]
        parsers.push(Box::new(MppChallengeParser));
        #[cfg(feature = "l402")]
        parsers.push(Box::new(L402ChallengeParser));
        #[cfg(feature = "cashu")]
        parsers.push(Box::new(CashuChallengeParser));

        Self {
            policy,
            priority,
            parsers,
            lightning: None,
            x402_signer: None,
            cashu: None,
            mpp_wallets: Vec::new(),
            tracker: SpendTracker::default(),
        }
    }

    #[must_use]
    pub fn with_lightning_wallet(mut self, w: Arc<dyn LightningWallet>) -> Self {
        self.lightning = Some(w);
        self
    }

    #[must_use]
    pub fn with_x402_signer(mut self, s: Arc<dyn X402Signer>) -> Self {
        self.x402_signer = Some(s);
        self
    }

    #[must_use]
    pub fn with_cashu_wallet(mut self, w: Arc<dyn CashuWallet>) -> Self {
        self.cashu = Some(w);
        self
    }

    #[must_use]
    pub fn with_mpp_wallet(mut self, w: Arc<dyn MppWallet>) -> Self {
        self.mpp_wallets.push(w);
        self
    }

    /// Registers an additional custom [`ChallengeParser`].
    pub fn register_parser(&mut self, parser: impl ChallengeParser + 'static) {
        self.parsers.push(Box::new(parser));
    }

    /// Generates an `Accept-Payment` header value reflecting registered wallets.
    #[must_use]
    pub fn accept_payment_header(&self) -> Option<String> {
        let mut tokens = Vec::new();
        if self.lightning.is_some() {
            tokens.push("lightning/charge".to_string());
        }
        for w in &self.mpp_wallets {
            tokens.push(format!("{}/charge", w.method()));
        }
        if self.x402_signer.is_some() {
            tokens.push("x402/exact".to_string());
        }
        if self.cashu.is_some() {
            tokens.push("cashu/charge".to_string());
        }
        (!tokens.is_empty()).then(|| tokens.join(", "))
    }

    /// Parses all valid HTTP 402 challenges from response status, headers, and body.
    #[must_use]
    pub fn parse_challenges(&self, status: u16, headers: &HeaderMap, body: &[u8]) -> Vec<ParsedChallenge> {
        self.parsers
            .iter()
            .flat_map(|p| p.parse_challenges(status, headers, body))
            .collect()
    }

    /// Selects the highest-priority challenge that has a matching registered wallet.
    #[must_use]
    pub fn select_challenge<'a>(&self, challenges: &'a [ParsedChallenge]) -> Option<&'a ParsedChallenge> {
        for pref in &self.priority {
            if let Some(ch) = challenges.iter().find(|c| pref.matches(c) && self.has_wallet_for(c)) {
                return Some(ch);
            }
        }
        None
    }

    fn has_wallet_for(&self, ch: &ParsedChallenge) -> bool {
        match ch.protocol {
            ProtocolId::X402 => {
                if ch.rail == "lnbtc" {
                    self.lightning.is_some()
                } else {
                    self.x402_signer
                        .as_ref()
                        .is_some_and(|s| s.supports_network(&ch.rail))
                }
            }
            ProtocolId::L402 => self.lightning.is_some(),
            ProtocolId::Mpp => {
                if ch.rail == "lightning" {
                    self.lightning.is_some()
                } else {
                    self.mpp_wallets.iter().any(|w| w.method() == ch.rail)
                }
            }
            ProtocolId::Cashu => self.cashu.is_some(),
            ProtocolId::Custom(_) => false,
        }
    }

    /// Enforces [`SpendingPolicy`] checks before any wallet spends funds.
    pub fn check_policy(&self, challenge: &ParsedChallenge, request: &RequestSnapshot) -> Result<String, ClientError> {
        let url = validate_url_tls(&request.url, self.policy.allow_insecure_http_for_tests)?;
        let domain = url.host_str().unwrap_or("").to_ascii_lowercase();

        if let Some(allowed_units) = &self.policy.allowed_units {
            if !allowed_units.contains(&challenge.unit) {
                return Err(ClientError::PolicyRejected(format!(
                    "unit {} is not allowlisted",
                    challenge.unit
                )));
            }
        }

        if let Some(allowed_nets) = &self.policy.allowed_networks {
            if let Some(net) = &challenge.network {
                if !allowed_nets.contains(net) {
                    return Err(ClientError::PolicyRejected(format!(
                        "network {net} is not allowlisted"
                    )));
                }
            }
        }

        let Some(&max_req) = self.policy.max_per_request.get(&challenge.unit) else {
            return Err(ClientError::PolicyRejected(format!(
                "no per-request spend limit configured for unit {}",
                challenge.unit
            )));
        };
        if challenge.amount.value() > max_req {
            return Err(ClientError::PolicyRejected(format!(
                "amount {} {} exceeds per-request limit {max_req}",
                challenge.amount.value(),
                challenge.unit
            )));
        }

        let now = crate::now();
        if let Some(exp) = challenge.expires_at {
            if exp <= now.saturating_add(self.policy.min_ttl_secs) {
                return Err(ClientError::PolicyRejected("challenge expired or TTL too short".into()));
            }
        }

        Ok(domain)
    }

    /// Checks policy, verifies protocol-specific bindings (BOLT11 `description_hash`, NUT-10 lock),
    /// pays using the matching wallet, and returns HTTP headers to attach to the retried request.
    pub async fn pay_for_challenge(
        &self,
        challenge: &ParsedChallenge,
        request: &RequestSnapshot,
    ) -> Result<HeaderMap, ClientError> {
        let domain = self.check_policy(challenge, request)?;
        #[cfg(any(feature = "x402", feature = "l402", feature = "mpp"))]
        let now = crate::now();

        match challenge.protocol {
            #[cfg(feature = "x402")]
            ProtocolId::X402 => {
                if challenge.rail == "lnbtc" {
                    let ln = self.lightning.as_ref().ok_or(ClientError::NoCompatibleRail)?;
                    let bolt11 = challenge
                        .raw
                        .get("extra")
                        .and_then(|e| e.get("invoice"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| ClientError::PolicyRejected("x402 lnbtc missing extra.invoice".into()))?;
                    let pay_to = challenge
                        .raw
                        .get("payTo")
                        .and_then(Value::as_str)
                        .ok_or_else(|| ClientError::PolicyRejected("x402 lnbtc missing payTo".into()))?;
                    let details = parse_and_verify_bolt11(bolt11, now, self.policy.max_clock_skew_secs)?;
                    if details.payee_pubkey != pay_to {
                        return Err(ClientError::PolicyRejected("BOLT11 payee pubkey != payTo".into()));
                    }
                    let expected_dh = request.http1_description_hash();
                    if !details.description_hash.is_some_and(|dh| crate::core::ct_eq(&dh, &expected_dh)) {
                        return Err(ClientError::PolicyRejected(
                            "BOLT11 description_hash does not match http:1 request binding".into(),
                        ));
                    }
                    self.tracker
                        .check_and_reserve(&domain, &challenge.unit, challenge.amount.value(), &self.policy)?;
                    let preimage = ln.pay_invoice(bolt11).await?;
                    let hdr = encode_payment_signature(
                        &challenge.raw,
                        &json!({ "preimage": preimage.expose() }),
                    );
                    let mut headers = HeaderMap::new();
                    headers.insert(HEADER_PAYMENT_SIGNATURE, hdr);
                    Ok(headers)
                } else {
                    let signer = self.x402_signer.as_ref().ok_or(ClientError::NoCompatibleRail)?;
                    self.tracker
                        .check_and_reserve(&domain, &challenge.unit, challenge.amount.value(), &self.policy)?;
                    let signed_payload = signer.sign_payment(challenge).await?;
                    let hdr = encode_payment_signature(&challenge.raw, &signed_payload);
                    let mut headers = HeaderMap::new();
                    headers.insert(HEADER_PAYMENT_SIGNATURE, hdr);
                    Ok(headers)
                }
            }
            #[cfg(feature = "l402")]
            ProtocolId::L402 => {
                let ln = self.lightning.as_ref().ok_or(ClientError::NoCompatibleRail)?;
                let invoice = challenge
                    .raw
                    .get("invoice")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ClientError::PolicyRejected("L402 missing invoice".into()))?;
                let macaroon = challenge
                    .raw
                    .get("macaroon")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ClientError::PolicyRejected("L402 missing macaroon".into()))?;
                let _details = parse_and_verify_bolt11(invoice, now, self.policy.max_clock_skew_secs)?;
                self.tracker
                    .check_and_reserve(&domain, &challenge.unit, challenge.amount.value(), &self.policy)?;
                let preimage = ln.pay_invoice(invoice).await?;
                let mut headers = HeaderMap::new();
                headers.insert(
                    "authorization",
                    format_authorization_header(macaroon, preimage.expose()),
                );
                Ok(headers)
            }
            #[cfg(feature = "mpp")]
            ProtocolId::Mpp => {
                let id = challenge
                    .raw
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ClientError::PolicyRejected("MPP missing id".into()))?
                    .to_string();
                let method = challenge
                    .raw
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or(&challenge.rail)
                    .to_string();
                let intent = challenge
                    .raw
                    .get("intent")
                    .and_then(Value::as_str)
                    .unwrap_or("charge")
                    .to_string();
                let target_header = challenge
                    .raw
                    .get("header")
                    .and_then(Value::as_str)
                    .unwrap_or("Authorization");

                let cred_val = if method == "lightning" {
                    let ln = self.lightning.as_ref().ok_or(ClientError::NoCompatibleRail)?;
                    let invoice = challenge
                        .raw
                        .get("request_decoded")
                        .and_then(|r| r.get("invoice"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| ClientError::PolicyRejected("MPP lightning missing invoice".into()))?;
                    let _details = parse_and_verify_bolt11(invoice, now, self.policy.max_clock_skew_secs)?;
                    self.tracker
                        .check_and_reserve(&domain, &challenge.unit, challenge.amount.value(), &self.policy)?;
                    let preimage = ln.pay_invoice(invoice).await?;
                    json!({ "preimage": preimage.expose() })
                } else {
                    let wallet = self
                        .mpp_wallets
                        .iter()
                        .find(|w| w.method() == method)
                        .ok_or(ClientError::NoCompatibleRail)?;
                    self.tracker
                        .check_and_reserve(&domain, &challenge.unit, challenge.amount.value(), &self.policy)?;
                    wallet.pay(challenge).await?
                };

                let payload = MppCredentialPayload {
                    id,
                    method,
                    intent,
                    realm: challenge.raw.get("realm").and_then(Value::as_str).map(String::from),
                    request: challenge.raw.get("request").and_then(Value::as_str).map(String::from),
                    expires: challenge.raw.get("expires").and_then(Value::as_str).map(String::from),
                    digest: challenge.raw.get("digest").and_then(Value::as_str).map(String::from),
                    header: Some(target_header.to_string()),
                    credential: cred_val,
                };
                let hdr_name = if target_header.eq_ignore_ascii_case("payment-authorization") {
                    HEADER_PAYMENT_AUTHORIZATION
                } else {
                    HEADER_AUTHORIZATION
                };
                let mut headers = HeaderMap::new();
                headers.insert(hdr_name, encode_payment_authorization(&payload));
                Ok(headers)
            }
            #[cfg(feature = "cashu")]
            ProtocolId::Cashu => {
                let wallet = self.cashu.as_ref().ok_or(ClientError::NoCompatibleRail)?;
                let req: CashuPaymentRequest = serde_json::from_value(challenge.raw.clone())
                    .map_err(|e| ClientError::PolicyRejected(format!("invalid Cashu challenge: {e}")))?;

                // Find an allowlisted mint.
                let selected_mint = req
                    .mints
                    .iter()
                    .find(|m| {
                        self.policy.allowed_cashu_mints.as_ref().is_none_or(|allow| {
                            allow.iter().any(|a| a.trim_end_matches('/') == m.trim_end_matches('/'))
                        })
                    })
                    .ok_or_else(|| ClientError::PolicyRejected("no allowlisted Cashu mint in challenge".into()))?;

                // NUT-10 lock hardening on client side before paying.
                if let Some(lock) = &req.nut10 {
                    let info = wallet.mint_info(selected_mint).await?;
                    validate_client_nut10_lock(lock, &info)?;
                }

                self.tracker
                    .check_and_reserve(&domain, &challenge.unit, challenge.amount.value(), &self.policy)?;
                let token = wallet.create_token(&req).await?;
                let mut headers = HeaderMap::new();
                headers.insert(HEADER_X_CASHU, token);
                Ok(headers)
            }
            _ => Err(ClientError::NoCompatibleRail),
        }
    }
}
