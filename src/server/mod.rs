//! Framework-agnostic HTTP 402 server (`PaymentServer`), MCP-aware `McpPaymentGate`
//! (`Mandatory` `402` and non-blocking `OptionalTip`), Prometheus `PaymentMetrics`,
//! replay protection, and backend traits.

#[cfg(feature = "axum")]
pub mod axum;
pub mod mcp_gate;
#[cfg(feature = "metrics")]
pub mod metrics;

pub use mcp_gate::{
    DEFAULT_TIP_META_KEY, EnforcementMode, HEADER_X_PAYMENT_TIP, McpGateConfig, McpGateOutcome,
    McpPaymentGate, McpRequestInfo, PaymentStatus,
};
#[cfg(feature = "metrics")]
pub use metrics::{BalanceHook, PaymentMetrics};

use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;

use crate::BoxFuture;
use crate::core::{
    DEFAULT_CLOCK_SKEW_SECS, HeaderMap, Network, PaymentReceipt, PaymentTerms, ProtocolId,
    Redacted, RequestSnapshot, Unit, parse_and_verify_bolt11,
};
use crate::protocols::{
    ChallengeIssuer, CredentialVerifier, ProtocolError, ReplayStore, ServerContext, SharedInvoice,
    VerifyOutcome,
};

#[cfg(feature = "cashu")]
pub use crate::protocols::cashu::{CashuMintClient, CashuServerConfig, CashuServerHandler};
#[cfg(feature = "l402")]
pub use crate::protocols::l402::L402ServerHandler;
#[cfg(feature = "mpp")]
pub use crate::protocols::mpp::{MppMethodHandler, MppServerConfig, MppServerHandler};
#[cfg(feature = "x402")]
pub use crate::protocols::x402::{FacilitatorClient, X402ServerConfig, X402ServerHandler};

/// Server-side errors.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("no payment protocols enabled or available")]
    NoProtocolsAvailable,
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("backend error: {0}")]
    Backend(String),
    #[error("core error: {0}")]
    Core(#[from] crate::core::CoreError),
}

/// Pluggable Lightning node backend for minting BOLT11 invoices.
pub trait LightningBackend: Send + Sync {
    /// Returns the node's compressed secp256k1 public key (66 hex characters).
    fn node_pubkey(&self) -> BoxFuture<'_, Result<String, ServerError>>;
    /// Returns the Bitcoin network this node operates on.
    fn network(&self) -> Network;
    /// Creates a BOLT11 invoice for `amount_msat` bound to `description_hash` with `expiry_secs`.
    fn create_invoice<'a>(
        &'a self,
        amount_msat: u64,
        description_hash: &'a [u8; 32],
        expiry_secs: i64,
    ) -> BoxFuture<'a, Result<String, ServerError>>;
    /// Optional invoice lookup by `payment_hash`.
    fn lookup_invoice<'a>(&'a self, _payment_hash: &'a [u8; 32]) -> BoxFuture<'a, Result<Option<bool>, ServerError>> {
        Box::pin(async { Ok(None) })
    }
}

/// Optional rate limiter hook to throttle unauthenticated `402` invoice generation per caller/IP.
pub trait ChallengeRateLimiter: Send + Sync {
    fn check_and_record<'a>(&'a self, caller_key: &'a str) -> BoxFuture<'a, Result<bool, ServerError>>;
}

/// Non-durable in-memory [`ReplayStore`] strictly for tests and local development.
///
/// **Warning:** State is lost on process restart and is not shared across replicas.
#[derive(Debug, Default)]
pub struct InMemoryReplayStore {
    entries: Mutex<HashMap<String, (i64, PaymentReceipt)>>,
}

impl InMemoryReplayStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ReplayStore for InMemoryReplayStore {
    fn claim_once<'a>(
        &'a self,
        proof_key: &'a str,
        ttl_secs: i64,
        receipt: &'a PaymentReceipt,
    ) -> BoxFuture<'a, Result<bool, ProtocolError>> {
        Box::pin(async move {
            let now = crate::now();
            let expires_at = now.saturating_add(ttl_secs.max(1));
            let mut map = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.len() > 10_000 {
                map.retain(|_, (exp, _)| *exp > now);
            }
            if let Some((exp, _)) = map.get(proof_key) {
                if *exp > now {
                    return Ok(false);
                }
            }
            map.insert(proof_key.to_string(), (expires_at, receipt.clone()));
            Ok(true)
        })
    }

    fn get_receipt<'a>(&'a self, proof_key: &'a str) -> BoxFuture<'a, Result<Option<PaymentReceipt>, ProtocolError>> {
        Box::pin(async move {
            let now = crate::now();
            let map = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(map
                .get(proof_key)
                .filter(|(exp, _)| *exp > now)
                .map(|(_, r)| r.clone()))
        })
    }
}

/// Opaque credential extracted before settlement (for authz-before-settlement checks).
#[derive(Debug, Clone)]
pub struct RawCredential {
    pub protocol: ProtocolId,
    pub header_name: String,
    pub value: Redacted<String>,
}

/// HTTP `402` challenge response produced by [`PaymentServer::issue_challenge`].
#[derive(Debug, Clone)]
pub struct ChallengeResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub content_type: String,
}

/// Outcome of [`PaymentServer::verify_and_settle`].
#[derive(Debug, Clone)]
pub enum VerificationOutcome {
    Accepted {
        receipt: PaymentReceipt,
        response_headers: HeaderMap,
    },
    Rejected {
        status: u16,
        headers: HeaderMap,
        body: Vec<u8>,
        content_type: String,
        reason: String,
    },
}

/// Runtime toggle for which protocols are active on a [`PaymentServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub enable_x402: bool,
    pub enable_l402: bool,
    pub enable_mpp: bool,
    pub enable_cashu: bool,
    pub allow_x402_v1_compat: bool,
    pub allow_lsat_compat: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            enable_x402: cfg!(feature = "x402"),
            enable_l402: cfg!(feature = "l402"),
            enable_mpp: cfg!(feature = "mpp"),
            enable_cashu: cfg!(feature = "cashu"),
            allow_x402_v1_compat: false,
            allow_lsat_compat: false,
        }
    }
}

/// Framework-agnostic multi-protocol HTTP 402 server.
pub struct PaymentServer {
    config: ServerConfig,
    lightning: Option<Arc<dyn LightningBackend>>,
    replay_store: Arc<dyn ReplayStore>,
    rate_limiter: Option<Arc<dyn ChallengeRateLimiter>>,
    issuers: Vec<Arc<dyn ChallengeIssuer>>,
    verifiers: Vec<Arc<dyn CredentialVerifier>>,
}

impl PaymentServer {
    /// Creates a new [`PaymentServer`] with the given configuration, replay store, and optional Lightning backend.
    #[must_use]
    pub fn new(
        config: ServerConfig,
        replay_store: Arc<dyn ReplayStore>,
        lightning: Option<Arc<dyn LightningBackend>>,
    ) -> Self {
        Self {
            config,
            lightning,
            replay_store,
            rate_limiter: None,
            issuers: Vec::new(),
            verifiers: Vec::new(),
        }
    }

    /// Attaches an optional [`ChallengeRateLimiter`] to throttle unauthenticated 402 invoice creation.
    #[must_use]
    pub fn with_rate_limiter(mut self, limiter: Arc<dyn ChallengeRateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Registers a protocol handler implementing both [`ChallengeIssuer`] and [`CredentialVerifier`].
    pub fn register_protocol<H>(&mut self, handler: H)
    where
        H: ChallengeIssuer + CredentialVerifier + 'static,
    {
        let arc = Arc::new(handler);
        self.issuers.push(arc.clone());
        self.verifiers.push(arc);
    }

    /// Registers separate issuer and verifier implementations for a protocol.
    pub fn register_issuer_and_verifier(
        &mut self,
        issuer: impl ChallengeIssuer + 'static,
        verifier: impl CredentialVerifier + 'static,
    ) {
        self.issuers.push(Arc::new(issuer));
        self.verifiers.push(Arc::new(verifier));
    }

    fn is_protocol_enabled(&self, id: &ProtocolId) -> bool {
        match id {
            ProtocolId::X402 => self.config.enable_x402,
            ProtocolId::L402 => self.config.enable_l402,
            ProtocolId::Mpp => self.config.enable_mpp,
            ProtocolId::Cashu => self.config.enable_cashu,
            ProtocolId::Custom(_) => true,
        }
    }

    /// Step 1 of Authz-Before-Settlement: extracts a payment credential without verifying or settling it.
    ///
    /// Dispatch priority:
    /// 1. `PAYMENT-SIGNATURE` (or `X-PAYMENT` if v1 compat is enabled) -> x402
    /// 2. `Payment-Authorization: Payment ...` or `Authorization: Payment ...` -> MPP
    /// 3. `Authorization: L402 ...` (or `LSAT ...` if enabled) -> L402
    /// 4. `X-Cashu: cashuB...` -> Cashu
    #[must_use]
    pub fn extract_credential(&self, headers: &HeaderMap) -> Option<RawCredential> {
        if self.config.enable_x402 {
            if let Some(v) = headers.get("payment-signature") {
                return Some(RawCredential {
                    protocol: ProtocolId::X402,
                    header_name: "payment-signature".to_string(),
                    value: Redacted::new(v.to_string()),
                });
            }
            if self.config.allow_x402_v1_compat {
                if let Some(v) = headers.get("x-payment") {
                    return Some(RawCredential {
                        protocol: ProtocolId::X402,
                        header_name: "x-payment".to_string(),
                        value: Redacted::new(v.to_string()),
                    });
                }
            }
        }

        if self.config.enable_mpp {
            for hdr_name in ["payment-authorization", "authorization"] {
                for v in headers.get_all(hdr_name) {
                    let t = v.trim();
                    if t.starts_with("Payment ") || t.starts_with("payment ") {
                        return Some(RawCredential {
                            protocol: ProtocolId::Mpp,
                            header_name: hdr_name.to_string(),
                            value: Redacted::new(t.to_string()),
                        });
                    }
                }
            }
        }

        if self.config.enable_l402 {
            for v in headers.get_all("authorization") {
                let t = v.trim();
                if t.starts_with("L402 ")
                    || t.starts_with("l402 ")
                    || (self.config.allow_lsat_compat && (t.starts_with("LSAT ") || t.starts_with("lsat ")))
                {
                    return Some(RawCredential {
                        protocol: ProtocolId::L402,
                        header_name: "authorization".to_string(),
                        value: Redacted::new(t.to_string()),
                    });
                }
            }
        }

        if self.config.enable_cashu {
            for v in headers.get_all("x-cashu") {
                let t = v.trim();
                if t.starts_with("cashuB") {
                    return Some(RawCredential {
                        protocol: ProtocolId::Cashu,
                        header_name: "x-cashu".to_string(),
                        value: Redacted::new(t.to_string()),
                    });
                }
            }
        }

        None
    }

    /// Mints a shared BOLT11 invoice if Lightning is configured and terms are Sat/Msat.
    async fn maybe_mint_shared_invoice(
        &self,
        request: &RequestSnapshot,
        terms: &PaymentTerms,
        now_secs: i64,
    ) -> Result<Option<SharedInvoice>, ServerError> {
        let Some(ln) = &self.lightning else {
            return Ok(None);
        };
        let amount_msat = match terms.unit {
            Unit::Sat => terms.amount.sats_to_msat().ok_or(crate::core::CoreError::AmountOverflow)?,
            Unit::Msat => terms.amount.value(),
            _ => return Ok(None),
        };
        let desc_hash = request.http1_description_hash();
        let bolt11 = ln.create_invoice(amount_msat, &desc_hash, terms.ttl_secs).await?;
        let details = parse_and_verify_bolt11(&bolt11, now_secs, DEFAULT_CLOCK_SKEW_SECS)?;
        Ok(Some(SharedInvoice {
            bolt11,
            payment_hash: details.payment_hash,
            payee_pubkey: details.payee_pubkey,
            network: details.network,
            expires_at: details.expires_at,
        }))
    }

    /// Issues a simultaneous multi-protocol HTTP `402` challenge advertising all enabled protocols.
    pub async fn issue_challenge(
        &self,
        request: &RequestSnapshot,
        terms: &PaymentTerms,
    ) -> Result<ChallengeResponse, ServerError> {
        self.issue_challenge_with_caller(request, terms, None).await
    }

    /// Same as [`Self::issue_challenge`], with an optional caller key for [`ChallengeRateLimiter`].
    pub async fn issue_challenge_with_caller(
        &self,
        request: &RequestSnapshot,
        terms: &PaymentTerms,
        caller_key: Option<&str>,
    ) -> Result<ChallengeResponse, ServerError> {
        if let (Some(limiter), Some(key)) = (&self.rate_limiter, caller_key) {
            if !limiter.check_and_record(key).await? {
                return Err(ServerError::RateLimited(format!("challenge rate limit exceeded for {key}")));
            }
        }

        let now_secs = crate::now();
        // Share a single BOLT11 invoice across Lightning protocols only for one-shot terms.
        // If terms are reusable (entitlements differ from one-shot x402/MPP), mint per-protocol
        // or disable sharing for one-shot-only rails when reusable is requested.
        let shared_invoice = self.maybe_mint_shared_invoice(request, terms, now_secs).await?;

        let mut merged_headers = HeaderMap::new();
        merged_headers.insert("cache-control", "no-store");
        let mut summaries = Vec::new();

        for issuer in &self.issuers {
            let pid = issuer.protocol();
            if !self.is_protocol_enabled(&pid) {
                continue;
            }
            // When terms.reusable is true, L402 is reusable while x402/MPP are one-shot charges;
            // disable invoice sharing across differing entitlements by minting a separate invoice
            // for non-reusable protocols if needed.
            let per_proto_inv = if terms.reusable && pid != ProtocolId::L402 {
                self.maybe_mint_shared_invoice(request, terms, now_secs).await?
            } else {
                None
            };
            let inv_ref = per_proto_inv.as_ref().or(shared_invoice.as_ref());
            let ctx = ServerContext {
                request,
                terms,
                shared_invoice: inv_ref,
                replay_store: Some(self.replay_store.as_ref()),
                now_secs,
            };
            if let Ok(out) = issuer.issue_challenge(&ctx).await {
                for (k, v) in out.headers.iter() {
                    if k == "www-authenticate" {
                        merged_headers.append(k, v);
                    } else {
                        merged_headers.insert(k, v);
                    }
                }
                summaries.push(out.summary);
            }
        }

        if summaries.is_empty() {
            return Err(ServerError::NoProtocolsAvailable);
        }

        let body = serde_json::to_vec(&json!({
            "error": "payment_required",
            "status": 402,
            "protocols": summaries,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());

        Ok(ChallengeResponse {
            status: 402,
            headers: merged_headers,
            body,
            content_type: "application/json".to_string(),
        })
    }

    /// Deterministically dispatches and verifies a payment credential, claiming it in [`ReplayStore`].
    pub async fn verify_and_settle(
        &self,
        request: &RequestSnapshot,
        headers: &HeaderMap,
        terms: &PaymentTerms,
    ) -> Result<VerificationOutcome, ServerError> {
        let now_secs = crate::now();

        // Check Idempotency-Key first for safe idempotent retries.
        if let Some(idem_key) = headers.get("idempotency-key") {
            let key = format!("idem:{idem_key}");
            if let Some(receipt) = self.replay_store.get_receipt(&key).await? {
                return Ok(VerificationOutcome::Accepted {
                    receipt,
                    response_headers: HeaderMap::new(),
                });
            }
        }

        let Some(cred) = self.extract_credential(headers) else {
            let ch = self.issue_challenge(request, terms).await?;
            return Ok(VerificationOutcome::Rejected {
                status: ch.status,
                headers: ch.headers,
                body: ch.body,
                content_type: ch.content_type,
                reason: "no payment credential provided".to_string(),
            });
        };

        let ctx = ServerContext {
            request,
            terms,
            shared_invoice: None,
            replay_store: Some(self.replay_store.as_ref()),
            now_secs,
        };

        let Some(verifier) = self
            .verifiers
            .iter()
            .find(|v| v.protocol() == cred.protocol && v.can_handle(headers))
        else {
            return Ok(VerificationOutcome::Rejected {
                status: 402,
                headers: HeaderMap::new(),
                body: serde_json::to_vec(&json!({
                    "error": "unsupported_protocol",
                    "protocol": cred.protocol.to_string(),
                }))
                .unwrap_or_else(|_| b"{}".to_vec()),
                content_type: "application/json".to_string(),
                reason: format!("no verifier registered for {}", cred.protocol),
            });
        };

        let outcome = verifier.verify_and_settle(&ctx, headers).await?;
        match outcome {
            VerifyOutcome::Accepted {
                receipt,
                response_headers,
            } => {
                if let Some(idem_key) = headers.get("idempotency-key") {
                    let key = format!("idem:{idem_key}");
                    let _ = self
                        .replay_store
                        .claim_once(&key, terms.ttl_secs.max(3600), &receipt)
                        .await;
                }
                Ok(VerificationOutcome::Accepted {
                    receipt,
                    response_headers,
                })
            }
            VerifyOutcome::Rejected {
                status,
                headers,
                body,
                content_type,
                reason,
            } => Ok(VerificationOutcome::Rejected {
                status,
                headers,
                body,
                content_type,
                reason,
            }),
        }
    }
}
