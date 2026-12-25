//! Pluggable HTTP 402 protocol abstractions and built-in protocol implementations.

#[cfg(feature = "cashu")]
pub mod cashu;
#[cfg(feature = "l402")]
pub mod l402;
#[cfg(feature = "mpp")]
pub mod mpp;
#[cfg(feature = "x402")]
pub mod x402;

use serde_json::Value;
use thiserror::Error;

use crate::BoxFuture;
use crate::core::{HeaderMap, Network, ParsedChallenge, PaymentReceipt, PaymentTerms, ProtocolId, RequestSnapshot};

/// Errors produced by protocol challenge/verification/execution handlers.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("malformed challenge or credential: {0}")]
    Malformed(String),
    #[error("unsupported protocol or rail: {0}")]
    Unsupported(String),
    #[error("verification failed: {0}")]
    VerificationFailed(String),
    #[error("replay detected for proof {0}")]
    ReplayDetected(String),
    #[error("backend error: {0}")]
    Backend(String),
    #[error("core error: {0}")]
    Core(#[from] crate::core::CoreError),
}

/// Shared BOLT11 invoice minted once for one-shot Lightning protocols.
#[derive(Debug, Clone)]
pub struct SharedInvoice {
    pub bolt11: String,
    pub payment_hash: [u8; 32],
    pub payee_pubkey: String,
    pub network: Network,
    pub expires_at: i64,
}

/// Cross-protocol replay protection store, shared across all verifiers.
///
/// Keys are domain-prefixed proof identifiers (e.g. `lnbtc:<payment_hash>` or
/// `cashu:<secret_hash>`). Implementations for production must be durable across
/// restarts and shared across replicas.
pub trait ReplayStore: Send + Sync {
    /// Atomically claims `proof_key` for `ttl_secs`. Returns `Ok(true)` if newly
    /// claimed, `Ok(false)` if already spent/claimed.
    fn claim_once<'a>(
        &'a self,
        proof_key: &'a str,
        ttl_secs: i64,
        receipt: &'a PaymentReceipt,
    ) -> BoxFuture<'a, Result<bool, ProtocolError>>;

    /// Retrieves a previously stored receipt for `proof_key` (for idempotent retries).
    fn get_receipt<'a>(&'a self, proof_key: &'a str) -> BoxFuture<'a, Result<Option<PaymentReceipt>, ProtocolError>>;
}

/// Context passed to server-side protocol issuers and verifiers.
pub struct ServerContext<'a> {
    pub request: &'a RequestSnapshot,
    pub terms: &'a PaymentTerms,
    pub shared_invoice: Option<&'a SharedInvoice>,
    pub replay_store: Option<&'a dyn ReplayStore>,
    pub now_secs: i64,
}

/// Headers and JSON summary emitted by a single protocol for a `402` challenge.
#[derive(Debug, Clone)]
pub struct ChallengeOutput {
    pub headers: HeaderMap,
    pub summary: Value,
}

/// Outcome of verifying a client payment credential.
#[derive(Debug, Clone)]
pub enum VerifyOutcome {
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

/// Server-side trait for issuing HTTP 402 challenges for a specific protocol.
pub trait ChallengeIssuer: Send + Sync {
    fn protocol(&self) -> ProtocolId;
    fn issue_challenge<'a>(&'a self, ctx: &'a ServerContext<'a>) -> BoxFuture<'a, Result<ChallengeOutput, ProtocolError>>;
}

/// Server-side trait for verifying and settling credentials for a specific protocol.
pub trait CredentialVerifier: Send + Sync {
    fn protocol(&self) -> ProtocolId;
    fn can_handle(&self, headers: &HeaderMap) -> bool;
    fn verify_and_settle<'a>(
        &'a self,
        ctx: &'a ServerContext<'a>,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<VerifyOutcome, ProtocolError>>;
}

/// Client-side trait for parsing HTTP 402 challenges from response headers/body.
pub trait ChallengeParser: Send + Sync {
    fn protocol(&self) -> ProtocolId;
    fn parse_challenges(&self, status: u16, headers: &HeaderMap, body: &[u8]) -> Vec<ParsedChallenge>;
}

/// Client-side trait for executing payment for a parsed challenge and producing request headers.
pub trait PaymentExecutor: Send + Sync {
    fn protocol(&self) -> ProtocolId;
    /// Optional `Accept-Payment` tokens advertised for this executor (e.g. `"lightning/charge"`).
    fn accept_payment_tokens(&self) -> Vec<String> {
        Vec::new()
    }
    /// Returns `true` if this executor can handle `challenge`.
    fn supports(&self, challenge: &ParsedChallenge) -> bool;
    /// Pays for `challenge` and returns the HTTP headers to attach to the retried request.
    fn execute<'a>(
        &'a self,
        challenge: &'a ParsedChallenge,
        request: &'a RequestSnapshot,
    ) -> BoxFuture<'a, Result<HeaderMap, ProtocolError>>;
}
