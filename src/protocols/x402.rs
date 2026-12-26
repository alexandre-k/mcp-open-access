//! x402 protocol (v2 primary, optional v1 read compatibility) for HTTP 402.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::BoxFuture;
use crate::core::{
    Amount, DEFAULT_CLOCK_SKEW_SECS, HeaderMap, Network, ParsedChallenge, PaymentReceipt, ProtocolId,
    Unit, ct_eq, parse_and_verify_bolt11,
};
use crate::protocols::{
    ChallengeIssuer, ChallengeOutput, ChallengeParser, CredentialVerifier, ProtocolError, ServerContext,
    VerifyOutcome,
};

pub const HEADER_PAYMENT_REQUIRED: &str = "payment-required";
pub const HEADER_PAYMENT_SIGNATURE: &str = "payment-signature";
pub const HEADER_X_PAYMENT: &str = "x-payment";
pub const HEADER_PAYMENT_RESPONSE: &str = "payment-response";

/// Resource metadata in an x402 v2 `PaymentRequired` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402Resource {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// One accepted payment option in `PaymentRequired.accepts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402Accept {
    pub scheme: String,
    pub network: String,
    pub amount: String,
    pub asset: String,
    pub pay_to: String,
    pub max_timeout_seconds: i64,
    #[serde(default)]
    pub extra: Value,
}

/// x402 v2 `PaymentRequired` challenge object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402PaymentRequired {
    pub x402_version: u8,
    pub resource: X402Resource,
    pub accepts: Vec<X402Accept>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// x402 v2 `PAYMENT-SIGNATURE` payload sent by the client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402PaymentPayload {
    pub x402_version: u8,
    #[serde(default)]
    pub accepted: Value,
    pub payload: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// x402 `PAYMENT-RESPONSE` settlement receipt (always emitted on success and failure).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X402SettlementResponse {
    pub success: bool,
    pub transaction: String,
    pub network: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
}

impl X402SettlementResponse {
    /// Encodes this settlement response as Base64 JSON for `PAYMENT-RESPONSE`.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_else(|_| b"{}".to_vec());
        B64_STD.encode(bytes)
    }
}

/// Facilitator verification result for EVM/Solana x402 rails.
#[derive(Debug, Clone)]
pub struct FacilitatorVerifyResult {
    pub valid: bool,
    pub payer: Option<String>,
    pub invalid_reason: Option<String>,
}

/// Facilitator settlement result for EVM/Solana x402 rails.
#[derive(Debug, Clone)]
pub struct FacilitatorSettleResult {
    pub success: bool,
    pub transaction: String,
    pub network: String,
    pub payer: Option<String>,
    pub error_reason: Option<String>,
}

/// Pluggable facilitator client for EVM/Solana x402 rails (`/verify`, `/settle`).
pub trait FacilitatorClient: Send + Sync {
    fn verify<'a>(
        &'a self,
        payment_payload: &'a X402PaymentPayload,
        requirements: &'a X402Accept,
    ) -> BoxFuture<'a, Result<FacilitatorVerifyResult, ProtocolError>>;

    fn settle<'a>(
        &'a self,
        payment_payload: &'a X402PaymentPayload,
        requirements: &'a X402Accept,
    ) -> BoxFuture<'a, Result<FacilitatorSettleResult, ProtocolError>>;
}

/// Encodes a `PAYMENT-SIGNATURE` header value for x402 v2.
#[must_use]
pub fn encode_payment_signature(accepted: &Value, payload: &Value) -> String {
    let obj = json!({
        "x402Version": 2,
        "accepted": accepted,
        "payload": payload,
    });
    let bytes = serde_json::to_vec(&obj).unwrap_or_else(|_| b"{}".to_vec());
    B64_STD.encode(bytes)
}

/// Decodes a `PAYMENT-REQUIRED` Base64 JSON header.
pub fn decode_payment_required(header_val: &str) -> Result<X402PaymentRequired, ProtocolError> {
    let bytes = B64_STD
        .decode(header_val.trim())
        .map_err(|e| ProtocolError::Malformed(format!("x402 PAYMENT-REQUIRED base64: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| ProtocolError::Malformed(format!("x402 PAYMENT-REQUIRED json: {e}")))
}

/// Decodes a `PAYMENT-SIGNATURE` (or v1 `X-PAYMENT`) Base64 JSON header.
pub fn decode_payment_payload(header_val: &str, allow_v1_compat: bool) -> Result<X402PaymentPayload, ProtocolError> {
    let bytes = B64_STD
        .decode(header_val.trim())
        .map_err(|e| ProtocolError::Malformed(format!("x402 payment header base64: {e}")))?;
    let parsed: X402PaymentPayload = serde_json::from_slice(&bytes)
        .map_err(|e| ProtocolError::Malformed(format!("x402 payment header json: {e}")))?;
    if parsed.x402_version == 2 {
        Ok(parsed)
    } else if parsed.x402_version == 1 && allow_v1_compat {
        Ok(parsed)
    } else {
        Err(ProtocolError::Unsupported(format!(
            "unsupported x402Version {}",
            parsed.x402_version
        )))
    }
}

/// Client-side parser for x402 `PAYMENT-REQUIRED` headers.
#[derive(Debug, Default, Clone)]
pub struct X402ChallengeParser;

impl ChallengeParser for X402ChallengeParser {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::X402
    }

    fn parse_challenges(&self, status: u16, headers: &HeaderMap, _body: &[u8]) -> Vec<ParsedChallenge> {
        if status != 402 {
            return Vec::new();
        }
        let Some(raw_hdr) = headers.get(HEADER_PAYMENT_REQUIRED) else {
            return Vec::new();
        };
        let Ok(req) = decode_payment_required(raw_hdr) else {
            return Vec::new();
        };
        let now = crate::now();
        req.accepts
            .into_iter()
            .filter_map(|accept| {
                let amount_val: u64 = accept.amount.parse().ok()?;
                let net = Network::from_caip2(&accept.network);
                let is_ln = accept.network.starts_with("lnbtc:");
                let rail = if is_ln {
                    "lnbtc".to_string()
                } else {
                    accept.network.clone()
                };
                let unit = if is_ln {
                    Unit::Sat
                } else if accept.asset.eq_ignore_ascii_case("usdc") || accept.asset.starts_with("0x") {
                    Unit::UsdMicros
                } else {
                    Unit::Custom(accept.asset.clone())
                };
                let raw = serde_json::to_value(&accept).ok()?;
                Some(ParsedChallenge {
                    protocol: ProtocolId::X402,
                    rail,
                    amount: Amount::new(amount_val),
                    unit,
                    network: Some(net),
                    expires_at: Some(now.saturating_add(accept.max_timeout_seconds)),
                    raw,
                })
            })
            .collect()
    }
}

/// Configuration for the x402 server handler.
#[derive(Clone)]
pub struct X402ServerConfig {
    /// Whether to accept legacy v1 `X-PAYMENT` headers.
    pub allow_v1_compat: bool,
    /// Optional facilitator-backed `accepts[]` templates (e.g. Base USDC).
    pub facilitator_accepts: Vec<X402Accept>,
}

impl Default for X402ServerConfig {
    fn default() -> Self {
        Self {
            allow_v1_compat: false,
            facilitator_accepts: Vec::new(),
        }
    }
}

/// Server-side x402 issuer & verifier supporting `lnbtc` and optional facilitator rails.
pub struct X402ServerHandler {
    config: X402ServerConfig,
    facilitator: Option<Box<dyn FacilitatorClient>>,
}

impl X402ServerHandler {
    #[must_use]
    pub fn new(config: X402ServerConfig, facilitator: Option<Box<dyn FacilitatorClient>>) -> Self {
        Self { config, facilitator }
    }

    fn build_payment_required(&self, ctx: &ServerContext<'_>) -> Result<X402PaymentRequired, ProtocolError> {
        let mut accepts = Vec::new();
        if let Some(inv) = ctx.shared_invoice {
            let sats = match ctx.terms.unit {
                Unit::Sat => ctx.terms.amount.value(),
                Unit::Msat => Amount::msat_to_sats_ceil(ctx.terms.amount.value()),
                _ => ctx.terms.amount.value(),
            };
            accepts.push(X402Accept {
                scheme: "exact".to_string(),
                network: inv.network.to_caip2(),
                amount: sats.to_string(),
                asset: "btc".to_string(),
                pay_to: inv.payee_pubkey.clone(),
                max_timeout_seconds: ctx.terms.ttl_secs,
                extra: json!({
                    "invoice": inv.bolt11,
                    "binding": "http:1",
                }),
            });
        }
        accepts.extend(self.config.facilitator_accepts.iter().cloned());
        if accepts.is_empty() {
            return Err(ProtocolError::Unsupported(
                "no x402 payment rails configured for this request".into(),
            ));
        }
        Ok(X402PaymentRequired {
            x402_version: 2,
            resource: X402Resource {
                url: ctx.request.url.clone(),
                description: ctx.terms.resource.clone(),
                mime_type: ctx.request.content_type.clone(),
            },
            accepts,
            error: None,
        })
    }

    fn rejected(network: &str, reason_code: &str, detail: impl Into<String>) -> VerifyOutcome {
        #[cfg(feature = "metrics")]
        {
            let m = crate::observability::global_metrics();
            m.record_payment_rejection("x402", reason_code);
            if reason_code == "malformed" {
                m.record_protocol_error("decode_failed");
            }
        }
        let _ = reason_code;
        Self::failed_outcome(network, detail)
    }

    fn failed_outcome(network: &str, reason: impl Into<String>) -> VerifyOutcome {
        let reason = reason.into();
        let resp = X402SettlementResponse {
            success: false,
            transaction: String::new(),
            network: network.to_string(),
            payer: None,
            error_reason: Some(reason.clone()),
        };
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_PAYMENT_RESPONSE, resp.to_header_value());
        let body = serde_json::to_vec(&json!({
            "error": "payment_failed",
            "reason": reason,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        VerifyOutcome::Rejected {
            status: 402,
            headers,
            body,
            content_type: "application/json".to_string(),
            reason,
        }
    }
}

impl ChallengeIssuer for X402ServerHandler {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::X402
    }

    fn issue_challenge<'a>(&'a self, ctx: &'a ServerContext<'a>) -> BoxFuture<'a, Result<ChallengeOutput, ProtocolError>> {
        Box::pin(async move {
            let pr = self.build_payment_required(ctx)?;
            let encoded = B64_STD.encode(
                serde_json::to_vec(&pr).map_err(|e| ProtocolError::Malformed(e.to_string()))?,
            );
            let mut headers = HeaderMap::new();
            headers.insert(HEADER_PAYMENT_REQUIRED, encoded);
            Ok(ChallengeOutput {
                headers,
                summary: serde_json::to_value(&pr).unwrap_or(Value::Null),
            })
        })
    }
}

impl CredentialVerifier for X402ServerHandler {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::X402
    }

    fn can_handle(&self, headers: &HeaderMap) -> bool {
        headers.contains(HEADER_PAYMENT_SIGNATURE)
            || (self.config.allow_v1_compat && headers.contains(HEADER_X_PAYMENT))
    }

    fn verify_and_settle<'a>(
        &'a self,
        ctx: &'a ServerContext<'a>,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<VerifyOutcome, ProtocolError>> {
        Box::pin(async move {
            let (raw_hdr, used_v1) = if let Some(v) = headers.get(HEADER_PAYMENT_SIGNATURE) {
                (v, false)
            } else if self.config.allow_v1_compat {
                match headers.get(HEADER_X_PAYMENT) {
                    Some(v) => (v, true),
                    None => return Ok(Self::failed_outcome("unknown", "missing x402 payment header")),
                }
            } else {
                return Ok(Self::failed_outcome("unknown", "missing PAYMENT-SIGNATURE header"));
            };

            let payload = match decode_payment_payload(raw_hdr, self.config.allow_v1_compat && used_v1) {
                Ok(p) => p,
                Err(ProtocolError::Unsupported(msg)) => {
                    #[cfg(feature = "metrics")]
                    crate::observability::global_metrics().record_protocol_error("unsupported_version");
                    return Ok(Self::rejected("unknown", "malformed", msg));
                }
                Err(e) => return Ok(Self::rejected("unknown", "malformed", e.to_string())),
            };

            let network_str = payload
                .accepted
                .get("network")
                .and_then(Value::as_str)
                .or(payload.network.as_deref())
                .unwrap_or("unknown")
                .to_string();

            // Dispatch between lnbtc (local verification) and facilitator-backed rails.
            if network_str.starts_with("lnbtc:") {
                let Some(preimage_hex) = payload.payload.get("preimage").and_then(Value::as_str) else {
                    return Ok(Self::failed_outcome(&network_str, "missing preimage in x402 lnbtc payload"));
                };
                if preimage_hex.len() != 64 || !preimage_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Ok(Self::failed_outcome(&network_str, "invalid preimage hex format"));
                }
                let Ok(preimage_bytes) = hex::decode(preimage_hex) else {
                    return Ok(Self::failed_outcome(&network_str, "invalid preimage hex"));
                };
                let computed_hash: [u8; 32] = Sha256::digest(&preimage_bytes).into();
                let hash_hex = hex::encode(computed_hash);

                // Extract and verify the invoice from `accepted.extra.invoice`.
                let Some(bolt11_str) = payload
                    .accepted
                    .get("extra")
                    .and_then(|e| e.get("invoice"))
                    .and_then(Value::as_str)
                else {
                    return Ok(Self::failed_outcome(&network_str, "missing accepted.extra.invoice"));
                };

                let details = match parse_and_verify_bolt11(bolt11_str, ctx.now_secs, DEFAULT_CLOCK_SKEW_SECS) {
                    Ok(d) => d,
                    Err(e) => return Ok(Self::failed_outcome(&network_str, e.to_string())),
                };

                if details.network.to_caip2() != network_str {
                    return Ok(Self::failed_outcome(&network_str, "invoice network mismatch"));
                }

                // Verify request http:1 binding against description_hash.
                let expected_req_hash = ctx.request.http1_description_hash();
                match details.description_hash {
                    Some(dh) if ct_eq(&dh, &expected_req_hash) => {}
                    _ => return Ok(Self::failed_outcome(&network_str, "invoice description_hash mismatch")),
                }

                // Verify preimage matches invoice payment_hash in constant time.
                if !ct_eq(&computed_hash, &details.payment_hash) {
                    return Ok(Self::failed_outcome(&network_str, "preimage does not match payment_hash"));
                }

                // Verify amount >= required.
                let required_msat = match ctx.terms.unit {
                    Unit::Sat => ctx.terms.amount.sats_to_msat().ok_or(ProtocolError::VerificationFailed("amount overflow".into()))?,
                    Unit::Msat => ctx.terms.amount.value(),
                    _ => return Ok(Self::failed_outcome(&network_str, "unsupported unit for lnbtc")),
                };
                if details.amount_msat.is_none_or(|m| m < required_msat) {
                    return Ok(Self::failed_outcome(&network_str, "insufficient invoice amount"));
                }

                let receipt = PaymentReceipt {
                    protocol: ProtocolId::X402,
                    network: Some(details.network.clone()),
                    reference: hash_hex.clone(),
                    amount: Some(ctx.terms.amount),
                    unit: Some(ctx.terms.unit.clone()),
                    settled_at: ctx.now_secs,
                    details: json!({ "scheme": "exact", "rail": "lnbtc" }),
                };

                // Claim once in shared ReplayStore (cross-protocol key: `lnbtc:<payment_hash>`).
                if let Some(store) = ctx.replay_store {
                    let proof_key = format!("lnbtc:{hash_hex}");
                    let ttl = (details.expires_at - ctx.now_secs).max(3600);
                    match store.claim_once(&proof_key, ttl, &receipt).await {
                        Ok(true) => {}
                        Ok(false) => return Ok(Self::failed_outcome(&network_str, "payment_hash already spent")),
                        Err(e) => return Ok(Self::failed_outcome(&network_str, format!("replay store error: {e}"))),
                    }
                }

                let resp = X402SettlementResponse {
                    success: true,
                    transaction: hash_hex,
                    network: network_str,
                    payer: Some(details.payee_pubkey),
                    error_reason: None,
                };
                let mut response_headers = HeaderMap::new();
                response_headers.insert(HEADER_PAYMENT_RESPONSE, resp.to_header_value());

                return Ok(VerifyOutcome::Accepted {
                    receipt,
                    response_headers,
                });
            }

            // Facilitator-backed rail.
            let Some(facilitator) = &self.facilitator else {
                return Ok(Self::failed_outcome(&network_str, "no facilitator configured for non-lnbtc rail"));
            };
            let accepted_req: X402Accept = match serde_json::from_value(payload.accepted.clone()) {
                Ok(a) => a,
                Err(e) => return Ok(Self::failed_outcome(&network_str, format!("invalid accepted entry: {e}"))),
            };
            // Ensure accepted matches one of our configured facilitator_accepts.
            if !self
                .config
                .facilitator_accepts
                .iter()
                .any(|a| a.network == accepted_req.network && a.pay_to == accepted_req.pay_to && a.asset == accepted_req.asset)
            {
                return Ok(Self::failed_outcome(&network_str, "accepted entry does not match server terms"));
            }

            let verify_start = std::time::Instant::now();
            let vres = match facilitator.verify(&payload, &accepted_req).await {
                Ok(r) => {
                    #[cfg(feature = "metrics")]
                    crate::observability::global_metrics().record_upstream_request(
                        "x402_facilitator",
                        "verify",
                        if r.valid { "ok" } else { "error" },
                        verify_start.elapsed().as_secs_f64(),
                    );
                    r
                }
                Err(e) => {
                    let msg = e.to_string();
                    let failure_class = if msg.to_ascii_lowercase().contains("timeout") {
                        "timeout"
                    } else {
                        "transport"
                    };
                    #[cfg(feature = "metrics")]
                    {
                        let m = crate::observability::global_metrics();
                        m.record_upstream_request(
                            "x402_facilitator",
                            "verify",
                            "error",
                            verify_start.elapsed().as_secs_f64(),
                        );
                        m.record_upstream_error("x402_facilitator", "verify", failure_class);
                    }
                    let _ = failure_class;
                    return Ok(Self::rejected(&network_str, "upstream_error", format!("facilitator verify error: {e}")));
                }
            };
            if !vres.valid {
                #[cfg(feature = "metrics")]
                crate::observability::global_metrics().record_upstream_error("x402_facilitator", "verify", "rejected");
                return Ok(Self::rejected(
                    &network_str,
                    "malformed",
                    vres.invalid_reason.unwrap_or_else(|| "verification rejected".into()),
                ));
            }

            let settle_start = std::time::Instant::now();
            let sres = match facilitator.settle(&payload, &accepted_req).await {
                Ok(r) => {
                    #[cfg(feature = "metrics")]
                    crate::observability::global_metrics().record_upstream_request(
                        "x402_facilitator",
                        "settle",
                        if r.success { "ok" } else { "error" },
                        settle_start.elapsed().as_secs_f64(),
                    );
                    r
                }
                Err(e) => {
                    let msg = e.to_string();
                    let failure_class = if msg.to_ascii_lowercase().contains("timeout") {
                        "timeout"
                    } else {
                        "transport"
                    };
                    #[cfg(feature = "metrics")]
                    {
                        let m = crate::observability::global_metrics();
                        m.record_upstream_request(
                            "x402_facilitator",
                            "settle",
                            "error",
                            settle_start.elapsed().as_secs_f64(),
                        );
                        m.record_upstream_error("x402_facilitator", "settle", failure_class);
                    }
                    let _ = failure_class;
                    return Ok(Self::rejected(&network_str, "upstream_error", format!("facilitator settle error: {e}")));
                }
            };
            if !sres.success {
                #[cfg(feature = "metrics")]
                crate::observability::global_metrics().record_upstream_error("x402_facilitator", "settle", "rejected");
                return Ok(Self::rejected(
                    &sres.network,
                    "upstream_error",
                    sres.error_reason.unwrap_or_else(|| "settlement failed".into()),
                ));
            }

            let receipt = PaymentReceipt {
                protocol: ProtocolId::X402,
                network: Some(Network::from_caip2(&sres.network)),
                reference: sres.transaction.clone(),
                amount: Some(ctx.terms.amount),
                unit: Some(ctx.terms.unit.clone()),
                settled_at: ctx.now_secs,
                details: json!({ "payer": sres.payer }),
            };

            if let Some(store) = ctx.replay_store {
                let proof_key = format!("x402:{}:{}", sres.network, sres.transaction);
                match store.claim_once(&proof_key, ctx.terms.ttl_secs.max(3600), &receipt).await {
                    Ok(true) => {}
                    Ok(false) => return Ok(Self::failed_outcome(&sres.network, "transaction already spent")),
                    Err(e) => return Ok(Self::failed_outcome(&sres.network, format!("replay store error: {e}"))),
                }
            }

            let resp = X402SettlementResponse {
                success: true,
                transaction: sres.transaction,
                network: sres.network,
                payer: sres.payer,
                error_reason: None,
            };
            let mut response_headers = HeaderMap::new();
            response_headers.insert(HEADER_PAYMENT_RESPONSE, resp.to_header_value());

            Ok(VerifyOutcome::Accepted {
                receipt,
                response_headers,
            })
        })
    }
}
