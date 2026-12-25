//! Machine Payments Protocol (MPP, IETF `draft-httpauth-payment-01`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::BoxFuture;
use crate::core::{
    Amount, DEFAULT_CLOCK_SKEW_SECS, HeaderMap, ParsedChallenge, PaymentReceipt, ProblemDetails,
    ProtocolId, Redacted, Unit, content_digest_sha256, ct_eq, hmac_sha256,
    parse_and_verify_bolt11, verify_content_digest, verify_hmac_sha256,
};
use crate::protocols::{
    ChallengeIssuer, ChallengeOutput, ChallengeParser, CredentialVerifier, ProtocolError, ServerContext,
    VerifyOutcome,
};

pub const HEADER_WWW_AUTHENTICATE: &str = "www-authenticate";
pub const HEADER_PAYMENT_AUTHORIZATION: &str = "payment-authorization";
pub const HEADER_AUTHORIZATION: &str = "authorization";
pub const HEADER_PAYMENT_RECEIPT: &str = "payment-receipt";
pub const HEADER_ACCEPT_PAYMENT: &str = "accept-payment";
pub const HEADER_CACHE_CONTROL: &str = "cache-control";

/// Supported MPP payment intents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MppIntent {
    Charge,
    Session,
    Subscription,
}

impl MppIntent {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Charge => "charge",
            Self::Session => "session",
            Self::Subscription => "subscription",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "charge" => Some(Self::Charge),
            "session" => Some(Self::Session),
            "subscription" => Some(Self::Subscription),
            _ => None,
        }
    }
}

/// Parses `Accept-Payment` weighted preferences (e.g. `lightning/charge;q=0.9, tempo/charge;q=0.5`).
#[must_use]
pub fn parse_accept_payment(headers: &HeaderMap) -> Vec<(String, f32)> {
    let mut prefs = Vec::new();
    for val in headers.get_all(HEADER_ACCEPT_PAYMENT) {
        for item in val.split(',') {
            let mut parts = item.split(';').map(str::trim);
            let Some(name) = parts.next().filter(|s| !s.is_empty()) else {
                continue;
            };
            let q = parts
                .find_map(|p| p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")))
                .and_then(|q| q.parse::<f32>().ok())
                .unwrap_or(1.0);
            if q > 0.0 {
                prefs.push((name.to_ascii_lowercase(), q));
            }
        }
    }
    prefs.sort_by(|a, b| b.1.total_cmp(&a.1));
    prefs
}

/// Formats an `Accept-Payment` header value from `(method/intent, weight)` or token list.
#[must_use]
pub fn format_accept_payment(tokens: &[String]) -> String {
    tokens.join(", ")
}

/// Computes the cryptographic HMAC-SHA256 `id` binding all MPP challenge parameters.
#[must_use]
pub fn compute_challenge_id(
    hmac_key: &[u8],
    realm: &str,
    method: &str,
    intent: &str,
    request_b64: &str,
    expires: i64,
    digest: &str,
    header: &str,
) -> String {
    let canonical = format!("{realm}\0{method}\0{intent}\0{request_b64}\0{expires}\0{digest}\0{header}");
    hex::encode(hmac_sha256(hmac_key, canonical.as_bytes()))
}

/// Verifies the MPP challenge `id` in constant time.
#[must_use]
pub fn verify_challenge_id(
    hmac_key: &[u8],
    id_hex: &str,
    realm: &str,
    method: &str,
    intent: &str,
    request_b64: &str,
    expires: i64,
    digest: &str,
    header: &str,
) -> bool {
    let Ok(tag) = hex::decode(id_hex.trim()) else {
        return false;
    };
    let canonical = format!("{realm}\0{method}\0{intent}\0{request_b64}\0{expires}\0{digest}\0{header}");
    verify_hmac_sha256(hmac_key, canonical.as_bytes(), &tag)
}

/// Pluggable handler for non-Lightning MPP payment methods (e.g. `tempo`, `usdc`, `card`).
pub trait MppMethodHandler: Send + Sync {
    fn method(&self) -> &str;
    fn intent(&self) -> MppIntent;
    fn build_request_object<'a>(&'a self, ctx: &'a ServerContext<'a>) -> BoxFuture<'a, Result<Value, ProtocolError>>;
    fn verify_credential<'a>(
        &'a self,
        ctx: &'a ServerContext<'a>,
        credential: &'a Value,
        challenge_id: &'a str,
    ) -> BoxFuture<'a, Result<PaymentReceipt, ProtocolError>>;
}

/// MPP client credential payload carried in `Payment-Authorization: Payment <base64url>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MppCredentialPayload {
    pub id: String,
    pub method: String,
    pub intent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    pub credential: Value,
}

/// Encodes an `MppCredentialPayload` as `Payment <base64url-json>`.
#[must_use]
pub fn encode_payment_authorization(payload: &MppCredentialPayload) -> String {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    format!("Payment {}", B64_URL.encode(bytes))
}

fn parse_kv_params(rest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        let Some((k, after_eq)) = s.split_once('=') else {
            break;
        };
        let key = k.trim().trim_start_matches(',').trim().to_ascii_lowercase();
        let after_eq = after_eq.trim_start();
        if let Some(quoted) = after_eq.strip_prefix('"') {
            if let Some((val, tail)) = quoted.split_once('"') {
                out.push((key, val.to_string()));
                s = tail.trim_start().trim_start_matches(',').trim_start();
            } else {
                break;
            }
        } else {
            let (val, tail) = after_eq.split_once(',').unwrap_or((after_eq, ""));
            out.push((key, val.trim().to_string()));
            s = tail.trim_start();
        }
    }
    out
}

/// Client-side parser for `WWW-Authenticate: Payment ...` challenges.
#[derive(Debug, Default, Clone)]
pub struct MppChallengeParser;

impl ChallengeParser for MppChallengeParser {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::Mpp
    }

    fn parse_challenges(&self, status: u16, headers: &HeaderMap, _body: &[u8]) -> Vec<ParsedChallenge> {
        if status != 402 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let now = crate::now();
        for val in headers.get_all(HEADER_WWW_AUTHENTICATE) {
            let trimmed = val.trim();
            let Some(rest) = trimmed.strip_prefix("Payment ").or_else(|| trimmed.strip_prefix("payment ")) else {
                continue;
            };
            let params = parse_kv_params(rest);
            let get = |k: &str| params.iter().find(|(pk, _)| pk == k).map(|(_, v)| v.clone());
            let (Some(id), Some(method), Some(intent), Some(req_b64)) =
                (get("id"), get("method"), get("intent"), get("request"))
            else {
                continue;
            };
            let Ok(req_bytes) = B64_URL.decode(req_b64.trim()) else {
                continue;
            };
            let Ok(req_json) = serde_json::from_slice::<Value>(&req_bytes) else {
                continue;
            };

            let expires_at = get("expires").and_then(|e| e.parse::<i64>().ok());
            if let Some(exp) = expires_at {
                if exp <= now {
                    continue;
                }
            }

            let (amount, unit, network) = if method == "lightning" {
                let Some(invoice) = req_json.get("invoice").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(details) = parse_and_verify_bolt11(invoice, now, DEFAULT_CLOCK_SKEW_SECS) else {
                    continue;
                };
                let sats = details.amount_msat.map(Amount::msat_to_sats_ceil).unwrap_or(0);
                (Amount::new(sats), Unit::Sat, Some(details.network))
            } else {
                let amt = req_json
                    .get("amount")
                    .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                    .unwrap_or(0);
                let u = req_json
                    .get("unit")
                    .and_then(Value::as_str)
                    .map(Unit::parse)
                    .unwrap_or(Unit::Custom("unknown".into()));
                (Amount::new(amt), u, None)
            };

            out.push(ParsedChallenge {
                protocol: ProtocolId::Mpp,
                rail: method.clone(),
                amount,
                unit,
                network,
                expires_at,
                raw: json!({
                    "id": id,
                    "realm": get("realm"),
                    "method": method,
                    "intent": intent,
                    "request": req_b64,
                    "request_decoded": req_json,
                    "expires": get("expires"),
                    "digest": get("digest"),
                    "header": get("header").unwrap_or_else(|| "Authorization".to_string()),
                }),
            });
        }
        out
    }
}

/// Configuration for the MPP server handler.
#[derive(Clone)]
pub struct MppServerConfig {
    pub realm: String,
    /// When `true` (default), advertise `header="Payment-Authorization"` to avoid colliding
    /// with `Authorization: Bearer` or `Authorization: L402`.
    pub avoid_auth_collision: bool,
}

impl Default for MppServerConfig {
    fn default() -> Self {
        Self {
            realm: "mcp-open-access".to_string(),
            avoid_auth_collision: true,
        }
    }
}

/// Server-side MPP challenge issuer and credential verifier.
pub struct MppServerHandler {
    hmac_key: Redacted<Vec<u8>>,
    config: MppServerConfig,
    extra_methods: Vec<Box<dyn MppMethodHandler>>,
}

impl std::fmt::Debug for MppServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MppServerHandler")
            .field("hmac_key", &self.hmac_key)
            .field("realm", &self.config.realm)
            .field("avoid_auth_collision", &self.config.avoid_auth_collision)
            .finish()
    }
}

impl MppServerHandler {
    #[must_use]
    pub fn new(hmac_key: Vec<u8>, config: MppServerConfig, extra_methods: Vec<Box<dyn MppMethodHandler>>) -> Self {
        Self {
            hmac_key: Redacted::new(hmac_key),
            config,
            extra_methods,
        }
    }

    fn problem_rejected(title: &str, detail: impl Into<String>) -> VerifyOutcome {
        let problem = ProblemDetails::payment_required(title, detail);
        VerifyOutcome::Rejected {
            status: 402,
            headers: HeaderMap::new(),
            body: problem.to_json_bytes(),
            content_type: ProblemDetails::CONTENT_TYPE.to_string(),
            reason: problem.detail.unwrap_or_else(|| problem.title.clone()),
        }
    }
}

impl ChallengeIssuer for MppServerHandler {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::Mpp
    }

    fn issue_challenge<'a>(&'a self, ctx: &'a ServerContext<'a>) -> BoxFuture<'a, Result<ChallengeOutput, ProtocolError>> {
        Box::pin(async move {
            let mut headers = HeaderMap::new();
            headers.insert(HEADER_CACHE_CONTROL, "no-store");

            let auth_header_name = if self.config.avoid_auth_collision {
                "Payment-Authorization"
            } else {
                "Authorization"
            };
            let digest = content_digest_sha256(&ctx.request.body);
            let expires = ctx.now_secs.saturating_add(ctx.terms.ttl_secs);
            let mut summaries = Vec::new();

            if let Some(inv) = ctx.shared_invoice {
                let sats = match ctx.terms.unit {
                    Unit::Sat => ctx.terms.amount.value(),
                    Unit::Msat => Amount::msat_to_sats_ceil(ctx.terms.amount.value()),
                    _ => ctx.terms.amount.value(),
                };
                let req_obj = json!({
                    "amount": sats,
                    "unit": "sat",
                    "invoice": inv.bolt11,
                    "paymentHash": hex::encode(inv.payment_hash),
                });
                let jcs_bytes = serde_json_canonicalizer::to_vec(&req_obj)
                    .map_err(|e| ProtocolError::Malformed(format!("JCS canonicalization failed: {e}")))?;
                let req_b64 = B64_URL.encode(jcs_bytes);
                let id = compute_challenge_id(
                    self.hmac_key.expose(),
                    &self.config.realm,
                    "lightning",
                    MppIntent::Charge.as_str(),
                    &req_b64,
                    expires,
                    &digest,
                    auth_header_name,
                );
                let header_val = format!(
                    "Payment id=\"{id}\", realm=\"{}\", method=\"lightning\", intent=\"charge\", request=\"{req_b64}\", expires=\"{expires}\", digest=\"{digest}\", header=\"{auth_header_name}\"",
                    self.config.realm
                );
                headers.append(HEADER_WWW_AUTHENTICATE, header_val);
                summaries.push(json!({
                    "protocol": "mpp",
                    "id": id,
                    "method": "lightning",
                    "intent": "charge",
                    "expires": expires,
                }));
            }

            for handler in &self.extra_methods {
                let req_obj = handler.build_request_object(ctx).await?;
                let jcs_bytes = serde_json_canonicalizer::to_vec(&req_obj)
                    .map_err(|e| ProtocolError::Malformed(format!("JCS canonicalization failed: {e}")))?;
                let req_b64 = B64_URL.encode(jcs_bytes);
                let method = handler.method();
                let intent = handler.intent().as_str();
                let id = compute_challenge_id(
                    self.hmac_key.expose(),
                    &self.config.realm,
                    method,
                    intent,
                    &req_b64,
                    expires,
                    &digest,
                    auth_header_name,
                );
                let header_val = format!(
                    "Payment id=\"{id}\", realm=\"{}\", method=\"{method}\", intent=\"{intent}\", request=\"{req_b64}\", expires=\"{expires}\", digest=\"{digest}\", header=\"{auth_header_name}\"",
                    self.config.realm
                );
                headers.append(HEADER_WWW_AUTHENTICATE, header_val);
                summaries.push(json!({
                    "protocol": "mpp",
                    "id": id,
                    "method": method,
                    "intent": intent,
                    "expires": expires,
                }));
            }

            if summaries.is_empty() {
                return Err(ProtocolError::Unsupported("no MPP payment methods available".into()));
            }

            Ok(ChallengeOutput {
                headers,
                summary: Value::Array(summaries),
            })
        })
    }
}

impl CredentialVerifier for MppServerHandler {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::Mpp
    }

    fn can_handle(&self, headers: &HeaderMap) -> bool {
        let has_payment_auth = headers
            .get_all(HEADER_PAYMENT_AUTHORIZATION)
            .into_iter()
            .any(|v| v.trim().starts_with("Payment ") || v.trim().starts_with("payment "));
        let has_std_auth = headers
            .get_all(HEADER_AUTHORIZATION)
            .into_iter()
            .any(|v| v.trim().starts_with("Payment ") || v.trim().starts_with("payment "));
        has_payment_auth || has_std_auth
    }

    fn verify_and_settle<'a>(
        &'a self,
        ctx: &'a ServerContext<'a>,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<VerifyOutcome, ProtocolError>> {
        Box::pin(async move {
            let raw_token = headers
                .get_all(HEADER_PAYMENT_AUTHORIZATION)
                .into_iter()
                .chain(headers.get_all(HEADER_AUTHORIZATION))
                .find_map(|v| {
                    let t = v.trim();
                    t.strip_prefix("Payment ").or_else(|| t.strip_prefix("payment "))
                });

            let Some(b64_payload) = raw_token else {
                return Ok(Self::problem_rejected("Missing Payment Credential", "missing Payment-Authorization header"));
            };
            let Ok(payload_bytes) = B64_URL.decode(b64_payload.trim()) else {
                return Ok(Self::problem_rejected("Malformed Payment Credential", "invalid base64url encoding"));
            };
            let Ok(payload) = serde_json::from_slice::<MppCredentialPayload>(&payload_bytes) else {
                return Ok(Self::problem_rejected("Malformed Payment Credential", "invalid JSON payload"));
            };

            // Verify bound challenge fields if echoed, including expiry, digest, and HMAC id.
            let expires = payload
                .expires
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            if expires <= ctx.now_secs {
                return Ok(Self::problem_rejected("Challenge Expired", "MPP challenge has expired"));
            }

            let digest = payload.digest.as_deref().unwrap_or("");
            if !verify_content_digest(&ctx.request.body, digest) {
                return Ok(Self::problem_rejected("Digest Mismatch", "RFC 9530 Content-Digest mismatch"));
            }

            let realm = payload.realm.as_deref().unwrap_or(&self.config.realm);
            let req_b64 = payload.request.as_deref().unwrap_or("");
            let header_name = payload.header.as_deref().unwrap_or("Payment-Authorization");

            if !verify_challenge_id(
                self.hmac_key.expose(),
                &payload.id,
                realm,
                &payload.method,
                &payload.intent,
                req_b64,
                expires,
                digest,
                header_name,
            ) {
                return Ok(Self::problem_rejected("Invalid Challenge ID", "MPP challenge HMAC verification failed"));
            }

            // Decode request JSON to check terms & payment_hash.
            let Ok(req_bytes) = B64_URL.decode(req_b64) else {
                return Ok(Self::problem_rejected("Malformed Request", "invalid base64url request"));
            };
            let Ok(req_json) = serde_json::from_slice::<Value>(&req_bytes) else {
                return Ok(Self::problem_rejected("Malformed Request", "invalid request JSON"));
            };

            if payload.method == "lightning" {
                let Some(preimage_hex) = payload.credential.get("preimage").and_then(Value::as_str) else {
                    return Ok(Self::problem_rejected("Missing Preimage", "lightning credential requires preimage"));
                };
                if preimage_hex.len() != 64 || !preimage_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Ok(Self::problem_rejected("Invalid Preimage", "preimage must be 64 lowercase hex chars"));
                }
                let Ok(preimage_bytes) = hex::decode(preimage_hex) else {
                    return Ok(Self::problem_rejected("Invalid Preimage", "invalid preimage hex"));
                };
                let computed_hash: [u8; 32] = Sha256::digest(&preimage_bytes).into();
                let hash_hex = hex::encode(computed_hash);

                let Some(expected_hash_hex) = req_json.get("paymentHash").and_then(Value::as_str) else {
                    return Ok(Self::problem_rejected("Missing Payment Hash", "challenge request missing paymentHash"));
                };
                let Ok(expected_hash) = hex::decode(expected_hash_hex) else {
                    return Ok(Self::problem_rejected("Invalid Payment Hash", "invalid paymentHash hex"));
                };
                if !ct_eq(&computed_hash, &expected_hash) {
                    return Ok(Self::problem_rejected("Preimage Mismatch", "SHA256(preimage) != paymentHash"));
                }

                let receipt = PaymentReceipt {
                    protocol: ProtocolId::Mpp,
                    network: ctx.shared_invoice.map(|i| i.network.clone()),
                    reference: hash_hex.clone(),
                    amount: Some(ctx.terms.amount),
                    unit: Some(ctx.terms.unit.clone()),
                    settled_at: ctx.now_secs,
                    details: json!({
                        "id": payload.id,
                        "method": "lightning",
                        "intent": payload.intent,
                    }),
                };

                if let Some(store) = ctx.replay_store {
                    let proof_key = format!("lnbtc:{hash_hex}");
                    let ttl = (expires - ctx.now_secs).max(3600);
                    match store.claim_once(&proof_key, ttl, &receipt).await {
                        Ok(true) => {}
                        Ok(false) => {
                            return Ok(Self::problem_rejected("Replay Detected", "payment_hash already spent"));
                        }
                        Err(e) => {
                            return Ok(Self::problem_rejected("Store Error", format!("replay store error: {e}")));
                        }
                    }
                }

                let receipt_b64 = B64_URL.encode(
                    serde_json::to_vec(&receipt).unwrap_or_else(|_| b"{}".to_vec()),
                );
                let mut response_headers = HeaderMap::new();
                response_headers.insert(HEADER_PAYMENT_RECEIPT, receipt_b64);

                return Ok(VerifyOutcome::Accepted {
                    receipt,
                    response_headers,
                });
            }

            // Pluggable non-lightning MPP methods.
            if let Some(handler) = self.extra_methods.iter().find(|h| h.method() == payload.method) {
                match handler.verify_credential(ctx, &payload.credential, &payload.id).await {
                    Ok(receipt) => {
                        let receipt_b64 = B64_URL.encode(
                            serde_json::to_vec(&receipt).unwrap_or_else(|_| b"{}".to_vec()),
                        );
                        let mut response_headers = HeaderMap::new();
                        response_headers.insert(HEADER_PAYMENT_RECEIPT, receipt_b64);
                        return Ok(VerifyOutcome::Accepted {
                            receipt,
                            response_headers,
                        });
                    }
                    Err(e) => return Ok(Self::problem_rejected("Verification Failed", e.to_string())),
                }
            }

            Ok(Self::problem_rejected(
                "Unsupported Method",
                format!("unsupported MPP method {}", payload.method),
            ))
        })
    }
}
