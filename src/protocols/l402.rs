//! L402 (Lightning Labs) protocol implementation with HMAC-SHA256 macaroons.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::BoxFuture;
use crate::core::{
    Amount, HeaderMap, ParsedChallenge, PaymentReceipt, ProtocolId, Redacted, Unit, ct_eq,
    hmac_sha256, parse_and_verify_bolt11, DEFAULT_CLOCK_SKEW_SECS,
};
use crate::protocols::{
    ChallengeIssuer, ChallengeOutput, ChallengeParser, CredentialVerifier, ProtocolError, ServerContext,
    VerifyOutcome,
};

pub const HEADER_WWW_AUTHENTICATE: &str = "www-authenticate";
pub const HEADER_AUTHORIZATION: &str = "authorization";

/// Chained HMAC-SHA256 macaroon supporting client-side caveat attenuation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Macaroon {
    #[serde(rename = "i")]
    pub identifier: String,
    #[serde(rename = "l", skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(rename = "c", default)]
    pub caveats: Vec<String>,
    /// Hex-encoded 32-byte HMAC-SHA256 signature.
    #[serde(rename = "s")]
    pub signature: String,
}

impl std::fmt::Debug for Macaroon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Macaroon")
            .field("identifier", &self.identifier)
            .field("location", &self.location)
            .field("caveats_count", &self.caveats.len())
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

impl Macaroon {
    /// Mints a new macaroon with `identifier` and initial `caveats` using `root_key`.
    #[must_use]
    pub fn mint(
        root_key: &[u8],
        identifier: impl Into<String>,
        location: Option<String>,
        caveats: Vec<String>,
    ) -> Self {
        let identifier = identifier.into();
        let mut sig = hmac_sha256(root_key, identifier.as_bytes());
        for caveat in &caveats {
            sig = hmac_sha256(&sig, caveat.as_bytes());
        }
        Self {
            identifier,
            location,
            caveats,
            signature: hex::encode(sig),
        }
    }

    /// Attenuates the macaroon by appending a first-party caveat without needing `root_key`.
    pub fn attenuate(&mut self, caveat: impl Into<String>) -> Result<(), ProtocolError> {
        let caveat = caveat.into();
        let sig_bytes = hex::decode(&self.signature)
            .map_err(|_| ProtocolError::Malformed("invalid macaroon signature hex".into()))?;
        if sig_bytes.len() != 32 {
            return Err(ProtocolError::Malformed("invalid macaroon signature length".into()));
        }
        let next = hmac_sha256(&sig_bytes, caveat.as_bytes());
        self.caveats.push(caveat);
        self.signature = hex::encode(next);
        Ok(())
    }

    /// Verifies the chained HMAC-SHA256 signature against `root_key` in constant time.
    #[must_use]
    pub fn verify_signature(&self, root_key: &[u8]) -> bool {
        let Ok(sig_bytes) = hex::decode(&self.signature) else {
            return false;
        };
        if sig_bytes.len() != 32 {
            return false;
        }
        let mut expected = hmac_sha256(root_key, self.identifier.as_bytes());
        for caveat in &self.caveats {
            expected = hmac_sha256(&expected, caveat.as_bytes());
        }
        ct_eq(&expected, &sig_bytes)
    }

    /// Encodes the macaroon as Base64.
    #[must_use]
    pub fn to_base64(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_else(|_| b"{}".to_vec());
        B64_STD.encode(bytes)
    }

    /// Decodes a Base64-encoded macaroon.
    pub fn from_base64(s: &str) -> Result<Self, ProtocolError> {
        let bytes = B64_STD
            .decode(s.trim())
            .map_err(|e| ProtocolError::Malformed(format!("L402 macaroon base64: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| ProtocolError::Malformed(format!("L402 macaroon json: {e}")))
    }

    /// Finds the value of a `key = value` caveat.
    #[must_use]
    pub fn get_caveat(&self, key: &str) -> Option<&str> {
        self.caveats.iter().find_map(|c| {
            let (k, v) = c.split_once('=')?;
            (k.trim() == key).then_some(v.trim())
        })
    }
}

/// Parses `key="value"` pairs from an `L402` or `LSAT` `WWW-Authenticate` header.
fn parse_auth_params(rest: &str) -> Vec<(String, String)> {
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

/// Client-side parser for `L402` and legacy `LSAT` `WWW-Authenticate` headers.
#[derive(Debug, Default, Clone)]
pub struct L402ChallengeParser;

impl ChallengeParser for L402ChallengeParser {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::L402
    }

    fn parse_challenges(&self, status: u16, headers: &HeaderMap, _body: &[u8]) -> Vec<ParsedChallenge> {
        if status != 402 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let now = crate::now();
        for val in headers.get_all(HEADER_WWW_AUTHENTICATE) {
            let trimmed = val.trim();
            let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("L402 ").or_else(|| trimmed.strip_prefix("l402 ")) {
                ("L402", r)
            } else if let Some(r) = trimmed.strip_prefix("LSAT ").or_else(|| trimmed.strip_prefix("lsat ")) {
                ("LSAT", r)
            } else {
                continue;
            };
            let params = parse_auth_params(rest);
            let macaroon = params
                .iter()
                .find(|(k, _)| k == "macaroon" || k == "token")
                .map(|(_, v)| v.clone());
            let invoice = params
                .iter()
                .find(|(k, _)| k == "invoice")
                .map(|(_, v)| v.clone());
            let (Some(macaroon), Some(invoice)) = (macaroon, invoice) else {
                continue;
            };
            let Ok(details) = parse_and_verify_bolt11(&invoice, now, DEFAULT_CLOCK_SKEW_SECS) else {
                continue;
            };
            let sats = details.amount_msat.map(Amount::msat_to_sats_ceil).unwrap_or(0);
            out.push(ParsedChallenge {
                protocol: ProtocolId::L402,
                rail: "lightning".to_string(),
                amount: Amount::new(sats),
                unit: Unit::Sat,
                network: Some(details.network),
                expires_at: Some(details.expires_at),
                raw: json!({
                    "scheme": scheme,
                    "macaroon": macaroon,
                    "invoice": invoice,
                }),
            });
        }
        out
    }
}

/// Formats an `Authorization: L402 <macaroon>:<hex-preimage>` header value.
#[must_use]
pub fn format_authorization_header(macaroon_b64: &str, preimage_hex: &str) -> String {
    format!("L402 {macaroon_b64}:{preimage_hex}")
}

/// Server-side L402 challenge issuer and credential verifier.
pub struct L402ServerHandler {
    root_key: Redacted<Vec<u8>>,
    location: Option<String>,
    accept_legacy_lsat: bool,
}

impl std::fmt::Debug for L402ServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L402ServerHandler")
            .field("root_key", &self.root_key)
            .field("location", &self.location)
            .field("accept_legacy_lsat", &self.accept_legacy_lsat)
            .finish()
    }
}

impl L402ServerHandler {
    #[must_use]
    pub fn new(root_key: Vec<u8>, location: Option<String>, accept_legacy_lsat: bool) -> Self {
        Self {
            root_key: Redacted::new(root_key),
            location,
            accept_legacy_lsat,
        }
    }

    fn rejected(reason: impl Into<String>) -> VerifyOutcome {
        let reason = reason.into();
        let body = serde_json::to_vec(&json!({
            "error": "l402_rejected",
            "reason": reason,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        VerifyOutcome::Rejected {
            status: 402,
            headers: HeaderMap::new(),
            body,
            content_type: "application/json".to_string(),
            reason,
        }
    }
}

impl ChallengeIssuer for L402ServerHandler {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::L402
    }

    fn issue_challenge<'a>(&'a self, ctx: &'a ServerContext<'a>) -> BoxFuture<'a, Result<ChallengeOutput, ProtocolError>> {
        Box::pin(async move {
            let inv = ctx.shared_invoice.ok_or_else(|| {
                ProtocolError::Unsupported("L402 requires a Lightning invoice".into())
            })?;
            let payment_hash_hex = hex::encode(inv.payment_hash);
            let sats = match ctx.terms.unit {
                Unit::Sat => ctx.terms.amount.value(),
                Unit::Msat => Amount::msat_to_sats_ceil(ctx.terms.amount.value()),
                _ => return Err(ProtocolError::Unsupported("L402 only supports sat/msat".into())),
            };
            let mut caveats = vec![
                format!("payment_hash = {payment_hash_hex}"),
                format!("amount = {sats}"),
                format!("expiry = {}", inv.expires_at),
            ];
            if let Some(scope) = &ctx.terms.scope {
                caveats.push(format!("scope = {scope}"));
            }
            if let Some(resource) = &ctx.terms.resource {
                caveats.push(format!("resource = {resource}"));
            }

            let mac = Macaroon::mint(
                self.root_key.expose(),
                payment_hash_hex.clone(),
                self.location.clone(),
                caveats,
            );
            let mac_b64 = mac.to_base64();
            let mut headers = HeaderMap::new();
            headers.append(
                HEADER_WWW_AUTHENTICATE,
                format!("L402 macaroon=\"{mac_b64}\", invoice=\"{}\"", inv.bolt11),
            );
            Ok(ChallengeOutput {
                headers,
                summary: json!({
                    "protocol": "l402",
                    "macaroon": mac_b64,
                    "invoice": inv.bolt11,
                    "expires_at": inv.expires_at,
                }),
            })
        })
    }
}

impl CredentialVerifier for L402ServerHandler {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::L402
    }

    fn can_handle(&self, headers: &HeaderMap) -> bool {
        headers.get_all(HEADER_AUTHORIZATION).into_iter().any(|v| {
            let t = v.trim();
            t.starts_with("L402 ")
                || t.starts_with("l402 ")
                || (self.accept_legacy_lsat && (t.starts_with("LSAT ") || t.starts_with("lsat ")))
        })
    }

    fn verify_and_settle<'a>(
        &'a self,
        ctx: &'a ServerContext<'a>,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<VerifyOutcome, ProtocolError>> {
        Box::pin(async move {
            let auth_val = headers
                .get_all(HEADER_AUTHORIZATION)
                .into_iter()
                .find_map(|v| {
                    let t = v.trim();
                    t.strip_prefix("L402 ")
                        .or_else(|| t.strip_prefix("l402 "))
                        .or_else(|| {
                            if self.accept_legacy_lsat {
                                t.strip_prefix("LSAT ").or_else(|| t.strip_prefix("lsat "))
                            } else {
                                None
                            }
                        })
                });
            let Some(token_pair) = auth_val else {
                return Ok(Self::rejected("missing L402 Authorization header"));
            };
            let Some((mac_b64, preimage_hex)) = token_pair.trim().split_once(':') else {
                return Ok(Self::rejected("malformed L402 credential (expected <macaroon>:<preimage>)"));
            };

            let mac = match Macaroon::from_base64(mac_b64) {
                Ok(m) => m,
                Err(e) => return Ok(Self::rejected(e.to_string())),
            };

            if !mac.verify_signature(self.root_key.expose()) {
                return Ok(Self::rejected("invalid macaroon signature"));
            }

            // Validate caveats.
            let Some(cav_hash) = mac.get_caveat("payment_hash") else {
                return Ok(Self::rejected("missing payment_hash caveat"));
            };
            let Some(cav_amount) = mac.get_caveat("amount").and_then(|s| s.parse::<u64>().ok()) else {
                return Ok(Self::rejected("missing or invalid amount caveat"));
            };
            let Some(cav_expiry) = mac.get_caveat("expiry").and_then(|s| s.parse::<i64>().ok()) else {
                return Ok(Self::rejected("missing or invalid expiry caveat"));
            };

            if cav_expiry <= ctx.now_secs {
                return Ok(Self::rejected("macaroon expired"));
            }
            let required_sats = match ctx.terms.unit {
                Unit::Sat => ctx.terms.amount.value(),
                Unit::Msat => Amount::msat_to_sats_ceil(ctx.terms.amount.value()),
                _ => return Ok(Self::rejected("unsupported unit for L402")),
            };
            if cav_amount < required_sats {
                return Ok(Self::rejected("macaroon amount below required terms"));
            }
            if let Some(req_scope) = &ctx.terms.scope {
                if mac.get_caveat("scope") != Some(req_scope.as_str()) {
                    return Ok(Self::rejected("scope caveat mismatch"));
                }
            }
            if let Some(req_resource) = &ctx.terms.resource {
                if let Some(cav_res) = mac.get_caveat("resource") {
                    if cav_res != req_resource {
                        return Ok(Self::rejected("resource caveat mismatch"));
                    }
                }
            }

            // Verify preimage against payment_hash in constant time.
            let preimage_hex = preimage_hex.trim();
            if preimage_hex.len() != 64 || !preimage_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Ok(Self::rejected("invalid preimage hex"));
            }
            let Ok(preimage_bytes) = hex::decode(preimage_hex) else {
                return Ok(Self::rejected("invalid preimage hex"));
            };
            let Ok(expected_hash) = hex::decode(cav_hash) else {
                return Ok(Self::rejected("invalid payment_hash caveat hex"));
            };
            let computed_hash: [u8; 32] = Sha256::digest(&preimage_bytes).into();
            if !ct_eq(&computed_hash, &expected_hash) {
                return Ok(Self::rejected("preimage does not match payment_hash"));
            }

            let receipt = PaymentReceipt {
                protocol: ProtocolId::L402,
                network: ctx.shared_invoice.map(|i| i.network.clone()),
                reference: cav_hash.to_string(),
                amount: Some(Amount::new(cav_amount)),
                unit: Some(Unit::Sat),
                settled_at: ctx.now_secs,
                details: json!({
                    "reusable": ctx.terms.reusable,
                    "expires_at": cav_expiry,
                }),
            };

            // One-shot consumption claims `lnbtc:<payment_hash>` in the shared ReplayStore.
            if !ctx.terms.reusable {
                if let Some(store) = ctx.replay_store {
                    let proof_key = format!("lnbtc:{cav_hash}");
                    let ttl = (cav_expiry - ctx.now_secs).max(3600);
                    match store.claim_once(&proof_key, ttl, &receipt).await {
                        Ok(true) => {}
                        Ok(false) => return Ok(Self::rejected("L402 token already spent")),
                        Err(e) => return Ok(Self::rejected(format!("replay store error: {e}"))),
                    }
                }
            }

            Ok(VerifyOutcome::Accepted {
                receipt,
                response_headers: HeaderMap::new(),
            })
        })
    }
}
