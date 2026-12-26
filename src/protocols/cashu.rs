//! Cashu (NUT-24) HTTP 402 payment protocol with NUT-18 (`creqA`), NUT-26 (`creqB`),
//! `cashuB` v4 token codecs, and NUT-10 P2PK lock hardening.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use bech32::{Bech32m, Hrp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::BoxFuture;
use crate::core::{
    Amount, HeaderMap, ParsedChallenge, PaymentReceipt, ProtocolId, Unit,
};
use crate::protocols::{
    ChallengeIssuer, ChallengeOutput, ChallengeParser, CredentialVerifier, ProtocolError, ServerContext,
    VerifyOutcome,
};

pub const HEADER_X_CASHU: &str = "x-cashu";

/// NUT-10 locking condition embedded in a Cashu payment request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nut10Lock {
    #[serde(rename = "k")]
    pub kind: String,
    #[serde(rename = "d")]
    pub data: String,
    #[serde(rename = "t", default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Vec<String>>,
}

/// NUT-18 / NUT-26 Cashu payment request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashuPaymentRequest {
    #[serde(rename = "i", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "a", skip_serializing_if = "Option::is_none")]
    pub amount: Option<u64>,
    #[serde(rename = "u", skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(rename = "m", default)]
    pub mints: Vec<String>,
    #[serde(rename = "d", skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "nut10", skip_serializing_if = "Option::is_none")]
    pub nut10: Option<Nut10Lock>,
}

/// A single Cashu proof inside a `cashuB` token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashuProof {
    #[serde(rename = "a")]
    pub amount: u64,
    #[serde(rename = "s")]
    pub secret: String,
    #[serde(rename = "c")]
    pub c: Vec<u8>,
    #[serde(rename = "w", skip_serializing_if = "Option::is_none")]
    pub witness: Option<String>,
}

/// Keyset proof group inside a `cashuB` v4 token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashuTokenGroup {
    #[serde(rename = "i")]
    pub id: Vec<u8>,
    #[serde(rename = "p")]
    pub proofs: Vec<CashuProof>,
}

/// Decoded `cashuB` (v4) token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashuTokenV4 {
    #[serde(rename = "m")]
    pub mint: String,
    #[serde(rename = "u")]
    pub unit: String,
    #[serde(rename = "d", skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(rename = "t")]
    pub token: Vec<CashuTokenGroup>,
}

impl CashuTokenV4 {
    /// Total amount across all proofs in this token, using checked arithmetic.
    #[must_use]
    pub fn total_amount(&self) -> Option<u64> {
        let mut total: u64 = 0;
        for group in &self.token {
            for proof in &group.proofs {
                total = total.checked_add(proof.amount)?;
            }
        }
        Some(total)
    }

    /// Encodes as `cashuB<base64url(cbor)>`.
    #[must_use]
    pub fn encode(&self) -> String {
        let cbor = encode_token_v4_cbor(self);
        format!("cashuB{}", B64_URL.encode(cbor))
    }

    /// Decodes a `cashuB...` token.
    pub fn decode(s: &str) -> Result<Self, ProtocolError> {
        let raw = s
            .trim()
            .strip_prefix("cashuB")
            .ok_or_else(|| ProtocolError::Malformed("expected cashuB token prefix".into()))?;
        let bytes = B64_URL
            .decode(raw)
            .map_err(|e| ProtocolError::Malformed(format!("cashuB base64url: {e}")))?;
        decode_token_v4_cbor(&bytes)
    }
}

impl CashuPaymentRequest {
    /// Encodes as NUT-18 `creqA<base64url(cbor)>`.
    #[must_use]
    pub fn encode_nut18(&self) -> String {
        let cbor = encode_payment_request_cbor(self);
        format!("creqA{}", B64_URL.encode(cbor))
    }

    /// Encodes as NUT-26 `creqB...` (Bech32m with HRP `creqb`).
    pub fn encode_nut26(&self) -> Result<String, ProtocolError> {
        let cbor = encode_payment_request_cbor(self);
        let hrp = Hrp::parse_unchecked("creqb");
        bech32::encode::<Bech32m>(hrp, &cbor)
            .map_err(|e| ProtocolError::Malformed(format!("NUT-26 bech32m encode: {e}")))
    }

    /// Decodes either a NUT-18 (`creqA...`) or NUT-26 (`creqB...` / `creqb1...`) payment request.
    pub fn decode(s: &str) -> Result<Self, ProtocolError> {
        let trimmed = s.trim();
        if let Some(b64) = trimmed.strip_prefix("creqA") {
            let bytes = B64_URL
                .decode(b64)
                .map_err(|e| ProtocolError::Malformed(format!("NUT-18 base64url: {e}")))?;
            decode_payment_request_cbor(&bytes)
        } else if let Some(bech_str) = trimmed.strip_prefix("creqB").or_else(|| {
            trimmed.starts_with("creqb1").then_some(trimmed)
        }) {
            let to_decode = if bech_str.starts_with("creqb1") || bech_str.starts_with("CREQB1") {
                bech_str.to_string()
            } else {
                format!("creqb1{bech_str}")
            };
            let (hrp, bytes) = bech32::decode(&to_decode)
                .map_err(|e| ProtocolError::Malformed(format!("NUT-26 bech32m decode: {e}")))?;
            if hrp.as_str() != "creqb" {
                return Err(ProtocolError::Malformed(format!("unexpected NUT-26 HRP: {hrp}")));
            }
            decode_payment_request_cbor(&bytes)
        } else {
            Err(ProtocolError::Malformed(
                "expected Cashu creqA (NUT-18) or creqB (NUT-26) payment request".into(),
            ))
        }
    }
}

/// Validates a NUT-10 P2PK locking condition on the client side before paying.
///
/// Enforces:
/// 1. Mint `/v1/info` advertises NUT-10 and NUT-11 support.
/// 2. For `P2PK`, refuses any alternate spend paths (`refund`, `locktime`, extra
///    `pubkeys`, or `n_sigs > 1`) that could redirect funds.
pub fn validate_client_nut10_lock(lock: &Nut10Lock, mint_info: &Value) -> Result<(), ProtocolError> {
    let nut10_ok = mint_info
        .get("nuts")
        .and_then(|n| n.get("10"))
        .and_then(|v| v.get("supported"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let nut11_ok = mint_info
        .get("nuts")
        .and_then(|n| n.get("11"))
        .and_then(|v| v.get("supported"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !nut10_ok || !nut11_ok {
        return Err(ProtocolError::VerificationFailed(
            "mint does not advertise NUT-10/11 support for locked payment request".into(),
        ));
    }

    if lock.kind.eq_ignore_ascii_case("P2PK") {
        for tag in &lock.tags {
            let Some(key) = tag.first().map(String::as_str) else {
                continue;
            };
            match key {
                "refund" | "locktime" | "pubkeys" => {
                    return Err(ProtocolError::VerificationFailed(format!(
                        "refusing NUT-10 P2PK lock with alternate spend path tag `{key}`"
                    )));
                }
                "n_sigs" => {
                    let n = tag.get(1).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                    if n != 1 {
                        return Err(ProtocolError::VerificationFailed(
                            "refusing NUT-10 P2PK lock with n_sigs != 1".into(),
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Pluggable server-side Cashu mint client for redeeming/swapping proofs.
pub trait CashuMintClient: Send + Sync {
    fn redeem<'a>(
        &'a self,
        token: &'a CashuTokenV4,
        expected_amount: u64,
        expected_unit: &'a str,
        expected_lock: Option<&'a Nut10Lock>,
    ) -> BoxFuture<'a, Result<String, ProtocolError>>;
}

/// Client-side parser for `X-Cashu` `creqA` (NUT-18) and `creqB` (NUT-26) headers.
#[derive(Debug, Default, Clone)]
pub struct CashuChallengeParser;

impl ChallengeParser for CashuChallengeParser {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::Cashu
    }

    fn parse_challenges(&self, status: u16, headers: &HeaderMap, _body: &[u8]) -> Vec<ParsedChallenge> {
        if status != 402 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for val in headers.get_all(HEADER_X_CASHU) {
            let Ok(req) = CashuPaymentRequest::decode(val) else {
                continue;
            };
            let Some(amt) = req.amount else {
                continue;
            };
            let unit = req
                .unit
                .as_deref()
                .map(Unit::parse)
                .unwrap_or(Unit::Sat);
            let Ok(raw) = serde_json::to_value(&req) else {
                continue;
            };
            out.push(ParsedChallenge {
                protocol: ProtocolId::Cashu,
                rail: "cashu".to_string(),
                amount: Amount::new(amt),
                unit,
                network: None,
                expires_at: None,
                raw,
            });
        }
        out
    }
}

/// Configuration for the Cashu NUT-24 server handler.
#[derive(Debug, Clone)]
pub struct CashuServerConfig {
    /// Allowlisted mint URLs accepted by this server.
    pub allowed_mints: Vec<String>,
    /// Whether to encode challenges as NUT-26 (`creqB`) instead of NUT-18 (`creqA`).
    pub use_nut26: bool,
    /// Optional NUT-10 locking condition required on incoming tokens.
    pub required_lock: Option<Nut10Lock>,
}

/// Server-side Cashu NUT-24 challenge issuer and token verifier.
pub struct CashuServerHandler {
    config: CashuServerConfig,
    mint_client: Box<dyn CashuMintClient>,
}

impl CashuServerHandler {
    #[must_use]
    pub fn new(config: CashuServerConfig, mint_client: impl CashuMintClient + 'static) -> Self {
        Self {
            config,
            mint_client: Box::new(mint_client),
        }
    }

    /// Per NUT-24, invalid mint, wrong unit, insufficient amount, or unsatisfied lock
    /// returns HTTP `400 Bad Request`.
    fn bad_request(reason: impl Into<String>) -> VerifyOutcome {
        let reason = reason.into();
        let body = serde_json::to_vec(&json!({
            "error": "invalid_cashu_payment",
            "reason": reason,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        VerifyOutcome::Rejected {
            status: 400,
            headers: HeaderMap::new(),
            body,
            content_type: "application/json".to_string(),
            reason,
        }
    }

    fn rejected(reason_code: &str, detail: impl Into<String>) -> VerifyOutcome {
        #[cfg(feature = "metrics")]
        {
            let m = crate::observability::global_metrics();
            m.record_payment_rejection("cashu", reason_code);
            if reason_code == "malformed" {
                m.record_protocol_error("decode_failed");
            }
        }
        let _ = reason_code;
        Self::bad_request(detail)
    }
}

impl ChallengeIssuer for CashuServerHandler {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::Cashu
    }

    fn issue_challenge<'a>(&'a self, ctx: &'a ServerContext<'a>) -> BoxFuture<'a, Result<ChallengeOutput, ProtocolError>> {
        Box::pin(async move {
            if self.config.allowed_mints.is_empty() {
                return Err(ProtocolError::Unsupported("no Cashu mints allowlisted".into()));
            }
            let req = CashuPaymentRequest {
                id: Some(hex::encode(ctx.request.http1_description_hash())[..16].to_string()),
                amount: Some(ctx.terms.amount.value()),
                unit: Some(ctx.terms.unit.as_str().to_string()),
                mints: self.config.allowed_mints.clone(),
                description: ctx.terms.resource.clone(),
                nut10: self.config.required_lock.clone(),
            };
            let encoded = if self.config.use_nut26 {
                req.encode_nut26()?
            } else {
                req.encode_nut18()
            };
            let mut headers = HeaderMap::new();
            headers.insert(HEADER_X_CASHU, encoded.clone());
            Ok(ChallengeOutput {
                headers,
                summary: json!({
                    "protocol": "cashu",
                    "request": encoded,
                    "amount": ctx.terms.amount.value(),
                    "unit": ctx.terms.unit.as_str(),
                    "mints": self.config.allowed_mints,
                }),
            })
        })
    }
}

impl CredentialVerifier for CashuServerHandler {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::Cashu
    }

    fn can_handle(&self, headers: &HeaderMap) -> bool {
        headers
            .get_all(HEADER_X_CASHU)
            .into_iter()
            .any(|v| v.trim().starts_with("cashuB"))
    }

    fn verify_and_settle<'a>(
        &'a self,
        ctx: &'a ServerContext<'a>,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<VerifyOutcome, ProtocolError>> {
        Box::pin(async move {
            let Some(raw_token) = headers
                .get_all(HEADER_X_CASHU)
                .into_iter()
                .find(|v| v.trim().starts_with("cashuB"))
            else {
                return Ok(Self::rejected("malformed", "missing cashuB token in X-Cashu header"));
            };

            let token = match CashuTokenV4::decode(raw_token) {
                Ok(t) => t,
                Err(e) => return Ok(Self::rejected("malformed", e.to_string())),
            };

            // 1. Validate mint allowlist.
            let norm_mint = token.mint.trim_end_matches('/');
            if !self
                .config
                .allowed_mints
                .iter()
                .any(|m| m.trim_end_matches('/') == norm_mint)
            {
                return Ok(Self::rejected("untrusted_mint", format!("mint not allowlisted: {}", token.mint)));
            }

            // 2. Validate unit.
            if !token.unit.eq_ignore_ascii_case(ctx.terms.unit.as_str()) {
                return Ok(Self::rejected("unit_mismatch", format!(
                    "unit mismatch: expected {}, got {}",
                    ctx.terms.unit, token.unit
                )));
            }

            // 3. Validate total amount >= required.
            let Some(total) = token.total_amount() else {
                return Ok(Self::rejected("malformed", "cashu token amount overflow"));
            };
            if total < ctx.terms.amount.value() {
                return Ok(Self::rejected("underpaid", format!(
                    "insufficient amount: required {}, got {total}",
                    ctx.terms.amount.value()
                )));
            }

            // 4. Validate non-empty proofs and optional NUT-10 lock on all proofs.
            let mut proof_secret_hashes: Vec<String> = Vec::new();
            for group in &token.token {
                for proof in &group.proofs {
                    if proof.secret.is_empty() {
                        return Ok(Self::rejected("malformed", "cashu proof secret must not be empty"));
                    }
                    if let Some(req_lock) = &self.config.required_lock {
                        let Ok(secret_json) = serde_json::from_str::<Value>(&proof.secret) else {
                            return Ok(Self::rejected("lock_mismatch", "proof secret is not NUT-10 JSON"));
                        };
                        let Some(arr) = secret_json.as_array() else {
                            return Ok(Self::rejected("lock_mismatch", "proof secret is not NUT-10 array"));
                        };
                        let kind = arr.first().and_then(Value::as_str).unwrap_or("");
                        let data = arr.get(1).and_then(|o| o.get("data")).and_then(Value::as_str).unwrap_or("");
                        if kind != req_lock.kind || data != req_lock.data {
                            return Ok(Self::rejected("lock_mismatch", "NUT-10 lock mismatch"));
                        }
                    }
                    proof_secret_hashes.push(hex::encode(Sha256::digest(proof.secret.as_bytes())));
                }
            }
            if proof_secret_hashes.is_empty() {
                return Ok(Self::rejected("malformed", "cashu token contains no proofs"));
            }

            // 5. Sort individual proof hashes for order-independent token digest and pre-check ReplayStore.
            proof_secret_hashes.sort();
            proof_secret_hashes.dedup();
            let mut proof_hasher = Sha256::new();
            for sh in &proof_secret_hashes {
                proof_hasher.update(sh.as_bytes());
            }
            let proof_digest = hex::encode(proof_hasher.finalize());
            let token_key = format!("cashu:{proof_digest}");

            if let Some(store) = ctx.replay_store {
                if store.get_receipt(&token_key).await.map_err(|e| ProtocolError::Backend(e.to_string()))?.is_some() {
                    return Ok(Self::rejected("double_spend", "cashu proofs already spent"));
                }
                for sh in &proof_secret_hashes {
                    let pkey = format!("cashu:proof:{sh}");
                    if store.get_receipt(&pkey).await.map_err(|e| ProtocolError::Backend(e.to_string()))?.is_some() {
                        return Ok(Self::rejected("double_spend", "cashu proofs already spent"));
                    }
                }
            }

            // 6. Redeem/swap at the mint.
            let mint_start = std::time::Instant::now();
            let reference = match self
                .mint_client
                .redeem(
                    &token,
                    ctx.terms.amount.value(),
                    ctx.terms.unit.as_str(),
                    self.config.required_lock.as_ref(),
                )
                .await
            {
                Ok(r) => {
                    #[cfg(feature = "metrics")]
                    crate::observability::global_metrics().record_upstream_request(
                        "cashu_mint",
                        "redeem",
                        "ok",
                        mint_start.elapsed().as_secs_f64(),
                    );
                    r
                }
                Err(e) => {
                    let msg = e.to_string();
                    let failure_class = if msg.to_ascii_lowercase().contains("timeout") {
                        "timeout"
                    } else if msg.to_ascii_lowercase().contains("transport") || msg.to_ascii_lowercase().contains("connect") {
                        "transport"
                    } else {
                        "rejected"
                    };
                    #[cfg(feature = "metrics")]
                    {
                        let m = crate::observability::global_metrics();
                        m.record_upstream_request(
                            "cashu_mint",
                            "redeem",
                            "error",
                            mint_start.elapsed().as_secs_f64(),
                        );
                        m.record_upstream_error("cashu_mint", "redeem", failure_class);
                    }
                    let _ = failure_class;
                    return Ok(Self::rejected("upstream_error", format!("mint redeem failed: {e}")));
                }
            };

            let receipt = PaymentReceipt {
                protocol: ProtocolId::Cashu,
                network: None,
                reference,
                amount: Some(Amount::new(total)),
                unit: Some(ctx.terms.unit.clone()),
                settled_at: ctx.now_secs,
                details: json!({
                    "mint": token.mint,
                    "proof_digest": proof_digest,
                }),
            };

            if let Some(store) = ctx.replay_store {
                let ttl = ctx.terms.ttl_secs.max(3600);
                for sh in &proof_secret_hashes {
                    let pkey = format!("cashu:proof:{sh}");
                    match store.claim_once(&pkey, ttl, &receipt).await {
                        Ok(true) => {}
                        Ok(false) => return Ok(Self::rejected("double_spend", "cashu proofs already spent")),
                        Err(e) => return Ok(Self::rejected("upstream_error", format!("replay store error: {e}"))),
                    }
                }
                match store.claim_once(&token_key, ttl, &receipt).await {
                    Ok(true) => {}
                    Ok(false) => return Ok(Self::rejected("double_spend", "cashu proofs already spent")),
                    Err(e) => return Ok(Self::rejected("upstream_error", format!("replay store error: {e}"))),
                }
            }

            Ok(VerifyOutcome::Accepted {
                receipt,
                response_headers: HeaderMap::new(),
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Minimal RFC 8949 CBOR encoder/decoder for NUT-18 and Cashu v4 tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum CborVal {
    Uint(u64),
    Neg(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborVal>),
    Map(Vec<(String, CborVal)>),
}

fn cbor_write_head(buf: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        buf.push(m | (val as u8));
    } else if val <= u8::MAX as u64 {
        buf.push(m | 24);
        buf.push(val as u8);
    } else if val <= u16::MAX as u64 {
        buf.push(m | 25);
        buf.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        buf.push(m | 26);
        buf.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        buf.push(m | 27);
        buf.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_encode(buf: &mut Vec<u8>, val: &CborVal) {
    match val {
        CborVal::Uint(n) => cbor_write_head(buf, 0, *n),
        CborVal::Neg(n) => {
            let encoded = (-1 - *n) as u64;
            cbor_write_head(buf, 1, encoded);
        }
        CborVal::Bytes(b) => {
            cbor_write_head(buf, 2, b.len() as u64);
            buf.extend_from_slice(b);
        }
        CborVal::Text(s) => {
            cbor_write_head(buf, 3, s.len() as u64);
            buf.extend_from_slice(s.as_bytes());
        }
        CborVal::Array(arr) => {
            cbor_write_head(buf, 4, arr.len() as u64);
            for item in arr {
                cbor_encode(buf, item);
            }
        }
        CborVal::Map(entries) => {
            cbor_write_head(buf, 5, entries.len() as u64);
            for (k, v) in entries {
                cbor_write_head(buf, 3, k.len() as u64);
                buf.extend_from_slice(k.as_bytes());
                cbor_encode(buf, v);
            }
        }
    }
}

fn cbor_read_head(bytes: &[u8], pos: &mut usize) -> Result<(u8, u64), ProtocolError> {
    if *pos >= bytes.len() {
        return Err(ProtocolError::Malformed("unexpected end of CBOR".into()));
    }
    let first = bytes[*pos];
    *pos += 1;
    let major = first >> 5;
    let add = first & 0x1f;
    let len = match add {
        0..=23 => u64::from(add),
        24 => {
            let b = bytes.get(*pos).ok_or_else(|| ProtocolError::Malformed("CBOR eof".into()))?;
            *pos += 1;
            u64::from(*b)
        }
        25 => {
            let s = bytes.get(*pos..*pos + 2).ok_or_else(|| ProtocolError::Malformed("CBOR eof".into()))?;
            *pos += 2;
            u64::from(u16::from_be_bytes([s[0], s[1]]))
        }
        26 => {
            let s = bytes.get(*pos..*pos + 4).ok_or_else(|| ProtocolError::Malformed("CBOR eof".into()))?;
            *pos += 4;
            u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        }
        27 => {
            let s = bytes.get(*pos..*pos + 8).ok_or_else(|| ProtocolError::Malformed("CBOR eof".into()))?;
            *pos += 8;
            u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
        }
        _ => return Err(ProtocolError::Malformed("unsupported CBOR indefinite/reserved".into())),
    };
    Ok((major, len))
}

fn cbor_decode(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<CborVal, ProtocolError> {
    if depth > 16 {
        return Err(ProtocolError::Malformed("CBOR nesting too deep".into()));
    }
    let (major, arg) = cbor_read_head(bytes, pos)?;
    match major {
        0 => Ok(CborVal::Uint(arg)),
        1 => {
            let neg = -1i64 - i64::try_from(arg).map_err(|_| ProtocolError::Malformed("CBOR neg overflow".into()))?;
            Ok(CborVal::Neg(neg))
        }
        2 => {
            let len = usize::try_from(arg).map_err(|_| ProtocolError::Malformed("CBOR len overflow".into()))?;
            let slice = bytes.get(*pos..*pos + len).ok_or_else(|| ProtocolError::Malformed("CBOR bytes eof".into()))?;
            *pos += len;
            Ok(CborVal::Bytes(slice.to_vec()))
        }
        3 => {
            let len = usize::try_from(arg).map_err(|_| ProtocolError::Malformed("CBOR len overflow".into()))?;
            let slice = bytes.get(*pos..*pos + len).ok_or_else(|| ProtocolError::Malformed("CBOR text eof".into()))?;
            *pos += len;
            let s = std::str::from_utf8(slice).map_err(|_| ProtocolError::Malformed("CBOR invalid UTF-8".into()))?;
            Ok(CborVal::Text(s.to_string()))
        }
        4 => {
            let len = usize::try_from(arg).map_err(|_| ProtocolError::Malformed("CBOR arr len".into()))?;
            let mut arr = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                arr.push(cbor_decode(bytes, pos, depth + 1)?);
            }
            Ok(CborVal::Array(arr))
        }
        5 => {
            let len = usize::try_from(arg).map_err(|_| ProtocolError::Malformed("CBOR map len".into()))?;
            let mut map = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                let k = match cbor_decode(bytes, pos, depth + 1)? {
                    CborVal::Text(s) => s,
                    _ => return Err(ProtocolError::Malformed("CBOR map key must be text".into())),
                };
                let v = cbor_decode(bytes, pos, depth + 1)?;
                map.push((k, v));
            }
            Ok(CborVal::Map(map))
        }
        _ => Err(ProtocolError::Malformed(format!("unsupported CBOR major type {major}"))),
    }
}

fn encode_payment_request_cbor(req: &CashuPaymentRequest) -> Vec<u8> {
    let mut entries = Vec::new();
    if let Some(id) = &req.id {
        entries.push(("i".to_string(), CborVal::Text(id.clone())));
    }
    if let Some(a) = req.amount {
        entries.push(("a".to_string(), CborVal::Uint(a)));
    }
    if let Some(u) = &req.unit {
        entries.push(("u".to_string(), CborVal::Text(u.clone())));
    }
    if !req.mints.is_empty() {
        entries.push((
            "m".to_string(),
            CborVal::Array(req.mints.iter().cloned().map(CborVal::Text).collect()),
        ));
    }
    if let Some(d) = &req.description {
        entries.push(("d".to_string(), CborVal::Text(d.clone())));
    }
    if let Some(lock) = &req.nut10 {
        let mut lmap = vec![
            ("k".to_string(), CborVal::Text(lock.kind.clone())),
            ("d".to_string(), CborVal::Text(lock.data.clone())),
        ];
        if !lock.tags.is_empty() {
            lmap.push((
                "t".to_string(),
                CborVal::Array(
                    lock.tags
                        .iter()
                        .map(|t| CborVal::Array(t.iter().cloned().map(CborVal::Text).collect()))
                        .collect(),
                ),
            ));
        }
        entries.push(("nut10".to_string(), CborVal::Map(lmap)));
    }
    let mut out = Vec::new();
    cbor_encode(&mut out, &CborVal::Map(entries));
    out
}

fn decode_payment_request_cbor(bytes: &[u8]) -> Result<CashuPaymentRequest, ProtocolError> {
    let mut pos = 0;
    let CborVal::Map(entries) = cbor_decode(bytes, &mut pos, 0)? else {
        return Err(ProtocolError::Malformed("NUT-18 CBOR root must be a map".into()));
    };
    let mut req = CashuPaymentRequest {
        id: None,
        amount: None,
        unit: None,
        mints: Vec::new(),
        description: None,
        nut10: None,
    };
    for (k, v) in entries {
        match (k.as_str(), v) {
            ("i", CborVal::Text(s)) => req.id = Some(s),
            ("a", CborVal::Uint(n)) => req.amount = Some(n),
            ("u", CborVal::Text(s)) => req.unit = Some(s),
            ("m", CborVal::Array(arr)) => {
                for item in arr {
                    if let CborVal::Text(s) = item {
                        req.mints.push(s);
                    }
                }
            }
            ("d", CborVal::Text(s)) => req.description = Some(s),
            ("nut10", CborVal::Map(lm)) => {
                let mut kind = String::new();
                let mut data = String::new();
                let mut tags = Vec::new();
                for (lk, lv) in lm {
                    match (lk.as_str(), lv) {
                        ("k", CborVal::Text(s)) => kind = s,
                        ("d", CborVal::Text(s)) => data = s,
                        ("t", CborVal::Array(tarr)) => {
                            for row in tarr {
                                if let CborVal::Array(cols) = row {
                                    tags.push(
                                        cols.into_iter()
                                            .filter_map(|c| match c {
                                                CborVal::Text(s) => Some(s),
                                                _ => None,
                                            })
                                            .collect(),
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                req.nut10 = Some(Nut10Lock { kind, data, tags });
            }
            _ => {}
        }
    }
    Ok(req)
}

fn encode_token_v4_cbor(tok: &CashuTokenV4) -> Vec<u8> {
    let mut entries = vec![
        ("m".to_string(), CborVal::Text(tok.mint.clone())),
        ("u".to_string(), CborVal::Text(tok.unit.clone())),
    ];
    if let Some(d) = &tok.memo {
        entries.push(("d".to_string(), CborVal::Text(d.clone())));
    }
    let groups = tok
        .token
        .iter()
        .map(|g| {
            let proofs = g
                .proofs
                .iter()
                .map(|p| {
                    let mut pm = vec![
                        ("a".to_string(), CborVal::Uint(p.amount)),
                        ("s".to_string(), CborVal::Text(p.secret.clone())),
                        ("c".to_string(), CborVal::Bytes(p.c.clone())),
                    ];
                    if let Some(w) = &p.witness {
                        pm.push(("w".to_string(), CborVal::Text(w.clone())));
                    }
                    CborVal::Map(pm)
                })
                .collect();
            CborVal::Map(vec![
                ("i".to_string(), CborVal::Bytes(g.id.clone())),
                ("p".to_string(), CborVal::Array(proofs)),
            ])
        })
        .collect();
    entries.push(("t".to_string(), CborVal::Array(groups)));
    let mut out = Vec::new();
    cbor_encode(&mut out, &CborVal::Map(entries));
    out
}

fn decode_token_v4_cbor(bytes: &[u8]) -> Result<CashuTokenV4, ProtocolError> {
    let mut pos = 0;
    let CborVal::Map(entries) = cbor_decode(bytes, &mut pos, 0)? else {
        return Err(ProtocolError::Malformed("cashuB CBOR root must be a map".into()));
    };
    let mut mint = String::new();
    let mut unit = String::new();
    let mut memo = None;
    let mut token = Vec::new();
    for (k, v) in entries {
        match (k.as_str(), v) {
            ("m", CborVal::Text(s)) => mint = s,
            ("u", CborVal::Text(s)) => unit = s,
            ("d", CborVal::Text(s)) => memo = Some(s),
            ("t", CborVal::Array(groups)) => {
                for grp in groups {
                    let CborVal::Map(gm) = grp else {
                        return Err(ProtocolError::Malformed("cashuB group must be a map".into()));
                    };
                    let mut gid = Vec::new();
                    let mut proofs = Vec::new();
                    for (gk, gv) in gm {
                        match (gk.as_str(), gv) {
                            ("i", CborVal::Bytes(b)) => gid = b,
                            ("p", CborVal::Array(parr)) => {
                                for pitem in parr {
                                    let CborVal::Map(pm) = pitem else {
                                        return Err(ProtocolError::Malformed("cashuB proof must be a map".into()));
                                    };
                                    let mut amount = 0;
                                    let mut secret = String::new();
                                    let mut c = Vec::new();
                                    let mut witness = None;
                                    for (pk, pv) in pm {
                                        match (pk.as_str(), pv) {
                                            ("a", CborVal::Uint(n)) => amount = n,
                                            ("s", CborVal::Text(s)) => secret = s,
                                            ("c", CborVal::Bytes(b)) => c = b,
                                            ("w", CborVal::Text(s)) => witness = Some(s),
                                            _ => {}
                                        }
                                    }
                                    proofs.push(CashuProof { amount, secret, c, witness });
                                }
                            }
                            _ => {}
                        }
                    }
                    token.push(CashuTokenGroup { id: gid, proofs });
                }
            }
            _ => {}
        }
    }
    if mint.is_empty() || unit.is_empty() || token.is_empty() {
        return Err(ProtocolError::Malformed("cashuB token missing required fields".into()));
    }
    Ok(CashuTokenV4 { mint, unit, memo, token })
}
