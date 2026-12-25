//! Canonical HTTP request binding, RFC 9530 Content-Digest, and TLS checks.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use sha2::{Digest, Sha256};
use url::Url;

use crate::core::CoreError;
use crate::core::secret::ct_eq;

const HTTP1_DOMAIN: &[u8] = b"x402:exact:lnbtc:bolt11:http:1";

/// Snapshot of an HTTP request used for cryptographic binding and replay checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSnapshot {
    /// HTTP method (e.g. `"POST"`).
    pub method: String,
    /// Full request URL (e.g. `"https://api.example.com/v1/tool"`).
    pub url: String,
    /// Optional `Content-Type` header value.
    pub content_type: Option<String>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
}

impl RequestSnapshot {
    /// Creates a new `RequestSnapshot`.
    #[must_use]
    pub fn new(
        method: impl Into<String>,
        url: impl Into<String>,
        content_type: Option<String>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            content_type,
            body: body.into(),
        }
    }

    /// Computes the deterministic `http:1` 32-byte SHA-256 description hash for
    /// binding an x402 `lnbtc` BOLT11 invoice to this exact request.
    ///
    /// Uses length-prefixed canonical encoding over domain, uppercase method,
    /// URL, `Content-Type`, and body bytes.
    #[must_use]
    pub fn http1_description_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        let write_field = |h: &mut Sha256, bytes: &[u8]| {
            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            h.update(len.to_be_bytes());
            h.update(bytes);
        };
        write_field(&mut h, HTTP1_DOMAIN);
        write_field(&mut h, self.method.trim().to_ascii_uppercase().as_bytes());
        write_field(&mut h, self.url.trim().as_bytes());
        write_field(
            &mut h,
            self.content_type
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .as_bytes(),
        );
        write_field(&mut h, &self.body);
        h.finalize().into()
    }

    /// Computes the RFC 9530 `Content-Digest` value (`sha-256=:<base64>:`) for
    /// the request body.
    #[must_use]
    pub fn content_digest(&self) -> String {
        content_digest_sha256(&self.body)
    }
}

/// Computes an RFC 9530 `Content-Digest` header value (`sha-256=:<base64>:`).
#[must_use]
pub fn content_digest_sha256(body: &[u8]) -> String {
    let hash = Sha256::digest(body);
    format!("sha-256=:{}:", B64_STD.encode(hash))
}

/// Verifies an RFC 9530 `Content-Digest` header value against `body` in constant time.
#[must_use]
pub fn verify_content_digest(body: &[u8], header_val: &str) -> bool {
    let expected = Sha256::digest(body);
    for member in header_val.split(',') {
        let trimmed = member.trim();
        if let Some(rest) = trimmed.strip_prefix("sha-256=:") {
            if let Some(b64) = rest.strip_suffix(':') {
                if let Ok(decoded) = B64_STD.decode(b64.trim()) {
                    if ct_eq(&decoded, &expected) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Validates that `raw_url` uses HTTPS unless `allow_insecure_http` is explicitly enabled
/// (for local tests only).
pub fn validate_url_tls(raw_url: &str, allow_insecure_http: bool) -> Result<Url, CoreError> {
    let parsed = Url::parse(raw_url).map_err(|e| CoreError::InvalidUrl(e.to_string()))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_insecure_http => Ok(parsed),
        "http" => Err(CoreError::TlsRequired(raw_url.to_string())),
        other => Err(CoreError::InvalidUrl(format!("unsupported scheme: {other}"))),
    }
}
