//! OAuth 2.1 authorization server core for MCP (RFC 9728, RFC 8414, RFC 7591
//! dynamic client registration, PKCE S256 only, rotating refresh tokens, and
//! RFC 7009 revocation) plus AES-256-GCM sealed JSON tokens.
//!
//! Codes and tokens are encrypted statelessly using the exact wire format
//! `base64url(nonce[12] || ciphertext || gcm_tag[16])` with empty AAD (compatible
//! with `aes-gcm`'s `Aes256Gcm`). The backing [`Store`] keeps only registered
//! clients and one row per grant, so users can list and disconnect apps and a
//! reused refresh token revokes its grant.

mod store;

pub use store::{Client, Grant, GrantInfo, MemoryStore, Store};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http::{HeaderMap, StatusCode, header};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

pub const CODE_TTL: i64 = 300;
pub const REQUEST_TTL: i64 = 900;
pub const ACCESS_TTL: i64 = 3_600;
pub const REFRESH_TTL: i64 = 30 * 86_400;

/// Derive a 32-byte key from `secret` and a domain-separation `context`.
#[must_use]
pub fn derive_key(secret: &[u8], context: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(context);
    h.update(secret);
    h.finalize().into()
}

/// Seal any serializable value as `base64url(nonce[12] || ciphertext || tag[16])`
/// using AES-256-GCM with empty AAD.
#[must_use]
pub fn seal_json<T: Serialize>(key: &[u8], v: &T) -> String {
    let unbound = UnboundKey::new(&AES_256_GCM, key).expect("aes-256-gcm key length");
    let cipher = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; 12];
    SystemRandom::new().fill(&mut nonce_bytes).expect("random nonce");
    let mut buf = serde_json::to_vec(v).expect("sealed json");
    cipher.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut buf).expect("aes-gcm");
    let mut out = Vec::with_capacity(12 + buf.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&buf);
    B64.encode(out)
}

/// Open a token created by [`seal_json`]. Returns `None` on bad encoding, wrong
/// key, tampering, or JSON mismatch.
#[must_use]
pub fn open_json<T: serde::de::DeserializeOwned>(key: &[u8], token: &str) -> Option<T> {
    let raw = B64.decode(token.trim()).ok()?;
    if raw.len() < 28 {
        return None;
    }
    let (nonce_bytes, ct) = raw.split_at(12);
    let nonce: [u8; 12] = nonce_bytes.try_into().ok()?;
    let unbound = UnboundKey::new(&AES_256_GCM, key).ok()?;
    let cipher = LessSafeKey::new(unbound);
    let mut buf = ct.to_vec();
    let pt = cipher.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf).ok()?;
    serde_json::from_slice(pt).ok()
}

/// SHA-256 digest as lowercase hex.
fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn random_id(prefix: &str) -> String {
    let mut b = [0u8; 18];
    SystemRandom::new().fill(&mut b).expect("random id");
    format!("{prefix}{}", B64.encode(b))
}

fn clip(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n).collect();
    out.push('…');
    out
}

/// Where an assistant may be sent back to: https anywhere, http only to this
/// machine (desktop apps), or an app's own scheme (`cursor://`, `vscode://`, ...).
#[must_use]
pub fn redirect_ok(u: &str) -> bool {
    let Ok(p) = url::Url::parse(u) else { return false };
    if u.len() > 500 || p.fragment().is_some() || !p.username().is_empty() || p.password().is_some() {
        return false;
    }
    match p.scheme() {
        "https" => p.host_str().is_some(),
        "http" => matches!(p.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        "javascript" | "data" | "file" | "vbscript" | "blob" | "about" | "ftp" | "ws" | "wss" => false,
        s => s.len() >= 3 && s.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)),
    }
}

/// Valid PKCE code_challenge or code_verifier (RFC 7636).
#[must_use]
pub fn valid_challenge(c: &str) -> bool {
    (43..=128).contains(&c.len()) && c.chars().all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c))
}

/// Verify a PKCE S256 verifier against its challenge.
#[must_use]
pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    valid_challenge(verifier) && B64.encode(Sha256::digest(verifier.as_bytes())) == challenge
}

/// Decode `application/x-www-form-urlencoded` bytes into key-value pairs.
#[must_use]
pub fn form(body: &[u8]) -> HashMap<String, String> {
    url::Url::parse(&format!("http://x/?{}", String::from_utf8_lossy(body)))
        .map(|u| u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect())
        .unwrap_or_default()
}

/// Percent-decode a single form value.
#[must_use]
pub fn pct(s: &str) -> String {
    form(format!("v={s}").as_bytes()).remove("v").unwrap_or_default()
}

/// Extract a bearer token from an `Authorization` header.
#[must_use]
pub fn bearer(h: &HeaderMap) -> Option<String> {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(|v| v.trim().to_string())
}

/// Display host (or scheme) of a redirect URI.
#[must_use]
pub fn host_of(u: &str) -> String {
    url::Url::parse(u)
        .ok()
        .map(|p| match (p.scheme(), p.host_str()) {
            ("https" | "http", Some(h)) => h.to_string(),
            (s, _) => format!("{s}:"),
        })
        .unwrap_or_default()
}

/// Append non-empty query pairs to a validated redirect URI.
#[must_use]
pub fn append_query(base_uri: &str, params: &[(&str, &str)]) -> Option<String> {
    let mut u = url::Url::parse(base_uri).ok()?;
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            if !v.is_empty() {
                q.append_pair(k, v);
            }
        }
    }
    Some(u.into())
}

/// Prefixes for sealed tokens, client IDs, secrets, and grants.
#[derive(Debug, Clone)]
pub struct Prefixes {
    pub code: String,
    pub access: String,
    pub refresh: String,
    pub request: String,
    pub client: String,
    pub secret: String,
    pub grant: String,
}

impl Default for Prefixes {
    fn default() -> Self {
        Prefixes {
            code: "oac_".into(),
            access: "oaa_".into(),
            refresh: "oar_".into(),
            request: "oaq_".into(),
            client: "oal_".into(),
            secret: "oas_".into(),
            grant: "oag_".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OAuthError {
    pub status: StatusCode,
    pub code: &'static str,
    pub description: String,
}

impl OAuthError {
    fn new(status: StatusCode, code: &'static str, description: impl Into<String>) -> Self {
        OAuthError { status, code, description: description.into() }
    }
}

#[derive(Debug, Clone)]
pub struct PendingRequest {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub state: String,
    pub token: String,
}

#[derive(Debug, Clone)]
pub struct RefreshPending {
    pub grant_id: String,
    pub client_id: String,
    pub cred: String,
    pub subject: String,
    pub generation: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AccessToken {
    pub cred: String,
    pub subject: String,
    pub grant_id: String,
    pub exp: i64,
}

#[derive(Debug, Clone)]
pub enum AuthorizeError {
    Page(String),
    Redirect { redirect_uri: String, code: &'static str, description: &'static str, state: String, issuer: String },
}

/// What a code or token carries. `k`: `c` code, `a` access, `r` refresh, `q` pending request.
#[derive(Serialize, Deserialize, Default, Debug, Clone)]
struct Claims {
    k: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    cred: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sub: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    cl: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ru: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    st: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    g: String,
    #[serde(default)]
    n: i32,
    exp: i64,
}

pub struct Server {
    issuer: String,
    name: String,
    scope: String,
    docs_url: String,
    key: [u8; 32],
    prefixes: Prefixes,
    store: Box<dyn Store>,
    /// One-time authorization codes already redeemed → expiry time.
    used_codes: Mutex<HashMap<String, i64>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").field("issuer", &self.issuer).field("name", &self.name).field("scope", &self.scope).finish_non_exhaustive()
    }
}

impl Server {
    pub fn new(issuer: &str, name: &str, scope: &str, key: [u8; 32], store: impl Store + 'static) -> Self {
        let issuer = issuer.trim_end_matches('/').to_string();
        let docs_url = format!("{issuer}/llms.txt");
        Server { issuer, name: name.into(), scope: scope.into(), docs_url, key, prefixes: Prefixes::default(), store: Box::new(store), used_codes: Mutex::default() }
    }

    #[must_use]
    pub fn prefixes(mut self, prefixes: Prefixes) -> Self {
        self.prefixes = prefixes;
        self
    }

    #[must_use]
    pub fn docs_url(mut self, docs_url: impl Into<String>) -> Self {
        self.docs_url = docs_url.into();
        self
    }

    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    fn seal(&self, prefix: &str, c: &Claims) -> String {
        format!("{prefix}{}", seal_json(&self.key, c))
    }

    fn open(&self, prefix: &str, kind: &str, tok: &str, now: i64) -> Option<Claims> {
        let c: Claims = open_json(&self.key, tok.strip_prefix(prefix)?)?;
        (c.k == kind && c.exp > now).then_some(c)
    }

    fn first_use(&self, hash: &str, until: i64, now: i64) -> bool {
        let mut m = self.used_codes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.len() > 10_000 {
            m.retain(|_, t| *t > now);
        }
        match m.get(hash) {
            Some(t) if *t > now => false,
            _ => {
                m.insert(hash.to_string(), until);
                true
            }
        }
    }

    /// RFC 9728 protected-resource metadata.
    #[must_use]
    pub fn resource_metadata(&self, resource_path: &str) -> Value {
        json!({
            "resource": format!("{}{}", self.issuer, resource_path),
            "authorization_servers": [self.issuer],
            "scopes_supported": [self.scope],
            "bearer_methods_supported": ["header"],
            "resource_name": self.name,
            "resource_documentation": self.docs_url,
        })
    }

    /// RFC 8414 authorization-server metadata.
    #[must_use]
    pub fn server_metadata(&self) -> Value {
        json!({
            "issuer": self.issuer,
            "authorization_endpoint": format!("{}/oauth/authorize", self.issuer),
            "token_endpoint": format!("{}/oauth/token", self.issuer),
            "registration_endpoint": format!("{}/oauth/register", self.issuer),
            "revocation_endpoint": format!("{}/oauth/revoke", self.issuer),
            "scopes_supported": [self.scope],
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "authorization_response_iss_parameter_supported": true,
            "service_documentation": self.docs_url,
        })
    }

    /// `WWW-Authenticate` header value for 401 responses.
    #[must_use]
    pub fn www_authenticate(&self, resource_metadata_path: &str, expired: bool) -> String {
        let meta = format!("{}{resource_metadata_path}", self.issuer);
        let mut v = format!("Bearer resource_metadata=\"{meta}\", scope=\"{}\"", self.scope);
        if expired {
            v.push_str(", error=\"invalid_token\", error_description=\"the access token has expired or was revoked\"");
        }
        v
    }

    /// The resource an app asks a token for (RFC 8707) must be this site.
    #[must_use]
    pub fn resource_ok(&self, resource: Option<&String>) -> bool {
        resource.is_none_or(|r| r.is_empty() || r.trim_end_matches('/') == self.issuer || r.starts_with(&format!("{}/mcp", self.issuer)))
    }

    /// RFC 7591 dynamic client registration.
    pub async fn register(&self, body: &[u8], now: i64) -> Result<Value, OAuthError> {
        let Ok(b) = serde_json::from_slice::<Value>(body) else {
            return Err(OAuthError::new(StatusCode::BAD_REQUEST, "invalid_client_metadata", "send the client metadata as JSON"));
        };
        let uris: Vec<String> = b["redirect_uris"].as_array().into_iter().flatten().filter_map(|u| u.as_str().map(String::from)).collect();
        if uris.is_empty() || uris.len() > 10 {
            return Err(OAuthError::new(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "give one to ten redirect_uris"));
        }
        if let Some(bad) = uris.iter().find(|u| !redirect_ok(u)) {
            return Err(OAuthError::new(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                format!("not an allowed redirect uri: {}", clip(bad, 100)),
            ));
        }
        for (field, only) in [("grant_types", ["authorization_code", "refresh_token"].as_slice()), ("response_types", ["code"].as_slice())] {
            if let Some(a) = b[field].as_array()
                && a.iter().any(|g| !g.as_str().is_some_and(|g| only.contains(&g)))
            {
                return Err(OAuthError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    format!("{field}: only {} are offered", only.join(", ")),
                ));
            }
        }
        let name: String = b["client_name"].as_str().unwrap_or("").chars().filter(|c| !c.is_control()).take(80).collect();
        let name = if name.trim().is_empty() { "An AI assistant".to_string() } else { name.trim().to_string() };
        let method = b["token_endpoint_auth_method"].as_str().unwrap_or("none");
        let secret = match method {
            "none" => None,
            "client_secret_post" | "client_secret_basic" => Some(random_id(&self.prefixes.secret)),
            _ => {
                return Err(OAuthError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "token_endpoint_auth_method: none, client_secret_post or client_secret_basic",
                ));
            }
        };
        let id = random_id(&self.prefixes.client);
        let _ = self.store.prune(now).await;
        let secret_hash = secret.as_deref().map(sha256_hex);
        if let Err(e) = self.store.client_add(&id, &name, &json!(uris), secret_hash.as_deref(), now).await {
            tracing::error!("oauth: register: {e}");
            return Err(OAuthError::new(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "storage unavailable, try again shortly"));
        }
        tracing::info!("oauth: registered client {name:?} ({method})");
        let mut out = json!({
            "client_id": id,
            "client_id_issued_at": now,
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": method,
            "scope": self.scope,
        });
        if let Some(s) = secret {
            out["client_secret"] = json!(s);
            out["client_secret_expires_at"] = json!(0);
        }
        Ok(out)
    }

    /// Validate `GET /oauth/authorize` query parameters and return a sealed pending request.
    pub async fn start_authorize(&self, params: &HashMap<String, String>, now: i64) -> Result<PendingRequest, AuthorizeError> {
        let get = |k: &str| params.get(k).map(String::as_str).unwrap_or("");
        let client_id = get("client_id");
        let Ok(Some(client)) = self.store.client(client_id).await else {
            return Err(AuthorizeError::Page("it is not registered here. Remove the connector and add it again.".into()));
        };
        let ru = match get("redirect_uri") {
            "" if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
            r if client.redirect_uris.iter().any(|u| u == r) => r.to_string(),
            _ => return Err(AuthorizeError::Page("the return address it gave is not one it registered.".into())),
        };
        let state = get("state");
        let fail = |code: &'static str, description: &'static str| AuthorizeError::Redirect {
            redirect_uri: ru.clone(),
            code,
            description,
            state: state.to_string(),
            issuer: self.issuer.clone(),
        };
        if get("response_type") != "code" {
            return Err(fail("unsupported_response_type", "only response_type=code"));
        }
        if get("code_challenge_method") != "S256" || !valid_challenge(get("code_challenge")) {
            return Err(fail("invalid_request", "PKCE with code_challenge_method=S256 is required"));
        }
        if !self.resource_ok(params.get("resource")) {
            return Err(fail("invalid_target", "the resource must be this site's /mcp"));
        }
        let scope = get("scope");
        if !scope.is_empty() && scope.split(' ').any(|s| !s.is_empty() && s != self.scope) {
            return Err(fail("invalid_scope", "the requested scope is not supported"));
        }
        if state.len() > 1_000 {
            return Err(fail("invalid_request", "state is too long"));
        }
        let token = self.seal(
            &self.prefixes.request,
            &Claims {
                k: "q".into(),
                cl: client_id.into(),
                ru: ru.clone(),
                ch: get("code_challenge").into(),
                st: state.into(),
                exp: now + REQUEST_TTL,
                ..Default::default()
            },
        );
        Ok(PendingRequest {
            client_id: client_id.into(),
            client_name: client.name,
            redirect_uri: ru,
            challenge: get("code_challenge").into(),
            state: state.into(),
            token,
        })
    }

    /// Reopen a sealed pending request token and verify the client and redirect URI still exist.
    pub async fn open_authorize_request(&self, req_token: &str, now: i64) -> Result<PendingRequest, String> {
        let Some(q) = self.open(&self.prefixes.request, "q", req_token, now) else {
            return Err("this page has expired. Go back to the app and connect again.".into());
        };
        let Ok(Some(client)) = self.store.client(&q.cl).await else {
            return Err("it is not registered here any more. Remove the connector and add it again.".into());
        };
        if !client.redirect_uris.contains(&q.ru) {
            return Err("the return address it gave is not one it registered.".into());
        }
        Ok(PendingRequest {
            client_id: q.cl,
            client_name: client.name,
            redirect_uri: q.ru,
            challenge: q.ch,
            state: q.st,
            token: req_token.into(),
        })
    }

    /// Re-seal a pending request with a fresh expiry (e.g. after a wrong password).
    #[must_use]
    pub fn refresh_request_token(&self, req: &PendingRequest, now: i64) -> String {
        self.seal(
            &self.prefixes.request,
            &Claims {
                k: "q".into(),
                cl: req.client_id.clone(),
                ru: req.redirect_uri.clone(),
                ch: req.challenge.clone(),
                st: req.state.clone(),
                exp: now + REQUEST_TTL,
                ..Default::default()
            },
        )
    }

    /// Issue a short-lived authorization code bound to the client, redirect URI, and PKCE challenge.
    #[must_use]
    pub fn issue_code(&self, req: &PendingRequest, cred: &str, subject: &str, now: i64) -> String {
        self.seal(
            &self.prefixes.code,
            &Claims {
                k: "c".into(),
                cred: cred.into(),
                sub: subject.into(),
                cl: req.client_id.clone(),
                ru: req.redirect_uri.clone(),
                ch: req.challenge.clone(),
                exp: now + CODE_TTL,
                ..Default::default()
            },
        )
    }

    /// Authenticate the client behind a token or revoke request (public or confidential).
    pub async fn authenticate_client(&self, h: &HeaderMap, f: &HashMap<String, String>) -> Result<String, OAuthError> {
        let basic = h
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")))
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b.trim()).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.split_once(':').map(|(a, b)| (pct(a), pct(b))));
        let (id, secret) = match &basic {
            Some((a, b)) => (a.clone(), Some(b.clone())),
            None => (f.get("client_id").cloned().unwrap_or_default(), f.get("client_secret").cloned()),
        };
        let bad = || OAuthError::new(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client: register again");
        let Ok(Some(client)) = self.store.client(&id).await else { return Err(bad()) };
        match (client.secret_hash, secret) {
            (None, _) => Ok(id),
            (Some(h), Some(s)) if sha256_hex(&s) == h => Ok(id),
            _ => Err(bad()),
        }
    }

    fn issue_tokens(&self, cred: &str, subject: &str, grant_id: &str, generation: i32, now: i64) -> Value {
        let access = self.seal(
            &self.prefixes.access,
            &Claims { k: "a".into(), cred: cred.into(), sub: subject.into(), g: grant_id.into(), exp: now + ACCESS_TTL, ..Default::default() },
        );
        let refresh = self.seal(
            &self.prefixes.refresh,
            &Claims {
                k: "r".into(),
                cred: cred.into(),
                sub: subject.into(),
                g: grant_id.into(),
                n: generation,
                exp: now + REFRESH_TTL,
                ..Default::default()
            },
        );
        json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL,
            "refresh_token": refresh,
            "scope": self.scope,
        })
    }

    /// Exchange an authorization code + PKCE verifier for access and refresh tokens.
    pub async fn exchange_code(&self, client_id: &str, f: &HashMap<String, String>, now: i64) -> Result<Value, OAuthError> {
        let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
        let invalid = |m: &str| OAuthError::new(StatusCode::BAD_REQUEST, "invalid_grant", m);
        let code = get("code");
        let Some(c) = self.open(&self.prefixes.code, "c", code, now) else {
            return Err(invalid("the code is unknown or has expired"));
        };
        if c.cl != client_id || (!get("redirect_uri").is_empty() && get("redirect_uri") != c.ru) {
            return Err(invalid("the code was given to another client or return address"));
        }
        if !verify_pkce_s256(get("code_verifier"), &c.ch) {
            return Err(invalid("code_verifier does not match the code_challenge"));
        }
        if !self.first_use(&sha256_hex(code), now + CODE_TTL, now) {
            return Err(invalid("the code was already used"));
        }
        let grant_id = random_id(&self.prefixes.grant);
        if let Err(e) = self.store.grant_add(&grant_id, client_id, &c.sub, now, now + REFRESH_TTL).await {
            tracing::error!("oauth: grant: {e}");
            return Err(OAuthError::new(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "storage unavailable, try again shortly"));
        }
        Ok(self.issue_tokens(&c.cred, &c.sub, &grant_id, 0, now))
    }

    /// Validate a refresh token and its grant generation. On generation mismatch
    /// (refresh token reuse), deletes the grant.
    pub async fn check_refresh(&self, client_id: &str, refresh_token: &str, now: i64) -> Result<RefreshPending, OAuthError> {
        let invalid = |m: &str| OAuthError::new(StatusCode::BAD_REQUEST, "invalid_grant", m);
        let Some(r) = self.open(&self.prefixes.refresh, "r", refresh_token, now) else {
            return Err(invalid("the refresh token is unknown or has expired"));
        };
        let Ok(row) = self.store.grant(&r.g, now).await else {
            return Err(OAuthError::new(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "storage unavailable, try again shortly"));
        };
        let Some(g) = row else {
            return Err(invalid("this app was disconnected: connect it again"));
        };
        if g.client_id != client_id {
            return Err(invalid("the refresh token was given to another client"));
        }
        if g.generation != r.n {
            // An old refresh token came back: someone else may hold it. End the grant.
            let _ = self.store.grant_delete(&r.g, None).await;
            tracing::warn!("oauth: refresh token used twice; disconnected grant {}", r.g);
            return Err(invalid("this refresh token was already used: connect the app again"));
        }
        Ok(RefreshPending { grant_id: r.g, client_id: g.client_id, cred: r.cred, subject: r.sub, generation: g.generation })
    }

    /// Rotate the grant generation and issue fresh access + refresh tokens.
    pub async fn finish_refresh(&self, pending: &RefreshPending, now: i64) -> Result<Value, OAuthError> {
        match self.store.grant_turn(&pending.grant_id, pending.generation, now, now + REFRESH_TTL).await {
            Ok(true) => Ok(self.issue_tokens(&pending.cred, &pending.subject, &pending.grant_id, pending.generation + 1, now)),
            Ok(false) => Err(OAuthError::new(StatusCode::BAD_REQUEST, "invalid_grant", "this refresh token was already used")),
            Err(_) => Err(OAuthError::new(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "storage unavailable, try again shortly")),
        }
    }

    /// Delete a grant unconditionally (for example after an upstream credential revocation).
    pub async fn revoke_grant(&self, grant_id: &str) -> Result<(), String> {
        let _ = self.store.grant_delete(grant_id, None).await?;
        Ok(())
    }

    /// RFC 7009: either an access or refresh token ends the whole grant.
    pub async fn revoke(&self, h: &HeaderMap, f: &HashMap<String, String>, now: i64) -> Result<(), OAuthError> {
        self.authenticate_client(h, f).await?;
        let t = f.get("token").map(String::as_str).unwrap_or("");
        let g = self
            .open(&self.prefixes.refresh, "r", t, now)
            .or_else(|| self.open(&self.prefixes.access, "a", t, now))
            .map(|c| c.g);
        if let Some(g) = g {
            let _ = self.store.grant_delete(&g, None).await;
        }
        Ok(())
    }

    /// True if `bearer` has this server's access token prefix (valid or not).
    #[must_use]
    pub fn is_access_token(&self, bearer: &str) -> bool {
        bearer.starts_with(&self.prefixes.access)
    }

    /// Verify a bearer access token: `Some(Ok)` if live, `Some(Err(()))` if ours but
    /// expired/revoked, `None` if not issued by this server.
    pub async fn verify_access(&self, bearer: &str, now: i64) -> Option<Result<AccessToken, ()>> {
        if !self.is_access_token(bearer) {
            return None;
        }
        let Some(c) = self.open(&self.prefixes.access, "a", bearer, now) else { return Some(Err(())) };
        match self.store.grant(&c.g, now).await {
            Ok(Some(g)) if g.subject == c.sub => Some(Ok(AccessToken { cred: c.cred, subject: c.sub, grant_id: c.g, exp: c.exp })),
            _ => Some(Err(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_tamper() {
        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct S {
            a: String,
            n: i64,
        }
        let k = derive_key(&[7u8; 32], b"test");
        let s = S { a: "bk_x".into(), n: 42 };
        let t = seal_json(&k, &s);
        assert_eq!(open_json::<S>(&k, &t), Some(S { a: "bk_x".into(), n: 42 }));
        assert_eq!(open_json::<S>(&[8u8; 32], &t), None);
        let mut raw = B64.decode(&t).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        assert_eq!(open_json::<S>(&k, &B64.encode(raw)), None);
        assert_ne!(seal_json(&k, &s), t);
    }

    #[test]
    fn redirects() {
        for ok in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "http://localhost:6274/oauth/callback",
            "http://127.0.0.1:33418/cb",
            "cursor://anysphere.cursor-retrieval/oauth/callback",
        ] {
            assert!(redirect_ok(ok), "{ok}");
        }
        for bad in [
            "http://evil.example/cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "https://a.example/cb#frag",
            "https://user:pw@a.example/cb",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(!redirect_ok(bad), "{bad}");
        }
    }

    #[test]
    fn forms_decode() {
        let f = form(b"grant_type=authorization_code&code=anc_a%2Bb&redirect_uri=https%3A%2F%2Fx.example%2Fcb&n=a+b");
        assert_eq!(f["grant_type"], "authorization_code");
        assert_eq!(f["code"], "anc_a+b");
        assert_eq!(f["redirect_uri"], "https://x.example/cb");
        assert_eq!(f["n"], "a b");
        assert_eq!(pct("a%3Ab"), "a:b");
    }

    #[test]
    fn pkce_shape() {
        // RFC 7636 appendix B.
        let v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let c = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce_s256(v, c));
        assert!(!verify_pkce_s256("short", c));
        assert!(valid_challenge(v));
        assert!(!valid_challenge("short"));
    }

    #[tokio::test]
    async fn full_oauth_flow_with_memory_store() {
        let srv = Server::new("https://mcp.example", "Example", "news", derive_key(&[3u8; 32], b"oauth"), MemoryStore::default());
        let now = 1_700_000_000;
        let reg = srv
            .register(br#"{"client_name":"Test","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"none"}"#, now)
            .await
            .unwrap();
        let client_id = reg["client_id"].as_str().unwrap().to_string();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let mut q = HashMap::new();
        q.insert("client_id".into(), client_id.clone());
        q.insert("redirect_uri".into(), "https://app.example/cb".into());
        q.insert("response_type".into(), "code".into());
        q.insert("code_challenge_method".into(), "S256".into());
        q.insert("code_challenge".into(), challenge.into());
        q.insert("state".into(), "xyz".into());
        let pending = srv.start_authorize(&q, now).await.unwrap();
        assert_eq!(srv.open_authorize_request(&pending.token, now).await.unwrap().client_id, client_id);
        let code = srv.issue_code(&pending, "bk_12345678", "sub_1", now);

        // Exchange code once; replay fails.
        let mut tf = HashMap::new();
        tf.insert("client_id".into(), client_id.clone());
        tf.insert("code".into(), code);
        tf.insert("redirect_uri".into(), "https://app.example/cb".into());
        tf.insert("code_verifier".into(), verifier.into());
        let tok = srv.exchange_code(&client_id, &tf, now).await.unwrap();
        assert!(srv.exchange_code(&client_id, &tf, now).await.is_err());

        let access = tok["access_token"].as_str().unwrap();
        let refresh1 = tok["refresh_token"].as_str().unwrap();
        assert!(srv.is_access_token(access));
        assert_eq!(srv.verify_access(access, now).await.unwrap().unwrap().subject, "sub_1");

        // Rotate refresh token.
        let rp = srv.check_refresh(&client_id, refresh1, now).await.unwrap();
        let tok2 = srv.finish_refresh(&rp, now).await.unwrap();
        let refresh2 = tok2["refresh_token"].as_str().unwrap();
        assert_ne!(refresh1, refresh2);

        // Reusing refresh1 revokes the grant.
        assert!(srv.check_refresh(&client_id, refresh1, now).await.is_err());
        assert_eq!(srv.verify_access(tok2["access_token"].as_str().unwrap(), now).await, Some(Err(())));

        // Revoke cleanly ends a new grant.
        let pending2 = srv.start_authorize(&q, now).await.unwrap();
        let code2 = srv.issue_code(&pending2, "bk_12345678", "sub_1", now);
        tf.insert("code".into(), code2);
        let tok3 = srv.exchange_code(&client_id, &tf, now).await.unwrap();
        let mut rf = HashMap::new();
        rf.insert("client_id".into(), client_id);
        rf.insert("token".into(), tok3["access_token"].as_str().unwrap().into());
        srv.revoke(&HeaderMap::new(), &rf, now).await.unwrap();
        assert_eq!(srv.verify_access(tok3["access_token"].as_str().unwrap(), now).await, Some(Err(())));
    }
}
