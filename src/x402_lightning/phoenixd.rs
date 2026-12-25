//! Invoices from [phoenixd](https://phoenix.acinq.co/server), a Lightning node in one
//! program: testnet3 with `--chain=testnet`, real bitcoin without it.

use super::Node;
use crate::BoxFuture;
use reqwest::{RequestBuilder, Response};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

type Sender = Arc<dyn Fn(RequestBuilder) -> BoxFuture<'static, reqwest::Result<Response>> + Send + Sync>;

/// Your own phoenixd.
///
/// Give it the *limited* password (`http-password-limited-access` in `phoenix.conf`):
/// it makes invoices and can't spend.
#[derive(Clone)]
pub struct Phoenixd {
    url: String,
    password: String,
    http: reqwest::Client,
    sender: Option<Sender>,
}

/// Never the password.
impl std::fmt::Debug for Phoenixd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Phoenixd").field("url", &self.url).finish_non_exhaustive()
    }
}

/// A setting that can't be right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoenixdError {
    /// The address is not the node's own address.
    Url,
    /// The address is plain http to another machine, which would show the password.
    NotHttps,
    /// The password is empty, or has spaces or line breaks in it.
    Password,
    /// No http client could be made, for example without TLS roots.
    Client,
}

impl std::fmt::Display for PhoenixdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Url => "the phoenixd address is the node's own, such as http://127.0.0.1:9740",
            Self::NotHttps => "the phoenixd address must be https, unless it is on this machine or in the cluster",
            Self::Password => "the phoenixd password is empty, or has spaces or line breaks in it",
            Self::Client => "no http client could be made for phoenixd",
        })
    }
}

impl std::error::Error for PhoenixdError {}

impl Phoenixd {
    /// `url` is the node's address, without a path. Plain http is taken only on this
    /// machine or inside a Kubernetes cluster (`….svc.cluster.local`).
    ///
    /// # Errors
    ///
    /// When a setting can't be right. The node itself is not asked.
    pub fn new(url: &str, password: &str) -> Result<Self, PhoenixdError> {
        let (url, password) = (url.trim().trim_end_matches('/'), password.trim());
        let u = reqwest::Url::parse(url).map_err(|_| PhoenixdError::Url)?;
        let host = u.host_str().unwrap_or("");
        let near = host == "127.0.0.1" || host == "localhost" || host.ends_with(".svc.cluster.local");
        if u.scheme() != "https" && !(u.scheme() == "http" && near) {
            return Err(PhoenixdError::NotHttps);
        }
        if u.path() != "/" || u.query().is_some() || u.fragment().is_some() || !u.username().is_empty() || u.password().is_some() {
            return Err(PhoenixdError::Url);
        }
        if password.is_empty() || !password.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(PhoenixdError::Password);
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .connect_timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| PhoenixdError::Client)?;
        Ok(Phoenixd { url: url.into(), password: password.into(), http, sender: None })
    }

    /// Send each request yourself, for example to log it.
    #[must_use]
    pub fn send_with(mut self, f: impl Fn(RequestBuilder) -> BoxFuture<'static, reqwest::Result<Response>> + Send + Sync + 'static) -> Self {
        self.sender = Some(Arc::new(f));
        self
    }

    async fn call(&self, rb: RequestBuilder, field: &str) -> Result<String, String> {
        let rb = rb.basic_auth("", Some(&self.password));
        let r = match &self.sender {
            Some(f) => f(rb).await,
            None => rb.send().await,
        }
        .map_err(|e| e.to_string())?;
        let status = r.status();
        let text = r.text().await.map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        v[field]
            .as_str()
            .filter(|_| status.is_success())
            .map(String::from)
            .ok_or_else(|| format!("HTTP {status} {}", text.chars().take(200).collect::<String>()))
    }
}

impl Node for Phoenixd {
    fn key(&self) -> BoxFuture<'_, Result<String, String>> {
        Box::pin(self.call(self.http.get(format!("{}/getinfo", self.url)), "nodeId"))
    }

    fn invoice<'a>(&'a self, sats: u64, description_hash: &'a [u8; 32], expires: Duration) -> BoxFuture<'a, Result<String, String>> {
        let form =
            [("amountSat", sats.to_string()), ("descriptionHash", hex::encode(description_hash)), ("expirySeconds", expires.as_secs().to_string())];
        Box::pin(self.call(self.http.post(format!("{}/createinvoice", self.url)).form(&form), "serialized"))
    }
}
