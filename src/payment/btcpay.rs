//! Invoices from a BTCPay Server.

use super::{Invoice, Wallet, WalletError};
use crate::BoxFuture;
use reqwest::header::HeaderValue;
use reqwest::{RequestBuilder, Response};
use ring::rand::SecureRandom;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// How long an invoice can be paid, in minutes.
const MINUTES: i64 = 10;

type Sender = Arc<dyn Fn(RequestBuilder) -> BoxFuture<'static, reqwest::Result<Response>> + Send + Sync>;

/// A store of your own [BTCPay Server](https://btcpayserver.org), so that nobody else
/// holds the money.
///
/// Its API key needs two permissions on that one store, to create and to view
/// invoices. With such a key nobody can move money out.
#[derive(Clone)]
pub struct BtcPay {
    /// `https://btcpay.example/api/v1/stores/<store>`
    store: String,
    key: HeaderValue,
    http: reqwest::Client,
    orders: String,
    sender: Option<Sender>,
}

/// Never the key.
impl std::fmt::Debug for BtcPay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BtcPay").field("store", &self.store).finish_non_exhaustive()
    }
}

/// A setting that can't be right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtcPayError {
    /// The address is not the server's own address.
    Url,
    /// The address is plain http to another machine, which would show the key.
    NotHttps,
    /// A store id has letters and digits only.
    Store,
    /// The key has spaces or line breaks in it.
    Key,
    /// No http client could be made, for example without TLS roots.
    Client,
}

impl std::fmt::Display for BtcPayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Url => "the BTCPay address is the server's own, such as https://btcpay.example",
            Self::NotHttps => "the BTCPay address must be https",
            Self::Store => "the BTCPay store id is letters and digits only",
            Self::Key => "the BTCPay API key has spaces or line breaks in it",
            Self::Client => "no http client could be made for BTCPay",
        })
    }
}

impl std::error::Error for BtcPayError {}

impl BtcPay {
    /// `url` is the server's address, without a path. Plain http is taken only on this
    /// machine or inside a Kubernetes cluster (`….svc.cluster.local`).
    ///
    /// # Errors
    ///
    /// When a setting can't be right. The server itself is not asked.
    pub fn new(url: &str, store: &str, key: &str) -> Result<Self, BtcPayError> {
        let (url, store, key) = (url.trim().trim_end_matches('/'), store.trim(), key.trim());
        let u = reqwest::Url::parse(url).map_err(|_| BtcPayError::Url)?;
        let host = u.host_str().unwrap_or("");
        let near = host == "127.0.0.1" || host == "localhost" || host.ends_with(".svc.cluster.local");
        if u.scheme() != "https" && !(u.scheme() == "http" && near) {
            return Err(BtcPayError::NotHttps);
        }
        if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
            return Err(BtcPayError::Url);
        }
        if store.is_empty() || !store.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(BtcPayError::Store);
        }
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(BtcPayError::Key);
        }
        let mut key = HeaderValue::from_str(&format!("token {key}")).map_err(|_| BtcPayError::Key)?;
        key.set_sensitive(true);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .connect_timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| BtcPayError::Client)?;
        Ok(BtcPay { store: format!("{url}/api/v1/stores/{store}"), key, http, orders: "mcp".into(), sender: None })
    }

    /// What each order id starts with in BTCPay's list: `mcp` unless you say.
    #[must_use]
    pub fn orders(mut self, prefix: &str) -> Self {
        self.orders = prefix.into();
        self
    }

    /// Send each request yourself, for example to log it.
    #[must_use]
    pub fn send_with(mut self, f: impl Fn(RequestBuilder) -> BoxFuture<'static, reqwest::Result<Response>> + Send + Sync + 'static) -> Self {
        self.sender = Some(Arc::new(f));
        self
    }

    async fn call(&self, rb: RequestBuilder) -> Result<Value, WalletError> {
        let rb = rb.header("authorization", self.key.clone());
        let sent = match &self.sender {
            Some(f) => f(rb).await,
            None => rb.send().await,
        };
        let r = sent.map_err(|e| WalletError::down(e.to_string()))?;
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(v);
        }
        let why = format!("HTTP {status} {}", v.to_string().chars().take(200).collect::<String>());
        Err(if status.is_server_error() { WalletError::down(why) } else { WalletError::refused(why) })
    }

    async fn make(&self, sats: u64, memo: &str) -> Result<Invoice, WalletError> {
        let mut order = [0u8; 8];
        ring::rand::SystemRandom::new().fill(&mut order).map_err(|_| WalletError::refused("no random number"))?;
        let made = self
            .call(self.http.post(format!("{}/invoices", self.store)).json(&json!({
                "amount": sats.to_string(), "currency": "SATS",
                "metadata": {"orderId": format!("{}-{}", self.orders, hex::encode(order)), "itemDesc": memo},
                // Lightning alone: no address of the on-chain wallet is used up.
                "checkout": {"paymentMethods": ["BTC-LN"], "expirationMinutes": MINUTES, "lazyPaymentMethods": false, "requiresRefundEmail": false},
            })))
            .await?;
        let id = made["id"].as_str().filter(|i| plain(i)).ok_or_else(|| WalletError::refused("the invoice has no id"))?;
        let methods = self.call(self.http.get(format!("{}/invoices/{id}/payment-methods", self.store))).await?;
        let bolt11 = methods.as_array().into_iter().flatten().find(|m| m["paymentMethodId"] == "BTC-LN").and_then(|m| m["destination"].as_str());
        let bolt11 = bolt11
            .ok_or_else(|| WalletError::refused("the store offers no Lightning for it: connect a Lightning wallet, and set no minimum amount"))?;
        let ends = (crate::now() + MINUTES * 60).min(made["expirationTime"].as_i64().unwrap_or(i64::MAX));
        Ok(Invoice { id: id.into(), bolt11: bolt11.to_ascii_lowercase(), ends })
    }
}

fn plain(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl Wallet for BtcPay {
    fn invoice<'a>(&'a self, sats: u64, memo: &'a str) -> BoxFuture<'a, Result<Invoice, WalletError>> {
        Box::pin(self.make(sats, memo))
    }

    fn settled<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, WalletError>> {
        Box::pin(async move {
            if !plain(id) {
                return Ok(false);
            }
            Ok(self.call(self.http.get(format!("{}/invoices/{id}", self.store))).await?["status"] == "Settled")
        })
    }
}
