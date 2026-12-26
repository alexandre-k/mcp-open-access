//! Keep an MCP server open to every agent, safely.
//!
//! An open server answers agents it has never heard of. This crate helps it do so
//! without shutting anyone out:
//!
//! - [`identity`] says who signed a request, for agents that do (Web Bot Auth).
//!   An unsigned request, or a bad signature, is an anonymous caller and not an error.
//! - [`guard`] refuses text with hidden characters or keys before a tool stores it,
//!   and takes both out of what the server answers.
//! - [`payment`] lets each tool be free up to a limit you set, or without one, and
//!   asks agents to pay over Lightning to go past it.
//! - [`x402`] lists optional USDC per-call prices (x402 v2) without refusing
//!   callers that have no wallet.
//! - [`x402_lightning`] sells tool calls for bitcoin over Lightning (x402 v2, `exact` on
//!   `lnbtc`), on testnet3 or mainnet, and checks such a demand for the agent that pays.
//! - [`oauth`] provides an OAuth 2.1 authorization server core (DCR, PKCE S256,
//!   rotating refresh tokens) and AES-256-GCM sealed JSON tokens.
//! - [`bots`] redirects automated scrapers on HTML/JSON routes to `/mcp`.
//! - [`core`], [`protocols`], [`server`], [`client`], and [`mcp`] provide a
//!   standalone, multi-protocol HTTP 402 (`Payment Required`) library supporting
//!   **x402** (v2 + v1 compat), **L402**, **MPP** (`draft-httpauth-payment-01`),
//!   and **Cashu** (NUT-24), gated by role (`server`, `client`), protocol
//!   (`x402`, `l402`, `mpp`, `cashu`), observability (`metrics`), and adapter
//!   (`mcp`, `axum`, `reqwest`) features. [`server::McpPaymentGate`] adds
//!   MCP-aware `Mandatory` (`402`) and non-blocking `OptionalTip` enforcement.
//!
//! Each part is a feature that works without the others.

#[cfg(feature = "bots")]
pub mod bots;
#[cfg(feature = "metrics")]
pub mod observability;
#[cfg(feature = "guard")]
pub mod guard;
#[cfg(feature = "identity")]
pub mod identity;
#[cfg(feature = "oauth")]
pub mod oauth;
#[cfg(feature = "payment")]
pub mod payment;
#[cfg(feature = "x402")]
pub mod x402;
#[cfg(feature = "x402-lightning")]
pub mod x402_lightning;

#[cfg(any(feature = "server", feature = "client"))]
pub mod core;
#[cfg(any(feature = "server", feature = "client"))]
pub mod protocols;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "client")]
pub mod client;
#[cfg(all(feature = "mcp", any(feature = "server", feature = "client")))]
pub mod mcp;

/// What the async methods of this crate's traits return.
#[cfg(any(feature = "identity", feature = "payment", feature = "x402", feature = "x402-lightning", feature = "oauth", feature = "server", feature = "client"))]
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Seconds since 1970.
#[cfg(any(feature = "identity", feature = "payment", feature = "x402", feature = "x402-lightning", feature = "oauth", feature = "server", feature = "client"))]
pub(crate) fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Whether the caller's `Accept-Payment` names this method and intent, such as
/// `lightning/charge` or `x402/exact`: the header of draft-httpauth-payment, with
/// `q=0` for "no". A bare `*/*` doesn't count, since it says nothing about this method.
#[cfg(any(feature = "payment", feature = "x402"))]
#[must_use]
pub fn accepts(headers: &http::HeaderMap, method: &str, intent: &str) -> bool {
    headers.get_all("accept-payment").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).any(|r| {
        let mut p = r.split(';').map(str::trim);
        let name = p.next().unwrap_or("").to_ascii_lowercase();
        let q = p.find_map(|x| x.strip_prefix("q=").or_else(|| x.strip_prefix("Q="))).map_or(Some(1.0), |q| q.parse::<f32>().ok());
        name.split_once('/').is_some_and(|(m, i)| m == method && (i == intent || i == "*")) && q.is_some_and(|q| q > 0.0)
    })
}

#[cfg(all(doctest, feature = "http", feature = "guard", feature = "btcpay"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

#[cfg(all(test, feature = "server", feature = "client", feature = "l402", feature = "mpp", feature = "cashu", feature = "mcp"))]
mod tests_402;
