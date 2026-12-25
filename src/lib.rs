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
//!
//! Each part is a feature that works without the others.

#[cfg(feature = "guard")]
pub mod guard;
#[cfg(feature = "identity")]
pub mod identity;
#[cfg(feature = "payment")]
pub mod payment;

/// What the async methods of this crate's traits return.
#[cfg(any(feature = "identity", feature = "payment"))]
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Seconds since 1970.
#[cfg(any(feature = "identity", feature = "payment"))]
fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(all(doctest, feature = "http", feature = "guard", feature = "btcpay"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
