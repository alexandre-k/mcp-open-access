//! Reading agents' keys with reqwest, from public addresses only.

use super::{BoxFuture, Document, Fetch, is_public};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Finds only public addresses: a name that leads to a private one is refused, however
/// it got there. Give it to your own client with `dns_resolver`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PublicResolver;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let all = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public: Vec<SocketAddr> = all.filter(|a| is_public(a.ip())).collect();
            if public.is_empty() {
                return Err("the name leads to no public address".into());
            }
            Ok(Box::new(public.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// A [`Fetch`] that reads public https addresses, follows no redirect and waits at most
/// five seconds.
#[derive(Debug, Clone)]
pub struct PublicHttp(reqwest::Client);

impl PublicHttp {
    /// # Errors
    ///
    /// When the client can't be built, for example without TLS roots.
    pub fn new() -> Result<Self, reqwest::Error> {
        Ok(PublicHttp(
            reqwest::Client::builder()
                .dns_resolver(Arc::new(PublicResolver))
                // A proxy would look names up itself, past the resolver above.
                .no_proxy()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .user_agent(concat!("mcp-open-access/", env!("CARGO_PKG_VERSION")))
                .build()?,
        ))
    }
}

impl Fetch for PublicHttp {
    fn get<'a>(&'a self, url: &'a str, max: usize) -> BoxFuture<'a, Result<Document, String>> {
        Box::pin(async move {
            // An address given as a number never reaches the resolver.
            let u = url::Url::parse(url).map_err(|e| e.to_string())?;
            let private = match u.host() {
                Some(url::Host::Ipv4(ip)) => !is_public(ip.into()),
                Some(url::Host::Ipv6(ip)) => !is_public(ip.into()),
                Some(url::Host::Domain(_)) => false,
                None => true,
            };
            if private {
                return Err("a private address".into());
            }
            let mut r = self.0.get(u).send().await.map_err(|e| e.to_string())?;
            if r.status() != reqwest::StatusCode::OK {
                return Err(format!("HTTP {}", r.status().as_u16()));
            }
            let content_type = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let mut body: Vec<u8> = vec![];
            while let Some(c) = r.chunk().await.map_err(|e| e.to_string())? {
                if body.len() + c.len() > max {
                    return Err("too large".into());
                }
                body.extend_from_slice(&c);
            }
            Ok(Document { content_type, body })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn private_addresses_are_never_reached() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let reached = tokio::spawn(async move { l.accept().await.is_ok() });
        let http = PublicHttp::new().unwrap();
        for host in ["127.0.0.1", "localhost", "[::1]", "[::ffff:127.0.0.1]"] {
            assert!(http.get(&format!("https://{host}:{port}/"), 1_000).await.is_err(), "{host}");
        }
        tokio::task::yield_now().await;
        assert!(!reached.is_finished(), "a connection was made");
    }
}
