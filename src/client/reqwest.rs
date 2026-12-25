//! Optional `reqwest` HTTP client wrapper with bounded single-retry 402 payment handling.

use std::sync::Arc;

use crate::client::{ClientError, PaymentClient};
use crate::core::{HeaderMap, RequestSnapshot};

/// `reqwest` wrapper that automatically handles HTTP `402` responses via [`PaymentClient`].
///
/// Enforces at most **one** payment retry per request (zero infinite retry loops).
pub struct PayingHttpClient {
    http: reqwest::Client,
    payment: Arc<PaymentClient>,
}

impl PayingHttpClient {
    #[must_use]
    pub fn new(http: reqwest::Client, payment: Arc<PaymentClient>) -> Self {
        Self { http, payment }
    }

    /// Sends a request, and if it receives HTTP `402`, parses challenges, enforces
    /// [`crate::client::SpendingPolicy`], pays, and retries **at most once**.
    pub async fn execute(
        &self,
        method: reqwest::Method,
        url: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        extra_headers: Option<&HeaderMap>,
    ) -> Result<reqwest::Response, PayingHttpError> {
        let mut req_builder = self.http.request(method.clone(), url);
        if let Some(ct) = content_type {
            req_builder = req_builder.header(reqwest::header::CONTENT_TYPE, ct);
        }
        if let Some(ap) = self.payment.accept_payment_header() {
            req_builder = req_builder.header("Accept-Payment", ap);
        }
        if let Some(hdrs) = extra_headers {
            for (k, v) in hdrs.iter() {
                req_builder = req_builder.header(k, v);
            }
        }
        if !body.is_empty() {
            req_builder = req_builder.body(body.clone());
        }

        let resp = req_builder.send().await.map_err(PayingHttpError::Http)?;
        if resp.status() != reqwest::StatusCode::PAYMENT_REQUIRED {
            return Ok(resp);
        }

        let status = resp.status().as_u16();
        let resp_headers = HeaderMap::from_http_headers(resp.headers());
        let resp_body = resp.bytes().await.map_err(PayingHttpError::Http)?;

        let snapshot = RequestSnapshot::new(
            method.as_str(),
            url,
            content_type.map(String::from),
            body.clone(),
        );
        let challenges = self.payment.parse_challenges(status, &resp_headers, &resp_body);
        let selected = self
            .payment
            .select_challenge(&challenges)
            .ok_or(ClientError::NoCompatibleRail)?;
        let pay_headers = self.payment.pay_for_challenge(selected, &snapshot).await?;

        // Bounded single retry with payment proof attached.
        let mut retry_builder = self.http.request(method, url);
        if let Some(ct) = content_type {
            retry_builder = retry_builder.header(reqwest::header::CONTENT_TYPE, ct);
        }
        if let Some(hdrs) = extra_headers {
            for (k, v) in hdrs.iter() {
                retry_builder = retry_builder.header(k, v);
            }
        }
        for (k, v) in pay_headers.iter() {
            retry_builder = retry_builder.header(k, v);
        }
        if !body.is_empty() {
            retry_builder = retry_builder.body(body);
        }
        retry_builder.send().await.map_err(PayingHttpError::Http)
    }
}

/// Errors returned by [`PayingHttpClient::execute`].
#[derive(Debug, thiserror::Error)]
pub enum PayingHttpError {
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("payment error: {0}")]
    Payment(#[from] ClientError),
}
