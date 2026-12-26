//! Optional Axum integration helpers for [`crate::server::PaymentServer`].

use axum::body::Body;
use axum::http::{Response, StatusCode, header};
use axum::response::IntoResponse;

use crate::core::HeaderMap;
use crate::server::{ChallengeResponse, VerificationOutcome};

/// Converts a [`ChallengeResponse`] into an Axum HTTP `402` response.
#[must_use]
pub fn challenge_into_response(ch: ChallengeResponse) -> Response<Body> {
    build_response(ch.status, &ch.headers, ch.body, &ch.content_type)
}

/// Converts a rejected [`VerificationOutcome`] into an Axum HTTP response.
#[must_use]
pub fn rejection_into_response(
    status: u16,
    headers: &HeaderMap,
    body: Vec<u8>,
    content_type: &str,
) -> Response<Body> {
    build_response(status, headers, body, content_type)
}

/// Converts a [`VerificationOutcome`] into `Ok((receipt, response_headers))` or `Err(Response)`.
pub fn outcome_into_result(
    outcome: VerificationOutcome,
) -> Result<(crate::core::PaymentReceipt, HeaderMap), Response<Body>> {
    match outcome {
        VerificationOutcome::Accepted {
            receipt,
            response_headers,
        } => Ok((receipt, response_headers)),
        VerificationOutcome::Rejected {
            status,
            headers,
            body,
            content_type,
            ..
        } => Err(build_response(status, &headers, body, &content_type)),
    }
}

/// Converts a post-call tip [`VerificationOutcome`] into an Axum HTTP response (`200 OK` JSON receipt
/// on acceptance, or `400`/`402` on rejection).
#[must_use]
pub fn tip_outcome_into_response(outcome: VerificationOutcome) -> Response<Body> {
    match outcome {
        VerificationOutcome::Accepted {
            receipt,
            response_headers,
        } => {
            let body = serde_json::to_vec(&serde_json::json!({
                "status": "settled",
                "receipt": receipt,
            }))
            .unwrap_or_else(|_| b"{}".to_vec());
            build_response(200, &response_headers, body, "application/json")
        }
        VerificationOutcome::Rejected {
            status,
            headers,
            body,
            content_type,
            ..
        } => build_response(status, &headers, body, &content_type),
    }
}

/// Appends [`HeaderMap`] entries onto an existing Axum [`Response`].
pub fn apply_headers_to_response(resp: &mut Response<Body>, headers: &HeaderMap) {
    if let Ok(http_headers) = headers.to_http_headers() {
        for (name, value) in &http_headers {
            resp.headers_mut().append(name, value.clone());
        }
    }
}

/// Renders [`crate::server::PaymentMetrics`] as a Prometheus `text/plain; version=0.0.4` response
/// for `/metrics` scraping.
#[cfg(feature = "metrics")]
#[must_use]
pub fn metrics_into_response(metrics: &crate::server::PaymentMetrics) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(Body::from(metrics.render_prometheus()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn build_response(status: u16, headers: &HeaderMap, body: Vec<u8>, content_type: &str) -> Response<Body> {
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::PAYMENT_REQUIRED);
    let mut builder = Response::builder().status(status_code);
    builder = builder.header(header::CONTENT_TYPE, content_type);
    if let Ok(http_headers) = headers.to_http_headers() {
        for (name, value) in &http_headers {
            builder = builder.header(name, value);
        }
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
