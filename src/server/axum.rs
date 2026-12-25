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
