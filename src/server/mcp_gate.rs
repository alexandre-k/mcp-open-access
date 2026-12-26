//! MCP-aware HTTP 402 and voluntary tip enforcement gate for [`PaymentServer`].

use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};

use crate::core::{HeaderMap, PaymentReceipt, PaymentTerms, RequestSnapshot, Unit};
#[cfg(feature = "metrics")]
use crate::server::metrics::PaymentMetrics;
use crate::server::{ChallengeResponse, PaymentServer, ServerError, VerificationOutcome};

/// Standardized header indicating voluntary tip availability or settlement status.
pub const HEADER_X_PAYMENT_TIP: &str = "x-payment-tip";

/// Default `_meta` key used to attach voluntary tip metadata to MCP JSON-RPC results.
pub const DEFAULT_TIP_META_KEY: &str = "mcp-open-access/tip";

/// Payment enforcement mode for MCP requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnforcementMode {
    /// Gate configured MCP methods (default: `tools/call`) with HTTP `402` when unpaid.
    #[default]
    Mandatory,
    /// Always fulfill MCP requests with HTTP `200 OK` even when unpaid, while attaching
    /// voluntary tip headers/`_meta` and settling inline or post-call tips.
    OptionalTip,
}

impl EnforcementMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mandatory => "mandatory",
            Self::OptionalTip => "optional_tip",
        }
    }
}

/// Payment status outcome for an evaluated MCP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentStatus {
    /// Method is never gated (e.g. `initialize`, `tools/list`, or not in `gated_methods`).
    Bypassed,
    /// Mandatory mode: payment verified and settled.
    Paid,
    /// Mandatory mode: unpaid or invalid credential; HTTP 402/400 challenge returned.
    Challenged,
    /// OptionalTip mode: inline tip verified and settled.
    Tipped,
    /// OptionalTip mode: no tip provided, or malformed/invalid tip degraded gracefully.
    Untipped,
}

impl PaymentStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bypassed => "bypassed",
            Self::Paid => "paid",
            Self::Challenged => "challenged",
            Self::Tipped => "tipped",
            Self::Untipped => "untipped",
        }
    }
}

/// Configuration for [`McpPaymentGate`].
#[derive(Debug, Clone)]
pub struct McpGateConfig {
    /// Enforcement mode (`Mandatory` or `OptionalTip`).
    pub mode: EnforcementMode,
    /// MCP JSON-RPC methods to gate or invite tips for. Defaults to `["tools/call"]`.
    /// Note: `initialize` and `tools/list` are always bypassed regardless of this list.
    pub gated_methods: Vec<String>,
    /// Payment terms used when issuing challenges or verifying payments/tips.
    pub terms: PaymentTerms,
    /// `_meta` key for attaching tip metadata in JSON-RPC responses.
    pub tip_meta_key: String,
}

impl McpGateConfig {
    /// Creates a [`McpGateConfig`] in [`EnforcementMode::Mandatory`] gating `tools/call`.
    #[must_use]
    pub fn mandatory(terms: PaymentTerms) -> Self {
        Self {
            mode: EnforcementMode::Mandatory,
            gated_methods: vec!["tools/call".to_string()],
            terms,
            tip_meta_key: DEFAULT_TIP_META_KEY.to_string(),
        }
    }

    /// Creates a [`McpGateConfig`] in [`EnforcementMode::OptionalTip`] for `tools/call`.
    #[must_use]
    pub fn optional_tip(terms: PaymentTerms) -> Self {
        Self {
            mode: EnforcementMode::OptionalTip,
            gated_methods: vec!["tools/call".to_string()],
            terms,
            tip_meta_key: DEFAULT_TIP_META_KEY.to_string(),
        }
    }
}

/// Parsed MCP JSON-RPC request metadata (never includes raw credentials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRequestInfo {
    pub request_id: String,
    pub mcp_method: String,
    pub tool_name: Option<String>,
}

impl McpRequestInfo {
    /// Safely parses `request_id`, `method`, and `params.name` from a JSON-RPC body.
    /// Never panics on malformed or non-JSON bodies.
    #[must_use]
    pub fn from_body(body: &[u8]) -> Self {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            #[cfg(feature = "metrics")]
            crate::observability::global_metrics().record_protocol_error("invalid_jsonrpc");
            return Self {
                request_id: "unknown".to_string(),
                mcp_method: "unknown".to_string(),
                tool_name: None,
            };
        };

        let request_id = match val.get("id") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Null) | None => "null".to_string(),
            Some(other) => other.to_string(),
        };

        let mcp_method = val
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();

        let tool_name = if mcp_method == "tools/call" {
            val.get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
        } else {
            None
        };

        Self {
            request_id,
            mcp_method,
            tool_name,
        }
    }

    /// Returns `true` if this method must never be blocked (`initialize` or `tools/list`).
    #[must_use]
    pub fn is_always_bypassed(&self) -> bool {
        matches!(self.mcp_method.as_str(), "initialize" | "tools/list")
    }
}

/// Result of evaluating an MCP HTTP request through [`McpPaymentGate`].
#[derive(Debug, Clone)]
pub enum McpGateOutcome {
    /// Fulfill the MCP request (HTTP 200 OK) and attach `response_headers` / optional `tip_meta`.
    Proceed {
        payment_status: PaymentStatus,
        response_headers: HeaderMap,
        receipt: Option<PaymentReceipt>,
        tip_meta: Option<Value>,
        tip_meta_key: String,
    },
    /// Block the request with an HTTP 402 (or 400) challenge response.
    Challenge(ChallengeResponse),
}

impl McpGateOutcome {
    /// If `Proceed` has `tip_meta`, injects it into `json_rpc_response["result"]["_meta"][tip_meta_key]`
    /// (or `json_rpc_response["_meta"][tip_meta_key]` if `"result"` is absent).
    pub fn apply_tip_meta(&self, json_rpc_response: &mut Value) {
        let Self::Proceed {
            tip_meta: Some(meta_val),
            tip_meta_key,
            ..
        } = self
        else {
            return;
        };
        let target = if json_rpc_response.get("result").is_some_and(Value::is_object) {
            &mut json_rpc_response["result"]
        } else if json_rpc_response.is_object() {
            json_rpc_response
        } else {
            return;
        };
        if !target.get("_meta").is_some_and(Value::is_object) {
            target["_meta"] = json!({});
        }
        if let Some(obj) = target.get_mut("_meta").and_then(Value::as_object_mut) {
            obj.insert(tip_meta_key.clone(), meta_val.clone());
        }
    }
}

/// MCP-aware gate wrapping [`PaymentServer`] with Mandatory / OptionalTip modes,
/// post-call tip submission, structured `tracing`, and optional Prometheus metrics.
pub struct McpPaymentGate {
    server: Arc<PaymentServer>,
    config: McpGateConfig,
    #[cfg(feature = "metrics")]
    metrics: Arc<PaymentMetrics>,
}

impl McpPaymentGate {
    /// Creates a new [`McpPaymentGate`].
    #[must_use]
    pub fn new(server: Arc<PaymentServer>, config: McpGateConfig) -> Self {
        Self {
            server,
            config,
            #[cfg(feature = "metrics")]
            metrics: Arc::new(PaymentMetrics::new()),
        }
    }

    /// Creates a new [`McpPaymentGate`] with a shared [`PaymentMetrics`] collector.
    #[cfg(feature = "metrics")]
    #[must_use]
    pub fn with_metrics(
        server: Arc<PaymentServer>,
        config: McpGateConfig,
        metrics: Arc<PaymentMetrics>,
    ) -> Self {
        Self {
            server,
            config,
            metrics,
        }
    }

    /// Returns a reference to the underlying [`PaymentServer`].
    #[must_use]
    pub fn server(&self) -> &PaymentServer {
        &self.server
    }

    /// Returns the gate configuration.
    #[must_use]
    pub fn config(&self) -> &McpGateConfig {
        &self.config
    }

    /// Returns the shared [`PaymentMetrics`] collector.
    #[cfg(feature = "metrics")]
    #[must_use]
    pub fn metrics(&self) -> &Arc<PaymentMetrics> {
        &self.metrics
    }

    fn is_method_gated(&self, info: &McpRequestInfo) -> bool {
        if info.is_always_bypassed() {
            return false;
        }
        self.config
            .gated_methods
            .iter()
            .any(|m| m == info.mcp_method.as_str())
    }

    /// Evaluates an incoming MCP HTTP request according to [`EnforcementMode`].
    pub async fn evaluate(
        &self,
        request: &RequestSnapshot,
        headers: &HeaderMap,
    ) -> Result<McpGateOutcome, ServerError> {
        let start = Instant::now();
        let info = McpRequestInfo::from_body(&request.body);
        let mode_str = self.config.mode.as_str();

        if !self.is_method_gated(&info) {
            let latency_ms = start.elapsed().as_millis() as u64;
            self.emit_observability(&info, mode_str, PaymentStatus::Bypassed, 0, "none", latency_ms, false);
            return Ok(McpGateOutcome::Proceed {
                payment_status: PaymentStatus::Bypassed,
                response_headers: HeaderMap::new(),
                receipt: None,
                tip_meta: None,
                tip_meta_key: self.config.tip_meta_key.clone(),
            });
        }

        match self.config.mode {
            EnforcementMode::Mandatory => self.evaluate_mandatory(request, headers, &info, start).await,
            EnforcementMode::OptionalTip => self.evaluate_optional_tip(request, headers, &info, start).await,
        }
    }

    async fn evaluate_mandatory(
        &self,
        request: &RequestSnapshot,
        headers: &HeaderMap,
        info: &McpRequestInfo,
        start: Instant,
    ) -> Result<McpGateOutcome, ServerError> {
        let mode_str = EnforcementMode::Mandatory.as_str();
        let Some(cred) = self.server.extract_credential(headers) else {
            let ch = self.server.issue_challenge(request, &self.config.terms).await?;
            let latency_ms = start.elapsed().as_millis() as u64;
            self.emit_observability(info, mode_str, PaymentStatus::Challenged, 0, "none", latency_ms, false);
            return Ok(McpGateOutcome::Challenge(ch));
        };
        let cred_proto = cred.protocol.to_string();

        match self.server.verify_and_settle(request, headers, &self.config.terms).await? {
            VerificationOutcome::Accepted {
                receipt,
                response_headers,
            } => {
                let latency_ms = start.elapsed().as_millis() as u64;
                let sats = receipt_sats(&receipt);
                let proto = receipt.protocol.to_string();
                self.emit_observability(info, mode_str, PaymentStatus::Paid, sats, &proto, latency_ms, false);
                Ok(McpGateOutcome::Proceed {
                    payment_status: PaymentStatus::Paid,
                    response_headers,
                    receipt: Some(receipt),
                    tip_meta: None,
                    tip_meta_key: self.config.tip_meta_key.clone(),
                })
            }
            VerificationOutcome::Rejected {
                status,
                headers,
                body,
                content_type,
                ..
            } => {
                let latency_ms = start.elapsed().as_millis() as u64;
                self.emit_observability(info, mode_str, PaymentStatus::Challenged, 0, &cred_proto, latency_ms, true);
                Ok(McpGateOutcome::Challenge(ChallengeResponse {
                    status,
                    headers,
                    body,
                    content_type,
                }))
            }
        }
    }

    async fn evaluate_optional_tip(
        &self,
        request: &RequestSnapshot,
        headers: &HeaderMap,
        info: &McpRequestInfo,
        start: Instant,
    ) -> Result<McpGateOutcome, ServerError> {
        let mode_str = EnforcementMode::OptionalTip.as_str();

        // If a credential is present, attempt inline tip redemption; never fail the request on error.
        if let Some(cred) = self.server.extract_credential(headers) {
            let cred_proto = cred.protocol.to_string();
            match self.server.verify_and_settle(request, headers, &self.config.terms).await {
                Ok(VerificationOutcome::Accepted {
                    receipt,
                    mut response_headers,
                }) => {
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let sats = receipt_sats(&receipt);
                    let proto = receipt.protocol.to_string();
                    response_headers.insert(HEADER_X_PAYMENT_TIP, "settled");
                    let tip_meta = json!({
                        "status": "tipped",
                        "protocol": proto,
                        "amount_sats": sats,
                        "reference": receipt.reference,
                    });
                    self.emit_observability(info, mode_str, PaymentStatus::Tipped, sats, &proto, latency_ms, false);
                    return Ok(McpGateOutcome::Proceed {
                        payment_status: PaymentStatus::Tipped,
                        response_headers,
                        receipt: Some(receipt),
                        tip_meta: Some(tip_meta),
                        tip_meta_key: self.config.tip_meta_key.clone(),
                    });
                }
                Ok(VerificationOutcome::Rejected { .. }) | Err(_) => {
                    let latency_ms = start.elapsed().as_millis() as u64;
                    self.emit_observability(info, mode_str, PaymentStatus::Untipped, 0, &cred_proto, latency_ms, true);
                    let mut resp_headers = HeaderMap::new();
                    resp_headers.insert(HEADER_X_PAYMENT_TIP, "optional");
                    if let Ok(ch) = self.server.issue_challenge(request, &self.config.terms).await {
                        merge_challenge_headers(&mut resp_headers, &ch.headers);
                    }
                    return Ok(McpGateOutcome::Proceed {
                        payment_status: PaymentStatus::Untipped,
                        response_headers: resp_headers,
                        receipt: None,
                        tip_meta: Some(json!({
                            "status": "untipped",
                            "note": "tip credential could not be verified; request fulfilled without payment",
                        })),
                        tip_meta_key: self.config.tip_meta_key.clone(),
                    });
                }
            }
        }

        // No inline credential: attach voluntary tip challenge headers & _meta and proceed with 200 OK.
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(HEADER_X_PAYMENT_TIP, "optional");
        let mut protocols_summary = Value::Null;
        if let Ok(ch) = self.server.issue_challenge(request, &self.config.terms).await {
            merge_challenge_headers(&mut resp_headers, &ch.headers);
            if let Ok(body_json) = serde_json::from_slice::<Value>(&ch.body)
                && let Some(p) = body_json.get("protocols")
            {
                protocols_summary = p.clone();
            }
        }
        let tip_meta = json!({
            "status": "optional",
            "amount": self.config.terms.amount.value(),
            "unit": self.config.terms.unit.as_str(),
            "protocols": protocols_summary,
        });

        let latency_ms = start.elapsed().as_millis() as u64;
        self.emit_observability(info, mode_str, PaymentStatus::Untipped, 0, "none", latency_ms, false);
        Ok(McpGateOutcome::Proceed {
            payment_status: PaymentStatus::Untipped,
            response_headers: resp_headers,
            receipt: None,
            tip_meta: Some(tip_meta),
            tip_meta_key: self.config.tip_meta_key.clone(),
        })
    }

    /// Post-call tip submission endpoint handler (e.g. `POST /tip`).
    ///
    /// Verifies and settles the submitted tip atomically via [`PaymentServer::verify_and_settle`]
    /// and [`crate::protocols::ReplayStore`], preventing double-spends.
    pub async fn submit_tip(
        &self,
        request: &RequestSnapshot,
        headers: &HeaderMap,
    ) -> Result<VerificationOutcome, ServerError> {
        let start = Instant::now();
        let info = McpRequestInfo {
            request_id: "post_call_tip".to_string(),
            mcp_method: "tip/submit".to_string(),
            tool_name: None,
        };
        let cred_proto = self
            .server
            .extract_credential(headers)
            .map_or_else(|| "none".to_string(), |c| c.protocol.to_string());

        let outcome = self
            .server
            .verify_and_settle(request, headers, &self.config.terms)
            .await?;
        let latency_ms = start.elapsed().as_millis() as u64;

        match &outcome {
            VerificationOutcome::Accepted { receipt, .. } => {
                let sats = receipt_sats(receipt);
                let proto = receipt.protocol.to_string();
                self.emit_observability(
                    &info,
                    self.config.mode.as_str(),
                    PaymentStatus::Tipped,
                    sats,
                    &proto,
                    latency_ms,
                    false,
                );
            }
            VerificationOutcome::Rejected { .. } => {
                self.emit_observability(
                    &info,
                    self.config.mode.as_str(),
                    PaymentStatus::Untipped,
                    0,
                    &cred_proto,
                    latency_ms,
                    true,
                );
            }
        }
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_observability(
        &self,
        info: &McpRequestInfo,
        mode: &str,
        status: PaymentStatus,
        amount_sats: u64,
        protocol: &str,
        latency_ms: u64,
        verification_failed: bool,
    ) {
        let tool_name = info.tool_name.as_deref().unwrap_or("");
        if verification_failed {
            tracing::warn!(
                request_id = %info.request_id,
                mcp_method = %info.mcp_method,
                tool_name = %tool_name,
                mode = %mode,
                payment_status = %status.as_str(),
                amount_sats = amount_sats,
                protocol = %protocol,
                latency_ms = latency_ms,
                "mcp payment verification failed"
            );
        } else {
            tracing::info!(
                request_id = %info.request_id,
                mcp_method = %info.mcp_method,
                tool_name = %tool_name,
                mode = %mode,
                payment_status = %status.as_str(),
                amount_sats = amount_sats,
                protocol = %protocol,
                latency_ms = latency_ms,
                "mcp payment evaluated"
            );
        }

        #[cfg(feature = "metrics")]
        {
            self.metrics
                .record_request(mode, &info.mcp_method, status.as_str());
            if matches!(status, PaymentStatus::Paid | PaymentStatus::Tipped) {
                self.metrics.record_settlement(protocol, amount_sats, latency_ms);
            }
            if verification_failed {
                self.metrics.record_verification_failure(protocol);
            }

            let gm = crate::observability::global_metrics();
            let req_mode = if status == PaymentStatus::Bypassed {
                "open"
            } else {
                mode
            };
            gm.record_mcp_request(&info.mcp_method, req_mode, protocol);
            gm.record_middleware_overhead("payment", (latency_ms as f64) / 1000.0);
            match status {
                PaymentStatus::Challenged if !verification_failed => {
                    gm.record_payment_challenge(mode, protocol);
                }
                PaymentStatus::Challenged => {
                    gm.record_payment_redemption(mode, protocol, "rejected");
                }
                PaymentStatus::Paid | PaymentStatus::Tipped => {
                    gm.record_payment_redemption(mode, protocol, "settled");
                }
                PaymentStatus::Untipped if verification_failed => {
                    gm.record_payment_redemption(mode, protocol, "rejected");
                }
                PaymentStatus::Untipped => {
                    gm.record_payment_challenge(mode, protocol);
                }
                PaymentStatus::Bypassed => {}
            }
        }
    }
}

fn receipt_sats(receipt: &PaymentReceipt) -> u64 {
    match (&receipt.amount, &receipt.unit) {
        (Some(amt), Some(Unit::Sat)) => amt.value(),
        (Some(amt), Some(Unit::Msat)) => crate::core::Amount::msat_to_sats_ceil(amt.value()),
        _ => 0,
    }
}

fn merge_challenge_headers(dest: &mut HeaderMap, src: &HeaderMap) {
    for (k, v) in src.iter() {
        if k == "cache-control" {
            continue;
        }
        if k == "www-authenticate" {
            dest.append(k, v);
        } else {
            dest.insert(k, v);
        }
    }
}
