# Observability Guide (`mcp-open-access`)

`mcp-open-access` provides zero-overhead, feature-gated Prometheus metrics (`metrics` feature) and structured `tracing` logs designed for Grafana, Prometheus, and Loki.

## 1. Enabling Metrics & Tracing

- **Zero-overhead when disabled:** Without the `metrics` feature, no metrics registry or counters are compiled.
- **Standalone `metrics` feature:** `metrics = []` works with any combination of `identity`, `guard`, and `server` features.

```toml
mcp-open-access = { version = "0.5", features = ["server", "cashu", "axum", "metrics"] }
```

To expose `/metrics` in Axum:
```rust,ignore
use mcp_open_access::server::{axum::metrics_into_response, PaymentMetrics};

// `PaymentMetrics::render_prometheus()` includes both per-gate payment metrics
// and process-wide guard, identity, protocol, and upstream metrics.
let body = metrics_into_response(&metrics);
```

If you use `identity` or `guard` without `server`, call `mcp_open_access::observability::global_metrics().render_prometheus()`.

---

## 2. Prometheus Metrics Reference

All labels are strictly bounded, low-cardinality strings. High-cardinality fields (`request_id`, `agent`, `upstream_host`, `tool_name`) are emitted **only** in structured `tracing` events.

### Security & Guardrails

| Metric | Type | Unit | Labels | Description |
| :--- | :--- | :--- | :--- | :--- |
| `mcp_agent_signature_verifications_total` | Counter | count | `outcome` (`valid`, `invalid`, `missing`, `expired`, `unknown_key`), `alg` (`ed25519`, `other`, `none`) | Web Bot Auth (RFC 9421) signature verification outcomes. |
| `mcp_guard_secret_events_total` | Counter | count | `direction` (`request`, `response`), `action` (`blocked`, `redacted`, `flagged`), `category` | Secret pattern/value detections in `Guard::check` and `Guard::clean`. |
| `mcp_guard_unicode_events_total` | Counter | count | `direction` (`request`, `response`), `action` (`blocked`, `sanitized`, `flagged`), `anomaly` (`bidi`, `invisible`, `control`) | Hidden Unicode, zero-width, tag block, or bidi override detections. |
| `mcp_guard_parse_errors_total` | Counter | count | `reason` (`invalid_utf8`, `duplicate_key`, `malformed_json`) | Strict JSON-RPC parse failures in `guard::parse`. |

### Payment Funnel & Upstream Health

| Metric | Type | Unit | Labels | Description |
| :--- | :--- | :--- | :--- | :--- |
| `mcp_payment_challenges_total` | Counter | count | `mode` (`mandatory`, `optional_tip`), `protocol` | Challenges issued (402 challenges or optional tip invitations). |
| `mcp_payment_redemptions_total` | Counter | count | `mode` (`mandatory`, `optional_tip`), `protocol`, `status` (`settled`, `rejected`) | Payment/tip redemption outcomes. |
| `mcp_payment_rejections_total` | Counter | count | `protocol`, `reason` (`untrusted_mint`, `underpaid`, `double_spend`, `malformed`, `expired`, `upstream_error`, `unit_mismatch`, `lock_mismatch`) | Bounded payment rejection reasons. |
| `mcp_payment_tipped_requests_total` | Counter | count | — | `OptionalTip` requests that included a valid tip. |
| `mcp_payment_untipped_requests_total` | Counter | count | — | `OptionalTip` requests fulfilled without a valid tip. |
| `mcp_payment_sats_received_total` | Counter | sats | `protocol` | Total satoshis settled per protocol. |
| `mcp_payment_verification_failures_total` | Counter | count | `protocol` | Total verification failures per protocol. |
| `mcp_payment_balance_sats` | Gauge | sats | — | Current wallet/mint balance reported via `PaymentMetrics::set_balance_hook`. |
| `mcp_upstream_request_duration_seconds` | Histogram | seconds | `dependency` (`cashu_mint`, `x402_facilitator`, `l402_backend`, `lightning_node`, `key_directory`), `operation`, `outcome` (`ok`, `error`) | Upstream call latency distribution. |
| `mcp_upstream_errors_total` | Counter | count | `dependency`, `operation`, `failure_class` (`timeout`, `transport`, `rejected`, `malformed`) | Upstream dependency failures by class. |

### MCP Traffic & Middleware Overhead

| Metric | Type | Unit | Labels | Description |
| :--- | :--- | :--- | :--- | :--- |
| `mcp_requests_total` | Counter | count | `mcp_method`, `mode` (`mandatory`, `optional_tip`, `open`), `protocol` | MCP requests routed through `McpPaymentGate`. |
| `mcp_middleware_overhead_seconds` | Histogram | seconds | `stage` (`guard`, `identity`, `payment`) | Time spent inside `mcp-open-access` middleware stages. |
| `mcp_protocol_errors_total` | Counter | count | `kind` (`invalid_jsonrpc`, `unsupported_version`, `decode_failed`) | Malformed JSON-RPC or payment header decode errors. |

---

## 3. Example PromQL Queries (Grafana)

### Voluntary Tip Conversion Rate
```promql
sum(rate(mcp_payment_tipped_requests_total[5m]))
/
clamp_min(
  sum(rate(mcp_payment_tipped_requests_total[5m])) + sum(rate(mcp_payment_untipped_requests_total[5m])),
  1
)
```

### Guard Block Rate (Secrets + Hidden Unicode on Requests)
```promql
sum(rate(mcp_guard_secret_events_total{direction="request",action="blocked"}[5m]))
+
sum(rate(mcp_guard_unicode_events_total{direction="request",action="blocked"}[5m]))
```

### p95 Cashu Mint & x402 Facilitator Latency
```promql
histogram_quantile(
  0.95,
  sum by (le, dependency, operation) (
    rate(mcp_upstream_request_duration_seconds_bucket{dependency=~"cashu_mint|x402_facilitator"}[5m])
  )
)
```

### Agent Signature Failure Rate
```promql
sum(rate(mcp_agent_signature_verifications_total{outcome=~"invalid|expired|unknown_key"}[5m]))
/
clamp_min(sum(rate(mcp_agent_signature_verifications_total{outcome!="missing"}[5m])), 1)
```

### p95 Middleware Overhead by Stage
```promql
histogram_quantile(
  0.95,
  sum by (le, stage) (rate(mcp_middleware_overhead_seconds_bucket[5m]))
)
```

---

## 4. Structured `tracing` Fields & Redaction (Loki)

### Redaction Guarantees
`mcp-open-access` **never** logs:
- Raw Cashu tokens (`cashuB...`) or proof secrets
- Lightning preimages or private keys
- L402 macaroons or HMAC root keys
- Matched secret values or raw blocked payloads

### Key Structured Fields
- **MCP Payment Gate (`McpPaymentGate`):** `request_id`, `mcp_method`, `tool_name`, `mode`, `payment_status`, `amount_sats`, `protocol`, `latency_ms`
- **Identity (`Verifier`):** `outcome`, `alg`, `agent` (only when `valid`), `upstream_host`, `failure_class`, `reason`
- **Guard (`Guard` / `guard::parse`):** `direction`, `action`, `category`, `anomaly`, `reason`

### Example LogQL Queries (Loki)
- **All failed payment verifications:**
  ```logql
  {app="mcp-server"} | logfmt | message="mcp payment verification failed" | line_format "{{.request_id}} {{.protocol}} {{.mcp_method}}/{{.tool_name}}"
  ```
- **Blocked secret or Unicode injection attempts:**
  ```logql
  {app="mcp-server"} | logfmt | direction="request" | action="blocked"
  ```
- **Invalid or expired agent signatures:**
  ```logql
  {app="mcp-server"} | logfmt | outcome=~"invalid|expired|unknown_key"
  ```
