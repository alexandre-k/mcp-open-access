//! Zero-dependency Prometheus metrics registry for `mcp-open-access`.
//!
//! All labels are strictly bounded, low-cardinality strings. High-cardinality
//! context (`request_id`, `keyid`, `agent`, `upstream_host`) belongs in `tracing`
//! events rather than metric labels.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};

const DURATION_BUCKETS_SECS: [f64; 12] = [
    0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

#[derive(Default)]
struct HistogramData {
    buckets: [u64; 13],
    sum: f64,
    count: u64,
}

#[derive(Default)]
struct RegistryInner {
    counters: BTreeMap<(&'static str, &'static str), BTreeMap<String, u64>>,
    histograms: BTreeMap<(&'static str, &'static str), BTreeMap<String, HistogramData>>,
}

/// Thread-safe Prometheus metrics registry.
#[derive(Default)]
pub struct MetricsRegistry {
    inner: Mutex<RegistryInner>,
}

static GLOBAL_METRICS: OnceLock<MetricsRegistry> = OnceLock::new();

/// Returns the process-wide [`MetricsRegistry`].
#[must_use]
pub fn global_metrics() -> &'static MetricsRegistry {
    GLOBAL_METRICS.get_or_init(MetricsRegistry::new)
}

impl MetricsRegistry {
    /// Creates a new isolated [`MetricsRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn inc_counter(&self, name: &'static str, help: &'static str, labels: &[(&str, &str)]) {
        let key = format_labels(labels);
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let series = inner.counters.entry((name, help)).or_default();
        *series.entry(key).or_insert(0) += 1;
    }

    fn observe_histogram(
        &self,
        name: &'static str,
        help: &'static str,
        labels: &[(&str, &str)],
        value_secs: f64,
    ) {
        let key = format_labels(labels);
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let series = inner.histograms.entry((name, help)).or_default();
        let hist = series.entry(key).or_default();
        hist.sum += value_secs.max(0.0);
        hist.count += 1;
        for (idx, bound) in DURATION_BUCKETS_SECS.iter().enumerate() {
            if value_secs <= *bound {
                hist.buckets[idx] += 1;
            }
        }
        hist.buckets[DURATION_BUCKETS_SECS.len()] += 1;
    }

    /// Returns the current value of a counter for the given `name` and `labels`.
    #[must_use]
    pub fn counter_value(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
        let key = format_labels(labels);
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .counters
            .iter()
            .find(|((n, _), _)| *n == name)
            .and_then(|(_, map)| map.get(&key).copied())
            .unwrap_or(0)
    }

    /// Returns the total observation count of a histogram for the given `name` and `labels`.
    #[must_use]
    pub fn histogram_count(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
        let key = format_labels(labels);
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .histograms
            .iter()
            .find(|((n, _), _)| *n == name)
            .and_then(|(_, map)| map.get(&key).map(|h| h.count))
            .unwrap_or(0)
    }

    /// Records an agent signature verification attempt.
    pub fn record_signature_verification(&self, outcome: &str, alg: &str) {
        self.inc_counter(
            "mcp_agent_signature_verifications_total",
            "Total Web Bot Auth agent signature verification checks by outcome and algorithm.",
            &[("outcome", outcome), ("alg", alg)],
        );
    }

    /// Records a secret guard finding or redaction.
    pub fn record_secret_event(&self, direction: &str, action: &str, category: &str) {
        self.inc_counter(
            "mcp_guard_secret_events_total",
            "Total secret guard events by direction, action, and rule category.",
            &[
                ("direction", direction),
                ("action", action),
                ("category", category),
            ],
        );
    }

    /// Records a Unicode/invisible/bidi guard finding or sanitization.
    pub fn record_unicode_event(&self, direction: &str, action: &str, anomaly: &str) {
        self.inc_counter(
            "mcp_guard_unicode_events_total",
            "Total Unicode guard events by direction, action, and anomaly class.",
            &[
                ("direction", direction),
                ("action", action),
                ("anomaly", anomaly),
            ],
        );
    }

    /// Records a strict JSON-RPC parse error in `guard::parse`.
    pub fn record_guard_parse_error(&self, reason: &str) {
        self.inc_counter(
            "mcp_guard_parse_errors_total",
            "Total strict JSON-RPC parse failures by bounded reason.",
            &[("reason", reason)],
        );
    }

    /// Records a payment challenge issued (mandatory 402 or optional tip invitation).
    pub fn record_payment_challenge(&self, mode: &str, protocol: &str) {
        self.inc_counter(
            "mcp_payment_challenges_total",
            "Total payment challenges issued by enforcement mode and protocol.",
            &[("mode", mode), ("protocol", protocol)],
        );
    }

    /// Records a payment or tip redemption attempt.
    pub fn record_payment_redemption(&self, mode: &str, protocol: &str, status: &str) {
        self.inc_counter(
            "mcp_payment_redemptions_total",
            "Total payment redemption attempts by enforcement mode, protocol, and status.",
            &[("mode", mode), ("protocol", protocol), ("status", status)],
        );
    }

    /// Records a payment rejection by protocol and bounded reason.
    pub fn record_payment_rejection(&self, protocol: &str, reason: &str) {
        self.inc_counter(
            "mcp_payment_rejections_total",
            "Total payment rejections by protocol and bounded reason.",
            &[("protocol", protocol), ("reason", reason)],
        );
    }

    /// Records an upstream dependency call duration in seconds.
    pub fn record_upstream_request(
        &self,
        dependency: &str,
        operation: &str,
        outcome: &str,
        duration_secs: f64,
    ) {
        self.observe_histogram(
            "mcp_upstream_request_duration_seconds",
            "Upstream dependency call latency in seconds.",
            &[
                ("dependency", dependency),
                ("operation", operation),
                ("outcome", outcome),
            ],
            duration_secs,
        );
    }

    /// Records an upstream dependency error by failure class.
    pub fn record_upstream_error(&self, dependency: &str, operation: &str, failure_class: &str) {
        self.inc_counter(
            "mcp_upstream_errors_total",
            "Total upstream dependency errors by dependency, operation, and failure class.",
            &[
                ("dependency", dependency),
                ("operation", operation),
                ("failure_class", failure_class),
            ],
        );
    }

    /// Records an MCP request by method, enforcement mode, and protocol.
    pub fn record_mcp_request(&self, mcp_method: &str, mode: &str, protocol: &str) {
        self.inc_counter(
            "mcp_requests_total",
            "Total MCP requests by JSON-RPC method, enforcement mode, and protocol.",
            &[
                ("mcp_method", mcp_method),
                ("mode", mode),
                ("protocol", protocol),
            ],
        );
    }

    /// Records middleware overhead duration in seconds by stage.
    pub fn record_middleware_overhead(&self, stage: &str, duration_secs: f64) {
        self.observe_histogram(
            "mcp_middleware_overhead_seconds",
            "Middleware processing overhead in seconds by stage.",
            &[("stage", stage)],
            duration_secs,
        );
    }

    /// Records a protocol/malformed framing error.
    pub fn record_protocol_error(&self, kind: &str) {
        self.inc_counter(
            "mcp_protocol_errors_total",
            "Total malformed or unsupported protocol errors by kind.",
            &[("kind", kind)],
        );
    }

    /// Renders all metrics in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = String::new();

        for ((name, help), series) in &inner.counters {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            for (labels, count) in series {
                if labels.is_empty() {
                    let _ = writeln!(out, "{name} {count}");
                } else {
                    let _ = writeln!(out, "{name}{{{labels}}} {count}");
                }
            }
        }

        for ((name, help), series) in &inner.histograms {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} histogram");
            for (labels, hist) in series {
                let prefix = if labels.is_empty() {
                    String::new()
                } else {
                    format!("{labels},")
                };
                for (idx, bound) in DURATION_BUCKETS_SECS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "{name}_bucket{{{prefix}le=\"{bound}\"}} {}",
                        hist.buckets[idx]
                    );
                }
                let _ = writeln!(
                    out,
                    "{name}_bucket{{{prefix}le=\"+Inf\"}} {}",
                    hist.buckets[DURATION_BUCKETS_SECS.len()]
                );
                if labels.is_empty() {
                    let _ = writeln!(out, "{name}_sum {:.6}", hist.sum);
                    let _ = writeln!(out, "{name}_count {}", hist.count);
                } else {
                    let _ = writeln!(out, "{name}_sum{{{labels}}} {:.6}", hist.sum);
                    let _ = writeln!(out, "{name}_count{{{labels}}} {}", hist.count);
                }
            }
        }

        out
    }
}

fn format_labels(labels: &[(&str, &str)]) -> String {
    labels
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", escape_label(v)))
        .collect::<Vec<_>>()
        .join(",")
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
