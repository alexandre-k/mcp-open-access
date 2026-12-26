//! Grafana-ready Prometheus metrics for HTTP 402 and voluntary tip flows.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const LATENCY_BUCKETS_MS: [u64; 10] = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000];

/// Callback hook for reading the current wallet/mint balance in satoshis on `/metrics` scrape.
pub type BalanceHook = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Prometheus-compatible metrics collector for MCP HTTP 402 and voluntary tip payments.
#[derive(Default)]
pub struct PaymentMetrics {
    requests_total: Mutex<BTreeMap<(String, String, String), u64>>,
    tipped_requests_total: AtomicU64,
    untipped_requests_total: AtomicU64,
    sats_received_total: Mutex<BTreeMap<String, u64>>,
    verification_failures_total: Mutex<BTreeMap<String, u64>>,
    latency_buckets: [AtomicU64; 11],
    latency_sum_ms: AtomicU64,
    latency_count: AtomicU64,
    balance_sats: AtomicU64,
    balance_hook: Mutex<Option<BalanceHook>>,
}

impl std::fmt::Debug for PaymentMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentMetrics")
            .field("tipped_requests_total", &self.tipped_requests_total.load(Ordering::Relaxed))
            .field("untipped_requests_total", &self.untipped_requests_total.load(Ordering::Relaxed))
            .field("balance_sats", &self.current_balance_sats())
            .finish_non_exhaustive()
    }
}

impl PaymentMetrics {
    /// Creates a new zeroed [`PaymentMetrics`] instance.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the current balance gauge in satoshis.
    pub fn set_balance_sats(&self, sats: u64) {
        self.balance_sats.store(sats, Ordering::Relaxed);
    }

    /// Registers a dynamic balance gauge callback invoked on each Prometheus scrape.
    pub fn set_balance_hook(&self, hook: BalanceHook) {
        let mut guard = self
            .balance_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(hook);
    }

    /// Returns the current balance gauge value in satoshis.
    #[must_use]
    pub fn current_balance_sats(&self) -> u64 {
        let guard = self
            .balance_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hook) = guard.as_ref() {
            hook()
        } else {
            self.balance_sats.load(Ordering::Relaxed)
        }
    }

    /// Records a processed request with its mode, MCP method, and payment status.
    pub fn record_request(&self, mode: &str, mcp_method: &str, payment_status: &str) {
        let mut map = self
            .requests_total
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (
            mode.to_string(),
            mcp_method.to_string(),
            payment_status.to_string(),
        );
        *map.entry(key).or_insert(0) += 1;

        match payment_status {
            "tipped" => {
                self.tipped_requests_total.fetch_add(1, Ordering::Relaxed);
            }
            "untipped" => {
                self.untipped_requests_total.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Records satoshis received for a given protocol and the settlement latency in milliseconds.
    pub fn record_settlement(&self, protocol: &str, amount_sats: u64, latency_ms: u64) {
        if amount_sats > 0 {
            let mut map = self
                .sats_received_total
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *map.entry(protocol.to_string()).or_insert(0) += amount_sats;
        }
        self.observe_latency_ms(latency_ms);
    }

    /// Records a payment verification or redemption failure for a given protocol.
    pub fn record_verification_failure(&self, protocol: &str) {
        let mut map = self
            .verification_failures_total
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *map.entry(protocol.to_string()).or_insert(0) += 1;
    }

    /// Observes settlement latency in milliseconds into the Prometheus histogram.
    pub fn observe_latency_ms(&self, latency_ms: u64) {
        self.latency_sum_ms.fetch_add(latency_ms, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        for (idx, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if latency_ms <= *bound {
                self.latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.latency_buckets[LATENCY_BUCKETS_MS.len()].fetch_add(1, Ordering::Relaxed);
    }

    /// Renders all metrics in Prometheus text exposition format (`text/plain; version=0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();

        out.push_str("# HELP mcp_payment_requests_total Total MCP requests processed by enforcement mode and payment status.\n");
        out.push_str("# TYPE mcp_payment_requests_total counter\n");
        {
            let map = self
                .requests_total
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for ((mode, method, status), count) in &*map {
                let _ = writeln!(
                    out,
                    "mcp_payment_requests_total{{mode=\"{}\",mcp_method=\"{}\",payment_status=\"{}\"}} {count}",
                    escape_label(mode),
                    escape_label(method),
                    escape_label(status),
                );
            }
        }

        out.push_str("# HELP mcp_payment_tipped_requests_total Total OptionalTip requests that included a valid tip.\n");
        out.push_str("# TYPE mcp_payment_tipped_requests_total counter\n");
        let _ = writeln!(
            out,
            "mcp_payment_tipped_requests_total {}",
            self.tipped_requests_total.load(Ordering::Relaxed)
        );

        out.push_str("# HELP mcp_payment_untipped_requests_total Total OptionalTip requests served without a valid tip.\n");
        out.push_str("# TYPE mcp_payment_untipped_requests_total counter\n");
        let _ = writeln!(
            out,
            "mcp_payment_untipped_requests_total {}",
            self.untipped_requests_total.load(Ordering::Relaxed)
        );

        out.push_str("# HELP mcp_payment_sats_received_total Total satoshis settled by payment protocol.\n");
        out.push_str("# TYPE mcp_payment_sats_received_total counter\n");
        {
            let map = self
                .sats_received_total
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (proto, sats) in &*map {
                let _ = writeln!(
                    out,
                    "mcp_payment_sats_received_total{{protocol=\"{}\"}} {sats}",
                    escape_label(proto),
                );
            }
        }

        out.push_str("# HELP mcp_payment_verification_failures_total Total payment verification failures by protocol.\n");
        out.push_str("# TYPE mcp_payment_verification_failures_total counter\n");
        {
            let map = self
                .verification_failures_total
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (proto, count) in &*map {
                let _ = writeln!(
                    out,
                    "mcp_payment_verification_failures_total{{protocol=\"{}\"}} {count}",
                    escape_label(proto),
                );
            }
        }

        out.push_str("# HELP mcp_payment_settlement_latency_ms Payment settlement latency in milliseconds.\n");
        out.push_str("# TYPE mcp_payment_settlement_latency_ms histogram\n");
        for (idx, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            let count = self.latency_buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "mcp_payment_settlement_latency_ms_bucket{{le=\"{bound}\"}} {count}"
            );
        }
        let inf_count = self.latency_buckets[LATENCY_BUCKETS_MS.len()].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "mcp_payment_settlement_latency_ms_bucket{{le=\"+Inf\"}} {inf_count}"
        );
        let _ = writeln!(
            out,
            "mcp_payment_settlement_latency_ms_sum {}",
            self.latency_sum_ms.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "mcp_payment_settlement_latency_ms_count {}",
            self.latency_count.load(Ordering::Relaxed)
        );

        out.push_str("# HELP mcp_payment_balance_sats Current reported balance in satoshis.\n");
        out.push_str("# TYPE mcp_payment_balance_sats gauge\n");
        let _ = writeln!(out, "mcp_payment_balance_sats {}", self.current_balance_sats());

        out.push_str(&crate::observability::global_metrics().render_prometheus());

        out
    }
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
