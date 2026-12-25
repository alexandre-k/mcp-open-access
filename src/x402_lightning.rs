//! x402 over Bitcoin Lightning: version 2's `exact` scheme on `lnbtc`, for MCP tools
//! (<https://github.com/x402-foundation/x402>, `specs/schemes/exact/scheme_exact_lnbtc.md`).
//!
//! The server answers a call with x402's "payment required" and a fresh invoice. The
//! invoice carries a hash of that very call, signed by the server's own node, so it
//! can't be used for another call or swapped for someone else's. The agent pays it with
//! any wallet that gives back the preimage, and sends the preimage with the same call.
//!
//! [`Seller`] is the server's side, and its own facilitator: checking a proof needs no
//! third party, only a lasting list of those already used ([`Used`]). [`quote`] is the
//! agent's side: it checks everything the scheme asks for before anyone pays.
//!
//! One word, [`Network`], decides between test money and real money. A test invoice is
//! never taken for a real one, nor the other way round.
//!
//! The node has to be the server's own: with a shared one, another of its users could
//! make an invoice under the same key and pay it to themselves.

use crate::{BoxFuture, now};
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef, Currency};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

#[cfg(feature = "phoenixd")]
mod phoenixd;
#[cfg(feature = "phoenixd")]
pub use phoenixd::{Phoenixd, PhoenixdError};

const PROFILE: &str = "mcp:1";
const DOMAIN: &str = "x402:exact:lnbtc:bolt11:mcp:1";
/// How long an invoice can be paid, in seconds.
const TIMEOUT: i64 = 600;
/// How far two clocks may be apart, in seconds.
const SKEW: i64 = 60;
/// A used proof is remembered at least this long after it stopped being good.
const REMEMBER: i64 = 3_600;
/// Invoices in ten minutes: for one caller, and for all of them.
const EACH: u32 = 10;
const ALL: u32 = 200;
/// Where a payment and its receipt travel in `_meta`.
pub const PAYMENT: &str = "x402/payment";
pub const RECEIPT: &str = "x402/payment-response";

/// Which bitcoin is asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Network {
    /// Test money, on testnet3.
    #[default]
    Testnet3,
    /// Real money.
    Mainnet,
}

impl Network {
    /// `testnet3` (or `testnet`), `mainnet`, or the scheme's own name of either.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "testnet3" | "testnet" => Some(Self::Testnet3),
            "mainnet" => Some(Self::Mainnet),
            id => [Self::Testnet3, Self::Mainnet].into_iter().find(|n| n.id() == id),
        }
    }

    /// The name on the wire: `lnbtc:` and the start of the chain's first block hash.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Testnet3 => "lnbtc:000000000933ea01ad0ee984209779ba",
            Self::Mainnet => "lnbtc:000000000019d6689c085ae165831e93",
        }
    }

    fn currency(self) -> Currency {
        match self {
            Self::Testnet3 => Currency::BitcoinTestnet,
            Self::Mainnet => Currency::Bitcoin,
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Testnet3 => "testnet3",
            Self::Mainnet => "mainnet",
        })
    }
}

/// The hash that ties an invoice to one tool call: the server, the tool and its
/// arguments, in the scheme's `mcp:1` form. `None` when the arguments are not an object.
#[must_use]
pub fn request_hash(server: &str, tool: &str, arguments: Option<&Value>) -> Option<[u8; 32]> {
    let arguments = match arguments {
        None => json!({}),
        Some(a) => a.is_object().then(|| a.clone())?,
    };
    let call = json!({"domain": DOMAIN, "server": server, "method": "tools/call", "name": tool, "arguments": arguments, "metadata": []});
    Some(Sha256::digest(serde_json_canonicalizer::to_vec(&call).ok()?).into())
}

/// What an invoice has to say.
struct Terms<'a> {
    network: Network,
    msat: u64,
    pay_to: &'a str,
    timeout: i64,
    request: [u8; 32],
}

struct Invoice {
    hash: [u8; 32],
    /// When it can no longer be paid.
    ends: i64,
}

/// Read an invoice, its signature included, and hold it against the terms. An `Err` is
/// the scheme's own word for what is wrong.
fn read(bolt11: &str, t: &Terms, now: i64) -> Result<Invoice, &'static str> {
    let i: Bolt11Invoice = bolt11.parse().map_err(|_| "invalid_exact_lnbtc_invoice_decode_failed")?;
    let Bolt11InvoiceDescriptionRef::Hash(h) = i.description() else { return Err("invalid_exact_lnbtc_invoice_description") };
    if h.0[..] != t.request {
        return Err("invalid_exact_lnbtc_invoice_request_mismatch");
    }
    if i.get_payee_pub_key().to_string() != t.pay_to {
        return Err("invalid_exact_lnbtc_invoice_payee_mismatch");
    }
    if i.currency() != t.network.currency() {
        return Err("invalid_exact_lnbtc_invoice_currency_mismatch");
    }
    if i.amount_milli_satoshis() != Some(t.msat) {
        return Err("invalid_exact_lnbtc_invoice_amount_mismatch");
    }
    let seconds = |d: Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    let (created, expiry) = (seconds(i.duration_since_epoch()), seconds(i.expiry_time()));
    if expiry != t.timeout {
        return Err("invalid_exact_lnbtc_invoice_expiry_mismatch");
    }
    if created > now.saturating_add(SKEW) {
        return Err("invalid_exact_lnbtc_invoice_created_in_future");
    }
    Ok(Invoice { hash: *i.payment_hash().as_ref(), ends: created.saturating_add(expiry) })
}

/// 64 small hex digits as 32 bytes, and nothing else.
fn bytes32(s: &str) -> Option<[u8; 32]> {
    let small = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    hex::decode(s).ok().filter(|_| small)?.try_into().ok()
}

/// A positive whole number, written plainly.
fn whole(v: &Value) -> Option<u64> {
    let s = v.as_str().filter(|s| s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0'))?;
    s.parse().ok()
}

// ---------------------------------------------------------------- the server's side

/// The server's own Lightning node, which makes the invoices. [`Phoenixd`] is one.
///
/// An `Err` is for the log.
pub trait Node: Send + Sync {
    /// The node's public key, as 66 hex digits.
    fn key(&self) -> BoxFuture<'_, Result<String, String>>;
    /// A new invoice for this many satoshis, which carries this description hash and no
    /// description, and can be paid for exactly `expires`.
    fn invoice<'a>(&'a self, sats: u64, description_hash: &'a [u8; 32], expires: Duration) -> BoxFuture<'a, Result<String, String>>;
}

/// A payment whose proof is good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// The payment hash, as hex.
    pub hash: String,
    pub network: Network,
    pub sats: u64,
    pub tool: String,
    /// It has to be remembered until then, in seconds since 1970, or it could be used again.
    pub until: i64,
}

/// Where used proofs are kept, so that each counts once.
///
/// It has to last through a restart and be shared by every server that takes payments
/// for the same node: a database table with the network and the hash as its key.
pub trait Used: Send + Sync {
    /// Keep this payment, in one step. False when it was there already. An `Err` is for
    /// the log: the caller is told to send the same proof again.
    fn claim<'a>(&'a self, payment: &'a Settled) -> BoxFuture<'a, Result<bool, String>>;
}

/// Used proofs in memory: for tests alone, since a restart forgets them.
#[derive(Debug, Default)]
pub struct MemoryUsed(Mutex<HashMap<String, i64>>);

impl Used for MemoryUsed {
    fn claim<'a>(&'a self, p: &'a Settled) -> BoxFuture<'a, Result<bool, String>> {
        let new = lock(&self.0).insert(format!("{}:{}", p.network.id(), p.hash), p.until).is_none();
        Box::pin(async move { Ok(new) })
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One call to a tool that is paid for.
#[derive(Debug, Clone, Copy)]
pub struct Sale<'a> {
    /// Who is limited when too many invoices are asked for: an address you can trust.
    pub caller: &'a str,
    pub tool: &'a str,
    /// What is bought, in a few words.
    pub description: &'a str,
    /// Said to an agent that has not paid.
    pub message: &'a str,
    pub sats: u64,
    /// `params.arguments` as sent, before defaults: `None` when there are none.
    pub arguments: Option<&'a Value>,
    /// `params._meta`, or null.
    pub meta: &'a Value,
}

/// Whether a call goes on.
#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    /// Paid: do what was bought, and put `receipt` in the reply's `_meta` under [`RECEIPT`].
    Go { payment: Settled, receipt: Value },
    /// Don't: answer with this tool result.
    Stop(Value),
}

/// Sells tool calls over Lightning. Make one and keep it.
pub struct Seller {
    /// This server's public MCP address, which every invoice is tied to.
    server: String,
    network: Network,
    node: Box<dyn Node>,
    used: Box<dyn Used>,
    key: Mutex<Option<String>>,
    /// Since when, and how many invoices each caller has had. The empty name is everyone.
    made: Mutex<(i64, HashMap<String, u32>)>,
}

impl std::fmt::Debug for Seller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Seller").field("server", &self.server).field("network", &self.network).finish_non_exhaustive()
    }
}

impl Seller {
    /// `server` is the public address agents connect to, path included, such as
    /// `https://mcp.example/mcp`. From your settings, never from the `Host` header.
    pub fn new(server: &str, network: Network, node: impl Node + 'static, used: impl Used + 'static) -> Self {
        Seller { server: server.into(), network, node: Box::new(node), used: Box::new(used), key: Mutex::default(), made: Mutex::default() }
    }

    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// What to put in a priced tool's `_meta.x402` in `tools/list`: the usual price and
    /// where it is paid. The invoice itself comes with the call.
    #[must_use]
    pub fn price(&self, sats: u64) -> Value {
        json!({"x402Version": 2, "scheme": "exact", "network": self.network.id(), "asset": "BTC", "amount": (sats * 1000).to_string()})
    }

    /// The node's key, asked for once.
    async fn key(&self) -> Result<String, String> {
        if let Some(k) = lock(&self.key).clone() {
            return Ok(k);
        }
        let k = self.node.key().await?.to_ascii_lowercase();
        if k.len() != 66 || !k.starts_with("02") && !k.starts_with("03") || hex::decode(&k).is_err() {
            return Err("the node's key is not a public key".into());
        }
        *lock(&self.key) = Some(k.clone());
        Ok(k)
    }

    /// Whether this caller may have another invoice now.
    fn may_ask(&self, caller: &str, now: i64) -> bool {
        let mut m = lock(&self.made);
        if now - m.0 >= 600 {
            *m = (now, HashMap::new());
        }
        let (all, own) = (m.1.get("").copied().unwrap_or(0), m.1.get(caller).copied().unwrap_or(0));
        let ok = all < ALL && own < EACH;
        if ok {
            m.1.insert(String::new(), all + 1);
            m.1.insert(caller.into(), own + 1);
        }
        ok
    }

    /// Before the tool runs: whether the call came with a good payment, or what to
    /// answer instead.
    pub async fn enter(&self, s: &Sale<'_>) -> Entry {
        self.enter_at(s, now()).await
    }

    async fn enter_at(&self, s: &Sale<'_>, now: i64) -> Entry {
        let pay = &s.meta[PAYMENT];
        let Some(request) = request_hash(&self.server, s.tool, s.arguments) else {
            return Entry::Stop(problem("`arguments` has to be an object."));
        };
        let key = match self.key().await {
            Ok(k) => k,
            Err(e) => {
                tracing::warn!(tool = s.tool, "x402: the Lightning node did not say who it is: {e}");
                return Entry::Stop(problem(if pay.is_null() { NOT_NOW } else { AGAIN }));
            }
        };
        let terms = Terms { network: self.network, msat: s.sats.saturating_mul(1000), pay_to: &key, timeout: TIMEOUT, request };
        if pay.is_null() {
            return Entry::Stop(self.ask(s, &terms, None, now).await);
        }
        let paid = match self.proof(pay, &terms, now) {
            Ok(i) => Settled { hash: hex::encode(i.hash), network: self.network, sats: s.sats, tool: s.tool.into(), until: i.ends + SKEW + REMEMBER },
            Err(why) => return Entry::Stop(self.ask(s, &terms, Some(why), now).await),
        };
        match self.used.claim(&paid).await {
            Ok(true) => {
                tracing::info!(tool = s.tool, "x402: {} sats paid on {}, payment {}", s.sats, self.network, paid.hash);
                let receipt = json!({"success": true, "transaction": paid.hash, "network": self.network.id()});
                Entry::Go { payment: paid, receipt }
            }
            Ok(false) => Entry::Stop(self.ask(s, &terms, Some("duplicate_settlement"), now).await),
            Err(e) => {
                tracing::error!(tool = s.tool, "x402: a payment could not be written down: {e}");
                Entry::Stop(problem(AGAIN))
            }
        }
    }

    /// The facilitator's checks, in the scheme's order. Nothing the payment says about
    /// the call or the price is believed: each is held against this server's own.
    fn proof(&self, pay: &Value, t: &Terms, now: i64) -> Result<Invoice, &'static str> {
        let (acc, extra) = (&pay["accepted"], &pay["accepted"]["extra"]);
        if pay["x402Version"] != 2 || acc["scheme"] != "exact" {
            return Err("unsupported_scheme");
        }
        let checks = [
            (acc["network"] == self.network.id(), "network_mismatch"),
            (acc["asset"] == "BTC", "invalid_exact_lnbtc_asset"),
            (whole(&acc["amount"]).is_some(), "invalid_exact_lnbtc_amount"),
            (whole(&acc["amount"]) == Some(t.msat), "invalid_exact_lnbtc_amount_mismatch"),
            (acc["payTo"] == t.pay_to, "invalid_exact_lnbtc_pay_to_mismatch"),
            (acc["maxTimeoutSeconds"] == t.timeout, "invalid_exact_lnbtc_max_timeout_mismatch"),
            (extra["assetTransferMethod"].is_null() || extra["assetTransferMethod"] == "bolt11", "invalid_exact_lnbtc_asset_transfer_method"),
            (extra["paymentFlow"] == "upfront", "invalid_exact_lnbtc_payment_flow"),
            (extra["requestHash"].as_str().and_then(bytes32).is_some(), "invalid_exact_lnbtc_request_binding"),
            (extra["requestHash"] == hex::encode(t.request), "invalid_exact_lnbtc_request_mismatch"),
            (extra["requestBindingProfile"] == PROFILE, "invalid_exact_lnbtc_request_mismatch"),
            (extra["requestBindingParams"] == self.binding(), "invalid_exact_lnbtc_request_mismatch"),
        ];
        if let Some((_, why)) = checks.iter().find(|(ok, _)| !ok) {
            return Err(why);
        }
        let i = read(extra["invoice"].as_str().ok_or("invalid_exact_lnbtc_invoice_missing")?, t, now)?;
        let preimage = pay["payload"]["preimage"].as_str().ok_or("invalid_exact_lnbtc_preimage_missing")?;
        if !preimage.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("invalid_exact_lnbtc_preimage_malformed");
        }
        let preimage = bytes32(preimage).ok_or("invalid_exact_lnbtc_preimage_length")?;
        if Sha256::digest(preimage)[..] != i.hash {
            return Err("invalid_exact_lnbtc_preimage_hash_mismatch");
        }
        // A payment made just before the end still counts for a minute.
        if now > i.ends + SKEW { Err("invalid_exact_lnbtc_invoice_expired") } else { Ok(i) }
    }

    fn binding(&self) -> Value {
        json!({"server": self.server, "metadata": []})
    }

    /// x402's "payment required" result, with a new invoice. `failed`: what was wrong
    /// with the payment that came.
    async fn ask(&self, s: &Sale<'_>, t: &Terms<'_>, failed: Option<&str>, now: i64) -> Value {
        let mut out = match self.demand(s, t, failed, now).await {
            Ok(v) => json!({"content": [{"type": "text", "text": v.to_string()}], "structuredContent": v, "isError": true}),
            Err(why) => problem(why),
        };
        if let Some(why) = failed {
            tracing::info!(tool = s.tool, "x402: a payment did not count: {why}");
            out["_meta"][RECEIPT] = json!({"success": false, "errorReason": why, "transaction": "", "network": self.network.id()});
        }
        out
    }

    async fn demand(&self, s: &Sale<'_>, t: &Terms<'_>, failed: Option<&str>, now: i64) -> Result<Value, &'static str> {
        if !self.may_ask(s.caller, now) {
            return Err("Too many invoices were asked for. Try again in ten minutes.");
        }
        let expires = Duration::from_secs(t.timeout.unsigned_abs());
        let invoice = self.node.invoice(s.sats, &t.request, expires).await.map_err(|e| {
            tracing::warn!(tool = s.tool, "x402: the Lightning node made no invoice: {e}");
            NOT_NOW
        })?;
        // Never ask for a payment that would not count: a node on the other network, say.
        read(&invoice, t, now).map_err(|why| {
            tracing::error!(tool = s.tool, "x402: the Lightning node's invoice is not what was asked for: {why}");
            NOT_NOW
        })?;
        let error = failed.map_or_else(|| s.message.to_string(), |why| format!("{why}. {}", s.message));
        Ok(json!({
            "x402Version": 2, "error": error,
            "resource": {"url": format!("mcp://tool/{}", s.tool), "description": s.description, "mimeType": "application/json"},
            "accepts": [{
                "scheme": "exact", "network": self.network.id(), "amount": t.msat.to_string(), "asset": "BTC", "payTo": t.pay_to,
                "maxTimeoutSeconds": t.timeout,
                "extra": {"assetTransferMethod": "bolt11", "paymentFlow": "upfront", "requestHash": hex::encode(t.request),
                    "requestBindingProfile": PROFILE, "requestBindingParams": self.binding(), "invoice": invoice},
            }],
        }))
    }
}

const NOT_NOW: &str = "No payment can be taken right now. Nothing depends on it: try later if you like.";
const AGAIN: &str =
    "This payment can't be checked right now. It isn't lost: send the same call with the same payment again shortly, and don't pay twice.";

fn problem(why: &str) -> Value {
    json!({"content": [{"type": "text", "text": why}], "isError": true})
}

// ----------------------------------------------------------------- the agent's side

/// What a server asks for one call, checked and ready to be shown and paid.
#[derive(Debug, Clone, PartialEq)]
pub struct Quote {
    pub network: Network,
    /// Thousandths of a satoshi, without the wallet's own fee.
    pub msat: u64,
    /// The key of the node that gets the money.
    pub pay_to: String,
    /// The invoice to pay (BOLT11).
    pub invoice: String,
    /// The payment hash, as hex.
    pub hash: String,
    /// When the invoice can no longer be paid, in seconds since 1970.
    pub ends: i64,
    accepted: Value,
    resource: Value,
}

/// The "payment required" data in a tool result, if that is what it is.
#[must_use]
pub fn required(result: &Value) -> Option<Value> {
    let asks = |v: &Value| v["x402Version"].is_u64() && v["accepts"].is_array();
    if result["isError"] != true {
        return None;
    }
    if asks(&result["structuredContent"]) {
        return Some(result["structuredContent"].clone());
    }
    serde_json::from_str(result["content"][0]["text"].as_str()?).ok().filter(asks)
}

/// Check what a server asks before anyone pays it: that it is Lightning on `network`,
/// and that the invoice is signed by the node named, for the amount named and for this
/// very call. `server`, `tool` and `arguments` are what you called, never what the
/// answer says.
///
/// # Errors
///
/// Why it should not be paid, in words.
pub fn quote(required: &Value, network: Network, server: &str, tool: &str, arguments: Option<&Value>) -> Result<Quote, String> {
    quote_at(required, network, server, tool, arguments, now())
}

fn quote_at(required: &Value, network: Network, server: &str, tool: &str, arguments: Option<&Value>, now: i64) -> Result<Quote, String> {
    if required["x402Version"] != 2 {
        return Err("the server doesn't speak x402 version 2".into());
    }
    let offers = required["accepts"].as_array().map(Vec::as_slice).unwrap_or_default();
    let Some(a) = offers.iter().find(|a| a["scheme"] == "exact" && a["network"] == network.id()) else {
        let asked: Vec<String> = offers
            .iter()
            .filter_map(|a| a["network"].as_str())
            .map(|n| Network::parse(n).map_or_else(|| n.chars().take(60).collect(), |n| n.to_string()))
            .collect();
        return Err(format!(
            "the server asks for a payment on {}, and this is set to {network}",
            if asked.is_empty() { "nothing known".into() } else { asked.join(", ") }
        ));
    };
    let x = &a["extra"];
    let wrong = |what: &str| format!("the server's payment terms are wrong ({what}), so nothing should be paid");
    let request = request_hash(server, tool, arguments).ok_or("the arguments have to be an object")?;
    let msat = whole(&a["amount"]).ok_or_else(|| wrong("amount"))?;
    let timeout = a["maxTimeoutSeconds"].as_i64().filter(|t| *t > 0).ok_or_else(|| wrong("maxTimeoutSeconds"))?;
    let pay_to = a["payTo"].as_str().ok_or_else(|| wrong("payTo"))?;
    if a["asset"] != "BTC" || x["paymentFlow"] != "upfront" || !(x["assetTransferMethod"].is_null() || x["assetTransferMethod"] == "bolt11") {
        return Err(wrong("asset or payment flow"));
    }
    if x["requestBindingProfile"] != PROFILE || x["requestBindingParams"] != json!({"server": server, "metadata": []}) {
        return Err(wrong("not made for a call to this address"));
    }
    if x["requestHash"] != hex::encode(request) {
        return Err(wrong("not made for this call"));
    }
    let invoice = x["invoice"].as_str().ok_or_else(|| wrong("no invoice"))?;
    let i = read(invoice, &Terms { network, msat, pay_to, timeout, request }, now).map_err(wrong)?;
    if now >= i.ends {
        return Err("the invoice has expired: call again for a new one".into());
    }
    Ok(Quote {
        network,
        msat,
        pay_to: pay_to.into(),
        invoice: invoice.into(),
        hash: hex::encode(i.hash),
        ends: i.ends,
        accepted: a.clone(),
        resource: required["resource"].clone(),
    })
}

impl Quote {
    /// The proof of payment in what a wallet printed, whatever else is there: the 64 hex
    /// digits whose hash is this invoice's.
    #[must_use]
    pub fn preimage(&self, text: &str) -> Option<String> {
        text.split(|c: char| !c.is_ascii_hexdigit())
            .map(str::to_ascii_lowercase)
            .find(|w| bytes32(w).is_some_and(|b| hex::encode(Sha256::digest(b)) == self.hash))
    }

    /// What to send in the same call's `_meta`, under [`PAYMENT`]. `None` when the
    /// preimage is not this invoice's. It is worth what was paid until it is used: keep
    /// it out of logs, and send it to this server alone.
    #[must_use]
    pub fn payment(&self, preimage: &str) -> Option<Value> {
        let preimage = self.preimage(preimage)?;
        let mut p = json!({"x402Version": 2, "accepted": self.accepted, "payload": {"preimage": preimage}});
        if self.resource.is_object() {
            p["resource"] = self.resource.clone();
        }
        Some(p)
    }
}

#[cfg(test)]
mod tests;
