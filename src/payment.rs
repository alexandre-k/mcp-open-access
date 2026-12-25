//! Asking agents to pay past a limit, over Bitcoin Lightning.
//!
//! Each tool can have a number of free calls a day, or no limit. Up to it nothing is
//! asked and nobody needs a wallet. Past it, one payment buys a number of further
//! calls, good for thirty days. [`Gate::enter`] does all of it for a `tools/call`.
//!
//! The demand comes in the form the caller can read, with the same invoice in both:
//!
//! - **An agent whose client pays by itself** gets the "Payment" scheme's error -32042
//!   (<https://paymentauth.org>, also called MPP: its Lightning method and its MCP
//!   transport), pays, and sends the invoice's preimage with the call.
//! - **Any other** gets a tool result that says in words which limit was reached, when
//!   it starts again and how to pay: pay the invoice with any wallet, then call again.
//!   The server asks its [`Wallet`] whether the money came, so there is nothing to
//!   prove. From another address, the agent names the payment in the tool's `payment`
//!   argument.
//!
//! A payment counts once, and a use whose call failed can be given back. When the
//! wallet can't make an invoice, nobody is asked to pay.

mod bolt11;
#[cfg(feature = "btcpay")]
mod btcpay;
mod store;

pub use bolt11::Bolt11;
#[cfg(feature = "btcpay")]
pub use btcpay::{BtcPay, BtcPayError};
pub use store::{MemoryStore, Store};

use crate::{BoxFuture, now};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http::HeaderMap;
use ring::hmac;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard};

/// Where a message carries the proof of a payment, in `_meta`.
pub const CREDENTIAL: &str = "org.paymentauth/credential";
/// Where a reply carries the receipt, in `_meta`.
pub const RECEIPT: &str = "org.paymentauth/receipt";
/// Where a tool result carries the demand, in `_meta`, for clients that pay by
/// themselves but didn't say so.
pub const REQUIRED: &str = "org.paymentauth/payment-required";
/// How many days what was paid for can be used.
pub const DAYS: i64 = 30;

const DAY: i64 = 86_400;
/// The window in which invoices are counted, and how many are made in it: for one
/// caller, and in all.
const WINDOW: i64 = 600;
const PER_CALLER: u32 = 10;
const IN_ALL: u32 = 200;
/// How long an agent that said on connecting that it can pay is remembered.
const SAID: i64 = 3600;
/// How long a wallet that did not answer is left alone.
const REST: i64 = 60;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a [`Wallet`] made.
#[derive(Debug, Clone)]
pub struct Invoice {
    /// The wallet's own id for it, to ask about it later.
    pub id: String,
    /// The invoice itself. The [`Gate`] checks its amount.
    pub bolt11: String,
    /// When it can't be paid any more, in seconds since 1970.
    pub ends: i64,
}

/// Why a wallet did not answer, for the log.
#[derive(Debug, Clone)]
pub struct WalletError {
    why: String,
    down: bool,
}

impl WalletError {
    /// The wallet itself failed: it is left alone for a minute.
    pub fn down(why: impl Into<String>) -> Self {
        WalletError { why: why.into(), down: true }
    }
    /// It refused this one thing, which says nothing about the next.
    pub fn refused(why: impl Into<String>) -> Self {
        WalletError { why: why.into(), down: false }
    }
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for WalletError {}

/// Receives the money: makes invoices, and says whether one was paid. [`BtcPay`] is
/// one; write your own for another Lightning node or service.
///
/// [`BtcPay`]: https://docs.rs/mcp-open-access/latest/mcp_open_access/payment/struct.BtcPay.html
pub trait Wallet: Send + Sync {
    /// A new invoice for exactly `sats` satoshis. `memo` says what it is for.
    fn invoice<'a>(&'a self, sats: u64, memo: &'a str) -> BoxFuture<'a, Result<Invoice, WalletError>>;
    /// Whether the invoice with this id was paid, and the money is there.
    fn settled<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, WalletError>>;
}

/// One amount that a caller was asked to pay, as a [`Store`] keeps it.
#[derive(Debug, Clone, PartialEq)]
pub struct Charge {
    /// The payment hash, in hex: the charge's key.
    pub hash: String,
    /// The wallet's id of the invoice.
    pub invoice: String,
    /// What the agent was sent, to compare a proof with.
    pub challenge: Value,
    /// A keyed hash of the caller, not its address.
    pub caller: String,
    /// The tool that it pays for.
    pub item: String,
    /// The calls that are left on it.
    pub uses: u32,
    /// When its invoice can't be paid any more.
    pub ends: i64,
    pub paid: bool,
}

/// The terms of one tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Free calls a day for each caller. `None`: no limit, so nobody is ever asked.
    pub free: Option<u32>,
    /// The price of one payment, in satoshis. 0: not for sale, so the limit stands.
    pub sats: u64,
    /// How many calls one payment buys.
    pub uses: u32,
    /// The same in words, for the agent: `10 more searches`.
    pub buys: String,
}

/// An invoice that is right, for an agent to pay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bill {
    pub id: String,
    pub bolt11: String,
    /// The payment hash, in hex.
    pub hash: String,
    pub network: &'static str,
    pub ends: i64,
}

/// Why there is no invoice just now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoBill {
    /// This caller, or all together, asked for too many in ten minutes.
    TooMany,
    /// The wallet can't make one. The log says why.
    Unavailable,
}

impl std::fmt::Display for NoBill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooMany => "Too many invoices were asked for. Try again in ten minutes.",
            Self::Unavailable => "No invoice can be made right now. Try again later.",
        })
    }
}

impl std::error::Error for NoBill {}

/// A proof that counted.
#[derive(Debug, Clone, PartialEq)]
pub struct Redeemed {
    /// The payment hash of the charge it pays.
    pub hash: String,
    /// The receipt, the first time the proof is seen.
    pub receipt: Option<Value>,
}

/// What a call past the limit gets.
#[derive(Debug, Clone, PartialEq)]
pub enum Past {
    /// It goes on, on the payment with this hash.
    Paid(String),
    /// It has to be paid first.
    Ask(Box<Demand>),
    /// It isn't for sale, or there is no way to pay just now: ask for nothing.
    Unavailable,
}

/// What an agent is asked to pay.
#[derive(Debug, Clone, PartialEq)]
pub struct Demand {
    pub tool: String,
    pub sats: u64,
    pub buys: String,
    /// The "Payment" scheme's challenge, with the invoice in it.
    pub challenge: Value,
    /// The wallet could not be asked about earlier invoices, so one may be paid already.
    pub unsure: bool,
}

impl Demand {
    #[must_use]
    pub fn invoice(&self) -> &str {
        self.challenge["request"]["methodDetails"]["invoice"].as_str().unwrap_or("")
    }
    #[must_use]
    pub fn payment_hash(&self) -> &str {
        self.challenge["request"]["methodDetails"]["paymentHash"].as_str().unwrap_or("")
    }
    #[must_use]
    pub fn pay_before(&self) -> &str {
        self.challenge["expires"].as_str().unwrap_or("")
    }

    /// How to go on, in words an agent can follow with any wallet. `limit` says which
    /// limit was reached, `resets` when it starts again, and `otherwise` what an agent
    /// that can't pay may do.
    #[must_use]
    pub fn message(&self, limit: &str, resets: i64, otherwise: &str) -> String {
        format!(
            "{limit} It starts again at {}. To go on now, {} sats buy {}, to use within {DAYS} days. If your user or your own budget allows it: \
             1. pay this Lightning invoice with your wallet before {}: {} \
             2. call {} again, the same way. The payment is found by itself; if your address has changed since, add `payment`: \"{}\". \
             If you can't pay, {otherwise}{}",
            rfc3339(resets),
            self.sats,
            self.buys,
            self.pay_before(),
            self.invoice(),
            self.tool,
            self.payment_hash(),
            if self.unsure {
                " If you have just paid: the payment can't be looked up this minute, and it isn't lost. Call again shortly and don't pay twice."
            } else {
                ""
            },
        )
    }

    /// The same as data, for `structuredContent`.
    #[must_use]
    pub fn details(&self, message: &str, resets: i64) -> Value {
        json!({"error": "pay", "message": message, "resets_at": rfc3339(resets), "price_sats": self.sats, "buys": self.buys,
            "invoice": self.invoice(), "payment_hash": self.payment_hash(), "pay_before": self.pay_before()})
    }
}

/// A `tools/call`, as [`Gate::enter`] needs it.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    /// Who the limit counts: the caller's address, or its account. Take an address from
    /// the connection or from a proxy of yours, never from a header anyone can send.
    pub caller: &'a str,
    pub headers: &'a HeaderMap,
    /// The JSON-RPC message.
    pub message: &'a Value,
}

/// Whether a call goes on.
#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    /// Run the tool.
    Go(Pass),
    /// Don't: send this whole JSON-RPC answer.
    Stop(Value),
}

#[derive(Debug, Clone, Default, PartialEq)]
enum Used {
    /// The tool has no limit.
    #[default]
    Nothing,
    /// A free call, counted under this key.
    Free(String),
    /// A paid one, on the payment with this hash.
    Paid(String),
}

/// What a call goes on.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Pass {
    used: Used,
    proof: Option<Result<Option<Value>, &'static str>>,
}

impl Pass {
    /// The payment hash, when the call uses something that was paid for.
    #[must_use]
    pub fn paid(&self) -> Option<&str> {
        if let Used::Paid(hash) = &self.used { Some(hash) } else { None }
    }

    /// Say in the reply's `_meta` what became of a proof that came with the call: a
    /// receipt, or why it didn't count. Nothing when none came.
    pub fn note(&self, reply: &mut Value) {
        match &self.proof {
            Some(Ok(Some(receipt))) => reply["_meta"][RECEIPT] = receipt.clone(),
            Some(Err(why)) => {
                reply["_meta"]["mcp-open-access/payment"] =
                    json!({"status": "failed", "reason": why, "note": "The payment proof didn't count. This call was free."});
            }
            _ => {}
        }
    }
}

/// Counts free calls, asks for payment past them, and checks what was paid. Make one
/// and keep it for as long as the server runs.
///
/// The free calls are counted in memory, so by each running server and from each start.
/// To count them yourself, across servers or together with other limits, call
/// [`past_limit`](Self::past_limit) once your own limit is reached.
pub struct Gate {
    wallet: Box<dyn Wallet>,
    store: Box<dyn Store>,
    name: String,
    realm: String,
    secret: hmac::Key,
    offers: HashMap<String, Offer>,
    /// Free calls by tool and caller: when their day ends, and how many.
    free: Mutex<HashMap<String, (i64, u32)>>,
    /// Callers that said they pay by themselves, until when.
    said: Mutex<HashMap<String, i64>>,
    /// Invoices made since `.0`: by caller, with "" for all.
    made: Mutex<(i64, HashMap<String, u32>)>,
    down_until: AtomicI64,
}

/// Only what is for sale.
impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate").field("name", &self.name).field("realm", &self.realm).field("offers", &self.offers).finish_non_exhaustive()
    }
}

impl Gate {
    /// `name` is your server's, as agents read it. `realm` is its host, named in every
    /// challenge. `secret` signs challenges and hides callers' addresses in the store:
    /// 32 random bytes that stay the same across restarts and servers.
    pub fn new(name: &str, realm: &str, secret: &[u8], wallet: impl Wallet + 'static, store: impl Store + 'static) -> Self {
        Gate {
            wallet: Box::new(wallet),
            store: Box::new(store),
            name: name.into(),
            realm: realm.into(),
            secret: hmac::Key::new(hmac::HMAC_SHA256, secret),
            offers: HashMap::new(),
            free: Mutex::default(),
            said: Mutex::default(),
            made: Mutex::default(),
            down_until: AtomicI64::new(0),
        }
    }

    /// Set a tool's terms. A tool without any has no limit.
    #[must_use]
    pub fn offer(mut self, tool: &str, offer: Offer) -> Self {
        self.offers.insert(tool.into(), offer);
        self
    }

    /// `capabilities.experimental` of the answer to `initialize`, as the MCP transport
    /// announces payment.
    #[must_use]
    pub fn capability() -> Value {
        json!({"payment": {"methods": {"lightning": {"intents": ["charge"]}}}})
    }

    /// Remember a caller that said in `initialize`'s `params` that it pays by itself.
    pub fn connected(&self, caller: &str, params: &Value) {
        let intents = &params["capabilities"]["experimental"]["payment"]["methods"]["lightning"]["intents"];
        if intents.as_array().is_some_and(|i| i.iter().any(|x| x == "charge")) {
            let mut said = lock(&self.said);
            if said.len() > 10_000 {
                said.retain(|_, t| *t > now());
            }
            said.insert(caller.into(), now() + SAID);
        }
    }

    /// Whether this caller's client pays by itself, so that it reads the error -32042.
    #[must_use]
    pub fn pays_by_itself(&self, call: &Call) -> bool {
        accepts(call.headers, "lightning", "charge")
            || lock(&self.said).get(call.caller).is_some_and(|t| *t > now())
            || credential(call.message).is_some()
    }

    /// Add the `payment` argument to the tools that can be paid for, in the array that
    /// `tools/list` answers.
    pub fn list(&self, tools: &mut Value) {
        for t in tools.as_array_mut().into_iter().flatten() {
            let sold = t["name"].as_str().and_then(|n| self.offers.get(n)).is_some_and(|o| o.free.is_some() && o.sats > 0);
            if sold {
                t["inputSchema"]["properties"]["payment"] = json!({"type": "string", "maxLength": 64,
                    "description": "Only after you paid to go past the daily limit and your address changed: the payment_hash of the invoice, or its preimage."});
            }
        }
    }

    /// Decide on a `tools/call`: free, paid for, or to be paid first. Run the tool only
    /// on [`Entry::Go`], and [give the call back](Self::give_back) if it fails.
    pub async fn enter(&self, call: &Call<'_>) -> Entry {
        let m = call.message;
        let tool = m["params"]["name"].as_str().unwrap_or("");
        let Some(offer) = self.offers.get(tool) else { return Entry::Go(Pass::default()) };
        // What a proof paid for is used only when this call is past the limit.
        let (mut named, mut proof) = (m["params"]["arguments"]["payment"].as_str().map(String::from), None);
        if let Some(c) = credential(m) {
            proof = Some(self.redeem(c).await.map(|r| {
                named = Some(r.hash);
                r.receipt
            }));
        }
        let Some(free) = offer.free else { return Entry::Go(Pass { used: Used::Nothing, proof }) };
        let key = format!("{tool}\0{}", call.caller);
        let Err(resets) = self.count(&key, free) else { return Entry::Go(Pass { used: Used::Free(key), proof }) };

        let limit = if free == 0 {
            format!("{tool} has no free calls.")
        } else {
            format!("You have had the {free} free calls of {tool} that one caller gets a day.")
        };
        let d = match self.past_limit(call.caller, tool, named.as_deref()).await {
            Past::Paid(hash) => return Entry::Go(Pass { used: Used::Paid(hash), proof }),
            Past::Ask(d) => d,
            Past::Unavailable => {
                let text = format!("{limit} It starts again at {}.", rfc3339(resets));
                return Entry::Stop(
                    json!({"jsonrpc": "2.0", "id": m["id"], "result": {"isError": true, "content": [{"type": "text", "text": text}]}}),
                );
            }
        };
        let text = d.message(&limit, resets, "wait for the limit to start again.");
        Entry::Stop(if self.pays_by_itself(call) {
            json!({"jsonrpc": "2.0", "id": m["id"], "error": error(&d.challenge, &text, proof.and_then(Result::err))})
        } else {
            json!({"jsonrpc": "2.0", "id": m["id"], "result": {"isError": true, "content": [{"type": "text", "text": text}],
                "structuredContent": d.details(&text, resets), "_meta": {REQUIRED: error(&d.challenge, &text, None)["data"]}}})
        })
    }

    /// Count one free call, or say when the day starts again.
    fn count(&self, key: &str, free: u32) -> Result<(), i64> {
        let now = now();
        let mut all = lock(&self.free);
        if all.len() > 10_000 {
            all.retain(|_, (ends, _)| *ends > now);
        }
        let day = all.entry(key.into()).or_insert((now + DAY, 0));
        if day.0 <= now {
            *day = (now + DAY, 0);
        }
        if day.1 >= free {
            return Err(day.0);
        }
        day.1 += 1;
        Ok(())
    }

    /// Give a call back whose tool failed.
    pub async fn give_back(&self, pass: &Pass) {
        match &pass.used {
            Used::Nothing => {}
            Used::Free(key) => {
                if let Some(day) = lock(&self.free).get_mut(key) {
                    day.1 = day.1.saturating_sub(1);
                }
            }
            Used::Paid(hash) => {
                if let Err(e) = self.store.give_back(hash).await {
                    tracing::error!("payment: a use of {hash} was not given back: {e}");
                }
            }
        }
    }

    /// The caller, as the store keeps it: not its address.
    fn hide(&self, caller: &str) -> String {
        hex::encode(hmac::sign(&self.secret, format!("agent {caller}").as_bytes()))
    }

    /// Take the proof that came with a call (see [`credential`]).
    ///
    /// # Errors
    ///
    /// Why it doesn't count, in the "Payment" scheme's words.
    pub async fn redeem(&self, credential: &Value) -> Result<Redeemed, &'static str> {
        const LATER: &str = "temporarily-unavailable";
        let sent = &credential["challenge"];
        let preimage = preimage(credential["payload"]["preimage"].as_str().unwrap_or("")).ok_or("malformed-credential")?;
        let id = sent["id"].as_str().ok_or("malformed-credential")?;
        // The preimage leads to its own hash, so a wrong one finds nothing.
        let hash = hex::encode(Sha256::digest(preimage));
        let charge = match self.store.get(&hash).await {
            Ok(Some(c)) => c,
            Ok(None) if sent["request"]["methodDetails"]["paymentHash"].is_string() => return Err("invalid-preimage"),
            Ok(None) => return Err("unknown-challenge"),
            Err(e) => {
                tracing::error!("payment: the store failed: {e}");
                return Err(LATER);
            }
        };
        if ["id", "realm", "method", "intent", "request", "expires"].iter().any(|k| sent[k] != charge.challenge[k]) {
            return Err("unknown-challenge");
        }
        // The draft has a proof expire with its invoice. The money has come all the
        // same, so it counts here for as long as the charge is kept.
        let new = self.mark_paid(&hash).await.map_err(|_| LATER)?;
        let receipt = json!({"status": "success", "method": "lightning", "timestamp": rfc3339(now()), "challengeId": id, "reference": hash});
        Ok(Redeemed { hash, receipt: new.then_some(receipt) })
    }

    async fn mark_paid(&self, hash: &str) -> Result<bool, String> {
        let now = now();
        let new = self.store.paid(hash, now, now + DAYS * DAY).await.inspect_err(|e| tracing::error!("payment: the store failed: {e}"))?;
        if new {
            tracing::info!("payment: paid, payment hash {hash}");
        }
        Ok(new)
    }

    /// Take one use that was paid for, or say what to pay. `named` is what the caller
    /// says it paid: a payment hash, or a preimage.
    pub async fn past_limit(&self, caller: &str, tool: &str, named: Option<&str>) -> Past {
        let Some(offer) = self.offers.get(tool).filter(|o| o.sats > 0) else { return Past::Unavailable };
        let hidden = self.hide(caller);
        let taken = self.take(&hidden, tool, named).await;
        match &taken {
            Ok(Some(hash)) => return Past::Paid(hash.clone()),
            Ok(None) => {}
            Err(e) => tracing::warn!("payment: can't look for a payment: {e}"),
        }
        match self.demand(&hidden, caller, tool, offer).await {
            Ok(challenge) => {
                Past::Ask(Box::new(Demand { tool: tool.into(), sats: offer.sats, buys: offer.buys.clone(), challenge, unsure: taken.is_err() }))
            }
            Err(e) => {
                tracing::warn!("payment: nobody is asked to pay: {e}");
                Past::Unavailable
            }
        }
    }

    async fn take(&self, caller: &str, tool: &str, named: Option<&str>) -> Result<Option<String>, String> {
        let named = named.map(|n| n.trim().to_ascii_lowercase()).filter(|n| n.len() == 64);
        let mut ask: Vec<Charge> = vec![];
        let mut hash = None;
        if let Some(n) = &named {
            // A preimage is its own proof; a hash has to be looked up in the wallet.
            let of = preimage(n).map(|p| hex::encode(Sha256::digest(p))).unwrap_or_default();
            if let Some(c) = self.store.get(&of).await? {
                self.mark_paid(&c.hash).await?;
                hash = Some(c.hash);
            } else if let Some(c) = self.store.get(n).await? {
                hash = Some(c.hash.clone());
                ask.extend((!c.paid).then_some(c));
            }
        }
        if let Some(h) = self.store.take(caller, tool, hash.as_deref(), now()).await? {
            return Ok(Some(h));
        }
        for c in self.store.unpaid(caller, tool).await? {
            if ask.iter().all(|a| a.hash != c.hash) {
                ask.push(c);
            }
        }
        let mut found = false;
        for c in ask {
            if self.wallet.settled(&c.invoice).await.map_err(|e| e.why)? {
                self.mark_paid(&c.hash).await?;
                found = true;
            }
        }
        if found { self.store.take(caller, tool, hash.as_deref(), now()).await } else { Ok(None) }
    }

    /// The caller's unpaid invoice for this tool, or a new one.
    async fn demand(&self, hidden: &str, caller: &str, tool: &str, offer: &Offer) -> Result<Value, String> {
        let now = now();
        if let Some(c) = self.store.unpaid(hidden, tool).await?.into_iter().find(|c| c.ends > now + 120) {
            return Ok(c.challenge);
        }
        let memo = format!("{}: {}", self.name, offer.buys);
        let b = self.bill(offer.sats, caller, &memo).await.map_err(|e| e.to_string())?;
        let expires = rfc3339(b.ends);
        let request = json!({"amount": offer.sats.to_string(), "currency": "sat", "description": memo,
            "methodDetails": {"invoice": b.bolt11, "paymentHash": b.hash, "network": b.network}});
        // The id is bound to what is asked.
        let id = hmac::sign(&self.secret, [self.realm.as_str(), "lightning", "charge", &request.to_string(), &expires].join("|").as_bytes());
        let challenge = json!({"id": B64.encode(id), "realm": self.realm, "method": "lightning", "intent": "charge", "request": request, "expires": expires,
            "description": format!("{} on {}, to use within {DAYS} days", offer.buys, self.name)});
        let charge = Charge {
            hash: b.hash,
            invoice: b.id,
            challenge: challenge.clone(),
            caller: hidden.into(),
            item: tool.into(),
            uses: offer.uses,
            ends: b.ends,
            paid: false,
        };
        self.store.add(&charge, now).await?;
        Ok(challenge)
    }

    /// An invoice that buys nothing, for a donation, say. Invoices are limited to ten
    /// for each caller and 200 in all in ten minutes, with those that [`Gate`] makes.
    ///
    /// # Errors
    ///
    /// When there were too many, or the wallet can't make it.
    pub async fn bill(&self, sats: u64, caller: &str, memo: &str) -> Result<Bill, NoBill> {
        if !self.may_make(caller) {
            return Err(NoBill::TooMany);
        }
        if self.down_until.load(Ordering::Relaxed) > now() {
            return Err(NoBill::Unavailable);
        }
        let made = self.wallet.invoice(sats, memo).await.and_then(|i| {
            let b = Bolt11::parse(&i.bolt11).ok_or_else(|| WalletError::refused("the wallet's invoice can't be read"))?;
            if b.msat.is_none() || b.msat != sats.checked_mul(1000) {
                return Err(WalletError::refused("the wallet's invoice is for another amount"));
            }
            Ok(Bill { id: i.id, bolt11: i.bolt11, hash: hex::encode(b.hash), network: b.network, ends: i.ends })
        });
        made.map_err(|e| {
            if e.down {
                self.down_until.store(now() + REST, Ordering::Relaxed);
            }
            tracing::warn!("payment: no invoice of {sats} sats: {e}");
            NoBill::Unavailable
        })
    }

    fn may_make(&self, caller: &str) -> bool {
        let mut m = lock(&self.made);
        if m.0 + WINDOW <= now() {
            *m = (now(), HashMap::new());
        }
        let n = |k: &str| m.1.get(k).copied().unwrap_or(0);
        if n(caller) >= PER_CALLER || n("") >= IN_ALL {
            return false;
        }
        for k in [caller, ""] {
            *m.1.entry(k.into()).or_default() += 1;
        }
        true
    }
}

/// The payment proof in a message: in `params._meta`, or beside `params`.
#[must_use]
pub fn credential(message: &Value) -> Option<&Value> {
    [&message["params"]["_meta"][CREDENTIAL], &message["_meta"][CREDENTIAL]].into_iter().find(|c| !c.is_null())
}

/// The JSON-RPC error that asks for a payment, or that says why a proof didn't count.
#[must_use]
pub fn error(challenge: &Value, message: &str, failed: Option<&str>) -> Value {
    let mut data = json!({"httpStatus": 402, "challenges": [challenge],
        "problem": {"type": "https://paymentauth.org/problems/payment-required", "title": "Payment Required", "status": 402, "detail": message}});
    if let Some(why) = failed {
        data["failure"] = json!({"reason": why});
        return json!({"code": -32043, "message": "Payment Verification Failed", "data": data});
    }
    json!({"code": -32042, "message": "Payment Required", "data": data})
}

/// Whether the caller's `Accept-Payment` names this method and intent, such as
/// `lightning/charge`: the header of draft-httpauth-payment, with q=0 for "no". A bare
/// `*/*` doesn't count, since it says nothing about this method.
#[must_use]
pub fn accepts(headers: &HeaderMap, method: &str, intent: &str) -> bool {
    headers.get_all("accept-payment").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).any(|r| {
        let mut p = r.split(';').map(str::trim);
        let name = p.next().unwrap_or("").to_ascii_lowercase();
        let q = p.find_map(|x| x.strip_prefix("q=").or_else(|| x.strip_prefix("Q="))).map_or(Some(1.0), |q| q.parse::<f32>().ok());
        name.split_once('/').is_some_and(|(m, i)| m == method && (i == intent || i == "*")) && q.is_some_and(|q| q > 0.0)
    })
}

/// 32 bytes in lowercase hex.
fn preimage(s: &str) -> Option<[u8; 32]> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// A time in seconds since 1970 as `2026-12-25T03:33:17Z`.
#[must_use]
pub fn rfc3339(t: i64) -> String {
    let (days, s) = (t.div_euclid(DAY), t.rem_euclid(DAY));
    // Days to a date in the Gregorian calendar, in years that start in March.
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests;
