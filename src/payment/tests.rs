//! The gate with a stand-in wallet, and `BtcPay` with a stand-in server.

use super::*;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

/// Examples from BOLT #11 itself.
const EXAMPLES: [(&str, &str, Option<u64>); 4] = [
    (
        "mainnet",
        "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql",
        None,
    ),
    (
        "mainnet",
        "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh",
        Some(250_000_000),
    ),
    (
        "testnet",
        "lntb20m1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygshp58yjmdan79s6qqdhdzgynm4zwqd5d7xmw5fk98klysy043l2ahrqspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqfpp3x9et2e20v6pu37c5d9vax37wxq72un989qrsgqdj545axuxtnfemtpwkc45hx9d2ft7x04mt8q7y6t0k2dge9e7h8kpy9p34ytyslj3yu569aalz2xdk8xkd7ltxqld94u8h2esmsmacgpghe9k8",
        Some(2_000_000_000),
    ),
    (
        "mainnet",
        "lnbc9678785340p1pwmna7lpp5gc3xfm08u9qy06djf8dfflhugl6p7lgza6dsjxq454gxhj9t7a0sd8dgfkx7cmtwd68yetpd5s9xar0wfjn5gpc8qhrsdfq24f5ggrxdaezqsnvda3kkum5wfjkzmfqf3jkgem9wgsyuctwdus9xgrcyqcjcgpzgfskx6eqf9hzqnteypzxz7fzypfhg6trddjhygrcyqezcgpzfysywmm5ypxxjemgw3hxjmn8yptk7untd9hxwg3q2d6xjcmtv4ezq7pqxgsxzmnyyqcjqmt0wfjjq6t5v4khxsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsxqyjw5qcqp2rzjq0gxwkzc8w6323m55m4jyxcjwmy7stt9hwkwe2qxmy8zpsgg7jcuwz87fcqqeuqqqyqqqqlgqqqqn3qq9q9qrsgqrvgkpnmps664wgkp43l22qsgdw4ve24aca4nymnxddlnp8vh9v2sdxlu5ywdxefsfvm0fq3sesf08uf6q9a2ke0hc9j6z6wlxg5z5kqpu2v9wz",
        Some(967_878_534),
    ),
];

#[test]
fn invoices_are_read_as_the_standard_says() {
    for (network, inv, msat) in EXAMPLES {
        let b = Bolt11::parse(inv).expect(inv);
        assert_eq!((b.network, b.msat), (network, msat));
        if !inv.starts_with("lnbc9678785340p") {
            assert_eq!(hex::encode(b.hash), "0001020304050607080900010203040506070809000102030405060708090102");
        }
        assert_eq!(Bolt11::parse(&inv.to_ascii_uppercase()), Some(b));
        // One letter wrong breaks the checksum.
        assert_eq!(Bolt11::parse(&inv.replacen('q', "p", 1)), None);
    }
    for bad in ["", "1", "lnbc1", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "lnbc1notaninvoice", "é1é"] {
        assert_eq!(Bolt11::parse(bad), None, "{bad}");
    }
}

/// An invoice for a payment hash, with an empty signature.
fn encode(prefix: &str, hash: &[u8; 32]) -> String {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut w = vec![0u8; 7];
    w.extend([1, 1, 20]);
    let bits: Vec<u8> = hash.iter().flat_map(|b| (0..8).rev().map(move |k| (b >> k) & 1)).chain([0; 4]).collect();
    w.extend(bits.chunks(5).map(|c| c.iter().fold(0, |a, b| a << 1 | b)));
    w.extend([0; 104]);
    let sum = bolt11::checksum(prefix, w.iter().copied().chain([0; 6])) ^ 1;
    w.extend((0..6).map(|i| u8::try_from((sum >> (5 * (5 - i))) & 31).unwrap()));
    format!("{prefix}1{}", w.iter().map(|x| CHARSET[usize::from(*x)] as char).collect::<String>())
}

/// Keeps the preimage of each invoice, which a payer's wallet gets by paying.
#[derive(Clone, Default)]
struct Purse(Arc<Kept>);

#[derive(Default)]
struct Kept {
    made: Mutex<Vec<(u64, [u8; 32])>>,
    paid: Mutex<Vec<usize>>,
    down: AtomicBool,
    /// Bills one satoshi, whatever was asked.
    wrong: AtomicBool,
}

impl Purse {
    fn count(&self) -> usize {
        lock(&self.0.made).len()
    }
    fn down(&self, yes: bool) {
        self.0.down.store(yes, Ordering::SeqCst);
    }
    /// Pay an invoice, and get its preimage.
    fn pay(&self, invoice: &str) -> String {
        let hash = Bolt11::parse(invoice).expect("an invoice a wallet can read").hash;
        let made = lock(&self.0.made);
        let n = made.iter().position(|m| Sha256::digest(m.1)[..] == hash).expect("an invoice of this wallet");
        lock(&self.0.paid).push(n);
        hex::encode(made[n].1)
    }
    fn make(&self, sats: u64) -> Invoice {
        let mut made = lock(&self.0.made);
        let mut preimage = [7u8; 32];
        preimage[0] = u8::try_from(made.len()).unwrap();
        made.push((sats, preimage));
        let sats = if self.0.wrong.load(Ordering::SeqCst) { 1 } else { sats };
        Invoice {
            id: format!("inv{}", made.len() - 1),
            bolt11: encode(&format!("lnbcrt{}n", sats * 10), &Sha256::digest(preimage).into()),
            ends: now() + 600,
        }
    }
    fn is_paid(&self, id: &str) -> bool {
        lock(&self.0.paid).contains(&id[3..].parse().unwrap())
    }
}

impl Wallet for Purse {
    fn invoice<'a>(&'a self, sats: u64, _: &'a str) -> BoxFuture<'a, Result<Invoice, WalletError>> {
        Box::pin(async move { if self.0.down.load(Ordering::SeqCst) { Err(WalletError::down("down")) } else { Ok(self.make(sats)) } })
    }
    fn settled<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, WalletError>> {
        Box::pin(async move { if self.0.down.load(Ordering::SeqCst) { Err(WalletError::down("down")) } else { Ok(self.is_paid(id)) } })
    }
}

fn gate(purse: &Purse) -> Gate {
    let offer = |free, sats| Offer { free, sats, uses: 2, buys: "2 more searches".into() };
    Gate::new("Example", "mcp.example", &[1; 32], purse.clone(), MemoryStore::default())
        .offer("search", offer(Some(1), 500))
        .offer("open", offer(None, 500))
        .offer("paid", offer(Some(0), 500))
        .offer("capped", offer(Some(1), 0))
}

/// One call, whose tool works: its pass, or the answer that stops it.
async fn call(g: &Gate, caller: &str, tool: &str, pays: bool, payment: Option<&str>, proof: Option<Value>) -> Result<Pass, Value> {
    let mut headers = HeaderMap::new();
    if pays {
        headers.insert("accept-payment", "lightning/charge".parse().unwrap());
    }
    let mut message = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": {"payment": payment}}});
    if let Some(p) = proof {
        message["params"]["_meta"] = json!({CREDENTIAL: p});
    }
    match g.enter(&Call { caller, headers: &headers, message: &message }).await {
        Entry::Go(p) => Ok(p),
        Entry::Stop(v) => {
            assert_eq!((v["jsonrpc"].clone(), v["id"].clone()), (json!("2.0"), json!(7)));
            Err(v)
        }
    }
}

fn free(r: &Result<Pass, Value>) -> bool {
    r.as_ref().is_ok_and(|p| p.paid().is_none())
}
fn paid(r: &Result<Pass, Value>) -> bool {
    r.as_ref().is_ok_and(|p| p.paid().is_some())
}

#[tokio::test]
async fn past_the_limit_an_agent_pays_and_goes_on() {
    let purse = Purse::default();
    let g = gate(&purse);
    // Up to the limit nothing is asked, even of an agent that says it can pay.
    assert!(free(&call(&g, "a", "search", true, None, None).await));
    assert_eq!(purse.count(), 0);

    // Past it, a demand in words and as data.
    let v = call(&g, "a", "search", false, None, None).await.unwrap_err();
    let (r, c) = (&v["result"], &v["result"]["structuredContent"]);
    let (inv, hash) = (c["invoice"].as_str().unwrap(), c["payment_hash"].as_str().unwrap());
    let text = r["content"][0]["text"].as_str().unwrap();
    assert_eq!((r["isError"].clone(), c["price_sats"].clone()), (json!(true), json!(500)));
    for part in ["1 free calls of search", inv, hash, c["resets_at"].as_str().unwrap(), "500 sats buy 2 more searches"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert_eq!(Bolt11::parse(inv).unwrap().msat, Some(500_000));
    assert_eq!(r["_meta"][REQUIRED]["challenges"][0]["request"]["methodDetails"]["invoice"], json!(inv));
    // The same invoice when it asks again, and nothing for other callers and tools.
    let again = call(&g, "a", "search", false, None, None).await.unwrap_err();
    assert_eq!((&again["result"]["structuredContent"]["invoice"], purse.count()), (&json!(inv), 1));
    assert!(free(&call(&g, "b", "search", false, None, None).await));
    assert!(free(&call(&g, "a", "other", false, None, None).await));

    // It pays, and calls again the same way. A call that fails is given back.
    purse.pay(inv);
    let p = call(&g, "a", "search", false, None, None).await.unwrap();
    assert_eq!(p.paid(), Some(hash));
    g.give_back(&p).await;
    for _ in 0..2 {
        assert!(paid(&call(&g, "a", "search", false, None, None).await));
    }
    // Used up, however it is named: a new invoice.
    assert!(call(&g, "a", "search", false, Some(hash), None).await.is_err());
    assert_eq!(purse.count(), 2);
}

#[tokio::test]
async fn the_limit_is_yours_to_set() {
    let purse = Purse::default();
    let g = gate(&purse);
    // Without a limit nobody is asked, ever.
    for _ in 0..50 {
        assert!(free(&call(&g, "a", "open", true, None, None).await));
    }
    assert_eq!(purse.count(), 0);
    // Not for sale: the limit stands, and no invoice is made.
    let p = call(&g, "a", "capped", true, None, None).await.unwrap();
    g.give_back(&p).await;
    assert!(free(&call(&g, "a", "capped", true, None, None).await), "a free call that failed is given back");
    let v = call(&g, "a", "capped", true, None, None).await.unwrap_err();
    assert!(v["result"]["content"][0]["text"].as_str().unwrap().contains("starts again at"));
    assert_eq!(purse.count(), 0);
    // No free calls: paid from the first.
    let v = call(&g, "a", "paid", false, None, None).await.unwrap_err();
    assert!(v["result"]["content"][0]["text"].as_str().unwrap().starts_with("paid has no free calls."));

    // Only what is for sale past a limit takes the argument.
    let mut tools = json!([{"name": "search"}, {"name": "open"}, {"name": "capped"}, {"name": "other"}]);
    g.list(&mut tools);
    let has: Vec<bool> = tools.as_array().unwrap().iter().map(|t| t["inputSchema"]["properties"]["payment"].is_object()).collect();
    assert_eq!(has, [true, false, false, false]);
}

#[tokio::test]
async fn a_client_that_pays_by_itself_sends_a_proof() {
    let purse = Purse::default();
    let g = gate(&purse);
    call(&g, "a", "search", true, None, None).await.unwrap();
    let v = call(&g, "a", "search", true, None, None).await.unwrap_err();
    assert_eq!((v["error"]["code"].clone(), v.get("result")), (json!(-32042), None));
    let ch = v["error"]["data"]["challenges"][0].clone();
    assert_eq!(
        (ch["method"].clone(), ch["realm"].clone(), ch["request"]["amount"].clone()),
        (json!("lightning"), json!("mcp.example"), json!("500"))
    );
    let proof = |ch: &Value, p: &str| Some(json!({"challenge": ch, "payload": {"preimage": p}}));

    // Wrong proofs buy nothing.
    let preimage = purse.pay(ch["request"]["methodDetails"]["invoice"].as_str().unwrap());
    lock(&purse.0.paid).pop();
    let mut other = ch.clone();
    other["request"]["amount"] = json!("1");
    for (p, why) in [
        (proof(&ch, &"00".repeat(32)), "invalid-preimage"),
        (proof(&ch, "zz"), "malformed-credential"),
        (Some(json!("junk")), "malformed-credential"),
        (proof(&other, &preimage), "unknown-challenge"),
    ] {
        let v = call(&g, "a", "search", false, None, p).await.unwrap_err();
        assert_eq!((v["error"]["code"].clone(), v["error"]["data"]["failure"]["reason"].clone()), (json!(-32043), json!(why)));
    }
    // Within the limit a wrong one stops nothing, and the reply says so.
    let mut reply = json!({});
    call(&g, "z", "search", false, None, proof(&ch, "zz")).await.unwrap().note(&mut reply);
    assert_eq!(reply["_meta"]["mcp-open-access/payment"]["reason"], "malformed-credential");

    // The right one, twice at once: one receipt, and the two calls it buys.
    let (a, b) =
        tokio::join!(call(&g, "a", "search", false, None, proof(&ch, &preimage)), call(&g, "a", "search", false, None, proof(&ch, &preimage)));
    let mut receipts = vec![];
    for p in [a.unwrap(), b.unwrap()] {
        let mut reply = json!({});
        p.note(&mut reply);
        assert!(p.paid().is_some() && !reply.to_string().contains(&preimage));
        receipts.extend(reply["_meta"].get(RECEIPT).cloned());
    }
    assert_eq!((receipts.len(), receipts[0]["challengeId"].clone()), (1, ch["id"].clone()));
    // Sent a third time, from here or elsewhere, it buys nothing.
    for who in ["a", "z"] {
        let v = call(&g, who, "search", false, None, proof(&ch, &preimage)).await.unwrap_err();
        assert_eq!(v["error"]["code"], -32042);
    }
}

#[tokio::test]
async fn an_agent_whose_address_changed_names_its_payment() {
    let purse = Purse::default();
    let g = gate(&purse);
    for who in ["a", "b", "c"] {
        call(&g, who, "search", false, None, None).await.unwrap();
    }
    let v = call(&g, "a", "search", false, None, None).await.unwrap_err();
    let c = &v["result"]["structuredContent"];
    let hash = c["payment_hash"].as_str().unwrap();
    assert!(call(&g, "b", "search", false, Some(hash), None).await.is_err(), "not paid yet");
    let preimage = purse.pay(c["invoice"].as_str().unwrap());
    // What pays for one tool doesn't pay for another.
    assert!(call(&g, "b", "paid", false, Some(hash), None).await.is_err());
    assert!(call(&g, "c", "search", false, None, None).await.is_err(), "it named nothing");
    assert!(paid(&call(&g, "b", "search", false, Some(hash), None).await));
    assert!(paid(&call(&g, "b", "search", false, Some(&preimage), None).await));
    assert!(call(&g, "b", "search", false, Some(&preimage), None).await.is_err());
}

#[tokio::test]
async fn nobody_is_asked_for_a_payment_that_cannot_be_made() {
    let purse = Purse::default();
    let g = gate(&purse);
    call(&g, "a", "search", true, None, None).await.unwrap();
    purse.down(true);
    let v = call(&g, "a", "search", true, None, None).await.unwrap_err();
    assert_eq!((v["result"]["isError"].clone(), v["result"].get("structuredContent")), (json!(true), None));
    // It is left alone for a minute; a wrong amount is refused each time.
    purse.down(false);
    assert_eq!(g.bill(5, "a", "").await, Err(NoBill::Unavailable));
    let g = gate(&purse);
    purse.0.wrong.store(true, Ordering::SeqCst);
    assert_eq!(g.bill(5, "a", "").await, Err(NoBill::Unavailable));
    purse.0.wrong.store(false, Ordering::SeqCst);
    assert_eq!(g.bill(5, "a", "").await.map(|b| b.network), Ok("regtest"));

    // Paid, but the wallet can't say so just now: the agent is told not to pay twice.
    let g = gate(&purse);
    call(&g, "a", "search", false, None, None).await.unwrap();
    let v = call(&g, "a", "search", false, None, None).await.unwrap_err();
    purse.pay(v["result"]["structuredContent"]["invoice"].as_str().unwrap());
    purse.down(true);
    let v = call(&g, "a", "search", false, None, None).await.unwrap_err();
    assert!(v["result"]["content"][0]["text"].as_str().unwrap().contains("don't pay twice"));
    purse.down(false);
    assert!(paid(&call(&g, "a", "search", false, None, None).await));
}

#[tokio::test]
async fn invoices_for_one_caller_are_limited() {
    let g = gate(&Purse::default());
    for _ in 0..PER_CALLER {
        g.bill(1, "a", "").await.unwrap();
    }
    assert_eq!(g.bill(1, "a", "").await, Err(NoBill::TooMany));
    assert!(g.bill(1, "b", "").await.is_ok());
}

#[test]
fn a_caller_says_that_it_pays_by_itself() {
    let g = gate(&Purse::default());
    let says = |caller: &str, header: &str, message: &Value| {
        let mut headers = HeaderMap::new();
        headers.insert("accept-payment", header.parse().unwrap());
        g.pays_by_itself(&Call { caller, headers: &headers, message })
    };
    for (h, yes) in
        [("lightning/charge", true), ("x402/exact, Lightning/*;q=0.5", true), ("lightning/charge;q=0", false), ("*/*", false), ("x402/exact", false)]
    {
        assert_eq!(says("a", h, &json!({})), yes, "{h}");
    }
    assert!(says("a", "", &json!({"params": {"_meta": {CREDENTIAL: {}}}})));
    g.connected("b", &json!({"capabilities": {"experimental": Gate::capability()}}));
    assert!(says("b", "", &json!({})) && !says("a", "", &json!({})));
}

#[test]
fn times_are_written_as_dates() {
    for (t, s) in
        [(0, "1970-01-01T00:00:00Z"), (951_782_400, "2000-02-29T00:00:00Z"), (1_798_169_597, "2026-12-25T03:33:17Z"), (-1, "1969-12-31T23:59:59Z")]
    {
        assert_eq!(rfc3339(t), s);
    }
}

#[cfg(feature = "btcpay")]
mod btcpay {
    use super::*;
    use axum::extract::{Path, State};
    use axum::routing::{get, post};
    use axum::{Json, Router, http::StatusCode};

    const KEY: &str = "test-key-of-the-stand-in";

    /// A stand-in BTCPay Server, answering as version 2.5.1 does (read from its source).
    async fn serve(purse: &Purse) -> String {
        type S = State<Purse>;
        async fn create(State(p): S, h: HeaderMap, Json(b): Json<Value>) -> (StatusCode, Json<Value>) {
            if h["authorization"] != format!("token {KEY}") {
                return (StatusCode::UNAUTHORIZED, Json(json!({"code": "unauthenticated"})));
            }
            if p.0.down.load(Ordering::SeqCst) {
                return (StatusCode::BAD_GATEWAY, Json(json!({})));
            }
            assert_eq!((b["currency"].clone(), b["checkout"]["paymentMethods"].clone()), (json!("SATS"), json!(["BTC-LN"])));
            assert!(b["metadata"]["orderId"].as_str().unwrap().starts_with("shop-") && b["metadata"]["itemDesc"] == "Example: 2 more searches");
            let i = p.make(b["amount"].as_str().unwrap().parse().unwrap());
            (StatusCode::OK, Json(json!({"id": i.id, "status": "New", "expirationTime": i.ends})))
        }
        async fn methods(State(p): S, Path(id): Path<String>) -> Json<Value> {
            let (sats, preimage) = lock(&p.0.made)[id[3..].parse::<usize>().unwrap()];
            let inv = encode(&format!("lnbcrt{}n", sats * 10), &Sha256::digest(preimage).into());
            Json(
                json!([{"activated": true, "paymentMethodId": "BTC-LN", "currency": "BTC", "destination": inv, "paymentLink": format!("lightning:{inv}")}]),
            )
        }
        async fn status(State(p): S, Path(id): Path<String>) -> Json<Value> {
            Json(json!({"id": id, "status": if p.is_paid(&id) { "Settled" } else { "New" }}))
        }
        let r = Router::new()
            .route("/api/v1/stores/abc/invoices", post(create))
            .route("/api/v1/stores/abc/invoices/{id}", get(status))
            .route("/api/v1/stores/abc/invoices/{id}/payment-methods", get(methods))
            .with_state(purse.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
        url
    }

    #[tokio::test]
    async fn a_btcpay_server_is_paid() {
        let purse = Purse::default();
        let url = serve(&purse).await;
        let sent = Arc::new(Mutex::new(0));
        let n = sent.clone();
        let wallet = BtcPay::new(&url, "abc", KEY).unwrap().orders("shop").send_with(move |rb| {
            *lock(&n) += 1;
            Box::pin(rb.send())
        });
        let offer = Offer { free: Some(0), sats: 500, uses: 1, buys: "2 more searches".into() };
        let g = Gate::new("Example", "mcp.example", &[1; 32], wallet, MemoryStore::default()).offer("search", offer.clone());
        let v = call(&g, "a", "search", false, None, None).await.unwrap_err();
        assert!(call(&g, "a", "search", false, None, None).await.is_err());
        purse.pay(v["result"]["structuredContent"]["invoice"].as_str().unwrap());
        assert!(paid(&call(&g, "a", "search", false, None, None).await));
        // Two requests make an invoice, and each look at it is one.
        assert_eq!(*lock(&sent), 4);

        // A wrong key, a server that fails or none at all: nobody is asked.
        let wrong = BtcPay::new(&url, "abc", "wrong").unwrap();
        let gone = BtcPay::new("http://127.0.0.1:9", "abc", KEY).unwrap();
        for w in [wrong, gone] {
            let g = Gate::new("Example", "mcp.example", &[1; 32], w, MemoryStore::default()).offer("search", offer.clone());
            assert_eq!(g.past_limit("a", "search", None).await, Past::Unavailable);
        }
    }

    #[test]
    fn settings_that_cannot_be_right_are_refused() {
        let b = BtcPay::new("https://pay.example/", "Abc123", "hush").unwrap();
        assert!(format!("{b:?}").contains("https://pay.example/api/v1/stores/Abc123") && !format!("{b:?}").contains("hush"));
        assert!(BtcPay::new("http://btcpay.btcpay.svc.cluster.local", "a", "k").is_ok());
        for (url, store, key, why) in [
            ("http://pay.example", "a", "k", BtcPayError::NotHttps),
            ("http://127.0.0.1.pay.example", "a", "k", BtcPayError::NotHttps),
            ("https://pay.example/api/v1/stores/x", "a", "k", BtcPayError::Url),
            ("pay.example", "a", "k", BtcPayError::Url),
            ("https://pay.example", "a/../b", "k", BtcPayError::Store),
            ("https://pay.example", "a", "a b", BtcPayError::Key),
        ] {
            assert_eq!(BtcPay::new(url, store, key).unwrap_err(), why, "{url} {store} {key}");
        }
    }
}
