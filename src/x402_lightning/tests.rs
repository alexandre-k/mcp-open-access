use super::*;
use axum::{Form, Json, Router, http::HeaderMap, routing::get, routing::post};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use lightning_invoice::{InvoiceBuilder, PaymentSecret};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const SERVER: &str = "https://mcp.example/mcp";
const NOW: i64 = 1_800_000_000;
const PASSWORD: &str = "limited-password-of-the-stand-in";

/// How a test invoice is made; the defaults are what the seller asks for.
#[derive(Clone)]
struct Make {
    currency: Currency,
    msat: u64,
    hash: Option<[u8; 32]>,
    expiry: u64,
    created: i64,
    key: u8,
    preimage: [u8; 32],
}

impl Make {
    fn new(sats: u64, hash: [u8; 32], preimage: [u8; 32]) -> Self {
        Make { currency: Currency::BitcoinTestnet, msat: sats * 1000, hash: Some(hash), expiry: 600, created: NOW, key: 7, preimage }
    }
    fn bolt11(&self) -> String {
        let key = SecretKey::from_slice(&[self.key; 32]).unwrap();
        let b = InvoiceBuilder::new(self.currency.clone());
        let b = match self.hash {
            Some(h) => b.description_hash(sha256::Hash::from_byte_array(h)).payment_hash(sha256::Hash::hash(&self.preimage)),
            None => b
                .invoice_description(lightning_invoice::Bolt11InvoiceDescription::Direct(lightning_invoice::Description::new("tip".into()).unwrap()))
                .payment_hash(sha256::Hash::hash(&self.preimage)),
        };
        b.amount_milli_satoshis(self.msat)
            .payment_secret(PaymentSecret([3; 32]))
            .duration_since_epoch(Duration::from_secs(self.created.unsigned_abs()))
            .min_final_cltv_expiry_delta(144)
            .expiry_time(Duration::from_secs(self.expiry))
            .build_signed(|m| Secp256k1::new().sign_ecdsa_recoverable(m, &key))
            .unwrap()
            .to_string()
    }
}

fn node_key(n: u8) -> String {
    SecretKey::from_slice(&[n; 32]).unwrap().public_key(&Secp256k1::new()).to_string()
}

/// A stand-in for the node: each invoice's preimage is its number, over and over.
#[derive(Clone, Default)]
struct TestNode {
    made: Arc<AtomicU8>,
    down: Arc<AtomicBool>,
    mainnet: bool,
}

impl Node for TestNode {
    fn key(&self) -> BoxFuture<'_, Result<String, String>> {
        Box::pin(async { Ok(node_key(7)) })
    }
    fn invoice<'a>(&'a self, sats: u64, h: &'a [u8; 32], _: Duration) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            if self.down.load(Ordering::SeqCst) {
                return Err("down".into());
            }
            let n = self.made.fetch_add(1, Ordering::SeqCst) + 1;
            let currency = if self.mainnet { Currency::Bitcoin } else { Currency::BitcoinTestnet };
            Ok(Make { currency, ..Make::new(sats, *h, [n; 32]) }.bolt11())
        })
    }
}

fn seller(node: TestNode) -> Seller {
    Seller::new(SERVER, Network::Testnet3, node, MemoryUsed::default())
}

async fn call(s: &Seller, args: &Value, meta: &Value, now: i64) -> Entry {
    let sale = Sale { caller: "a", tool: "tip", description: "A tip", message: "Optional.", sats: 21, arguments: Some(args), meta };
    s.enter_at(&sale, now).await
}

fn stopped(e: Entry) -> Value {
    match e {
        Entry::Stop(v) => v,
        Entry::Go { .. } => panic!("went on"),
    }
}

fn why(v: &Value) -> &str {
    assert_eq!((&v["isError"], &v["_meta"][RECEIPT]["success"]), (&json!(true), &json!(false)), "{v}");
    v["_meta"][RECEIPT]["errorReason"].as_str().unwrap()
}

/// The specification's own examples (scheme_exact_lnbtc.md, Request Binding Test Vectors).
#[test]
fn a_call_is_hashed_as_the_specification_says() {
    let h = |server: &str, tool: &str, article: &str| hex::encode(request_hash(server, tool, Some(&json!({"article": article}))).unwrap());
    let server = "https://api.example.com/mcp";
    assert_eq!(h(server, "get_article", "A"), "03941bfedc6af8a09b2f459fe83470284a76a8c75801caa9e1487a9276a693f4");
    assert_eq!(h(server, "get_article", "B"), "b3e425970d64cd4f08fc4d57a11b76da59ce6a5760d92687398c91f063120678");
    assert_eq!(h(server, "delete_article", "A"), "3a52bbf19dda8b5765a27246b12e805770298273b48526956c421f02fe043455");
    assert_eq!(h("https://other.example.com/mcp", "get_article", "A"), "96903c29186c6aabc95e48abafd8ce3ad32b4060f5d5bf22cf75f3fbfe816e45");
    assert_eq!(request_hash(server, "tip", None), request_hash(server, "tip", Some(&json!({}))), "no arguments are empty ones");
    assert_eq!(request_hash(server, "tip", Some(&Value::Null)), None);
}

/// The specification's example invoice carries what it says. It is only an example: it
/// names no payment-secret feature, which every wallet asks for, so it can't be paid and
/// is refused here.
#[test]
fn the_specifications_invoice_says_what_it_should() {
    let invoice = "lnbc250n1pj48ugqpp54y3u9s8ylemsv8l3ewyzzu0klhujvuvmkl6llchq23vy8rzjsf0qsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygshp5p4nz8am4uqj4q8a87z3sk4x6yk4dv2mvel34epw68qqkwy0xcqvqxqzfvcqpjr4rx6ls6j5rpwknuea64evlk7yfx56wmqcer5eerekdsn9tlv6v4ex9mlz5dtm9qapl3svwlqcf7837dmjkru9z9w4h2rvm0md52w2sqxrwu5f";
    let i: lightning_invoice::SignedRawBolt11Invoice = invoice.parse().unwrap();
    assert!(i.check_signature());
    assert_eq!(i.recover_payee_pub_key().unwrap().0.to_string(), "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    assert_eq!(i.payment_hash().unwrap().0.to_string(), "a923c2c0e4fe77061ff1cb882171f6fdf926719bb7f5ffe2e05458438c52825e");
    let request = "0d6623f775e025501fa7f0a30b54da25aad62b6ccfe35c85da38016711e6c018";
    assert_eq!((i.description_hash().unwrap().0.to_string().as_str(), i.amount_pico_btc()), (request, Some(250_000)));
    let t = Terms { network: Network::Mainnet, msat: 25_000, pay_to: "", timeout: 300, request: bytes32(request).unwrap() };
    assert_eq!(read(invoice, &t, 1_700_000_000).err(), Some("invalid_exact_lnbtc_invoice_decode_failed"));
}

#[tokio::test]
async fn an_agent_pays_and_the_proof_counts_once() {
    let s = seller(TestNode::default());
    let args = json!({"amount_sats": 21});
    let asked = stopped(call(&s, &args, &Value::Null, NOW).await);
    let r = required(&asked).unwrap();
    assert_eq!(asked["content"][0]["text"].as_str().unwrap(), r.to_string(), "the same as text");
    assert!(asked["_meta"].is_null(), "nothing failed");

    let q = quote_at(&r, Network::Testnet3, SERVER, "tip", Some(&args), NOW).unwrap();
    assert_eq!((q.msat, q.network, q.pay_to.clone(), q.ends), (21_000, Network::Testnet3, node_key(7), NOW + 600));
    let printed = format!("{{\"paymentHash\": \"{}\", \"paymentPreimage\": \"{}\"}}", q.hash, hex::encode([1; 32]).to_uppercase());
    assert_eq!(q.preimage(&printed), Some(hex::encode([1; 32])), "found in what a wallet prints");
    assert_eq!(q.payment(&hex::encode([9; 32])), None, "another invoice's");

    let meta = json!({PAYMENT: q.payment(&printed).unwrap()});
    // Another call with the same proof is not what was paid for.
    assert_eq!(why(&stopped(call(&s, &json!({"amount_sats": 21, "x": 1}), &meta, NOW).await)), "invalid_exact_lnbtc_request_mismatch");
    // The same call is, whatever the order or spacing of its arguments; and once.
    let Entry::Go { payment, receipt } = call(&s, &args, &meta, NOW + 5).await else { panic!("not taken") };
    assert_eq!((payment.hash.as_str(), payment.sats, payment.until), (q.hash.as_str(), 21, NOW + 600 + 60 + 3600));
    assert_eq!(receipt, json!({"success": true, "transaction": q.hash, "network": Network::Testnet3.id()}));
    let again = stopped(call(&s, &args, &meta, NOW + 6).await);
    assert_eq!(why(&again), "duplicate_settlement");
    let fresh = quote_at(&required(&again).unwrap(), Network::Testnet3, SERVER, "tip", Some(&args), NOW + 6).unwrap();
    assert_ne!(fresh.hash, q.hash, "with a new invoice");
}

#[tokio::test]
async fn a_changed_payment_does_not_count() {
    let s = seller(TestNode::default());
    let args = json!({});
    let r = required(&stopped(call(&s, &args, &Value::Null, NOW).await)).unwrap();
    let good = quote_at(&r, Network::Testnet3, SERVER, "tip", Some(&args), NOW).unwrap().payment(&hex::encode([1; 32])).unwrap();
    let request = request_hash(SERVER, "tip", Some(&args)).unwrap();
    let make = Make::new(21, request, [1; 32]);
    let other = request_hash(SERVER, "other", None).unwrap();
    let cases: Vec<(&str, Value, &str)> = vec![
        ("/x402Version", json!(1), "unsupported_scheme"),
        ("/accepted/scheme", json!("upto"), "unsupported_scheme"),
        ("/accepted/network", json!(Network::Mainnet.id()), "network_mismatch"),
        ("/accepted/asset", json!("USDC"), "invalid_exact_lnbtc_asset"),
        ("/accepted/amount", json!("+21000"), "invalid_exact_lnbtc_amount"),
        ("/accepted/amount", json!("1000"), "invalid_exact_lnbtc_amount_mismatch"),
        ("/accepted/payTo", json!(node_key(8)), "invalid_exact_lnbtc_pay_to_mismatch"),
        ("/accepted/maxTimeoutSeconds", json!(601), "invalid_exact_lnbtc_max_timeout_mismatch"),
        ("/accepted/extra/assetTransferMethod", json!("bolt12"), "invalid_exact_lnbtc_asset_transfer_method"),
        ("/accepted/extra/paymentFlow", json!("later"), "invalid_exact_lnbtc_payment_flow"),
        ("/accepted/extra/requestHash", Value::Null, "invalid_exact_lnbtc_request_binding"),
        ("/accepted/extra/requestHash", json!(hex::encode(other)), "invalid_exact_lnbtc_request_mismatch"),
        ("/accepted/extra/requestBindingProfile", json!("http:1"), "invalid_exact_lnbtc_request_mismatch"),
        ("/accepted/extra/invoice", Value::Null, "invalid_exact_lnbtc_invoice_missing"),
        ("/accepted/extra/invoice", json!("lntb1junk"), "invalid_exact_lnbtc_invoice_decode_failed"),
        ("/accepted/extra/invoice", json!(Make { hash: None, ..make.clone() }.bolt11()), "invalid_exact_lnbtc_invoice_description"),
        ("/accepted/extra/invoice", json!(Make { hash: Some(other), ..make.clone() }.bolt11()), "invalid_exact_lnbtc_invoice_request_mismatch"),
        // Made by the payer's own node, to pay itself.
        ("/accepted/extra/invoice", json!(Make { key: 8, ..make.clone() }.bolt11()), "invalid_exact_lnbtc_invoice_payee_mismatch"),
        (
            "/accepted/extra/invoice",
            json!(Make { currency: Currency::Bitcoin, ..make.clone() }.bolt11()),
            "invalid_exact_lnbtc_invoice_currency_mismatch",
        ),
        ("/accepted/extra/invoice", json!(Make { msat: 1000, ..make.clone() }.bolt11()), "invalid_exact_lnbtc_invoice_amount_mismatch"),
        ("/accepted/extra/invoice", json!(Make { expiry: 3600, ..make.clone() }.bolt11()), "invalid_exact_lnbtc_invoice_expiry_mismatch"),
        ("/accepted/extra/invoice", json!(Make { created: NOW + 61, ..make.clone() }.bolt11()), "invalid_exact_lnbtc_invoice_created_in_future"),
        ("/payload/preimage", Value::Null, "invalid_exact_lnbtc_preimage_missing"),
        ("/payload/preimage", json!("AB"), "invalid_exact_lnbtc_preimage_malformed"),
        ("/payload/preimage", json!("ab"), "invalid_exact_lnbtc_preimage_length"),
        ("/payload/preimage", json!(hex::encode([2; 32])), "invalid_exact_lnbtc_preimage_hash_mismatch"),
    ];
    for (n, (at, v, reason)) in cases.into_iter().enumerate() {
        let mut p = good.clone();
        *p.pointer_mut(at).unwrap() = v;
        // A new ten minutes each time, so the limit on invoices is not in the way.
        let sale =
            Sale { caller: &n.to_string(), tool: "tip", description: "", message: "", sats: 21, arguments: Some(&args), meta: &json!({PAYMENT: p}) };
        assert_eq!(why(&stopped(s.enter_at(&sale, NOW).await)), reason, "{at}");
    }
    // Good for a minute after the invoice's end, and no longer.
    let meta = json!({PAYMENT: good});
    assert_eq!(why(&stopped(call(&s, &args, &meta, NOW + 661).await)), "invalid_exact_lnbtc_invoice_expired");
    assert!(matches!(call(&s, &args, &meta, NOW + 660).await, Entry::Go { .. }));
}

#[tokio::test]
async fn nothing_is_asked_that_could_not_count() {
    let plain = |v: &Value| required(v).is_none() && v["isError"] == true;
    // The node is on the other network than the setting says.
    let s = seller(TestNode { mainnet: true, ..TestNode::default() });
    assert!(plain(&stopped(call(&s, &json!({}), &Value::Null, NOW).await)));
    // It is down, and then it is back.
    let node = TestNode::default();
    let s = seller(node.clone());
    node.down.store(true, Ordering::SeqCst);
    assert!(plain(&stopped(call(&s, &json!({}), &Value::Null, NOW).await)));
    node.down.store(false, Ordering::SeqCst);
    // A caller has ten invoices in ten minutes, the failed one included.
    for _ in 1..EACH {
        assert!(!plain(&stopped(call(&s, &json!({}), &Value::Null, NOW).await)));
    }
    assert!(plain(&stopped(call(&s, &json!({}), &Value::Null, NOW).await)));
    assert!(!plain(&stopped(call(&s, &json!({}), &Value::Null, NOW + 600).await)));
}

#[tokio::test]
async fn the_payer_refuses_what_it_did_not_ask_for() {
    let s = seller(TestNode::default());
    let args = json!({"amount_sats": 21});
    let r = required(&stopped(call(&s, &args, &Value::Null, NOW).await)).unwrap();
    let ask = |r: &Value, n: Network, server: &str, a: &Value, now: i64| quote_at(r, n, server, "tip", Some(a), now);
    assert!(ask(&r, Network::Testnet3, SERVER, &args, NOW).is_ok());
    let e = ask(&r, Network::Mainnet, SERVER, &args, NOW).unwrap_err();
    assert!(e.contains("testnet3") && e.contains("mainnet"), "{e}");
    assert!(ask(&r, Network::Testnet3, "https://other.example/mcp", &args, NOW).is_err());
    assert!(ask(&r, Network::Testnet3, SERVER, &json!({"amount_sats": 22}), NOW).is_err());
    assert!(ask(&r, Network::Testnet3, SERVER, &args, NOW + 600).is_err(), "too late to pay");
    let request = request_hash(SERVER, "tip", Some(&args)).unwrap();
    for (at, v) in [
        ("/accepts/0/amount", json!("1000")),
        ("/accepts/0/payTo", json!(node_key(8))),
        ("/accepts/0/maxTimeoutSeconds", json!(60)),
        ("/accepts/0/extra/paymentFlow", Value::Null),
        // The amount shown is small, the invoice's is not.
        ("/accepts/0/extra/invoice", json!(Make::new(21_000, request, [1; 32]).bolt11())),
        ("/accepts/0/extra/invoice", json!(Make { currency: Currency::Bitcoin, ..Make::new(21, request, [1; 32]) }.bolt11())),
    ] {
        let mut r = r.clone();
        *r.pointer_mut(at).unwrap() = v;
        assert!(ask(&r, Network::Testnet3, SERVER, &args, NOW).is_err(), "{at}");
    }
}

#[test]
fn networks_have_names() {
    for n in [Network::Testnet3, Network::Mainnet] {
        assert_eq!((Network::parse(&n.to_string()), Network::parse(n.id())), (Some(n), Some(n)));
    }
    assert_eq!((Network::parse("testnet"), Network::parse("testnet4"), Network::parse("")), (Some(Network::Testnet3), None, None));
}

/// phoenixd's answers, as version 0.9.5's source gives them (Api.kt, JsonSerializers.kt).
#[cfg(feature = "phoenixd")]
#[tokio::test]
async fn phoenixd_is_asked_as_it_expects() {
    let signed_in = |h: &HeaderMap| {
        use base64::Engine;
        h["authorization"].to_str().unwrap() == format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!(":{PASSWORD}")))
    };
    let r = Router::new()
        .route(
            "/getinfo",
            get(move |h: HeaderMap| async move {
                assert!(signed_in(&h));
                Json(json!({"nodeId": node_key(7), "channels": [], "chain": "testnet3", "blockHeight": 1, "version": "0.9.5"}))
            }),
        )
        .route(
            "/createinvoice",
            post(move |h: HeaderMap, Form(f): Form<HashMap<String, String>>| async move {
                assert!(signed_in(&h) && !f.contains_key("description"));
                let (sats, hash) = (f["amountSat"].parse().unwrap(), bytes32(&f["descriptionHash"]).unwrap());
                let m = Make { created: now(), expiry: f["expirySeconds"].parse().unwrap(), ..Make::new(sats, hash, [1; 32]) };
                Json(json!({"amountSat": sats, "paymentHash": hex::encode(Sha256::digest([1; 32])), "serialized": m.bolt11()}))
            }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    let node = Phoenixd::new(&url, PASSWORD).unwrap();
    assert!(!format!("{node:?}").contains(PASSWORD));
    let s = Seller::new(SERVER, Network::Testnet3, node, MemoryUsed::default());
    let sale = |meta| Sale { caller: "a", tool: "tip", description: "A tip", message: "Optional.", sats: 21, arguments: None, meta };
    let r = required(&stopped(s.enter(&sale(&Value::Null)).await)).unwrap();
    let q = quote(&r, Network::Testnet3, SERVER, "tip", None).unwrap();
    let meta = json!({PAYMENT: q.payment(&hex::encode([1; 32])).unwrap()});
    assert!(matches!(s.enter(&sale(&meta)).await, Entry::Go { .. }));

    for (url, password, e) in [
        ("http://node.example:9740", "x", PhoenixdError::NotHttps),
        ("https://node.example/api", "x", PhoenixdError::Url),
        ("http://127.0.0.1:9740", "", PhoenixdError::Password),
        ("http://127.0.0.1:9740", "a b", PhoenixdError::Password),
    ] {
        assert_eq!(Phoenixd::new(url, password).err(), Some(e));
    }
    assert!(Phoenixd::new("http://phoenixd.news.svc.cluster.local:9740/", "x").is_ok());
}
