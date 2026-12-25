//! Unit and integration tests for the multi-protocol HTTP 402 library.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;

use crate::BoxFuture;
use crate::client::{ClientError, PaymentClient, RailPreference, SpendingPolicy};
use crate::core::{
    Amount, HeaderMap, Network, PaymentTerms, ProblemDetails, ProtocolId, Redacted,
    RequestSnapshot, Unit, content_digest_sha256, ct_eq, hmac_sha256, validate_url_tls,
    verify_content_digest, verify_hmac_sha256,
};
use crate::mcp;
use crate::protocols::cashu::{
    CashuMintClient, CashuPaymentRequest, CashuProof, CashuServerConfig, CashuServerHandler,
    CashuTokenGroup, CashuTokenV4, Nut10Lock, validate_client_nut10_lock,
};
use crate::protocols::l402::Macaroon;
use crate::protocols::mpp::{
    MppCredentialPayload, compute_challenge_id, parse_accept_payment, verify_challenge_id,
};
#[cfg(feature = "x402")]
use crate::protocols::x402::{
    FacilitatorClient, FacilitatorSettleResult, FacilitatorVerifyResult, X402Accept,
    X402PaymentPayload, X402PaymentRequired, X402Resource, X402ServerConfig, X402ServerHandler,
    encode_payment_signature,
};
use crate::protocols::ProtocolError;
use crate::server::{InMemoryReplayStore, PaymentServer, ServerConfig, VerificationOutcome};

#[test]
fn test_core_headers_and_redaction() {
    let mut hdrs = HeaderMap::new();
    hdrs.append("WWW-Authenticate", "L402 macaroon=\"m1\", invoice=\"lnbc1\"");
    hdrs.append("www-authenticate", "Payment id=\"abc\", method=\"lightning\"");
    assert_eq!(hdrs.get_all("WWW-Authenticate").len(), 2);

    let http_hdrs = hdrs.to_http_headers().expect("to http::HeaderMap");
    let roundtrip = HeaderMap::from_http_headers(&http_hdrs);
    assert_eq!(roundtrip.get_all("www-authenticate").len(), 2);

    let secret = Redacted::new("super_secret_preimage".to_string());
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(secret.expose(), "super_secret_preimage");

    assert!(ct_eq(b"hello", b"hello"));
    assert!(!ct_eq(b"hello", b"world"));
    assert!(!ct_eq(b"hello", b"hell"));

    let tag = hmac_sha256(b"key", b"msg");
    assert!(verify_hmac_sha256(b"key", b"msg", &tag));
    assert!(!verify_hmac_sha256(b"wrong", b"msg", &tag));
}

#[test]
fn test_request_binding_and_tls() {
    let snap1 = RequestSnapshot::new("post", "https://api.example.com/pay", Some("application/json".into()), b"{\"a\":1}".to_vec());
    let snap2 = RequestSnapshot::new("POST", "https://api.example.com/pay", Some("application/json".into()), b"{\"a\":1}".to_vec());
    let snap3 = RequestSnapshot::new("POST", "https://api.example.com/pay", Some("application/json".into()), b"{\"a\":2}".to_vec());
    assert_eq!(snap1.http1_description_hash(), snap2.http1_description_hash());
    assert_ne!(snap1.http1_description_hash(), snap3.http1_description_hash());

    let digest = content_digest_sha256(b"hello world");
    assert!(verify_content_digest(b"hello world", &digest));
    assert!(!verify_content_digest(b"hello!", &digest));

    assert!(validate_url_tls("http://example.com/api", false).is_err());
    assert!(validate_url_tls("http://localhost:8080/api", true).is_ok());
    assert!(validate_url_tls("https://example.com/api", false).is_ok());
}

#[test]
fn test_l402_macaroon_mint_attenuate_and_verify() {
    let root_key = b"l402-root-secret-key";
    let mut mac = Macaroon::mint(
        root_key,
        "hash123",
        Some("https://api.example.com".into()),
        vec!["payment_hash = abcd".into(), "amount = 100".into()],
    );
    assert!(mac.verify_signature(root_key));

    // Client-side caveat attenuation without knowing root_key.
    mac.attenuate("scope = read").expect("attenuate");
    assert!(mac.verify_signature(root_key));
    assert_eq!(mac.get_caveat("scope"), Some("read"));

    // Tampering fails verification.
    let mut tampered = mac.clone();
    tampered.caveats[1] = "amount = 1".into();
    assert!(!tampered.verify_signature(root_key));

    // Roundtrip base64.
    let b64 = mac.to_base64();
    let decoded = Macaroon::from_base64(&b64).expect("decode macaroon");
    assert_eq!(decoded, mac);
}

#[test]
fn test_mpp_accept_payment_and_hmac_binding() {
    let mut hdrs = HeaderMap::new();
    hdrs.insert("Accept-Payment", "tempo/charge;q=0.4, lightning/charge;q=0.9, card/charge;q=0");
    let prefs = parse_accept_payment(&hdrs);
    assert_eq!(prefs.len(), 2);
    assert_eq!(prefs[0].0, "lightning/charge");
    assert_eq!(prefs[1].0, "tempo/charge");

    let key = b"mpp-hmac-key";
    let id = compute_challenge_id(key, "realm", "lightning", "charge", "req_b64", 999999, "sha-256=:abc:", "Payment-Authorization");
    assert!(verify_challenge_id(key, &id, "realm", "lightning", "charge", "req_b64", 999999, "sha-256=:abc:", "Payment-Authorization"));
    assert!(!verify_challenge_id(key, &id, "other", "lightning", "charge", "req_b64", 999999, "sha-256=:abc:", "Payment-Authorization"));

    let prob = ProblemDetails::payment_required("Bad Proof", "preimage mismatch");
    assert_eq!(prob.status, 402);
    assert_eq!(ProblemDetails::CONTENT_TYPE, "application/problem+json");
}

#[test]
fn test_cashu_nut18_nut26_cashub_and_nut10_hardening() {
    let req = CashuPaymentRequest {
        id: Some("req1".into()),
        amount: Some(50),
        unit: Some("sat".into()),
        mints: vec!["https://mint.example.com".into()],
        description: Some("API call".into()),
        nut10: Some(Nut10Lock {
            kind: "P2PK".into(),
            data: "02abcdef".into(),
            tags: vec![],
        }),
    };
    let n18 = req.encode_nut18();
    assert!(n18.starts_with("creqA"));
    assert_eq!(CashuPaymentRequest::decode(&n18).expect("decode nut18"), req);

    let n26 = req.encode_nut26().expect("encode nut26");
    assert!(n26.starts_with("creqb1"));
    assert_eq!(CashuPaymentRequest::decode(&n26).expect("decode nut26"), req);

    let tok = CashuTokenV4 {
        mint: "https://mint.example.com".into(),
        unit: "sat".into(),
        memo: None,
        token: vec![CashuTokenGroup {
            id: vec![0x00, 0x01, 0x02],
            proofs: vec![CashuProof {
                amount: 50,
                secret: "secret_1".into(),
                c: vec![0x02; 33],
                witness: None,
            }],
        }],
    };
    let encoded_tok = tok.encode();
    assert!(encoded_tok.starts_with("cashuB"));
    assert_eq!(CashuTokenV4::decode(&encoded_tok).expect("decode cashuB"), tok);

    // NUT-10 lock hardening.
    let good_mint_info = json!({ "nuts": { "10": { "supported": true }, "11": { "supported": true } } });
    let bad_mint_info = json!({ "nuts": { "10": { "supported": true }, "11": { "supported": false } } });
    let clean_lock = Nut10Lock { kind: "P2PK".into(), data: "02abc".into(), tags: vec![] };
    assert!(validate_client_nut10_lock(&clean_lock, &good_mint_info).is_ok());
    assert!(validate_client_nut10_lock(&clean_lock, &bad_mint_info).is_err());

    let refund_lock = Nut10Lock {
        kind: "P2PK".into(),
        data: "02abc".into(),
        tags: vec![vec!["refund".into(), "02evil".into()]],
    };
    assert!(validate_client_nut10_lock(&refund_lock, &good_mint_info).is_err());
}

struct MockCashuMint;
impl CashuMintClient for MockCashuMint {
    fn redeem<'a>(
        &'a self,
        _token: &'a CashuTokenV4,
        _expected_amount: u64,
        _expected_unit: &'a str,
        _expected_lock: Option<&'a Nut10Lock>,
    ) -> BoxFuture<'a, Result<String, ProtocolError>> {
        Box::pin(async { Ok("cashu_tx_1".into()) })
    }
}

#[cfg(feature = "x402")]
struct MockFacilitator {
    accept: bool,
}
#[cfg(feature = "x402")]
impl FacilitatorClient for MockFacilitator {
    fn verify<'a>(
        &'a self,
        _p: &'a X402PaymentPayload,
        _r: &'a X402Accept,
    ) -> BoxFuture<'a, Result<FacilitatorVerifyResult, ProtocolError>> {
        let accept = self.accept;
        Box::pin(async move {
            Ok(FacilitatorVerifyResult {
                valid: accept,
                payer: Some("0x1234".into()),
                invalid_reason: (!accept).then(|| "bad signature".into()),
            })
        })
    }
    fn settle<'a>(
        &'a self,
        _p: &'a X402PaymentPayload,
        r: &'a X402Accept,
    ) -> BoxFuture<'a, Result<FacilitatorSettleResult, ProtocolError>> {
        let net = r.network.clone();
        Box::pin(async move {
            Ok(FacilitatorSettleResult {
                success: true,
                transaction: "0xtxhash".into(),
                network: net,
                payer: Some("0x1234".into()),
                error_reason: None,
            })
        })
    }
}

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    const VTABLE: RawWakerVTable = RawWakerVTable::new(
        |p| RawWaker::new(p, &VTABLE),
        |_| {},
        |_| {},
        |_| {},
    );
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

#[test]
fn test_server_cashu_nut24_400_and_replay_protection() {
    block_on(async {
        let replay = Arc::new(InMemoryReplayStore::new());
        let mut server = PaymentServer::new(ServerConfig::default(), replay.clone(), None);
        server.register_protocol(CashuServerHandler::new(
            CashuServerConfig {
                allowed_mints: vec!["https://mint.example.com".into()],
                use_nut26: false,
                required_lock: None,
            },
            MockCashuMint,
        ));

        let snap = RequestSnapshot::new("GET", "https://api.example.com/data", None, vec![]);
        let terms = PaymentTerms::one_shot_sats(50, 300);

        // Issue challenge.
        let ch = server.issue_challenge(&snap, &terms).await.expect("issue challenge");
        assert_eq!(ch.status, 402);
        assert!(ch.headers.get("x-cashu").unwrap().starts_with("creqA"));

        // Wrong mint -> HTTP 400 per NUT-24.
        let bad_tok = CashuTokenV4 {
            mint: "https://evil.example.com".into(),
            unit: "sat".into(),
            memo: None,
            token: vec![CashuTokenGroup {
                id: vec![1],
                proofs: vec![CashuProof { amount: 50, secret: "s1".into(), c: vec![2; 33], witness: None }],
            }],
        };
        let mut req_hdrs = HeaderMap::new();
        req_hdrs.insert("x-cashu", bad_tok.encode());
        match server.verify_and_settle(&snap, &req_hdrs, &terms).await.unwrap() {
            VerificationOutcome::Rejected { status, .. } => assert_eq!(status, 400),
            _ => panic!("expected 400 rejection"),
        }

        // Valid token -> Accepted, second spend -> Rejected (replay).
        let good_tok = CashuTokenV4 {
            mint: "https://mint.example.com".into(),
            unit: "sat".into(),
            memo: None,
            token: vec![CashuTokenGroup {
                id: vec![1],
                proofs: vec![CashuProof { amount: 50, secret: "s2".into(), c: vec![2; 33], witness: None }],
            }],
        };
        req_hdrs.insert("x-cashu", good_tok.encode());
        assert!(matches!(
            server.verify_and_settle(&snap, &req_hdrs, &terms).await.unwrap(),
            VerificationOutcome::Accepted { .. }
        ));
        assert!(matches!(
            server.verify_and_settle(&snap, &req_hdrs, &terms).await.unwrap(),
            VerificationOutcome::Rejected { status: 400, .. }
        ));
    });
}

#[cfg(feature = "x402")]
#[test]
fn test_x402_payment_response_always_emitted_on_failure() {
    block_on(async {
        let replay = Arc::new(InMemoryReplayStore::new());
        let accept = X402Accept {
            scheme: "exact".into(),
            network: "eip155:84532".into(),
            amount: "10000".into(),
            asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e".into(),
            pay_to: "0x1111111111111111111111111111111111111111".into(),
            max_timeout_seconds: 60,
            extra: json!({}),
        };
        let mut server = PaymentServer::new(ServerConfig::default(), replay, None);
        let handler = X402ServerHandler::new(
            X402ServerConfig {
                allow_v1_compat: false,
                facilitator_accepts: vec![accept.clone()],
            },
            Some(Box::new(MockFacilitator { accept: false })),
        );
        server.register_protocol(handler);

        let snap = RequestSnapshot::new("POST", "https://api.example.com/run", None, vec![]);
        let terms = PaymentTerms {
            amount: Amount::new(10000),
            unit: Unit::UsdMicros,
            ttl_secs: 60,
            reusable: false,
            scope: None,
            realm: None,
            resource: None,
        };
        let sig = encode_payment_signature(&serde_json::to_value(&accept).unwrap(), &json!({"sig": "0xbad"}));
        let mut hdrs = HeaderMap::new();
        hdrs.insert("payment-signature", sig);

        match server.verify_and_settle(&snap, &hdrs, &terms).await.unwrap() {
            VerificationOutcome::Rejected { status, headers, .. } => {
                assert_eq!(status, 402);
                assert!(headers.contains("payment-response"), "PAYMENT-RESPONSE must be emitted on failure");
            }
            _ => panic!("expected rejection"),
        }
    });
}

#[test]
fn test_client_spending_policy_fail_closed() {
    let mut max_req = HashMap::new();
    max_req.insert(Unit::Sat, 100);
    let policy = SpendingPolicy {
        allow_insecure_http_for_tests: false,
        max_per_request: max_req,
        ..Default::default()
    };
    let client = PaymentClient::new(policy, RailPreference::default_order());
    let ch = crate::core::ParsedChallenge {
        protocol: ProtocolId::L402,
        rail: "lightning".into(),
        amount: Amount::new(50),
        unit: Unit::Sat,
        network: Some(Network::BitcoinMainnet),
        expires_at: Some(crate::now() + 120),
        raw: json!({}),
    };

    // Non-HTTPS rejected by default.
    let http_req = RequestSnapshot::new("GET", "http://example.com/resource", None, vec![]);
    assert!(matches!(client.check_policy(&ch, &http_req), Err(ClientError::Core(_))));

    // Over-budget rejected.
    let https_req = RequestSnapshot::new("GET", "https://example.com/resource", None, vec![]);
    assert!(client.check_policy(&ch, &https_req).is_ok());

    let expensive = crate::core::ParsedChallenge {
        amount: Amount::new(101),
        ..ch
    };
    assert!(matches!(
        client.check_policy(&expensive, &https_req),
        Err(ClientError::PolicyRejected(_))
    ));
}

#[test]
fn test_mcp_codecs_roundtrip() {
    #[cfg(feature = "x402")]
    {
        let pr = X402PaymentRequired {
            x402_version: 2,
            resource: X402Resource {
                url: "https://mcp.example/mcp".into(),
                description: None,
                mime_type: None,
            },
            accepts: vec![],
            error: None,
        };
        let tool_res = mcp::x402::encode_payment_required_tool_result(&pr);
        let decoded = mcp::x402::decode_payment_required_tool_result(&tool_res).expect("decode x402 tool result");
        assert_eq!(decoded, pr);
    }

    let err_obj = mcp::mpp::encode_payment_required_error("Payment required", json!([{"method": "lightning"}]));
    assert!(mcp::mpp::decode_payment_required_error(&err_obj).is_some());

    let mut meta = json!({});
    let cred = MppCredentialPayload {
        id: "id1".into(),
        method: "lightning".into(),
        intent: "charge".into(),
        realm: None,
        request: None,
        expires: None,
        digest: None,
        header: None,
        credential: json!({"preimage": "00"}),
    };
    mcp::mpp::attach_credential_meta(&mut meta, &cred);
    assert_eq!(mcp::mpp::extract_credential_meta(&meta).unwrap(), cred);
}
