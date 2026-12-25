# How to Use `mcp-open-access` (Multi-Protocol HTTP 402)

`mcp-open-access` provides a standalone, application-agnostic HTTP `402 Payment Required` library that separate **server** and **client** codebases can depend on independently via Cargo feature flags.

Supported protocols:
- **x402** (v2 primary, optional v1 `X-PAYMENT` read compatibility; `lnbtc` + pluggable `FacilitatorClient`)
- **L402** (Lightning Labs `WWW-Authenticate: L402`, client `LSAT` parsing, HMAC-SHA256 macaroons with client-side caveat attenuation)
- **MPP** (Machine Payments Protocol, `draft-httpauth-payment-01`: `Accept-Payment`, JCS RFC 8785, HMAC-bound `id`, RFC 9530 `Content-Digest`, RFC 9457 Problem Details)
- **Cashu** (NUT-24 `X-Cashu`: NUT-18 `creqA` & NUT-26 `creqB`, `cashuB` v4 tokens, NUT-10 P2PK lock hardening)

---

## 1. Cargo Dependencies

Enable only the role (`server` or `client`), protocols, and adapters each binary needs:

### Server crate `Cargo.toml`
```toml
[dependencies]
mcp-open-access = { version = "0.5", default-features = false, features = ["server", "x402", "l402", "mpp", "cashu", "axum"] }
```

### Client crate `Cargo.toml`
```toml
[dependencies]
mcp-open-access = { version = "0.5", default-features = false, features = ["client", "x402", "l402", "mpp", "cashu", "reqwest"] }
```

Add `"mcp"` to either if you also need MCP JSON-RPC codecs (`mcp_open_access::mcp`).

---

## 2. Server Setup (`PaymentServer`)

### Step 1: Implement your backends
Implement the minimal async traits for the backends you use:
- **`LightningBackend`** (for `x402:lnbtc`, `l402`, `mpp:lightning`): `node_pubkey()`, `network()`, `create_invoice(amount_msat, description_hash, expiry_secs)`.
- **`ReplayStore`**: `claim_once(proof_key, ttl_secs, receipt)` and `get_receipt(proof_key)`.
  > **Important:** `InMemoryReplayStore` is strictly for tests and local development. Production servers must provide a durable, shared `ReplayStore` (e.g., Postgres/Redis) keyed by `proof_key` so spent proofs cannot be replayed across restarts, replicas, or protocols.
- **`FacilitatorClient`** (optional, for EVM/Solana x402 rails).
- **`CashuMintClient`** (optional, for Cashu NUT-24 redemption).
- **`ChallengeRateLimiter`** (optional, to throttle unauthenticated `402` invoice minting).

### Step 2: Wire `PaymentServer` and register protocols

```rust
use std::sync::Arc;
use mcp_open_access::protocols::cashu::{CashuServerConfig, CashuServerHandler};
use mcp_open_access::protocols::l402::L402ServerHandler;
use mcp_open_access::protocols::mpp::{MppServerConfig, MppServerHandler};
use mcp_open_access::protocols::x402::{X402ServerConfig, X402ServerHandler};
use mcp_open_access::server::{InMemoryReplayStore, LightningBackend, PaymentServer, ServerConfig};

fn build_server(ln: Arc<dyn LightningBackend>, cashu_mint: MyCashuMint) -> PaymentServer {
    let replay_store = Arc::new(InMemoryReplayStore::new()); // Use a DB-backed ReplayStore in prod!
    let mut server = PaymentServer::new(ServerConfig::default(), replay_store, Some(ln));

    server.register_protocol(X402ServerHandler::new(
        X402ServerConfig::default(),
        None, // Or Some(Box::new(my_facilitator)) for EVM/Solana
    ));
    server.register_protocol(L402ServerHandler::new(
        b"32-byte-l402-root-secret-key-here".to_vec(),
        Some("https://api.example.com".to_string()),
        false, // accept_legacy_lsat
    ));
    server.register_protocol(MppServerHandler::new(
        b"32-byte-mpp-hmac-secret-key-here".to_vec(),
        MppServerConfig {
            realm: "api.example.com".to_string(),
            avoid_auth_collision: true, // advertises header="Payment-Authorization"
        },
        vec![], // Optional custom MppMethodHandler implementations (e.g. tempo, usdc)
    ));
    server.register_protocol(CashuServerHandler::new(
        CashuServerConfig {
            allowed_mints: vec!["https://mint.example.com".to_string()],
            use_nut26: false, // false = creqA (NUT-18), true = creqB (NUT-26)
            required_lock: None,
        },
        cashu_mint,
    ));

    server
}
```

### Step 3: Authz-Before-Settlement in your route handler

Always check authorization/ACL **before** calling `verify_and_settle`, so unauthorized callers never settle a payment or receive a receipt:

```rust
use mcp_open_access::core::{HeaderMap, PaymentTerms, RequestSnapshot};
use mcp_open_access::server::{PaymentServer, VerificationOutcome};

async fn route_handler(
    server: &PaymentServer,
    headers: &HeaderMap,
    method: &str,
    url: &str,
    content_type: Option<String>,
    body: Vec<u8>,
    is_authorized: bool,
) {
    // 1. Run your own authz/session/ACL checks first.
    if !is_authorized {
        // Return 401/403 immediately without touching payment.
        return;
    }

    let snapshot = RequestSnapshot::new(method, url, content_type, body);
    let terms = PaymentTerms::one_shot_sats(100, 300);

    // 2. Check if a payment credential is present before settling.
    if server.extract_credential(headers).is_none() {
        let ch = server.issue_challenge(&snapshot, &terms).await.unwrap();
        // Return HTTP 402 with `ch.headers`, `ch.body`, `ch.content_type`.
        // For one-shot terms, x402:lnbtc, l402, and mpp:lightning share one BOLT11 invoice.
        let _ = ch;
        return;
    }

    // 3. Deterministically verify and settle.
    match server.verify_and_settle(&snapshot, headers, &terms).await.unwrap() {
        VerificationOutcome::Accepted { receipt, response_headers } => {
            // Execute your handler and attach `response_headers` (PAYMENT-RESPONSE / Payment-Receipt).
            let _ = (receipt, response_headers);
        }
        VerificationOutcome::Rejected { status, headers, body, content_type, reason } => {
            // Return `status` (402 for x402/L402/MPP, 400 for Cashu NUT-24) with `headers` and `body`.
            let _ = (status, headers, body, content_type, reason);
        }
    }
}
```

With the `axum` feature enabled, use `mcp_open_access::server::axum::{challenge_into_response, outcome_into_result}` to convert `ChallengeResponse` and `VerificationOutcome` directly into `axum::response::Response`.

---

## 3. Client Setup (`PaymentClient` & `PayingHttpClient`)

### Step 1: Configure fail-closed `SpendingPolicy`

`SpendingPolicy::default()` is fail-closed: it requires `https://` and allows `0` spend until you explicitly configure limits.

```rust
use std::collections::HashMap;
use std::sync::Arc;
use mcp_open_access::client::{PaymentClient, RailPreference, SpendingPolicy};
use mcp_open_access::core::{Network, Unit};

fn build_client(ln_wallet: Arc<dyn mcp_open_access::client::LightningWallet>) -> PaymentClient {
    let mut max_per_request = HashMap::new();
    max_per_request.insert(Unit::Sat, 500);

    let mut max_per_domain = HashMap::new();
    max_per_domain.insert(Unit::Sat, 5_000);

    let mut max_global = HashMap::new();
    max_global.insert(Unit::Sat, 50_000);

    let policy = SpendingPolicy {
        allow_insecure_http_for_tests: false, // keep false outside local tests
        max_per_request,
        max_per_domain,
        max_global,
        allowed_networks: Some(vec![Network::BitcoinMainnet]),
        allowed_units: Some(vec![Unit::Sat]),
        allowed_cashu_mints: Some(vec!["https://mint.example.com".to_string()]),
        min_ttl_secs: 10,
        ..Default::default()
    };

    PaymentClient::new(policy, RailPreference::default_order())
        .with_lightning_wallet(ln_wallet)
}
```

### Step 2: Execute requests with `PayingHttpClient` (`reqwest` feature)

`PayingHttpClient` sends the request with `Accept-Payment`, handles HTTP `402` by selecting the highest-priority compatible rail, enforces `SpendingPolicy` (including BOLT11 `http:1` `description_hash` / `payTo` checks and Cashu NUT-10 P2PK lock hardening), pays, and retries **at most once**:

```rust
use std::sync::Arc;
use mcp_open_access::client::reqwest::PayingHttpClient;
use mcp_open_access::client::PaymentClient;

async fn call_paid_api(payment: Arc<PaymentClient>) -> Result<(), Box<dyn std::error::Error>> {
    let client = PayingHttpClient::new(reqwest::Client::new(), payment);
    let resp = client
        .execute(
            reqwest::Method::POST,
            "https://api.example.com/v1/query",
            Some("application/json"),
            br#"{"q":"hello"}"#.to_vec(),
            None,
        )
        .await?;
    println!("Status: {}", resp.status());
    Ok(())
}
```

If you use a different HTTP client, call `PaymentClient::parse_challenges`, `PaymentClient::select_challenge`, and `PaymentClient::pay_for_challenge` directly.

---

## 4. MCP JSON-RPC Codecs (`mcp` feature)

For MCP tool calls over JSON-RPC:
- **x402 (`mcp_open_access::mcp::x402`):**
  - Server challenge: `encode_payment_required_tool_result(&pr)`
  - Client retry: `attach_payment_meta(&mut params_meta, &payload)` (`_meta["x402/payment"]`)
  - Server receipt: `attach_receipt_meta(&mut result_meta, &settlement_response)` (`_meta["x402/payment-response"]`)
- **MPP (`mcp_open_access::mcp::mpp`):**
  - Server challenge: `encode_payment_required_error(msg, challenges)` (`error.code = -32042`)
  - Client retry: `attach_credential_meta(&mut params_meta, &cred)` (`_meta["org.paymentauth/credential"]`)
  - Server receipt: `attach_receipt_meta(&mut result_meta, &receipt)` (`_meta["org.paymentauth/receipt"]`)
