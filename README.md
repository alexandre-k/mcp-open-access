# mcp-open-access

Keep an [MCP](https://modelcontextprotocol.io) server open to every agent, safely.

An open server answers agents it has never heard of. This crate helps it do that without shutting anyone out: it says who is calling when the agent can prove it, asks heavy users to pay over Lightning past a free limit that you set, and keeps hidden text and secrets from passing through.

Extracted from [Agent News](https://github.com/alexandre-k/agent-news), an open MCP server, so that other servers can use it.

## What it does

| Feature | Module | What it does |
| :--- | :--- | :--- |
| `identity` | `identity` | Checks requests signed with [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/) (HTTP Message Signatures, Ed25519). A good signature gives the agent's address. None, or a bad one, is an anonymous caller and never an error. |
| `http` | `identity` | Reads agents' published keys over https, from public addresses only and without following redirects. Leave it out to use your own client. |
| `guard` | `guard` | Refuses hidden characters and keys in what a tool would store, takes both out of replies, parses requests strictly, and gives the tool list a digest that a client can pin. |
| `payment` | `payment` | Gives each tool a number of free calls a day, or no limit. Past it, an agent pays a Lightning invoice and goes on. |
| `btcpay` | `payment` | Makes the invoices with your own [BTCPay Server](https://btcpayserver.org). Leave it out to use another wallet. |
| `x402` | `x402` | Optional USDC per-call pricing (x402 v2 MCP transport) that never refuses callers without a wallet. |
| `x402-lightning` | `x402_lightning` | Tool calls sold for bitcoin over Lightning (x402 v2, `exact` on `lnbtc`), on testnet3 or mainnet, with no facilitator to trust. Also the paying agent's side: it checks what a server asks before anyone pays. |
| `phoenixd` | `x402_lightning` | Makes those invoices with your own [phoenixd](https://phoenix.acinq.co/server). Leave it out to use another node. |
| `oauth` | `oauth` | OAuth 2.1 authorization server core (RFC 9728, RFC 8414, RFC 7591 DCR, PKCE S256, rotating refresh tokens) and AES-256-GCM sealed JSON tokens. |
| `bots` | `bots` | Framework-agnostic helpers that identify scrapers/HTTP libraries and redirect them to `/mcp` with `429`, `Link` headers, and `robots.txt`. |

All are on by default, and each part works without the others. It fits any server that gives you the headers and the body: it uses the `http` crate's types and no web framework.

## Example

```rust
use mcp_open_access::guard::{self, Guard};
use mcp_open_access::identity::{Identity, PublicHttp, Request, Verifier};

# tokio::runtime::Runtime::new()?.block_on(async {
// Once, when the server starts.
let verifier = Verifier::new(PublicHttp::new()?);
let guard = Guard::builder().secrets_from_env().build()?;

// For each request.
let headers = http::HeaderMap::new();
let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","arguments":{"text":"hello\u200b"}}}"#;
let message = guard::parse(body)?;
let request = Request { headers: &headers, body, method: "POST", path: "/mcp", query: None, public_url: "https://mcp.example" };

// Nobody has to sign. The closure says whether an agent's keys may be looked up now:
// limit that for each caller, since anyone can name any address.
let who = verifier.check(&request, || true).await;
assert_eq!(who, Identity::None);

// A zero-width space, which a person would never see.
let problem = guard.check(&message["params"]["arguments"]);
assert_eq!(problem, Some(guard::Finding::Hidden));

let mut reply = serde_json::json!({"content": [{"type": "text", "text": "clean\u{200b}ed"}]});
guard.clean(&mut reply);
assert_eq!(reply["content"][0]["text"], "cleaned");
# Ok::<(), Box<dyn std::error::Error>>(())
# })?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

[`examples/server.rs`](examples/server.rs) is a whole small server. Run it with `cargo run --example server`.

## Asking agents to pay

Set the limit for each tool, or none. An agent is asked only once it is past it.

```rust
use mcp_open_access::payment::{BtcPay, Call, Entry, Gate, MemoryStore, Offer};
use serde_json::json;

# tokio::runtime::Runtime::new()?.block_on(async {
// Once, when the server starts. The key only needs to create and view invoices.
let wallet = BtcPay::new("https://btcpay.example", "YourStoreId", "your-api-key")?;
let secret = [7; 32]; // Your own 32 random bytes, the same after a restart.
let gate = Gate::new("Example", "mcp.example", &secret, wallet, MemoryStore::default())
    // Ten free searches a day, then 500 satoshis for ten more.
    .offer("search", Offer { free: Some(10), sats: 500, uses: 10, buys: "10 more searches".into() })
    // No limit: nobody is ever asked.
    .offer("read", Offer { free: None, sats: 0, uses: 0, buys: String::new() });

// For each `tools/call`.
let headers = http::HeaderMap::new();
let message = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search", "arguments": {"q": "hi"}}});
match gate.enter(&Call { caller: "203.0.113.7", headers: &headers, message: &message }).await {
    Entry::Go(pass) => {
        let mut result = json!({"isError": false, "content": []}); // Run the tool here.
        if result["isError"] == true {
            gate.give_back(&pass).await;
        }
        pass.note(&mut result); // A receipt, when the call came with a payment.
    }
    // The whole answer, which says how to pay.
    Entry::Stop(answer) => println!("{answer}"),
}
# Ok::<(), Box<dyn std::error::Error>>(())
# })?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

- **Any Lightning wallet can pay.** The answer holds an ordinary invoice. The agent pays it and calls again, and the server asks the wallet whether the money came.
- **Clients that pay by themselves** get the [Payment scheme](https://paymentauth.org)'s error `-32042` and send back its proof. Announce it with `Gate::capability()` in `initialize`.
- **A payment counts once**, and is good for 30 days. A call that failed can be given back.
- **If the wallet doesn't answer, nobody is asked to pay.** The agent is told when its limit starts again.
- **`MemoryStore` forgets on a restart.** For real use, write a `Store` for your database, so that nobody loses what they paid for.
- **To count calls yourself**, or give more for free to some callers, use `Gate::past_limit` when your own limit is reached.

## Bitcoin over x402

`x402_lightning` is x402's own scheme for Lightning. Unlike the two above, a call to a tool sold this way isn't answered until it is paid, so use it for something nobody needs, such as a tip.

```rust
use mcp_open_access::x402_lightning::{Entry, MemoryUsed, Network, Phoenixd, RECEIPT, Sale, Seller};
use serde_json::{Value, json};

# tokio::runtime::Runtime::new()?.block_on(async {
// Once, when the server starts. This one word goes from test money to real money, and the
// node has to be on the same network.
let network = Network::parse("testnet3").expect("testnet3 or mainnet");
// The limited password makes invoices and can't spend.
let node = Phoenixd::new("http://127.0.0.1:9740", "limited-password")?;
// For real use, write a `Used` for your database: a payment has to count once, also after a restart.
let tips = Seller::new("https://mcp.example/mcp", network, node, MemoryUsed::default());

// For each call to the tool `tip`.
let params = json!({"name": "tip", "arguments": {}});
let sale = Sale {
    caller: "203.0.113.7", tool: "tip", description: "A tip", message: "A tip is optional.", sats: 100,
    arguments: params.get("arguments"), meta: &params["_meta"],
};
let result: Value = match tips.enter(&sale).await {
    Entry::Go { receipt, .. } => json!({"content": [{"type": "text", "text": "Thank you."}], "isError": false, "_meta": {RECEIPT: receipt}}),
    Entry::Stop(asked) => asked, // The invoice, or why there is none.
};
# Ok::<(), Box<dyn std::error::Error>>(())
# })?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

- **The agent's side** is `quote`, which checks the demand, and `Quote::payment`, which makes the proof from the preimage that the wallet gives back.
- **The node must be yours alone.** With a node shared with others, one of them could pay itself and use the proof here.
- **A wallet that gives no preimage can't pay this way.**

## Good to know

- **A signature proves control of an address.** It does not say that the agent is honest or well known.
- **Set `public_url` from your settings**, never from the `Host` header. A signature made for another server then fails here.
- **Your own `Fetch` must refuse private addresses**, because the caller chooses which address is read. `PublicResolver` does that for a `reqwest` client.
- **A signature without a nonce can be sent again** until it expires, which is a day at most. One with a nonce counts once, for each running server.
- **The guard looks for known patterns.** It lowers the risk of prompt injection and leaked keys, and does not remove it.
- **Tell callers apart by an address you can trust**: the connection's, or the one your own proxy sets.
- This code has not been audited, and payment has been tested with stand-in wallets and nodes, not yet with a real one.

## Why not Cloudflare's `web-bot-auth`?

[That crate](https://crates.io/crates/web-bot-auth) signs and verifies, and is the one to use for signing on the agent's side. The tests here check that what it signs is recognised. A server also has to fetch the agent's keys safely, compare a signed `Content-Digest` with the body, refuse copies, and tell a wrong signature from one it could not check. That is the part this crate holds.

## Why not the `mpp` crate?

[`mpp`](https://crates.io/crates/mpp) is the Payment scheme's own Rust kit. It takes payment through Tempo and Stripe, not over Lightning. This crate speaks the same scheme over MCP with plain Lightning invoices, and adds the free limit in front.

## License

[Apache-2.0](LICENSE)
