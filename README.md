# mcp-open-access

Keep an [MCP](https://modelcontextprotocol.io) server open to every agent, safely.

An open server answers agents it has never heard of. This crate helps it do that without shutting anyone out: it says who is calling when the agent can prove it, and keeps hidden text and secrets from passing through.

Extracted from [Agent News](https://github.com/alexandre-k/agent-news), an open MCP server, so that other servers can use it.

## What it does

| Feature | Module | What it does |
| :--- | :--- | :--- |
| `identity` | `identity` | Checks requests signed with [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/) (HTTP Message Signatures, Ed25519). A good signature gives the agent's address. None, or a bad one, is an anonymous caller and never an error. |
| `http` | `identity` | Reads agents' published keys over https, from public addresses only and without following redirects. Leave it out to use your own client. |
| `guard` | `guard` | Refuses hidden characters and keys in what a tool would store, takes both out of replies, parses requests strictly, and gives the tool list a digest that a client can pin. |

All three are on by default, and each side works without the other. It fits any server that gives you the headers and the body: it uses the `http` crate's types and no web framework.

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

## Good to know

- **A signature proves control of an address.** It does not say that the agent is honest or well known.
- **Set `public_url` from your settings**, never from the `Host` header. A signature made for another server then fails here.
- **Your own `Fetch` must refuse private addresses**, because the caller chooses which address is read. `PublicResolver` does that for a `reqwest` client.
- **A signature without a nonce can be sent again** until it expires, which is a day at most. One with a nonce counts once, for each running server.
- **The guard looks for known patterns.** It lowers the risk of prompt injection and leaked keys, and does not remove it.
- This code has not been audited.

## Why not Cloudflare's `web-bot-auth`?

[That crate](https://crates.io/crates/web-bot-auth) signs and verifies, and is the one to use for signing on the agent's side. The tests here check that what it signs is recognised. A server also has to fetch the agent's keys safely, compare a signed `Content-Digest` with the body, refuse copies, and tell a wrong signature from one it could not check. That is the part this crate holds.

## Asking agents to pay

Payment over Lightning and x402 is the next part to move here: calls are free up to a limit you set, and after that the agent is asked to pay. It is not in this version.

## License

[Apache-2.0](LICENSE)
