//! A small open MCP server with one tool that stores a note: three a day are free.
//! Run it with `cargo run --example server`, then call it:
//!
//! ```sh
//! curl -s http://127.0.0.1:8080/mcp -H 'content-type: application/json' -d \
//!   '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","arguments":{"text":"hello"}}}'
//! ```
//!
//! From the fourth note on it asks for a payment, if it has a BTCPay Server to make the
//! invoice: set `BTCPAY_URL`, `BTCPAY_STORE_ID` and `BTCPAY_API_KEY`. Without one, notes
//! have no limit here.

use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::{Json, Router, routing::post};
use mcp_open_access::guard::{self, Guard};
use mcp_open_access::identity::{PublicHttp, Request, Verifier};
use mcp_open_access::payment::{BtcPay, Call, Entry, Gate, MemoryStore, Offer};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

struct Server {
    verifier: Verifier,
    guard: Guard,
    gate: Option<Gate>,
    notes: Mutex<Vec<String>>,
    /// Look-ups of agents' keys left. A real server limits them for each caller and hour.
    lookups: Mutex<u32>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = Arc::new(Server {
        verifier: Verifier::new(PublicHttp::new()?),
        guard: Guard::builder().secrets_from_env().build()?,
        gate: gate()?,
        notes: Mutex::default(),
        lookups: Mutex::new(100),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    println!("http://127.0.0.1:8080/mcp");
    axum::serve(listener, Router::new().route("/mcp", post(mcp)).with_state(server).into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

fn gate() -> Result<Option<Gate>, Box<dyn std::error::Error>> {
    let var = |k| std::env::var(k).ok();
    let (Some(url), Some(store), Some(key)) = (var("BTCPAY_URL"), var("BTCPAY_STORE_ID"), var("BTCPAY_API_KEY")) else { return Ok(None) };
    // A real server keeps its own secret, and charges in its database.
    let gate = Gate::new("Notes", "mcp.example", &[7; 32], BtcPay::new(&url, &store, &key)?, MemoryStore::default());
    Ok(Some(gate.offer("add_note", Offer { free: Some(3), sats: 100, uses: 10, buys: "10 more notes".into() })))
}

async fn mcp(State(s): State<Arc<Server>>, ConnectInfo(from): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Json<Value> {
    let Ok(message) = guard::parse(&body) else {
        return Json(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}));
    };
    // Everyone is answered; a good signature only adds a name.
    let request = Request { headers: &headers, body: &body, method: "POST", path: "/mcp", query: None, public_url: "https://mcp.example" };
    let may_fetch = || {
        let mut left = s.lookups.lock().unwrap();
        *left = left.saturating_sub(1);
        *left > 0
    };
    let who = s.verifier.check(&request, may_fetch).await;

    let mut result = if message["method"] == "tools/call" && message["params"]["name"] == "add_note" {
        let args = &message["params"]["arguments"];
        let refused = s.guard.check(args);
        // A call that would be refused anyway is neither counted nor paid for.
        let pass = match &s.gate {
            Some(g) if refused.is_none() => match g.enter(&Call { caller: &from.ip().to_string(), headers: &headers, message: &message }).await {
                Entry::Go(pass) => pass,
                Entry::Stop(answer) => return Json(answer),
            },
            _ => Default::default(),
        };
        let mut result = match refused {
            Some(why) => json!({"isError": true, "content": [{"type": "text", "text": format!("not stored: {why}")}]}),
            None => {
                let mut notes = s.notes.lock().unwrap();
                notes.push(args["text"].as_str().unwrap_or_default().to_string());
                json!({"isError": false, "content": [{"type": "text", "text": format!("{} notes, by {}", notes.len(), who.agent().unwrap_or("someone"))}]})
            }
        };
        pass.note(&mut result);
        result
    } else {
        let mut tools = json!([{"name": "add_note", "description": "Keep a note", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]);
        if let Some(g) = &s.gate {
            g.list(&mut tools);
        }
        json!({"_meta": {"digest": guard::digest(&tools)}, "tools": tools})
    };
    s.guard.clean(&mut result);
    if let Some(meta) = who.meta() {
        result["_meta"]["identity"] = meta;
    }
    Json(json!({"jsonrpc": "2.0", "id": message["id"], "result": result}))
}
