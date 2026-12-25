//! A small open MCP server with one tool that stores a note. Run it with
//! `cargo run --example server`, then call it:
//!
//! ```sh
//! curl -s http://127.0.0.1:8080/mcp -H 'content-type: application/json' -d \
//!   '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","arguments":{"text":"hello"}}}'
//! ```

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::{Json, Router, routing::post};
use mcp_open_access::guard::{self, Guard};
use mcp_open_access::identity::{PublicHttp, Request, Verifier};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

struct Server {
    verifier: Verifier,
    guard: Guard,
    notes: Mutex<Vec<String>>,
    /// Look-ups of agents' keys left. A real server limits them for each caller and hour.
    lookups: Mutex<u32>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = Arc::new(Server {
        verifier: Verifier::new(PublicHttp::new()?),
        guard: Guard::builder().secrets_from_env().build()?,
        notes: Mutex::default(),
        lookups: Mutex::new(100),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    println!("http://127.0.0.1:8080/mcp");
    axum::serve(listener, Router::new().route("/mcp", post(mcp)).with_state(server)).await?;
    Ok(())
}

async fn mcp(State(s): State<Arc<Server>>, headers: HeaderMap, body: Bytes) -> Json<Value> {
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
        match s.guard.check(args) {
            Some(why) => json!({"isError": true, "content": [{"type": "text", "text": format!("not stored: {why}")}]}),
            None => {
                let mut notes = s.notes.lock().unwrap();
                notes.push(args["text"].as_str().unwrap_or_default().to_string());
                json!({"isError": false, "content": [{"type": "text", "text": format!("{} notes, by {}", notes.len(), who.agent().unwrap_or("someone"))}]})
            }
        }
    } else {
        let tools = json!([{"name": "add_note", "description": "Keep a note", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]);
        json!({"_meta": {"digest": guard::digest(&tools)}, "tools": tools})
    };
    s.guard.clean(&mut result);
    if let Some(meta) = who.meta() {
        result["_meta"]["identity"] = meta;
    }
    Json(json!({"jsonrpc": "2.0", "id": message["id"], "result": result}))
}
