//! An out-of-tree MCP-style shim (plan §2.4, boundary test B-07): a JSON-RPC 2.0 server on
//! stdin/stdout, one request per line, exposing two OpenAEVC operations as tools. It uses only the
//! public Rust SDK (`openaevc-sdk`) and the protocol and crypto types the SDK's API takes. No MCP
//! library is needed: the framing is a few lines of JSON.
//!
//! Configuration (environment): `OPENAEVC_TCP` (daemon address), `OPENAEVC_SEED` (64 hex digits,
//! the principal's Ed25519 seed), `OPENAEVC_PRINCIPAL`, `OPENAEVC_NAMESPACE`.

use std::sync::Arc;

use openaevc::crypto::SigningKey;
use openaevc::protocol::{NamespaceId, PackId, PackSpec, PrincipalId};
use openaevc_sdk::{RemoteClient, RemoteEndpoint, Session, TypedClient};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} is required"))
}

fn seed(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("OPENAEVC_SEED is hex");
    }
    out
}

async fn handle(c: &RemoteClient, req: &Value) -> Result<Value, String> {
    match req["method"].as_str() {
        Some("initialize") => Ok(json!({
            "protocolVersion": "2024-11-05",
            "serverInfo": {"name": "openaevc-mcp-shim", "version": "0.0.0"},
            "capabilities": {"tools": {}}
        })),
        Some("tools/list") => Ok(json!({"tools": [
            {"name": "create_change_pack", "inputSchema": {"type": "object"}},
            {"name": "get_change_pack", "inputSchema": {"type": "object",
                "properties": {"pack": {"type": "string"}}, "required": ["pack"]}}
        ]})),
        Some("tools/call") => {
            let args = &req["params"]["arguments"];
            match req["params"]["name"].as_str() {
                Some("create_change_pack") => {
                    let p = c
                        .create_change_pack(PackSpec::default())
                        .await
                        .map_err(|e| e.message)?;
                    Ok(json!({"content": [{"type": "text", "text": p.to_string()}], "pack": p}))
                }
                Some("get_change_pack") => {
                    let p: PackId = args["pack"]
                        .as_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or("arguments.pack must be a pack ID")?;
                    let cp = c.get_change_pack(p).await.map_err(|e| e.message)?;
                    Ok(
                        json!({"content": [{"type": "text", "text": format!("{:?}", cp.state)}],
                              "state": cp.state, "generation": cp.generation}),
                    )
                }
                _ => Err("unknown tool".into()),
            }
        }
        _ => Err("method not found".into()),
    }
}

#[tokio::main]
async fn main() {
    let principal: PrincipalId = env("OPENAEVC_PRINCIPAL").parse().expect("principal");
    let ns: NamespaceId = env("OPENAEVC_NAMESPACE").parse().expect("namespace");
    let key = Arc::new(SigningKey::from_seed(seed(&env("OPENAEVC_SEED"))));
    let client = RemoteClient::connect(
        RemoteEndpoint::Tcp(env("OPENAEVC_TCP")),
        Session::new(key, principal, Some(ns)),
    )
    .await
    .expect("connect to the daemon");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();
    while let Ok(Some(line)) = lines.next_line().await {
        let resp = match serde_json::from_str::<Value>(&line) {
            Err(e) => json!({"jsonrpc": "2.0", "id": null,
                             "error": {"code": -32700, "message": e.to_string()}}),
            Ok(req) => match handle(&client, &req).await {
                Ok(r) => json!({"jsonrpc": "2.0", "id": req["id"], "result": r}),
                Err(m) => json!({"jsonrpc": "2.0", "id": req["id"],
                                 "error": {"code": -32000, "message": m}}),
            },
        };
        out.write_all(format!("{resp}\n").as_bytes())
            .await
            .expect("stdout");
        out.flush().await.expect("stdout");
    }
}
