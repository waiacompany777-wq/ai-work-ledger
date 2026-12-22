mod http;
mod store;
mod strict;
mod tools;

use axum::{Router, routing::any};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Read, Write},
    process::ExitCode,
    sync::{Arc, Mutex},
};
use store::Store;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot},
};

struct Bridge {
    store: Store,
    desk: tools::Desk,
    sessions: http::Sessions,
}

impl Bridge {
    fn reset(&mut self, cmd: &Value) -> Option<Value> {
        let nonce = cmd["nonce"].as_str()?;
        if !strict::fields(cmd, &["op", "nonce"], &[])
            || cmd["op"] != "reset_ephemeral"
            || !strict::hex_str(nonce, 64)
            || !self.store.active()
        {
            return None;
        }
        self.desk = tools::Desk::default();
        self.sessions = http::Sessions::default();
        Some(json!({"ok":true,"op":"reset_ephemeral","nonce":nonce}))
    }
}

#[derive(Clone)]
struct Shared {
    host: String,
    bearer_hash: [u8; 32],
    gate: Arc<Semaphore>,
    bridge: Arc<Mutex<Bridge>>,
}

fn line(r: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    r.take(65537).read_until(b'\n', &mut bytes).ok()?;
    (bytes.len() <= 65536 && bytes.last() == Some(&b'\n')).then_some(bytes)
}

fn send(v: Value) -> bool {
    let mut out = io::stdout().lock();
    writeln!(out, "{v}").and_then(|_| out.flush()).is_ok()
}

fn console(shared: Shared) -> bool {
    let mut input = io::stdin().lock();
    let mut renewal = false;
    while let Some(bytes) = line(&mut input) {
        let cmd = strict::parse(&bytes).unwrap_or(Value::Null);
        let Ok(mut b) = shared.bridge.lock() else {
            return false;
        };
        if strict::fields(&cmd, &["op"], &[])
            && matches!(cmd["op"].as_str(), Some("shutdown" | "revoke"))
        {
            let revoke = cmd["op"] == "revoke";
            let success = b.store.stop(revoke);
            drop(b);
            if !success {
                send(json!({"ok":false,"error":"rejected"}));
                return false;
            }
            return send(if revoke {
                json!({"ok":true,"revoked":true})
            } else {
                json!({"ok":true})
            });
        }
        let result = if cmd["op"] == "reset_ephemeral" {
            let reply = b.reset(&cmd);
            renewal |= reply.is_some();
            reply.ok_or(tools::AdminFailure::Rejected)
        } else {
            let Bridge { store, desk, .. } = &mut *b;
            desk.admin(store, &cmd)
        };
        // Only a successful reset negotiates the private failure distinction.
        // An uncertain write ends this pipe without an ordinary rejection.
        let reply = match result {
            Ok(v) => v,
            Err(tools::AdminFailure::Indeterminate) if renewal => {
                b.store.stop(false);
                return false;
            }
            Err(tools::AdminFailure::Rejected) if renewal => {
                json!({"ok":false,"error":"not_executed"})
            }
            Err(_) => json!({"ok":false,"error":"rejected"}),
        };
        drop(b);
        if !send(reply) {
            return false;
        }
    }
    if let Ok(mut b) = shared.bridge.lock() {
        b.store.stop(false);
    }
    true
}

async fn start() -> Option<(Shared, TcpListener)> {
    if std::env::args_os().len() != 1 {
        return None;
    }
    let config = strict::parse(&line(&mut io::stdin().lock())?)?;
    let store = Store::open(config)?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.ok()?;
    let addr = listener.local_addr().ok()?;
    let shared = Shared {
        host: addr.to_string(),
        bearer_hash: store.bearer_hash,
        gate: Arc::new(Semaphore::new(16)),
        bridge: Arc::new(Mutex::new(Bridge {
            store,
            desk: tools::Desk::default(),
            sessions: http::Sessions::default(),
        })),
    };
    send(json!({"ok":true,"port":addr.port()})).then_some((shared, listener))
}

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    let Some((shared, listener)) = start().await else {
        send(json!({"ok":false,"error":"startup"}));
        return ExitCode::FAILURE;
    };
    let app = Router::new()
        .route("/mcp", any(http::serve))
        .with_state(shared.clone());
    let cleanup = shared.bridge.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tick.tick().await;
            if let Ok(mut b) = cleanup.try_lock() {
                b.desk.expire();
            }
        }
    });
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = tx.send(console(shared));
    });
    tokio::select! {
        _ = axum::serve(listener,app) => ExitCode::FAILURE,
        result = rx => if matches!(result,Ok(true)){ExitCode::SUCCESS}else{ExitCode::FAILURE}
    }
}
