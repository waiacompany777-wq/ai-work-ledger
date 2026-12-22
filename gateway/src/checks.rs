use super::*;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

const TOKEN: &str = "Bearer test-token-A";
const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
const OK: &str = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;

fn config_json(port: u16) -> Value {
    json!({
        "root":"/private/tmp/fixture","expectedMe":"a".repeat(128),"expectedPeer":"b".repeat(128),
        "subject":"studio-a","grant":"g-test-a","ledger":"test-1","scope":"write","expires_at":now()+600,
        "iss":"https://idp.example","sub":"test-user","grant_id":"ext-a","resource":"https://write.example/mcp",
        "client_id":"test-chat","required_scopes":["awl.read","awl.write"],
        "introspection_url":format!("http://127.0.0.1:{port}/introspect"),
        "introspection_client_id":"probe","introspection_client_secret":"synthetic"
    })
}

fn config(port: u16) -> Config {
    object(config_json(port).to_string().as_bytes()).unwrap()
}

fn claims() -> Value {
    json!({"active":true,"exp":now()+600,"iss":"https://idp.example","sub":"test-user",
        "grant_id":"ext-a","aud":"https://write.example/mcp","client_id":"test-chat","scope":"awl.read awl.write"})
}

#[test]
fn startup_requires_matching_scope_and_transport() {
    let mut c = config(49001);
    assert!(c.valid(Mode::Synthetic));
    assert!(!c.valid(Mode::Https));
    c.introspection_url = "https://idp.example/introspect".into();
    assert!(c.valid(Mode::Https));
    assert!(!c.valid(Mode::Synthetic));
    c.scope = "read".into();
    assert!(!c.valid(Mode::Https));
    c.required_scopes.pop();
    assert!(c.valid(Mode::Https));
    c.scope = "write".into();
    assert!(!c.valid(Mode::Https));
    c.required_scopes.push("awl.write".into());
    c.expires_at = now();
    assert!(!c.valid(Mode::Https));
    let boot = c.bootstrap(&"c".repeat(64));
    assert_eq!(boot.as_object().unwrap().len(), 9);
    assert_eq!(boot["expectedMe"], c.expected_me);
    assert_eq!(boot["expectedPeer"], c.expected_peer);
    assert_eq!(boot["subject"], c.subject);
    assert_eq!(boot["grant"], c.grant);
    assert_eq!(boot["scope"], c.scope);
    assert_eq!(boot["ledger"], c.ledger);
    assert!(!boot.to_string().contains("synthetic"));
}

#[derive(Clone)]
struct Mocks {
    latest: bool,
    hold_http: Arc<AtomicBool>,
    received: Arc<Notify>,
    lookup: Arc<AtomicUsize>,
    candidate_lookups: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
    idp: Arc<Mutex<(Status, String)>>,
    child: Arc<Mutex<(Status, String)>>,
}

async fn lookup(State(m): State<Mocks>, h: HeaderMap, data: Bytes) -> Response {
    m.lookup.fetch_add(1, SeqCst);
    assert_eq!(h["authorization"], "Basic cHJvYmU6c3ludGhldGlj");
    assert_eq!(h["content-type"], "application/x-www-form-urlencoded");
    assert!(
        data.as_ref() == b"token=test-token-A&token_type_hint=access_token"
            || (m.latest && data.as_ref() == b"token=test-token-B&token_type_hint=access_token")
    );
    if data.starts_with(b"token=test-token-B&") {
        m.candidate_lookups.fetch_add(1, SeqCst);
    }
    assert!(!h.contains_key("cookie"));
    let (status, s) = m.idp.lock().await.clone();
    if s == "timeout" {
        tokio::time::sleep(Duration::from_secs(7)).await
    }
    (
        status,
        [("content-type", "application/json"), ("location", "/mcp")],
        s,
    )
        .into_response()
}

async fn child(State(m): State<Mocks>, method: Method, h: HeaderMap, data: Bytes) -> Response {
    m.calls.fetch_add(1, SeqCst);
    assert_eq!(
        h["authorization"].to_str().unwrap(),
        format!("Bearer {}", "c".repeat(64))
    );
    assert_eq!(h["accept"], "application/json, text/event-stream");
    for k in [
        "cookie",
        "x-custom",
        "proxy-authorization",
        "origin",
        "forwarded",
    ] {
        assert!(!h.contains_key(k));
    }
    if m.hold_http.load(SeqCst) {
        m.received.notify_one();
        return std::future::pending().await;
    }
    if m.latest {
        let (status, s) = m.child.lock().await.clone();
        let mut r = (status, [("content-type", "application/json")], s).into_response();
        if status == Status::OK && strict::parse(&data).is_some_and(|v| v["method"] == "initialize")
        {
            r.headers_mut()
                .insert(SESSION, "fresh-session".parse().unwrap());
        }
        return r;
    }
    if method == Method::DELETE {
        assert_eq!(h[SESSION], "session-1");
        assert!(data.is_empty());
        return Status::NO_CONTENT.into_response();
    }
    let (status, s) = m.child.lock().await.clone();
    if status == Status::ACCEPTED {
        assert_eq!(h[SESSION], "session-1");
        assert_eq!(h[VERSION], "2025-11-25");
    } else {
        assert_eq!(data.as_ref(), INIT.as_bytes())
    }
    (
        status,
        [
            ("content-type", "application/json"),
            (SESSION, "session-1"),
            ("set-cookie", "private"),
            ("location", "http://127.0.0.1/private"),
            ("x-secret", "private"),
            ("www-authenticate", "private"),
        ],
        s,
    )
        .into_response()
}

async fn fixture() -> (Arc<Gateway>, Mocks) {
    fixture_with_mode(false).await
}

async fn fixture_with_mode(read_only: bool) -> (Arc<Gateway>, Mocks) {
    setup(read_only, false).await
}

async fn setup(read_only: bool, latest: bool) -> (Arc<Gateway>, Mocks) {
    let m = Mocks {
        latest,
        hold_http: Arc::default(),
        received: Arc::default(),
        lookup: Arc::default(),
        candidate_lookups: Arc::default(),
        calls: Arc::default(),
        idp: Arc::new(Mutex::new((Status::OK, claims().to_string()))),
        child: Arc::new(Mutex::new((Status::OK, OK.into()))),
    };
    let mock = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = mock.local_addr().unwrap().port();
    let routes = Router::new()
        .route("/introspect", post(lookup))
        .route("/mcp", post(child).delete(child))
        .with_state(m.clone());
    tokio::spawn(async move { axum::serve(mock, routes).await.unwrap() });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = config(port);
    if latest {
        config.renewal = Renewal::Latest;
    }
    if read_only {
        config.scope = "read".into();
        config.required_scopes = vec!["awl.read".into()];
    }
    assert!(config.valid(Mode::Synthetic));
    let g = Arc::new(Gateway {
        config,
        client: http_client().unwrap(),
        localhost: listener.local_addr().unwrap().to_string(),
        child_url: format!("http://127.0.0.1:{port}/mcp"),
        bearer: "c".repeat(64),
        gate: Mutex::new(Gate::new(ChildConsole {
            input: Box::new(tokio::io::sink()),
            output: BufReader::new(Box::new(tokio::io::empty())),
        })),
        stopping: AtomicBool::new(false),
        failed: Notify::new(),
    });
    let app = router(g.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (g, m)
}

fn request(g: &Gateway) -> reqwest::RequestBuilder {
    g.client
        .post(format!("http://{}/mcp", g.localhost))
        .header("authorization", TOKEN)
        .header("content-type", "application/json")
        .body(INIT)
}

#[tokio::test]
async fn discovery_session_notification_delete() {
    let (g, m) = fixture().await;
    let base = format!("http://{}", g.localhost);
    let r = g
        .client
        .get(format!("{base}/.well-known/oauth-protected-resource/mcp"))
        .send()
        .await
        .unwrap();
    let meta: Value = object(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(
        meta,
        json!({"resource":g.config.resource,"authorization_servers":[g.config.iss],
        "scopes_supported":["awl.read","awl.write"]})
    );
    assert_eq!(
        g.client
            .get(format!("{base}/mcp"))
            .send()
            .await
            .unwrap()
            .status(),
        405
    );
    let r = g.client.post(format!("{base}/mcp")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(
        r.headers()["www-authenticate"],
        r#"Bearer resource_metadata="https://write.example/.well-known/oauth-protected-resource/mcp""#
    );
    assert_eq!(m.calls.load(SeqCst), 0);
    let r = request(&g)
        .header("cookie", "private")
        .header("x-custom", "private")
        .header("forwarded", "private")
        .header("origin", "https://write.example")
        .header("proxy-authorization", "private")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()[SESSION], "session-1");
    for k in ["set-cookie", "location", "www-authenticate", "x-secret"] {
        assert!(!r.headers().contains_key(k))
    }
    assert_eq!(r.text().await.unwrap(), OK);
    *m.child.lock().await = (Status::ACCEPTED, String::new());
    let r = request(&g)
        .header(SESSION, "session-1")
        .header(VERSION, "2025-11-25")
        .body(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 202);
    assert!(r.bytes().await.unwrap().is_empty());
    let r = g
        .client
        .delete(format!("{base}/mcp"))
        .header("authorization", TOKEN)
        .header(SESSION, "session-1")
        .header(VERSION, "2025-11-25")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(m.calls.load(SeqCst), 3);
    assert_eq!(m.lookup.load(SeqCst), 3);
}

#[tokio::test]
async fn reject_before_child() {
    let (g, m) = fixture().await;
    for (key, value) in [
        ("authorization", TOKEN),
        ("content-type", "application/json"),
        (SESSION, "a"),
        (VERSION, "2025-06-18"),
    ] {
        let mut q = request(&g);
        if key == SESSION || key == VERSION {
            q = q.header(key, value)
        }
        assert!(
            q.header(key, value)
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
    assert_eq!(
        request(&g)
            .header("origin", "https://other.example")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(m.lookup.load(SeqCst), 0);
    for (key, bad) in [
        ("active", json!(false)),
        ("exp", json!(now())),
        ("iss", json!("other")),
        ("sub", json!("other")),
        ("grant_id", json!("other")),
        ("aud", json!("https://read.example/mcp")),
        ("client_id", json!("other")),
        ("scope", json!("awl.read")),
    ] {
        let mut a = claims();
        a[key] = bad;
        m.idp.lock().await.1 = a.to_string();
        assert_eq!(
            request(&g).send().await.unwrap().status(),
            if key == "scope" { 403 } else { 401 }
        );
        a.as_object_mut().unwrap().remove(key);
        m.idp.lock().await.1 = a.to_string();
        assert_eq!(request(&g).send().await.unwrap().status(), 401);
    }
    for (status, body) in [
        (Status::OK, "{"),
        (Status::FOUND, "redirect"),
        (Status::SERVICE_UNAVAILABLE, "private"),
    ] {
        *m.idp.lock().await = (status, body.into());
        assert_eq!(request(&g).send().await.unwrap().status(), 401);
    }
    let duplicate = claims().to_string().replacen('{', r#"{"active":false,"#, 1);
    *m.idp.lock().await = (Status::OK, duplicate);
    assert_eq!(request(&g).send().await.unwrap().status(), 401);
    assert_eq!(m.calls.load(SeqCst), 0);
    assert!(g.gate.lock().await.binding.is_none());
}

#[tokio::test]
async fn approval_rechecks_under_the_same_grant() {
    let (g, m) = fixture().await;
    let (writer, mut from_gateway) = tokio::io::duplex(4096);
    let (mut to_gateway, reader) = tokio::io::duplex(4096);
    g.gate.lock().await.console = Some(ChildConsole {
        input: Box::new(writer),
        output: BufReader::new(Box::new(reader)),
    });
    let approve = json!({"op":"approve","ticket":"d".repeat(64)}).to_string();
    // Queue a success: if a denied command is accidentally sent the test must fail, not hang.
    to_gateway
        .write_all(b"{\"ok\":true,\"id\":\"saved\"}\n{\"ok\":true,\"revoked\":true}\n")
        .await
        .unwrap();
    for line in [
        &approve[..],
        r#"{"op":"pending","ticket":"extra"}"#,
        r#"{"op":"pending","op":"outbox"}"#,
    ] {
        assert_eq!(
            g.command(line.as_bytes()).await.unwrap(),
            (rejected(), false)
        );
    }
    assert_eq!(request(&g).send().await.unwrap().status(), 200);
    let r = g
        .client
        .post(format!("http://{}/mcp", g.localhost))
        .bearer_auth("another-token")
        .header("content-type", "application/json")
        .body(INIT)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(m.lookup.load(SeqCst), 1);
    for (k, v) in [
        ("active", json!(false)),
        ("exp", json!(0)),
        ("grant_id", json!("changed")),
        ("scope", json!("awl.read")),
    ] {
        let mut a = claims();
        a[k] = v;
        m.idp.lock().await.1 = a.to_string();
        assert_eq!(
            g.command(approve.as_bytes()).await.unwrap(),
            (rejected(), false)
        );
        assert!(request(&g).send().await.unwrap().status().is_client_error());
    }
    m.idp.lock().await.1 = "timeout".into();
    assert_eq!(
        g.command(approve.as_bytes()).await.unwrap(),
        (rejected(), false)
    );
    assert_eq!(m.calls.load(SeqCst), 1);
    assert_eq!(m.lookup.load(SeqCst), 10);
    let mut buf = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(50), from_gateway.read_exact(&mut buf))
            .await
            .is_err()
    );
    m.idp.lock().await.1 = claims().to_string();
    assert_eq!(
        g.command(approve.as_bytes()).await.unwrap().0["id"],
        "saved"
    );
    m.idp.lock().await.1 = "{}".into();
    assert_eq!(
        g.command(br#"{"op":"revoke"}"#).await.unwrap(),
        (json!({"ok":true,"revoked":true}), true)
    );
    drop(g.gate.lock().await.console.take());
    let mut seen = String::new();
    from_gateway.read_to_string(&mut seen).await.unwrap();
    assert_eq!(seen, format!("{approve}\n{{\"op\":\"revoke\"}}\n"));
    assert_eq!(request(&g).send().await.unwrap().status(), 401);
    assert_eq!(m.lookup.load(SeqCst), 11);
}

#[tokio::test]
async fn normalize_errors_without_forwarding_secrets() {
    let (g, m) = fixture().await;
    for (status, s, expected) in [
        (Status::FOUND, "http://127.0.0.1/private", 502),
        (Status::NOT_FOUND, "private", 404),
        (Status::OK, "private", 502),
        (
            Status::OK,
            r#"{"jsonrpc":"2.0","id":1,"error":{"message":"private"}}"#,
            200,
        ),
        (
            Status::OK,
            r#"{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":["private"]}}"#,
            200,
        ),
    ] {
        *m.child.lock().await = (status, s.into());
        let r = request(&g).send().await.unwrap();
        assert_eq!(r.status(), expected);
        assert!(!r.headers().contains_key("location"));
        assert!(!r.headers().contains_key("set-cookie"));
        let body = r.text().await.unwrap();
        assert!(!body.contains("private") && !body.contains("127.0.0.1"));
    }
}

#[tokio::test]
async fn read_grant_only_accepts_read_scope() {
    let (g, m) = fixture_with_mode(true).await;
    assert_eq!(request(&g).send().await.unwrap().status(), 403);
    assert_eq!(m.calls.load(SeqCst), 0);
    let mut a = claims();
    a["scope"] = json!("awl.read");
    m.idp.lock().await.1 = a.to_string();
    assert_eq!(request(&g).send().await.unwrap().status(), 200);
    assert_eq!(m.calls.load(SeqCst), 1);
    for line in [
        r#"{"op":"pending"}"#,
        r#"{"op":"accept","packet":"x"}"#,
        r#"{"op":"outbox"}"#,
    ] {
        assert_eq!(
            g.command(line.as_bytes()).await.unwrap(),
            (rejected(), false)
        );
    }
}

fn generation(token: u64, grant: u64) -> Value {
    let mut v = claims();
    v["token_generation"] = json!(token);
    v["grant_generation"] = json!(grant);
    v
}

#[test]
fn opt_in_and_strict_generation_fields() {
    let mut cfg = config_json(49001);
    let pinned = config(49001);
    assert!(pinned.renewal == Renewal::Pinned);
    for bad in [
        json!(null),
        json!("pinned"),
        json!("other"),
        json!({"authoritative_latest":null}),
    ] {
        cfg["renewal"] = bad;
        assert!(object::<Config>(cfg.to_string().as_bytes()).is_err());
    }
    cfg["renewal"] = json!("authoritative_latest");
    let mut latest: Config = object(cfg.to_string().as_bytes()).unwrap();
    assert!(latest.renewal == Renewal::Latest);
    assert_eq!(latest.bootstrap("test"), pinned.bootstrap("test"));
    assert!(object::<Admin>(br#"{"op":"reset_ephemeral","nonce":"x"}"#).is_err());

    let mut floor = 0;
    let check = |v: &Value, floor: &mut u64| check_claims(&latest, v.to_string().as_bytes(), floor);
    assert_eq!(check(&claims(), &mut floor), Err(Status::UNAUTHORIZED));
    for key in ["token_generation", "grant_generation"] {
        for bad in [
            "null",
            "0",
            "-1",
            "1.0",
            "1e0",
            "true",
            "18446744073709551616",
            r#""1""#,
        ] {
            let body = generation(7, 7)
                .to_string()
                .replace(&format!(r#""{key}":7"#), &format!(r#""{key}":{bad}"#));
            assert_eq!(
                check_claims(&latest, body.as_bytes(), &mut floor),
                Err(Status::UNAUTHORIZED)
            );
        }
        let dup = generation(7, 7)
            .to_string()
            .replacen('{', &format!(r#"{{"{key}":7,"#), 1);
        assert_eq!(
            check_claims(&latest, dup.as_bytes(), &mut floor),
            Err(Status::UNAUTHORIZED)
        );
    }
    for invalid in [json!(null), json!(now() + 60)] {
        let mut v = generation(5, 5);
        v["nbf"] = invalid;
        assert_eq!(check(&v, &mut floor), Err(Status::UNAUTHORIZED));
    }
    let mut wrong = generation(6, 90);
    wrong["grant_id"] = json!("not-bound");
    assert_eq!(check(&wrong, &mut floor), Err(Status::UNAUTHORIZED));
    let mut v = generation(1, 1);
    v["scope"] = json!("offline_access awl.write offline_access awl.read");
    assert_eq!(check(&v, &mut floor), Err(Status::FORBIDDEN));
    assert_eq!(floor, 0);
    v["scope"] = json!("awl.write offline_access awl.read");
    assert_eq!(
        check_claims(&pinned, v.to_string().as_bytes(), &mut floor),
        Err(Status::FORBIDDEN)
    );
    assert_eq!(check(&v, &mut floor), Ok(Some(1)));
    assert_eq!(
        check(&generation(1, 4), &mut floor),
        Err(Status::UNAUTHORIZED)
    );
    assert_eq!(floor, 4);
    assert_eq!(
        check(&generation(3, 3), &mut floor),
        Err(Status::UNAUTHORIZED)
    );
    assert_eq!(
        check(&generation(u64::MAX, u64::MAX), &mut floor),
        Ok(Some(u64::MAX))
    );
    latest.required_scopes.push("offline_access".into());
    assert!(!latest.valid(Mode::Synthetic));
}

const PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
const B: &str = "Bearer test-token-B";

async fn ping(g: &Gateway, token: &str) -> Status {
    let mut h = HeaderMap::new();
    h.insert(header::HOST, g.localhost.parse().unwrap());
    h.insert(header::AUTHORIZATION, token.parse().unwrap());
    h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    h.insert(SESSION, "session-1".parse().unwrap());
    g.forward(Method::POST, &h, Bytes::from_static(PING.as_bytes()))
        .await
        .map_or_else(|s| s, |r| r.status())
}

type Peer = BufReader<tokio::io::DuplexStream>;

fn pipe() -> (ChildConsole, Peer) {
    let (client, server) = tokio::io::duplex(4096);
    let (read, write) = tokio::io::split(client);
    (
        ChildConsole {
            input: Box::new(write),
            output: BufReader::new(Box::new(read)),
        },
        BufReader::new(server),
    )
}

async fn next_command(peer: &mut Peer) -> Value {
    let mut line = String::new();
    timeout(Duration::from_secs(2), peer.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    strict::parse(line.as_bytes()).unwrap()
}

async fn respond(peer: &mut Peer, v: Value) {
    peer.get_mut()
        .write_all(format!("{v}\n").as_bytes())
        .await
        .unwrap();
}

async fn bound() -> (Arc<Gateway>, Mocks, Peer) {
    let (g, m) = setup(false, true).await;
    let (console, peer) = pipe();
    g.gate.lock().await.console = Some(console);
    m.idp.lock().await.1 = generation(1, 1).to_string();
    assert_eq!(ping(&g, TOKEN).await, 200);
    (g, m, peer)
}

async fn assert_closed(g: &Gateway, m: &Mocks) {
    assert!(g.gate.lock().await.state == StateOfGate::Closed);
    let before = (m.lookup.load(SeqCst), m.calls.load(SeqCst));
    assert_eq!(ping(g, TOKEN).await, 401);
    assert_eq!(ping(g, B).await, 401);
    assert!(g.command(br#"{"op":"pending"}"#).await.is_err());
    assert_eq!((m.lookup.load(SeqCst), m.calls.load(SeqCst)), before);
}

#[tokio::test]
async fn approval_observes_floor_even_on_rejection() {
    let (g, m, mut peer) = bound().await;
    let approve = json!({"op":"approve","ticket":"a".repeat(64)}).to_string();
    assert_eq!(ping(&g, B).await, 401);
    for a in [generation(1, 3), generation(1, 1), generation(3, 3)] {
        m.idp.lock().await.1 = a.to_string();
        assert_eq!(
            g.command(approve.as_bytes()).await.unwrap(),
            (rejected(), false)
        );
    }
    m.idp.lock().await.1 = generation(2, 2).to_string();
    assert_eq!(ping(&g, B).await, 401);
    assert_eq!(g.gate.lock().await.high_water, 3);
    assert_eq!(m.calls.load(SeqCst), 1);
    assert!(
        timeout(Duration::from_millis(50), peer.fill_buf())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn renewal_resets_then_rechecks_same_candidate_before_forwarding() {
    for changed in [true, false] {
        let (g, m, mut peer) = bound().await;
        m.idp.lock().await.1 = generation(2, 2).to_string();
        *m.child.lock().await = (Status::NOT_FOUND, String::new());
        let child = async {
            let mut cmd = next_command(&mut peer).await;
            assert_eq!(cmd["op"], "reset_ephemeral");
            assert!(hex(cmd["nonce"].as_str().unwrap(), 64));
            assert_eq!(m.calls.load(SeqCst), 1);
            assert_eq!(m.lookup.load(SeqCst), 2);
            if changed {
                m.idp.lock().await.1 = generation(3, 3).to_string();
            }
            cmd["ok"] = json!(true);
            respond(&mut peer, cmd).await;
        };
        let (status, ()) = tokio::join!(ping(&g, B), child);
        assert_eq!(m.lookup.load(SeqCst), 3);
        assert_eq!(m.candidate_lookups.load(SeqCst), 2);
        if changed {
            assert_eq!(status, 401);
            assert_eq!(
                g.gate.lock().await.binding.as_ref().unwrap().generation,
                Some(1)
            );
            assert_eq!(m.calls.load(SeqCst), 1);
            assert_closed(&g, &m).await;
        } else {
            assert_eq!(status, 404);
            assert_eq!(
                g.gate.lock().await.binding.as_ref().unwrap().generation,
                Some(2)
            );
            assert_eq!(ping(&g, TOKEN).await, 401);
            *m.child.lock().await = (Status::OK, OK.into());
            assert_eq!(ping(&g, B).await, 200);
        }
    }
}

#[tokio::test]
async fn cancellation_after_child_receives_http_pipe_or_reset_is_terminal() {
    for which in ["http", "accept", "reset"] {
        let (g, m, mut peer) = bound().await;
        let gateway = g.clone();
        let worker = match which {
            "http" => {
                m.hold_http.store(true, SeqCst);
                tokio::spawn(async move {
                    ping(&gateway, TOKEN).await;
                })
            }
            "reset" => {
                m.idp.lock().await.1 = generation(2, 2).to_string();
                tokio::spawn(async move {
                    ping(&gateway, B).await;
                })
            }
            _ => tokio::spawn(async move {
                let _ = gateway
                    .command(br#"{"op":"accept","packet":"fixture"}"#)
                    .await;
            }),
        };
        if which == "http" {
            timeout(Duration::from_secs(2), m.received.notified())
                .await
                .unwrap();
        } else {
            assert_eq!(
                next_command(&mut peer).await["op"],
                if which == "reset" {
                    "reset_ephemeral"
                } else {
                    "accept"
                }
            );
        }
        let queued = g.clone();
        let waiting = tokio::spawn(async move { ping(&queued, TOKEN).await });
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert_eq!(waiting.await.unwrap(), 401);
        assert_closed(&g, &m).await;
        assert!(
            timeout(Duration::from_millis(50), peer.fill_buf())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn only_explicit_pre_execution_rejection_allows_reuse() {
    let approve = json!({"op":"approve","ticket":"d".repeat(64)}).to_string();
    for reply in [
        Some(json!({"ok":false,"error":"not_executed"})),
        Some(rejected()),
        Some(json!({"ok":true})),
        None,
    ] {
        let (g, m, mut peer) = bound().await;
        let known = reply.as_ref().is_some_and(|v| v["error"] == "not_executed");
        let child = async {
            assert_eq!(next_command(&mut peer).await["op"], "approve");
            if let Some(v) = reply {
                respond(&mut peer, v).await;
            } else {
                peer.get_mut().shutdown().await.unwrap();
            }
        };
        let (result, ()) = tokio::join!(g.command(approve.as_bytes()), child);
        if known {
            assert_eq!(result.unwrap(), (rejected(), false));
            assert_eq!(ping(&g, TOKEN).await, 200);
        } else {
            assert!(result.is_err());
            assert_closed(&g, &m).await;
            assert!(g.command(approve.as_bytes()).await.is_err());
            assert!(
                timeout(Duration::from_millis(50), peer.fill_buf())
                    .await
                    .is_err()
            );
        }
    }
}

#[tokio::test]
async fn revoke_failure_and_malformed_http_are_terminal() {
    for reply in [
        rejected(),
        json!({"ok":true}),
        json!({"ok":true,"revoked":true,"extra":1}),
    ] {
        let (g, m, mut peer) = bound().await;
        respond(&mut peer, reply).await;
        assert!(g.command(br#"{"op":"revoke"}"#).await.is_err());
        assert_closed(&g, &m).await;
    }
    let (g, m, _peer) = bound().await;
    m.child.lock().await.1 =
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"private"}}"#.into();
    assert_eq!(ping(&g, TOKEN).await, 200);
    m.child.lock().await.1 = r#"{"jsonrpc":"2.0","id":1,"id":1,"result":{}}"#.into();
    assert_eq!(ping(&g, TOKEN).await, 502);
    assert_closed(&g, &m).await;
}

#[tokio::test]
async fn startup_only_negotiates_reset_when_requested_and_requires_an_exact_line() {
    let mut c = config(49001);
    let (mut console, mut peer) = pipe();
    let ready = json!({"ok":true,"port":40801});
    respond(&mut peer, ready.clone()).await;
    let internal = "e".repeat(64);
    assert_eq!(
        handshake(&c, &internal, &mut console).await.unwrap().port,
        40801
    );
    assert_eq!(next_command(&mut peer).await, c.bootstrap(&internal));
    assert!(
        timeout(Duration::from_millis(50), peer.fill_buf())
            .await
            .is_err()
    );

    c.renewal = Renewal::Latest;
    let mut preceding = Value::Null;
    for mode in [
        "unsupported",
        "generic",
        "extra",
        "duplicate",
        "nonce",
        "type",
        "eof",
        "exact",
    ] {
        let (mut console, mut peer) = pipe();
        let child = async {
            assert_eq!(next_command(&mut peer).await, c.bootstrap(&internal));
            respond(&mut peer, ready.clone()).await;
            let mut reply = next_command(&mut peer).await;
            assert_eq!(reply["op"], "reset_ephemeral");
            assert!(hex(reply["nonce"].as_str().unwrap(), 64));
            assert_ne!(reply["nonce"], preceding);
            preceding = reply["nonce"].clone();
            reply["ok"] = json!(true);
            match mode {
                "unsupported" => reply = rejected(),
                "generic" => reply = json!({"ok":true}),
                "extra" => reply["extra"] = json!(0),
                "duplicate" => {
                    let raw = reply.to_string().replacen('{', r#"{"ok":true,"#, 1);
                    peer.get_mut()
                        .write_all(format!("{raw}\n").as_bytes())
                        .await
                        .unwrap();
                    return;
                }
                "nonce" => reply["nonce"] = json!("different"),
                "type" => reply["ok"] = json!(1),
                "eof" => {
                    peer.get_mut()
                        .write_all(reply.to_string().as_bytes())
                        .await
                        .unwrap();
                    peer.get_mut().shutdown().await.unwrap();
                    return;
                }
                _ => {}
            }
            respond(&mut peer, reply).await;
        };
        let (result, ()) = tokio::join!(handshake(&c, &internal, &mut console), child);
        assert_eq!(result.is_ok(), mode == "exact");
    }
}

#[tokio::test]
async fn renewed_read_protocol_allows_reinitialization_and_no_private_tool_output() {
    let (g, m) = setup(true, true).await;
    let mut a = generation(2, 2);
    a["scope"] = json!("offline_access awl.read");
    m.idp.lock().await.1 = a.to_string();
    let url = format!("http://{}/mcp", g.localhost);
    let session = |req: reqwest::RequestBuilder| {
        req.header(SESSION, "fresh-session")
            .header(VERSION, "2025-11-25")
    };
    *m.child.lock().await = (Status::NOT_FOUND, String::new());
    let delete = || session(g.client.delete(&url).header(header::AUTHORIZATION, TOKEN));
    assert_eq!(delete().send().await.unwrap().status(), 404);
    *m.child.lock().await = (
        Status::OK,
        json!({
            "jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25",
            "serverInfo":{"name":"awl-chat","version":"1"},"capabilities":{}}
        })
        .to_string(),
    );
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}});
    let res = request(&g).body(init.to_string()).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()[SESSION], "fresh-session");
    *m.child.lock().await = (Status::ACCEPTED, String::new());
    let notify = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert_eq!(
        session(request(&g))
            .body(notify)
            .send()
            .await
            .unwrap()
            .status(),
        202
    );
    *m.child.lock().await = (Status::NO_CONTENT, String::new());
    assert_eq!(delete().send().await.unwrap().status(), 204);
    assert_eq!(
        g.command(br#"{"op":"approve","ticket":"x"}"#)
            .await
            .unwrap()
            .0,
        rejected()
    );
    assert!(g.gate.lock().await.state == StateOfGate::Open);
}

#[tokio::test]
async fn private_tool_reply_is_not_an_mcp_result() {
    for payload in [
        json!({"pending":[{"ticket":"private"}]}),
        json!({"text":"c".repeat(64)}),
    ] {
        let (g, m, _peer) = bound().await;
        m.child.lock().await.1 = json!({"jsonrpc":"2.0","id":1,"result":{
            "isError":false,"content":[{"type":"text","text":payload.to_string()}]}})
        .to_string();
        let res = request(&g)
            .header(SESSION, "session-1")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inbox"}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 502);
        assert_eq!(res.headers()["cache-control"], "no-store");
        assert!(res.bytes().await.unwrap().is_empty());
        assert_closed(&g, &m).await;
    }
}
