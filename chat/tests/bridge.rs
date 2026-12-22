// Explicit opt-in. These tests launch only staged copies, using synthetic volumes.
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;

fn easy(exe: &Path, root: &Path, req: Value) -> Value {
    let mut c = Command::new(exe)
        .arg(root)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(req.to_string().as_bytes())
        .unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success());
    serde_json::from_slice(&out.stdout).unwrap()
}

fn fixture() -> (TempDir, PathBuf, Value, Value) {
    let dir = tempfile::tempdir().unwrap();
    let chat = dir.path().join("awl-chat");
    let backend = dir.path().join("awl-easy");
    fs::copy(env!("CARGO_BIN_EXE_awl-chat"), &chat).unwrap();
    fs::copy(
        env::var_os("AWL_CHAT_TEST_EASY")
            .expect("set AWL_CHAT_TEST_EASY to the assembled awl-easy"),
        &backend,
    )
    .unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let alice = easy(&backend, &a, json!({"op":"volume-new"}))["me"].clone();
    let bob = easy(&backend, &b, json!({"op":"volume-new"}))["me"].clone();
    let check = easy(&backend, &a, json!({"op":"preview","peer":bob}))["pair"].clone();
    assert!(check.as_str().is_some_and(|x| !x.is_empty()));
    assert_eq!(
        easy(&backend, &b, json!({"op":"preview","peer":alice}))["pair"],
        check
    );
    let config = |root: &Path, me: &Value, peer: &Value, g: &str| {
        easy(
            &backend,
            root,
            json!({"op":"pair","peer":peer,"pair":check,"expectedMe":me}),
        );
        json!({"root":root,"subject":g,"ledger":"test","expectedMe":me,"expectedPeer":peer,
            "grant":g,"scope":"write","expires_at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+600})
    };
    (
        dir,
        chat,
        config(&a, &alice, &bob, "alice"),
        config(&b, &bob, &alice, "bob"),
    )
}

struct Server {
    child: Child,
    reader: BufReader<ChildStdout>,
    port: u16,
    token: String,
    sid: String,
    version: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Server {
    fn start(path: &Path, mut config: Value) -> Option<Self> {
        let mut child = Command::new(path)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut entropy = [0; 32];
        getrandom::fill(&mut entropy).unwrap();
        let token = hex::encode(entropy);
        config["bearer"] = json!(token);
        let mut s = Self {
            child,
            reader,
            port: 0,
            token,
            sid: String::new(),
            version: String::new(),
        };
        let hello = s.admin(config);
        if hello["ok"] != true {
            assert_eq!(hello["error"], "startup");
            assert!(!s.child.wait().unwrap().success());
            return None;
        }
        s.port = hello["port"].as_u64().unwrap().try_into().unwrap();
        Some(s)
    }
    fn admin(&mut self, v: Value) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "{v}").unwrap();
        self.recv()
    }
    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
    fn stop(&mut self, op: &str) {
        assert_eq!(self.admin(json!({"op":op}))["ok"], true);
        assert!(self.child.wait().unwrap().success());
    }
    fn req(&self, body: &str) -> (u16, String, Value) {
        let mut socket = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let session = if self.sid.is_empty() {
            String::new()
        } else {
            format!(
                "Mcp-Session-Id: {}\r\nMCP-Protocol-Version: {}\r\n",
                self.sid, self.version
            )
        };
        write!(socket,"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\n{}Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",self.port,self.token,session,body.len(),body).unwrap();
        let mut raw = String::new();
        socket.read_to_string(&mut raw).unwrap();
        let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
        let code = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        let sid = headers
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id"))
            .map_or("", |(_, v)| v.trim());
        (
            code,
            sid.to_owned(),
            if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(body).unwrap()
            },
        )
    }
    fn init(&mut self, v: &str) {
        self.sid.clear();
        let (code, sid, res) = self.req(
            &json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion":v,"capabilities":{},"clientInfo":{"name":"tests","version":"1"}}})
            .to_string(),
        );
        assert_eq!(code, 200);
        assert_eq!(res["result"]["protocolVersion"], v);
        assert!(!sid.is_empty());
        self.sid = sid;
        self.version = v.into();
        assert_eq!(
            self.req(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
                .2["error"]["code"],
            -32002
        );
        assert_eq!(
            self.req(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .0,
            202
        );
    }
    fn call(&self, name: &str, args: Value, ok: bool) -> Value {
        let (code,_,res)=self.req(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string());
        assert_eq!(code, 200);
        assert_eq!(res["result"]["isError"], !ok);
        serde_json::from_str(res["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
    fn ticket(&mut self) -> Value {
        let p = self.admin(json!({"op":"pending"}));
        assert_eq!(p["pending"].as_array().unwrap().len(), 1);
        let t = p["pending"][0]["ticket"].clone();
        assert_eq!(t.as_str().unwrap().len(), 64);
        t
    }
    fn approve(&mut self) -> Value {
        let ticket = self.ticket();
        let res = self.admin(json!({"op":"approve","ticket":ticket}));
        assert_eq!(res["ok"], true);
        res
    }
    fn transfer(&mut self, other: &mut Self, id: &Value) {
        let pkt = self.admin(json!({"op":"wrap","id":id}));
        assert_eq!(pkt["ok"], true);
        for _ in 0..2 {
            assert_eq!(
                other.admin(json!({"op":"accept","packet":pkt["packet"]}))["event"],
                *id
            );
        }
    }
}

#[test]
#[ignore = "requires assembled macOS signer and permission to run private loopback"]
fn grants_recovery_and_delivery() {
    let (_dir, exe, a_cfg, b_cfg) = fixture();
    let mut a = Server::start(&exe, a_cfg.clone()).unwrap();
    assert!(Server::start(&exe, a_cfg.clone()).is_none());
    for v in ["2025-03-26", "2025-06-18", "2025-11-25"] {
        a.init(v);
    }
    assert_eq!(a.req(r#"{"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"inbox","arguments":{"x":1,"x":2}}}"#).0,400);
    assert_eq!(a.req(&" ".repeat(16385)).0, 413);
    let mut b = Server::start(&exe, b_cfg).unwrap();
    b.init("2025-11-25");
    let mut read_cfg = a_cfg.clone();
    read_cfg["grant"] = json!("read-a");
    read_cfg["scope"] = json!("read");
    let mut read = Server::start(&exe, read_cfg.clone()).unwrap();
    read.init("2025-06-18");
    assert_eq!(
        read.req(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .2["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    std::mem::swap(&mut read.token, &mut a.token);
    assert_eq!(a.req("{}").0, 401);
    std::mem::swap(&mut read.token, &mut a.token);
    let post = json!({"kind":"tally-v1","text":"3|beans g 2 1:4 2:-1","operation_id":"sample"});
    let mut different = post.clone();
    different["text"] = json!("2|beans g 2 1:4 2:-1");
    read.call("prepare_post", post.clone(), false);
    for name in [
        "commit", "approve", "revoke", "outbox", "accept", "wrap", "pending", "shutdown",
    ] {
        a.call(name, json!({}), false);
    }
    let before = a.admin(json!({"op":"outbox"}));
    assert_eq!(before["events"], 0);
    a.call("prepare_post", post.clone(), true);
    a.call("prepare_post", different.clone(), false);
    assert_eq!(before, a.admin(json!({"op":"outbox"})));
    let ticket = a.ticket();
    let approve = json!({"op":"approve","ticket":ticket});
    assert_eq!(b.admin(approve.clone())["ok"], false);
    assert_eq!(read.admin(approve.clone())["ok"], false);
    assert_eq!(
        a.admin(json!({"op":"approve","ticket":ticket,"text":"replacement"}))["ok"],
        false
    );
    // Queue the same ticket twice before reading either response.
    writeln!(a.child.stdin.as_mut().unwrap(), "{approve}\n{approve}").unwrap();
    let first = a.recv();
    assert_eq!(first["replayed"], false);
    assert_eq!(a.recv()["ok"], false);
    let event = first["event"].clone();
    assert_eq!(a.admin(json!({"op":"outbox"}))["events"], 1);
    let inbox = a.call("inbox", json!({}), true);
    let r = inbox["jobs"][0]["ref"].clone();
    assert!(r.is_string());
    assert!(!inbox.to_string().contains(event.as_str().unwrap()));
    read.call("status", json!({"ref":r}), false);
    let own = read.call("inbox", json!({}), true);
    assert_ne!(own["jobs"][0]["ref"], r);
    a.call("status", json!({"ref":own["jobs"][0]["ref"]}), false);
    a.transfer(&mut b, &event);
    let incoming = b.call("inbox", json!({}), true);
    b.call(
        "prepare_reply",
        json!({"ref":incoming["jobs"][0]["ref"],"answer":"4"}),
        true,
    );
    let answer = b.approve();
    b.transfer(&mut a, &answer["event"]);
    let status = a.call("status", json!({"ref":r}), true);
    assert_eq!(status["job"]["status"], "corrected");
    assert_eq!(status["job"]["result"], "3");
    assert_eq!(status["job"]["answer"], "4");
    assert!(!status.to_string().contains(event.as_str().unwrap()));
    let ob = a.admin(json!({"op":"outbox"}));
    let correction = ob["outbox"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| **e != event)
        .unwrap();
    a.transfer(&mut b, correction);
    assert_eq!(
        b.call("inbox", json!({}), true)["jobs"][0]["status"],
        "corrected"
    );
    a.stop("shutdown");
    let mut a = Server::start(&exe, a_cfg.clone()).unwrap();
    a.init("2025-11-25");
    a.call("status", json!({"ref":r}), false);
    a.call("prepare_post", different, false);
    assert_eq!(a.call("prepare_post", post, true)["state"], "local_saved");
    let again = a.approve();
    assert_eq!(again["event"], event);
    assert_eq!(again["replayed"], true);
    assert_eq!(a.admin(json!({"op":"outbox"}))["events"], 3);
    a.stop("revoke");
    assert!(Server::start(&exe, a_cfg).is_none());
    read.stop("shutdown");
    read_cfg["scope"] = json!("write");
    assert!(Server::start(&exe, read_cfg).is_none());
    b.stop("shutdown");
}

#[test]
#[ignore = "requires assembled macOS signer and permission to run private loopback"]
fn interrupted_approval_and_hold() {
    let (_dir, exe, cfg, other) = fixture();
    let mut a = Server::start(&exe, cfg.clone()).unwrap();
    a.init("2025-11-25");
    let post = json!({"kind":"brief-v1","text":"AB|3|Plan|A:-:One|B:-:Two|C:-:Three","operation_id":"brief"});
    a.call("prepare_post", post.clone(), true);
    let lost = a.ticket();
    drop(a);
    let mut a = Server::start(&exe, cfg.clone()).unwrap();
    a.init("2025-11-25");
    assert_eq!(a.admin(json!({"op":"approve","ticket":lost}))["ok"], false);
    assert_eq!(a.admin(json!({"op":"outbox"}))["events"], 0);
    a.call("prepare_post", post.clone(), true);
    let approve = json!({"op":"approve","ticket":a.ticket()});
    writeln!(a.child.stdin.as_mut().unwrap(), "{approve}").unwrap();
    // Observe the event independently, then drop the unread approval response.
    let mut watch = cfg.clone();
    watch["grant"] = json!("observer");
    watch["scope"] = json!("read");
    let mut observer = Server::start(&exe, watch).unwrap();
    observer.init("2025-11-25");
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while observer.call("inbox", json!({}), true)["jobs"]
        .as_array()
        .unwrap()
        .is_empty()
    {
        assert!(std::time::Instant::now() < until);
    }
    drop(a);
    let mut a = Server::start(&exe, cfg.clone()).unwrap();
    a.init("2025-11-25");
    a.call("prepare_post", post.clone(), true);
    let replay = a.approve();
    assert_eq!(replay["replayed"], true);
    let mut b = Server::start(&exe, other).unwrap();
    b.init("2025-11-25");
    a.transfer(&mut b, &replay["event"]);
    let inbox = b.call("inbox", json!({}), true);
    let r = &inbox["jobs"][0]["ref"];
    b.call("prepare_reply", json!({"ref":r,"answer":"HOLD"}), true);
    let held = b.approve();
    b.call("prepare_reply", json!({"ref":r,"answer":"AB"}), false);
    b.transfer(&mut a, &held["event"]);
    let held = a.call("inbox", json!({}), true);
    assert_eq!(held["jobs"][0]["answer"], "HOLD");
    assert_eq!(held["jobs"][0]["status"], "unverified");
    let mut next = post;
    next["operation_id"] = json!("brief-2");
    a.call("prepare_post", next, true);
    assert_ne!(a.approve()["event"], replay["event"]);
    a.stop("shutdown");
    b.stop("shutdown");
    observer.stop("shutdown");
}

// Model a stale replica only inside the freshly generated test directory.
// No path or state originating outside fixture() participates.
#[test]
#[ignore = "requires assembled macOS signer and permission to run private loopback"]
fn reordered_correction_and_late_conflict() {
    use std::os::unix::fs::DirBuilderExt;
    let (dir, exe, ac, bc) = fixture();
    let old = dir.path().join("test-replica");
    fs::DirBuilder::new().mode(0o700).create(&old).unwrap();
    for file in ["state", "lock"] {
        fs::copy(dir.path().join("b").join(file), old.join(file)).unwrap();
    }
    let mut replica = bc.clone();
    replica["root"] = json!(old);
    let mut stale = Server::start(&exe, replica).unwrap();
    let mut a = Server::start(&exe, ac).unwrap();
    let mut b = Server::start(&exe, bc).unwrap();
    for s in [&mut a, &mut b, &mut stale] {
        s.init("2025-11-25");
    }
    a.call(
        "prepare_post",
        json!({"operation_id":"conflict","kind":"tally-v1","text":"3|beans g 2 1:4 2:-1"}),
        true,
    );
    let q = a.approve()["event"].clone();
    let reference = a.call("inbox", json!({}), true)["jobs"][0]["ref"].clone();
    a.transfer(&mut b, &q);
    let r = b.call("inbox", json!({}), true)["jobs"][0]["ref"].clone();
    b.call("prepare_reply", json!({"ref":r,"answer":"4"}), true);
    b.transfer_approved(&mut a);
    let args = json!({"ref":reference});
    assert_eq!(
        a.call("status", args.clone(), true)["job"]["status"],
        "corrected"
    );
    let ob = a.admin(json!({"op":"outbox"}));
    let c = ob["outbox"]
        .as_array()
        .unwrap()
        .iter()
        .find(|id| **id != q)
        .unwrap();
    a.transfer(&mut stale, c);
    let partial = stale.call("inbox", json!({}), true);
    assert!(
        partial["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|j| j["result"] == "")
    );
    a.transfer(&mut stale, &q);
    let inbox = stale.call("inbox", json!({}), true);
    let other = inbox["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|j| j["kind"] == "tally-v1")
        .unwrap();
    stale.call(
        "prepare_reply",
        json!({"ref":other["ref"],"answer":"3"}),
        true,
    );
    stale.transfer_approved(&mut a);
    let latest = a.call("status", args, true);
    assert_eq!(latest["job"]["status"], "conflict");
    assert_eq!(latest["job"]["result"], "");
    assert_eq!(latest["job"]["proof"], "");
}

impl Server {
    fn transfer_approved(&mut self, other: &mut Server) {
        let receipt = self.approve();
        self.transfer(other, &receipt["event"]);
    }
}

#[test]
#[ignore = "requires assembled macOS signer and permission to run private loopback"]
fn expiry_blocks_approval() {
    let (_dir, exe, mut cfg, _) = fixture();
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    cfg["expires_at"] = json!(now());
    assert!(Server::start(&exe, cfg.clone()).is_none());
    let expiry = now() + 5;
    cfg["expires_at"] = json!(expiry);
    let mut a = Server::start(&exe, cfg).unwrap();
    a.init("2025-11-25");
    a.call(
        "prepare_post",
        json!({"operation_id":"exp","kind":"sum","text":"1 + 1"}),
        true,
    );
    let ticket = a.ticket();
    while now() < expiry {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        a.admin(json!({"op":"approve","ticket":ticket}))["ok"],
        false
    );
    assert_eq!(
        a.req(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#).0,
        401
    );
    a.stop("revoke");
}

#[test]
#[ignore = "requires assembled macOS signer and permission to run private loopback"]
fn ephemeral_reset_preserves_signed_slot_and_revocation() {
    let (_dir, exe, cfg, _) = fixture();
    let mut a = Server::start(&exe, cfg.clone()).unwrap();
    a.init("2025-11-25");
    let post = json!({"operation_id":"stable","kind":"sum","text":"1 + 2"});
    a.call("prepare_post", post.clone(), true);
    let saved = a.approve();
    let before = a.admin(json!({"op":"outbox"}));
    let old_ref = a.call("inbox", json!({}), true)["jobs"][0]["ref"].clone();
    a.call("prepare_post", post.clone(), true);
    let old_ticket = a.ticket();
    let nonce = "c".repeat(64);
    let reset = json!({"op":"reset_ephemeral","nonce":nonce});
    for invalid in [
        json!({"op":"reset_ephemeral","nonce":"A".repeat(64)}),
        json!({"op":"reset_ephemeral","nonce":nonce,"scope":"write"}),
        json!({"op":"reset_ephemeral","nonce":1}),
        json!({"op":"reset_ephemeral"}),
    ] {
        assert_eq!(a.admin(invalid)["ok"], false);
    }
    writeln!(
        a.child.stdin.as_mut().unwrap(),
        r#"{{"op":"reset_ephemeral","nonce":"{nonce}","nonce":"{nonce}"}}"#
    )
    .unwrap();
    assert_eq!(a.recv()["ok"], false);
    a.call("reset_ephemeral", json!({"nonce":nonce}), false);
    assert_eq!(a.ticket(), old_ticket);
    a.call("status", json!({"ref":old_ref}), true);

    let ack = json!({"ok":true,"op":"reset_ephemeral","nonce":nonce});
    assert_eq!(a.admin(reset.clone()), ack);
    assert_eq!(a.req(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).0, 404);
    assert_eq!(a.admin(json!({"op":"pending"}))["pending"], json!([]));
    assert_eq!(
        a.admin(json!({"op":"approve","ticket":old_ticket})),
        json!({"ok":false,"error":"not_executed"})
    );
    a.init("2025-11-25");
    a.call("status", json!({"ref":old_ref}), false);
    assert_ne!(a.call("inbox", json!({}), true)["jobs"][0]["ref"], old_ref);
    assert_eq!(a.call("prepare_post", post, true)["state"], "local_saved");
    let replay = a.approve();
    assert_eq!(replay["event"], saved["event"]);
    assert_eq!(replay["replayed"], true);
    assert_eq!(a.admin(json!({"op":"outbox"})), before);

    let mut read = cfg.clone();
    read["grant"] = json!("isolated-reader");
    read["scope"] = json!("read");
    let mut reader = Server::start(&exe, read).unwrap();
    reader.init("2025-03-26");
    let reference = reader.call("inbox", json!({}), true)["jobs"][0]["ref"].clone();
    assert_eq!(reader.admin(reset), ack);
    assert_eq!(
        reader.req(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).0,
        404
    );
    reader.init("2025-03-26");
    reader.call("status", json!({"ref":reference}), false);
    reader.call(
        "prepare_post",
        json!({"operation_id":"new","kind":"sum","text":"1 + 2"}),
        false,
    );
    reader.stop("shutdown");
    a.stop("revoke");
    assert!(Server::start(&exe, cfg).is_none());
}

#[test]
#[ignore = "requires assembled macOS signer and permission to run private loopback"]
fn saved_but_missing_signer_receipt_ends_renewal_pipe() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, exe, cfg, _) = fixture();
    let mut a = Server::start(&exe, cfg.clone()).unwrap();
    assert_eq!(
        a.admin(json!({"op":"reset_ephemeral","nonce":"d".repeat(64)}))["ok"],
        true
    );
    a.init("2025-11-25");
    let post = json!({"operation_id":"lost-result","kind":"sum","text":"3 + 4"});
    a.call("prepare_post", post.clone(), true);
    let approve = json!({"op":"approve","ticket":a.ticket()});

    // Only the staged copy is wrapped. Run the real signer and discard its
    // receipt after it has processed the unchanged request. Count invocations.
    let backend = dir.path().join("awl-easy");
    let real = dir.path().join("awl-easy.real");
    fs::rename(&backend, &real).unwrap();
    fs::write(
        &backend,
        r#"#!/bin/sh
printf x >> "$0.calls"
exec "$0.real" "$@" >/dev/null
"#,
    )
    .unwrap();
    fs::set_permissions(&backend, fs::Permissions::from_mode(0o700)).unwrap();
    writeln!(a.child.stdin.as_mut().unwrap(), "{approve}").unwrap();
    let mut line = String::new();
    assert_eq!(a.reader.read_line(&mut line).unwrap(), 0);
    assert!(!a.child.wait().unwrap().success());
    assert_eq!(
        fs::read(dir.path().join("awl-easy.calls"))
            .unwrap()
            .as_slice(),
        b"x"
    );
    fs::rename(&real, &backend).unwrap();

    let mut recovered = Server::start(&exe, cfg).unwrap();
    let saved = recovered.admin(json!({"op":"outbox"}));
    assert_eq!(saved["events"], 1);
    recovered.init("2025-11-25");
    assert_eq!(
        recovered.call("prepare_post", post, true)["state"],
        "local_saved"
    );
    let replay = recovered.approve();
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["event"], saved["outbox"][0]);
    assert_eq!(recovered.admin(json!({"op":"outbox"})), saved);
    recovered.stop("shutdown");
}
