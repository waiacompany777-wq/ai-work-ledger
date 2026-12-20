#![cfg(unix)]

use awl::wire;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{TempDir, tempdir};

const INIT: &str = "--journal-v2-serve-init";
const RESUME: &str = "--journal-v2-serve-resume";
const MINER: &str = "0123456789abcdef0123456789abcdef01234567";
const WAIT: Duration = Duration::from_secs(10);

fn fixture() -> TempDir {
    let lab = tempdir().unwrap();
    fs::write(
        lab.path().join("STATE"),
        include_bytes!("../../fixtures-held/start.json"),
    )
    .unwrap();
    lab
}

struct Peer {
    child: Child,
    input: SyncSender<Value>,
    output: Receiver<String>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Peer {
    fn spawn(root: &Path, dir: &str, args: &[&str]) -> Self {
        let (input, requests) = sync_channel::<Value>(1);
        let (replies, output) = sync_channel(1);
        let child = Command::new(env!("CARGO_BIN_EXE_awl-peer"))
            .env_clear()
            .current_dir(root)
            .arg(root.join("STATE"))
            .arg(root.join(dir))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut peer = Self {
            child,
            input,
            output,
        };
        let mut stdin = peer.child.stdin.take().unwrap();
        let stdout = peer.child.stdout.take().unwrap();
        thread::spawn(move || {
            for request in requests {
                if writeln!(stdin, "{request}").is_err() {
                    break;
                }
            }
        });
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if replies.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        peer
    }

    fn reply(&self) -> Value {
        serde_json::from_str(&self.output.recv_timeout(WAIT).unwrap()).unwrap()
    }

    fn start(root: &Path, dir: &str, args: &[&str]) -> (Self, Value) {
        let peer = Self::spawn(root, dir, args);
        let initial = peer.reply();
        assert_eq!(initial["ok"], true, "{initial}");
        assert_eq!(initial["op"], "status");
        assert!(wire::is_hex(&initial["head"], 64));
        (peer, initial)
    }

    fn request(&self, request: Value) -> Value {
        self.input.try_send(request).unwrap();
        self.reply()
    }

    fn ok(&self, request: Value) -> Value {
        let op = request["op"].clone();
        let reply = self.request(request);
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["op"], op);
        reply
    }

    fn status(&self) -> Value {
        self.ok(json!({"op":"status"}))
    }

    fn mine(&self, before: &Value) -> Value {
        let reply = self.ok(json!({"op":"mine","address":MINER,"expected_head":before["head"]}));
        assert_eq!(
            reply["generation"],
            before["generation"].as_u64().unwrap() + 1
        );
        assert_ne!(reply["head"], before["head"]);
        assert_eq!(
            reply["result"]["height"],
            before["result"]["height"].as_u64().unwrap() + 1
        );
        assert!(wire::is_hex(&reply["result"]["tip"], 64));
        assert_ne!(reply["result"]["tip"], before["result"]["tip"]);
        reply
    }

    fn exited(&mut self, success: bool) {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert_eq!(status.success(), success, "{status}");
                break;
            }
            assert!(Instant::now() < deadline, "peer did not exit");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(matches!(
            self.output.recv_timeout(WAIT),
            Err(RecvTimeoutError::Disconnected)
        ));
    }

    fn stop(mut self) {
        assert_eq!(self.ok(json!({"op":"stop"}))["result"]["stopped"], true);
        self.exited(true);
    }

    fn caught_up(&self, target: &Value, pulled: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let status = self.status();
            let state = &status["result"];
            if state["sync"] == "caught_up" && state["tip"] == target["result"]["tip"] {
                assert_eq!(state["height"], target["result"]["height"]);
                assert_eq!(state["pulled"], pulled);
                assert_eq!(status["generation"], pulled);
                return status;
            }
            assert!(Instant::now() < deadline, "sync timeout: {status}");
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn connect(port: u16) -> TcpStream {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let stream = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    stream
}

fn feed(port: u16, request: &[u8]) -> Option<Value> {
    let mut stream = connect(port);
    stream.write_all(request).unwrap();
    stream.write_all(b"\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    loop {
        stream
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .unwrap();
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::ConnectionReset && bytes.is_empty() => break,
            Err(e) => panic!("feed read: {e}"),
        }
        assert!(bytes.len() < 4 * 1024 * 1024);
    }
    if bytes.is_empty() {
        return None;
    }
    assert_eq!(bytes.pop(), Some(b'\n'));
    let value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bytes, wire::canonical(&value));
    Some(value)
}

#[test]
fn foreground_lock_stale_head_and_durable_restart() {
    let lab = fixture();
    let root = lab.path();
    let (mut peer, initial) = Peer::start(root, "journal", &[INIT]);
    assert_eq!(initial["generation"], 0);
    assert_eq!(initial["result"]["sync"], "off");
    assert_eq!(initial["result"].get("feed_port"), Some(&Value::Null));
    let old = initial["head"].as_str().unwrap();
    Peer::spawn(root, "journal", &[RESUME, old]).exited(false);
    for _ in 0..260 {
        assert_eq!(peer.status()["head"], old);
    }
    let account = peer.ok(json!({"op":"account","address":MINER}));
    assert_eq!(account["result"]["address"], MINER);
    assert_eq!(account["head"], old);
    let mined = peer.mine(&initial);
    let stale = peer.request(json!({"op":"mine","address":MINER,"expected_head":old}));
    assert_eq!(stale["ok"], false);
    assert_eq!(peer.status()["head"], mined["head"]);
    peer.child.kill().unwrap();
    peer.exited(false);
    Peer::spawn(root, "journal", &[RESUME, old]).exited(false);
    let head = mined["head"].as_str().unwrap();
    let (resumed, state) = Peer::start(root, "journal", &[RESUME, head]);
    assert_eq!(state["head"], head);
    assert_eq!(state["generation"], 1);
    assert_eq!(state["result"]["height"], mined["result"]["height"]);
    assert_eq!(state["result"]["tip"], mined["result"]["tip"]);
    resumed.stop();
    assert_eq!(
        fs::read(root.join("STATE")).unwrap(),
        include_bytes!("../../fixtures-held/start.json").as_slice()
    );
}

#[test]
fn local_snapshot_matches_confirmed_history_and_preserves_head() {
    let lab = fixture();
    let (peer, initial) = Peer::start(lab.path(), "journal", &[INIT]);
    let mined = peer.mine(&initial);
    let status = peer.status();
    assert_eq!(status["result"]["pending"], 0);
    let invalid = peer.request(json!({"op":"snapshot","extra":true}));
    assert_eq!(invalid["ok"], false);
    let reply = peer.ok(json!({"op":"snapshot"}));
    assert_eq!(reply.as_object().unwrap().len(), 9);
    for field in [
        "root",
        "head",
        "generation",
        "authorization",
        "freshness",
        "finality",
    ] {
        assert_eq!(reply[field], status[field]);
    }
    let result = &reply["result"];
    assert_eq!(result.as_object().unwrap().len(), 4);
    assert_eq!(result["pending"], json!([]));
    assert_eq!(result["tip"], mined["result"]["tip"]);
    let blocks = result["blocks"].as_array().unwrap();
    assert_eq!(
        blocks.len() as u64,
        status["result"]["height"].as_u64().unwrap() + 1
    );
    assert_eq!(blocks.last().unwrap()["hash"], result["tip"]);
    assert_eq!(
        blocks.last().unwrap()["prev_hash"],
        initial["result"]["tip"]
    );
    let account = peer.ok(json!({"op":"account","address":MINER}));
    assert_eq!(result["meta"]["chain_id"], account["result"]["chain_id"]);
    assert_eq!(result["meta"]["genesis"], account["result"]["genesis"]);
    assert_eq!(peer.status(), status);
    peer.stop();
}

#[test]
fn confirmed_feed_is_read_only_and_slow_clients_do_not_hold_stop() {
    let lab = fixture();
    let (peer, initial) = Peer::start(lab.path(), "feed", &[INIT, "--feed", "0"]);
    let port = u16::try_from(initial["result"]["feed_port"].as_u64().unwrap()).unwrap();
    let mined = peer.mine(&initial);
    let height = &mined["result"]["height"];
    let prev = &initial["result"]["tip"];
    let head = json!({"op":"head","at":initial["result"]["height"]});
    let info = feed(port, &wire::canonical(&head)).unwrap();
    assert_eq!(info["at_hash"], *prev);
    assert_eq!(info["height"], *height);
    assert_eq!(info["tip"], mined["result"]["tip"]);
    let query = json!({"op":"block","height":height,"prev_hash":prev});
    let response = feed(port, &wire::canonical(&query)).unwrap();
    let block = &response["block"];
    assert_eq!(block["index"], *height);
    assert_eq!(block["hash"], info["tip"]);
    assert_eq!(block["prev_hash"], *prev);
    assert_eq!(block["transactions"][0]["recipient"], MINER);
    for invalid in [
        json!({"op":"mine","address":MINER,"expected_head":mined["head"]}),
        json!({"op":"stop"}),
        json!({"op":"snapshot"}),
        json!({"op":"head","at":0,"extra":true}),
        json!({"op":"block","height":height,"prev_hash":info["tip"]}),
    ] {
        assert!(feed(port, &wire::canonical(&invalid)).is_none());
    }
    assert!(feed(port, b"{").is_none());
    drop(connect(port));
    let mut unread = connect(port);
    writeln!(unread, "{query}").unwrap();
    let mut partial = connect(port);
    partial.write_all(b"{\"op\":\"head\"").unwrap();
    thread::sleep(Duration::from_millis(100));
    let start = Instant::now();
    assert_eq!(peer.status()["head"], mined["head"]);
    peer.stop();
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn polling_follower_commits_each_extension_once_and_replays_it() {
    let lab = fixture();
    let root = lab.path();
    let (leader, initial) = Peer::start(root, "leader", &[INIT, "--feed", "0"]);
    let port = initial["result"]["feed_port"].as_u64().unwrap().to_string();
    let (follower, _) = Peer::start(root, "follower", &[INIT, "--pull", &port]);
    follower.caught_up(&initial, 0);
    let first = leader.mine(&initial);
    let latest = leader.mine(&first);
    let synced = follower.caught_up(&latest, 2);
    thread::sleep(Duration::from_secs(6));
    assert_eq!(follower.caught_up(&latest, 2)["head"], synced["head"]);
    follower.stop();
    leader.stop();
    let head = synced["head"].as_str().unwrap();
    let (restarted, state) = Peer::start(root, "follower", &[RESUME, head]);
    assert_eq!(state["head"], head);
    assert_eq!(state["generation"], 2);
    assert_eq!(state["result"]["tip"], latest["result"]["tip"]);
    assert_eq!(state["result"]["pulled"], 0);
    restarted.stop();
}
