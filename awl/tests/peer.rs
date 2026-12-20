#![cfg(unix)]

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

const TIMEOUT: Duration = Duration::from_secs(15);

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn initial() -> Value {
    json!({
        "v": 1,
        "history": parse(include_bytes!("../../fixtures-correction/old.json")),
        "pins": parse(include_bytes!("../../fixtures-correction/pins.json")),
        "pending": []
    })
}

fn record() -> Value {
    parse(include_bytes!("../../fixtures-correction/notice.json"))["record"].clone()
}

fn block() -> Value {
    parse(include_bytes!("../../fixtures-correction/block.json"))
}

struct Peer {
    child: Child,
    input: Sender<Vec<u8>>,
    output: Receiver<Vec<u8>>,
    dir: PathBuf,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Peer {
    fn start(state: &Path, dir: PathBuf) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_awl-peer"))
            .arg(state)
            .arg(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let (input, requests) = mpsc::channel::<Vec<u8>>();
        let (responses, output) = mpsc::channel();
        thread::spawn(move || {
            for bytes in requests {
                if stdin.write_all(&bytes).is_err() || !bytes.ends_with(b"\n") {
                    break;
                }
            }
        });
        thread::spawn(move || {
            loop {
                let mut line = Vec::new();
                let eof = stdout.read_until(b'\n', &mut line).unwrap() == 0;
                if responses.send(line).is_err() || eof {
                    break;
                }
            }
        });
        Self {
            child,
            input,
            output,
            dir,
        }
    }

    fn send(&self, request: &Value) {
        self.input
            .send(format!("{request}\n").into_bytes())
            .unwrap();
    }

    fn ask(&self, request: Value, generation: u64, ok: bool) -> Value {
        self.send(&request);
        let line = self
            .output
            .recv_timeout(TIMEOUT)
            .expect("missing peer reply");
        assert_eq!(line.last(), Some(&b'\n'));
        let reply = parse(&line);
        assert_eq!(reply["ok"], ok, "{request}: {reply}");
        assert_eq!(
            reply["op"].as_str(),
            if ok { request["op"].as_str() } else { Some("error") }
        );
        assert_eq!(reply["generation"], generation);
        assert_eq!(reply["freshness"], "unknown");
        assert_eq!(reply["authorization"], false);
        assert_eq!(reply["finality"], "none");
        assert_eq!(reply["result"].is_null(), !ok);
        assert_eq!(
            fs::read_dir(&self.dir).unwrap().count(),
            generation as usize
        );
        reply["result"].clone()
    }

    fn saved(&self, generation: u64) -> Value {
        let path = self.dir.join(format!("{generation:06}.json"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        parse(&fs::read(path).unwrap())
    }

    fn finish(mut self, success: bool) {
        let deadline = Instant::now() + TIMEOUT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "peer did not exit");
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.success(), success, "{status}");
        let line = self.output.recv_timeout(TIMEOUT).unwrap();
        if !success && !line.is_empty() {
            assert_eq!(parse(&line)["ok"], false, "unexpected successful ACK");
            assert!(self.output.recv_timeout(TIMEOUT).unwrap().is_empty());
        } else {
            assert!(line.is_empty(), "unexpected additional output");
        }
    }

    fn stop(self, generation: u64) {
        assert_eq!(
            self.ask(json!({"op":"stop"}), generation, true),
            json!({"stopped":true})
        );
        self.finish(true);
    }
}

#[test]
fn two_peers_commit_resolve_and_restart_from_selected_generation() {
    let lab = tempdir().unwrap();
    let root = lab.path();
    let state = root.join("STATE");
    let original = serde_json::to_vec(&initial()).unwrap();
    fs::write(&state, &original).unwrap();
    let a = Peer::start(&state, root.join("a"));
    let b = Peer::start(&state, root.join("b"));
    let old = b.ask(json!({"op":"snapshot"}), 0, true);
    assert_eq!(old, initial());
    let height = old["pins"]["height"].as_u64().unwrap() + 1;
    let notice = json!({"op":"notice","height":height,"index":1});
    let submit = json!({"op":"record","record":record()});
    let mine = json!({"op":"mine","miner_address":"a".repeat(40)});
    let bind = json!({"op":"peer","name":"A"});
    let queued = a.ask(submit.clone(), 1, true);
    assert_eq!(queued["outcome"], "queued");
    let mut pending = old.clone();
    pending["pending"] = json!([record()]);
    assert_eq!(a.saved(1), pending);
    assert_eq!(
        fs::metadata(&a.dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let duplicate = a.ask(submit.clone(), 1, true);
    assert_eq!(
        duplicate,
        json!({"outcome":"pending_exact","id":queued["id"]})
    );
    a.ask(notice.clone(), 1, false);
    let mut invalid = submit.clone();
    invalid["record"]["signatures"] = json!({});
    a.ask(invalid.clone(), 1, false);
    let first = a.ask(mine.clone(), 2, true);
    assert_eq!(first["outcome"], "mined");
    assert_eq!(first["block"]["transactions"][1], record());
    assert_eq!(a.saved(2)["pending"], json!([]));
    assert_eq!(a.ask(submit, 2, true)["outcome"], "confirmed_exact");
    a.ask(invalid, 2, false);
    assert_eq!(
        a.ask(notice.clone(), 2, true),
        json!({"record":record(),"floor":a.saved(2)["pins"]})
    );
    a.ask(json!({"op":"notice","height":height,"index":0}), 2, false);
    let second = a.ask(mine, 3, true);
    let chain = a.ask(json!({"op":"chain","from":height,"count":2}), 3, true);
    let blocks = json!([first["block"], second["block"]]);
    assert_eq!(
        chain,
        json!({"height":height+1,"from":height,"blocks":blocks,"more":false})
    );
    let direct = json!({"op":"block","sender":"A","block":first["block"]});
    b.ask(direct.clone(), 0, false);
    assert_eq!(b.ask(bind.clone(), 0, true), json!({"name":"A"}));
    b.ask(bind.clone(), 0, true);
    b.ask(json!({"op":"peer","name":"B"}), 0, false);
    b.ask(
        json!({"op":"block","sender":"B","block":first["block"]}),
        0,
        false,
    );
    b.ask(json!({"op":"resolve","peer":"B","blocks":blocks}), 0, false);
    let resolve = json!({"op":"resolve","peer":"A","blocks":blocks});
    let mut bad = resolve.clone();
    bad["blocks"][1]["prev_hash"] = json!("0".repeat(64));
    b.ask(bad, 0, false);
    b.ask(
        json!({"op":"resolve","peer":"A","blocks":[first["block"],first["block"]]}),
        0,
        false,
    );
    assert_eq!(b.ask(json!({"op":"snapshot"}), 0, true), old);
    b.ask(notice.clone(), 0, false);
    let resolved = b.ask(resolve.clone(), 1, true);
    assert_eq!(resolved["outcome"], "resolved");
    assert_eq!(b.saved(1), a.saved(3));
    assert_eq!(b.ask(json!({"op":"snapshot"}), 1, true), b.saved(1));
    assert_eq!(
        b.ask(json!({"op":"head"}), 1, true),
        a.ask(json!({"op":"head"}), 3, true)
    );
    assert_eq!(
        b.ask(notice.clone(), 1, true),
        a.ask(notice.clone(), 3, true)
    );
    assert_eq!(a.ask(notice, 3, true)["floor"], a.saved(3)["pins"]);
    b.ask(resolve, 1, false);
    assert_eq!(b.ask(direct, 1, true)["outcome"], "duplicate");
    let earlier = a.dir.join("000001.json");
    let retained = fs::read(&earlier).unwrap();
    a.stop(3);
    b.stop(1);

    let restarted = Peer::start(&earlier, root.join("restart"));
    assert_eq!(restarted.ask(json!({"op":"snapshot"}), 0, true), pending);
    let extension = json!({"op":"block","sender":"A","block":block()});
    restarted.ask(extension.clone(), 0, false);
    restarted.ask(bind, 0, true);
    assert_eq!(restarted.ask(extension, 1, true)["outcome"], "extended");
    assert_eq!(restarted.saved(1)["pending"], json!([]));
    assert_eq!(
        restarted.ask(json!({"op":"verify"}), 1, true),
        json!({"verified":true,"tip":restarted.saved(1)["pins"]["tip"],"height":height})
    );
    restarted.stop(1);
    assert_eq!(fs::read(earlier).unwrap(), retained);
    assert_eq!(fs::read(state).unwrap(), original);
}

#[test]
fn collision_aborts_without_success_or_overwriting_prior_state() {
    let lab = tempdir().unwrap();
    let state = lab.path().join("STATE");
    let original = serde_json::to_vec(&initial()).unwrap();
    fs::write(&state, &original).unwrap();
    let peer = Peer::start(&state, lab.path().join("out"));
    peer.ask(
        json!({"op":"record","record":record(),"path":"ignored"}),
        0,
        false,
    );
    peer.ask(json!({"op":"record","record":record()}), 1, true);
    assert_eq!(peer.saved(1)["pending"], json!([record()]));
    let prior = peer.dir.join("000001.json");
    let retained = fs::read(&prior).unwrap();
    let collision = peer.dir.join("000002.json");
    fs::write(&collision, b"occupied").unwrap();
    peer.send(&json!({"op":"mine","miner_address":"a".repeat(40)}));
    peer.finish(false);
    assert_eq!(fs::read(&collision).unwrap(), b"occupied");
    assert_eq!(fs::read(&prior).unwrap(), retained);
    assert_eq!(fs::read_dir(lab.path().join("out")).unwrap().count(), 2);
    Peer::start(&state, lab.path().join("out")).finish(false);
    assert_eq!(fs::read(prior).unwrap(), retained);
    assert_eq!(fs::read(state).unwrap(), original);
}

#[test]
fn truncated_mutation_never_commits() {
    let lab = tempdir().unwrap();
    let state = lab.path().join("STATE");
    let original = serde_json::to_vec(&initial()).unwrap();
    fs::write(&state, &original).unwrap();
    let out = lab.path().join("out");
    let peer = Peer::start(&state, out.clone());
    assert_eq!(peer.ask(json!({"op":"snapshot"}), 0, true), initial());
    let frame = serde_json::to_vec(&json!({"op":"record","record":record()})).unwrap();
    peer.input.send(frame).unwrap();
    peer.finish(false);
    assert_eq!(fs::read_dir(out).unwrap().count(), 0);
    assert_eq!(fs::read(state).unwrap(), original);
}
