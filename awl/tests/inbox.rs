#![cfg(unix)]

use awl::wire;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use tempfile::tempdir;

fn fixture() -> Value {
    serde_json::from_slice(include_bytes!("../../fixtures-held/sequence.json")).unwrap()
}

fn start(root: &Path, fixture: &Value) -> PathBuf {
    let path = root.join("STATE");
    fs::write(&path, wire::canonical(&fixture["start"])).unwrap();
    path
}

fn submit(record: &Value) -> Value {
    json!({"op":"submit","record":record})
}

fn bad_signature(rows: &Value) -> Value {
    let mut bad = rows[1].clone();
    bad["signatures"] = rows[2]["signatures"].clone();
    assert_eq!(wire::id(&bad), wire::id(&rows[1]));
    assert!(!wire::signatures(&bad));
    bad
}

struct Peer {
    child: Child,
    output: BufReader<ChildStdout>,
    dir: PathBuf,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Peer {
    fn new(source: &Path, dir: PathBuf) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_awl-peer"))
            .arg(source)
            .arg(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output, dir }
    }

    fn ask(&mut self, request: Value, generation: u64, ok: bool) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        assert!(line.ends_with('\n'), "missing reply for {request}");
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["ok"], ok, "{request}: {reply}");
        assert_eq!(
            reply["op"].as_str(),
            if ok {
                request["op"].as_str()
            } else {
                Some("error")
            }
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

    fn path(&self, generation: u64) -> PathBuf {
        self.dir.join(format!("{generation:06}.json"))
    }

    fn check(&mut self, generation: u64, expected: &Value, reasons: &[&str]) {
        let held = expected["held"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        assert_eq!(held.len(), reasons.len());
        let entries: Vec<_> = held
            .iter()
            .zip(reasons)
            .map(|(record, reason)| json!({"id":wire::id(record),"reason":reason}))
            .collect();
        assert_eq!(
            self.ask(json!({"op":"inbox"}), generation, true),
            json!({"held":entries,"count":entries.len()})
        );
        assert_eq!(
            self.ask(json!({"op":"snapshot"}), generation, true),
            *expected
        );
        if generation > 0 {
            let path = self.path(generation);
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(fs::read(path).unwrap(), wire::canonical(expected));
        }
    }
}

fn extend(state: &mut Value, block: &Value) {
    state["history"]["blocks"]
        .as_array_mut()
        .unwrap()
        .push(block.clone());
    state["pins"]["height"] = block["index"].clone();
    state["pins"]["tip"] = block["hash"].clone();
}

#[test]
fn reverse_arrival_survives_restart_and_promotes_once() {
    let lab = tempdir().unwrap();
    let root = lab.path();
    let f = fixture();
    let rows = &f["rows"];
    let mut source = start(root, &f);
    let mut expected = f["start"].clone();
    let mut reasons = Vec::new();

    for i in [3, 2, 1] {
        let mut peer = Peer::new(&source, root.join(format!("hold-{i}")));
        peer.check(0, &expected, &reasons);
        let reason = if i == 3 { "work" } else { "nonce_gap" };
        assert_eq!(
            peer.ask(submit(&rows[i]), 1, true),
            json!({"outcome":"held","id":wire::id(&rows[i]),"reason":reason})
        );
        if i == 3 {
            expected["v"] = json!(2);
            expected["held"] = json!([]);
        }
        expected["held"]
            .as_array_mut()
            .unwrap()
            .push(rows[i].clone());
        reasons.push(reason);
        peer.check(1, &expected, &reasons);
        source = peer.path(1);
    }

    let mut peer = Peer::new(&source, root.join("release"));
    peer.check(0, &expected, &reasons);
    assert_eq!(
        peer.ask(submit(&rows[0]), 1, true),
        json!({
            "outcome":"queued",
            "id":wire::id(&rows[0]),
            "promoted":[wire::id(&rows[1]),wire::id(&rows[2])]
        })
    );
    expected["pending"] = json!([rows[0], rows[1], rows[2]]);
    expected["held"] = json!([rows[3]]);
    peer.check(1, &expected, &["work"]);
    source = peer.path(1);
    drop(peer);

    let mut peer = Peer::new(&source, root.join("mine-claims"));
    for i in 0..3 {
        assert_eq!(
            peer.ask(submit(&rows[i]), 0, true),
            json!({"outcome":"pending_exact","id":wire::id(&rows[i])})
        );
    }
    peer.check(0, &expected, &["work"]);
    assert_eq!(fs::read(&source).unwrap(), wire::canonical(&expected));

    let mine = json!({"op":"mine","miner_address":f["miner"]});
    let first = peer.ask(mine.clone(), 1, true);
    assert_eq!(
        first,
        json!({"outcome":"mined","block":first["block"],"promoted":[wire::id(&rows[3])]})
    );
    assert_eq!(
        &first["block"]["transactions"].as_array().unwrap()[1..],
        expected["pending"].as_array().unwrap().as_slice()
    );
    extend(&mut expected, &first["block"]);
    expected["v"] = json!(1);
    expected.as_object_mut().unwrap().remove("held");
    expected["pending"] = json!([rows[3]]);
    peer.check(1, &expected, &[]);
    source = peer.path(1);
    drop(peer);

    let mut peer = Peer::new(&source, root.join("mine-attest"));
    peer.check(0, &expected, &[]);
    let second = peer.ask(mine, 1, true);
    assert_eq!(second, json!({"outcome":"mined","block":second["block"]}));
    assert_eq!(
        &second["block"]["transactions"].as_array().unwrap()[1..],
        std::slice::from_ref(&rows[3])
    );
    extend(&mut expected, &second["block"]);
    expected["pending"] = json!([]);
    peer.check(1, &expected, &[]);
    source = peer.path(1);
    drop(peer);

    let mut peer = Peer::new(&source, root.join("clean"));
    for row in rows.as_array().unwrap() {
        assert_eq!(
            peer.ask(submit(row), 0, true),
            json!({"outcome":"confirmed_exact","id":wire::id(row)})
        );
    }
    peer.check(0, &expected, &[]);
}

#[test]
fn held_duplicates_conflicts_and_atomic_resolution() {
    let lab = tempdir().unwrap();
    let root = lab.path();
    let f = fixture();
    let rows = &f["rows"];
    let source = start(root, &f);
    let mut peer = Peer::new(&source, root.join("resolve"));
    let mut expected = f["start"].clone();
    expected["v"] = json!(2);
    expected["held"] = json!([]);

    for (generation, i) in [(1, 2), (2, 1)] {
        assert_eq!(
            peer.ask(submit(&rows[i]), generation, true),
            json!({"outcome":"held","id":wire::id(&rows[i]),"reason":"nonce_gap"})
        );
        expected["held"]
            .as_array_mut()
            .unwrap()
            .push(rows[i].clone());
        peer.check(
            generation,
            &expected,
            &vec!["nonce_gap"; generation as usize],
        );
    }

    let retained = fs::read(peer.path(2)).unwrap();
    for op in ["submit", "record"] {
        assert_eq!(
            peer.ask(json!({"op":op,"record":rows[1]}), 2, true),
            json!({"outcome":"held_exact","id":wire::id(&rows[1])})
        );
        peer.ask(json!({"op":op,"record":bad_signature(rows)}), 2, false);
        peer.ask(json!({"op":op,"record":f["conflict"]}), 2, false);
    }
    peer.check(2, &expected, &["nonce_gap", "nonce_gap"]);

    assert_eq!(
        peer.ask(json!({"op":"peer","name":"A"}), 2, true),
        json!({"name":"A"})
    );
    let resolve = json!({"op":"resolve","peer":"A","blocks":[f["one"],f["two"]]});
    let mut bad = resolve.clone();
    bad["blocks"][1]["prev_hash"] = json!("0".repeat(64));
    peer.ask(bad, 2, false);
    peer.check(2, &expected, &["nonce_gap", "nonce_gap"]);
    assert_eq!(fs::read(peer.path(2)).unwrap(), retained);

    assert_eq!(
        peer.ask(resolve, 3, true),
        json!({
            "outcome":"resolved",
            "height":f["two"]["index"],
            "tip":f["two"]["hash"],
            "promoted":[wire::id(&rows[2])]
        })
    );
    extend(&mut expected, &f["one"]);
    extend(&mut expected, &f["two"]);
    expected["v"] = json!(1);
    expected.as_object_mut().unwrap().remove("held");
    expected["pending"] = json!([rows[2]]);
    peer.check(3, &expected, &[]);
    assert_eq!(fs::read(peer.path(2)).unwrap(), retained);
    let saved = peer.path(3);
    drop(peer);

    let mut peer = Peer::new(&saved, root.join("resolved-restart"));
    peer.check(0, &expected, &[]);
    assert_eq!(
        peer.ask(submit(&rows[1]), 0, true),
        json!({"outcome":"confirmed_exact","id":wire::id(&rows[1])})
    );
    assert_eq!(
        peer.ask(submit(&rows[2]), 0, true),
        json!({"outcome":"pending_exact","id":wire::id(&rows[2])})
    );
}

#[test]
fn restart_rejects_corrupt_or_unsettled_held_records() {
    let lab = tempdir().unwrap();
    let root = lab.path();
    let f = fixture();
    let rows = &f["rows"];
    let source = start(root, &f);
    let mut peer = Peer::new(&source, root.join("valid"));
    assert_eq!(
        peer.ask(submit(&rows[1]), 1, true),
        json!({"outcome":"held","id":wire::id(&rows[1]),"reason":"nonce_gap"})
    );
    let saved = peer.path(1);
    drop(peer);

    let original = fs::read(&saved).unwrap();
    let valid: Value = serde_json::from_slice(&original).unwrap();
    let mut peer = Peer::new(&saved, root.join("control"));
    peer.check(0, &valid, &["nonce_gap"]);
    drop(peer);

    let mut corrupt = valid.clone();
    corrupt["held"][0] = bad_signature(rows);
    let mut unsettled = valid;
    unsettled["pending"] = json!([rows[0]]);

    for (name, state) in [("corrupt", corrupt), ("unsettled", unsettled)] {
        let path = root.join(format!("{name}.json"));
        let dir = root.join(name);
        let bytes = wire::canonical(&state);
        fs::write(&path, &bytes).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_awl-peer"))
            .arg(&path)
            .arg(&dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted {name} state");
        assert!(output.stdout.is_empty());
        assert!(!dir.exists());
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    assert_eq!(fs::read(saved).unwrap(), original);
}
