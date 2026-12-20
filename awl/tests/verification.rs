use awl::wire;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::process::{Child, ChildStdout, Command, Stdio};
use tempfile::{TempDir, tempdir};

fn fixture() -> (Value, Value) {
    let mut ledger = wire::parse(include_bytes!("../../fixtures-checkpoint/ledger.json")).unwrap();
    let fields = ledger.as_object_mut().unwrap();
    fields.remove("format");
    fields.remove("version");

    let blocks: Vec<Value> = include_bytes!("../../fixtures-checkpoint/blocks.jsonl")
        .split_inclusive(|&b| b == b'\n')
        .take(33)
        .map(|line| wire::parse(line).unwrap())
        .collect();
    assert_eq!(blocks.len(), 33);

    let header = include_bytes!("../../fixtures-checkpoint/verified_state.json")
        .split(|&b| b == b'\n')
        .next()
        .unwrap();
    let header = wire::parse(header).unwrap();
    let reference = json!({
        "height": header["height"],
        "tip_hash": header["tip_hash"],
        "state_sha256": header["state_sha256"]
    });
    assert_eq!(reference["height"], 32);
    assert_eq!(reference["tip_hash"], blocks[32]["hash"]);

    let state = json!({
        "v": 1,
        "pins": {
            "chain_id": ledger["chain_id"],
            "genesis": ledger["genesis"],
            "height": 32,
            "tip": blocks[32]["hash"]
        },
        "history": {"ledger": ledger, "blocks": blocks},
        "pending": []
    });
    (state, reference)
}

fn command(state: &Value, reference: Option<&Value>) -> (TempDir, Command) {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("source.json"), wire::canonical(state)).unwrap();
    if let Some(reference) = reference {
        fs::write(
            dir.path().join("reference.json"),
            wire::canonical(reference),
        )
        .unwrap();
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_awl-peer"));
    cmd.current_dir(dir.path())
        .args(["source.json", "out"])
        .stdin(Stdio::null());
    (dir, cmd)
}

struct Peer {
    dir: TempDir,
    child: Child,
    replies: BufReader<ChildStdout>,
}

impl Peer {
    fn start(state: &Value, reference: Option<&Value>) -> Self {
        let (dir, mut cmd) = command(state, reference);
        if reference.is_some() {
            cmd.args(["--checkpoint", "reference.json"]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let replies = BufReader::new(child.stdout.take().unwrap());
        Self {
            dir,
            child,
            replies,
        }
    }

    fn send(&mut self, request: &Value) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
        let mut line = String::new();
        assert_ne!(self.replies.read_line(&mut line).unwrap(), 0, "{request}");
        serde_json::from_str(&line).unwrap()
    }

    fn ok(&mut self, request: Value, generation: u64) -> Value {
        let reply = self.send(&request);
        assert_eq!(
            reply,
            json!({
                "ok": true, "op": request["op"], "result": reply["result"],
                "generation": generation, "freshness": "unknown",
                "authorization": false, "finality": "none"
            }),
            "{request}"
        );
        reply["result"].clone()
    }

    fn reject(&mut self, request: Value, error: &str) {
        assert_eq!(
            self.send(&request),
            json!({
                "ok": false, "op": "error", "result": null, "error": error,
                "generation": 0, "freshness": "unknown",
                "authorization": false, "finality": "none"
            }),
            "{request}"
        );
    }

    fn stop(mut self, state: &Value, generation: u64) {
        assert_eq!(
            self.ok(json!({"op": "stop"}), generation),
            json!({"stopped": true})
        );
        assert!(self.child.wait().unwrap().success());
        assert_eq!(
            fs::read(self.dir.path().join("source.json")).unwrap(),
            wire::canonical(state)
        );
        assert_eq!(
            fs::read_dir(self.dir.path().join("out")).unwrap().count(),
            generation as usize
        );
    }
}

fn mine() -> Value {
    json!({"op": "mine", "miner_address": "a".repeat(40)})
}

fn capacity(state: &Value) -> Value {
    let used = wire::canonical(state).len();
    let limit = 32 * 1024 * 1024;
    assert_eq!(wire::PEER_STATE_LIMIT, limit);
    assert!(used <= 2 * 1024 * 1024);
    json!({
        "used_bytes": used, "limit_bytes": limit, "remaining_bytes": limit - used,
        "part_count": 0, "held": 0, "held_limit": 16,
        "pending": 0, "pending_limit": 128
    })
}

#[test]
fn matched_python_checkpoint_allows_extension_and_remains_exportable() {
    let (state, reference) = fixture();
    let mut peer = Peer::start(&state, Some(&reference));
    assert_eq!(
        peer.ok(json!({"op": "verification"}), 0),
        json!({"blocked": false, "reference": "matched"})
    );

    // The operator file is consulted only at startup.
    fs::remove_file(peer.dir.path().join("reference.json")).unwrap();
    assert_eq!(
        peer.ok(json!({"op": "verify_start"}), 0),
        json!({"started": true, "generation": 0})
    );
    let mined = peer.ok(mine(), 1);
    assert_eq!(mined["outcome"], "mined");
    assert_eq!(mined["block"]["index"], 33);
    assert_eq!(
        peer.ok(json!({"op": "verify_status"}), 1),
        json!({"state": "stale", "generation": 0})
    );
    assert_eq!(
        peer.ok(json!({"op": "checkpoint", "height": 32}), 1),
        reference
    );

    let mut extended = state.clone();
    extended["history"]["blocks"]
        .as_array_mut()
        .unwrap()
        .push(mined["block"].clone());
    extended["pins"]["height"] = json!(33);
    extended["pins"]["tip"] = mined["block"]["hash"].clone();
    assert_eq!(
        fs::read(peer.dir.path().join("out/000001.json")).unwrap(),
        wire::canonical(&extended)
    );
    assert_eq!(peer.ok(json!({"op": "capacity"}), 1), capacity(&extended));

    assert_eq!(
        peer.ok(json!({"op": "verify_start", "timeout_ms": 60000}), 1),
        json!({"started": true, "generation": 1})
    );
    assert_eq!(
        peer.ok(json!({"op": "verify"}), 1),
        json!({"verified": true, "height": 33, "tip": extended["pins"]["tip"]})
    );
    assert_eq!(
        peer.ok(json!({"op": "verify_status"}), 1),
        json!({"state": "verified", "generation": 1})
    );
    assert_eq!(
        peer.ok(json!({"op": "verification"}), 1),
        json!({"blocked": false, "reference": "matched"})
    );
    peer.stop(&state, 1);
}

#[test]
fn bad_references_block_before_dispatch_and_preserve_reads_and_storage() {
    let (state, reference) = fixture();
    for (field, replacement, label) in [
        ("state_sha256", json!("0".repeat(64)), "digest_mismatch"),
        ("tip_hash", json!("0".repeat(64)), "tip_mismatch"),
        ("height", json!(64), "missing"),
    ] {
        let mut bad = reference.clone();
        assert_ne!(bad[field], replacement);
        bad[field] = replacement;
        let mut peer = Peer::start(&state, Some(&bad));

        // A valid mutation as the very first request must already be denied.
        peer.reject(mine(), "ledger_failed");
        let locked = json!({"blocked": true, "reference": label});
        assert_eq!(peer.ok(json!({"op": "verification"}), 0), locked);
        assert_eq!(
            peer.ok(json!({"op": "peer", "name": "local"}), 0),
            json!({"name": "local"})
        );
        for op in ["record", "submit", "block", "resolve", "verify"] {
            peer.reject(json!({"op": op}), "ledger_failed");
        }

        if label == "digest_mismatch" {
            for (request, expected) in [
                (json!({"op": "verify_start"}), "failed"),
                (json!({"op": "verify_start", "timeout_ms": 0}), "timeout"),
            ] {
                assert_eq!(
                    peer.ok(request, 0),
                    json!({"started": true, "generation": 0})
                );
                // Synchronous verify joins the worker even while locked.
                peer.reject(json!({"op": "verify"}), "ledger_failed");
                assert_eq!(
                    peer.ok(json!({"op": "verify_status"}), 0),
                    json!({"state": expected, "generation": 0})
                );
                assert_eq!(peer.ok(json!({"op": "verification"}), 0), locked);
                peer.reject(mine(), "ledger_failed");
            }
        }

        assert_eq!(
            peer.ok(json!({"op": "checkpoint", "height": 32}), 0),
            reference
        );
        assert_eq!(peer.ok(json!({"op": "capacity"}), 0), capacity(&state));
        assert_eq!(peer.ok(json!({"op": "snapshot"}), 0), state);
        peer.stop(&state, 0);
    }
}

#[test]
fn strict_requests_and_zero_deadline_without_reference() {
    let (state, reference) = fixture();
    let mut peer = Peer::start(&state, None);
    for request in [
        json!({"op": "capacity", "height": 32}),
        json!({"op": "verification", "reference": reference}),
        json!({"op": "checkpoint"}),
        json!({"op": "checkpoint", "height": 0}),
        json!({"op": "checkpoint", "height": 31}),
        json!({"op": "checkpoint", "height": 64}),
        json!({"op": "checkpoint", "height": "32"}),
        json!({"op": "checkpoint", "height": 32, "tip_hash": reference["tip_hash"]}),
        json!({"op": "verify_status", "timeout_ms": 0}),
        json!({"op": "verify_start", "timeout_ms": -1}),
        json!({"op": "verify_start", "timeout_ms": 60001}),
        json!({"op": "verify_start", "timeout_ms": "0"}),
        json!({"op": "verify_start", "timeout_ms": null}),
        json!({"op": "verify_start", "timeout_ms": 0, "generation": 0}),
    ] {
        peer.reject(request, "invalid_request");
    }
    assert_eq!(
        peer.ok(json!({"op": "verify_status"}), 0),
        json!({"state": "idle", "generation": null})
    );
    assert_eq!(
        peer.ok(json!({"op": "checkpoint", "height": 32}), 0),
        reference
    );
    assert_eq!(
        peer.ok(json!({"op": "verify_start", "timeout_ms": 0}), 0),
        json!({"started": true, "generation": 0})
    );
    assert_eq!(peer.ok(json!({"op": "verify"}), 0)["verified"], true);
    assert_eq!(
        peer.ok(json!({"op": "verify_status"}), 0),
        json!({"state": "timeout", "generation": 0})
    );
    assert_eq!(
        peer.ok(json!({"op": "verification"}), 0),
        json!({"blocked": false, "reference": "none"})
    );
    assert_eq!(peer.ok(mine(), 1)["outcome"], "mined");
    assert_eq!(
        peer.ok(json!({"op": "verify_status"}), 1),
        json!({"state": "stale", "generation": 0})
    );
    peer.stop(&state, 1);
}

#[test]
fn invalid_startup_arguments_paths_and_reference_schema_fail_closed() {
    let (state, reference) = fixture();
    for args in [
        &["--checkpoint"][..],
        &["--unknown", "reference.json"],
        &["--checkpoint", "reference.json", "extra"],
        &["--checkpoint", "missing.json"],
        &["--checkpoint", "."],
        &["--checkpoint", "link.json"],
    ] {
        let (dir, mut cmd) = command(&state, Some(&reference));
        symlink("reference.json", dir.path().join("link.json")).unwrap();
        let output = cmd.args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(output.stdout.is_empty());
    }

    for (field, value) in [
        ("height", json!(0)),
        ("height", json!(33)),
        ("height", json!(1056)),
        ("height", json!("32")),
        ("tip_hash", json!("A".repeat(64))),
        ("state_sha256", json!("a".repeat(63))),
        ("extra", json!(true)),
        ("state_sha256", Value::Null),
    ] {
        let mut bad = reference.clone();
        if value.is_null() {
            bad.as_object_mut().unwrap().remove(field);
        } else {
            bad[field] = value;
        }
        let (_dir, mut cmd) = command(&state, Some(&bad));
        let output = cmd
            .args(["--checkpoint", "reference.json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{bad}");
        assert!(output.stdout.is_empty());
    }
}
