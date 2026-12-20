#![cfg(unix)]

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_awl-correction");
const OLD: &[u8] = include_bytes!("../../fixtures-correction/old.json");
const PINS: &[u8] = include_bytes!("../../fixtures-correction/pins.json");
const EMPTY: &[u8] = include_bytes!("../../fixtures-correction/empty.json");
const NOTICE: &[u8] = include_bytes!("../../fixtures-correction/notice.json");
const BLOCK: &[u8] = include_bytes!("../../fixtures-correction/block.json");
const CASES: &[u8] = include_bytes!("../../fixtures-correction/cases.json");

struct Lab(TempDir);

impl Lab {
    fn new() -> Self {
        let d = Self(tempfile::tempdir().unwrap());
        fs::set_permissions(d.0.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for (name, bytes) in [
            ("old", OLD),
            ("pins", PINS),
            ("empty", EMPTY),
            ("notice", NOTICE),
            ("block", BLOCK),
        ] {
            d.put(name, bytes);
        }
        d.json("none", &json!({"record":null,"floor":null}));
        d
    }

    fn cases() -> (Self, Value) {
        let d = Self::new();
        let c: Value = serde_json::from_slice(CASES).unwrap();
        for k in ["history", "pins", "accepted", "conflict"] {
            d.json(&format!("c-{k}"), &c[k]);
        }
        for k in ["a", "b", "unauthorized"] {
            d.json(k, &json!({"record":c[k],"floor":null}));
        }
        (d, c)
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.path().join(name))
            .unwrap();
        f.write_all(bytes).unwrap();
    }

    fn json(&self, name: &str, v: &Value) {
        self.put(name, &serde_json::to_vec(v).unwrap());
    }

    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.0.path().join(name)).unwrap()).unwrap()
    }

    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(self.0.path())
            .unwrap()
            .map(|entry| {
                let e = entry.unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect()
    }

    fn run(&self, args: &[&str], code: i32, written: bool) -> Value {
        let before = self.files();
        let out = Command::new(BIN)
            .current_dir(self.0.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?} {out:?}");
        let r: Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{args:?} {e} {out:?}"));
        assert_eq!(r["code"], code, "{r}");
        assert_eq!(r["written"], written, "{r}");
        assert_eq!(r["authorization"], false);
        assert_eq!(r["freshness"], "unknown");
        assert_eq!(r["finality"], "none");
        assert_eq!(r["deliver"], "blocked");
        let mut after = self.files();
        if written {
            let name = *args.last().unwrap();
            assert!(!before.contains_key(name));
            let bytes = after.remove(name).unwrap();
            let mode = fs::metadata(self.0.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let canonical: Vec<u8> = awl::wire::canonical(&self.read(name)).into();
            assert_eq!(bytes, canonical);
        }
        assert_eq!(before, after, "unexpected file changes for {args:?}");
        if matches!(code, 1 | 2) {
            observation(&r, "unknown", "unknown", Value::Null);
            assert_eq!(r.get("status"), Some(&Value::Null));
            assert!(r.get("error").is_some_and(|v| !v.is_null()));
        } else {
            let state = self.read(if written {
                args.last().unwrap()
            } else {
                args[1]
            });
            assert_eq!(state["v"], 1);
            assert_eq!(state.as_object().unwrap().len(), 4);
            let s = &r["status"];
            assert_eq!(s.as_object().unwrap().len(), 7);
            for k in ["chain_id", "genesis", "height", "tip"] {
                assert_eq!(s.get(k).unwrap(), &state["pins"][k]);
            }
            let blocks = state["history"]["blocks"].as_array().unwrap();
            assert_eq!(s["height"], blocks.len() - 1);
            assert_eq!(s["tip_timestamp"], blocks.last().unwrap()["timestamp"]);
            assert_eq!(s["mempool"], state["pending"].as_array().unwrap().len());
            let work = s["work"].as_str().unwrap();
            assert!(!work.is_empty() && work.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        r
    }

    fn init(&self) {
        let r = self.run(&["init", "old", "pins", "empty", "s"], 3, true);
        assert_eq!(r["action"], "initialized");
        observation(&r, "none", "none", Value::Null);
        assert_eq!(r["status"]["height"], 13);
        assert_eq!(self.read("s")["pins"], self.read("pins"));
    }

    fn start(&self, pending: Value, name: &str) {
        let p = format!("{name}.pending");
        self.json(&p, &pending);
        self.run(&["init", "c-history", "c-pins", &p, name], 3, true);
        assert_eq!(self.read(name)["pending"], pending);
    }
}

fn observation(r: &Value, correction: &str, floor: &str, revoked: Value) {
    assert_eq!(r["correction"], correction, "{r}");
    assert_eq!(r["floor"], floor, "{r}");
    assert_eq!(r.get("revoked"), Some(&revoked), "{r}");
}

#[test]
fn stale_copies_four_evidence_states_and_restart() {
    let d = Lab::new();
    d.init();
    let n = d.read("notice");
    d.json("record", &json!({"record":n["record"],"floor":null}));
    d.json("floor", &json!({"record":null,"floor":n["floor"]}));
    for (file, code, correction, floor, revoked) in [
        ("none", 3, "none", "none", json!(null)),
        ("record", 4, "absent_valid", "none", json!(false)),
        ("floor", 5, "none", "gap", json!(null)),
        ("notice", 5, "absent_valid", "gap", json!(false)),
    ] {
        observation(
            &d.run(&["check", "s", file], code, false),
            correction,
            floor,
            revoked,
        );
    }
    d.run(&["queue", "s", "floor", "no-record"], 5, false);
    let q = d.run(&["queue", "s", "notice", "q"], 5, true);
    observation(&q, "pending_exact", "gap", json!(false));
    assert_eq!(d.read("q")["history"], d.read("s")["history"]);
    assert_eq!(d.read("q")["pending"], json!([n["record"]]));
    observation(
        &d.run(&["check", "q", "record"], 4, false),
        "pending_exact",
        "none",
        json!(false),
    );
    d.run(&["queue", "q", "notice", "duplicate"], 5, false);
    let b = d.run(&["block", "q", "notice", "block", "t"], 0, true);
    observation(&b, "confirmed_exact", "covered", json!(true));
    assert_eq!(d.read("t")["pins"], n["floor"]);
    assert_eq!(d.read("t")["pending"], json!([]));
    assert_eq!(d.read("t")["history"]["blocks"][14], d.read("block"));
    observation(
        &d.run(&["check", "t", "notice"], 0, false),
        "confirmed_exact",
        "covered",
        json!(true),
    );
    observation(
        &d.run(&["check", "t", "floor"], 3, false),
        "none",
        "covered",
        json!(null),
    );
    d.run(&["queue", "t", "notice", "again"], 0, false);
    d.run(&["block", "t", "notice", "block", "again"], 0, false);
}

#[test]
fn claimed_floor_is_rechecked_at_adoption() {
    let d = Lab::new();
    d.init();
    let mut n = d.read("notice");
    n["floor"]["tip"] = d.read("pins")["tip"].clone();
    d.json("wrong", &n);
    d.run(&["queue", "s", "wrong", "q"], 5, true);
    let r = d.run(&["block", "q", "wrong", "block", "rejected"], 6, false);
    // The discarded candidate conflicts. The retained state is still behind.
    assert_eq!(r["floor"], "gap");
    assert_eq!(r["error"], "candidate_refused_floor_conflict");
    assert_eq!(r["correction"], "pending_exact");
    assert_eq!(r["revoked"], false);
    assert_eq!(r["status"]["height"], 13);
    n["floor"]["height"] = json!(13);
    n["floor"]["tip"] = d.read("notice")["floor"]["tip"].clone();
    d.json("fork", &n);
    d.run(&["queue", "s", "fork", "rejected"], 6, false);
    d.run(&["block", "s", "fork", "block", "rejected"], 6, false);
}

#[test]
fn equivalent_signature_and_independent_pending_survive_restart() {
    let (d, c) = Lab::cases();
    assert_eq!(c["a"]["body"], c["b"]["body"]);
    assert_ne!(c["a"]["signatures"], c["b"]["signatures"]);
    d.start(json!([c["other"]]), "s");
    d.run(&["queue", "s", "b", "q"], 4, true);
    assert_eq!(d.read("q")["pending"], json!([c["other"], c["b"]]));
    observation(
        &d.run(&["check", "q", "a"], 4, false),
        "pending_equivalent",
        "none",
        json!(false),
    );
    d.run(&["queue", "q", "a", "dup"], 4, false);
    let r = d.run(&["block", "q", "b", "c-accepted", "t"], 3, true);
    observation(&r, "confirmed_equivalent", "none", json!(true));
    assert_eq!(d.read("t")["pending"], json!([c["other"]]));
    observation(
        &d.run(&["check", "t", "a"], 0, false),
        "confirmed_exact",
        "none",
        json!(true),
    );
    d.run(&["queue", "t", "b", "dup"], 3, false);
}

#[test]
fn competing_nonce_and_invalid_remaining_are_never_discarded() {
    let (d, c) = Lab::cases();
    d.start(json!([c["competing"]]), "p");
    observation(
        &d.run(&["check", "p", "a"], 6, false),
        "nonce_conflict",
        "none",
        json!(false),
    );
    d.run(&["queue", "p", "a", "bad"], 6, false);
    d.run(&["block", "p", "a", "c-accepted", "bad"], 6, false);
    d.start(json!([]), "s");
    d.run(&["block", "s", "a", "c-conflict", "bad"], 6, false);
    d.run(&["block", "s", "none", "c-conflict", "t"], 3, true);
    observation(
        &d.run(&["check", "t", "a"], 6, false),
        "nonce_conflict",
        "none",
        json!(false),
    );
    d.run(&["queue", "t", "a", "bad"], 6, false);
    d.start(json!([c["claim"]]), "claim");
    d.run(&["block", "claim", "a", "c-accepted", "bad"], 1, false);
    let r = d.run(&["queue", "s", "unauthorized", "bad"], 7, false);
    assert_eq!(r["correction"], "absent_inapplicable");
}

#[test]
fn malformed_inputs_revalidation_and_exclusive_outputs() {
    let d = Lab::new();
    d.init();
    d.run(&["check", "s"], 2, false);
    d.put("truncated", b"{");
    d.put("oversize", &vec![b' '; 2 * 1024 * 1024 + 1]);
    d.put(
        "duplicate",
        br#"{"record":null,"record":null,"floor":null}"#,
    );
    let mut n = d.read("notice");
    n["record"]["body"]["fee"] = json!(n["record"]["body"]["fee"].as_u64().unwrap() + 1);
    d.json("forged", &n);
    for file in ["truncated", "oversize", "duplicate", "forged", "empty", "s"] {
        d.run(&["queue", "s", file, "bad"], 1, false);
    }
    let mut s = d.read("s");
    s["pins"]["tip"] = d.read("notice")["floor"]["tip"].clone();
    d.json("changed", &s);
    d.run(&["check", "changed", "notice"], 1, false);
    d.run(&["block", "s", "notice", "empty", "bad"], 1, false);
    d.run(&["init", "old", "pins", "empty", "s"], 1, false);
    d.run(&["queue", "s", "notice", "s"], 1, false);
    symlink("pins", d.0.path().join("link")).unwrap();
    d.run(&["queue", "s", "notice", "link"], 1, false);
    let (writer, reader) = UnixStream::pair().unwrap();
    drop(reader);
    let status = Command::new(BIN)
        .current_dir(d.0.path())
        .args(["check", "s", "notice"])
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}
