#![cfg(unix)]

use awl::wire;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::tempdir;

fn peer(source: &Path, dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_awl-peer"));
    cmd.arg(source).arg(dir).args(args);
    cmd
}

fn run(source: &Path, dir: &Path, args: &[&str], requests: &[Value]) -> Vec<Value> {
    let mut child = peer(source, dir, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut input = child.stdin.take().unwrap();
        for request in requests {
            writeln!(input, "{request}").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{args:?}: {output:?}");
    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), requests.len().max(1));
    replies
}

fn refused(source: &Path, dir: &Path, args: &[&str]) {
    let output = peer(source, dir, args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "accepted {args:?}");
    assert!(output.stdout.is_empty());
}

fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}

#[test]
fn held_expiry_preserves_original_and_requires_a_distinct_renewal_proof() {
    let lab = tempdir().unwrap();
    let source = lab.path().join("STATE");
    let dir = lab.path().join("journal");
    let f: Value =
        serde_json::from_slice(include_bytes!("../../fixtures-held/sequence.json")).unwrap();
    let original = wire::canonical(&f["start"]);
    fs::write(&source, &original).unwrap();

    let record = &f["rows"][3];
    assert!(wire::signatures(record));
    let id = wire::id(record);
    let first = f["start"]["pins"]["height"].as_u64().unwrap();
    let mut bad = record.clone();
    bad["signatures"] = f["rows"][2]["signatures"].clone();
    assert_eq!(wire::id(&bad), id);
    assert!(!wire::signatures(&bad));

    let mine = json!({"op":"mine","miner_address":f["miner"]});
    let blocks: Vec<Value> = run(&source, &lab.path().join("mined"), &[], &vec![mine; 16])
        .into_iter()
        .map(|reply| {
            assert_eq!(reply["ok"], true, "{reply}");
            let block = &reply["result"]["block"];
            assert_eq!(block["transactions"].as_array().unwrap().len(), 1);
            block.clone()
        })
        .collect();

    let submit = json!({"op":"submit","record":record});
    let invalid = json!({"op":"submit","record":bad});
    let expired = json!({"op":"expired","id":id});
    let replies = run(
        &source,
        &dir,
        &["--journal-init"],
        &[
            invalid.clone(),
            submit.clone(),
            json!({"op":"peer","name":"A"}),
            json!({"op":"resolve","peer":"A","blocks":&blocks[..8]}),
            json!({"op":"status"}),
            json!({"op":"resolve","peer":"A","blocks":&blocks[8..]}),
            expired.clone(),
        ],
    );
    assert_eq!(replies[0]["ok"], false);
    assert_eq!(replies[0]["generation"], 0);
    for reply in &replies[1..] {
        assert_eq!(reply["ok"], true, "{reply}");
    }
    assert_eq!(replies[1]["result"]["outcome"], "held");
    assert_eq!(replies[1]["generation"], 1);
    assert_eq!(replies[3]["generation"], 2);
    assert_eq!(replies[4]["result"]["held"], 1);
    assert_eq!(replies[4]["result"]["expired"], 0);
    assert_eq!(replies[5]["generation"], 3);

    let entry = &replies[6]["result"];
    assert_eq!(entry["record"], *record);
    assert_eq!(entry["first"], first);
    assert_eq!(entry["height"], first + 16);
    assert_eq!(entry["consumed"], false);
    assert!(wire::is_hex(&entry["episode"], 64));

    let stale = replies[3]["head"].as_str().unwrap();
    let head = replies[5]["head"].as_str().unwrap();
    assert_ne!(stale, head);
    assert_eq!(replies[6]["head"], head);
    let saved = files(&dir);
    assert_eq!(saved.len(), 3);

    let inspect = run(&source, &dir, &["--journal-inspect"], &[]);
    assert_eq!(inspect[0]["ok"], true);
    assert_eq!(inspect[0]["head"], head);
    assert_eq!(inspect[0]["generation"], 3);
    assert_eq!(inspect[0]["result"]["held"], 0);
    assert_eq!(inspect[0]["result"]["expired"], 1);
    refused(&source, &dir, &["--journal-resume", stale]);
    assert_eq!(files(&dir), saved);

    let resume = ["--journal-resume", head];
    let retries = run(
        &source,
        &dir,
        &resume,
        &[
            submit,
            json!({"op":"record","record":record}),
            invalid,
            json!({"op":"record","record":bad}),
            json!({
                "op":"renew",
                "record":record,
                "expired_episode":entry["episode"],
                "proof":record["signatures"]
            }),
            expired,
        ],
    );
    for reply in &retries[..2] {
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["result"]["outcome"], "expired_exact");
    }
    for reply in &retries[2..5] {
        assert_eq!(reply["ok"], false, "{reply}");
    }
    for reply in &retries {
        assert_eq!(reply["generation"], 3);
    }
    assert_eq!(retries[5]["ok"], true);
    assert_eq!(retries[5]["head"], head);
    assert_eq!(retries[5]["result"], *entry);
    assert_eq!(files(&dir), saved);

    let (last, bytes) = saved.last_key_value().unwrap();
    fs::write(last, &bytes[..bytes.len() - 1]).unwrap();
    let damaged = files(&dir);
    refused(&source, &dir, &resume);
    refused(&source, &dir, &["--journal-inspect"]);
    assert_eq!(files(&dir), damaged);
    assert_eq!(fs::read(source).unwrap(), original);
}
