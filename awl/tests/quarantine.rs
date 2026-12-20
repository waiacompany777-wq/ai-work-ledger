use awl::wire;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::{NamedTempFile, tempdir};

const OLD: &[u8] = include_bytes!("../../fixtures-quarantine/old-v2.json");
const MATERIALS: &[u8] = include_bytes!("../../fixtures-quarantine/materials.json");

fn source(dir: &Path, bytes: &[u8]) -> NamedTempFile {
    let mut file = NamedTempFile::new_in(dir).unwrap();
    file.write_all(bytes).unwrap();
    file
}

fn run(input: &Path, dir: &Path, requests: &[(Value, bool, u64)]) -> Vec<Value> {
    let before = fs::read(input).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_awl-peer"))
        .arg(input)
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut results = Vec::new();
    for (request, ok, generation) in requests {
        writeln!(stdin, "{request}").unwrap();
        let reply: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(reply["ok"], *ok, "{request}");
        assert_eq!(reply["generation"], *generation);
        assert_eq!(reply["authorization"], false);
        if *ok {
            assert_eq!(reply["op"], request["op"]);
        } else {
            assert!(reply["result"].is_null());
        }
        results.push(reply["result"].clone());
    }
    drop(stdin);
    assert!(lines.next().is_none());
    assert!(child.wait().unwrap().success());
    assert_eq!(fs::read(input).unwrap(), before);
    assert_eq!(
        fs::read_dir(dir).unwrap().count(),
        requests.last().unwrap().2 as usize
    );
    results
}

fn saved(path: &Path) -> Value {
    let meta = fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    let bytes = fs::read(path).unwrap();
    let doc = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bytes, wire::canonical(&doc));
    doc
}

fn submit(record: &Value) -> Value {
    json!({"op": "submit", "record": record})
}

fn bad_signature(record: &Value, donor: &Value) -> Value {
    let mut bad = donor.clone();
    bad["body"] = record["body"].clone();
    assert_eq!(wire::id(&bad), wire::id(record));
    assert!(!wire::signatures(&bad));
    bad
}

fn retries(input: &Path, dir: &Path, doc: &Value, m: &Value, stage: &str) {
    let original = &doc["archive"][0];
    let fix = &m["fix"];
    let results = run(
        input,
        dir,
        &[
            (json!({"op":"snapshot"}), true, 0),
            (json!({"op":"quarantine"}), true, 0),
            (json!({"op":"inbox"}), true, 0),
            (submit(fix), true, 0),
            (submit(&m["equivalent"]), true, 0),
            (submit(original), true, 0),
            (submit(&m["other"]), false, 0),
            (submit(&bad_signature(fix, original)), false, 0),
            (submit(&bad_signature(original, fix)), false, 0),
            (json!({"op":"snapshot"}), true, 0),
        ],
    );
    assert_eq!(results[0], *doc);
    assert_eq!(
        results[1],
        json!({"count":1,"records":[wire::id(original)]})
    );
    assert_eq!(results[2], json!({"count":0,"held":[]}));
    assert_eq!(
        results[3],
        json!({"outcome":format!("{stage}_exact"),"id":wire::id(fix)})
    );
    assert_eq!(
        results[4],
        json!({"outcome":format!("{stage}_equivalent"),"id":wire::id(fix)})
    );
    assert_eq!(
        results[5],
        json!({"outcome":"archived_exact","id":wire::id(original)})
    );
    assert_eq!(results[9], *doc);
}

#[test]
fn legacy_correction_promotes_successor_and_survives_mining() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let input = source(root, OLD);
    let old: Value = serde_json::from_slice(OLD).unwrap();
    let m: Value = serde_json::from_slice(MATERIALS).unwrap();
    let original = &old["held"][0];
    let next = &old["held"][1];
    let fix = &m["fix"];
    let quarantine = json!({"count":1,"records":[wire::id(original)]});
    let read = run(
        input.path(),
        &root.join("read"),
        &[
            (json!({"op":"quarantine"}), true, 0),
            (json!({"op":"inbox"}), true, 0),
            (json!({"op":"snapshot"}), true, 0),
        ],
    );
    assert_eq!(read[0], quarantine);
    assert_eq!(
        read[1],
        json!({"count":1,"held":[{"id":wire::id(next),"reason":"nonce_gap"}]})
    );
    assert_eq!(read[2], old);

    let changed = run(
        input.path(),
        &root.join("correct"),
        &[
            (json!({"op":"record","record":fix}), false, 0),
            (submit(&bad_signature(fix, original)), false, 0),
            (submit(fix), true, 1),
            (json!({"op":"snapshot"}), true, 1),
        ],
    );
    assert_eq!(
        changed[2],
        json!({"outcome":"queued","id":wire::id(fix),"promoted":[wire::id(next)]})
    );
    let first = root.join("correct/000001.json");
    let queued = saved(&first);
    let mut expected = old.clone();
    expected["v"] = json!(3);
    expected["archive"] = json!([original]);
    expected["held"] = json!([]);
    expected["pending"] = json!([fix, next]);
    assert_eq!(queued, expected);
    assert_eq!(changed[3], queued);
    retries(&first, &root.join("pending"), &queued, &m, "pending");

    let mined = run(
        &first,
        &root.join("mine"),
        &[
            (json!({"op":"mine","miner_address":m["miner"]}), true, 1),
            (json!({"op":"snapshot"}), true, 1),
        ],
    );
    assert_eq!(mined[0]["outcome"], "mined");
    let second = root.join("mine/000001.json");
    let confirmed = saved(&second);
    assert_eq!(mined[1], confirmed);
    assert_eq!(confirmed["v"], 3);
    assert_eq!(confirmed["archive"], queued["archive"]);
    assert_eq!(confirmed["held"], json!([]));
    assert_eq!(confirmed["pending"], json!([]));
    let blocks = confirmed["history"]["blocks"].as_array().unwrap();
    assert_eq!(blocks.last().unwrap(), &mined[0]["block"]);
    assert_eq!(
        &blocks[..blocks.len() - 1],
        old["history"]["blocks"].as_array().unwrap().as_slice()
    );
    assert_eq!(
        &mined[0]["block"]["transactions"].as_array().unwrap()[1..],
        &[fix.clone(), next.clone()]
    );
    retries(
        &second,
        &root.join("confirmed"),
        &confirmed,
        &m,
        "confirmed",
    );
    assert_eq!(saved(&first), queued);
    assert_eq!(fs::read(input.path()).unwrap(), OLD);
}

#[test]
fn restore_rejects_invalid_duplicate_and_nonterminal_archive_entries() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let mut doc: Value = serde_json::from_slice(OLD).unwrap();
    let m: Value = serde_json::from_slice(MATERIALS).unwrap();
    let original = doc["held"][0].clone();
    doc["v"] = json!(3);
    doc["held"] = json!([doc["held"][1]]);
    doc["archive"] = json!([original]);
    let valid = source(root, &wire::canonical(&doc));
    let read = run(
        valid.path(),
        &root.join("valid"),
        &[(json!({"op":"snapshot"}), true, 0)],
    );
    assert_eq!(read[0], doc);
    for (i, archive) in [
        json!([bad_signature(&original, &m["fix"])]),
        json!([original, original]),
        json!([m["fix"]]),
    ]
    .into_iter()
    .enumerate()
    {
        doc["archive"] = archive;
        let input = source(root, &wire::canonical(&doc));
        let dir = root.join(format!("invalid-{i}"));
        let output = Command::new(env!("CARGO_BIN_EXE_awl-peer"))
            .arg(input.path())
            .arg(&dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!dir.exists());
        assert_eq!(fs::read(input.path()).unwrap(), wire::canonical(&doc));
    }
}

const GAP: &[u8] = include_bytes!("../../fixtures-deferred/gap.json");
const REPAIR: &[u8] = include_bytes!("../../fixtures-deferred/repair.json");
const FULL: &[u8] = include_bytes!("../../fixtures-deferred/full.json");
const MORE: &[u8] = include_bytes!("../../fixtures-deferred/more.json");

fn reject_restore(doc: &Value) {
    let tmp = tempdir().unwrap();
    let bytes = wire::canonical(doc);
    let input = source(tmp.path(), &bytes);
    let dir = tmp.path().join("invalid");
    let output = Command::new(env!("CARGO_BIN_EXE_awl-peer"))
        .arg(input.path())
        .arg(&dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!dir.exists());
    assert_eq!(fs::read(input.path()).unwrap(), bytes);
}

#[test]
fn full_legacy_archive_accepts_a_new_hold_and_restores_strictly() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let input = source(root, FULL);
    let full: Value = serde_json::from_slice(FULL).unwrap();
    let m: Value = serde_json::from_slice(MORE).unwrap();
    let one = &m["one"];
    let results = run(
        input.path(),
        &root.join("hold"),
        &[
            (json!({"op":"quarantine"}), true, 0),
            (submit(one), true, 1),
            (json!({"op":"snapshot"}), true, 1),
        ],
    );
    assert_eq!(results[0]["count"], 64);
    assert_eq!(results[1]["outcome"], "held");
    let path = root.join("hold/000001.json");
    let mut expected = full.clone();
    expected["v"] = json!(4);
    reject_restore(&expected);
    expected["held"] = json!([one]);
    assert_eq!(saved(&path), expected);
    assert_eq!(results[2], expected);
    let read = run(
        &path,
        &root.join("restart"),
        &[(submit(one), true, 0), (json!({"op":"snapshot"}), true, 0)],
    );
    assert_eq!(read[0]["outcome"], "held_exact");
    assert_eq!(read[1], expected);
    for version in [3, 5] {
        let mut invalid = expected.clone();
        invalid["v"] = json!(version);
        reject_restore(&invalid);
    }
    let mut extended = full.clone();
    extended["archive"]
        .as_array_mut()
        .unwrap()
        .push(m["ninth"].clone());
    reject_restore(&extended);
    extended["v"] = json!(4);
    let valid = source(root, &wire::canonical(&extended));
    let read = run(
        valid.path(),
        &root.join("extended"),
        &[(json!({"op":"snapshot"}), true, 0)],
    );
    assert_eq!(read[0], extended);
    for replacement in [
        bad_signature(&m["ninth"], &m["extra"]),
        full["archive"][0].clone(),
        m["far"].clone(),
        one.clone(),
    ] {
        let mut invalid = extended.clone();
        invalid["archive"][64] = replacement;
        reject_restore(&invalid);
    }
    let mut invalid = expected.clone();
    invalid["held"] = json!([m["ninth"]]);
    reject_restore(&invalid);
}

#[test]
fn reverse_corrections_survive_restart_and_promote_once() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let input = source(root, GAP);
    let gap: Value = serde_json::from_slice(GAP).unwrap();
    let m: Value = serde_json::from_slice(REPAIR).unwrap();
    let f = &m["fixes"];
    let fourth = &gap["held"][0];
    let original = &gap["archive"][1];
    let early = run(
        input.path(),
        &root.join("early"),
        &[
            (json!({"op":"record","record":f[2]}), false, 0),
            (submit(&f[2]), true, 1),
            (submit(&f[1]), true, 2),
            (submit(&m["other"]), false, 2),
            (submit(&bad_signature(&f[1], original)), false, 2),
            (submit(&bad_signature(original, &f[1])), false, 2),
        ],
    );
    for (result, record) in [(&early[1], &f[2]), (&early[2], &f[1])] {
        assert_eq!(
            *result,
            json!({"outcome":"held","id":wire::id(record),"reason":"nonce_gap"})
        );
    }
    let mut expected = gap.clone();
    expected["v"] = json!(4);
    expected["held"] = json!([fourth, f[2]]);
    assert_eq!(saved(&root.join("early/000001.json")), expected);
    expected["held"] = json!([fourth, f[2], f[1]]);
    let path = root.join("early/000002.json");
    assert_eq!(saved(&path), expected);
    let mut invalid = expected.clone();
    invalid["v"] = json!(3);
    reject_restore(&invalid);
    invalid = expected.clone();
    invalid["held"]
        .as_array_mut()
        .unwrap()
        .push(m["other"].clone());
    reject_restore(&invalid);
    let results = run(
        &path,
        &root.join("release"),
        &[
            (submit(&f[2]), true, 0),
            (submit(&f[1]), true, 0),
            (submit(&m["equivalent"]), true, 0),
            (submit(original), true, 0),
            (json!({"op":"snapshot"}), true, 0),
            (submit(&f[0]), true, 1),
            (submit(&f[0]), true, 1),
            (submit(&m["equivalent"]), true, 1),
            (submit(original), true, 1),
            (json!({"op":"snapshot"}), true, 1),
        ],
    );
    assert_eq!(results[0]["outcome"], "held_exact");
    assert_eq!(results[1]["outcome"], "held_exact");
    assert_eq!(results[2]["outcome"], "held_equivalent");
    assert_eq!(results[3]["outcome"], "archived_exact");
    assert_eq!(results[4], expected);
    assert_eq!(
        results[5],
        json!({"outcome":"queued","id":wire::id(&f[0]),
        "promoted":[wire::id(&f[1]),wire::id(&f[2]),wire::id(fourth)]})
    );
    assert_eq!(results[6]["outcome"], "pending_exact");
    assert_eq!(results[7]["outcome"], "pending_equivalent");
    assert_eq!(results[8]["outcome"], "archived_exact");
    expected["v"] = json!(3);
    expected["held"] = json!([]);
    expected["pending"] = json!([gap["pending"][0], f[0], f[1], f[2], fourth]);
    assert_eq!(results[9], expected);
    assert_eq!(saved(&root.join("release/000001.json")), expected);
}

#[test]
fn second_terminal_body_preserves_both_retries_and_allows_repair() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let input = source(root, GAP);
    let mut doc: Value = serde_json::from_slice(GAP).unwrap();
    let m: Value = serde_json::from_slice(REPAIR).unwrap();
    let f = &m["fixes"];
    let late = &m["late_bad"];
    let fourth = doc["held"][0].clone();
    let early = run(
        input.path(),
        &root.join("late"),
        &[
            (submit(&f[2]), true, 1),
            (submit(late), true, 2),
            (submit(&f[0]), true, 3),
        ],
    );
    assert_eq!(early[1]["outcome"], "held");
    assert_eq!(early[1]["reason"], "nonce_gap");
    assert_eq!(early[2]["outcome"], "queued");
    doc["v"] = json!(4);
    doc["held"] = json!([fourth, f[2], late]);
    assert_eq!(saved(&root.join("late/000002.json")), doc);
    doc["archive"].as_array_mut().unwrap().push(late.clone());
    doc["held"] = json!([fourth, f[2]]);
    doc["pending"].as_array_mut().unwrap().push(f[0].clone());
    let path = root.join("late/000003.json");
    assert_eq!(saved(&path), doc);
    let original = &doc["archive"][1];
    let results = run(
        &path,
        &root.join("repair"),
        &[
            (submit(original), true, 0),
            (submit(late), true, 0),
            (submit(&bad_signature(late, original)), false, 0),
            (submit(&f[1]), true, 1),
            (submit(original), true, 1),
            (submit(late), true, 1),
            (submit(&m["equivalent"]), true, 1),
        ],
    );
    for (i, record) in [(0, original), (1, late), (4, original), (5, late)] {
        assert_eq!(
            results[i],
            json!({"outcome":"archived_exact","id":wire::id(record)})
        );
    }
    assert_eq!(
        results[3],
        json!({"outcome":"queued","id":wire::id(&f[1]),
        "promoted":[wire::id(&f[2]),wire::id(&fourth)]})
    );
    assert_eq!(results[6]["outcome"], "pending_equivalent");
    doc["held"] = json!([]);
    doc["pending"] = json!([doc["pending"][0], f[0], f[1], f[2], fourth]);
    assert_eq!(saved(&root.join("repair/000001.json")), doc);
}
