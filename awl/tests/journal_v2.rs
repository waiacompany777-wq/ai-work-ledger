#![cfg(unix)]

use awl::wire;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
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

fn other_miner<'a>(source: &Path, root: &Path, f: &'a Value) -> &'a str {
    let candidates: BTreeSet<_> = f["start"]["history"]["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|block| block["transactions"].as_array().into_iter().flatten())
        .chain(f["rows"].as_array().unwrap())
        .filter_map(|record| record["body"]["sender"].as_str())
        .filter(|address| *address != f["miner"].as_str().unwrap())
        .collect();

    for (i, address) in candidates.into_iter().enumerate() {
        let request = json!({"op":"mine","miner_address":address});
        let reply = run(source, &root.join(format!("probe-{i}")), &[], &[request]);
        if reply[0]["ok"] == true {
            return address;
        }
    }
    panic!("fixture has no second allowed miner");
}

fn mine(source: &Path, dir: &Path, miner: &str, claim: Option<&Value>, count: usize) -> Vec<Value> {
    let mut requests = Vec::new();
    if let Some(record) = claim {
        requests.push(json!({"op":"submit","record":record}));
    }
    requests.extend(vec![json!({"op":"mine","miner_address":miner}); count]);
    let replies = run(source, dir, &[], &requests);
    for reply in &replies {
        assert_eq!(reply["ok"], true, "{reply}");
    }
    if claim.is_some() {
        assert_eq!(replies[0]["result"]["outcome"], "queued");
    }

    let blocks: Vec<_> = replies
        .into_iter()
        .skip(usize::from(claim.is_some()))
        .map(|reply| {
            assert_eq!(reply["result"]["outcome"], "mined");
            reply["result"]["block"].clone()
        })
        .collect();
    for (i, block) in blocks.iter().enumerate() {
        let transactions = block["transactions"].as_array().unwrap();
        if let Some(record) = claim.filter(|_| i == 0) {
            assert_eq!(&transactions[1..], std::slice::from_ref(record));
        } else {
            assert_eq!(transactions.len(), 1);
        }
        if i > 0 {
            assert_eq!(block["prev_hash"], blocks[i - 1]["hash"]);
        }
    }
    blocks
}

fn check(reply: &Value, ok: bool, generation: u64, head: &str) {
    assert_eq!(reply["ok"], ok, "{reply}");
    assert_eq!(reply["generation"], generation, "{reply}");
    if ok {
        assert_eq!(reply["head"], head, "{reply}");
    } else {
        assert!(reply.get("head").is_none());
        assert!(reply["error"].is_string());
    }
}

fn exercise_reorg(claim_on_winner: bool) {
    let lab = tempdir().unwrap();
    let root = lab.path();
    let source = root.join("STATE");
    let dir = root.join("journal-v2");
    let f: Value =
        serde_json::from_slice(include_bytes!("../../fixtures-held/sequence.json")).unwrap();
    let original = wire::canonical(&f["start"]);
    fs::write(&source, &original).unwrap();

    let claim = &f["rows"][0];
    assert!(wire::signatures(claim));
    let miner = f["miner"].as_str().unwrap();
    let other = other_miner(&source, root, &f);
    assert_ne!(miner, other);
    let old = mine(&source, &root.join("old"), miner, Some(claim), 2);
    let winner = mine(
        &source,
        &root.join("winner"),
        other,
        claim_on_winner.then_some(claim),
        3,
    );
    let pins = &f["start"]["pins"];
    assert_eq!(old[0]["prev_hash"], pins["tip"]);
    assert_eq!(winner[0]["prev_hash"], pins["tip"]);
    assert_ne!(old[0]["hash"], winner[0]["hash"]);

    let register = json!({"op":"peer","name":"A"});
    let status = json!({"op":"status"});
    let submit = json!({"op":"submit","record":claim});
    let extend = json!({"op":"block","sender":"A","block":old[0]});
    let initial = run(
        &source,
        &dir,
        &["--journal-v2-init"],
        &[register.clone(), extend.clone(), status.clone()],
    );
    for reply in &initial {
        assert_eq!(reply["ok"], true, "{reply}");
    }
    let root_head = initial[0]["head"].as_str().unwrap();
    let old_head = initial[1]["head"].as_str().unwrap();
    assert_ne!(root_head, old_head);
    check(&initial[2], true, 1, old_head);
    assert_eq!(initial[2]["result"]["tip"], old[0]["hash"]);
    assert_eq!(initial[2]["result"]["pending"], 0);
    let before = files(&dir);
    assert_eq!(before.len(), 1);

    let legacy = root.join("journal-v1");
    let v1 = run(
        &source,
        &legacy,
        &["--journal-init"],
        &[register.clone(), extend],
    );
    assert_eq!(v1[0]["ok"], true);
    assert_eq!(v1[1]["ok"], true);
    let v1_head = v1[1]["head"].as_str().unwrap();
    assert_ne!(v1[0]["head"], root_head);
    let legacy_files = files(&legacy);
    refused(&source, &legacy, &["--journal-v2-inspect"]);
    refused(&source, &legacy, &["--journal-v2-resume", v1_head]);
    refused(&source, &dir, &["--journal-inspect"]);
    refused(&source, &dir, &["--journal-resume", old_head]);
    assert_eq!(files(&legacy), legacy_files);
    assert_eq!(files(&dir), before);

    let reorg = json!({
        "op":"reorg",
        "peer":"A",
        "expected_head":old_head,
        "fork_height":pins["height"],
        "fork_hash":pins["tip"],
        "blocks":&winner[..2]
    });
    let mut stale = reorg.clone();
    stale["expected_head"] = json!(root_head);
    let mut equal = reorg.clone();
    equal["blocks"] = json!(&winner[..1]);
    let mut shared = reorg.clone();
    shared["blocks"] = json!(old);
    let mut broken = reorg.clone();
    broken["blocks"][1]["prev_hash"] = old[0]["hash"].clone();
    let mut wrong_fork = reorg.clone();
    wrong_fork["fork_hash"] = old[0]["hash"].clone();
    let mut wrong_peer = reorg.clone();
    wrong_peer["peer"] = json!("B");

    let rejected = run(
        &source,
        &dir,
        &["--journal-v2-resume", old_head],
        &[
            register.clone(),
            stale,
            equal,
            shared,
            broken,
            wrong_fork,
            wrong_peer,
            status.clone(),
        ],
    );
    check(&rejected[0], true, 1, old_head);
    for reply in &rejected[1..7] {
        check(reply, false, 1, old_head);
    }
    check(&rejected[7], true, 1, old_head);
    assert_eq!(rejected[7]["result"], initial[2]["result"]);
    assert_eq!(files(&dir), before);

    let accepted = run(
        &source,
        &dir,
        &["--journal-v2-resume", old_head],
        &[
            register.clone(),
            reorg.clone(),
            reorg.clone(),
            status.clone(),
            submit.clone(),
        ],
    );
    check(&accepted[0], true, 1, old_head);
    let head = accepted[1]["head"].as_str().unwrap();
    assert_ne!(head, old_head);
    for reply in &accepted[1..] {
        check(reply, true, 2, head);
    }
    assert_eq!(accepted[1]["result"]["outcome"], "reorganized");
    assert_eq!(accepted[2]["result"]["outcome"], "reorg_retry");
    let current = &accepted[3]["result"];
    assert_eq!(current["tip"], winner[1]["hash"]);
    assert_eq!(current["height"], winner[1]["index"]);
    assert_eq!(current["pending"], usize::from(!claim_on_winner));
    assert_eq!(current["held"], 0);
    assert_eq!(current["conflicts"], 0);
    let exact = if claim_on_winner {
        "confirmed_exact"
    } else {
        "pending_exact"
    };
    assert_eq!(accepted[4]["result"]["outcome"], exact);
    assert_eq!(accepted[4]["result"]["id"], wire::id(claim));

    let saved = files(&dir);
    assert_eq!(saved.len(), 2);
    for (path, bytes) in &before {
        assert_eq!(saved.get(path), Some(bytes));
    }
    let inspect = run(&source, &dir, &["--journal-v2-inspect"], &[]);
    check(&inspect[0], true, 2, head);
    assert_eq!(inspect[0]["result"]["tip"], winner[1]["hash"]);
    assert_eq!(inspect[0]["result"]["pending"], current["pending"]);
    refused(&source, &dir, &["--journal-v2-resume", old_head]);
    assert_eq!(files(&dir), saved);

    let mut weaker = reorg.clone();
    weaker["expected_head"] = json!(head);
    weaker["blocks"] = json!(&old[..1]);
    let mut stale_other = reorg.clone();
    stale_other["blocks"] = json!(winner);
    let restarted = run(
        &source,
        &dir,
        &["--journal-v2-resume", head],
        &[
            register.clone(),
            reorg.clone(),
            weaker,
            stale_other,
            submit.clone(),
            status.clone(),
        ],
    );
    for (i, reply) in restarted.iter().enumerate() {
        check(reply, !matches!(i, 2 | 3), 2, head);
    }
    assert_eq!(restarted[1]["result"]["outcome"], "reorg_retry");
    assert_eq!(restarted[4]["result"]["outcome"], exact);
    assert_eq!(restarted[5]["result"], *current);
    assert_eq!(files(&dir), saved);

    let advanced = run(
        &source,
        &dir,
        &["--journal-v2-resume", head],
        &[
            register.clone(),
            json!({"op":"block","sender":"A","block":winner[2]}),
        ],
    );
    check(&advanced[0], true, 2, head);
    let latest = advanced[1]["head"].as_str().unwrap();
    assert_ne!(latest, head);
    check(&advanced[1], true, 3, latest);
    let final_files = files(&dir);
    assert_eq!(final_files.len(), 3);

    let retry = run(
        &source,
        &dir,
        &["--journal-v2-resume", latest],
        &[register, reorg, submit, status],
    );
    check(&retry[0], true, 3, latest);
    assert_eq!(retry[1]["ok"], true);
    assert_eq!(retry[1]["result"]["outcome"], "reorg_retry");
    check(&retry[2], true, 3, latest);
    assert_eq!(retry[2]["result"]["outcome"], exact);
    check(&retry[3], true, 3, latest);
    assert_eq!(retry[3]["result"]["tip"], winner[2]["hash"]);
    assert_eq!(retry[3]["result"]["pending"], current["pending"]);
    assert_eq!(files(&dir), final_files);
    assert_eq!(fs::read(source).unwrap(), original);
}

#[test]
fn reorg_preserves_held_survivors_until_their_dependencies_clear() {
    let cases: [Value; 2] =
        serde_json::from_slice(include_bytes!("../../fixtures-held/survivors.json")).unwrap();
    for f in cases {
        let lab = tempdir().unwrap();
        let source = lab.path().join("STATE");
        let dir = lab.path().join("journal-v2");
        fs::write(&source, wire::canonical(&f["start"])).unwrap();
        let register = json!({"op":"peer","name":"b"});
        let status = json!({"op":"status"});
        let offers = f["offers"].as_array().unwrap();
        let survivor = offers.last().unwrap();
        let mut requests = vec![register.clone()];
        for record in offers {
            requests.push(json!({"op":"submit","record":record}));
        }
        requests.push(json!({"op":"resolve","peer":"b","blocks":f["prefix"]}));
        requests.push(status.clone());
        let initial = run(&source, &dir, &["--journal-v2-init"], &requests);
        for reply in &initial {
            assert_eq!(reply["ok"], true, "{reply}");
        }
        assert_eq!(initial[offers.len()]["result"]["outcome"], "held");
        let before = initial.last().unwrap();
        assert_eq!(before["result"]["held"], 1);
        let old_head = before["head"].as_str().unwrap();
        let reorg = json!({
            "op":"reorg",
            "peer":"b",
            "expected_head":old_head,
            "fork_height":f["pre"]["height"],
            "fork_hash":f["pre"]["tip"],
            "blocks":f["branch"]
        });
        let accepted = run(
            &source,
            &dir,
            &["--journal-v2-resume", old_head],
            &[register.clone(), reorg, status.clone()],
        );
        let generation = before["generation"].as_u64().unwrap() + 1;
        check(&accepted[0], true, generation - 1, old_head);
        let head = accepted[1]["head"].as_str().unwrap();
        assert_ne!(head, old_head);
        check(&accepted[1], true, generation, head);
        assert_eq!(accepted[1]["result"]["outcome"], "reorganized");
        assert_eq!(accepted[1]["result"]["conflicts"], 0);
        check(&accepted[2], true, generation, head);
        assert_eq!(accepted[2]["result"]["held"], 1);
        assert_eq!(accepted[2]["result"]["conflicts"], 0);

        let resumed = run(
            &source,
            &dir,
            &["--journal-v2-resume", head],
            &[register.clone(), status.clone(), f["after"].clone(), status],
        );
        check(&resumed[0], true, generation, head);
        check(&resumed[1], true, generation, head);
        assert_eq!(resumed[1]["result"], accepted[2]["result"]);
        let latest = resumed[2]["head"].as_str().unwrap();
        check(&resumed[2], true, generation + 1, latest);
        check(&resumed[3], true, generation + 1, latest);
        assert_eq!(resumed[3]["result"]["held"], 0);
        assert_eq!(resumed[3]["result"]["pending"], f["pending"]);
        assert_eq!(resumed[3]["result"]["conflicts"], 0);

        let saved = files(&dir);
        let retry = run(
            &source,
            &dir,
            &["--journal-v2-resume", latest],
            &[register, json!({"op":"submit","record":survivor})],
        );
        for reply in &retry {
            check(reply, true, generation + 1, latest);
        }
        assert_eq!(retry[1]["result"]["outcome"], "pending_exact");
        assert_eq!(retry[1]["result"]["id"], wire::id(survivor));
        assert_eq!(files(&dir), saved);
    }
}

#[test]
fn stronger_fork_requeues_the_original_signed_claim_once() {
    exercise_reorg(false);
}

#[test]
fn stronger_fork_already_containing_the_claim_does_not_requeue_it() {
    exercise_reorg(true);
}

#[test]
fn reorg_retries_pending_transfer_after_recovering_its_nonce_predecessor() {
    let lab = tempdir().unwrap();
    let source = lab.path().join("STATE");
    let dir = lab.path().join("journal-v2");
    let f: Value =
        serde_json::from_slice(include_bytes!("../../fixtures-held/dependency.json")).unwrap();
    fs::write(&source, wire::canonical(&f["start"])).unwrap();
    let pins = &f["start"]["pins"];
    let tx = &f["tx"];
    assert_eq!(f["old"]["transactions"][1], tx[0]);
    assert_eq!(tx[0]["body"]["sender"], tx[1]["body"]["sender"]);
    assert_eq!(
        tx[1]["body"]["nonce"],
        tx[0]["body"]["nonce"].as_u64().unwrap() + 1
    );

    let register = json!({"op":"peer","name":"b"});
    let status = json!({"op":"status"});
    let survivor = json!({"op":"submit","record":tx[1]});
    let initial = run(
        &source,
        &dir,
        &["--journal-v2-init"],
        &[
            register.clone(),
            json!({"op":"block","sender":"b","block":f["old"]}),
            survivor.clone(),
            status.clone(),
        ],
    );
    for reply in &initial {
        assert_eq!(reply["ok"], true, "{reply}");
    }
    let old_head = initial[2]["head"].as_str().unwrap();
    assert_eq!(initial[2]["result"]["outcome"], "queued");
    check(&initial[3], true, 2, old_head);
    assert_eq!(initial[3]["result"]["tip"], f["old"]["hash"]);
    assert_eq!(initial[3]["result"]["pending"], 1);

    let reorg = json!({
        "op":"reorg",
        "peer":"b",
        "expected_head":old_head,
        "fork_height":pins["height"],
        "fork_hash":pins["tip"],
        "blocks":f["branch"]
    });
    let accepted = run(
        &source,
        &dir,
        &["--journal-v2-resume", old_head],
        &[register.clone(), reorg.clone(), status.clone()],
    );
    check(&accepted[0], true, 2, old_head);
    let head = accepted[1]["head"].as_str().unwrap();
    assert_ne!(head, old_head);
    check(&accepted[1], true, 3, head);
    assert_eq!(accepted[1]["result"]["outcome"], "reorganized");
    assert_eq!(accepted[1]["result"]["recovered"], 1);
    assert_eq!(accepted[1]["result"]["conflicts"], 0);
    check(&accepted[2], true, 3, head);
    assert_eq!(accepted[2]["result"]["tip"], f["branch"][1]["hash"]);
    assert_eq!(accepted[2]["result"]["pending"], 2);
    assert_eq!(accepted[2]["result"]["conflicts"], 0);
    let saved = files(&dir);
    assert_eq!(saved.len(), 3);

    let restarted = run(
        &source,
        &dir,
        &["--journal-v2-resume", head],
        &[
            register,
            status.clone(),
            json!({"op":"submit","record":tx[0]}),
            survivor,
            reorg,
            status,
        ],
    );
    for reply in &restarted {
        check(reply, true, 3, head);
    }
    assert_eq!(restarted[1]["result"]["pending"], 2);
    assert_eq!(restarted[1]["result"], accepted[2]["result"]);
    for i in 0..2 {
        assert_eq!(restarted[i + 2]["result"]["outcome"], "pending_exact");
        assert_eq!(restarted[i + 2]["result"]["id"], wire::id(&tx[i]));
    }
    assert_eq!(restarted[4]["result"]["outcome"], "reorg_retry");
    assert_eq!(restarted[5]["result"], accepted[2]["result"]);
    assert_eq!(files(&dir), saved);
}

fn expiry_fixture() -> Value {
    serde_json::from_slice(include_bytes!("../../fixtures-held/dependency.json")).unwrap()
}

fn expiry_blocks(start: &Value, final_records: &[Value]) -> Vec<Value> {
    let history = &start["history"];
    let mut blocks = history["blocks"].as_array().unwrap().clone();
    let base = blocks.len();
    let tip = blocks.last().unwrap();
    let miner = tip["transactions"][0]["recipient"]
        .as_str()
        .unwrap()
        .to_owned();
    let now = tip["timestamp"].as_u64().unwrap();
    for offset in 1..=17 {
        let pending = if offset == 17 { final_records } else { &[] };
        let block =
            awl::ledger::mine(&history["ledger"], &blocks, pending, &miner, now, 1).unwrap();
        assert_eq!(&block["transactions"].as_array().unwrap()[1..], pending);
        blocks.push(block);
    }
    blocks.split_off(base)
}

fn expiry_prefix(
    source: &Path,
    dir: &Path,
    start: &Value,
    pair: &[Value],
    blocks: &[Value],
    staggered: bool,
) -> Value {
    assert_eq!(pair.len(), 2);
    assert!(pair.iter().all(wire::signatures));
    fs::write(source, wire::canonical(start)).unwrap();
    let mut requests = vec![
        json!({"op":"peer","name":"b"}),
        json!({"op":"submit","record":pair[0]}),
        json!({"op":"block","sender":"b","block":blocks[0]}),
        json!({"op":"submit","record":pair[1]}),
        json!({"op":"resolve","peer":"b","blocks":&blocks[1..8]}),
        json!({"op":"resolve","peer":"b","blocks":&blocks[8..15]}),
        json!({"op":"status"}),
    ];
    if !staggered {
        requests.swap(2, 3);
    }
    let replies = run(source, dir, &["--journal-v2-init"], &requests);
    for (request, reply) in requests.iter().zip(&replies) {
        assert_eq!(reply["ok"], true, "{reply}");
        if request["op"] == "submit" {
            assert_eq!(reply["result"]["outcome"], "queued");
        }
    }
    let before = replies.last().unwrap();
    check(before, true, 5, replies[5]["head"].as_str().unwrap());
    let status = &before["result"];
    assert_eq!(
        status["height"],
        start["pins"]["height"].as_u64().unwrap() + 15
    );
    assert_eq!(status["tip"], blocks[14]["hash"]);
    assert_eq!(status["pending"], 2);
    assert_eq!(status["held"], 0);
    assert_eq!(status["expired"], 0);
    assert!(status.get("suspended").is_none());
    before.clone()
}

#[test]
fn staggered_expiry_is_atomic_and_preserves_the_suspended_original_until_its_own_deadline() {
    let lab = tempdir().unwrap();
    let source = lab.path().join("STATE");
    let dir = lab.path().join("journal-v2");
    let f = expiry_fixture();
    let start = &f["start"];
    let base = start["pins"]["height"].as_u64().unwrap();
    let tx = f["tx"].as_array().unwrap();
    let blocks = expiry_blocks(start, &[]);
    let before = expiry_prefix(&source, &dir, start, tx, &blocks, true);
    let old_head = before["head"].as_str().unwrap();
    let register = json!({"op":"peer","name":"b"});
    let status = json!({"op":"status"});
    let first = json!({"op":"expired","id":wire::id(&tx[0])});
    let second = json!({"op":"expired","id":wire::id(&tx[1])});
    let retained = json!({"op":"retained","id":wire::id(&tx[1])});
    let retry = json!({"op":"submit","record":tx[1]});

    let saved = files(&dir);
    let mut broken = blocks[16].clone();
    broken["prev_hash"] = blocks[14]["hash"].clone();
    let rejected = run(
        &source,
        &dir,
        &["--journal-v2-resume", old_head],
        &[
            register.clone(),
            json!({"op":"resolve","peer":"b","blocks":[blocks[15],broken]}),
            status.clone(),
            first.clone(),
            retained.clone(),
            json!({"op":"submit","record":tx[0]}),
            retry.clone(),
        ],
    );
    for (i, reply) in rejected.iter().enumerate() {
        check(reply, !matches!(i, 1 | 3 | 4), 5, old_head);
    }
    assert_eq!(rejected[2]["result"], before["result"]);
    for reply in &rejected[5..] {
        assert_eq!(reply["result"]["outcome"], "pending_exact");
    }
    assert_eq!(files(&dir), saved);

    let advanced = run(
        &source,
        &dir,
        &["--journal-v2-resume", old_head],
        &[
            register.clone(),
            json!({"op":"block","sender":"b","block":blocks[15]}),
            status.clone(),
            first.clone(),
            retained.clone(),
            second.clone(),
        ],
    );
    check(&advanced[0], true, 5, old_head);
    let head = advanced[1]["head"].as_str().unwrap();
    assert_ne!(head, old_head);
    for reply in &advanced[1..5] {
        check(reply, true, 6, head);
    }
    check(&advanced[5], false, 6, head);
    assert_eq!(advanced[1]["result"]["outcome"], "extended");
    let current = &advanced[2]["result"];
    assert_eq!(current["tip"], blocks[15]["hash"]);
    assert_eq!(current["height"], base + 16);
    assert_eq!(current["life"], base + 16);
    assert_eq!(current["pending"], 0);
    assert_eq!(current["held"], 0);
    assert_eq!(current["suspended"], 1);
    assert_eq!(current["expired"], 1);
    assert_eq!(current["conflicts"], 0);
    let expired = &advanced[3]["result"];
    assert_eq!(expired["record"], tx[0]);
    assert_eq!(expired["first"], base);
    assert_eq!(expired["height"], base + 16);
    assert_eq!(expired["consumed"], false);
    assert!(expired["episode"].is_string());
    assert_eq!(
        advanced[4]["result"],
        json!({"record":tx[1],"first":base + 1,"reason":"suspended_nonce"})
    );

    let saved = files(&dir);
    refused(&source, &dir, &["--journal-v2-resume", old_head]);
    let mut forged = tx[1].clone();
    forged["signatures"] = tx[0]["signatures"].clone();
    assert_eq!(wire::id(&forged), wire::id(&tx[1]));
    assert!(!wire::signatures(&forged));
    let resumed = run(
        &source,
        &dir,
        &["--journal-v2-resume", head],
        &[
            register.clone(),
            status.clone(),
            retained.clone(),
            retry.clone(),
            json!({"op":"submit","record":forged}),
            json!({"op":"renew","record":tx[1],"expired_episode":expired["episode"],"proof":tx[1]["signatures"]}),
            json!({"op":"renew","record":tx[0],"expired_episode":expired["episode"],"proof":tx[0]["signatures"]}),
            second.clone(),
            first.clone(),
            retained.clone(),
            status.clone(),
        ],
    );
    for (i, reply) in resumed.iter().enumerate() {
        check(reply, !matches!(i, 4..=7), 6, head);
    }
    assert_eq!(resumed[1]["result"], *current);
    assert_eq!(resumed[2]["result"], advanced[4]["result"]);
    assert_eq!(resumed[3]["result"]["outcome"], "suspended_exact");
    assert_eq!(resumed[3]["result"]["id"], wire::id(&tx[1]));
    assert_eq!(resumed[8]["result"], *expired);
    assert_eq!(resumed[9]["result"], advanced[4]["result"]);
    assert_eq!(resumed[10]["result"], *current);
    assert_eq!(files(&dir), saved);

    let finished = run(
        &source,
        &dir,
        &["--journal-v2-resume", head],
        &[
            register.clone(),
            json!({"op":"block","sender":"b","block":blocks[16]}),
            status.clone(),
            first,
            second.clone(),
            retained,
            retry.clone(),
        ],
    );
    check(&finished[0], true, 6, head);
    let latest = finished[1]["head"].as_str().unwrap();
    assert_ne!(latest, head);
    for (i, reply) in finished.iter().enumerate().skip(1) {
        check(reply, i != 5, 7, latest);
    }
    let final_status = &finished[2]["result"];
    assert_eq!(final_status["tip"], blocks[16]["hash"]);
    assert_eq!(final_status["life"], base + 17);
    assert_eq!(final_status["pending"], 0);
    assert_eq!(final_status["held"], 0);
    assert_eq!(final_status["expired"], 2);
    assert!(final_status.get("suspended").is_none());
    assert_eq!(finished[3]["result"], *expired);
    let later = &finished[4]["result"];
    assert_eq!(later["record"], tx[1]);
    assert_eq!(later["first"], base + 1);
    assert_eq!(later["height"], base + 17);
    assert_eq!(later["consumed"], false);
    assert!(later["episode"].is_string());
    assert_ne!(later["episode"], expired["episode"]);
    assert_eq!(finished[6]["result"]["outcome"], "expired_exact");

    let saved = files(&dir);
    let replay = run(
        &source,
        &dir,
        &["--journal-v2-resume", latest],
        &[
            register,
            json!({"op":"renew","record":tx[1],"expired_episode":later["episode"],"proof":tx[1]["signatures"]}),
            second,
            retry,
            status,
        ],
    );
    for (i, reply) in replay.iter().enumerate() {
        check(reply, i != 1, 7, latest);
    }
    assert_eq!(replay[2]["result"], *later);
    assert_eq!(replay[3]["result"], finished[6]["result"]);
    assert_eq!(replay[4]["result"], *final_status);
    assert_eq!(files(&dir), saved);
    assert_eq!(fs::read(source).unwrap(), wire::canonical(start));
}

#[test]
fn same_height_admissions_expire_together_without_suspension() {
    let lab = tempdir().unwrap();
    let source = lab.path().join("STATE");
    let dir = lab.path().join("journal-v2");
    let f = expiry_fixture();
    let start = &f["start"];
    let base = start["pins"]["height"].as_u64().unwrap();
    let tx = f["tx"].as_array().unwrap();
    let blocks = expiry_blocks(start, &[]);
    let before = expiry_prefix(&source, &dir, start, tx, &blocks, false);
    let old_head = before["head"].as_str().unwrap();
    let replies = run(
        &source,
        &dir,
        &["--journal-v2-resume", old_head],
        &[
            json!({"op":"peer","name":"b"}),
            json!({"op":"block","sender":"b","block":blocks[15]}),
            json!({"op":"status"}),
            json!({"op":"expired","id":wire::id(&tx[0])}),
            json!({"op":"expired","id":wire::id(&tx[1])}),
        ],
    );
    check(&replies[0], true, 5, old_head);
    let head = replies[1]["head"].as_str().unwrap();
    for reply in &replies[1..] {
        check(reply, true, 6, head);
    }
    let status = &replies[2]["result"];
    assert_eq!(status["tip"], blocks[15]["hash"]);
    assert_eq!(status["pending"], 0);
    assert_eq!(status["held"], 0);
    assert_eq!(status["expired"], 2);
    assert!(status.get("suspended").is_none());
    for (record, reply) in tx.iter().zip(&replies[3..]) {
        assert_eq!(reply["result"]["record"], *record);
        assert_eq!(reply["result"]["first"], base);
        assert_eq!(reply["result"]["height"], base + 16);
        assert_eq!(reply["result"]["consumed"], false);
    }
}

#[test]
fn confirmation_at_the_suspended_records_deadline_precedes_expiry() {
    let lab = tempdir().unwrap();
    let source = lab.path().join("STATE");
    let dir = lab.path().join("journal-v2");
    let f = expiry_fixture();
    let start = &f["start"];
    let tx = f["tx"].as_array().unwrap();
    let blocks = expiry_blocks(start, tx);
    let before = expiry_prefix(&source, &dir, start, tx, &blocks, true);
    let old_head = before["head"].as_str().unwrap();
    let register = json!({"op":"peer","name":"b"});
    let status = json!({"op":"status"});
    let suspended = run(
        &source,
        &dir,
        &["--journal-v2-resume", old_head],
        &[
            register.clone(),
            json!({"op":"block","sender":"b","block":blocks[15]}),
            status.clone(),
        ],
    );
    check(&suspended[0], true, 5, old_head);
    let head = suspended[1]["head"].as_str().unwrap();
    check(&suspended[1], true, 6, head);
    check(&suspended[2], true, 6, head);
    assert_eq!(suspended[2]["result"]["suspended"], 1);
    let id = wire::id(&tx[1]);
    let retry = json!({"op":"submit","record":tx[1]});
    let expired = json!({"op":"expired","id":id});
    let retained = json!({"op":"retained","id":id});
    let confirmed = run(
        &source,
        &dir,
        &["--journal-v2-resume", head],
        &[
            register.clone(),
            json!({"op":"block","sender":"b","block":blocks[16]}),
            status.clone(),
            expired.clone(),
            retry.clone(),
            retained.clone(),
        ],
    );
    check(&confirmed[0], true, 6, head);
    let latest = confirmed[1]["head"].as_str().unwrap();
    for (i, reply) in confirmed.iter().enumerate().skip(1) {
        check(reply, i != 3, 7, latest);
    }
    let current = &confirmed[2]["result"];
    assert_eq!(current["tip"], blocks[16]["hash"]);
    assert_eq!(current["pending"], 0);
    assert_eq!(current["held"], 0);
    assert_eq!(current["expired"], 1);
    assert!(current.get("suspended").is_none());
    assert_eq!(confirmed[4]["result"]["outcome"], "confirmed_exact");
    assert_eq!(confirmed[4]["result"]["id"], id);
    assert_eq!(confirmed[5]["result"]["record"], tx[1]);
    assert_eq!(confirmed[5]["result"]["first"], blocks[0]["index"]);
    let reason = confirmed[5]["result"]["reason"].as_str().unwrap();
    assert!(!reason.is_empty() && !reason.starts_with("suspended_"));
    assert_eq!(reason, "confirmed_after_suspension");

    let saved = files(&dir);
    let replay = run(
        &source,
        &dir,
        &["--journal-v2-resume", latest],
        &[register, status, expired, retry, retained],
    );
    for (i, reply) in replay.iter().enumerate() {
        check(reply, i != 2, 7, latest);
    }
    assert_eq!(replay[1]["result"], *current);
    assert_eq!(replay[3]["result"], confirmed[4]["result"]);
    assert_eq!(replay[4]["result"], confirmed[5]["result"]);
    assert_eq!(files(&dir), saved);
}

#[test]
fn unrelated_signed_registration_remains_pending_when_the_first_expires() {
    let lab = tempdir().unwrap();
    let source = lab.path().join("STATE");
    let dir = lab.path().join("journal-v2");
    let f = expiry_fixture();
    let mut start = f["start"].clone();
    // Reuse the verified prefix immediately before the two independent registrations.
    let pair = &f["start"]["history"]["blocks"][3]["transactions"]
        .as_array()
        .unwrap()[1..];
    assert_ne!(pair[0]["body"]["sender"], pair[1]["body"]["sender"]);
    start["history"]["blocks"]
        .as_array_mut()
        .unwrap()
        .truncate(3);
    start["pins"]["height"] = start["history"]["blocks"][2]["index"].clone();
    start["pins"]["tip"] = start["history"]["blocks"][2]["hash"].clone();
    let blocks = expiry_blocks(&start, &pair[1..]);
    let before = expiry_prefix(&source, &dir, &start, pair, &blocks, true);
    let old_head = before["head"].as_str().unwrap();
    let register = json!({"op":"peer","name":"b"});
    let status = json!({"op":"status"});
    let retry = json!({"op":"submit","record":pair[1]});
    let replies = run(
        &source,
        &dir,
        &["--journal-v2-resume", old_head],
        &[
            register.clone(),
            json!({"op":"block","sender":"b","block":blocks[15]}),
            status.clone(),
            json!({"op":"expired","id":wire::id(&pair[0])}),
            retry.clone(),
        ],
    );
    check(&replies[0], true, 5, old_head);
    let head = replies[1]["head"].as_str().unwrap();
    for reply in &replies[1..] {
        check(reply, true, 6, head);
    }
    let current = &replies[2]["result"];
    assert_eq!(current["tip"], blocks[15]["hash"]);
    assert_eq!(current["pending"], 1);
    assert_eq!(current["held"], 0);
    assert_eq!(current["expired"], 1);
    assert!(current.get("suspended").is_none());
    assert_eq!(replies[3]["result"]["record"], pair[0]);
    assert_eq!(replies[4]["result"]["outcome"], "pending_exact");
    assert_eq!(replies[4]["result"]["id"], wire::id(&pair[1]));

    let resumed = run(
        &source,
        &dir,
        &["--journal-v2-resume", head],
        &[
            register,
            status.clone(),
            json!({"op":"block","sender":"b","block":blocks[16]}),
            retry,
            status,
        ],
    );
    check(&resumed[0], true, 6, head);
    check(&resumed[1], true, 6, head);
    assert_eq!(resumed[1]["result"], *current);
    let latest = resumed[2]["head"].as_str().unwrap();
    for reply in &resumed[2..] {
        check(reply, true, 7, latest);
    }
    assert_eq!(resumed[3]["result"]["outcome"], "confirmed_exact");
    assert_eq!(resumed[4]["result"]["pending"], 0);
    assert_eq!(resumed[4]["result"]["expired"], 1);
    assert!(resumed[4]["result"].get("suspended").is_none());
}
