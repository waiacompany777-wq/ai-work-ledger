use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{TempDir, tempdir, tempfile};

const GUARD: &str = env!("CARGO_BIN_EXE_awl-guard");
const INPUTS: [&str; 5] = [
    "local.json",
    "pins.json",
    "witness-0.json",
    "witness-1.json",
    "witness-2.json",
];
const OUTPUT: &str = "candidate.json";
const CLI_TIMEOUT: Duration = Duration::from_secs(60);
const REPORT_LIMIT: u64 = 64 * 1024;

fn fixture(name: &str) -> Value {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = [
        manifest.join(name),
        manifest.parent().unwrap().join(name),
        manifest.join("tests").join(name),
    ]
    .into_iter()
    .find(|path| path.is_file())
    .unwrap_or_else(|| panic!("missing synthetic fixture {name}"));
    let bytes = fs::read(&path).unwrap();
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|error| panic!("invalid fixture {}: {error}", path.display()))
}

fn history() -> Value {
    fixture("fixtures-join/history.json")
}

fn prefix() -> Value {
    fixture("fixtures-join/prefix.json")
}

fn fork() -> Value {
    fixture("fixtures-join/fork.json")
}

fn blocks(doc: &Value) -> &[Value] {
    doc["blocks"].as_array().expect("fixture blocks")
}

fn height(doc: &Value) -> usize {
    blocks(doc).len().checked_sub(1).expect("genesis block")
}

fn pins(doc: &Value) -> Value {
    let chain_id = doc["ledger"]
        .get("chain_id")
        .or_else(|| doc["ledger"].get("expected_chain_id"))
        .and_then(Value::as_str)
        .expect("fixture ledger chain_id");
    let chain = blocks(doc);
    json!({
        "chain_id": chain_id,
        "genesis": chain.first().unwrap()["hash"].as_str().expect("genesis hash"),
        "height": height(doc),
        "tip": chain.last().unwrap()["hash"].as_str().expect("tip hash"),
    })
}

fn without_selector(doc: &Value) -> Value {
    json!({
        "ledger": doc["ledger"],
        "blocks": doc["blocks"],
    })
}

fn different_hash(hash: &Value) -> String {
    let hash = hash.as_str().expect("hex hash");
    assert_eq!(hash.len(), 64);
    let first = if hash.starts_with('0') { '1' } else { '0' };
    format!("{first}{}", &hash[1..])
}

#[derive(Debug, PartialEq, Eq)]
struct FileSnapshot {
    dev: u64,
    ino: u64,
    mode: u32,
    bytes: Vec<u8>,
}

fn snapshot(dir: &Path) -> BTreeMap<OsString, FileSnapshot> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            let bytes = if metadata.file_type().is_symlink() {
                fs::read_link(&path)
                    .unwrap()
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec()
            } else {
                assert!(metadata.is_file(), "unexpected entry {}", path.display());
                fs::read(&path).unwrap()
            };
            (
                entry.file_name(),
                FileSnapshot {
                    dev: metadata.dev(),
                    ino: metadata.ino(),
                    mode: metadata.mode(),
                    bytes,
                },
            )
        })
        .collect()
}

struct Lab {
    dir: TempDir,
}

impl Lab {
    fn new(local: &Value, stored_pins: &Value, witnesses: [&Value; 3]) -> Self {
        let dir = tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let lab = Self { dir };
        let docs = [local, stored_pins, witnesses[0], witnesses[1], witnesses[2]];
        for (name, doc) in INPUTS.into_iter().zip(docs) {
            lab.put(name, doc);
        }

        let files = snapshot(lab.dir.path());
        let mut ids: Vec<_> = files.values().map(|file| (file.dev, file.ino)).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), INPUTS.len(), "inputs must be separate files");
        lab
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn put(&self, name: &str, doc: &Value) {
        fs::write(self.path(name), serde_json::to_vec(doc).unwrap()).unwrap();
    }

    fn invoke(&self, args: &[&str]) -> (i32, Value) {
        let before = snapshot(self.dir.path());

        // File-backed capture avoids pipe backpressure and inherited-pipe EOF waits.
        // The guard owns the witness deadlines. This outer bound catches regressions.
        let mut stdout = tempfile().unwrap();
        let mut stderr = tempfile().unwrap();
        let mut child = Command::new(GUARD)
            .current_dir(self.dir.path())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout.try_clone().unwrap()))
            .stderr(Stdio::from(stderr.try_clone().unwrap()))
            .spawn()
            .expect("start Cargo-built awl-guard");
        let deadline = Instant::now() + CLI_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                child.wait().expect("reap timed-out guard");
                panic!("awl-guard exceeded {CLI_TIMEOUT:?} for {args:?}");
            }
            thread::sleep(Duration::from_millis(10));
        };

        let mut after = snapshot(self.dir.path());
        if status.success() && args.first() == Some(&"recover") {
            assert!(
                !before.contains_key(Path::new(OUTPUT).as_os_str()),
                "recovery reported success over an existing path"
            );
            let candidate = after
                .remove(Path::new(OUTPUT).as_os_str())
                .expect("successful recovery must create a candidate");
            let metadata = fs::symlink_metadata(self.path(OUTPUT)).unwrap();
            assert!(metadata.is_file());
            assert_eq!(candidate.mode & 0o777, 0o600);
            assert!(!candidate.bytes.is_empty());
            assert!(candidate.bytes.len() <= 2 * 1024 * 1024);
            assert!(
                before
                    .values()
                    .all(|input| { (input.dev, input.ino) != (candidate.dev, candidate.ino) })
            );
        }
        assert_eq!(
            before, after,
            "guard changed input bytes, file identity, permissions or directory entries"
        );

        stdout.seek(SeekFrom::Start(0)).unwrap();
        stderr.seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = Vec::new();
        let mut diagnostics = Vec::new();
        stdout
            .take(REPORT_LIMIT + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        stderr.take(4096).read_to_end(&mut diagnostics).unwrap();
        assert!(bytes.len() as u64 <= REPORT_LIMIT, "oversized guard report");

        let code = status.code().unwrap_or_else(|| {
            panic!(
                "guard terminated abnormally: {status}, stderr={}",
                String::from_utf8_lossy(&diagnostics)
            )
        });
        let report: Value = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!(
                "expected one JSON report for {args:?}, exit={code}, error={error}, \
                 stdout={}, stderr={}",
                String::from_utf8_lossy(&bytes),
                String::from_utf8_lossy(&diagnostics)
            )
        });

        let fields = report.as_object().expect("guard report object");
        let expected_fields = [
            "code",
            "ok",
            "local_validation",
            "witnesses",
            "chain_relation",
            "recovery",
            "freshness",
            "authorization",
            "finality",
            "received_blocks",
            "proposed_pins",
        ];
        assert_eq!(fields.len(), expected_fields.len(), "{report}");
        for field in expected_fields {
            assert!(fields.contains_key(field), "missing {field} in {report}");
        }
        assert_eq!(report["code"], json!(code));
        assert_eq!(report["ok"], json!(code == 0));
        assert_eq!(report["freshness"], "unknown");
        assert_eq!(report["authorization"], false);
        assert_eq!(report["finality"], "none");
        assert!(report["received_blocks"].is_u64(), "{report}");
        assert!(
            matches!(
                report["local_validation"].as_str(),
                Some("verified" | "unknown")
            ),
            "{report}"
        );
        assert!(
            matches!(report["witnesses"].as_str(), Some("unanimous" | "unknown")),
            "{report}"
        );
        if code == 0 {
            assert_eq!(args.first(), Some(&"recover"));
            assert_eq!(report["recovery"], "candidate_written");
            assert!(report["proposed_pins"].is_object());
        } else {
            assert!(report["proposed_pins"].is_null(), "{report}");
            assert_ne!(report["recovery"], "candidate_written");
        }
        (code, report)
    }

    fn run(&self, operation: &str) -> (i32, Value) {
        let mut args = vec![operation];
        args.extend(INPUTS);
        if operation == "recover" {
            args.push(OUTPUT);
        }
        self.invoke(&args)
    }

    fn decision(
        &self,
        operation: &str,
        expected_code: i32,
        relation: &str,
        recovery: &str,
        received: usize,
    ) -> Value {
        let (code, report) = self.run(operation);
        assert_eq!(code, expected_code, "{operation}: {report}");
        assert_eq!(report["local_validation"], "verified");
        assert_eq!(report["witnesses"], "unanimous");
        assert_eq!(report["chain_relation"], relation);
        assert_eq!(report["recovery"], recovery);
        assert_eq!(report["received_blocks"], json!(received));
        report
    }

    fn both_decisions(&self, code: i32, relation: &str, recovery: &str) {
        for operation in ["check", "recover"] {
            self.decision(operation, code, relation, recovery, 0);
        }
        assert!(!self.path(OUTPUT).try_exists().unwrap());
    }

    fn rejected(&self, expected_code: i32) {
        for operation in ["check", "recover"] {
            let (code, report) = self.run(operation);
            assert_eq!(code, expected_code, "{operation}: {report}");
            assert_eq!(report["chain_relation"], "unknown");
            assert_eq!(report["witnesses"], "unknown");
            assert_eq!(report["received_blocks"], 0);
            assert!(
                matches!(report["recovery"].as_str(), Some("unknown" | "refused")),
                "{report}"
            );
            if code == 1 {
                assert_eq!(report["local_validation"], "unknown");
            }
        }
        assert!(!self.path(OUTPUT).try_exists().unwrap());
    }
}

#[test]
fn dual_rollback_detected_and_recovered_to_a_separate_complete_candidate() {
    let mut old = prefix();
    let mut current = history();
    assert_eq!(height(&old), 9);
    assert_eq!(height(&current), 10);
    assert_eq!(old["ledger"], current["ledger"]);
    assert_eq!(blocks(&old), &blocks(&current)[..=9]);

    // Selectors are hints. Neither local nor witness hints belong in recovery.
    old["work_id"] = json!("11".repeat(32));
    current["work_id"] = json!("22".repeat(32));
    let stored = pins(&old);
    let proposed = pins(&current);
    assert_ne!(stored, proposed);
    let lab = Lab::new(&old, &stored, [&current; 3]);

    lab.decision("check", 5, "local_behind", "candidate_possible", 1);
    assert!(!lab.path(OUTPUT).try_exists().unwrap());

    let report = lab.decision("recover", 0, "local_behind", "candidate_written", 1);
    assert_eq!(report["proposed_pins"], proposed);

    let bytes = fs::read(lab.path(OUTPUT)).unwrap();
    let candidate: Value = serde_json::from_slice(&bytes).expect("reparse candidate");
    assert_eq!(candidate, without_selector(&current));
    assert!(candidate.get("work_id").is_none());
    assert_eq!(pins(&candidate), proposed);

    let stored_after: Value =
        serde_json::from_slice(&fs::read(lab.path(INPUTS[1])).unwrap()).unwrap();
    assert_eq!(stored_after, stored);

    // The new history cannot silently advance the independently stored pins.
    let (code, stale_report) =
        lab.invoke(&["check", OUTPUT, INPUTS[1], INPUTS[2], INPUTS[3], INPUTS[4]]);
    assert_eq!(code, 1, "{stale_report}");
    assert_eq!(stale_report["local_validation"], "unknown");
    assert_eq!(stale_report["received_blocks"], 0);

    // Recheck the actual output bytes against a separate, explicit pin copy.
    lab.put("proposed.json", &proposed);
    let (code, checked) = lab.invoke(&[
        "check",
        OUTPUT,
        "proposed.json",
        INPUTS[2],
        INPUTS[3],
        INPUTS[4],
    ]);
    assert_eq!(code, 3, "{checked}");
    assert_eq!(checked["local_validation"], "verified");
    assert_eq!(checked["witnesses"], "unanimous");
    assert_eq!(checked["chain_relation"], "snapshot_match");
    assert_eq!(checked["recovery"], "none");
    assert_eq!(checked["received_blocks"], 0);
}

#[test]
fn equal_current_and_equal_rolled_back_snapshots_cannot_prove_freshness() {
    let current = history();
    let old = prefix();
    assert!(height(&old) < height(&current));
    assert_ne!(pins(&old), pins(&current));
    let honest = Lab::new(&current, &pins(&current), [&current; 3]);
    let rolled_back = Lab::new(&old, &pins(&old), [&old; 3]);

    for operation in ["check", "recover"] {
        let a = honest.decision(operation, 3, "snapshot_match", "none", 0);
        let b = rolled_back.decision(operation, 3, "snapshot_match", "none", 0);
        assert_eq!(a, b, "equal observations cannot distinguish these worlds");
    }
}

#[test]
fn stale_or_inconsistent_independent_pins_refuse_local_validation() {
    let old = prefix();
    let current = history();
    let branch = fork();
    let old_pins = pins(&old);
    let current_pins = pins(&current);
    let branch_pins = pins(&branch);
    assert_eq!(current_pins["height"], branch_pins["height"]);
    assert_ne!(current_pins["tip"], branch_pins["tip"]);

    Lab::new(&current, &old_pins, [&current; 3]).rejected(1);
    Lab::new(&old, &current_pins, [&current; 3]).rejected(1);
    Lab::new(&current, &branch_pins, [&current; 3]).rejected(1);
}

#[test]
fn disagreement_vetoes_every_slot_even_with_two_stale_agreeing_witnesses() {
    let old = prefix();
    let current = history();
    let stored = pins(&old);
    for slot in 0..3 {
        let mut stale_majority = [&old; 3];
        stale_majority[slot] = &current;
        Lab::new(&old, &stored, stale_majority).rejected(7);

        let mut fresh_majority = [&current; 3];
        fresh_majority[slot] = &old;
        Lab::new(&old, &stored, fresh_majority).rejected(7);
    }

    let branch = fork();
    Lab::new(&old, &stored, [&current, &current, &branch]).rejected(7);
}

#[test]
fn missing_witness_and_duplicate_inodes_cannot_count_as_three() {
    let old = prefix();
    let current = history();
    let stored = pins(&old);

    let missing = Lab::new(&old, &stored, [&current; 3]);
    fs::remove_file(missing.path(INPUTS[4])).unwrap();
    missing.rejected(7);

    let duplicates = Lab::new(&old, &stored, [&current; 3]);
    fs::remove_file(duplicates.path(INPUTS[3])).unwrap();
    fs::hard_link(duplicates.path(INPUTS[2]), duplicates.path(INPUTS[3])).unwrap();
    let a = fs::metadata(duplicates.path(INPUTS[2])).unwrap();
    let b = fs::metadata(duplicates.path(INPUTS[3])).unwrap();
    assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()));
    duplicates.rejected(7);

    let local_alias = Lab::new(&old, &stored, [&old; 3]);
    fs::remove_file(local_alias.path(INPUTS[2])).unwrap();
    fs::hard_link(local_alias.path(INPUTS[0]), local_alias.path(INPUTS[2])).unwrap();
    local_alias.rejected(7);
}

#[test]
fn witness_symlink_is_refused_even_when_its_target_is_valid_and_distinct() {
    let old = prefix();
    let current = history();
    let lab = Lab::new(&old, &pins(&old), [&current; 3]);
    fs::rename(lab.path(INPUTS[4]), lab.path("separate.json")).unwrap();
    symlink("separate.json", lab.path(INPUTS[4])).unwrap();
    lab.rejected(7);
}

#[test]
fn existing_candidate_is_never_overwritten_or_reported_as_written() {
    let old = prefix();
    let current = history();
    let lab = Lab::new(&old, &pins(&old), [&current; 3]);
    let sentinel = b"existing independent file\n";
    fs::write(lab.path(OUTPUT), sentinel).unwrap();

    lab.decision("check", 5, "local_behind", "candidate_possible", 1);
    let (code, report) = lab.run("recover");
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["ok"], false);
    assert!(report["proposed_pins"].is_null());
    assert_eq!(report["recovery"], "output_uncertain");
    assert_eq!(fs::read(lab.path(OUTPUT)).unwrap(), sentinel);
}

#[test]
fn existing_output_alias_cannot_replace_an_input() {
    let old = prefix();
    let current = history();
    let lab = Lab::new(&old, &pins(&old), [&current; 3]);
    fs::hard_link(lab.path(INPUTS[1]), lab.path(OUTPUT)).unwrap();
    let (code, report) = lab.run("recover");
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["recovery"], "output_uncertain");
    assert!(report["proposed_pins"].is_null());
    assert_eq!(report["ok"], false);
    assert_eq!(
        fs::read(lab.path(OUTPUT)).unwrap(),
        fs::read(lab.path(INPUTS[1])).unwrap()
    );
}

#[test]
fn same_height_fork_after_verified_common_prefix_is_divergent() {
    let old = prefix();
    let current = history();
    let branch = fork();
    assert_eq!(height(&current), 10);
    assert_eq!(height(&branch), 10);
    assert_eq!(blocks(&old), &blocks(&current)[..=9]);
    assert_eq!(blocks(&old), &blocks(&branch)[..=9]);
    assert_eq!(pins(&current)["genesis"], pins(&branch)["genesis"]);
    assert_ne!(pins(&current)["tip"], pins(&branch)["tip"]);

    Lab::new(&current, &pins(&current), [&branch; 3]).both_decisions(6, "divergent", "refused");
    Lab::new(&branch, &pins(&branch), [&current; 3]).both_decisions(6, "divergent", "refused");
}

#[test]
fn shorter_matching_witness_history_does_not_roll_back_local_history() {
    let old = prefix();
    let current = history();
    assert_eq!(blocks(&old), &blocks(&current)[..=height(&old)]);
    Lab::new(&current, &pins(&current), [&old; 3]).both_decisions(6, "local_ahead", "refused");
}

#[test]
fn same_genesis_distinct_histories_are_classified_by_actual_ancestry() {
    let joined = history();
    let other = fixture("fixtures/history.json");
    let joined_pins = pins(&joined);
    let other_pins = pins(&other);
    assert_eq!(joined_pins["chain_id"], other_pins["chain_id"]);
    assert_eq!(joined_pins["genesis"], other_pins["genesis"]);
    assert_ne!(joined_pins["tip"], other_pins["tip"]);

    // Establish that the second fixture is independently valid before using
    // it as evidence of a branch or prefix.
    Lab::new(&other, &other_pins, [&other; 3]).decision("check", 3, "snapshot_match", "none", 0);

    let (shorter, longer) = if height(&joined) <= height(&other) {
        (&joined, &other)
    } else {
        (&other, &joined)
    };
    let shared = blocks(shorter)
        .iter()
        .zip(blocks(longer))
        .take_while(|(a, b)| a["hash"] == b["hash"])
        .count();
    assert!(shared >= 1);

    if shared == blocks(shorter).len() {
        assert!(height(shorter) < height(longer));
        assert_eq!(blocks(shorter), &blocks(longer)[..shared]);
        let missing = height(longer) - height(shorter);
        Lab::new(shorter, &pins(shorter), [longer; 3]).decision(
            "check",
            5,
            "local_behind",
            "candidate_possible",
            missing,
        );
        Lab::new(longer, &pins(longer), [shorter; 3]).both_decisions(6, "local_ahead", "refused");
    } else {
        assert_ne!(
            blocks(shorter)[shared]["hash"],
            blocks(longer)[shared]["hash"]
        );
        Lab::new(shorter, &pins(shorter), [longer; 3]).both_decisions(6, "divergent", "refused");
        Lab::new(longer, &pins(longer), [shorter; 3]).both_decisions(6, "divergent", "refused");

        // If the original fixtures have equal height, retain the first
        // differing block to exercise a strictly longer conflicting branch.
        if height(shorter) == height(longer) && shared < height(shorter) {
            let mut truncated = without_selector(shorter);
            truncated["blocks"]
                .as_array_mut()
                .unwrap()
                .truncate(shared + 1);
            assert!(height(&truncated) < height(longer));
            Lab::new(&truncated, &pins(&truncated), [longer; 3]).both_decisions(
                6,
                "divergent",
                "refused",
            );
        }
    }
}

#[test]
fn different_genesis_is_a_veto_even_when_all_witnesses_agree() {
    let local = prefix();
    let current = history();
    let foreign = fixture("fixtures-observe/observe-history.json");
    assert_ne!(pins(&local)["genesis"], pins(&foreign)["genesis"]);

    Lab::new(&local, &pins(&local), [&foreign; 3]).rejected(7);
    Lab::new(&local, &pins(&local), [&current, &foreign, &current]).rejected(7);
}

#[test]
fn malformed_or_corrupted_witness_data_fails_closed() {
    let old = prefix();
    let current = history();
    let stored = pins(&old);

    let mut corrupted = current.clone();
    let last = height(&corrupted);
    let wrong = different_hash(&corrupted["blocks"][last]["prev_hash"]);
    corrupted["blocks"][last]["prev_hash"] = json!(wrong);
    Lab::new(&old, &stored, [&corrupted; 3]).rejected(7);

    let mut unknown_field = current.clone();
    unknown_field["trusted"] = json!(true);
    Lab::new(&old, &stored, [&current, &unknown_field, &current]).rejected(7);

    let mut bad_hint = current.clone();
    bad_hint["work_id"] = json!("not-a-hex-selector");
    Lab::new(&old, &stored, [&bad_hint, &current, &current]).rejected(7);

    let malformed = Lab::new(&old, &stored, [&current; 3]);
    fs::write(malformed.path(INPUTS[4]), b"{\"ledger\":").unwrap();
    malformed.rejected(7);

    let trailing = Lab::new(&old, &stored, [&current; 3]);
    let mut bytes = serde_json::to_vec(&current).unwrap();
    bytes.extend_from_slice(b"\n{}");
    fs::write(trailing.path(INPUTS[2]), bytes).unwrap();
    trailing.rejected(7);

    let oversized = Lab::new(&old, &stored, [&current; 3]);
    let mut bytes = serde_json::to_vec(&current).unwrap();
    bytes.resize(2 * 1024 * 1024 + 1, b' ');
    fs::write(oversized.path(INPUTS[3]), bytes).unwrap();
    oversized.rejected(7);
}

#[test]
fn malformed_local_history_and_nonexact_pins_fail_closed() {
    let old = prefix();
    let current = history();
    let stored = pins(&old);

    let mut corrupted = old.clone();
    let wrong = different_hash(&corrupted["blocks"][1]["prev_hash"]);
    corrupted["blocks"][1]["prev_hash"] = json!(wrong);
    Lab::new(&corrupted, &stored, [&current; 3]).rejected(1);

    let mut extra = stored.clone();
    extra["work"] = json!("1");
    Lab::new(&old, &extra, [&current; 3]).rejected(1);

    let mut missing = stored.clone();
    missing.as_object_mut().unwrap().remove("tip");
    Lab::new(&old, &missing, [&current; 3]).rejected(1);

    for invalid_height in [json!(-1), json!(9.0), json!("9"), json!(true), json!(1025)] {
        let mut invalid = stored.clone();
        invalid["height"] = invalid_height;
        Lab::new(&old, &invalid, [&current; 3]).rejected(1);
    }

    let duplicate = Lab::new(&old, &stored, [&current; 3]);
    let encoded = serde_json::to_string(&stored).unwrap();
    let duplicate_height = format!("{{\"height\":9,{}", &encoded[1..]);
    fs::write(duplicate.path(INPUTS[1]), duplicate_height).unwrap();
    duplicate.rejected(1);

    let oversized = Lab::new(&old, &stored, [&current; 3]);
    let mut bytes = serde_json::to_vec(&old).unwrap();
    bytes.resize(2 * 1024 * 1024 + 1, b' ');
    fs::write(oversized.path(INPUTS[0]), bytes).unwrap();
    oversized.rejected(1);
}

#[test]
fn wrong_argument_count_is_usage_error_without_side_effects() {
    let old = prefix();
    let current = history();
    let lab = Lab::new(&old, &pins(&old), [&current; 3]);
    let (code, report) = lab.invoke(&["check", INPUTS[0], INPUTS[1]]);
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["received_blocks"], 0);

    let mut args = vec!["recover"];
    args.extend(INPUTS);
    let (code, report) = lab.invoke(&args);
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["received_blocks"], 0);
    assert!(!lab.path(OUTPUT).try_exists().unwrap());
}
