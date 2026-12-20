use std::fs;
use std::process::Command;

use awl::wire;
use serde_json::{Value, json};

fn fixture() -> (Value, Value, usize, usize) {
    let mut history = wire::parse(include_bytes!("../../fixtures/history.json")).unwrap();
    history.as_object_mut().unwrap().remove("work_id");
    let blocks = history["blocks"].as_array().unwrap();
    for (height, block) in blocks.iter().enumerate() {
        let transactions = block["transactions"].as_array().unwrap();
        for (index, record) in transactions.iter().enumerate() {
            if record["body"]["type"] == "WORK_CLAIM" {
                assert!(height > 0 && index > 0);
                assert!(wire::signatures(record));
                let claim = record.clone();
                return (history, claim, height, index);
            }
        }
    }
    panic!("synthetic history must contain a signed WORK_CLAIM");
}

// Derive pins from the synthetic fixture only, never from CLI output.
fn arguments(history: &Value) -> Vec<String> {
    let blocks = history["blocks"].as_array().unwrap();
    vec![
        "--history".into(),
        "history.json".into(),
        "--record".into(),
        "record.json".into(),
        "--chain-id".into(),
        history["ledger"]["chain_id"].as_str().unwrap().into(),
        "--genesis".into(),
        blocks[0]["hash"].as_str().unwrap().into(),
        "--height".into(),
        (blocks.len() - 1).to_string(),
        "--tip".into(),
        blocks.last().unwrap()["hash"].as_str().unwrap().into(),
    ]
}

fn observe(history: &Value, record: &str, args: &[String], code: i32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let history_path = dir.path().join("history.json");
    let record_path = dir.path().join("record.json");
    let snapshot = serde_json::to_vec(history).unwrap();
    fs::write(&history_path, &snapshot).unwrap();
    fs::write(&record_path, record).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_awl"))
        .current_dir(dir.path())
        .arg("observe")
        .args(args)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(code), "{args:?}");
    assert!(output.stderr.is_empty());
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    let result = wire::parse(&output.stdout).unwrap();
    assert_eq!(result["command"], "observe");
    assert_eq!(result["code"], code);
    assert_eq!(result["ok"], code == 0);
    if matches!(code, 1 | 2) {
        assert!(result["error"].is_string());
        assert!(result.get("observation").is_none());
    } else {
        let blocks = history["blocks"].as_array().unwrap();
        assert_eq!(result["offline"], true);
        assert_eq!(result["pin_status"], "pinned");
        assert_eq!(result["finality"], "none");
        assert_eq!(result["genesis"], blocks[0]["hash"]);
        assert_eq!(result["height"], blocks.len() - 1);
        assert_eq!(result["tip"], blocks.last().unwrap()["hash"]);
        assert!(result.get("error").is_none());
    }

    assert_eq!(fs::read(history_path).unwrap(), snapshot);
    assert_eq!(fs::read(record_path).unwrap(), record.as_bytes());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    result
}

#[test]
fn exact_claim_and_absence_before_its_block() {
    let (mut history, claim, height, index) = fixture();
    let record = serde_json::to_string_pretty(&claim).unwrap();
    let exact = observe(&history, &record, &arguments(&history), 0);
    assert_eq!(exact["observation"], "exact");
    assert_eq!(exact["record_id"], wire::id(&claim));
    assert_eq!(exact["type"], "WORK_CLAIM");
    assert_eq!(exact["block_height"], height);
    assert_eq!(exact["block_hash"], history["blocks"][height]["hash"]);
    assert_eq!(exact["index"], index);

    history["blocks"].as_array_mut().unwrap().truncate(height);
    let absent = observe(&history, &record, &arguments(&history), 4);
    assert_eq!(absent["observation"], "absent");
    assert_eq!(absent["record_id"], wire::id(&claim));
    assert_eq!(absent["type"], "WORK_CLAIM");
    for key in ["block_height", "block_hash", "index"] {
        assert_eq!(absent.get(key), Some(&Value::Null));
    }
}

#[test]
fn rejects_each_wrong_checkpoint() {
    let (history, claim, _, _) = fixture();
    let record = claim.to_string();
    for position in [5, 7, 9, 11] {
        let mut args = arguments(&history);
        let value = &mut args[position];
        match position {
            5 => *value = if value == "other" { "test" } else { "other" }.into(),
            9 => *value = (value.parse::<u64>().unwrap() + 1).to_string(),
            _ => {
                let digit = if value.starts_with('0') { "1" } else { "0" };
                value.replace_range(..1, digit);
            }
        }
        let error = observe(&history, &record, &args, 1);
        assert_eq!(error["error"], "checkpoint_mismatch");
    }
}

#[test]
fn rejects_missing_duplicate_and_unsupported_options() {
    let (history, claim, _, _) = fixture();
    let record = claim.to_string();
    let args = arguments(&history);
    observe(&history, &record, &args[..4], 2);
    for i in (0..args.len()).step_by(2) {
        let mut missing = args.clone();
        missing.drain(i..i + 2);
        observe(&history, &record, &missing, 2);
        let mut duplicate = args.clone();
        duplicate.push(format!("{}={}", args[i], args[i + 1]));
        observe(&history, &record, &duplicate, 2);
    }
    for flag in ["--output=result.json", "--live", "--unknown", "--record="] {
        let mut invalid = args.clone();
        invalid.push(flag.into());
        observe(&history, &record, &invalid, 2);
    }
}

#[test]
fn rejects_duplicate_json_ack_and_invalid_signature_without_echo() {
    let (history, mut claim, _, _) = fixture();
    let args = arguments(&history);
    let duplicate = format!(
        r#"{{"body":{0},"body":{0},"signatures":{1}}}"#,
        claim["body"], claim["signatures"]
    );
    let error = observe(&history, &duplicate, &args, 1);
    assert_eq!(error["error"], "invalid_strict_json");
    observe(&history, r#"{"ok":true,"status":200}"#, &args, 1);

    let id = wire::id(&claim);
    let sender = claim["body"]["sender"].as_str().unwrap().to_owned();
    let mut bytes = hex::decode(claim["signatures"][&sender].as_str().unwrap()).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    let invalid = hex::encode(bytes);
    claim["signatures"][&sender] = json!(invalid);
    assert_eq!(wire::id(&claim), id);
    assert!(wire::record_form(&claim, &args[5], &args[7]));
    assert!(!wire::signatures(&claim));
    let error = observe(&history, &claim.to_string(), &args, 1);
    let text = error.to_string();
    assert!(!text.contains(&invalid));
    assert!(!text.contains(&sender));
    assert!(!text.contains(claim["body"]["sender_pubkey"].as_str().unwrap()));
}

#[test]
fn resigned_claim_is_equivalent_but_not_exact() {
    let history = wire::parse(include_bytes!(
        "../../fixtures-observe/observe-history.json"
    ))
    .unwrap();
    let alternate = wire::parse(include_bytes!(
        "../../fixtures-observe/observe-resigned.json"
    ))
    .unwrap();
    let args = arguments(&history);
    let blocks = history["blocks"].as_array().unwrap();
    let (height, index, original) = blocks
        .iter()
        .enumerate()
        .find_map(|(height, block)| {
            let transactions = block["transactions"].as_array().unwrap();
            let index = transactions.iter().position(|r| {
                r["body"]["type"] == "WORK_CLAIM" && r["body"] == alternate["body"]
            })?;
            Some((height, index, &transactions[index]))
        })
        .expect("missing original WORK_CLAIM");

    assert_eq!(original["body"], alternate["body"]);
    assert_ne!(original["signatures"], alternate["signatures"]);
    assert!(wire::signatures(original));
    assert!(wire::signatures(&alternate));
    let id = wire::id(original);
    assert_eq!(wire::id(&alternate), id);

    let exact = observe(&history, &original.to_string(), &args, 0);
    let equivalent = observe(&history, &alternate.to_string(), &args, 3);
    assert_eq!(exact["observation"], "exact");
    assert_eq!(equivalent["observation"], "equivalent_body");
    assert_eq!(equivalent["ok"], false);
    for result in [&exact, &equivalent] {
        assert_eq!(result["record_id"], id);
        assert_eq!(result["type"], "WORK_CLAIM");
        assert_eq!(result["block_height"], height);
        assert_eq!(result["block_hash"], blocks[height]["hash"]);
        assert_eq!(result["index"], index);
    }
}
