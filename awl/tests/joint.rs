use anyhow::{Context, Result};
use awl::{export, ledger, receipt, wire};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures-join")
        .join(name)
}

fn inputs() -> [PathBuf; 4] {
    ["history.json", "research.json", "salt.txt", "pins.json"].map(fixture)
}

fn load(name: &str) -> Result<Value> {
    wire::parse(&fs::read(fixture(name))?)
}

fn run(args: &[PathBuf], code: i32) -> Result<Vec<u8>> {
    let out = Command::new(env!("CARGO_BIN_EXE_awl-join"))
        .args(args)
        .output()?;
    assert_eq!(out.status.code(), Some(code), "{args:?}");
    if code != 0 {
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    Ok(out.stdout)
}

fn reject(index: usize, path: PathBuf) -> Result<()> {
    let mut args = inputs();
    args[index] = path;
    run(&args, 1)?;
    Ok(())
}

fn reject_bytes(index: usize, raw: &[u8]) -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("input");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?
        .write_all(raw)?;
    reject(index, path)
}

fn replay(history: &Value) -> Result<Value> {
    let blocks = history["blocks"].as_array().context("blocks")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ledger::replay(&history["ledger"], blocks, now)
}

#[test]
fn matches_all_jobs_and_exact_receipt() -> Result<()> {
    let history = load("history.json")?;
    let pins = load("pins.json")?;
    let evidence = load("research.json")?;
    assert_eq!(evidence["chains"].as_array().context("chains")?.len(), 12);

    let state = replay(&history)?;
    assert_eq!(state["height"], pins["height"]);
    assert_eq!(state["tip"], pins["tip"]);
    let work = pins["work_id"].as_str().context("work_id")?;
    assert!(state["works"].get(work).is_some());

    let doc = export::build(
        &history["ledger"],
        history["blocks"].as_array().context("blocks")?,
        Some(work),
        None,
        false,
    )?;
    assert_eq!(
        receipt::encode(&doc)?,
        fs::read(fixture("expected-receipt.json"))?
    );

    let output = wire::parse(&run(&inputs(), 0)?)?;
    assert_eq!(
        output,
        json!({
            "verdict": "evidence matches trusted pin, NOT job acceptance or proof of freshness",
            "held": [1, 3, 5, 7, 9, 11],
            "accepted_label_jobs": [0, 2, 4, 6, 8, 10]
        })
    );
    Ok(())
}

#[test]
fn rejects_valid_prefix_and_same_height_fork() -> Result<()> {
    let pins = load("pins.json")?;
    let prefix = replay(&load("prefix.json")?)?;
    assert!(
        prefix["height"].as_u64().context("prefix height")?
            < pins["height"].as_u64().context("pinned height")?
    );
    reject(0, fixture("prefix.json"))?;

    let fork = replay(&load("fork.json")?)?;
    assert_eq!(fork["height"], pins["height"]);
    assert_ne!(fork["tip"], pins["tip"]);
    reject(0, fixture("fork.json"))
}

#[test]
fn rejects_wrong_pins() -> Result<()> {
    let pins = load("pins.json")?;
    for (pointer, replacement) in [
        ("/heads/0", pins["heads"][1].clone()),
        ("/genesis", pins["tip"].clone()),
        ("/chain_id", json!("wrong-chain")),
    ] {
        let mut changed = pins.clone();
        let field = changed.pointer_mut(pointer).context("pin field")?;
        assert_ne!(*field, replacement);
        *field = replacement;
        reject_bytes(3, &wire::canonical(&changed))?;
    }
    Ok(())
}

#[test]
fn rejects_incomplete_jobs_and_extra_operation() -> Result<()> {
    let evidence = load("research.json")?;

    let mut empty = evidence.clone();
    empty["chains"][0] = json!([]);
    reject_bytes(1, &wire::canonical(&empty))?;

    let mut missing = evidence.clone();
    missing["chains"]
        .as_array_mut()
        .context("chains")?
        .remove(5);
    reject_bytes(1, &wire::canonical(&missing))?;

    let mut extra = evidence;
    extra["op"] = json!("v7_history");
    reject_bytes(1, &wire::canonical(&extra))
}

#[test]
fn rejects_each_resigned_packet() -> Result<()> {
    let original = load("research.json")?;
    for (name, pointer) in [
        ("result-resigned.json", "/chains/0/0/sig"),
        ("receipt-resigned.json", "/chains/0/1/sig"),
        ("offer-resigned.json", "/plan/0/sig"),
    ] {
        let mut variant = load(name)?;
        let sig = variant.pointer_mut(pointer).context("variant signature")?;
        let old = original.pointer(pointer).context("original signature")?;
        assert_ne!(sig, old, "{name}");
        *sig = old.clone();
        assert_eq!(variant, original, "{name}");
        reject(1, fixture(name))?;
    }
    Ok(())
}

#[test]
fn rejects_noncanonical_bytes_and_bad_salt() -> Result<()> {
    let raw = fs::read(fixture("research.json"))?;
    reject_bytes(1, b" \t\r\n")?;
    reject_bytes(1, &[b" ".as_slice(), &raw].concat())?;
    reject_bytes(1, &[raw.as_slice(), b"\n"].concat())?;

    reject_bytes(2, b"not-hex")?;
    reject_bytes(2, b"00")?;
    let mut salt = fs::read(fixture("salt.txt"))?;
    let first = salt.first_mut().context("salt")?;
    *first = if *first == b'0' { b'1' } else { b'0' };
    reject_bytes(2, &salt)
}

#[test]
fn rejects_absent_files_and_wrong_arity_without_writing() -> Result<()> {
    let dir = tempdir()?;
    let absent = dir.path().join("absent");
    for index in 0..4 {
        reject(index, absent.clone())?;
        assert!(!absent.try_exists()?);
    }

    let mut args = inputs().to_vec();
    run(&[], 2)?;
    run(&args[..3], 2)?;
    args.push(absent.clone());
    run(&args, 2)?;
    assert!(!absent.try_exists()?);

    let sentinel = dir.path().join("existing");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&sentinel)?
        .write_all(b"preserve")?;
    args[4] = sentinel.clone();
    run(&args, 2)?;
    assert_eq!(fs::read(sentinel)?, b"preserve");
    Ok(())
}
