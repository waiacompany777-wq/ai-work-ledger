use anyhow::{Context, Result, ensure};
use awl::{ledger, wire};
use num_bigint::BigUint;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const LIMIT: usize = 2 * 1024 * 1024;
pub(crate) const STATE_LIMIT: usize = LIMIT;

#[derive(Debug)]
pub(crate) struct StateLimit(pub(crate) &'static str);

impl std::fmt::Display for StateLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for StateLimit {}

#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct QueueLimit(pub(crate) &'static str);

impl std::fmt::Display for QueueLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for QueueLimit {}

pub(crate) fn fields(v: &Value, names: &[&str]) -> Result<()> {
    let obj = v.as_object().context("expected object")?;
    ensure!(
        obj.len() == names.len() && obj.keys().all(|k| names.contains(&k.as_str())),
        "unexpected object fields"
    );
    Ok(())
}

pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn regular(path: &Path) -> Result<Metadata> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file(), "expected regular file");
    Ok(meta)
}

pub(crate) fn distinct(paths: &[&Path]) -> Result<()> {
    let mut seen = HashSet::new();
    for path in paths {
        let meta = regular(path)?;
        ensure!(
            seen.insert((meta.dev(), meta.ino())),
            "duplicate input file"
        );
    }
    Ok(())
}

fn parse(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() <= LIMIT, "input exceeds byte limit");
    wire::parse(std::str::from_utf8(bytes)?.as_ref()).context("invalid wire JSON")
}

fn canonical(v: &Value, limit: usize) -> Result<Vec<u8>> {
    let bytes = wire::canonical(v);
    ensure!(
        bytes.len() <= limit,
        StateLimit("canonical JSON exceeds byte limit")
    );
    let parsed = wire::parse_peer_state(&bytes).context("invalid wire JSON")?;
    ensure!(&parsed == v, "canonical round trip failed");
    Ok(bytes)
}

pub(crate) fn read(path: &Path) -> Result<Value> {
    let before = regular(path)?;
    ensure!(before.len() <= LIMIT as u64, "input exceeds byte limit");
    let file = File::open(path)?;
    let opened = file.metadata()?;
    ensure!(
        opened.is_file()
            && opened.dev() == before.dev()
            && opened.ino() == before.ino()
            && opened.len() <= LIMIT as u64,
        "invalid or changed input file"
    );
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    let v = parse(&bytes)?;
    ensure!(
        wire::canonical(&v).len() <= LIMIT,
        "canonical JSON exceeds byte limit"
    );
    Ok(v)
}

fn hex64(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

pub(crate) fn validate_pins(v: &Value) -> Result<()> {
    fields(v, &["chain_id", "genesis", "height", "tip"])?;
    ensure!(
        v["chain_id"].as_str().is_some_and(|s| !s.is_empty())
            && hex64(&v["genesis"])
            && hex64(&v["tip"])
            && v["height"].as_u64().is_some_and(|h| h <= 1024),
        "invalid pins"
    );
    Ok(())
}

pub(crate) fn load(path: &Path, now: u64) -> Result<Value> {
    let mut doc = read(path)?;
    if let Some(id) = doc.get("work_id") {
        ensure!(hex64(id), "invalid work_id");
        doc.as_object_mut()
            .context("invalid history")?
            .remove("work_id");
    }
    head(&doc, now)?;
    Ok(doc)
}

pub(crate) fn head(doc: &Value, now: u64) -> Result<Value> {
    head_bounded(doc, now, STATE_LIMIT)
}

pub(crate) fn head_bounded(doc: &Value, now: u64, limit: usize) -> Result<Value> {
    fields(doc, &["ledger", "blocks"])?;
    let meta = &doc["ledger"];
    let blocks = doc["blocks"].as_array().context("invalid block list")?;
    ensure!((1..=1025).contains(&blocks.len()), "invalid block count");
    for block in blocks.iter().skip(1) {
        let txs = block["transactions"]
            .as_array()
            .context("invalid transactions")?;
        ensure!((1..=129).contains(&txs.len()), "invalid transaction count");
    }
    if canonical(doc, limit)?.len() > LIMIT {
        for block in blocks {
            ensure!(
                wire::canonical(block).len() <= LIMIT,
                "canonical block exceeds byte limit"
            );
        }
    }
    let summary = ledger::replay(meta, blocks, now)?;
    let work = summary["cumulative_work"]
        .as_str()
        .context("missing cumulative work")?
        .parse::<BigUint>()?;
    Ok(json!({
        "chain_id": meta["chain_id"],
        "genesis": meta["genesis"],
        "height": summary["height"],
        "tip": summary["tip"],
        "work": work.to_str_radix(16)
    }))
}

pub(crate) fn pins(head: &Value) -> Value {
    json!({
        "chain_id": head["chain_id"],
        "genesis": head["genesis"],
        "height": head["height"],
        "tip": head["tip"]
    })
}

pub(crate) fn write_new(path: &Path, doc: &Value) -> Result<()> {
    fields(doc, &["ledger", "blocks"])?;
    let bytes = canonical(doc, LIMIT)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_respects_the_callers_explicit_limit() {
        assert_eq!(STATE_LIMIT, 2 * 1024 * 1024);
        let value = Value::String("x".repeat(STATE_LIMIT - 1));
        assert!(
            canonical(&value, STATE_LIMIT)
                .unwrap_err()
                .is::<StateLimit>()
        );
        assert_eq!(
            canonical(&value, wire::PEER_STATE_LIMIT).unwrap().len(),
            STATE_LIMIT + 1
        );
    }

    #[test]
    fn limit_errors_survive_context_without_matching_messages() {
        let state = canonical(&Value::Null, 3).unwrap_err();
        let message = "canonical JSON exceeds byte limit";
        assert_eq!(state.to_string(), message);
        let state = state.context("candidate");
        let queue = anyhow::Error::new(QueueLimit(message)).context("candidate");
        let other = anyhow::anyhow!(message).context("candidate");
        assert!(state.is::<StateLimit>());
        assert!(!state.is::<QueueLimit>());
        assert!(queue.is::<QueueLimit>());
        assert!(!queue.is::<StateLimit>());
        assert!(!other.is::<StateLimit>());
        assert!(!other.is::<QueueLimit>());
    }
}
