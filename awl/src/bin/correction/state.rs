use super::data;
use anyhow::{Context, Result, ensure};
use awl::{ledger, sync, wire};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const PENDING_LIMIT: usize = 128;
const PER_SENDER_LIMIT: usize = 64;
const BLOCK_LIMIT: usize = 1025;

fn canonical(state: &Value) -> Result<Vec<u8>> {
    let bytes = wire::canonical(state);
    ensure!(
        bytes.len() <= data::STATE_LIMIT,
        data::StateLimit("canonical state exceeds byte limit")
    );
    let parsed = wire::parse_peer_state(&bytes).context("invalid canonical state")?;
    ensure!(&parsed == state, "canonical state round trip failed");
    Ok(bytes)
}

pub(crate) fn capacity(pending: &[Value]) -> bool {
    if pending.len() > PENDING_LIMIT {
        return false;
    }

    let mut counts = HashMap::<&str, usize>::new();
    for record in pending {
        let Some(sender) = record["body"]["sender"].as_str() else {
            return false;
        };
        let count = counts.entry(sender).or_default();
        *count += 1;
        if *count > PER_SENDER_LIMIT {
            return false;
        }
    }
    true
}

pub(crate) fn init(history: &Path, pins: &Path, pending: &Path, now: u64) -> Result<Value> {
    let history = data::load(history, now)?;
    let pins = data::read(pins)?;
    let pending = data::read(pending)?;

    let state = json!({
        "v": 1,
        "history": history,
        "pending": pending,
        "pins": pins
    });
    validate(&state, now)?;
    Ok(state)
}

fn checked(state: &Value, now: u64) -> Result<(Value, Vec<u8>)> {
    data::fields(state, &["v", "history", "pending", "pins"])?;
    ensure!(state["v"].as_u64() == Some(1), "invalid state version");
    data::validate_pins(&state["pins"])?;

    let history = &state["history"];
    data::fields(history, &["ledger", "blocks"])?;
    let blocks = history["blocks"].as_array().context("invalid block list")?;
    ensure!(
        (1..=BLOCK_LIMIT).contains(&blocks.len()),
        "invalid block count"
    );

    let pending = state["pending"]
        .as_array()
        .context("invalid pending list")?;
    ensure!(capacity(pending), "invalid pending capacity or sender");

    let bytes = canonical(state)?;
    let head = data::head(history, now)?;
    ensure!(state["pins"] == data::pins(&head), "local pins mismatch");

    ledger::check_pending(&history["ledger"], blocks, pending, now)?;

    let timestamp = blocks
        .last()
        .and_then(|block| block.get("timestamp"))
        .context("missing tip timestamp")?;

    let status = json!({
        "chain_id": head["chain_id"],
        "genesis": head["genesis"],
        "height": head["height"],
        "tip": head["tip"],
        "work": head["work"],
        "tip_timestamp": timestamp,
        "mempool": pending.len()
    });
    Ok((status, bytes))
}

pub(crate) fn validate(state: &Value, now: u64) -> Result<Value> {
    let (status, _) = checked(state, now)?;
    Ok(status)
}

pub(crate) fn append(state: &Value, block: &Value, now: u64) -> Result<Option<Value>> {
    let Some(candidate) = extend(state, block, now)? else {
        return Ok(None);
    };

    // Recheck the entire surviving queue at the new projected height.
    // Any invalid survivor rejects the whole candidate.
    validate(&candidate, now)?;
    Ok(Some(candidate))
}

// The caller must validate the surviving queue before adopting this candidate.
pub(super) fn extend(state: &Value, block: &Value, now: u64) -> Result<Option<Value>> {
    let status = validate(state, now)?;
    let history = &state["history"];
    let blocks = history["blocks"].as_array().context("invalid block list")?;

    ensure!(block.is_object(), "expected a single block object");

    // A matching hash or index alone does not establish an exact duplicate.
    if blocks.iter().any(|existing| existing == block) {
        return Ok(None);
    }

    ensure!(blocks.len() < BLOCK_LIMIT, "block limit reached");
    let next_height = status["height"]
        .as_u64()
        .context("invalid current height")?
        .checked_add(1)
        .context("height overflow")?;
    ensure!(
        block["index"].as_u64() == Some(next_height),
        "block is not an immediate extension"
    );

    let transactions = block["transactions"]
        .as_array()
        .context("invalid transactions")?;
    ensure!(
        (1..=129).contains(&transactions.len()),
        "invalid transaction count"
    );
    ensure!(
        wire::canonical(block).len() <= data::LIMIT,
        "canonical block exceeds byte limit"
    );

    let mut extended = history.clone();
    extended["blocks"]
        .as_array_mut()
        .context("invalid block list")?
        .push(block.clone());

    // Bound and replay the extension before adoption. Adoption independently
    // verifies the prefix and cumulative work using the same validation time.
    let head = data::head(&extended, now)?;
    let mut adopted = history.clone();
    sync::adopt(&mut adopted, &extended, now)?;
    ensure!(adopted == extended, "unexpected adopted history");

    let pending = state["pending"]
        .as_array()
        .context("invalid pending list")?;
    let mut remaining = Vec::with_capacity(pending.len());

    // Both histories and the original queue have been validated. A different
    // valid signature may confirm the same body, but a competing spend must
    // never silently remove a pending record.
    for record in pending {
        let body = record.get("body").context("missing pending body")?;
        let sender = body.get("sender").context("missing pending sender")?;
        let nonce = body.get("nonce").context("missing pending nonce")?;
        let mut confirmed = false;

        for transaction in transactions {
            let Some(other) = transaction.get("body") else {
                continue;
            };
            if other == body {
                confirmed = true;
            } else {
                ensure!(
                    other.get("sender") != Some(sender) || other.get("nonce") != Some(nonce),
                    "block conflicts with pending sender and nonce"
                );
            }
        }

        if !confirmed {
            remaining.push(record.clone());
        }
    }

    let candidate = json!({
        "v": 1,
        "history": adopted,
        "pending": remaining,
        "pins": data::pins(&head)
    });
    Ok(Some(candidate))
}

pub(crate) fn save(path: &Path, state: &Value, now: u64) -> Result<()> {
    let (_, bytes) = checked(state, now)?;
    ensure!(bytes.len() <= data::LIMIT, "single file exceeds byte limit");

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}
