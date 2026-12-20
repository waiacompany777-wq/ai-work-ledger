use super::{change, data, state, wait};
use anyhow::{Context, Result, bail, ensure};
use awl::wire;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const HELD_LIMIT: usize = 16;
const PER_SENDER_LIMIT: usize = 4;

struct Checked {
    status: Value,
    bytes: Vec<u8>,
    metadata: Vec<Value>,
}

fn split_v2(doc: &Value) -> Result<(Value, Vec<Value>)> {
    data::fields(doc, &["v", "history", "pending", "pins", "held"])?;
    ensure!(doc["v"].as_u64() == Some(2), "invalid inbox version");

    let mut base = doc.clone();
    let records = base
        .as_object_mut()
        .context("invalid inbox state")?
        .remove("held")
        .context("missing held records")?;
    let Value::Array(held) = records else {
        bail!("invalid held record list");
    };
    ensure!(
        (1..=HELD_LIMIT).contains(&held.len()),
        "invalid held record count"
    );

    base["v"] = json!(1);
    Ok((base, held))
}

pub(super) fn join(mut base: Value, held: Vec<Value>) -> Value {
    if !held.is_empty() {
        base["v"] = json!(2);
        base["held"] = Value::Array(held);
    }
    base
}

fn checked_v2(doc: &Value, now: u64) -> Result<Checked> {
    let bytes = wire::canonical(doc);
    ensure!(
        bytes.len() <= data::STATE_LIMIT,
        data::StateLimit("canonical inbox state exceeds byte limit")
    );
    let parsed = wire::parse_peer_state(&bytes).context("invalid canonical inbox state")?;
    ensure!(&parsed == doc, "canonical inbox state round trip failed");

    let (mut base, mut held) = split_v2(doc)?;
    let status = state::validate(&base, now)?;

    // Restoring a generation must never silently promote or remove a record.
    let (promoted, metadata) = wait::settle(&mut base, &mut held, now)?;
    ensure!(
        promoted.is_empty() && &join(base, held) == doc,
        "unsettled inbox state"
    );

    Ok(Checked {
        status,
        bytes,
        metadata,
    })
}

pub(crate) fn validate(doc: &Value, now: u64) -> Result<Value> {
    match doc["v"].as_u64() {
        Some(1) => state::validate(doc, now),
        Some(2) => Ok(checked_v2(doc, now)?.status),
        _ => bail!("invalid state version"),
    }
}

pub(crate) fn save(path: &Path, doc: &Value, now: u64) -> Result<()> {
    match doc["v"].as_u64() {
        Some(1) => state::save(path, doc, now),
        Some(2) => {
            let checked = checked_v2(doc, now)?;
            ensure!(
                checked.bytes.len() <= data::LIMIT,
                "single file exceeds byte limit"
            );
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(&checked.bytes)?;
            file.sync_all()?;
            Ok(())
        }
        _ => bail!("invalid state version"),
    }
}

pub(crate) fn query(doc: &Value, now: u64) -> Result<Value> {
    let metadata = match doc["v"].as_u64() {
        Some(1) => Vec::new(),
        Some(2) => checked_v2(doc, now)?.metadata,
        _ => bail!("invalid state version"),
    };

    Ok(json!({
        "held": metadata,
        "count": metadata.len()
    }))
}

pub(crate) fn apply(
    doc: &Value,
    req: &Value,
    peer: Option<&str>,
    now: u64,
    occupied: Option<bool>,
) -> Result<(Option<Value>, Value)> {
    let op = req["op"].as_str().context("invalid operation")?;
    let (base, mut held) = match doc["v"].as_u64() {
        Some(1) => (Cow::Borrowed(doc), Vec::new()),
        Some(2) => {
            let (base, held) = split_v2(doc)?;
            (Cow::Owned(base), held)
        }
        _ => bail!("invalid state version"),
    };

    let mut new_hold = None;
    let (candidate, mut result) = match op {
        "record" | "submit" => {
            data::fields(req, &["op", "record"])?;
            let incoming = &req["record"];

            // Admission verifies the signed message before classifying duplicates.
            match wait::admission(&base, &held, incoming, op == "submit", occupied)? {
                wait::Admission::Ordinary => {
                    if op == "submit" {
                        let mut ordinary = req.clone();
                        ordinary["op"] = json!("record");
                        change::apply(&base, &ordinary, peer, now)?
                    } else {
                        change::apply(&base, req, peer, now)?
                    }
                }
                wait::Admission::Duplicate(outcome) => {
                    return Ok((
                        None,
                        json!({
                            "outcome": outcome,
                            "id": wire::id(incoming)
                        }),
                    ));
                }
                wait::Admission::Wait(reason) => {
                    ensure!(op == "submit", "record is not ready");
                    ensure!(
                        held.len() < HELD_LIMIT,
                        data::QueueLimit("held capacity exceeded")
                    );

                    let sender = incoming["body"]["sender"]
                        .as_str()
                        .context("invalid record sender")?;
                    let count = held
                        .iter()
                        .filter(|record| record["body"]["sender"].as_str() == Some(sender))
                        .count();
                    ensure!(
                        count < PER_SENDER_LIMIT,
                        data::QueueLimit("held sender capacity exceeded")
                    );

                    held.try_reserve(1)?;
                    held.push(incoming.clone());
                    new_hold = Some(incoming);
                    (
                        Some(base.into_owned()),
                        json!({
                            "outcome": "held",
                            "id": wire::id(incoming),
                            "reason": reason
                        }),
                    )
                }
            }
        }
        "block" | "resolve" | "mine" => change::apply(&base, req, peer, now)?,
        _ => bail!("unknown mutation operation"),
    };

    let Some(mut candidate) = candidate else {
        return Ok((None, result));
    };

    if held.is_empty() {
        return Ok((Some(candidate), result));
    }

    // Settle only the completed mutation, including the entire resolve suffix.
    let (promoted, _) = wait::settle(&mut candidate, &mut held, now)?;
    if let Some(incoming) = new_hold {
        ensure!(
            held.last() == Some(incoming),
            "newly held record did not remain in the inbox"
        );
    }
    if !promoted.is_empty() {
        result["promoted"] = json!(promoted);
    }

    Ok((Some(join(candidate, held)), result))
}
