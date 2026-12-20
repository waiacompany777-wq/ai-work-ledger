use super::{data, state};
use anyhow::{Context, Result, bail, ensure};
use awl::{ledger, wire};
use num_bigint::BigUint;
use serde_json::{Value, json};

type Change = (Option<Value>, Value);

fn require_peer(value: &Value, peer: Option<&str>) -> Result<()> {
    let registered = peer.context("no registered peer")?;
    ensure!(value.as_str() == Some(registered), "unregistered peer");
    Ok(())
}

fn head_result(state: &Value, outcome: &str) -> Result<Value> {
    let pins = state.get("pins").context("missing state pins")?;
    data::validate_pins(pins)?;
    Ok(json!({
        "outcome": outcome,
        "tip": pins["tip"],
        "height": pins["height"]
    }))
}

fn compare_record(
    existing: &Value,
    incoming: &Value,
    id: &str,
    exact: &'static str,
    equivalent: &'static str,
) -> Result<Option<&'static str>> {
    let other = existing.get("body").context("missing stored record body")?;
    let body = incoming.get("body").context("missing record body")?;

    if wire::id(existing) == id {
        ensure!(other == body, "record identifier collision");
        return Ok(Some(if existing == incoming {
            exact
        } else {
            equivalent
        }));
    }

    ensure!(
        other.get("sender") != body.get("sender") || other.get("nonce") != body.get("nonce"),
        "conflicting sender and nonce"
    );
    Ok(None)
}

fn record(current: &Value, incoming: &Value, now: u64) -> Result<Change> {
    let meta = &current["history"]["ledger"];
    let chain = meta["chain_id"].as_str().context("missing chain ID")?;
    let genesis = meta["genesis"].as_str().context("missing genesis")?;

    // A known body never exempts the submitted signatures from verification.
    ensure!(
        wire::record_form(incoming, chain, genesis),
        "invalid record form"
    );
    ensure!(wire::signatures(incoming), "invalid record signatures");

    let id = wire::id(incoming);
    let blocks = current["history"]["blocks"]
        .as_array()
        .context("invalid block list")?;
    let pending = current["pending"]
        .as_array()
        .context("invalid pending list")?;

    let mut duplicate = None;
    for block in blocks.iter().skip(1) {
        let transactions = block["transactions"]
            .as_array()
            .context("invalid transactions")?;
        // The first transaction is the unsigned coinbase.
        for existing in transactions.iter().skip(1) {
            if let Some(outcome) = compare_record(
                existing,
                incoming,
                &id,
                "confirmed_exact",
                "confirmed_equivalent",
            )? {
                duplicate = Some(outcome);
            }
        }
    }

    for existing in pending {
        if let Some(outcome) = compare_record(
            existing,
            incoming,
            &id,
            "pending_exact",
            "pending_equivalent",
        )? {
            duplicate.get_or_insert(outcome);
        }
    }

    if let Some(outcome) = duplicate {
        return Ok((None, json!({"outcome": outcome, "id": id})));
    }

    let mut candidate = current.clone();
    let queue = candidate
        .get_mut("pending")
        .and_then(Value::as_array_mut)
        .context("invalid pending list")?;
    queue.try_reserve(1)?;
    queue.push(incoming.clone());
    ensure!(
        state::capacity(queue),
        data::QueueLimit("pending capacity exceeded")
    );

    // Replay the complete queue in its original order plus the new record.
    state::validate(&candidate, now)?;
    Ok((Some(candidate), json!({"outcome": "queued", "id": id})))
}

fn block(current: &Value, incoming: &Value, now: u64) -> Result<Change> {
    match state::append(current, incoming, now)? {
        Some(candidate) => {
            let result = head_result(&candidate, "extended")?;
            Ok((Some(candidate), result))
        }
        None => Ok((None, head_result(current, "duplicate")?)),
    }
}

fn mine(current: &Value, address: &Value, now: u64) -> Result<Change> {
    ensure!(wire::is_hex(address, 40), "invalid miner address");
    let miner = address.as_str().context("invalid miner address")?;
    let history = &current["history"];
    let meta = &history["ledger"];
    let blocks = history["blocks"].as_array().context("invalid block list")?;
    let pending = current["pending"]
        .as_array()
        .context("invalid pending list")?;

    ensure!(
        meta["settings"]["difficulty"].as_u64() == Some(0),
        "mining requires zero difficulty"
    );

    let mined = ledger::mine(meta, blocks, pending, miner, now, 1)?;

    let candidate = state::append(current, &mined, now)?
        .context("mined block did not extend the current tip")?;
    // AWL derives its target by replay. A zero-difficulty block adds one unit.
    let work = |doc: &Value| -> Result<BigUint> {
        let status = state::validate(doc, now)?;
        let raw = status["work"].as_str().context("missing cumulative work")?;
        BigUint::parse_bytes(raw.as_bytes(), 16).context("invalid cumulative work")
    };
    ensure!(
        work(&candidate)? == work(current)? + 1u32,
        "unexpected work increment"
    );
    Ok((Some(candidate), json!({"outcome": "mined", "block": mined})))
}

fn resolve(current: &Value, suffix: &Value, now: u64) -> Result<Change> {
    let blocks = suffix.as_array().context("invalid block suffix")?;
    ensure!((1..=8).contains(&blocks.len()), "invalid suffix length");

    // Keep every intermediate state private. A duplicate or invalid extension
    // discards the entire suffix, including any already validated prefix.
    let mut candidate = current.clone();
    for incoming in blocks {
        candidate =
            state::append(&candidate, incoming, now)?.context("duplicate block in suffix")?;
    }

    let result = head_result(&candidate, "resolved")?;
    Ok((Some(candidate), result))
}

pub(crate) fn apply(
    current: &Value,
    req: &Value,
    peer: Option<&str>,
    now: u64,
) -> Result<(Option<Value>, Value)> {
    let op = req["op"].as_str().context("invalid operation")?;
    match op {
        "record" => {
            data::fields(req, &["op", "record"])?;
            record(current, &req["record"], now)
        }
        "block" => {
            data::fields(req, &["op", "sender", "block"])?;
            require_peer(&req["sender"], peer)?;
            block(current, &req["block"], now)
        }
        "mine" => {
            data::fields(req, &["op", "miner_address"])?;
            mine(current, &req["miner_address"], now)
        }
        "resolve" => {
            data::fields(req, &["op", "peer", "blocks"])?;
            require_peer(&req["peer"], peer)?;
            resolve(current, &req["blocks"], now)
        }
        _ => bail!("unknown mutation operation"),
    }
}
