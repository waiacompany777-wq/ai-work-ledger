use super::{data, state};
use anyhow::{Context, Result, ensure};
use awl::{ledger, wire};
use serde_json::{Value, json};

fn assess_floor(meta: &Value, blocks: &[Value], floor: &Value) -> Result<&'static str> {
    if floor.is_null() {
        return Ok("none");
    }

    data::validate_pins(floor)?;
    if floor["chain_id"] != meta["chain_id"] || floor["genesis"] != meta["genesis"] {
        return Ok("conflict");
    }

    let height = floor["height"].as_u64().context("invalid floor height")?;
    let Some(block) = blocks.get(usize::try_from(height)?) else {
        return Ok("gap");
    };

    let hash = block["hash"].as_str().context("missing block hash")?;
    if floor["tip"].as_str() == Some(hash) {
        Ok("covered")
    } else {
        Ok("conflict")
    }
}

fn classify(
    meta: &Value,
    blocks: &[Value],
    pending: &[Value],
    record: &Value,
    now: u64,
) -> Result<&'static str> {
    let body = &record["body"];
    let id = wire::id(record);
    let mut matched = None;
    let mut nonce_conflict = false;

    let confirmed = blocks.iter().skip(1).map(|block| {
        block["transactions"]
            .as_array()
            .map(Vec::as_slice)
            .context("invalid transactions")
    });

    for (records, is_confirmed) in confirmed
        .map(|records| (records, true))
        .chain(std::iter::once((Ok(pending), false)))
    {
        for other in records? {
            let Some(other_body) = other.get("body") else {
                // Coinbase transactions have no signed record body.
                continue;
            };

            if other_body == body {
                ensure!(matched.is_none(), "ambiguous correction match");
                matched = Some(match (is_confirmed, other == record) {
                    (true, true) => "confirmed_exact",
                    (true, false) => "confirmed_equivalent",
                    (false, true) => "pending_exact",
                    (false, false) => "pending_equivalent",
                });
            } else if other_body["sender"] == body["sender"] && other_body["nonce"] == body["nonce"]
            {
                nonce_conflict = true;
            } else {
                ensure!(wire::id(other) != id, "ambiguous record identity");
            }
        }
    }

    if nonce_conflict {
        return Ok("nonce_conflict");
    }
    if let Some(status) = matched {
        return Ok(status);
    }

    let mut projected = pending.to_vec();
    projected.push(record.clone());
    if !state::capacity(&projected) {
        return Ok("capacity");
    }

    // The ledger checks ownership, nonce and applicability in queue order.
    // A valid signature alone cannot establish any of these properties.
    if ledger::check_pending(meta, blocks, &projected, now).is_ok() {
        Ok("absent_valid")
    } else {
        Ok("absent_inapplicable")
    }
}

pub(crate) fn assess(state: &Value, notice: &Value, now: u64) -> Result<Value> {
    data::fields(notice, &["record", "floor"])?;

    let history = &state["history"];
    let meta = &history["ledger"];
    let blocks = history["blocks"].as_array().context("invalid history")?;
    ensure!(!blocks.is_empty(), "missing genesis block");
    let pending = state["pending"]
        .as_array()
        .context("invalid pending queue")?;

    // Use the validated history itself, never a cached set of local pins.
    let floor = assess_floor(meta, blocks, &notice["floor"])?;
    let record = &notice["record"];
    if record.is_null() {
        return Ok(json!({
            "correction": "none",
            "floor": floor,
            "revoked": null
        }));
    }

    let chain = meta["chain_id"]
        .as_str()
        .context("invalid chain identity")?;
    let genesis = meta["genesis"]
        .as_str()
        .context("invalid genesis identity")?;
    ensure!(
        wire::record_form(record, chain, genesis)
            && record["body"]["type"].as_str() == Some("AI_REVOKE")
            && wire::signatures(record),
        "invalid signed correction"
    );

    let target = record["body"]["payload"]["agent_address"]
        .as_str()
        .context("missing revoke target")?;
    let correction = classify(meta, blocks, pending, record, now)?;

    // Exclude pending records so a staged revocation cannot appear confirmed.
    let view = ledger::snapshot_view(meta, blocks, &[], target, now)?;
    let revoked = view["account"]["revoked"]
        .as_bool()
        .context("missing confirmed revocation status")?;

    Ok(json!({
        "correction": correction,
        "floor": floor,
        "revoked": revoked
    }))
}
