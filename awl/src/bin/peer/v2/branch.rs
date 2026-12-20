use super::{active, data, state};
use anyhow::{Context, Result, ensure};
use awl::wire;
use num_bigint::BigUint;
use serde_json::Value;
use std::collections::{HashMap, hash_map::Entry};

const MAX_TAIL: usize = 8;
const MAX_REMOVED_BYTES: usize = 16 * 1024 * 1024;

type Orphans = Vec<(Value, u64)>;

fn work(head: &Value) -> Result<BigUint> {
    let hex = head["work"].as_str().context("missing cumulative work")?;
    BigUint::parse_bytes(hex.as_bytes(), 16).context("invalid cumulative work")
}

fn ordinary(block: &Value) -> Result<&[Value]> {
    block["transactions"]
        .as_array()
        .context("invalid transaction list")?
        .get(1..)
        .context("missing coinbase")
}

#[derive(Default, PartialEq, Eq)]
struct Owners<'a> {
    humans: HashMap<&'a str, &'a str>,
    agents: HashMap<&'a str, &'a str>,
}

fn owners(blocks: &[Value]) -> Result<Owners<'_>> {
    let mut result = Owners::default();
    for block in blocks.iter().skip(1) {
        for record in ordinary(block)? {
            let body = &record["body"];
            let sender = body["sender"].as_str().context("missing sender")?;
            match body["type"].as_str().context("missing record type")? {
                "HUMAN_REGISTER" => {
                    ensure!(
                        !result.agents.contains_key(sender)
                            && result.humans.insert(sender, sender).is_none(),
                        "duplicate human registration"
                    );
                }
                "AI_REGISTER" => {
                    let agent = body["payload"]["agent_address"]
                        .as_str()
                        .context("missing agent address")?;
                    ensure!(
                        result.humans.contains_key(sender)
                            && !result.humans.contains_key(agent)
                            && result.agents.insert(agent, sender).is_none(),
                        "invalid agent registration"
                    );
                }
                _ => {}
            }
        }
    }
    Ok(result)
}

// Signatures may differ for the same body. An ID alone never establishes
// equality between records from independently validated histories.
fn remember<'a>(bodies: &mut HashMap<String, &'a Value>, record: &'a Value) -> Result<bool> {
    let body = record
        .get("body")
        .filter(|body| body.is_object())
        .context("missing record body")?;
    match bodies.entry(wire::id(record)) {
        Entry::Vacant(entry) => {
            entry.insert(body);
            Ok(true)
        }
        Entry::Occupied(entry) => {
            ensure!(*entry.get() == body, "different record bodies share an id");
            Ok(false)
        }
    }
}

fn missing(core: &Value, removed: &[Value], winning: &[Value]) -> Result<Orphans> {
    let mut bodies = HashMap::new();
    for block in winning.iter().skip(1) {
        for record in ordinary(block)? {
            ensure!(
                remember(&mut bodies, record)?,
                "duplicate confirmed record id"
            );
        }
    }

    let mut orphans = Vec::new();
    for block in removed {
        let height = block["index"]
            .as_u64()
            .context("missing original inclusion height")?;
        for record in ordinary(block)? {
            if remember(&mut bodies, record)? {
                orphans.push((record.clone(), height));
            }
        }
    }

    // Active records are reconciled by the caller. Check their identities
    // without allowing them to suppress recovery of an original.
    for record in active(core) {
        remember(&mut bodies, record)?;
    }
    Ok(orphans)
}

pub(super) fn candidate(core: &Value, req: &Value, now: u64) -> Result<(Value, Orphans)> {
    data::fields(
        req,
        &[
            "op",
            "peer",
            "expected_head",
            "fork_height",
            "fork_hash",
            "blocks",
        ],
    )?;
    ensure!(req["op"] == "reorg", "expected reorg operation");

    let current = &core["history"];
    let old_blocks = current["blocks"]
        .as_array()
        .context("invalid current block list")?;
    let fork = usize::try_from(req["fork_height"].as_u64().context("invalid fork height")?)?;
    let ancestor = old_blocks
        .get(fork)
        .context("fork outside current history")?;
    let fork_hash = req["fork_hash"].as_str().context("invalid fork hash")?;
    ensure!(
        ancestor["hash"].as_str() == Some(fork_hash),
        "fork hash mismatch"
    );

    let prefix_len = fork.checked_add(1).context("fork height overflow")?;
    let removed = old_blocks
        .get(prefix_len..)
        .context("invalid current branch")?;
    let added = req["blocks"]
        .as_array()
        .context("invalid replacement block list")?;
    ensure!(
        (1..=MAX_TAIL).contains(&removed.len()) && (1..=MAX_TAIL).contains(&added.len()),
        "reorg requires 1 to 8 blocks on each branch"
    );
    ensure!(
        prefix_len
            .checked_add(added.len())
            .is_some_and(|count| count <= 1025),
        "replacement exceeds block count limit"
    );

    let first_old = removed.first().context("missing removed block")?;
    let first_new = added.first().context("missing replacement block")?;
    ensure!(
        first_new["prev_hash"].as_str() == Some(fork_hash),
        "replacement does not follow the fork block"
    );
    ensure!(
        first_new["hash"]
            .as_str()
            .context("missing replacement hash")?
            != first_old["hash"]
                .as_str()
                .context("missing current block hash")?,
        "fork height is not the last common ancestor"
    );

    let old_head = state::head(current, now).context("current history replay failed")?;
    ensure!(
        core["pins"] == data::pins(&old_head),
        "current history pins mismatch"
    );

    let mut removed_bytes = 0usize;
    for block in removed {
        removed_bytes = removed_bytes
            .checked_add(wire::canonical(block).len())
            .context("removed branch size overflow")?;
        ensure!(
            removed_bytes <= MAX_REMOVED_BYTES,
            "removed branch exceeds byte limit"
        );
    }

    // Preserve the exact metadata, genesis, common prefix and peer settings.
    // Build the replacement privately without encoding either whole history.
    let mut base = core.clone();
    let fields = base.as_object_mut().context("invalid peer state")?;
    fields.remove("held");
    if base["v"].as_u64() == Some(2) {
        base["v"] = Value::from(1);
    }
    base["pending"] = Value::Array(Vec::new());

    let blocks = base["history"]["blocks"]
        .as_array_mut()
        .context("invalid replacement history")?;
    blocks.truncate(prefix_len);
    blocks.try_reserve_exact(added.len())?;
    blocks.extend_from_slice(added);

    let new_head =
        state::head(&base["history"], now).context("replacement history replay failed")?;
    ensure!(
        work(&new_head)? > work(&old_head)?,
        "replacement cumulative work is not strictly greater"
    );

    let winning = base["history"]["blocks"]
        .as_array()
        .context("invalid validated replacement history")?;
    ensure!(
        owners(old_blocks)? == owners(winning)?,
        "reorg changes confirmed human or agent ownership"
    );
    let orphans = missing(core, removed, winning)?;

    base["pins"] = data::pins(&new_head);
    state::validate(&base, now).context("invalid replacement base")?;
    Ok((base, orphans))
}
