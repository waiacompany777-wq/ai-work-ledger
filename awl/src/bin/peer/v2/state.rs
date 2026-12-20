#[cfg(test)]
use super::inbox;
use super::{Book, LIFETIME, active, data, records, slot, wait};
use anyhow::{Context, Result, bail, ensure};
use awl::{ledger, wire};
use num_bigint::BigUint;
use serde_json::{Value, json};

pub(super) use crate::state::{append, capacity, save};

const BLOCK_LIMIT: usize = 1025;
const TRANSACTION_LIMIT: usize = 129;
const HELD_LIMIT: usize = 16;

fn round_trip(value: &Value, limit: usize) -> Result<usize> {
    let bytes = wire::canonical(value);
    ensure!(
        bytes.len() <= limit,
        data::StateLimit("canonical JSON exceeds byte limit")
    );
    let parsed = wire::parse_peer_state(&bytes).context("invalid canonical JSON")?;
    ensure!(&parsed == value, "canonical round trip failed");
    Ok(bytes.len())
}

fn check_queue_bytes(pending: &Value, held: Option<&Value>, limit: usize) -> Result<()> {
    // Charge each encoded array, including its brackets and separators.
    // Release its encoding and parsed copy before checking the next array.
    let used = round_trip(pending, limit).context("invalid pending encoding")?;
    if let Some(held) = held {
        round_trip(held, limit - used).context("invalid held encoding")?;
    }
    Ok(())
}

impl Book {
    // Suspensions reserve pending space without entering ledger execution.
    // Charge the same array separators and held encoding as the active core.
    pub(super) fn check_reserved(&self, pending: &[Value], held: Option<&Value>) -> Result<()> {
        if self.suspended.is_empty() {
            return Ok(());
        }
        let mut combined = pending.to_vec();
        combined.try_reserve(self.suspended.len())?;
        combined.extend(self.suspended.values().map(|(record, _)| record.clone()));
        ensure!(
            capacity(&combined),
            data::QueueLimit("pending capacity exceeded")
        );
        check_queue_bytes(&Value::Array(combined), held, wire::PEER_STATE_LIMIT)
    }

    pub(super) fn check_candidate(&self, core: &Value, now: u64) -> Result<()> {
        check(core, now)?;
        if self.suspended.is_empty() {
            return Ok(());
        }
        self.check_reserved(records(core, "pending"), core.get("held"))?;

        let meta = &core["history"]["ledger"];
        let chain = meta["chain_id"].as_str().context("missing chain ID")?;
        let genesis = meta["genesis"].as_str().context("missing genesis")?;
        let mut reserved = std::collections::HashSet::new();
        reserved.try_reserve(self.suspended.len())?;
        for (id, (record, reason)) in &self.suspended {
            ensure!(
                matches!(*reason, "suspended_nonce" | "suspended_funds"),
                "invalid suspension reason"
            );
            ensure!(
                wire::record_form(record, chain, genesis) && wire::signatures(record),
                "invalid suspended record"
            );
            ensure!(wire::id(record) == *id, "invalid suspended identifier");
            let key = slot(record)?;
            let first = *self.first.get(id).context("missing admission height")?;
            ensure!(
                self.life
                    .checked_sub(first)
                    .is_some_and(|age| age < LIFETIME),
                "invalid suspended lifetime"
            );
            ensure!(
                self.intent.get(&key) == Some(id)
                    && !self.renewable.contains_key(&key)
                    && !self.conflicts.contains_key(id)
                    && reserved.insert(key),
                "invalid suspended sender assignment"
            );
            if let Some(old) = self.expired.get(id) {
                ensure!(
                    old.consumed && old.record["body"] == record["body"],
                    "invalid suspended expiration history"
                );
            }
        }
        for record in &self.archive {
            ensure!(
                !self.suspended.contains_key(&wire::id(record)),
                "archived record is suspended"
            );
        }
        let confirmed = records(&core["history"], "blocks")
            .iter()
            .skip(1)
            .flat_map(|block| records(block, "transactions").iter().skip(1));
        for record in active(core).chain(confirmed) {
            ensure!(
                !reserved.contains(&slot(record)?)
                    && !self.suspended.contains_key(&wire::id(record)),
                "suspended record overlaps active or confirmed history"
            );
        }
        Ok(())
    }
}

struct History<'a> {
    meta: &'a Value,
    blocks: &'a [Value],
}

impl<'a> History<'a> {
    fn checked(history: &'a Value) -> Result<Self> {
        data::fields(history, &["ledger", "blocks"])?;
        let meta = &history["ledger"];
        let blocks = history["blocks"].as_array().context("invalid block list")?;
        ensure!(
            (1..=BLOCK_LIMIT).contains(&blocks.len()),
            "invalid block count"
        );

        round_trip(meta, data::LIMIT).context("invalid ledger metadata encoding")?;
        for (index, block) in blocks.iter().enumerate() {
            let transactions = block["transactions"]
                .as_array()
                .context("invalid transactions")?;
            if index == 0 {
                ensure!(transactions.is_empty(), "genesis must have no transactions");
            } else {
                ensure!(
                    (1..=TRANSACTION_LIMIT).contains(&transactions.len()),
                    "invalid transaction count"
                );
            }

            // Never retain an encoding or a parsed copy across iterations.
            round_trip(block, data::LIMIT)
                .with_context(|| format!("invalid block {index} encoding"))?;
        }

        Ok(Self { meta, blocks })
    }

    fn tip(&self) -> Result<&Value> {
        self.blocks.last().context("missing tip block")
    }

    fn head(&self, now: u64) -> Result<Value> {
        let summary = ledger::replay(self.meta, self.blocks, now)?;
        let work = summary["cumulative_work"]
            .as_str()
            .context("missing cumulative work")?
            .parse::<BigUint>()?;

        Ok(json!({
            "chain_id": self.meta["chain_id"],
            "genesis": self.meta["genesis"],
            "height": summary["height"],
            "tip": summary["tip"],
            "work": work.to_str_radix(16)
        }))
    }
}

pub(super) fn head(history: &Value, now: u64) -> Result<Value> {
    History::checked(history)?.head(now)
}

fn checked_active<'a>(
    core: &'a Value,
    held: Option<&Value>,
    now: u64,
) -> Result<(History<'a>, usize)> {
    let pins = &core["pins"];
    data::validate_pins(pins)?;
    round_trip(pins, data::LIMIT).context("invalid pins encoding")?;

    let pending = core["pending"].as_array().context("invalid pending list")?;
    ensure!(capacity(pending), "invalid pending capacity or sender");
    check_queue_bytes(&core["pending"], held, wire::PEER_STATE_LIMIT)?;

    let history = History::checked(&core["history"])?;
    let tip = history.tip()?;
    ensure!(
        pins["chain_id"] == history.meta["chain_id"]
            && pins["genesis"] == history.meta["genesis"]
            && pins["height"] == tip["index"]
            && pins["tip"] == tip["hash"],
        "local pins mismatch"
    );

    // check_pending performs a complete consensus scan before applying the
    // projected queue. Its successful scan also authenticates the tip above.
    if !pending.is_empty() {
        ledger::check_pending(history.meta, history.blocks, pending, now)?;
    }

    Ok((history, pending.len()))
}

pub(super) fn validate(base: &Value, now: u64) -> Result<Value> {
    data::fields(base, &["v", "history", "pending", "pins"])?;
    ensure!(base["v"].as_u64() == Some(1), "invalid state version");

    let (history, pending_count) = checked_active(base, None, now)?;
    // The compatibility status requires cumulative work, which check_pending
    // does not return. Reuse the already checked structural view.
    let mut status = history.head(now)?;
    status["tip_timestamp"] = history.tip()?["timestamp"].clone();
    status["mempool"] = json!(pending_count);
    Ok(status)
}

pub(super) fn check(core: &Value, now: u64) -> Result<()> {
    let held = match core["v"].as_u64() {
        Some(1) => {
            data::fields(core, &["v", "history", "pending", "pins"])?;
            None
        }
        Some(2) => {
            data::fields(core, &["v", "history", "pending", "pins", "held"])?;
            let records = core["held"]
                .as_array()
                .context("invalid held record list")?;
            ensure!(
                (1..=HELD_LIMIT).contains(&records.len()),
                "invalid held record count"
            );
            Some(&core["held"])
        }
        _ => bail!("invalid state version"),
    };

    let (history, pending_count) = checked_active(core, held, now)?;
    if pending_count == 0 {
        ledger::replay(history.meta, history.blocks, now)?;
    }

    let Some(original) = held else {
        return Ok(());
    };

    // inbox::apply settles the completed mutation. Check that same fixed
    // point directly, without resubmitting or reordering signed originals.
    let mut base = core.clone();
    let records = base
        .as_object_mut()
        .context("invalid inbox state")?
        .remove("held")
        .context("missing held records")?;
    let Value::Array(mut records) = records else {
        bail!("invalid held record list");
    };
    base["v"] = json!(1);

    let (promoted, _) = wait::settle(&mut base, &mut records, now)?;
    // settle changes the base only on promotion. It can also remove a
    // confirmed body without promoting anything, so compare the held list.
    ensure!(
        promoted.is_empty() && original.as_array() == Some(&records),
        "unsettled inbox state"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_encoding_limit_is_inclusive_for_genesis_and_ordinary_blocks() {
        for index in 0..=1 {
            let transactions = if index == 0 { json!([]) } else { json!([{}]) };
            let mut block = json!({
                "transactions": transactions,
                "padding": ""
            });
            let overhead = wire::canonical(&block).len();

            for size in [data::LIMIT - 1, data::LIMIT, data::LIMIT + 1] {
                block["padding"] = Value::String("x".repeat(size - overhead));
                let mut blocks = Vec::new();
                if index != 0 {
                    blocks.push(json!({"transactions": []}));
                }
                blocks.push(block.clone());

                let history = json!({"ledger": {}, "blocks": blocks});
                let result = History::checked(&history);
                if size <= data::LIMIT {
                    assert!(result.is_ok());
                } else {
                    assert!(
                        result
                            .err()
                            .is_some_and(|error| error.is::<data::StateLimit>())
                    );
                }
            }
        }
    }

    #[test]
    fn queue_budget_counts_both_arrays_and_json_escaping() {
        let pending = json!(["a", "b"]);
        let held = json!(["\"\n"]);
        let total = wire::canonical(&pending).len() + wire::canonical(&held).len();

        assert!(check_queue_bytes(&pending, Some(&held), total + 1).is_ok());
        assert!(check_queue_bytes(&pending, Some(&held), total).is_ok());
        assert!(
            check_queue_bytes(&pending, Some(&held), total - 1)
                .unwrap_err()
                .is::<data::StateLimit>()
        );

        let pending_size = wire::canonical(&pending).len();
        assert!(check_queue_bytes(&pending, None, pending_size).is_ok());
        assert!(
            check_queue_bytes(&pending, None, pending_size - 1)
                .unwrap_err()
                .is::<data::StateLimit>()
        );
    }

    #[test]
    fn structural_block_and_transaction_counts_are_inclusive() {
        let genesis = json!({"transactions": []});
        let ordinary = json!({"transactions": [{}]});
        let mut blocks = vec![ordinary; BLOCK_LIMIT];
        blocks[0] = genesis.clone();
        let mut history = json!({"ledger": {}, "blocks": blocks});
        assert!(History::checked(&history).is_ok());

        history["blocks"]
            .as_array_mut()
            .unwrap()
            .push(json!({"transactions": [{}]}));
        assert!(History::checked(&history).is_err());

        history["blocks"] = json!([]);
        assert!(History::checked(&history).is_err());

        history["blocks"] = json!([genesis, {"transactions": []}]);
        for count in [0, 1, TRANSACTION_LIMIT, TRANSACTION_LIMIT + 1] {
            history["blocks"][1]["transactions"] = Value::Array(vec![json!({}); count]);
            assert_eq!(
                History::checked(&history).is_ok(),
                (1..=TRANSACTION_LIMIT).contains(&count)
            );
        }

        history["blocks"] = json!([{"transactions": [{}]}]);
        assert!(History::checked(&history).is_err());
    }

    #[test]
    fn invalid_held_counts_are_rejected_before_admission_or_replay() {
        for count in [0, HELD_LIMIT + 1] {
            let core = json!({
                "v": 2,
                "history": {},
                "pins": {},
                "pending": [],
                "held": vec![json!({}); count]
            });
            let request = json!({"op": "submit", "record": {}});
            let expected = "invalid held record count";

            assert_eq!(check(&core, 0).unwrap_err().to_string(), expected);
            assert_eq!(
                inbox::apply(&core, &request, None, 0, None)
                    .unwrap_err()
                    .to_string(),
                expected
            );
        }
    }
}
