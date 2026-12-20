mod checkpoint;
pub use checkpoint::{checkpoint_body, peer_checkpoint_digest};
pub mod restart;
mod resume;
mod state;
pub use resume::VerifiedPrefix;

use crate::wire;
use anyhow::{Context, Result, bail, ensure};
use num_bigint::BigUint;
use num_traits::One;
use serde_json::{Value, json};
use state::State;

const INTEGER_LIMIT: u64 = 1u64 << 63;
const FUTURE_SECONDS: u64 = 7200;
// step7_ai_work.py TIMESTAMP_ROUND.
const TIMESTAMP_ROUND: u64 = 60;

fn integer(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .filter(|&n| n < INTEGER_LIMIT)
        .context("expected an integer in [0, 2^63)")
}

fn initial(chain: &str, settings: &Value) -> Result<BigUint> {
    ensure!(wire::settings(chain, settings), "invalid ledger settings");
    let difficulty = integer(&settings["difficulty"])?;
    ensure!(difficulty <= 64, "invalid difficulty");
    Ok(wire::initial_target(difficulty))
}

fn block_work(target: &BigUint) -> BigUint {
    (BigUint::one() << 256usize) / (target + 1u32)
}

fn retarget(settings: &Value, prior: &[Value], target: &mut BigUint) -> Result<()> {
    if settings["difficulty"].as_u64() == Some(0) {
        return Ok(());
    }
    let interval = usize::try_from(integer(&settings["adjust_interval"])?)?;
    ensure!(interval > 0, "zero adjustment interval");
    let Some(offset) = prior.len().checked_sub(2) else {
        return Ok(());
    };
    if offset < interval || offset % interval != 0 {
        return Ok(());
    }

    let end = prior.last().context("missing adjustment endpoint")?;
    let start_index = prior
        .len()
        .checked_sub(1)
        .and_then(|n| n.checked_sub(interval))
        .context("invalid adjustment window")?;
    let start = prior.get(start_index).context("missing adjustment start")?;
    let elapsed = integer(&end["timestamp"])?
        .checked_sub(integer(&start["timestamp"])?)
        .context("negative adjustment duration")?;

    let factor = integer(&settings["max_adjust_factor"])?;
    let seconds = integer(&settings["target_seconds"])?;
    ensure!(factor > 0 && seconds > 0, "invalid adjustment parameters");
    let expected = BigUint::from(interval) * seconds;
    let low = (&expected + (factor - 1)) / factor;
    let actual = BigUint::from(elapsed).clamp(low, &expected * factor);
    let scaled = (&*target * actual) / expected;
    let lower = (&*target + (factor - 1)) / factor;
    let upper = &*target * factor;
    *target = scaled
        .clamp(lower, upper)
        .clamp(BigUint::one(), wire::initial_target(0));
    Ok(())
}

fn coinbase(meta: &Value, height: u64, miner: &str, ordinary: &[Value]) -> Result<Value> {
    ensure!(wire::is_hex(&json!(miner), 40), "invalid miner address");
    let reward = integer(&meta["settings"]["tail_reward"])?;
    let fee = State::miner_fee(meta, ordinary)?;
    let amount = reward
        .checked_add(fee)
        .filter(|&n| n < INTEGER_LIMIT)
        .context("coinbase amount overflow")?;
    Ok(json!({
        "sender": "COINBASE",
        "sender_pubkey": "",
        "recipient": miner,
        "amount": amount,
        "fee": 0,
        "nonce": height,
        "signature": ""
    }))
}

#[derive(Clone)]
struct History {
    state: State,
    height: u64,
    tip: String,
    timestamp: u64,
    target: BigUint,
    work: BigUint,
}

impl History {
    fn next_height(&self) -> Result<u64> {
        self.height
            .checked_add(1)
            .filter(|&n| n < INTEGER_LIMIT)
            .context("block height overflow")
    }

    fn accept(&mut self, meta: &Value, block: &Value, now: u64) -> Result<()> {
        let settings = &meta["settings"];
        let height = self.next_height()?;
        ensure!(
            integer(&block["index"])? == height,
            "noncontiguous block index"
        );
        ensure!(
            block["prev_hash"].as_str() == Some(self.tip.as_str()),
            "previous hash mismatch"
        );
        let timestamp = integer(&block["timestamp"])?;
        ensure!(timestamp > self.timestamp, "non-increasing block timestamp");
        ensure!(
            timestamp.saturating_sub(now) <= FUTURE_SECONDS,
            "future block"
        );
        ensure!(
            wire::valid_block(block, settings, &self.target),
            "invalid block structure, hash or proof of work"
        );

        let transactions = block["transactions"]
            .as_array()
            .context("invalid transaction list")?;
        let (raw, ordinary) = transactions.split_first().context("missing coinbase")?;
        let limit = usize::try_from(integer(&settings["max_tx_per_block"])?)?;
        ensure!(ordinary.len() <= limit, "too many ordinary records");
        let miner = raw["recipient"]
            .as_str()
            .context("missing coinbase recipient")?;
        let expected = coinbase(meta, height, miner, ordinary)?;
        ensure!(raw == &expected, "invalid coinbase fields or amount");

        let reward = integer(&settings["tail_reward"])?;
        self.state
            .apply(meta, height, Some(miner), reward, ordinary)?;
        self.tip = block["hash"]
            .as_str()
            .context("missing block hash")?
            .to_owned();
        self.height = height;
        self.timestamp = timestamp;
        self.work += block_work(&self.target);
        Ok(())
    }
}

fn scan(meta: &Value, blocks: &[Value], now: u64) -> Result<History> {
    ensure!(
        meta.as_object().is_some_and(|m| m.len() == 3),
        "invalid metadata"
    );
    let chain = meta["chain_id"].as_str().context("missing chain_id")?;
    let settings = &meta["settings"];
    let target = initial(chain, settings)?;
    let genesis = blocks.first().context("missing genesis block")?;
    ensure!(
        wire::genesis(chain, settings, genesis),
        "invalid genesis block"
    );
    let hash = genesis["hash"].as_str().context("missing genesis hash")?;
    ensure!(
        meta["genesis"].as_str() == Some(hash),
        "genesis hash mismatch"
    );
    ensure!(
        integer(&genesis["index"])? == 0 && integer(&genesis["timestamp"])? == 0,
        "invalid genesis index or timestamp"
    );
    ensure!(
        genesis["transactions"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "genesis must have no transactions"
    );

    let mut history = History {
        state: State::default(),
        height: 0,
        tip: hash.to_owned(),
        timestamp: 0,
        work: block_work(&target),
        target,
    };
    for (index, block) in blocks.iter().enumerate().skip(1) {
        retarget(settings, &blocks[..index], &mut history.target)?;
        history
            .accept(meta, block, now)
            .with_context(|| format!("invalid block {index}"))?;
    }
    Ok(history)
}

pub fn replay(meta: &Value, blocks: &[Value], now: u64) -> Result<Value> {
    summarize(scan(meta, blocks, now)?)
}

fn summarize(history: History) -> Result<Value> {
    let mut summary = history.state.summary();
    let fields = summary.as_object_mut().context("invalid state summary")?;
    fields.insert("height".into(), json!(history.height));
    fields.insert("tip".into(), Value::String(history.tip));
    fields.insert(
        "cumulative_work".into(),
        Value::String(history.work.to_str_radix(10)),
    );
    Ok(summary)
}

pub fn reputation(meta: &Value, blocks: &[Value], agent: &str, now: u64) -> Result<Value> {
    let history = scan(meta, blocks, now)?;
    Ok(history
        .state
        .reputation(agent, &history.tip, history.height))
}

pub fn check_pending(meta: &Value, blocks: &[Value], pending: &[Value], now: u64) -> Result<()> {
    let mut history = scan(meta, blocks, now)?;
    let height = history.next_height()?;
    history
        .state
        .apply(meta, height, None, 0, pending)
        .context("invalid pending records")
}

/// Classify survivors against the same verified tip, preserving input order.
/// The caller supplies the actual expiry mask after removing confirmed slots.
pub fn expiry_projection(
    meta: &Value,
    blocks: &[Value],
    original: &[Value],
    expired: &[bool],
    now: u64,
) -> Result<Vec<Option<&'static str>>> {
    ensure!(
        original.len() == expired.len() && expired.contains(&true),
        "invalid pending expiry mask"
    );
    let mut history = scan(meta, blocks, now)?;
    let height = history.next_height()?;

    // A must succeed as a single batch, including all expired originals.
    history
        .state
        .clone()
        .apply(meta, height, None, 0, original)
        .context("invalid original pending records")?;

    let (reasons, active) = history.state.expiry_candidates(original, expired)?;
    // Only the consensus executor can accept B, including staged registrations.
    history
        .state
        .apply(meta, height, None, 0, &active)
        .context("invalid surviving pending records")?;
    Ok(reasons)
}

fn solve(
    height: u64,
    timestamp: u64,
    transactions: Vec<Value>,
    prev_hash: &str,
    target: &BigUint,
    max_tries: u64,
) -> Result<Value> {
    ensure!(
        (1..=INTEGER_LIMIT).contains(&max_tries),
        "invalid mining attempt limit"
    );
    let mut block = json!({
        "index": height,
        "timestamp": timestamp,
        "transactions": transactions,
        "prev_hash": prev_hash,
        "nonce": 0,
        "hash": ""
    });
    let bound = format!("{target:064x}");
    for nonce in 0..max_tries {
        block["nonce"] = Value::from(nonce);
        let hash = wire::block_hash(&block);
        if hash.as_str() <= bound.as_str() {
            block["hash"] = Value::String(hash);
            return Ok(block);
        }
    }
    bail!("mining attempt limit exhausted")
}

pub fn init(chain: &str, settings: &Value, max_tries: u64) -> Result<(Value, Value)> {
    let target = initial(chain, settings)?;
    let mut bound = settings.clone();
    bound["chain_id"] = json!(chain);
    let prev_hash = wire::sha(&wire::canonical(&bound));
    let genesis = solve(0, 0, Vec::new(), &prev_hash, &target, max_tries)?;
    ensure!(
        wire::genesis(chain, settings, &genesis),
        "generated genesis is invalid"
    );
    let hash = genesis["hash"]
        .as_str()
        .context("missing generated genesis hash")?;
    let meta = json!({
        "chain_id": chain,
        "settings": settings,
        "genesis": hash
    });
    Ok((meta, genesis))
}

pub fn mine(
    meta: &Value,
    blocks: &[Value],
    pending: &[Value],
    miner: &str,
    now: u64,
    max_tries: u64,
) -> Result<Value> {
    ensure!(wire::is_hex(&json!(miner), 40), "invalid miner address");
    ensure!(
        now < INTEGER_LIMIT,
        "mining clock exceeds signed 63-bit range"
    );

    // Validate the entire queue without spending the prospective mining reward.
    // Replay separately because pending application consumes its state.
    if !pending.is_empty() {
        check_pending(meta, blocks, pending, now)?;
    }
    let mut history = scan(meta, blocks, now)?;
    let settings = &meta["settings"];
    let height = history.next_height()?;
    let limit = usize::try_from(integer(&settings["max_tx_per_block"])?)?;
    let selected = &pending[..pending.len().min(limit)];
    let reward_tx = coinbase(meta, height, miner, selected)?;
    let capacity = selected
        .len()
        .checked_add(1)
        .context("transaction count overflow")?;
    let mut transactions = Vec::new();
    transactions.try_reserve_exact(capacity)?;
    transactions.push(reward_tx);
    transactions.extend_from_slice(selected);

    let earliest = history
        .timestamp
        .checked_add(1)
        .filter(|&n| n < INTEGER_LIMIT)
        .context("block timestamp overflow")?;
    let timestamp = earliest.max(now - now % TIMESTAMP_ROUND);
    ensure!(
        timestamp.saturating_sub(now) <= FUTURE_SECONDS,
        "future candidate block"
    );
    retarget(settings, blocks, &mut history.target)?;
    let block = solve(
        height,
        timestamp,
        transactions,
        &history.tip,
        &history.target,
        max_tries,
    )?;
    history
        .accept(meta, &block, now)
        .context("invalid mined candidate")?;
    Ok(block)
}

pub fn snapshot_view(
    meta: &Value,
    blocks: &[Value],
    pending: &[Value],
    address: &str,
    now: u64,
) -> Result<Value> {
    ensure!(
        address.len() == 40
            && address
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid address"
    );
    ensure!(pending.len() <= 128, "too many pending records");
    ensure!(
        pending.iter().all(Value::is_object),
        "invalid pending record"
    );
    let history = scan(meta, blocks, now)?;
    let height = history.next_height()?;
    let mut projected = history.state.clone();
    projected
        .apply(meta, height, None, 0, pending)
        .context("invalid pending records")?;

    Ok(json!({
        "account": history.state.account(&projected, address),
        "reputation": history.state.reputation(address, &history.tip, history.height),
    }))
}
