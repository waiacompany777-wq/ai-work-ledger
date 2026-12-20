//! Classroom example. All actors and keys are generated in memory.
//! No key import, external transactions or persistence. Only explicit HTTP modes use loopback.

use anyhow::{Context, Result, bail, ensure};
use awl::wire::sha;
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::Private;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[path = "classroom/peers.rs"]
mod peers;
#[path = "classroom/probability.rs"]
mod probability;
#[cfg(test)]
#[path = "classroom/tests.rs"]
mod tests;

const MAX_BLOCKS: usize = 128;
const MAX_PENDING: usize = 128;
const MAX_TX: usize = 32;
const MAX_TRIALS: u64 = 65_536;
const EPOCH: u64 = 1_720_000_000;

const TX_FIELDS: &[&str] = &[
    "sender",
    "sender_pubkey",
    "recipient",
    "amount",
    "fee",
    "nonce",
    "signature",
];
const BLOCK_FIELDS: &[&str] = &[
    "index",
    "timestamp",
    "transactions",
    "prev_hash",
    "nonce",
    "hash",
];

// Python json.dumps(sort_keys=True, ensure_ascii=False), integer-only numbers.
fn encode(v: &Value) -> Result<Vec<u8>> {
    fn write(v: &Value, out: &mut Vec<u8>, depth: usize) -> Result<()> {
        ensure!(depth <= 16, "JSON depth limit");
        match v {
            Value::Object(map) => {
                ensure!(map.len() <= 4096, "object size limit");
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
                out.push(b'{');
                for (i, (key, value)) in entries.into_iter().enumerate() {
                    ensure!(key.len() <= 256, "key size limit");
                    if i != 0 {
                        out.extend_from_slice(b", ");
                    }
                    serde_json::to_writer(&mut *out, key)?;
                    out.extend_from_slice(b": ");
                    write(value, out, depth + 1)?;
                }
                out.push(b'}');
            }
            Value::Array(items) => {
                ensure!(items.len() <= 4096, "array size limit");
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i != 0 {
                        out.extend_from_slice(b", ");
                    }
                    write(item, out, depth + 1)?;
                }
                out.push(b']');
            }
            Value::Number(n) => {
                ensure!(n.is_u64() || n.is_i64(), "integer required");
                serde_json::to_writer(&mut *out, n)?;
            }
            Value::String(s) => {
                ensure!(s.len() <= 4096, "string size limit");
                serde_json::to_writer(&mut *out, s)?;
            }
            Value::Bool(_) | Value::Null => serde_json::to_writer(&mut *out, v)?,
        }
        ensure!(out.len() <= 4 * 1024 * 1024, "encoding size limit");
        Ok(())
    }
    let mut out = Vec::new();
    write(v, &mut out, 0)?;
    Ok(out)
}

fn fields(v: &Value, names: &[&str]) -> Result<()> {
    let map = v.as_object().context("object required")?;
    ensure!(
        map.len() == names.len() && names.iter().all(|k| map.contains_key(*k)),
        "missing or unknown fields"
    );
    Ok(())
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    let s = v[key]
        .as_str()
        .with_context(|| format!("{key}: string required"))?;
    ensure!(s.len() <= 256, "{key}: oversized string");
    Ok(s)
}

fn number(v: &Value, key: &str) -> Result<u64> {
    v[key]
        .as_u64()
        .with_context(|| format!("{key}: unsigned integer required"))
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    ensure!(
        s.len() <= 256 && s.is_ascii(),
        "invalid hex length or alphabet"
    );
    let mut bytes = Vec::new();
    for part in s.split_ascii_whitespace() {
        ensure!(
            part.len() % 2 == 0 && part.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid hex"
        );
        for i in (0..part.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&part[i..i + 2], 16)?);
        }
    }
    Ok(bytes)
}

fn tx_shape(t: &Value) -> Result<()> {
    fields(t, TX_FIELDS)?;
    for key in ["sender", "sender_pubkey", "recipient", "signature"] {
        text(t, key)?;
    }
    for key in ["amount", "fee", "nonce"] {
        number(t, key)?;
    }
    Ok(())
}

fn transfer_shape(t: &Value) -> Result<()> {
    tx_shape(t)?;
    ensure!(
        lower_hex(text(t, "sender")?, 40),
        "invalid sender or COINBASE"
    );
    ensure!(lower_hex(text(t, "recipient")?, 40), "invalid recipient");
    ensure!(number(t, "amount")? > 0, "positive amount required");
    let public = unhex(text(t, "sender_pubkey")?)?;
    ensure!(
        public.len() == 65 && public[0] == 4,
        "uncompressed public key required"
    );
    Ok(())
}

fn signing_bytes(t: &Value) -> Result<Vec<u8>> {
    tx_shape(t)?;
    let mut body = t.clone();
    body.as_object_mut()
        .context("transaction required")?
        .remove("signature");
    encode(&body)
}

fn tx_id(t: &Value) -> Result<String> {
    let mut data = signing_bytes(t)?;
    data.extend_from_slice(text(t, "signature")?.as_bytes());
    Ok(sha(&data))
}

struct Wallet {
    address: String,
    public_key: String,
    key: EcKey<Private>,
}

impl Wallet {
    fn new() -> Result<Self> {
        let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
        let key = EcKey::generate(&group)?;
        let mut ctx = BigNumContext::new()?;
        let public =
            key.public_key()
                .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
        ensure!(
            public.len() == 65 && public[0] == 4,
            "invalid generated point"
        );
        Ok(Self {
            address: sha(&public)[..40].to_owned(),
            public_key: hex_bytes(&public),
            key,
        })
    }

    fn pay(&self, to: &str, amount: u64, fee: u64, nonce: u64) -> Result<Value> {
        let mut tx = json!({
            "sender": self.address, "sender_pubkey": self.public_key,
            "recipient": to, "amount": amount, "fee": fee,
            "nonce": nonce, "signature": ""
        });
        self.sign_tx(&mut tx)?;
        Ok(tx)
    }

    fn sign_tx(&self, tx: &mut Value) -> Result<()> {
        transfer_shape(tx)?;
        let digest = unhex(&sha(&signing_bytes(tx)?))?;
        let signature = EcdsaSig::sign(&digest, &self.key)?;
        tx["signature"] = json!(hex_bytes(&signature.to_der()?));
        Ok(())
    }
}

fn verify_transfer(t: &Value) -> Result<()> {
    transfer_shape(t)?;
    let public = unhex(text(t, "sender_pubkey")?)?;
    ensure!(
        text(t, "sender")? == &sha(&public)[..40],
        "address/key mismatch"
    );
    let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
    let mut ctx = BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, &public, &mut ctx)?;
    let key = EcKey::from_public_key(&group, &point)?;
    key.check_key()?;
    let der = unhex(text(t, "signature")?)?;
    ensure!((8..=72).contains(&der.len()), "invalid signature size");
    let sig = EcdsaSig::from_der(&der).context("invalid signature DER")?;
    ensure!(sig.to_der()? == der, "noncanonical signature DER");
    // Python's verifier accepts both high-S and low-S signatures.
    let digest = unhex(&sha(&signing_bytes(t)?))?;
    ensure!(sig.verify(&digest, &key)?, "invalid signature");
    Ok(())
}

#[derive(Clone, PartialEq, Debug)]
struct Config {
    difficulty: u64,
    fee_mode: String,
    base_fee: u64,
    initial_reward: u64,
    halving_interval: u64,
    max_tx_per_block: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            difficulty: 1,
            fee_mode: "miner".into(),
            base_fee: 1,
            initial_reward: 50,
            halving_interval: 4,
            max_tx_per_block: 3,
        }
    }
}

impl Config {
    fn check(&self) -> Result<()> {
        ensure!(self.difficulty <= 64, "invalid difficulty");
        ensure!(
            matches!(self.fee_mode.as_str(), "miner" | "burn"),
            "invalid fee mode"
        );
        ensure!(self.halving_interval > 0, "invalid halving interval");
        ensure!(
            (1..=MAX_TX).contains(&self.max_tx_per_block),
            "invalid transaction cap"
        );
        self.limit()?;
        Ok(())
    }

    fn reward(&self, number: u64) -> u64 {
        if number == 0 || self.halving_interval == 0 {
            return 0;
        }
        let era = number / self.halving_interval;
        if era >= 64 {
            0
        } else {
            self.initial_reward >> era
        }
    }

    fn limit(&self) -> Result<u64> {
        let first = self
            .halving_interval
            .checked_sub(1)
            .context("invalid interval")?;
        let mut total = self
            .initial_reward
            .checked_mul(first)
            .context("issuance overflow")?;
        let mut reward = self.initial_reward / 2;
        while reward != 0 {
            let part = reward
                .checked_mul(self.halving_interval)
                .context("issuance overflow")?;
            total = total.checked_add(part).context("issuance overflow")?;
            reward /= 2;
        }
        Ok(total)
    }

    fn json(&self) -> Value {
        json!({
            "difficulty": self.difficulty, "fee_mode": self.fee_mode,
            "base_fee": self.base_fee, "initial_reward": self.initial_reward,
            "halving_interval": self.halving_interval,
            "max_tx_per_block": self.max_tx_per_block
        })
    }

    fn burn_fee(&self) -> u64 {
        if self.fee_mode == "burn" {
            self.base_fee
        } else {
            0
        }
    }

    fn coinbase(&self, height: u64, miner: &str, txs: &[Value]) -> Result<Value> {
        ensure!(lower_hex(miner, 40), "invalid miner");
        let mut amount = self.reward(height);
        for tx in txs {
            let tip = number(tx, "fee")?
                .checked_sub(self.burn_fee())
                .context("fee below base")?;
            amount = amount.checked_add(tip).context("coinbase overflow")?;
        }
        Ok(json!({
            "sender": "COINBASE", "sender_pubkey": "", "recipient": miner,
            "amount": amount, "fee": 0, "nonce": height, "signature": ""
        }))
    }
}

fn header(block: &Value) -> Value {
    json!({
        "index": block["index"], "timestamp": block["timestamp"],
        "transactions": block["transactions"], "prev_hash": block["prev_hash"],
        "nonce": block["nonce"]
    })
}

fn remine(block: &mut Value, difficulty: u64) -> Result<()> {
    ensure!(difficulty <= 64, "invalid difficulty");
    ensure!(block.is_object(), "block object required");
    let prefix = "0".repeat(difficulty as usize);
    let mut body = header(block);
    for nonce in 0..MAX_TRIALS {
        body["nonce"] = json!(nonce);
        let hash = sha(&encode(&body)?);
        if hash.starts_with(&prefix) {
            block["nonce"] = json!(nonce);
            block["hash"] = json!(hash);
            return Ok(());
        }
    }
    bail!("classroom proof-of-work trial limit exhausted")
}

fn make_block(index: u64, prev: &str, txs: Vec<Value>, difficulty: u64) -> Result<Value> {
    let stamp = EPOCH.checked_add(index).context("timestamp overflow")?;
    let mut block = json!({
        "index": index, "timestamp": stamp, "transactions": txs,
        "prev_hash": prev, "nonce": 0, "hash": ""
    });
    remine(&mut block, difficulty)?;
    Ok(block)
}

#[derive(Clone, Default)]
struct State {
    balances: BTreeMap<String, u64>,
    nonces: BTreeMap<String, u64>,
    minted: u64,
    burned: u64,
}

impl State {
    fn nonce(&self, sender: &str) -> u64 {
        self.nonces.get(sender).copied().unwrap_or(0)
    }

    fn credit(&mut self, recipient: &str, amount: u64) -> Result<()> {
        let balance = self.balances.entry(recipient.to_owned()).or_default();
        *balance = balance.checked_add(amount).context("balance overflow")?;
        Ok(())
    }

    fn spend(&mut self, cfg: &Config, tx: &Value, credit: bool) -> Result<()> {
        verify_transfer(tx)?;
        let sender = text(tx, "sender")?;
        let amount = number(tx, "amount")?;
        let fee = number(tx, "fee")?;
        ensure!(fee >= cfg.burn_fee(), "fee below base");
        let nonce = self.nonce(sender);
        ensure!(number(tx, "nonce")? == nonce, "wrong nonce");
        let cost = amount.checked_add(fee).context("transfer overflow")?;
        let balance = self.balances.get(sender).copied().unwrap_or(0);
        let left = balance.checked_sub(cost).context("insufficient balance")?;
        let next = nonce.checked_add(1).context("nonce overflow")?;
        self.balances.insert(sender.to_owned(), left);
        if credit {
            self.credit(text(tx, "recipient")?, amount)?;
        }
        self.nonces.insert(sender.to_owned(), next);
        Ok(())
    }

    fn supply(&self) -> Result<u64> {
        let supply = self
            .minted
            .checked_sub(self.burned)
            .context("burn exceeds issuance")?;
        let total = self
            .balances
            .values()
            .try_fold(0u64, |n, b| n.checked_add(*b))
            .context("balance sum overflow")?;
        ensure!(total == supply, "supply mismatch");
        Ok(supply)
    }
}

#[derive(Clone)]
struct Book {
    cfg: Config,
    chain: Vec<Value>,
    pending: Vec<Value>,
}

impl Book {
    fn new(cfg: Config) -> Result<Self> {
        cfg.check()?;
        let genesis = make_block(0, &"0".repeat(64), Vec::new(), cfg.difficulty)?;
        Ok(Self {
            cfg,
            chain: vec![genesis],
            pending: Vec::new(),
        })
    }

    fn confirmed(&self) -> Result<State> {
        self.cfg.check()?;
        ensure!(
            (1..=MAX_BLOCKS).contains(&self.chain.len()),
            "invalid chain length"
        );
        let mut state = State::default();
        let mut prev = "0".repeat(64);
        let prefix = "0".repeat(self.cfg.difficulty as usize);
        for (i, block) in self.chain.iter().enumerate() {
            let height = i as u64;
            fields(block, BLOCK_FIELDS)?;
            ensure!(number(block, "index")? == height, "wrong block index");
            number(block, "timestamp")?;
            number(block, "nonce")?;
            ensure!(text(block, "prev_hash")? == prev, "broken prev_hash");
            let hash = text(block, "hash")?;
            ensure!(lower_hex(hash, 64), "invalid hash format");
            let txs = block["transactions"]
                .as_array()
                .context("transaction list required")?;
            ensure!(
                txs.len() <= self.cfg.max_tx_per_block + 1,
                "transaction cap exceeded"
            );
            for tx in txs {
                tx_shape(tx)?;
            }
            ensure!(sha(&encode(&header(block))?) == hash, "block hash mismatch");
            ensure!(hash.starts_with(&prefix), "insufficient proof of work");
            prev = hash.to_owned();
            if i == 0 {
                ensure!(txs.is_empty(), "genesis must be empty");
                continue;
            }
            let (coin, ordinary) = txs.split_first().context("missing coinbase")?;
            let miner = text(coin, "recipient")?;
            let expected = self.cfg.coinbase(height, miner, ordinary)?;
            ensure!(coin == &expected, "invalid coinbase");
            state.credit(miner, number(coin, "amount")?)?;
            state.minted = state
                .minted
                .checked_add(self.cfg.reward(height))
                .context("minted overflow")?;
            for tx in ordinary {
                state.spend(&self.cfg, tx, true)?;
                state.burned = state
                    .burned
                    .checked_add(self.cfg.burn_fee())
                    .context("burned overflow")?;
            }
            state.supply()?;
        }
        ensure!(state.minted <= self.cfg.limit()?, "issuance limit exceeded");
        Ok(state)
    }

    fn replay(&self) -> Result<Value> {
        let state = self.confirmed()?;
        let supply = state.supply()?;
        Ok(json!({
            "balances": state.balances, "nonces": state.nonces,
            "minted": state.minted, "burned": state.burned, "supply": supply
        }))
    }

    fn reserved(&self, mut state: State) -> Result<State> {
        ensure!(self.pending.len() <= MAX_PENDING, "pending cap exceeded");
        for tx in &self.pending {
            // Pending receipts, including self-transfers, cannot fund new spending.
            state
                .spend(&self.cfg, tx, false)
                .context("invalid pending transaction")?;
        }
        Ok(state)
    }

    fn add(&mut self, tx: Value) -> Result<()> {
        ensure!(self.pending.len() < MAX_PENDING, "pending queue full");
        let mut state = self.reserved(self.confirmed()?)?;
        state.spend(&self.cfg, &tx, false)?;
        self.pending.push(tx);
        Ok(())
    }

    fn mine(&mut self, miner: &str) -> Result<Value> {
        ensure!(lower_hex(miner, 40), "invalid miner");
        ensure!(self.chain.len() < MAX_BLOCKS, "chain full");
        let mut state = self.confirmed()?;
        self.reserved(state.clone())?;
        let mut remaining = self.pending.clone();
        let mut selected = Vec::new();
        while !remaining.is_empty() && selected.len() < self.cfg.max_tx_per_block {
            let mut best: Option<(usize, u64)> = None;
            for (i, tx) in remaining.iter().enumerate() {
                if number(tx, "nonce")? != state.nonce(text(tx, "sender")?) {
                    continue;
                }
                let fee = number(tx, "fee")?;
                // Strict comparison preserves arrival order on equal fees.
                if best.map_or(true, |(_, old)| fee > old) {
                    best = Some((i, fee));
                }
            }
            let (index, _) = best.context("pending nonce gap")?;
            let tx = remaining.remove(index);
            state.spend(&self.cfg, &tx, true)?;
            selected.push(tx);
        }
        let height = self.chain.len() as u64;
        let coin = self.cfg.coinbase(height, miner, &selected)?;
        selected.insert(0, coin);
        let prev = text(self.chain.last().context("missing genesis")?, "hash")?;
        let block = make_block(height, prev, selected, self.cfg.difficulty)?;
        // Commit only after replaying the candidate and checking every leftover.
        let mut candidate = self.clone();
        candidate.chain.push(block.clone());
        candidate.pending = remaining;
        candidate.reserved(candidate.confirmed()?)?;
        *self = candidate;
        Ok(block)
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    if let Some(mode) = args.next() {
        ensure!(
            args.next().is_none(),
            "only one classroom option is allowed"
        );
        return match mode.to_str() {
            Some("--observe") => peers::step3_http::observe(),
            Some("--http") => peers::step3_http::run(false),
            Some("--http-interop") => peers::step3_http::run(true),
            _ => bail!("expected --http, --observe or --http-interop"),
        };
    }
    let (a, b, c) = (Wallet::new()?, Wallet::new()?, Wallet::new()?);
    let payments = [
        a.pay(&b.address, 1, 1, 0)?,
        a.pay(&c.address, 1, 20, 1)?,
        b.pay(&a.address, 1, 5, 0)?,
        c.pay(&a.address, 1, 4, 0)?,
        b.pay(&c.address, 1, 3, 1)?,
    ];
    let mut scenarios = Vec::new();
    for mode in ["miner", "burn"] {
        let cfg = Config {
            fee_mode: mode.to_owned(),
            ..Config::default()
        };
        let mut book = Book::new(cfg)?;
        for wallet in [&a, &b, &c] {
            book.mine(&wallet.address)?;
        }
        for tx in &payments {
            book.add(tx.clone())?;
        }
        // Height four halves the reward. The high-fee nonce-one transfer waits.
        book.mine(&c.address)?;
        book.mine(&c.address)?;
        book.add(a.pay(&b.address, 2, 1, 2)?)?;
        let state = book.replay()?;
        scenarios.push(json!({
            "settings": book.cfg.json(), "chain": book.chain,
            "pending": book.pending, "state": state
        }));
    }
    let peers = peers::demo()?;
    println!(
        "{}",
        json!({"scenarios": scenarios, "peers": peers,"probability":probability::demo()?,"partitions": peers::partitions()?})
    );
    Ok(())
}
