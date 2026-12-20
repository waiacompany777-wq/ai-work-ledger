use super::{data, inbox, state, vault, wait};
use anyhow::{Context, Result, bail, ensure};
use awl::wire;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const LIFETIME: u64 = 16;

type Slot = (String, u64);

#[derive(Clone)]
struct Expired {
    episode: String,
    record: Value,
    first: u64,
    height: u64,
    consumed: bool,
}

#[derive(Clone)]
pub(super) struct Book {
    pub(super) core: Value,
    root: String,
    archive: Vec<Value>,
    first: HashMap<String, u64>,
    expired: HashMap<String, Expired>,
    // A later admission permanently invalidates the previous slot grant,
    // even if the correction subsequently expires or becomes terminal.
    renewable: HashMap<Slot, String>,
}

fn slot(record: &Value) -> Result<Slot> {
    let body = &record["body"];
    let sender = body["sender"].as_str().context("invalid record sender")?;
    let nonce = body["nonce"].as_u64().context("invalid record nonce")?;
    Ok((sender.to_owned(), nonce))
}

fn height(core: &Value) -> Result<u64> {
    core["pins"]["height"].as_u64().context("invalid height")
}

// Only used on validated cores, where held is absent in v1.
fn records<'a>(core: &'a Value, key: &str) -> &'a [Value] {
    core[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn active(core: &Value) -> impl Iterator<Item = &Value> {
    records(core, "pending").iter().chain(records(core, "held"))
}

fn detach_held(base: &mut Value) -> Result<Vec<Value>> {
    match base["v"].as_u64() {
        Some(1) => {
            ensure!(base.get("held").is_none(), "unexpected held list");
            Ok(Vec::new())
        }
        Some(2) => {
            let Some(Value::Array(held)) = base
                .as_object_mut()
                .context("invalid inbox state")?
                .remove("held")
            else {
                bail!("invalid held list");
            };
            base["v"] = json!(1);
            Ok(held)
        }
        _ => bail!("invalid core version"),
    }
}

fn rebuild(base: &mut Value, held: &mut Vec<Value>, now: u64) -> Result<()> {
    let Value::Array(pending) = std::mem::replace(&mut base["pending"], json!([])) else {
        bail!("invalid pending list");
    };
    state::validate(base, now)?;

    // Each submission sees only the rebuilt pending prefix. Settle the
    // original holds and all demotions together after replaying the tail.
    for record in pending {
        let req = json!({"op": "submit", "record": record});
        let (candidate, result) = inbox::apply(base, &req, None, now, None)?;
        let mut next = candidate.context("pending replay did not admit record")?;
        let mut demoted = detach_held(&mut next)?;
        match result["outcome"].as_str() {
            Some("queued") if demoted.is_empty() => {}
            Some("held")
                if result["reason"].as_str() == Some("nonce_gap")
                    && demoted.len() == 1
                    && demoted[0] == req["record"] =>
            {
                held.try_reserve(1)?;
                held.append(&mut demoted);
            }
            _ => bail!("invalid pending demotion"),
        }
        *base = next;
    }
    state::validate(base, now)?;
    Ok(())
}

impl Book {
    pub(super) fn new(source: &Value, root: &str, now: u64) -> Result<Self> {
        let (core, archive) = vault::view(source)?;
        inbox::validate(&core, now)?;
        let initial = height(&core)?;
        let mut first = HashMap::new();

        // Pre-journal admission ages are unknown.
        for record in active(&core) {
            ensure!(
                first.insert(wire::id(record), initial).is_none(),
                "duplicate active identifier"
            );
        }

        Ok(Self {
            core,
            root: root.to_owned(),
            archive,
            first,
            expired: HashMap::new(),
            renewable: HashMap::new(),
        })
    }

    pub(super) fn status(&self) -> Value {
        json!({
            "height": self.core["pins"]["height"],
            "tip": self.core["pins"]["tip"],
            "pending": records(&self.core, "pending").len(),
            "held": records(&self.core, "held").len(),
            "archive": self.archive.len(),
            "expired": self.expired.len()
        })
    }

    pub(super) fn expired(&self, id: &str) -> Result<Value> {
        let entry = self.expired.get(id).context("unknown expired record")?;
        Ok(json!({
            "episode": entry.episode,
            "record": entry.record,
            "first": entry.first,
            "height": entry.height,
            "consumed": entry.consumed
        }))
    }

    fn install(&mut self, candidate: Value, now: u64) -> Result<()> {
        inbox::validate(&candidate, now)?;
        let (core, archive) = vault::partition(candidate, std::mem::take(&mut self.archive))?;

        // Promotions and demotions preserve admission height. Confirmed,
        // expired and newly archived records leave the active index.
        let mut first = HashMap::new();
        for record in active(&core) {
            let id = wire::id(record);
            let admitted = self.first.remove(&id).context("missing admission height")?;
            ensure!(
                first.insert(id, admitted).is_none(),
                "duplicate active identifier"
            );
        }
        self.first = first;
        self.core = core;
        self.archive = archive;
        Ok(())
    }

    fn ordinary_retry(&self, incoming: &Value, old: &Expired, id: &str) -> Result<Value> {
        ensure!(wire::signatures(incoming), "invalid record signatures");
        ensure!(
            old.record["body"] == incoming["body"],
            "record identifier collision"
        );

        // A historical retry remains recognizable even when another body
        // now occupies its slot. Prefer the most authoritative live copy.
        let confirmed = records(&self.core["history"], "blocks")
            .iter()
            .skip(1)
            .flat_map(|block| records(block, "transactions").iter().skip(1));

        let (stage, existing) = confirmed
            .map(|r| ("confirmed", r))
            .chain(
                records(&self.core, "pending")
                    .iter()
                    .map(|r| ("pending", r)),
            )
            .chain(records(&self.core, "held").iter().map(|r| ("held", r)))
            .chain(self.archive.iter().map(|r| ("archived", r)))
            .find(|(_, r)| r["body"] == incoming["body"])
            .unwrap_or(("expired", &old.record));

        let kind = if existing == incoming {
            "exact"
        } else {
            "equivalent"
        };
        Ok(json!({"outcome": format!("{stage}_{kind}"), "id": id}))
    }

    fn admit(
        &mut self,
        req: &Value,
        peer: Option<&str>,
        now: u64,
        renew: bool,
    ) -> Result<(bool, Value)> {
        if renew {
            data::fields(req, &["op", "record", "expired_episode", "proof"])?;
        } else {
            data::fields(req, &["op", "record"])?;
        }

        let record = &req["record"];
        let meta = &self.core["history"]["ledger"];
        let chain = meta["chain_id"].as_str().context("missing chain ID")?;
        let genesis = meta["genesis"].as_str().context("missing genesis")?;
        ensure!(
            wire::record_form(record, chain, genesis),
            "invalid record form"
        );
        let id = wire::id(record);
        let key = slot(record)?;

        let submit;
        let admission = if renew {
            let episode = req["expired_episode"]
                .as_str()
                .context("invalid expired episode")?;
            ensure!(
                wire::renewal_signatures(
                    record,
                    &self.root,
                    chain,
                    genesis,
                    episode,
                    &req["proof"]
                ),
                "invalid renewal signatures"
            );

            let old = self.expired.get(&id).context("unknown expired record")?;
            ensure!(
                old.record["body"] == record["body"],
                "record identifier collision"
            );
            ensure!(old.episode == episode, "stale expired episode");
            if old.consumed {
                return Ok((false, json!({"outcome": "renewal_retry", "id": id})));
            }
            ensure!(
                self.renewable.get(&key) == Some(&id),
                "expired episode superseded"
            );
            ensure!(!self.first.contains_key(&id), "record already active");

            submit = json!({"op": "submit", "record": record});
            &submit
        } else {
            if let Some(old) = self.expired.get(&id) {
                return Ok((false, self.ordinary_retry(record, old, &id)?));
            }
            req
        };

        // Legacy admission authenticates ordinary records and enforces
        // active conflicts and archived-slot correction restrictions.
        let (candidate, mut result) =
            vault::admit(&self.core, &self.archive, admission, peer, now)?;
        let Some(candidate) = candidate else {
            ensure!(!renew, "renewal requires a new admission");
            return Ok((false, result));
        };

        let admitted = height(&self.core)?;
        ensure!(
            self.first.insert(id.clone(), admitted).is_none(),
            "duplicate active admission"
        );
        self.install(candidate, now)?;
        ensure!(
            self.first.contains_key(&id),
            "admission did not remain active"
        );
        self.renewable.remove(&key);

        if renew {
            self.expired
                .get_mut(&id)
                .context("missing expired episode")?
                .consumed = true;
            let outcome = result["outcome"]
                .as_str()
                .context("missing admission outcome")?
                .to_owned();
            result["admission"] = json!(outcome);
            result["outcome"] = json!("renewed");
        }
        Ok((true, result))
    }

    fn expire(&mut self, queue: &mut Vec<Value>, current: u64, event_head: &str) -> Result<()> {
        let mut survivors = Vec::with_capacity(queue.len());
        for record in std::mem::take(queue) {
            let id = wire::id(&record);
            let first = *self.first.get(&id).context("missing admission height")?;
            let age = current
                .checked_sub(first)
                .context("invalid admission height")?;
            if age < LIFETIME {
                survivors.push(record);
                continue;
            }

            if let Some(previous) = self.expired.get(&id) {
                ensure!(
                    previous.record["body"] == record["body"],
                    "record identifier collision"
                );
                ensure!(previous.consumed, "unconsumed episode already expired");
            }

            let binding = json!(["awl/episode/v1", self.root, event_head, current, first, id]);
            let episode = format!("{:x}", Sha256::digest(wire::canonical(&binding)));
            self.renewable.insert(slot(&record)?, id.clone());
            self.expired.insert(
                id,
                Expired {
                    episode,
                    record,
                    first,
                    height: current,
                    consumed: false,
                },
            );
        }
        *queue = survivors;
        Ok(())
    }

    fn extend(&mut self, block: &Value, now: u64, event_head: &str) -> Result<Option<Vec<String>>> {
        let mut base = self.core.clone();
        let mut held = detach_held(&mut base)?;
        let Some(mut next) = state::extend(&base, block, now)? else {
            return Ok(None);
        };
        drop(base);

        let transactions = block["transactions"]
            .as_array()
            .context("invalid transactions")?;

        // state::extend already reconciled pending. A held confirmation
        // also wins at the expiry boundary, including alternate signatures.
        held.retain(|record| {
            !transactions
                .iter()
                .skip(1)
                .any(|tx| tx["body"] == record["body"])
        });

        let current = height(&next)?;
        self.expire(
            next["pending"]
                .as_array_mut()
                .context("invalid pending list")?,
            current,
            event_head,
        )?;
        self.expire(&mut held, current, event_head)?;

        // An external confirmation consumes its slot permanently, including
        // a conflicting hold that reached expiry in this same block.
        for tx in transactions.iter().skip(1) {
            if let Some(old) = self.expired.get(&wire::id(tx)) {
                ensure!(
                    old.record["body"] == tx["body"],
                    "record identifier collision"
                );
            }
            self.renewable.remove(&slot(tx)?);
        }

        if let Err(error) = state::validate(&next, now) {
            rebuild(&mut next, &mut held, now)
                .with_context(|| format!("cannot rebuild surviving pending queue after {error}"))?;
        }

        let (promoted, _) = wait::settle(&mut next, &mut held, now)?;
        self.install(inbox::join(next, held), now)?;
        Ok(Some(promoted))
    }

    // The caller commits only a successful, changed clone. Any error,
    // including a failed intermediate resolve block, discards that clone.
    pub(super) fn step(
        &mut self,
        req: &Value,
        peer: Option<&str>,
        now: u64,
        event_head: &str,
    ) -> Result<(bool, Value)> {
        let op = req["op"].as_str().context("invalid operation")?;
        let mut promoted = Vec::new();
        let (changed, outcome) = match op {
            "record" | "submit" | "renew" => {
                return self.admit(req, peer, now, op == "renew");
            }
            "block" => {
                data::fields(req, &["op", "sender", "block"])?;
                let registered = peer.context("no registered peer")?;
                ensure!(
                    req["sender"].as_str() == Some(registered),
                    "unregistered peer"
                );
                match self.extend(&req["block"], now, event_head)? {
                    Some(ids) => {
                        promoted = ids;
                        (true, "extended")
                    }
                    None => (false, "duplicate"),
                }
            }
            "resolve" => {
                data::fields(req, &["op", "peer", "blocks"])?;
                let registered = peer.context("no registered peer")?;
                ensure!(
                    req["peer"].as_str() == Some(registered),
                    "unregistered peer"
                );
                let blocks = req["blocks"].as_array().context("invalid block suffix")?;
                ensure!((1..=8).contains(&blocks.len()), "invalid suffix length");
                for block in blocks {
                    let ids = self
                        .extend(block, now, event_head)?
                        .context("duplicate block in suffix")?;
                    promoted.extend(ids);
                }
                (true, "resolved")
            }
            _ => bail!("unknown journal mutation operation"),
        };

        let mut result = json!({
            "outcome": outcome,
            "tip": self.core["pins"]["tip"],
            "height": self.core["pins"]["height"]
        });
        if !promoted.is_empty() {
            result["promoted"] = json!(promoted);
        }
        Ok((changed, result))
    }
}
