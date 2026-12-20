mod branch;
mod state;
mod transition;

#[allow(dead_code)]
#[path = "../change.rs"]
mod change;
#[allow(dead_code)]
#[path = "../inbox.rs"]
mod inbox;
#[allow(dead_code)]
#[path = "../wait.rs"]
mod wait;

use super::{data, vault};
use anyhow::{Context, Result, bail, ensure};
use awl::wire;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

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
struct ReorgReceipt {
    request: Value,
    event_head: String,
    result: Value,
}

struct Retained<'a> {
    record: &'a Value,
    first: u64,
    kind: &'static str,
    reason: &'a str,
}

#[derive(Clone)]
pub(super) struct Book {
    pub(super) core: Value,
    root: String,
    life: u64,
    archive: Vec<Value>,
    first: HashMap<String, u64>,
    expired: HashMap<String, Expired>,
    suspended: BTreeMap<String, (Value, &'static str)>,
    renewable: HashMap<Slot, String>,
    conflicts: HashMap<String, (Value, String)>,
    intent: HashMap<Slot, String>,
    receipts: HashMap<String, ReorgReceipt>,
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

fn records<'a>(core: &'a Value, key: &str) -> &'a [Value] {
    core[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn active(core: &Value) -> impl Iterator<Item = &Value> {
    records(core, "pending").iter().chain(records(core, "held"))
}

fn require_peer(value: &Value, peer: Option<&str>) -> Result<()> {
    let registered = peer.context("no registered peer")?;
    ensure!(value.as_str() == Some(registered), "unregistered peer");
    Ok(())
}

impl Book {
    pub(super) fn new(source: &Value, root: &str, now: u64) -> Result<Self> {
        // The journal validates the legacy seed before deriving its active view.
        let (core, archive) = vault::view(source)?;
        state::check(&core, now)?;
        let initial = height(&core)?;
        let mut first = HashMap::new();
        let mut intent = HashMap::new();

        // A confirmed seed transaction has a known inclusion height.
        // It does not establish a local admission intent.
        for (index, block) in records(&core["history"], "blocks")
            .iter()
            .enumerate()
            .skip(1)
        {
            let included = u64::try_from(index)?;
            for record in records(block, "transactions").iter().skip(1) {
                ensure!(
                    first.insert(wire::id(record), included).is_none(),
                    "duplicate confirmed identifier"
                );
            }
        }

        // Earlier admission heights are unknown for the seed queues.
        // A surviving active correction takes precedence over its archive.
        for record in archive.iter().chain(active(&core)) {
            let id = wire::id(record);
            ensure!(
                first.insert(id.clone(), initial).is_none(),
                "duplicate seed record identifier"
            );
            intent.insert(slot(record)?, id);
        }

        Ok(Self {
            core,
            root: root.to_owned(),
            life: initial,
            archive,
            first,
            expired: HashMap::new(),
            suspended: BTreeMap::new(),
            renewable: HashMap::new(),
            conflicts: HashMap::new(),
            intent,
            receipts: HashMap::new(),
        })
    }

    pub(super) fn check(&self, now: u64) -> Result<()> {
        self.check_candidate(&self.core, now)
    }

    pub(super) fn status(&self) -> Value {
        let mut status = json!({
            "height": self.core["pins"]["height"],
            "tip": self.core["pins"]["tip"],
            "pending": records(&self.core, "pending").len(),
            "held": records(&self.core, "held").len(),
            "archive": self.archive.len(),
            "expired": self.expired.len(),
            "life": self.life,
            "conflicts": self.conflicts.len()
        });
        if !self.suspended.is_empty() {
            status["suspended"] = json!(self.suspended.len());
        }
        status
    }

    pub(super) fn record_status(&self, id: &str) -> Result<Value> {
        let blocks = self.core["history"]["blocks"]
            .as_array()
            .context("missing blocks")?;
        for block in blocks.iter().skip(1) {
            let transactions = block["transactions"]
                .as_array()
                .context("missing transactions")?;
            if transactions
                .iter()
                .skip(1)
                .any(|record| wire::id(record) == id)
            {
                let height = block["index"].as_u64().context("invalid block height")?;
                return Ok(json!({"stage": "confirmed", "height": height}));
            }
        }
        let pending = self.core["pending"]
            .as_array()
            .context("missing pending records")?;
        if pending.iter().any(|record| wire::id(record) == id) {
            return Ok(json!({"stage": "pending"}));
        }
        if let Some(held) = self.core.get("held") {
            let held = held.as_array().context("invalid held records")?;
            if held.iter().any(|record| wire::id(record) == id) {
                return Ok(json!({"stage": "held"}));
            }
        }
        if let Some(entry) = self.retained_entry(id)? {
            return Ok(json!({
                "stage": "retained",
                "kind": entry.kind,
                "reason": entry.reason
            }));
        }
        if let Some(entry) = self.expired.get(id) {
            return Ok(json!({
                "stage": "expired",
                "episode": entry.episode,
                "consumed": entry.consumed
            }));
        }
        Ok(json!({"stage": "unknown"}))
    }

    fn retained_entry(&self, id: &str) -> Result<Option<Retained<'_>>> {
        let (record, kind, reason) = if let Some((record, reason)) = self.suspended.get(id) {
            (record, "suspended", *reason)
        } else if let Some(record) = self
            .archive
            .iter()
            .rev()
            .find(|record| wire::id(record) == id)
        {
            let reason = if super::wait::terminal(&self.core, record)? {
                "quarantine"
            } else {
                "dormant"
            };
            (record, "archive", reason)
        } else if let Some((record, reason)) = self.conflicts.get(id) {
            (record, "conflict", reason.as_str())
        } else {
            return Ok(None);
        };

        let first = *self.first.get(id).context("missing admission height")?;
        Ok(Some(Retained {
            record,
            first,
            kind,
            reason,
        }))
    }

    pub(super) fn retained(&self, id: &str) -> Result<Value> {
        let entry = self
            .retained_entry(id)?
            .context("unknown retained record")?;
        Ok(json!({
            "record": entry.record,
            "first": entry.first,
            "reason": entry.reason
        }))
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

    fn expire_one(&mut self, record: &Value, event_head: &str) -> Result<()> {
        let id = wire::id(record);
        let key = slot(record)?;
        let first = *self.first.get(&id).context("missing admission height")?;
        let age = self
            .life
            .checked_sub(first)
            .context("invalid admission height")?;
        ensure!(age >= LIFETIME, "record has not expired");

        if let Some(previous) = self.expired.get(&id) {
            ensure!(
                previous.record["body"] == record["body"],
                "record identifier collision"
            );
            ensure!(previous.consumed, "unconsumed episode already expired");
        }
        ensure!(
            !self.conflicts.contains_key(&id)
                && !self.archive.iter().any(|old| wire::id(old) == id),
            "inactive record cannot expire"
        );

        let binding = json!([
            "awl/episode/v1",
            self.root,
            event_head,
            self.life,
            first,
            id
        ]);
        let episode = format!("{:x}", Sha256::digest(wire::canonical(&binding)));
        self.renewable.insert(key, id.clone());
        self.expired.insert(
            id,
            Expired {
                episode,
                record: record.clone(),
                first,
                height: self.life,
                consumed: false,
            },
        );
        Ok(())
    }

    fn install(&mut self, candidate: Value, now: u64) -> Result<()> {
        self.check_candidate(&candidate, now)?;

        // Only newly terminal holds participate in partition. Historical
        // quarantine evidence can disappear without invalidating the core.
        let (core, mut retired) = vault::partition(candidate, Vec::new())?;
        self.archive.try_reserve(retired.len())?;
        self.archive.append(&mut retired);
        self.core = core;
        Ok(())
    }

    fn queue(&mut self, record: &Value, now: u64) -> Result<Value> {
        let req = json!({"op": "submit", "record": record});
        let (candidate, result) = vault::admit_with(
            &self.core,
            &self.archive,
            &req,
            None,
            now,
            transition::reorg_submit,
        )?;
        let candidate = candidate.context("record was not newly admitted")?;
        ensure!(
            matches!(result["outcome"].as_str(), Some("queued" | "held")),
            "unexpected queue outcome"
        );
        self.install(candidate, now)?;
        Ok(result)
    }

    fn ordinary_retry(&self, incoming: &Value, id: &str) -> Result<Option<Value>> {
        if let Some((original, _)) = self.suspended.get(id) {
            ensure!(
                original["body"] == incoming["body"],
                "record identifier collision"
            );
            let outcome = if original == incoming {
                "suspended_exact"
            } else {
                "suspended_equivalent"
            };
            return Ok(Some(json!({"outcome": outcome, "id": id})));
        }

        let conflict = self.conflicts.get(id);
        let expired = self.expired.get(id);

        // The shared vault admission path handles active, confirmed and
        // archived duplicates. Historical episodes and conflicts must also
        // remain recognizable when a different body now occupies the slot.
        if conflict.is_none() && expired.is_none() {
            return Ok(None);
        }

        if let Some((record, _)) = conflict {
            ensure!(
                record["body"] == incoming["body"],
                "record identifier collision"
            );
        }
        if let Some(entry) = expired {
            ensure!(
                entry.record["body"] == incoming["body"],
                "record identifier collision"
            );
        }

        let confirmed = records(&self.core["history"], "blocks")
            .iter()
            .skip(1)
            .flat_map(|block| records(block, "transactions").iter().skip(1));

        let (stage, existing) = confirmed
            .map(|record| ("confirmed", record))
            .chain(
                records(&self.core, "pending")
                    .iter()
                    .map(|record| ("pending", record)),
            )
            .chain(
                records(&self.core, "held")
                    .iter()
                    .map(|record| ("held", record)),
            )
            .chain(self.archive.iter().rev().map(|record| ("archived", record)))
            .chain(conflict.map(|(record, _)| ("conflict", record)))
            .chain(expired.map(|entry| ("expired", &entry.record)))
            .find(|(_, record)| record["body"] == incoming["body"])
            .context("missing historical record")?;

        let kind = if existing == incoming {
            "exact"
        } else {
            "equivalent"
        };
        Ok(Some(json!({
            "outcome": format!("{stage}_{kind}"),
            "id": id
        })))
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
        ensure!(wire::signatures(record), "invalid record signatures");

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
            ensure!(
                !self.conflicts.contains_key(&id)
                    && !self.archive.iter().any(|old| wire::id(old) == id),
                "inactive record cannot be renewed"
            );
            ensure!(
                !active(&self.core).any(|old| old["body"] == record["body"]),
                "record already active"
            );

            submit = json!({"op": "submit", "record": record});
            &submit
        } else {
            if let Some(result) = self.ordinary_retry(record, &id)? {
                return Ok((false, result));
            }
            req
        };

        // A consumed proof is still a retry, but no new admission may
        // take a suspended slot, including an archived correction.
        for (original, _) in self.suspended.values() {
            ensure!(slot(original)? != key, "conflicting sender and nonce");
        }

        let (candidate, mut result) = vault::admit_with(
            &self.core,
            &self.archive,
            admission,
            peer,
            now,
            inbox::apply,
        )?;
        let Some(candidate) = candidate else {
            ensure!(!renew, "renewal requires a new admission");
            return Ok((false, result));
        };

        // A permanent first-height entry must never be reset by an
        // ordinary submission, even if its original has left both queues.
        ensure!(
            renew || !self.first.contains_key(&id),
            "record already admitted"
        );
        ensure!(
            matches!(result["outcome"].as_str(), Some("queued" | "held")),
            "unexpected admission outcome"
        );
        self.install(candidate, now)?;
        ensure!(
            active(&self.core).any(|old| old["body"] == record["body"]),
            "admission did not remain active"
        );

        self.first.insert(id.clone(), self.life);
        self.intent.insert(key.clone(), id.clone());
        self.renewable.remove(&key);

        if renew {
            self.expired
                .get_mut(&id)
                .context("missing expired episode")?
                .consumed = true;
            result["admission"] = result["outcome"].take();
            result["outcome"] = json!("renewed");
        }
        Ok((true, result))
    }

    fn extend_with_promotions(
        &mut self,
        block: &Value,
        now: u64,
        event_head: &str,
        promoted: &mut Vec<String>,
    ) -> Result<bool> {
        let held: Vec<String> = records(&self.core, "held").iter().map(wire::id).collect();
        let changed = self.extend(block, now, event_head)?;
        if changed && !held.is_empty() {
            for record in records(&self.core, "pending") {
                let id = wire::id(record);
                if held.contains(&id) {
                    promoted.push(id);
                }
            }
        }
        Ok(changed)
    }

    fn reorg(
        &mut self,
        req: &Value,
        peer: Option<&str>,
        now: u64,
        event_head: &str,
        prev: &str,
    ) -> Result<(bool, Value)> {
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
        require_peer(&req["peer"], peer)?;
        let expected = req["expected_head"]
            .as_str()
            .context("invalid expected head")?;

        // Replay reconstructs this index from successful events. A retry
        // identifies the original request, including its peer and old head.
        if let Some(receipt) = self.receipts.get(expected) {
            ensure!(&receipt.request == req, "stale expected head");
            return Ok((
                false,
                json!({
                    "outcome": "reorg_retry",
                    "event_head": receipt.event_head,
                    "receipt": receipt.result,
                    "head": prev,
                    "height": self.core["pins"]["height"],
                    "tip": self.core["pins"]["tip"]
                }),
            ));
        }

        ensure!(expected == prev, "stale expected head");
        let mut result = self.replace(req, now, event_head)?;
        ensure!(
            result["outcome"].as_str() == Some("reorganized"),
            "unexpected reorganization outcome"
        );
        result["event_head"] = json!(event_head);
        self.receipts.insert(
            expected.to_owned(),
            ReorgReceipt {
                request: req.clone(),
                event_head: event_head.to_owned(),
                result: result.clone(),
            },
        );
        Ok((true, result))
    }

    // The journal commits only a successful changed clone. An error in
    // any intermediate block discards the entire candidate generation.
    pub(super) fn step(
        &mut self,
        req: &Value,
        peer: Option<&str>,
        now: u64,
        event_head: &str,
        prev: &str,
    ) -> Result<(bool, Value)> {
        let op = req["op"].as_str().context("invalid operation")?;
        let mut promoted = Vec::new();
        let (changed, outcome) = match op {
            "record" | "submit" | "renew" => {
                return self.admit(req, peer, now, op == "renew");
            }
            "block" => {
                data::fields(req, &["op", "sender", "block"])?;
                require_peer(&req["sender"], peer)?;
                if self.extend_with_promotions(&req["block"], now, event_head, &mut promoted)? {
                    (true, "extended")
                } else {
                    (false, "duplicate")
                }
            }
            "resolve" => {
                data::fields(req, &["op", "peer", "blocks"])?;
                require_peer(&req["peer"], peer)?;
                let blocks = req["blocks"].as_array().context("invalid block suffix")?;
                ensure!((1..=8).contains(&blocks.len()), "invalid suffix length");
                for block in blocks {
                    ensure!(
                        self.extend_with_promotions(block, now, event_head, &mut promoted)?,
                        "duplicate block in suffix"
                    );
                }
                (true, "resolved")
            }
            "reorg" => return self.reorg(req, peer, now, event_head, prev),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn query_book() -> Book {
        Book {
            core: json!({
                "pins": {"height": 0},
                "history": {"blocks": [{"index": 0, "transactions": []}]},
                "pending": [],
                "held": []
            }),
            root: "0".repeat(64),
            life: LIFETIME,
            archive: Vec::new(),
            first: HashMap::new(),
            expired: HashMap::new(),
            suspended: BTreeMap::new(),
            renewable: HashMap::new(),
            conflicts: HashMap::new(),
            intent: HashMap::new(),
            receipts: HashMap::new(),
        }
    }

    #[test]
    fn current_stage_precedes_historical_expiration() -> Result<()> {
        let mut book = query_book();
        let record = json!({"body": {"sender": "alice", "nonce": 1}});
        let id = wire::id(&record);
        assert_eq!(book.record_status(&id)?, json!({"stage": "unknown"}));
        assert!(book.expired(&id).is_err());
        assert!(book.retained(&id).is_err());
        book.first.insert(id.clone(), 0);
        book.expire_one(&record, &"1".repeat(64))?;
        let episode = book.expired(&id)?["episode"].clone();
        assert_eq!(
            book.record_status(&id)?,
            json!({"stage": "expired", "episode": episode, "consumed": false})
        );
        book.expired.get_mut(&id).unwrap().consumed = true;
        assert_eq!(
            book.record_status(&id)?,
            json!({"stage": "expired", "episode": episode, "consumed": true})
        );
        book.core["held"] = json!([record]);
        assert_eq!(book.record_status(&id)?, json!({"stage": "held"}));
        book.core["pending"] = json!([record]);
        assert_eq!(book.record_status(&id)?, json!({"stage": "pending"}));
        book.core["history"]["blocks"] = json!([
            {"index": 0, "transactions": []},
            {"index": 1, "transactions": [{}, record]}
        ]);
        assert_eq!(
            book.record_status(&id)?,
            json!({"stage": "confirmed", "height": 1})
        );
        assert_eq!(book.expired(&id)?["consumed"], true);
        Ok(())
    }

    #[test]
    fn retained_selection_preserves_detail_shape_and_errors() -> Result<()> {
        let mut book = query_book();
        let record = json!({"body": {"sender": "alice", "nonce": 1}});
        let id = wire::id(&record);
        book.first.insert(id.clone(), 0);
        book.expire_one(&record, &"2".repeat(64))?;
        book.conflicts
            .insert(id.clone(), (record.clone(), "replaced".into()));
        assert_eq!(
            book.record_status(&id)?,
            json!({"stage": "retained", "kind": "conflict", "reason": "replaced"})
        );
        book.archive.push(record.clone());
        book.suspended
            .insert(id.clone(), (record.clone(), "waiting"));
        assert_eq!(
            book.record_status(&id)?,
            json!({"stage": "retained", "kind": "suspended", "reason": "waiting"})
        );
        assert_eq!(
            book.retained(&id)?,
            json!({"record": record, "first": 0, "reason": "waiting"})
        );
        book.first.remove(&id);
        assert!(book.record_status(&id).is_err());
        assert!(book.retained(&id).is_err());
        book.first.insert(id.clone(), 0);
        book.suspended.remove(&id);
        // Archive classification must win over conflict, including its errors.
        match super::super::wait::terminal(&book.core, &record) {
            Ok(terminal) => {
                let reason = if terminal { "quarantine" } else { "dormant" };
                assert_eq!(
                    book.record_status(&id)?,
                    json!({"stage": "retained", "kind": "archive", "reason": reason})
                );
                assert_eq!(
                    book.retained(&id)?,
                    json!({"record": record, "first": 0, "reason": reason})
                );
            }
            Err(error) => {
                assert_eq!(
                    book.record_status(&id).unwrap_err().to_string(),
                    error.to_string()
                );
                assert_eq!(
                    book.retained(&id).unwrap_err().to_string(),
                    error.to_string()
                );
            }
        }
        Ok(())
    }
}
