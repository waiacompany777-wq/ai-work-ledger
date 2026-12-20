use super::*;

const ACTIVE_LIFETIME: u64 = 16;
const MAX_REQUEUE: usize = 128 + 16 + 8 * 128;

enum Requeue {
    Admitted,
    Inactive,
    Deferred,
}

// Each admission removes one candidate and restores survivor priority.
// A complete pass without an admission leaves only unresolved dependencies.
fn retry_deferred<T>(
    remaining: &mut Vec<T>,
    mut attempt: impl FnMut(&T) -> Result<Requeue>,
) -> Result<()> {
    let n = remaining.len();
    ensure!(n <= MAX_REQUEUE, "too many reorganization candidates");
    let mut budget = n * (n + 1) / 2;
    let mut index = 0;
    while index < remaining.len() {
        budget = budget
            .checked_sub(1)
            .context("requeue attempt limit exceeded")?;
        match attempt(&remaining[index])? {
            Requeue::Deferred => index += 1,
            Requeue::Inactive => {
                remaining.remove(index);
            }
            Requeue::Admitted => {
                remaining.remove(index);
                index = 0;
            }
        }
    }
    Ok(())
}

#[test]
fn requeue_restarts_in_order_and_stops_without_progress() {
    let mut remaining = vec![0, 1, 2, 3, 4];
    let mut attempts = Vec::new();
    let mut funded = false;
    retry_deferred(&mut remaining, |&item| {
        attempts.push(item);
        Ok(match item {
            0 if funded => Requeue::Admitted,
            1 => Requeue::Inactive,
            2 => {
                funded = true;
                Requeue::Admitted
            }
            _ => Requeue::Deferred,
        })
    })
    .unwrap();
    assert_eq!(attempts, [0, 1, 2, 0, 3, 4]);
    assert_eq!(remaining, [3, 4]);

    let mut reverse = vec![1, 2, 3, 4];
    let mut next = 4;
    let mut count = 0;
    retry_deferred(&mut reverse, |&item| {
        count += 1;
        if item == next {
            next -= 1;
            Ok(Requeue::Admitted)
        } else {
            Ok(Requeue::Deferred)
        }
    })
    .unwrap();
    assert!(reverse.is_empty());
    assert_eq!(count, 10);
}

fn hard_limit(error: &anyhow::Error) -> bool {
    error.is::<data::QueueLimit>() || error.is::<data::StateLimit>()
}

fn expiry_dependency(error: &anyhow::Error) -> bool {
    !hard_limit(error)
        && !error.is::<std::collections::TryReserveError>()
        && matches!(
            error.root_cause().to_string().as_str(),
            "incorrect sender nonce" | "insufficient balance"
        )
}

fn detach_holds(base: &mut Value) -> Result<Vec<Value>> {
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
            ensure!((1..=16).contains(&held.len()), "invalid held record count");
            base["v"] = json!(1);
            Ok(held)
        }
        _ => bail!("invalid inbox version"),
    }
}

// Only orphans enter the vault's new-submission policy. Keep admission
// and ordinary execution intact, but use checked settlement for this fork.
pub(super) fn reorg_submit(
    core: &Value,
    req: &Value,
    peer: Option<&str>,
    now: u64,
    occupied: Option<bool>,
) -> Result<(Option<Value>, Value)> {
    ensure!(
        req["op"].as_str() == Some("submit"),
        "expected orphan submission"
    );
    let incoming = &req["record"];
    let mut base = core.clone();
    let mut held = detach_holds(&mut base)?;
    let result = match wait::admission(&base, &held, incoming, true, occupied)? {
        wait::Admission::Ordinary => {
            let ordinary = json!({"op": "record", "record": incoming});
            let (candidate, result) = change::apply(&base, &ordinary, peer, now)?;
            base = candidate.context("unexpected duplicate orphan")?;
            result
        }
        wait::Admission::Wait(reason) => {
            held.try_reserve(1)?;
            held.push(incoming.clone());
            json!({"outcome": "held", "id": wire::id(incoming), "reason": reason})
        }
        wait::Admission::Duplicate(_) => bail!("unexpected duplicate orphan"),
    };
    wait::settle_reorg(&mut base, &mut held, now)?;
    if result["outcome"].as_str() == Some("held") {
        ensure!(
            held.last() == Some(incoming),
            "new orphan did not remain held"
        );
    }
    Ok((Some(inbox::join(base, held)), result))
}

// Only validated, non-genesis blocks enter this function. The first
// transaction of each block is the reward and has no sender slot.
fn remember_blocks<'a>(
    first: &mut HashMap<String, u64>,
    blocks: &'a [Value],
) -> Result<HashMap<Slot, &'a Value>> {
    let mut confirmed = HashMap::new();
    for block in blocks {
        let inclusion = block["index"].as_u64().context("invalid block height")?;
        let transactions = block["transactions"]
            .as_array()
            .context("invalid transactions")?;
        for record in transactions.iter().skip(1) {
            first.entry(wire::id(record)).or_insert(inclusion);
            ensure!(
                confirmed.insert(slot(record)?, record).is_none(),
                "duplicate confirmed sender slot"
            );
        }
    }
    Ok(confirmed)
}

// Replay the surviving pending prefix independently of the original
// holds. A nonce gap can arise when an earlier admission expires.
fn rebuild_pending(base: &mut Value, held: &mut Vec<Value>, now: u64) -> Result<()> {
    let Value::Array(pending) = std::mem::replace(&mut base["pending"], json!([])) else {
        bail!("invalid pending list");
    };
    state::validate(base, now)?;

    for record in pending {
        let mut req = json!({"op": "submit"});
        req["record"] = record;
        let (candidate, result) = inbox::apply(base, &req, None, now, None)?;
        let mut next = candidate.context("pending replay did not admit record")?;

        match result["outcome"].as_str() {
            Some("queued") => {
                ensure!(
                    next["v"].as_u64() == Some(1) && next.get("held").is_none(),
                    "unexpected held records during pending replay"
                );
            }
            Some("held") if result["reason"].as_str() == Some("nonce_gap") => {
                ensure!(
                    next["v"].as_u64() == Some(2),
                    "invalid pending demotion version"
                );
                let Some(Value::Array(mut demoted)) = next
                    .as_object_mut()
                    .context("invalid pending replay state")?
                    .remove("held")
                else {
                    bail!("missing demoted record");
                };
                ensure!(
                    demoted.len() == 1 && demoted[0] == req["record"],
                    "unexpected pending demotion"
                );
                next["v"] = json!(1);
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
    fn reconcile_suspended(
        &mut self,
        confirmed: &HashMap<Slot, &Value>,
        event_head: &str,
    ) -> Result<()> {
        if self.suspended.is_empty() {
            return Ok(());
        }
        for winner in confirmed.values() {
            if let Some((original, _)) = self.suspended.get(&wire::id(winner)) {
                ensure!(
                    original["body"] == winner["body"],
                    "record identifier collision"
                );
            }
        }

        for (id, (record, reason)) in std::mem::take(&mut self.suspended) {
            let key = slot(&record)?;
            ensure!(
                self.intent.get(&key) == Some(&id) && !self.renewable.contains_key(&key),
                "invalid suspended sender assignment"
            );
            let first = *self.first.get(&id).context("missing admission height")?;
            let age = self
                .life
                .checked_sub(first)
                .context("invalid admission height")?;
            if let Some(winner) = confirmed.get(&key) {
                let same = winner["body"] == record["body"];
                ensure!(
                    same == (wire::id(winner) == id),
                    "record identifier collision"
                );
                let terminal = if same {
                    "confirmed_after_suspension"
                } else {
                    "superseded_after_suspension"
                };
                // Keep the signed original permanently excluded even if the
                // winning confirmation itself becomes an orphan later.
                ensure!(
                    self.conflicts
                        .insert(id, (record, terminal.to_owned()))
                        .is_none(),
                    "duplicate suspended terminal record"
                );
            } else if age >= LIFETIME {
                self.expire_one(&record, event_head)?;
            } else {
                self.suspended.insert(id, (record, reason));
            }
        }
        Ok(())
    }

    // Reconstruct A from the untouched previous queue. The current
    // expiration map alone cannot distinguish a consumed older episode
    // from an expiration caused by this extension.
    fn suspend_stranded(&mut self, next: &mut Value, block: &Value, now: u64) -> Result<()> {
        let confirmed = records(block, "transactions")
            .iter()
            .skip(1)
            .map(slot)
            .collect::<Result<std::collections::HashSet<_>>>()?;
        let previous = records(&self.core, "pending");
        let mut original = Vec::new();
        let mut expired = Vec::new();
        original.try_reserve(previous.len())?;
        expired.try_reserve(previous.len())?;
        let mut survivors = records(next, "pending").iter();
        for record in previous {
            let key = slot(record)?;
            if confirmed.contains(&key) {
                continue;
            }
            let id = wire::id(record);
            let first = *self.first.get(&id).context("missing admission height")?;
            let age = self
                .life
                .checked_sub(first)
                .context("invalid admission height")?;
            let due = age >= LIFETIME;
            if due {
                let entry = self
                    .expired
                    .get(&id)
                    .context("missing pending expiration")?;
                ensure!(
                    !entry.consumed
                        && entry.first == first
                        && entry.height == self.life
                        && entry.record == *record
                        && self.renewable.get(&key) == Some(&id),
                    "inconsistent pending expiration"
                );
            } else {
                ensure!(
                    survivors.next() == Some(record),
                    "pending survivor mismatch"
                );
                ensure!(
                    self.expired
                        .get(&id)
                        .is_none_or(|old| { old.consumed && old.record["body"] == record["body"] }),
                    "invalid pending expiration history"
                );
            }
            original.push(record.clone());
            expired.push(due);
        }
        ensure!(survivors.next().is_none(), "unexpected pending survivor");
        ensure!(
            expired.contains(&true),
            "no pending expiration in extension"
        );

        let history = &next["history"];
        let blocks = history["blocks"].as_array().context("invalid block list")?;
        let projection =
            awl::ledger::expiry_projection(&history["ledger"], blocks, &original, &expired, now)?;
        ensure!(
            projection.len() == original.len(),
            "invalid expiry projection length"
        );
        let mut pending = Vec::new();
        pending.try_reserve(original.len())?;
        let before = self.suspended.len();
        for ((record, due), reason) in original.into_iter().zip(expired).zip(projection) {
            if due {
                ensure!(reason.is_none(), "expired record cannot be suspended");
            } else if let Some(reason) = reason {
                ensure!(
                    matches!(reason, "suspended_nonce" | "suspended_funds"),
                    "invalid expiry projection reason"
                );
                let id = wire::id(&record);
                ensure!(
                    self.suspended.insert(id, (record, reason)).is_none(),
                    "duplicate suspended record"
                );
            } else {
                pending.push(record);
            }
        }
        ensure!(self.suspended.len() > before, "no proven expiry dependency");
        next["pending"] = Value::Array(pending);
        state::validate(next, now)?;
        Ok(())
    }

    // The caller owns a disposable Book clone. In particular, an error
    // after expiration or a partial replay must discard the entire clone.
    fn transition_survivors(
        &mut self,
        next: &Value,
        added_from: usize,
        replacing: bool,
        event_head: &str,
    ) -> Result<(Vec<Value>, Vec<Value>)> {
        let blocks = next["history"]["blocks"]
            .as_array()
            .context("invalid candidate block list")?;
        ensure!(
            added_from > 0 && added_from < blocks.len(),
            "invalid added block range"
        );

        if replacing {
            // An original may occur on both tails at different heights.
            // Record the old inclusion before observing the winning tail.
            let old = self.core["history"]["blocks"]
                .as_array()
                .context("invalid current block list")?;
            ensure!(added_from < old.len(), "invalid removed block range");
            remember_blocks(&mut self.first, &old[added_from..])?;
        }

        let confirmed = remember_blocks(&mut self.first, &blocks[added_from..])?;
        self.life = self.life.max(height(next)?);
        self.reconcile_suspended(&confirmed, event_head)?;

        let mut pending = Vec::new();
        let mut held = Vec::new();
        let mut due = Vec::new();

        for (name, survivors) in [("pending", &mut pending), ("held", &mut held)] {
            for record in records(&self.core, name) {
                let id = wire::id(record);
                let key = slot(record)?;
                let first = *self.first.get(&id).context("missing admission height")?;
                let age = self
                    .life
                    .checked_sub(first)
                    .context("invalid admission height")?;

                if replacing {
                    // Only authenticated members of the old active queues
                    // inherit eligibility, including a consumed renewal.
                    ensure!(
                        self.intent.get(&key) == Some(&id),
                        "inconsistent active sender assignment"
                    );
                    ensure!(
                        !self.conflicts.contains_key(&id),
                        "inactive record in active queue"
                    );
                    if let Some(old) = self.expired.get(&id) {
                        ensure!(
                            old.record["body"] == record["body"],
                            "record identifier collision"
                        );
                        ensure!(old.consumed, "unconsumed expiration in active queue");
                    }
                    ensure!(
                        matches!(
                            wait::archived(&self.core, &self.archive, record)?,
                            wait::ArchiveMatch::Free
                                | wait::ArchiveMatch::Occupied { same_kind: true }
                        ),
                        "invalid active archive assignment"
                    );
                }

                // Preserve the priority of an existing admission even if
                // it expires or becomes inactive during this transition.
                let assigned = self.intent.entry(key.clone()).or_insert_with(|| id.clone());
                ensure!(assigned == &id, "inconsistent active sender assignment");

                if let Some(other) = confirmed.get(&key) {
                    let same = other["body"] == record["body"];
                    ensure!(
                        same == (wire::id(other) == id),
                        "record identifier collision"
                    );
                    if same {
                        continue;
                    }
                    ensure!(
                        replacing || name != "pending",
                        "block conflicts with pending sender and nonce"
                    );
                }

                if age >= ACTIVE_LIFETIME {
                    due.push(record.clone());
                } else {
                    survivors.push(record.clone());
                }
            }
        }

        for record in due {
            self.expire_one(&record, event_head)?;
        }

        // Confirmation also invalidates a grant created at this very
        // boundary for a different body occupying the same sender slot.
        for key in confirmed.keys() {
            self.renewable.remove(key);
        }

        Ok((pending, held))
    }

    pub(super) fn extend(&mut self, block: &Value, now: u64, event_head: &str) -> Result<bool> {
        ensure!(block.is_object(), "expected a single block object");
        let blocks = self.core["history"]["blocks"]
            .as_array()
            .context("invalid current block list")?;
        if blocks.iter().any(|existing| existing == block) {
            return Ok(false);
        }

        let added_from = blocks.len();
        ensure!(added_from < 1025, "block limit reached");
        let expected = height(&self.core)?
            .checked_add(1)
            .context("height overflow")?;
        ensure!(
            block["index"].as_u64() == Some(expected),
            "block is not an immediate extension"
        );

        let mut next = json!({"v": 1, "pending": []});
        next["history"] = self.core["history"].clone();
        next["history"]["blocks"]
            .as_array_mut()
            .context("invalid block list")?
            .push(block.clone());

        let head = state::head(&next["history"], now)?;
        next["pins"] = data::pins(&head);
        ensure!(height(&next)? == expected, "unexpected extension height");

        let (pending, mut held) =
            self.transition_survivors(&next, added_from, false, event_head)?;
        next["pending"] = Value::Array(pending);

        if let Err(error) = state::validate(&next, now) {
            if hard_limit(&error) || records(&next, "pending").is_empty() {
                return Err(error);
            }
            // A successful legacy rebuild, including nonce-gap demotion,
            // takes precedence. Its partial queue and holds never enter B.
            let mut rebuilt = next.clone();
            let mut rebuilt_held = held.clone();
            match rebuild_pending(&mut rebuilt, &mut rebuilt_held, now) {
                Ok(()) => {
                    next = rebuilt;
                    held = rebuilt_held;
                }
                Err(rejection) => {
                    if !expiry_dependency(&error) || !expiry_dependency(&rejection) {
                        return Err(rejection.context(format!(
                            "cannot rebuild surviving pending queue after {error}"
                        )));
                    }
                    drop(rebuilt);
                    drop(rebuilt_held);
                    self.suspend_stranded(&mut next, block, now)?;
                }
            }
        }

        // A conflicting confirmation can make a hold terminal. Settlement
        // and install retain that original without repartitioning the
        // historical archive against the new evidence.
        wait::settle(&mut next, &mut held, now)?;
        self.install(inbox::join(next, held), now)?;
        Ok(true)
    }

    // Reproduce the rejection against the untouched admission base. Only
    // nonce and balance dependencies can be repaired by another admission.
    fn transition_conflict(
        &self,
        record: &Value,
        now: u64,
        error: anyhow::Error,
    ) -> Result<Requeue> {
        if hard_limit(&error) || error.is::<std::collections::TryReserveError>() {
            return Err(error);
        }
        let cause = error.root_cause().to_string();
        let occupied = if self.archive.is_empty() {
            None
        } else {
            match wait::archived(&self.core, &self.archive, record)? {
                wait::ArchiveMatch::Free => None,
                wait::ArchiveMatch::Duplicate(_) => return Err(error),
                wait::ArchiveMatch::Occupied { same_kind } => Some(same_kind),
            }
        };

        match wait::admission(
            &self.core,
            records(&self.core, "held"),
            record,
            true,
            occupied,
        ) {
            Err(rejection) => {
                if rejection.root_cause().to_string() != cause {
                    return Err(rejection.context(error));
                }
                return match cause.as_str() {
                    "conflicting sender and nonce"
                    | "invalid held record"
                    | "invalid archived slot correction" => Ok(Requeue::Inactive),
                    _ => Err(error),
                };
            }
            Ok(wait::Admission::Ordinary) => {}
            Ok(wait::Admission::Duplicate(_) | wait::Admission::Wait(_)) => return Err(error),
        }

        // The vault can mask a resource limit as a wrong-kind correction.
        // Verify the underlying submission before accepting that diagnosis.
        if occupied == Some(false) && cause == "invalid archived slot correction" {
            let req = json!({"op": "submit", "record": record});
            let (candidate, _) = reorg_submit(&self.core, &req, None, now, occupied)?;
            self.check_candidate(
                &candidate.context("unexpected archived slot duplicate")?,
                now,
            )?;
            return Ok(Requeue::Inactive);
        }

        let history = &self.core["history"];
        let blocks = history["blocks"].as_array().context("invalid block list")?;
        let mut pending = records(&self.core, "pending").to_vec();
        pending.try_reserve(1)?;
        pending.push(record.clone());
        ensure!(
            state::capacity(&pending),
            data::QueueLimit("pending capacity exceeded")
        );
        self.check_reserved(&pending, self.core.get("held"))?;
        let Err(rejection) = awl::ledger::check_pending(&history["ledger"], blocks, &pending, now)
        else {
            return Err(error);
        };
        if rejection.root_cause().to_string() != cause {
            return Err(rejection.context(error));
        }
        Self::ledger_rejection(error, occupied != Some(false))
    }

    fn ledger_rejection(error: anyhow::Error, retryable: bool) -> Result<Requeue> {
        if hard_limit(&error) || error.is::<std::collections::TryReserveError>() {
            return Err(error);
        }
        match error.root_cause().to_string().as_str() {
            "incorrect sender nonce" | "insufficient balance" if retryable => Ok(Requeue::Deferred),
            "incorrect sender nonce"
            | "insufficient balance"
            | "address already registered"
            | "owner not previously registered"
            | "agent not previously registered to sender"
            | "agent already revoked"
            | "revoked agent"
            | "agent not previously registered"
            | "duplicate output claim"
            | "attester not previously registered"
            | "work not previously recorded"
            | "self attestation"
            | "duplicate attestation"
            | "agent must transfer to owner"
            | "agent cannot pay a miner tip" => Ok(Requeue::Inactive),
            _ => Err(error),
        }
    }

    // This disposable trial contains an authenticated, non-holdable
    // survivor. Replay it directly without creating a new admission.
    fn replay_ordinary(&mut self, record: &Value, now: u64) -> Result<Requeue> {
        ensure!(!wait::holdable(record)?, "expected ordinary survivor");
        let mut base = self.core.take();
        let mut held = detach_holds(&mut base)?;
        let pending = base["pending"]
            .as_array_mut()
            .context("invalid pending list")?;
        pending.try_reserve(1)?;
        pending.push(record.clone());
        ensure!(
            state::capacity(pending),
            data::QueueLimit("pending capacity exceeded")
        );
        self.check_reserved(pending, None)?;
        if let Err(error) = state::validate(&base, now) {
            return Self::ledger_rejection(error, true);
        }
        wait::settle_reorg(&mut base, &mut held, now)?;
        self.install(inbox::join(base, held), now)?;
        Ok(Requeue::Admitted)
    }

    fn transition_requeue(&mut self, record: &Value, orphan: bool, now: u64) -> Result<Requeue> {
        let id = wire::id(record);
        let key = slot(record)?;
        // transition_survivors recorded both tails before reconciliation.
        let first = *self.first.get(&id).context("missing admission height")?;
        let age = self
            .life
            .checked_sub(first)
            .context("invalid admission height")?;

        if let Some(previous) = self
            .suspended
            .get(&id)
            .map(|(original, _)| original)
            .or_else(|| self.conflicts.get(&id).map(|(original, _)| original))
        {
            ensure!(
                previous["body"] == record["body"],
                "record identifier collision"
            );
            ensure!(orphan, "inactive record in active queue");
            return Ok(Requeue::Inactive);
        }

        if self
            .archive
            .iter()
            .any(|previous| previous["body"] == record["body"])
        {
            ensure!(orphan, "archived record in active queue");
            return Ok(Requeue::Inactive);
        }

        if orphan {
            // An orphan cannot consume or invalidate a fresh local grant.
            // Only explicit renewal with the current proof may use it.
            if self.renewable.get(&key) == Some(&id) {
                let old = self.expired.get(&id).context("missing renewable episode")?;
                ensure!(
                    !old.consumed && old.record["body"] == record["body"],
                    "invalid renewable orphan"
                );
                return Ok(Requeue::Inactive);
            }
            // A previously consumed episode is evidence of a historical
            // expiration too. Only a still-active explicit renewal may
            // pass through reconciliation under its existing assignment.
            let reason = if self.expired.contains_key(&id) {
                Some("expired")
            } else if self.intent.get(&key).is_some_and(|other| other != &id) {
                Some("conflict")
            } else if age >= ACTIVE_LIFETIME {
                Some("aged_orphan")
            } else {
                None
            };
            if let Some(reason) = reason {
                self.conflicts
                    .insert(id, (record.clone(), reason.to_owned()));
                return Ok(Requeue::Inactive);
            }
        } else {
            ensure!(age < ACTIVE_LIFETIME, "unexpired survivor required");
            ensure!(
                self.expired.get(&id).is_none_or(|old| old.consumed),
                "unconsumed expiration in active queue"
            );
            ensure!(
                self.intent.get(&key) == Some(&id),
                "inconsistent active sender assignment"
            );
        }

        let mut trial = self.clone();
        let outcome = if orphan {
            match trial.queue(record, now) {
                Ok(_) => {
                    // Promotion may move an original between queues. Losing
                    // one to quarantine invalidates the entire orphan trial.
                    if active(&self.core).all(|old| {
                        active(&trial.core).any(|current| {
                            current["body"] == old["body"] && wire::id(current) == wire::id(old)
                        })
                    }) {
                        Requeue::Admitted
                    } else {
                        Requeue::Inactive
                    }
                }
                Err(error) => self.transition_conflict(record, now, error)?,
            }
        } else {
            trial.replay_ordinary(record, now)?
        };
        match outcome {
            Requeue::Admitted => {
                ensure!(
                    active(&trial.core).any(|current| {
                        current["body"] == record["body"] && wire::id(current) == id
                    }),
                    "replayed admission did not remain active"
                );
                if orphan {
                    trial.renewable.remove(&key);
                    trial.intent.insert(key, id);
                }
                *self = trial;
            }
            Requeue::Inactive => {
                self.conflicts
                    .insert(id, (record.clone(), "conflict".to_owned()));
            }
            Requeue::Deferred => {}
        }
        Ok(outcome)
    }

    pub(super) fn replace(&mut self, req: &Value, now: u64, event_head: &str) -> Result<Value> {
        let (mut next, orphans) = branch::candidate(&self.core, req, now)?;
        let head = state::head(&next["history"], now)?;
        next["pins"] = data::pins(&head);
        ensure!(
            next["v"].as_u64() == Some(1)
                && next["pending"].as_array().is_some_and(Vec::is_empty)
                && next.get("held").is_none(),
            "expected empty branch admission base"
        );
        state::validate(&next, now)?;

        let fork = req["fork_height"].as_u64().context("invalid fork height")?;
        let added_from = usize::try_from(fork)?
            .checked_add(1)
            .context("fork height overflow")?;
        let conflicts_before = self.conflicts.len();
        let (pending, held) = self.transition_survivors(&next, added_from, true, event_head)?;

        // Reconcile directly on the validated winner. No intermediate
        // losing prefix may determine eligibility or consume a grant.
        self.install(next, now)?;

        let count = pending.len() + held.len() + orphans.len();
        ensure!(count <= MAX_REQUEUE, "too many reorganization candidates");
        let mut remaining = Vec::new();
        remaining.try_reserve(count)?;
        let mut waiting = Vec::new();
        waiting.try_reserve(pending.len() + held.len())?;
        let mut retry_survivors = false;

        // Project pending in its original order. A singleton settlement
        // executes a ready holdable or preserves it for the combined pass.
        // Neither path applies the vault's initial nonce-gap restriction.
        for record in pending {
            if wait::holdable(&record)? {
                let mut single = vec![record];
                retry_survivors |= wait::settle_reorg(&mut self.core, &mut single, now)?;
                self.check_reserved(records(&self.core, "pending"), self.core.get("held"))?;
                waiting.append(&mut single);
            } else {
                match self.transition_requeue(&record, false, now)? {
                    Requeue::Admitted => retry_survivors = true,
                    Requeue::Deferred => remaining.push((record, false)),
                    Requeue::Inactive => {}
                }
            }
        }

        // Demoted pending precedes the original holds. Partition uses the
        // final Index classification, not a failed balance projection.
        waiting.extend(held);
        let mut base = self.core.take();
        retry_survivors |= wait::settle_reorg(&mut base, &mut waiting, now)?;
        self.install(inbox::join(base, waiting), now)?;

        remaining.extend(orphans.into_iter().map(|(record, _)| (record, true)));
        let mut recovered = 0usize;
        retry_deferred(&mut remaining, |(record, orphan)| {
            // Without an intervening admission the initial failed survivor
            // projections already constitute this pass over the prefix.
            if !*orphan && !retry_survivors {
                return Ok(Requeue::Deferred);
            }
            let outcome = self.transition_requeue(record, *orphan, now)?;
            if matches!(outcome, Requeue::Admitted) {
                retry_survivors = true;
                if *orphan {
                    recovered += 1;
                }
            }
            Ok(outcome)
        })?;

        for (record, _) in remaining {
            let id = wire::id(&record);
            ensure!(
                self.conflicts
                    .insert(id, (record, "conflict".to_owned()))
                    .is_none(),
                "duplicate unresolved record"
            );
        }

        self.check(now)?;
        let conflicts = self
            .conflicts
            .len()
            .checked_sub(conflicts_before)
            .context("lost retained conflicts")?;

        Ok(json!({
            "outcome": "reorganized",
            "recovered": recovered,
            "conflicts": conflicts,
            "height": self.core["pins"]["height"],
            "tip": self.core["pins"]["tip"],
            "life": self.life
        }))
    }
}
