mod restart_codec;
use crate::wire;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Clone)]
pub(super) struct State {
    balances: BTreeMap<String, u64>,
    nonces: BTreeMap<String, u64>,
    humans: BTreeSet<String>,
    agents: BTreeMap<String, String>,
    revoked: BTreeMap<String, u64>,
    works: BTreeMap<String, Value>,
    outputs: BTreeMap<(String, String), BTreeSet<String>>,
    attests: BTreeMap<(String, String), bool>,
    minted: u64,
    burned: u64,
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("invalid string field {key}"))
}

fn number(value: &Value, key: &str) -> Result<u64> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .with_context(|| format!("invalid integer field {key}"))
}

fn transfer_base(meta: &Value) -> Result<u64> {
    let settings = &meta["settings"];
    if text(settings, "fee_mode")? == "burn" {
        number(settings, "base_fee")
    } else {
        Ok(0)
    }
}

impl State {
    fn owner<'a>(&'a self, address: &'a str) -> Option<&'a str> {
        if self.humans.contains(address) {
            Some(address)
        } else {
            self.agents.get(address).map(String::as_str)
        }
    }

    fn credit(&mut self, address: &str, amount: u64) -> Result<()> {
        let balance = self.balances.entry(address.to_owned()).or_default();
        *balance = balance.checked_add(amount).context("balance overflow")?;
        Ok(())
    }

    pub(super) fn miner_fee(meta: &Value, ordinary: &[Value]) -> Result<u64> {
        let base = transfer_base(meta)?;
        ordinary.iter().try_fold(0u64, |total, record| {
            let body = &record["body"];
            if text(body, "type")? != "TRANSFER" {
                return Ok(total);
            }
            let tip = number(body, "fee")?
                .checked_sub(base)
                .context("transfer fee below minimum")?;
            total.checked_add(tip).context("miner fee overflow")
        })
    }

    pub(super) fn apply(
        &mut self,
        meta: &Value,
        height: u64,
        miner: Option<&str>,
        reward: u64,
        ordinary: &[Value],
    ) -> Result<()> {
        let chain = text(meta, "chain_id")?;
        let genesis = meta["genesis"]
            .as_str()
            .or_else(|| meta["genesis"]["hash"].as_str())
            .context("missing genesis hash")?;
        let base = transfer_base(meta)?;
        for record in ordinary {
            ensure!(
                wire::record_form(record, chain, genesis),
                "invalid record form"
            );
            ensure!(wire::signatures(record), "invalid record signatures");
        }

        if let Some(address) = miner {
            let amount = reward
                .checked_add(Self::miner_fee(meta, ordinary)?)
                .context("coinbase amount overflow")?;
            ensure!(amount <= i64::MAX as u64, "coinbase amount out of range");
            self.credit(address, amount)?;
            self.minted = self.minted.checked_add(reward).context("minted overflow")?;
        }

        // Stage registrations and claims so previous-block lookups stay unchanged.
        let mut humans = BTreeSet::<String>::new();
        let mut agents = BTreeMap::<String, String>::new();
        let mut works = BTreeMap::<String, Value>::new();

        for record in ordinary {
            let body = &record["body"];
            let payload = &body["payload"];
            let sender = text(body, "sender")?;
            let kind = text(body, "type")?;
            let nonce = self.nonces.get(sender).copied().unwrap_or(0);
            ensure!(number(body, "nonce")? == nonce, "incorrect sender nonce");
            let fee = number(body, "fee")?;
            let amount = if kind == "TRANSFER" {
                number(payload, "amount")?
            } else {
                0
            };
            let debit = amount.checked_add(fee).context("debit overflow")?;
            let remaining = self
                .balances
                .get(sender)
                .copied()
                .unwrap_or(0)
                .checked_sub(debit)
                .context("insufficient balance")?;
            let minimum = match kind {
                "TRANSFER" => base,
                "HUMAN_REGISTER" => 2,
                "AI_REGISTER" => 5,
                "AI_REVOKE" | "WORK_CLAIM" | "ATTEST" => 1,
                _ => bail!("unknown record type"),
            };
            ensure!(
                fee >= minimum && (kind == "TRANSFER" || fee == minimum),
                "incorrect record fee"
            );
            if matches!(kind, "WORK_CLAIM" | "ATTEST") {
                ensure!(!self.revoked.contains_key(sender), "revoked agent");
            }

            match kind {
                "HUMAN_REGISTER" => {
                    ensure!(
                        self.owner(sender).is_none()
                            && !agents.contains_key(sender)
                            && humans.insert(sender.to_owned()),
                        "address already registered"
                    );
                }
                "AI_REGISTER" => {
                    ensure!(
                        self.humans.contains(sender),
                        "owner not previously registered"
                    );
                    let agent = text(payload, "agent_address")?;
                    ensure!(
                        self.owner(agent).is_none()
                            && !humans.contains(agent)
                            && !agents.contains_key(agent),
                        "address already registered"
                    );
                    agents.insert(agent.to_owned(), sender.to_owned());
                }
                "AI_REVOKE" => {
                    let agent = text(payload, "agent_address")?;
                    ensure!(
                        self.agents.get(agent).map(String::as_str) == Some(sender),
                        "agent not previously registered to sender"
                    );
                    ensure!(!self.revoked.contains_key(agent), "agent already revoked");
                    self.revoked.insert(agent.to_owned(), height);
                }
                "WORK_CLAIM" => {
                    ensure!(
                        self.agents.contains_key(sender),
                        "agent not previously registered"
                    );
                    let output = (
                        text(payload, "commitment_scheme")?.to_owned(),
                        text(payload, "output_commit")?.to_owned(),
                    );
                    ensure!(
                        self.outputs
                            .entry(output)
                            .or_default()
                            .insert(sender.to_owned()),
                        "duplicate output claim"
                    );
                    works.insert(wire::id(record), record.clone());
                }
                "ATTEST" => {
                    ensure!(
                        self.owner(sender).is_some(),
                        "attester not previously registered"
                    );
                    let work_id = text(payload, "work_id")?;
                    let work = self
                        .works
                        .get(work_id)
                        .context("work not previously recorded")?;
                    ensure!(text(&work["body"], "sender")? != sender, "self attestation");
                    let key = (work_id.to_owned(), sender.to_owned());
                    ensure!(!self.attests.contains_key(&key), "duplicate attestation");
                    self.attests
                        .insert(key, text(payload, "verdict")? == "pass");
                }
                "TRANSFER" => {
                    let recipient = text(payload, "recipient")?;
                    if let Some(owner) = self.agents.get(sender).or_else(|| agents.get(sender)) {
                        ensure!(recipient == owner.as_str(), "agent must transfer to owner");
                        ensure!(fee == minimum, "agent cannot pay a miner tip");
                    }
                }
                _ => bail!("unknown record type"),
            }

            self.balances.insert(sender.to_owned(), remaining);
            self.nonces.insert(
                sender.to_owned(),
                nonce.checked_add(1).context("nonce overflow")?,
            );
            if kind == "TRANSFER" {
                self.credit(text(payload, "recipient")?, amount)?;
            }
            self.burned = self
                .burned
                .checked_add(minimum)
                .context("burned overflow")?;
        }
        self.humans.extend(humans);
        self.agents.extend(agents);
        self.works.extend(works);
        Ok(())
    }

    // A has already passed apply. Track only the financial effects of B and
    // the earlier omissions that can explain a survivor's inability to execute.
    pub(super) fn expiry_candidates(
        &self,
        original: &[Value],
        expired: &[bool],
    ) -> Result<(Vec<Option<&'static str>>, Vec<Value>)> {
        struct Account {
            balance: u64,
            next: u64,
            first_missing: Option<u64>,
            removed_incoming: u128,
        }

        let initial = |address: &str| Account {
            balance: self.balances.get(address).copied().unwrap_or(0),
            next: self.nonces.get(address).copied().unwrap_or(0),
            first_missing: None,
            removed_incoming: 0,
        };
        let mut accounts = BTreeMap::<&str, Account>::new();
        let mut reasons = Vec::new();
        let mut active = Vec::new();
        reasons.try_reserve_exact(original.len())?;
        active.try_reserve_exact(original.len())?;

        for (record, &gone) in original.iter().zip(expired) {
            let body = &record["body"];
            let sender = text(body, "sender")?;
            let nonce = number(body, "nonce")?;
            let transfer = text(body, "type")? == "TRANSFER";
            let amount = if transfer {
                number(&body["payload"], "amount")?
            } else {
                0
            };
            let debit = amount
                .checked_add(number(body, "fee")?)
                .context("debit overflow")?;
            let from = accounts.entry(sender).or_insert_with(|| initial(sender));
            ensure!(nonce >= from.next, "stale projected nonce");
            let reason = if gone {
                None
            } else if nonce > from.next {
                ensure!(
                    from.first_missing == Some(from.next),
                    "unexplained projected nonce gap"
                );
                Some("suspended_nonce")
            } else if debit > from.balance {
                ensure!(
                    from.removed_incoming >= u128::from(debit - from.balance),
                    "unexplained projected shortfall"
                );
                Some("suspended_funds")
            } else {
                None
            };

            let removed = gone || reason.is_some();
            if removed {
                // A's contiguous sender sequence makes the first omitted slot
                // the next required nonce for every later record by this sender.
                from.first_missing.get_or_insert(nonce);
            } else {
                from.balance = from.balance.checked_sub(debit).context("debit underflow")?;
                from.next = from.next.checked_add(1).context("nonce overflow")?;
                active.push(record.clone());
            }
            if transfer {
                let recipient = text(&body["payload"], "recipient")?;
                let to = accounts
                    .entry(recipient)
                    .or_insert_with(|| initial(recipient));
                if removed {
                    to.removed_incoming = to
                        .removed_incoming
                        .checked_add(u128::from(amount))
                        .context("removed incoming total overflow")?;
                } else {
                    to.balance = to.balance.checked_add(amount).context("balance overflow")?;
                }
            }
            reasons.push(reason);
        }
        Ok((reasons, active))
    }

    pub(super) fn summary(&self) -> Value {
        json!({
            "balances": self.balances,
            "nonces": self.nonces,
            "works": self.works,
            "minted": self.minted,
            "burned": self.burned,
        })
    }

    pub(super) fn reputation(&self, agent: &str, tip: &str, height: u64) -> Value {
        let works: BTreeSet<&str> = self
            .works
            .iter()
            .filter(|(_, record)| record["body"]["sender"].as_str() == Some(agent))
            .map(|(id, _)| id.as_str())
            .collect();
        let owner = self.owner(agent);
        let relevant = self
            .attests
            .iter()
            .filter(|((work, _), _)| works.contains(work.as_str()));
        let later_revoked = relevant
            .clone()
            .filter(|((_, sender), _)| self.revoked.contains_key(sender))
            .count();
        let same = relevant
            .clone()
            .filter(|((_, sender), _)| owner.is_some() && self.owner(sender) == owner)
            .count();
        let external = relevant.filter_map(|((work, sender), passed)| {
            let other = self.owner(sender)?;
            (other != owner?).then_some((work.as_str(), other, *passed))
        });
        let verified: BTreeSet<_> = external.clone().map(|(work, _, _)| work).collect();
        let owners: BTreeSet<_> = external.clone().map(|(_, other, _)| other).collect();
        let passed = external.clone().filter(|(_, _, pass)| *pass).count();
        let failed = external.filter(|(_, _, pass)| !*pass).count();
        let contested = self
            .outputs
            .values()
            .filter(|senders| senders.len() > 1 && senders.contains(agent))
            .count();
        json!({
            "head_hash": tip,
            "height": height,
            "works": works.len(),
            "externally_verified_works": verified.len(),
            "external_pass": passed,
            "external_fail": failed,
            "distinct_external_owner_addresses": owners.len(),
            "same_owner_attests": same,
            "unverified_works": works.difference(&verified).count(),
            "attests_by_later_revoked_agents": later_revoked,
            "contested_works": contested,
        })
    }
}

impl State {
    pub(super) fn account(&self, projected: &Self, address: &str) -> Value {
        json!({
            "balance": self.balances.get(address).copied().unwrap_or(0),
            "pending_balance": projected.balances.get(address).copied().unwrap_or(0),
            "next_nonce": projected.nonces.get(address).copied().unwrap_or(0),
            "owner": self.owner(address),
            "revoked": self.revoked.contains_key(address),
        })
    }
}

#[cfg(test)]
mod expiry_tests {
    use super::*;

    // Financial projection fixtures only. The public entry point verifies both
    // complete batches with the original consensus executor.
    fn transfer(sender: &str, nonce: u64, recipient: &str, amount: u64) -> Value {
        json!({"body": {
            "type": "TRANSFER", "sender": sender, "nonce": nonce, "fee": 1,
            "payload": {"recipient": recipient, "amount": amount}
        }})
    }

    fn revoke(sender: &str, nonce: u64) -> Value {
        json!({"body": {
            "type": "AI_REVOKE", "sender": sender, "nonce": nonce, "fee": 1,
            "payload": {"agent_address": "agent"}
        }})
    }

    #[test]
    fn expiry_propagates_funding_and_nonce_gaps_in_order() {
        let mut state = State::default();
        state.balances.insert("a".into(), 10);
        state.nonces.insert("a".into(), 4);
        state.balances.insert("b".into(), 5);
        state.balances.insert("d".into(), 3);
        let records = [
            transfer("a", 4, "b", 4),
            transfer("b", 0, "c", 5),
            revoke("c", 0),
            revoke("a", 5),
            revoke("b", 1),
            transfer("d", 0, "e", 1),
            revoke("e", 0),
            revoke("d", 1),
        ];
        let mut expired = [false; 8];
        expired[0] = true;
        let (reasons, active) = state.expiry_candidates(&records, &expired).unwrap();
        assert_eq!(
            reasons,
            [
                None,
                Some("suspended_funds"),
                Some("suspended_funds"),
                Some("suspended_nonce"),
                Some("suspended_nonce"),
                None,
                None,
                None,
            ]
        );
        assert_eq!(active, records[5..]);
    }

    #[test]
    fn removed_credits_must_cover_the_actual_shortfall() {
        let mut state = State::default();
        state.balances.insert("a".into(), 10);
        state.balances.insert("b".into(), 2);
        let records = [
            transfer("a", 0, "b", 1),
            transfer("a", 1, "b", 2),
            transfer("b", 0, "c", 4),
        ];
        let mask = [true, true, false];
        let (reasons, active) = state.expiry_candidates(&records, &mask).unwrap();
        assert_eq!(reasons, [None, None, Some("suspended_funds")]);
        assert!(active.is_empty());

        state.balances.insert("b".into(), 1);
        assert!(state.expiry_candidates(&records, &mask).is_err());
        state.balances.insert("b".into(), 5);
        let (reasons, active) = state.expiry_candidates(&records, &mask).unwrap();
        assert_eq!(reasons, [None; 3]);
        assert_eq!(active, records[2..]);
    }

    #[test]
    fn unrelated_expiry_cannot_explain_a_gap_or_shortfall() {
        let mut state = State::default();
        state.balances.insert("a".into(), 10);
        let expired = transfer("a", 0, "b", 2);
        for survivor in [revoke("c", 1), revoke("c", 0)] {
            assert!(
                state
                    .expiry_candidates(&[expired.clone(), survivor], &[true, false])
                    .is_err()
            );
        }
    }
}
