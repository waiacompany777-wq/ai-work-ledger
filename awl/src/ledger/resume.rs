use super::*;

/// Process-local history obtained exclusively by validating the entire prefix.
/// Raw file identity, external pins and checkpoint bytes belong to the caller.
pub struct VerifiedPrefix {
    meta: Value,
    prefix: Vec<Value>,
    history: History,
    now: u64,
}

impl VerifiedPrefix {
    pub fn verify(meta: &Value, prefix: &[Value], now: u64) -> Result<Self> {
        let history = scan(meta, prefix, now)?;
        Ok(Self {
            meta: meta.clone(),
            prefix: prefix.to_vec(),
            history,
            now,
        })
    }

    fn check_clock(&self, now: u64) -> Result<()> {
        ensure!(self.now == now, "verified prefix clock mismatch");
        // scan requires strictly increasing timestamps, so the tip is the maximum.
        ensure!(
            self.history.timestamp.saturating_sub(now) <= FUTURE_SECONDS,
            "future block in verified prefix"
        );
        Ok(())
    }

    /// Verify the supplied metadata and prefix before checking the remaining blocks.
    pub fn resume(&self, meta: &Value, blocks: &[Value], now: u64) -> Result<(Value, usize)> {
        self.check_clock(now)?;
        ensure!(meta == &self.meta, "verified prefix metadata mismatch");
        ensure!(
            blocks.starts_with(&self.prefix),
            "verified block prefix mismatch"
        );
        self.replay_suffix(blocks, now)
    }

    /// Check only new blocks against the retained, validated prefix.
    pub fn resume_tail(&self, tail: &[Value], now: u64) -> Result<(Value, usize)> {
        self.check_clock(now)?;
        if tail.is_empty() {
            return self.replay_suffix(&self.prefix, now);
        }

        let count = self
            .prefix
            .len()
            .checked_add(tail.len())
            .context("block count overflow")?;
        let mut blocks = Vec::new();
        blocks.try_reserve_exact(count)?;
        blocks.extend_from_slice(&self.prefix);
        blocks.extend_from_slice(tail);
        self.replay_suffix(&blocks, now)
    }

    // Both callers establish the exact prefix and clock before entering here.
    fn replay_suffix(&self, blocks: &[Value], now: u64) -> Result<(Value, usize)> {
        let mut history = self.history.clone();
        let mut checked = 0usize;
        for (index, block) in blocks.iter().enumerate().skip(self.prefix.len()) {
            retarget(
                &self.meta["settings"],
                &blocks[..index],
                &mut history.target,
            )?;
            history
                .accept(&self.meta, block, now)
                .with_context(|| format!("invalid block {index}"))?;
            checked += 1;
        }
        Ok((summarize(history)?, checked))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 12_000;
    const MAX_TRIES: u64 = 100_000;
    const MINER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn sample(difficulty: u64, height: usize) -> Result<(Value, Vec<Value>)> {
        let document = wire::parse(include_bytes!("../../../fixtures-store/ledger.json"))
            .context("invalid synthetic ledger fixture")?;
        let chain = document["chain_id"].as_str().context("fixture chain")?;
        let mut settings = document["settings"].clone();
        if difficulty != 0 {
            settings["difficulty"] = json!(difficulty);
            settings["adjust_interval"] = json!(32);
        }
        let (meta, genesis) = init(chain, &settings, MAX_TRIES)?;
        if difficulty == 0 {
            assert_eq!(meta["genesis"], document["genesis"]);
        }
        let mut blocks = vec![genesis];
        for _ in 0..height {
            let block = mine(&meta, &blocks, &[], MINER, NOW, MAX_TRIES)?;
            blocks.push(block);
        }
        Ok((meta, blocks))
    }

    fn rehash(block: &mut Value) {
        let hash = wire::block_hash(block);
        block["hash"] = Value::String(hash);
    }

    fn assert_rejected(verified: &VerifiedPrefix, meta: &Value, blocks: &[Value], split: usize) {
        assert!(replay(meta, blocks, NOW).is_err());
        assert!(verified.resume(meta, blocks, NOW).is_err());
        assert!(verified.resume_tail(&blocks[split..], NOW).is_err());
    }

    #[test]
    fn agrees_with_full_replay_and_counts_only_suffix() -> Result<()> {
        let (meta, blocks) = sample(0, 5)?;
        let expected = replay(&meta, &blocks, NOW)?;
        for split in 1..=blocks.len() {
            let verified = VerifiedPrefix::verify(&meta, &blocks[..split], NOW)?;
            let count = blocks.len() - split;
            let (summary, checked) = verified.resume(&meta, &blocks, NOW)?;
            assert_eq!(checked, count);
            assert_eq!(summary, expected);
            assert_eq!(wire::canonical(&summary), wire::canonical(&expected));

            let (summary, checked) = verified.resume_tail(&blocks[split..], NOW)?;
            assert_eq!(checked, count);
            assert_eq!(summary, expected);

            let prefix_summary = replay(&meta, &blocks[..split], NOW)?;
            assert_eq!(verified.resume_tail(&[], NOW)?, (prefix_summary, 0));
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_substituted_prefix_and_metadata() -> Result<()> {
        let (meta, blocks) = sample(0, 3)?;
        let verified = VerifiedPrefix::verify(&meta, &blocks[..3], NOW)?;
        assert!(VerifiedPrefix::verify(&meta, &[], NOW).is_err());
        assert!(verified.resume(&meta, &blocks[..2], NOW).is_err());
        assert!(verified.resume(&meta, &[], NOW).is_err());

        let mut changed_meta = meta.clone();
        changed_meta["settings"]["tail_reward"] = json!(1);
        assert!(verified.resume(&changed_meta, &blocks, NOW).is_err());

        let mut changed = blocks.clone();
        changed[1]["transactions"][0]["amount"] = json!(999);
        assert!(VerifiedPrefix::verify(&meta, &changed[..3], NOW).is_err());
        assert!(verified.resume(&meta, &changed, NOW).is_err());

        // A different, independently valid prefix must also miss.
        let alternate = mine(&meta, &blocks[..1], &[], &"b".repeat(40), NOW, MAX_TRIES)?;
        let mut fork = vec![blocks[0].clone(), alternate];
        let next = mine(&meta, &fork, &[], MINER, NOW, MAX_TRIES)?;
        fork.push(next);
        assert!(replay(&meta, &fork, NOW).is_ok());
        assert!(verified.resume(&meta, &fork, NOW).is_err());
        Ok(())
    }

    #[test]
    fn exact_clock_required_even_without_tail() -> Result<()> {
        let (meta, blocks) = sample(0, 2)?;
        let verified = VerifiedPrefix::verify(&meta, &blocks, NOW)?;
        let rollback = NOW - FUTURE_SECONDS - 1;
        assert!(replay(&meta, &blocks, rollback).is_err());
        for clock in [rollback, NOW - 1, NOW + 1] {
            assert!(verified.resume(&meta, &blocks, clock).is_err());
            assert!(verified.resume_tail(&[], clock).is_err());
        }

        let genesis = VerifiedPrefix::verify(&meta, &blocks[..1], NOW)?;
        assert!(genesis.resume(&meta, &blocks, NOW + 1).is_err());
        assert!(genesis.resume_tail(&blocks[1..], NOW - 1).is_err());
        assert_eq!(
            verified.resume_tail(&[], NOW)?,
            (replay(&meta, &blocks, NOW)?, 0)
        );
        Ok(())
    }

    #[test]
    fn rejects_future_previous_hash_and_coinbase_mismatches() -> Result<()> {
        let (meta, blocks) = sample(0, 3)?;
        let split = 2;
        let verified = VerifiedPrefix::verify(&meta, &blocks[..split], NOW)?;

        let mut future = blocks.clone();
        future[3]["timestamp"] = json!(NOW + FUTURE_SECONDS + 1);
        rehash(&mut future[3]);
        assert_rejected(&verified, &meta, &future, split);

        let mut previous = blocks.clone();
        previous[3]["prev_hash"] = blocks[0]["hash"].clone();
        rehash(&mut previous[3]);
        assert_rejected(&verified, &meta, &previous, split);

        let mut reward = blocks.clone();
        reward[3]["transactions"][0]["amount"] = json!(999);
        rehash(&mut reward[3]);
        assert_rejected(&verified, &meta, &reward, split);

        // Failed attempts must leave the retained history unchanged.
        assert_eq!(
            verified.resume_tail(&blocks[split..], NOW)?,
            (replay(&meta, &blocks, NOW)?, blocks.len() - split)
        );
        Ok(())
    }

    #[test]
    fn retarget_boundary_and_invalid_proof_of_work() -> Result<()> {
        let (meta, blocks) = sample(1, 35)?;
        let settings = &meta["settings"];
        let chain = meta["chain_id"].as_str().context("fixture chain")?;
        let expected = replay(&meta, &blocks, NOW)?;
        let boundary = 34;

        for split in [boundary - 1, boundary, boundary + 1] {
            let verified = VerifiedPrefix::verify(&meta, &blocks[..split], NOW)?;
            let count = blocks.len() - split;
            assert_eq!(
                verified.resume(&meta, &blocks, NOW)?,
                (expected.clone(), count)
            );
            assert_eq!(
                verified.resume_tail(&blocks[split..], NOW)?,
                (expected.clone(), count)
            );
        }

        let previous_target = initial(chain, settings)?;
        let mut adjusted = previous_target.clone();
        retarget(settings, &blocks[..boundary], &mut adjusted)?;
        assert!(adjusted < previous_target);

        // Find a correctly hashed block that passes the old target only.
        let mut forged = blocks[..=boundary].to_vec();
        let block = &mut forged[boundary];
        let old_bound = format!("{previous_target:064x}");
        let new_bound = format!("{adjusted:064x}");
        let mut found = false;
        for nonce in 0..MAX_TRIES {
            block["nonce"] = json!(nonce);
            let hash = wire::block_hash(block);
            if hash.as_str() > new_bound.as_str() && hash.as_str() <= old_bound.as_str() {
                block["hash"] = Value::String(hash);
                found = true;
                break;
            }
        }
        assert!(found, "no synthetic proof between the two targets");
        assert!(wire::valid_block(block, settings, &previous_target));
        assert!(!wire::valid_block(block, settings, &adjusted));

        let verified = VerifiedPrefix::verify(&meta, &blocks[..boundary], NOW)?;
        assert_rejected(&verified, &meta, &forged, boundary);
        Ok(())
    }
}
