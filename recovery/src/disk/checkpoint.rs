use super::*;
mod reuse;
use crate::Lab;
use awl::{ledger, store, wire};
#[cfg(test)]
pub(crate) use reuse::save_at;
pub use reuse::{Checkpoint, Replay};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const LIMIT: usize = 4 * 1024 * 1024;
const HEADER_LIMIT: usize = 4096;
const CACHE: &str = "verified_state.json";
const CACHE_TMP: &str = "verified_state.json.tmp";
const MEMBERS: [&str; 7] = [SETTINGS, DATA, LOCK, UNDO, TMP, CACHE, CACHE_TMP];

/// Retain the lease and the initial directory membership throughout one
/// observation. The lock coordinates cooperating users of the private Lab.
struct LockedFiles {
    disk: Disk,
    entries: BTreeMap<&'static str, fs::Stat>,
}

fn unchanged(before: &fs::Stat, after: &fs::Stat) -> Result<()> {
    check(after, false)?;
    // Reading may update atime. Compare identity, permissions, size and
    // modification/change timestamps without requiring atime to stay fixed.
    ensure!(
        before.st_dev == after.st_dev
            && before.st_ino == after.st_ino
            && before.st_uid == after.st_uid
            && before.st_gid == after.st_gid
            && before.st_mode == after.st_mode
            && before.st_nlink == after.st_nlink
            && before.st_size == after.st_size
            && before.st_mtime == after.st_mtime
            && before.st_mtime_nsec == after.st_mtime_nsec
            && before.st_ctime == after.st_ctime
            && before.st_ctime_nsec == after.st_ctime_nsec,
        "ledger file metadata changed"
    );
    Ok(())
}

impl LockedFiles {
    fn open(lab: &Lab) -> Result<Self> {
        Self::at(lab.root.path(), &lab.chain)
    }

    fn at(root: &Path, chain: &str) -> Result<Self> {
        Self::capture(Disk::lock(root, chain)?)
    }

    fn capture(disk: Disk) -> Result<Self> {
        validate(&disk.dir)?;
        let mut entries = BTreeMap::new();

        for name in MEMBERS {
            let Some(st) = inspect(&disk.dir, name)? else {
                ensure!(
                    !matches!(name, SETTINGS | DATA | LOCK),
                    "missing required ledger file: {name}"
                );
                continue;
            };
            let size = usize::try_from(st.st_size).context("invalid ledger file size")?;
            ensure!(size <= LIMIT, "oversized ledger file: {name}");
            if name == LOCK {
                unchanged(&st, &fs::fstat(&disk._lock.0)?)?;
            }
            entries.insert(name, st);
        }
        ensure!(
            !(entries.contains_key(UNDO) && entries.contains_key(TMP)),
            "conflicting undo markers"
        );
        Ok(Self { disk, entries })
    }

    fn recapture(self) -> Result<Self> {
        let Self { disk, entries } = self;
        let fresh = Self::capture(disk)?;
        for name in MEMBERS {
            if matches!(name, CACHE_TMP | CACHE) {
                continue;
            }
            match (entries.get(name), fresh.entries.get(name)) {
                (Some(before), Some(after)) => unchanged(before, after)?,
                (None, None) => {}
                _ => anyhow::bail!("ledger membership changed: {name}"),
            }
        }
        Ok(fresh)
    }

    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        ensure!(
            matches!(name, SETTINGS | DATA | UNDO | TMP | CACHE | CACHE_TMP),
            "unsupported checkpoint read"
        );
        let expected = self
            .entries
            .get(name)
            .with_context(|| format!("missing ledger file: {name}"))?;
        let mut file = existing(&self.disk.dir, name, OFlags::RDONLY)?
            .with_context(|| format!("ledger file disappeared: {name}"))?;
        let before = fs::fstat(&file)?;
        unchanged(expected, &before)?;

        let size = usize::try_from(before.st_size).context("invalid ledger file size")?;
        ensure!(size <= limit.min(LIMIT), "oversized ledger file: {name}");
        let mut bytes = vec![0_u8; size];
        file.read_exact(&mut bytes)
            .with_context(|| format!("incomplete ledger read: {name}"))?;
        let mut extra = [0_u8; 1];
        ensure!(file.read(&mut extra)? == 0, "ledger file grew: {name}");

        unchanged(&before, &fs::fstat(&file)?)?;
        let current = inspect(&self.disk.dir, name)?.context("ledger file disappeared")?;
        unchanged(&before, &current)?;
        Ok(bytes)
    }

    fn recheck(&self) -> Result<()> {
        validate(&self.disk.dir)?;
        for name in MEMBERS {
            match (self.entries.get(name), inspect(&self.disk.dir, name)?) {
                (Some(before), Some(after)) => unchanged(before, &after)?,
                (None, None) => {}
                _ => anyhow::bail!("ledger membership changed: {name}"),
            }
        }
        let lock = self.entries.get(LOCK).context("missing node lock")?;
        unchanged(lock, &fs::fstat(&self.disk._lock.0)?)?;
        Ok(())
    }

    fn reference(&self, plan: &Plan, height: u64, code_tag: &str, now: u64) -> Result<Vec<u8>> {
        ensure!(
            !self.entries.contains_key(CACHE_TMP),
            "checkpoint requires a clean ledger"
        );
        self.reference_inner(plan, height, code_tag, now)
    }
    fn reference_inner(
        &self,
        plan: &Plan,
        height: u64,
        code_tag: &str,
        now: u64,
    ) -> Result<Vec<u8>> {
        ensure!(
            height >= 32 && height % 32 == 0,
            "invalid checkpoint height"
        );
        ensure!(lower_hex_digest(code_tag), "invalid checkpoint code tag");
        ensure!(
            !self.entries.contains_key(UNDO) && !self.entries.contains_key(TMP),
            "checkpoint requires a clean ledger"
        );

        let settings = self.read(SETTINGS, HEADER_LIMIT)?;
        ensure!(settings == plan.settings, "settings mismatch");
        let rows = self.read(DATA, LIMIT)?;
        let trusted = if rows == plan.before {
            plan.before.as_slice()
        } else if rows == plan.after {
            plan.after.as_slice()
        } else {
            anyhow::bail!("ledger is neither the trusted PRE nor POST image")
        };

        // Plan::new validated these exact bytes against independent pins.
        // Recover the full-image pin from that retained image, never the cache.
        let document: Value = serde_json::from_slice(&plan.settings)?;
        let genesis = document["genesis"]
            .as_str()
            .context("missing trusted genesis")?;
        let last_line = trusted
            .strip_suffix(b"\n")
            .context("missing final block LF")?
            .rsplit(|&byte| byte == b'\n')
            .next()
            .context("missing trusted tip")?;
        let last: Value = serde_json::from_slice(last_line)?;
        let full_height = last["index"]
            .as_u64()
            .context("missing trusted tip height")?;
        let full_tip = last["hash"].as_str().context("missing trusted tip hash")?;
        ensure!(
            lower_hex_digest(genesis) && lower_hex_digest(full_tip),
            "invalid trusted ledger digest"
        );
        ensure!(height <= full_height, "checkpoint beyond ledger tip");

        // Validate the entire image at the caller's clock, including every
        // block after the requested checkpoint.
        let image = store::import(
            &settings,
            &rows,
            &plan.chain,
            genesis,
            full_height,
            full_tip,
            now,
        )
        .context("full ledger replay failed")?;
        let blocks = image["blocks"]
            .as_array()
            .context("missing replayed blocks")?;
        let count = usize::try_from(height)?
            .checked_add(1)
            .context("checkpoint height overflow")?;
        let prefix = blocks
            .get(..count)
            .context("incomplete checkpoint prefix")?;
        let tip = prefix
            .last()
            .and_then(|block| block["hash"].as_str())
            .context("missing checkpoint tip")?;
        ensure!(lower_hex_digest(tip), "invalid checkpoint tip");

        let body = ledger::checkpoint_body(&image["ledger"], prefix, now)?;
        ensure!(
            !body.is_empty() && body.len() <= LIMIT && !body.contains(&b'\n'),
            "invalid checkpoint body"
        );

        // Python hashes each original line including its LF, then hashes the
        // concatenated binary digests. Offsets refer to the original bytes.
        let mut digest = Sha256::new();
        let mut offset = 0usize;
        let mut lines = trusted.split_inclusive(|&byte| byte == b'\n');
        for _ in 0..count {
            let line = lines.next().context("missing checkpoint line")?;
            ensure!(line.ends_with(b"\n"), "incomplete checkpoint line");
            offset = offset
                .checked_add(line.len())
                .context("checkpoint offset overflow")?;
            digest.update(Sha256::digest(line));
        }
        let prefix_sha256 = format!("{:x}", digest.finalize());
        let header = wire::canonical(&json!({
            "format": "ai-work-ledger-verified-state",
            "version": 1,
            "chain_id": plan.chain,
            "genesis": genesis,
            "code_tag": code_tag,
            "height": height,
            "tip_hash": tip,
            "offset": offset,
            "prefix_sha256": prefix_sha256,
            "state_bytes": body.len(),
            "state_sha256": wire::sha(&body),
        }));
        ensure!(header.len() < HEADER_LIMIT, "oversized checkpoint header");
        let total = header
            .len()
            .checked_add(body.len())
            .and_then(|size| size.checked_add(2))
            .context("checkpoint size overflow")?;
        ensure!(total <= LIMIT, "checkpoint exceeds 4 MiB");

        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(&header);
        bytes.push(b'\n');
        bytes.extend_from_slice(&body);
        bytes.push(b'\n');
        Ok(bytes)
    }
}

fn lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Lab {
    /// Observe the current file bytes under one lease. This manifest makes
    /// no assertion about ledger validity or checkpoint trustworthiness.
    pub fn snapshot(&self) -> Result<Value> {
        let files = LockedFiles::open(self)?;
        let mut manifest = serde_json::Map::new();
        for (&name, st) in &files.entries {
            let entry = if name == LOCK {
                json!(["size", u64::try_from(st.st_size)?])
            } else {
                let bytes = files.read(name, LIMIT)?;
                json!(wire::sha(&bytes))
            };
            manifest.insert(name.to_owned(), entry);
        }
        files.recheck()?;
        Ok(Value::Object(manifest))
    }

    /// Compare the existing Python checkpoint byte for byte with an
    /// independently replayed reference. Never import state from the cache.
    pub fn check_checkpoint(
        &self,
        plan: &Plan,
        height: u64,
        code_tag: &str,
        now: u64,
    ) -> Result<()> {
        ensure!(self.chain == plan.chain, "wrong ledger chain");
        let files = LockedFiles::open(self)?;
        let expected = files.reference(plan, height, code_tag, now)?;
        let actual = files.read(CACHE, LIMIT)?;
        files.recheck()?;
        ensure!(actual == expected, "checkpoint byte mismatch");
        Ok(())
    }

    /// Generate an in-memory reference using the caller's independently
    /// trusted Python code tag. No checkpoint is created or replaced.
    pub fn checkpoint_bytes(
        &self,
        plan: &Plan,
        height: u64,
        code_tag: &str,
        now: u64,
    ) -> Result<Vec<u8>> {
        ensure!(self.chain == plan.chain, "wrong ledger chain");
        let files = LockedFiles::open(self)?;
        let bytes = files.reference(plan, height, code_tag, now)?;
        files.recheck()?;
        Ok(bytes)
    }
}
