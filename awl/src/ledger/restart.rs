use super::*;

const VERSION: &str = "awl-rust-restart-v1";
// State can retain both a work record and its commitment index.
const CAPSULE_LIMIT: usize = 4 * 1024 * 1024;

/// Independently trusted identity and latest block, supplied on every call.
#[derive(Copy, Clone, Debug)]
pub struct Tip<'a> {
    pub chain: &'a str,
    pub genesis: &'a str,
    pub height: u64,
    pub tip: &'a str,
}

#[derive(Debug)]
pub struct Report {
    pub summary: Value,
    pub reused: u64,
    pub checked: usize,
}

fn validator_fingerprint() -> String {
    let sources: &[&[u8]] = &[
        include_bytes!("../ledger.rs"),
        include_bytes!("state.rs"),
        include_bytes!("state/restart_codec.rs"),
        include_bytes!("restart.rs"),
        include_bytes!("../store.rs"),
        include_bytes!("../wire.rs"),
        include_bytes!("../../../Cargo.lock"),
        include_bytes!("../../Cargo.toml"),
    ];
    let mut hashes = wire::sha(VERSION.as_bytes());
    for source in sources {
        hashes.push_str(&wire::sha(source));
    }
    wire::sha(hashes.as_bytes())
}

fn decimal(value: &Value, max_digits: usize) -> Result<BigUint> {
    let text = value.as_str().context("expected decimal string")?;
    ensure!(
        (1..=max_digits).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_digit())
            && (text == "0" || !text.starts_with('0')),
        "invalid restart decimal"
    );
    BigUint::parse_bytes(text.as_bytes(), 10).context("invalid restart integer")
}

struct Image<'a> {
    settings: &'a [u8],
    rows: &'a [u8],
    current: Tip<'a>,
    now: u64,
    meta: Value,
    blocks: Vec<Value>,
}

impl<'a> Image<'a> {
    fn read(settings: &'a [u8], rows: &'a [u8], current: &Tip<'a>, now: u64) -> Result<Self> {
        ensure!(
            now < INTEGER_LIMIT,
            "restart clock exceeds signed 63-bit range"
        );
        ensure!(
            (1..=64).contains(&current.chain.len())
                && current.genesis.len() == 64
                && current.tip.len() == 64
                && current.height < INTEGER_LIMIT,
            "invalid current pin"
        );
        let mut image = crate::store::parse_image(
            settings,
            rows,
            current.chain,
            current.genesis,
            current.height,
        )?;
        let meta = image["ledger"].take();
        let Value::Array(blocks) = image["blocks"].take() else {
            bail!("missing block array");
        };
        let genesis = blocks.first().context("missing genesis block")?;
        ensure!(
            meta["chain_id"].as_str() == Some(current.chain)
                && meta["genesis"].as_str() == Some(current.genesis)
                && genesis["hash"].as_str() == Some(current.genesis)
                && u64::try_from(blocks.len() - 1)? == current.height,
            "pinned ledger identity or height mismatch"
        );
        Ok(Self {
            settings,
            rows,
            current: *current,
            now,
            meta,
            blocks,
        })
    }

    fn checkpoint_index(&self, height: u64) -> Result<usize> {
        ensure!(
            height > 0 && height % 32 == 0 && height <= self.current.height,
            "invalid restart height"
        );
        let index = usize::try_from(height)?;
        ensure!(index < self.blocks.len(), "missing restart block");
        Ok(index)
    }

    fn encode(&self, history: &History) -> Result<Vec<u8>> {
        let index = self.checkpoint_index(history.height)?;
        // Row zero is genesis. Include the terminating LF of the checkpoint row.
        let (last, _) = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'\n')
            .nth(index)
            .context("missing restart prefix LF")?;
        let prefix = &self.rows[..=last];
        let mut value = json!({
            "version": VERSION,
            "validator": validator_fingerprint(),
            "settings_sha256": wire::sha(self.settings),
            "prefix_len": prefix.len(),
            "prefix_sha256": wire::sha(prefix),
            "chain_id": self.current.chain,
            "genesis": self.current.genesis,
            "height": history.height,
            "tip": history.tip,
            "timestamp": history.timestamp,
            "target": history.target.to_str_radix(10),
            "work": history.work.to_str_radix(10),
        });
        value["state"] = history.state.restart_value()?;
        let bytes = wire::canonical(&value);
        ensure!(bytes.len() <= CAPSULE_LIMIT, "oversized restart capsule");
        Ok(bytes)
    }

    fn restore(&self, bytes: &[u8], digest: &str) -> Result<History> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= CAPSULE_LIMIT && digest.len() == 64,
            "invalid restart input size"
        );
        ensure!(wire::sha(bytes) == digest, "restart digest mismatch");

        let value: Value = serde_json::from_slice(bytes)?;
        ensure!(
            value["version"].as_str() == Some(VERSION),
            "unsupported restart version"
        );
        let height = integer(&value["height"])?;
        let index = self.checkpoint_index(height)?;
        let block = &self.blocks[index];
        let target = decimal(&value["target"], 78)?;
        let work = decimal(&value["work"], 82)?;
        // At most 4 MiB / 128 rows, each contributing 1 through 2^256.
        let count = BigUint::from(height + 1);
        ensure!(
            target.bits() <= 256 && work >= count && work <= (&count << 256usize),
            "restart target or work out of range"
        );
        let history = History {
            state: State::from_restart_value(&value["state"])?,
            height,
            tip: block["hash"]
                .as_str()
                .context("missing restart block hash")?
                .to_owned(),
            timestamp: integer(&block["timestamp"])?,
            target,
            work,
        };
        // Rebuild every field, including source identity and exact input hashes.
        // Byte equality also rejects duplicate keys, extra fields and noncanonical JSON.
        ensure!(
            self.encode(&history)?.as_slice() == bytes,
            "restart capsule does not match ledger or schema"
        );
        Ok(history)
    }

    fn finish(&self, mut history: History) -> Result<Report> {
        // Verified timestamps strictly increase, so this covers the entire prefix
        // even when there are no further blocks.
        ensure!(
            history.timestamp.saturating_sub(self.now) <= FUTURE_SECONDS,
            "future block in restart prefix"
        );
        let reused = history.height;
        let start = usize::try_from(reused)?
            .checked_add(1)
            .context("restart index overflow")?;
        let mut checked = 0usize;
        for (index, block) in self.blocks.iter().enumerate().skip(start) {
            retarget(
                &self.meta["settings"],
                &self.blocks[..index],
                &mut history.target,
            )?;
            history
                .accept(&self.meta, block, self.now)
                .with_context(|| format!("invalid block {index}"))?;
            checked += 1;
        }
        let summary = summarize(history)?;
        ensure!(
            summary["height"].as_u64() == Some(self.current.height)
                && summary["tip"].as_str() == Some(self.current.tip),
            "pinned height or tip mismatch"
        );
        Ok(Report {
            summary,
            reused,
            checked,
        })
    }
}

/// Issue a checkpoint only after validating the full ledger against `current`.
/// Retain the returned digest independently of the capsule and ledger bytes.
pub fn issue(
    settings: &[u8],
    rows: &[u8],
    current: &Tip<'_>,
    height: u64,
    now: u64,
) -> Result<(Vec<u8>, String)> {
    let image = Image::read(settings, rows, current, now)?;
    let index = image.checkpoint_index(height)?;
    let prefix = scan(&image.meta, &image.blocks[..=index], now)?;
    image.finish(prefix.clone())?;
    let bytes = image.encode(&prefix)?;
    let digest = wire::sha(&bytes);
    Ok((bytes, digest))
}

/// `independent_digest` must come from a trusted prior issuance. Never derive it
/// from the candidate being loaded. Missing or invalid cache evidence causes
/// full replay under the independently supplied latest pin.
pub fn load(
    settings: &[u8],
    rows: &[u8],
    current: &Tip<'_>,
    now: u64,
    capsule: Option<&[u8]>,
    independent_digest: Option<&str>,
) -> Result<Report> {
    let image = Image::read(settings, rows, current, now)?;
    let restored = capsule
        .zip(independent_digest)
        .and_then(|(bytes, digest)| image.restore(bytes, digest).ok());
    let history = match restored {
        Some(history) => history,
        None => scan(&image.meta, &image.blocks[..1], now)?,
    };
    image.finish(history)
}

#[cfg(test)]
mod tests;
