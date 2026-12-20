use crate::{ledger, wire};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

const DOCUMENT_LIMIT: usize = 4 * 1024 * 1024;
const SETTINGS_LIMIT: usize = 4096;
const RECORD_LIMIT: usize = 4096;

pub fn import(
    settings_raw: &[u8],
    jsonl: &[u8],
    chain: &str,
    genesis: &str,
    height: u64,
    tip: &str,
    now: u64,
) -> Result<Value> {
    let snapshot = parse_image(settings_raw, jsonl, chain, genesis, height)?;
    let blocks = snapshot["blocks"]
        .as_array()
        .context("invalid block sequence")?;
    let summary = ledger::replay(&snapshot["ledger"], blocks, now)?;
    ensure!(
        summary["height"].as_u64() == Some(height) && summary["tip"].as_str() == Some(tip),
        "pinned height or tip mismatch"
    );
    Ok(snapshot)
}

// Structural checks only. The snapshot remains untrusted until ledger and tip validation.
pub(crate) fn parse_image(
    settings_raw: &[u8],
    jsonl: &[u8],
    chain: &str,
    genesis: &str,
    height: u64,
) -> Result<Value> {
    ensure!(settings_raw.len() <= SETTINGS_LIMIT, "oversized settings");
    let total = settings_raw
        .len()
        .checked_add(jsonl.len())
        .context("input size overflow")?;
    ensure!(total <= DOCUMENT_LIMIT, "input exceeds 4 MiB");
    ensure!(jsonl.ends_with(b"\n"), "missing final block LF");

    let mut meta = wire::parse(settings_raw).context("invalid settings JSON")?;
    ensure!(
        meta.as_object().is_some_and(|m| m.len() == 5)
            && meta["format"].as_str() == Some("ai-work-ledger-chain")
            && meta["version"].as_u64() == Some(1)
            && meta["chain_id"].as_str() == Some(chain)
            && meta["genesis"].as_str() == Some(genesis)
            && wire::is_hex(&meta["genesis"], 64)
            && wire::settings(chain, &meta["settings"]),
        "invalid settings or chain identity"
    );
    let max_tx = meta["settings"]["max_tx_per_block"]
        .as_u64()
        .filter(|n| (1..=128).contains(n))
        .context("invalid transaction limit")?;
    let line_limit = usize::try_from(max_tx)?
        .checked_mul(RECORD_LIMIT)
        .and_then(|n| n.checked_add(1025))
        .context("block line limit overflow")?;
    let fields = meta.as_object_mut().context("invalid metadata")?;
    fields.remove("format");
    fields.remove("version");

    // Every valid block contains two 64-byte hexadecimal hashes.
    let count = usize::try_from(height)?
        .checked_add(1)
        .context("height overflow")?;
    ensure!(count <= jsonl.len() / 128, "impossible pinned height");
    let mut blocks = Vec::new();
    for (index, raw) in jsonl.split_inclusive(|&b| b == b'\n').enumerate() {
        ensure!(index < count, "unexpected block {index}");
        ensure!(
            (128..=line_limit).contains(&raw.len()),
            "invalid line size at {index}"
        );
        let block = wire::parse(raw).with_context(|| format!("invalid JSON at {index}"))?;
        ensure!(
            block["index"].as_u64() == Some(u64::try_from(index)?)
                && wire::is_hex(&block["hash"], 64)
                && wire::is_hex(&block["prev_hash"], 64),
            "invalid block header at {index}"
        );
        if index == 0 {
            ensure!(block["hash"].as_str() == Some(genesis), "genesis mismatch");
        }
        blocks.push(block);
    }
    ensure!(blocks.len() == count, "incomplete block sequence");
    let mut snapshot = json!({});
    snapshot["ledger"] = meta;
    snapshot["blocks"] = Value::Array(blocks);
    ensure!(
        wire::canonical(&snapshot).len() <= DOCUMENT_LIMIT,
        "snapshot exceeds 4 MiB"
    );
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: &str = "store-test";
    const NOW: u64 = 12000;

    struct Sample {
        meta: Value,
        blocks: Vec<Value>,
    }

    fn line(value: &Value) -> Vec<u8> {
        let mut raw = wire::canonical(value);
        raw.push(b'\n');
        raw
    }

    fn padded(value: &Value, size: usize) -> Vec<u8> {
        let mut raw = wire::canonical(value);
        assert!(raw.len() < size);
        raw.resize(size - 1, b' ');
        raw.push(b'\n');
        raw
    }

    impl Sample {
        fn new(limit: u64, height: usize) -> Result<Self> {
            let settings = json!({
                "fee_mode":"miner", "base_fee":1, "max_tx_per_block":limit,
                "difficulty":0, "tail_reward":1000, "target_seconds":60,
                "adjust_interval":32, "max_adjust_factor":4,
                "rules_version":2, "rule_changes":[]
            });
            let (meta, first) = ledger::init(CHAIN, &settings, 1)?;
            let mut blocks = vec![first];
            for _ in 0..height {
                let next = ledger::mine(&meta, &blocks, &[], &"a".repeat(40), NOW, 1)?;
                blocks.push(next);
            }
            Ok(Self { meta, blocks })
        }

        fn document(&self) -> Value {
            let mut doc = self.meta.clone();
            doc["format"] = json!("ai-work-ledger-chain");
            doc["version"] = json!(1);
            doc
        }

        fn rows(&self) -> Vec<u8> {
            self.blocks.iter().flat_map(line).collect()
        }

        fn read(&self, doc: &[u8], rows: &[u8]) -> Result<Value> {
            let last = self.blocks.last().context("missing test block")?;
            import(
                doc,
                rows,
                CHAIN,
                self.meta["genesis"].as_str().context("genesis")?,
                u64::try_from(self.blocks.len() - 1)?,
                last["hash"].as_str().context("tip")?,
                NOW,
            )
        }
    }

    #[test]
    fn reordered_keys_and_whitespace() -> Result<()> {
        let s = Sample::new(1, 1)?;
        let reverse = |v: &Value| {
            let fields = v
                .as_object()
                .unwrap()
                .iter()
                .rev()
                .map(|(k, value)| format!("\"{k}\" : {value}"))
                .collect::<Vec<_>>();
            format!(" \t{{ {} }} \r\n", fields.join(", "))
        };
        let rows = s.blocks.iter().map(reverse).collect::<String>();
        let result = s.read(reverse(&s.document()).as_bytes(), rows.as_bytes())?;
        assert_eq!(result, json!({"ledger":s.meta, "blocks":s.blocks}));
        Ok(())
    }

    #[test]
    fn strict_settings_and_duplicate_keys() -> Result<()> {
        let s = Sample::new(1, 1)?;
        let doc = s.document();
        let rows = s.rows();
        for key in ["format", "version", "chain_id", "settings", "genesis"] {
            let mut bad = doc.clone();
            bad.as_object_mut().unwrap().remove(key);
            assert!(s.read(&line(&bad), &rows).is_err());
        }
        for (key, value) in [
            ("extra", json!(0)),
            ("format", json!("other")),
            ("version", json!(true)),
            ("version", json!(2)),
            ("genesis", json!("0".repeat(64))),
        ] {
            let mut bad = doc.clone();
            bad[key] = value;
            assert!(s.read(&line(&bad), &rows).is_err());
        }
        for (key, value) in [
            ("max_tx_per_block", json!(true)),
            ("rules_version", json!(true)),
            ("extra", json!(0)),
            ("target_seconds", json!(61)),
            ("max_tx_per_block", json!(0)),
        ] {
            let mut bad = doc.clone();
            bad["settings"][key] = value;
            assert!(s.read(&line(&bad), &rows).is_err());
        }
        let duplicate = doc.to_string().replacen('{', "{\"version\":1,", 1);
        assert!(s.read(duplicate.as_bytes(), &rows).is_err());
        let duplicate = std::str::from_utf8(&rows)?.replacen('{', "{\"index\":0,", 1);
        assert!(s.read(&line(&doc), duplicate.as_bytes()).is_err());
        let oversized = Sample::new(129, 0)?;
        assert!(
            oversized
                .read(&line(&oversized.document()), &oversized.rows())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn complete_sequence_and_independent_pins() -> Result<()> {
        let s = Sample::new(1, 1)?;
        let doc = line(&s.document());
        let rows = s.rows();
        let first = line(&s.blocks[0]);
        let last = line(&s.blocks[1]);
        let g = s.meta["genesis"].as_str().context("genesis")?;
        let t = s.blocks[1]["hash"].as_str().context("tip")?;
        assert!(s.read(&doc, &rows).is_ok());
        assert!(import(&doc, &first, CHAIN, g, 0, g, NOW).is_ok());
        for bad in [
            vec![],
            first.clone(),
            rows[..rows.len() - 1].to_vec(),
            [rows.clone(), last.clone()].concat(),
            [last, first.clone()].concat(),
            [first.clone(), first].concat(),
            [rows.clone(), b"\n".to_vec()].concat(),
        ] {
            assert!(s.read(&doc, &bad).is_err());
        }
        for h in [0, 2, u64::MAX] {
            assert!(import(&doc, &rows, CHAIN, g, h, t, NOW).is_err());
        }
        assert!(import(&doc, &rows, "other", g, 1, t, NOW).is_err());
        assert!(import(&doc, &rows, CHAIN, t, 1, t, NOW).is_err());
        assert!(import(&doc, &rows, CHAIN, g, 1, g, NOW).is_err());
        assert!(import(&doc, &rows, CHAIN, g, 1, t, 0).is_err());
        let mut bad = s.blocks[1].clone();
        bad["transactions"][0]["amount"] = json!(999);
        let hash = wire::block_hash(&bad);
        bad["hash"] = json!(hash);
        let forged = [line(&s.blocks[0]), line(&bad)].concat();
        assert!(import(&doc, &forged, CHAIN, g, 1, &hash, NOW).is_err());
        Ok(())
    }

    #[test]
    fn exact_byte_limits() -> Result<()> {
        let s = Sample::new(1, 0)?;
        let doc = s.document();
        for n in [4095, 4096, 4097] {
            assert_eq!(s.read(&padded(&doc, n), &s.rows()).is_ok(), n <= 4096);
        }
        for n in [5120, 5121, 5122] {
            assert_eq!(
                s.read(&line(&doc), &padded(&s.blocks[0], n)).is_ok(),
                n <= 5121
            );
        }
        let s = Sample::new(128, 7)?;
        let doc = line(&s.document());
        let mut rows = Vec::new();
        for block in &s.blocks[..7] {
            rows.extend(padded(block, 4096 * 128 + 1025));
        }
        rows.extend(padded(
            &s.blocks[7],
            DOCUMENT_LIMIT - doc.len() - rows.len(),
        ));
        assert!(s.read(&doc, &rows).is_ok());
        rows.insert(rows.len() - 1, b' ');
        assert!(s.read(&doc, &rows).is_err());
        Ok(())
    }
}
