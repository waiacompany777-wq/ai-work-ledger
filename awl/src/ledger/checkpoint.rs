use crate::wire;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const CHECKPOINT_INTERVAL: u64 = 32;
const MAX_DEPTH: usize = 8;

struct Budget {
    remaining: usize,
    limit: usize,
}

impl Budget {
    fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            limit,
        }
    }

    fn take(&mut self, bytes: usize) -> Result<()> {
        self.remaining = self.remaining.checked_sub(bytes).with_context(|| {
            format!("checkpoint data exceeds {} MiB", self.limit / (1024 * 1024))
        })?;
        Ok(())
    }

    fn string(&mut self, text: &str) -> Result<()> {
        ensure!(
            text.len() <= self.remaining,
            "checkpoint string exceeds budget"
        );
        self.take(serde_json::to_string(text)?.len())
    }

    // Bound traversal and compact JSON size before invoking the ledger scanner.
    // The deepest supported record contains a nested commitment in its payload.
    fn value(&mut self, value: &Value, depth: usize) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "checkpoint input nested too deeply");
        match value {
            Value::Object(fields) => {
                self.take(2)?;
                self.take(fields.len().saturating_sub(1))?;
                for (key, item) in fields {
                    self.string(key)?;
                    self.take(1)?;
                    self.value(item, depth + 1)?;
                }
            }
            Value::Array(items) => {
                self.take(2)?;
                self.take(items.len().saturating_sub(1))?;
                for item in items {
                    self.value(item, depth + 1)?;
                }
            }
            Value::String(text) => self.string(text)?,
            Value::Number(number) => {
                ensure!(
                    number.is_u64() || number.is_i64(),
                    "non-integer checkpoint input"
                );
                self.take(number.to_string().len())?;
            }
            Value::Bool(true) => self.take(4)?,
            Value::Bool(false) => self.take(5)?,
            Value::Null => self.take(4)?,
        }
        Ok(())
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("invalid checkpoint string field {key}"))
}

type Fields = BTreeMap<&'static str, Vec<u8>>;

fn body_len(fields: &Fields, limit: usize) -> Result<usize> {
    // Check the entire output before allocating the body or updating the hash.
    let mut budget = Budget::new(limit);
    budget.take(2)?; // Braces.
    budget.take(fields.len().saturating_sub(1))?; // Commas.
    for (key, value) in fields {
        budget.take(key.len())?;
        budget.take(3)?; // Two quotes and a colon for each fixed ASCII key.
        budget.take(value.len())?;
    }
    Ok(limit - budget.remaining)
}

fn emit_body(fields: &Fields, mut emit: impl FnMut(&[u8])) {
    emit(b"{");
    for (index, (key, value)) in fields.iter().enumerate() {
        if index != 0 {
            emit(b",");
        }
        emit(b"\"");
        emit(key.as_bytes());
        emit(b"\":");
        emit(value);
    }
    emit(b"}");
}

fn digest_fields(fields: &Fields) -> Result<String> {
    body_len(fields, wire::PEER_STATE_LIMIT)?;
    let mut digest = Sha256::new();
    emit_body(fields, |part| digest.update(part));
    Ok(hex::encode(digest.finalize()))
}

/// Reconstruct the checkpoint body from genesis through the supplied tip.
///
/// The caller supplies the complete prefix ending at the checkpoint height.
/// No imported checkpoint contributes to validation or state reconstruction.
/// The returned canonical JSON body has no trailing line feed.
pub fn checkpoint_body(meta: &Value, blocks: &[Value], now: u64) -> Result<Vec<u8>> {
    let fields = checkpoint_fields(meta, blocks, now, MAX_BYTES)?;
    let mut body = Vec::new();
    body.try_reserve_exact(body_len(&fields, MAX_BYTES)?)?;
    emit_body(&fields, |part| body.extend_from_slice(part));
    Ok(body)
}

/// Replay the complete prefix and return the lowercase SHA-256 of its canonical
/// checkpoint body. Peer input and output each have an independent size limit.
pub fn peer_checkpoint_digest(meta: &Value, blocks: &[Value], now: u64) -> Result<String> {
    let fields = checkpoint_fields(meta, blocks, now, wire::PEER_STATE_LIMIT)?;
    digest_fields(&fields)
}

fn checkpoint_fields(
    meta: &Value,
    blocks: &[Value],
    now: u64,
    input_limit: usize,
) -> Result<Fields> {
    let height = u64::try_from(
        blocks
            .len()
            .checked_sub(1)
            .context("missing checkpoint genesis")?,
    )?;
    ensure!(
        height >= CHECKPOINT_INTERVAL && height % CHECKPOINT_INTERVAL == 0,
        "checkpoint height must be a positive multiple of 32"
    );

    let mut input = Budget::new(input_limit);
    input.value(meta, 0)?;
    for block in blocks {
        input.value(block, 0)?;
        input.take(1)?; // Each stored block line includes its LF.
    }

    let history = super::scan(meta, blocks, now).context("checkpoint replay failed")?;
    ensure!(history.height == height, "checkpoint height mismatch");

    let summary = history.state.summary();
    let summary = summary
        .as_object()
        .context("invalid checkpoint state summary")?;
    let summary_keys = ["balances", "nonces", "works", "minted", "burned"];
    ensure!(
        summary.len() == summary_keys.len(),
        "unexpected checkpoint state summary fields"
    );

    let mut humans = Map::new();
    let mut agents = Map::new();
    let mut revoked = Map::new();
    let mut outputs = BTreeSet::<(&str, &str, &str)>::new();
    let mut attests = BTreeMap::<(&str, &str), &Value>::new();

    // Replay above establishes validity. Recover the full payloads and signed
    // records that the compact consensus state deliberately does not retain.
    for (index, block) in blocks.iter().enumerate().skip(1) {
        let transactions = block
            .get("transactions")
            .and_then(Value::as_array)
            .context("missing checkpoint transactions")?;
        let (_, ordinary) = transactions
            .split_first()
            .context("missing checkpoint coinbase")?;

        for record in ordinary {
            let body = record
                .get("body")
                .context("missing checkpoint record body")?;
            let sender = text(body, "sender")?;
            let payload = body
                .get("payload")
                .context("missing checkpoint record payload")?;

            match text(body, "type")? {
                "HUMAN_REGISTER" => {
                    ensure!(
                        humans.insert(sender.to_owned(), payload.clone()).is_none(),
                        "duplicate checkpoint human"
                    );
                }
                "AI_REGISTER" => {
                    let address = text(payload, "agent_address")?;
                    let mut agent = payload
                        .as_object()
                        .context("invalid checkpoint agent payload")?
                        .clone();
                    ensure!(
                        agent
                            .insert("owner".into(), Value::String(sender.to_owned()))
                            .is_none(),
                        "unexpected owner in checkpoint agent payload"
                    );
                    ensure!(
                        agents
                            .insert(address.to_owned(), Value::Object(agent))
                            .is_none(),
                        "duplicate checkpoint agent"
                    );
                }
                "AI_REVOKE" => {
                    let address = text(payload, "agent_address")?;
                    ensure!(
                        revoked
                            .insert(address.to_owned(), Value::from(u64::try_from(index)?))
                            .is_none(),
                        "duplicate checkpoint revocation"
                    );
                }
                "WORK_CLAIM" => {
                    let scheme = text(payload, "commitment_scheme")?;
                    let output = text(payload, "output_commit")?;
                    ensure!(
                        outputs.insert((sender, scheme, output)),
                        "duplicate checkpoint output"
                    );
                }
                "ATTEST" => {
                    let work_id = text(payload, "work_id")?;
                    ensure!(
                        attests.insert((work_id, sender), record).is_none(),
                        "duplicate checkpoint attestation"
                    );
                }
                "TRANSFER" => {}
                _ => bail!("unknown checkpoint record type"),
            }
        }
    }

    // Python's tuple ordering is lexicographic on the original strings.
    // Sort before JSON encoding so escaping cannot affect that ordering.
    let outputs = serde_json::to_value(outputs)?;

    // Python encode_state flattens each tuple key into [work_id, sender, record].
    let attests = serde_json::to_value(
        attests
            .into_iter()
            .map(|((work_id, sender), record)| (work_id, sender, record))
            .collect::<Vec<_>>(),
    )?;

    let mut fields = Fields::new();
    for key in summary_keys {
        let value = summary
            .get(key)
            .with_context(|| format!("missing checkpoint state field {key}"))?;
        fields.insert(key, wire::canonical(value));
    }
    fields.insert("humans", wire::canonical(&Value::Object(humans)));
    fields.insert("agents", wire::canonical(&Value::Object(agents)));
    fields.insert("revoked", wire::canonical(&Value::Object(revoked)));
    fields.insert("outputs", wire::canonical(&outputs));
    fields.insert("attests", wire::canonical(&attests));

    // Only scanner-derived unsigned integers bypass the JSON value encoder.
    // Their decimal representation must remain unquoted and lossless.
    fields.insert("target", history.target.to_str_radix(10).into_bytes());
    fields.insert("work", history.work.to_str_radix(10).into_bytes());

    Ok(fields)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_field_matches_independent_canonical_bytes() -> Result<()> {
        let text = "x".repeat(MAX_BYTES + 1);
        let expected = format!(r#"{{"a":"{text}","z":0}}"#);
        let fields = Fields::from([("z", b"0".to_vec()), ("a", serde_json::to_vec(&text)?)]);
        assert!(body_len(&fields, MAX_BYTES).is_err());
        assert_eq!(body_len(&fields, wire::PEER_STATE_LIMIT)?, expected.len());
        let mut actual = Vec::new();
        emit_body(&fields, |part| actual.extend_from_slice(part));
        assert_eq!(actual, expected.as_bytes());
        assert_eq!(digest_fields(&fields)?, wire::sha(expected.as_bytes()));
        Ok(())
    }

    #[test]
    fn peer_output_budget_includes_framing() -> Result<()> {
        let overhead = br#"{"a":0,"z":""}"#.len();
        let mut field = vec![b'x'; wire::PEER_STATE_LIMIT - overhead + 2];
        field[0] = b'"';
        *field.last_mut().unwrap() = b'"';
        let mut fields = Fields::from([("a", b"0".to_vec()), ("z", field)]);
        assert_eq!(
            body_len(&fields, wire::PEER_STATE_LIMIT)?,
            wire::PEER_STATE_LIMIT
        );
        assert_eq!(digest_fields(&fields)?.len(), 64);
        fields.insert("a", b"10".to_vec());
        assert_eq!(
            digest_fields(&fields).unwrap_err().to_string(),
            "checkpoint data exceeds 32 MiB"
        );
        Ok(())
    }

    #[test]
    fn input_limits_are_checked_before_replay() {
        let mut blocks = vec![Value::Null; 33];
        let meta = Value::String("x".repeat(MAX_BYTES));
        assert_eq!(
            checkpoint_body(&meta, &blocks, 0).unwrap_err().to_string(),
            "checkpoint data exceeds 4 MiB"
        );
        assert_eq!(
            peer_checkpoint_digest(&meta, &blocks, 0)
                .unwrap_err()
                .to_string(),
            "checkpoint replay failed"
        );

        // Two string quotes and 33 null lines of five bytes each fill the cap.
        let meta = Value::String("x".repeat(wire::PEER_STATE_LIMIT - 2 - 5 * blocks.len()));
        assert_eq!(
            peer_checkpoint_digest(&meta, &blocks, 0)
                .unwrap_err()
                .to_string(),
            "checkpoint replay failed"
        );
        blocks[32] = Value::Bool(false); // One extra byte.
        assert_eq!(
            peer_checkpoint_digest(&meta, &blocks, 0)
                .unwrap_err()
                .to_string(),
            "checkpoint data exceeds 32 MiB"
        );
    }

    #[test]
    fn peer_preserves_depth_and_integer_checks() {
        let blocks = vec![Value::Null; 33];
        let mut nested = Value::Null;
        for _ in 0..=MAX_DEPTH {
            nested = Value::Array(vec![nested]);
        }
        assert_eq!(
            peer_checkpoint_digest(&nested, &blocks, 0)
                .unwrap_err()
                .to_string(),
            "checkpoint input nested too deeply"
        );
        assert_eq!(
            peer_checkpoint_digest(&Value::from(1.5), &blocks, 0)
                .unwrap_err()
                .to_string(),
            "non-integer checkpoint input"
        );
    }

    #[test]
    fn python_body_matches_full_replay() -> Result<()> {
        for (settings, rows, cache) in [
            (
                &include_bytes!("../../../fixtures-store/ledger.json")[..],
                &include_bytes!("../../../fixtures-store/blocks.jsonl")[..],
                &include_bytes!("../../../fixtures-checkpoint/transfers.json")[..],
            ),
            (
                &include_bytes!("../../../fixtures-checkpoint/ledger.json")[..],
                &include_bytes!("../../../fixtures-checkpoint/blocks.jsonl")[..],
                &include_bytes!("../../../fixtures-checkpoint/verified_state.json")[..],
            ),
        ] {
            let mut meta = wire::parse(settings)?;
            let obj = meta.as_object_mut().unwrap();
            obj.remove("format");
            obj.remove("version");
            let blocks = rows
                .split_inclusive(|&b| b == b'\n')
                .take(33)
                .map(wire::parse)
                .collect::<Result<Vec<_>>>()?;
            let expected = cache.split(|&b| b == b'\n').nth(1).unwrap();
            let actual = checkpoint_body(&meta, &blocks, 1_900_000_000)?;
            assert_eq!(wire::sha(&actual), wire::sha(expected));
            assert_eq!(actual, expected);
            assert_eq!(
                peer_checkpoint_digest(&meta, &blocks, 1_900_000_000)?,
                wire::sha(expected)
            );
            assert!(checkpoint_body(&meta, &blocks[..32], 1_900_000_000).is_err());
            assert!(peer_checkpoint_digest(&meta, &blocks[..32], 1_900_000_000).is_err());
            let mut damaged = blocks;
            damaged[1]["index"] = Value::from(2);
            assert_eq!(
                peer_checkpoint_digest(&meta, &damaged, 1_900_000_000)
                    .unwrap_err()
                    .to_string(),
                "checkpoint replay failed"
            );
        }
        Ok(())
    }
}
