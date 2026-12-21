use anyhow::{Context, Result, ensure};
use awl::{ledger, wire};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const HISTORY_LIMIT: u64 = 4 * 1024 * 1024;
const PIN_LIMIT: u64 = 16 * 1024;

fn read_input(path: &Path, limit: u64, files: &mut BTreeSet<(u64, u64)>) -> Result<Value> {
    let before = fs::symlink_metadata(path)?;
    ensure!(before.is_file(), "expected a regular input file");
    ensure!(before.len() <= limit, "input too large");

    let file = File::open(path)?;
    let meta = file.metadata()?;
    let identity = (meta.dev(), meta.ino());
    ensure!(
        meta.is_file() && identity == (before.dev(), before.ino()),
        "input changed while opening"
    );
    ensure!(files.insert(identity), "inputs must be separate files");

    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "input too large");
    wire::parse(&bytes)
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .with_context(|| format!("invalid string field {key}"))
}

fn number(value: &Value, key: &str) -> Result<u64> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .with_context(|| format!("invalid integer field {key}"))
}

fn genesis(meta: &Value) -> Result<&str> {
    meta["genesis"]
        .as_str()
        .or_else(|| meta["genesis"]["hash"].as_str())
        .filter(|s| !s.is_empty())
        .context("missing genesis hash")
}

fn check_pin(meta: &Value, summary: &Value, pin: &Value) -> Result<()> {
    ensure!(
        pin.as_object().is_some_and(|p| p.len() == 4),
        "expected an independent four-field pin"
    );
    ensure!(
        text(pin, "chain_id")? == text(meta, "chain_id")?
            && text(pin, "genesis")? == genesis(meta)?
            && number(pin, "height")? == number(summary, "height")?
            && text(pin, "tip")? == text(summary, "tip")?,
        "history does not match its pin"
    );
    Ok(())
}

struct History {
    meta: Value,
    blocks: Vec<Value>,
    height: u64,
    tip: String,
    offset: usize,
}

impl History {
    fn validate(mut input: Value, pin: &Value, now: u64) -> Result<Self> {
        let object = input.as_object_mut().context("invalid history")?;
        let meta = object.remove("ledger").context("missing ledger")?;
        let Some(Value::Array(blocks)) = object.remove("blocks") else {
            anyhow::bail!("missing block array");
        };
        let summary = ledger::replay(&meta, &blocks, now)?;
        check_pin(&meta, &summary, pin)?;
        let height = number(&summary, "height")?;
        let offset = blocks
            .len()
            .checked_sub(usize::try_from(height)?)
            .context("incomplete history")?;
        ensure!(offset <= 1, "unexpected block count");

        Ok(Self {
            meta,
            blocks,
            height,
            tip: text(&summary, "tip")?.to_owned(),
            offset,
        })
    }

    fn tip_at(&self, height: u64, now: u64) -> Result<String> {
        ensure!(height <= self.height, "height outside history");
        if height == self.height {
            return Ok(self.tip.clone());
        }
        if height == 0 {
            return Ok(genesis(&self.meta)?.to_owned());
        }
        let end = self.offset + usize::try_from(height)?;
        let summary = ledger::replay(&self.meta, &self.blocks[..end], now)?;
        ensure!(number(&summary, "height")? == height, "invalid prefix");
        Ok(text(&summary, "tip")?.to_owned())
    }
}

// Compare replayed prefix tips, not incidental JSON envelope differences.
fn fork_height(limit: u64, mut same: impl FnMut(u64) -> Result<bool>) -> Result<u64> {
    ensure!(limit > 0 && !same(limit)?, "histories do not form a fork");
    let (mut low, mut high) = (0, limit);
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if same(middle)? {
            low = middle;
        } else {
            high = middle;
        }
    }
    Ok(low)
}

fn records(block: &Value) -> Result<&[Value]> {
    let mut found = None;
    for container in [block, &block["body"]] {
        for key in ["records", "ordinary", "transactions", "txs"] {
            if let Some(value) = container.get(key) {
                ensure!(found.is_none(), "ambiguous block record arrays");
                found = Some(value.as_array().context("invalid block record array")?);
            }
        }
    }
    Ok(found.context("missing block record array")?.as_slice())
}

type Source<'a> = (&'a str, u64, usize);

struct Item<'a> {
    record: &'a Value,
    sources: BTreeSet<Source<'a>>,
}

#[derive(Default)]
struct View<'a> {
    // The body ID alone cannot distinguish alternative signed envelopes.
    items: BTreeMap<(String, Vec<u8>), Item<'a>>,
    changed: bool,
}

impl<'a> View<'a> {
    fn add(&mut self, record: &'a Value, source: Source<'a>, common: u64) -> Result<()> {
        let body = &record["body"];
        let kind = match body.get("type") {
            Some(_) => text(body, "type")?,
            None if record["type"] == "COINBASE"
                || (source.2 == 0
                    && (record["sender"] == "COINBASE" || body["sender"] == "COINBASE")) =>
            {
                return Ok(());
            }
            None => anyhow::bail!("missing record type"),
        };

        match kind {
            "COINBASE" => return Ok(()),
            "WORK_CLAIM" | "ATTEST" => {}
            "HUMAN_REGISTER" | "AI_REGISTER" | "AI_REVOKE" | "TRANSFER" => {
                if source.1 <= common {
                    return Ok(());
                }
                // The view does not project ownership, revocation or balances.
                self.changed = true;
            }
            _ => anyhow::bail!("unsupported record type"),
        }

        let key = (wire::id(record), wire::canonical(record));
        self.items
            .entry(key)
            .or_insert_with(|| Item {
                record,
                sources: BTreeSet::new(),
            })
            .sources
            .insert(source);
        Ok(())
    }

    fn collect(&mut self, history: &'a History, common: u64) -> Result<()> {
        for (index, block) in history.blocks[history.offset..].iter().enumerate() {
            let height = u64::try_from(index)? + 1;
            for (position, record) in records(block)?.iter().enumerate() {
                self.add(record, (&history.tip, height, position), common)?;
            }
        }
        Ok(())
    }

    fn render(&self, common: u64) -> Result<Vec<Value>> {
        let entries: Vec<_> = self.items.iter().collect();
        let mut held = vec![false; entries.len()];
        let mut edges = vec![Vec::new(); entries.len()];
        let mut ids = BTreeMap::new();
        let mut claims = BTreeMap::new();
        let mut outputs = BTreeMap::new();
        let mut tasks = BTreeMap::new();
        let mut inputs = Vec::new();
        let mut nonces = BTreeMap::new();
        let mut attest_keys = BTreeMap::new();
        let mut attestations = BTreeMap::<&str, Vec<usize>>::new();

        for (i, ((id, _), item)) in entries.iter().copied().enumerate() {
            let body = &item.record["body"];
            let payload = &body["payload"];
            let sender = text(body, "sender")?;
            let nonce = number(body, "nonce")?;
            let kind = text(body, "type")?;

            held[i] |= self.changed && item.sources.iter().any(|s| s.1 > common);
            collision(&mut ids, id.as_str(), i, &mut held);
            collision(&mut nonces, (sender, nonce), i, &mut held);

            match kind {
                "WORK_CLAIM" => {
                    let output = (
                        text(payload, "commitment_scheme")?,
                        text(payload, "output_commit")?,
                    );
                    collision(&mut outputs, output, i, &mut held);
                    if let Some(task) = payload["task_ref"].as_str().filter(|s| !s.is_empty()) {
                        collision(&mut tasks, task, i, &mut held);
                    }
                    let input = &payload["input_commit"];
                    if let (Some(scheme), Some(value)) =
                        (input["scheme"].as_str(), input["value"].as_str())
                    {
                        inputs.push(((scheme, value), i));
                    }
                    claims.insert(id.as_str(), i);
                }
                "ATTEST" => {
                    let parent = text(payload, "work_id")?;
                    text(payload, "verdict")?;
                    collision(&mut attest_keys, (parent, sender), i, &mut held);
                    attestations.entry(parent).or_default().push(i);
                }
                _ => held[i] = true,
            }
        }

        // Resolve after indexing all claims. Duplicate outputs are already
        // held together, so their indexed representative propagates the hold.
        for (input, child) in inputs {
            if let Some(&parent) = outputs.get(&input) {
                edges[parent].push(child);
            }
        }

        // Each later sender record depends on the preceding nonce. All
        // alternatives at a duplicated nonce have already been held.
        let mut previous: Option<(&str, u64, usize)> = None;
        for ((sender, nonce), i) in nonces {
            if let Some((last_sender, last_nonce, last)) = previous {
                if last_sender == sender {
                    edges[last].push(i);
                    if last_nonce.checked_add(1) != Some(nonce) {
                        // Common-prefix non-work records can fill this gap.
                        // Only treat a gap within the divergent suffix as unsafe.
                        if entries[last].1.sources.iter().all(|s| s.1 > common) {
                            held[i] = true;
                        }
                    }
                }
            }
            previous = Some((sender, nonce, i));
        }

        for (parent, children) in attestations {
            let Some(&claim) = claims.get(parent) else {
                for child in children {
                    held[child] = true;
                }
                continue;
            };
            let mut verdicts = BTreeSet::new();
            for child in children {
                let payload = &entries[child].1.record["body"]["payload"];
                verdicts.insert(text(payload, "verdict")?);
                edges[claim].push(child);
            }
            if verdicts.len() > 1 {
                held[claim] = true;
            }
        }

        // Close over commitment, attestation and sender nonce dependencies.
        let mut queue: VecDeque<_> = (0..held.len()).filter(|&i| held[i]).collect();
        while let Some(i) = queue.pop_front() {
            for &child in &edges[i] {
                if !held[child] {
                    held[child] = true;
                    queue.push_back(child);
                }
            }
        }

        let mut result = Vec::with_capacity(entries.len());
        for (i, ((id, _), item)) in entries.into_iter().enumerate() {
            let sources: Vec<_> = item
                .sources
                .iter()
                .map(|&(tip, height, index)| json!({"tip": tip, "height": height, "index": index}))
                .collect();
            result.push(json!({
                "id": id,
                "record": item.record,
                "status": if held[i] { "held" } else { "recovered" },
                "sources": sources,
            }));
        }
        Ok(result)
    }
}

fn collision<K: Ord>(index: &mut BTreeMap<K, usize>, key: K, current: usize, held: &mut [bool]) {
    if let Some(previous) = index.insert(key, current) {
        held[previous] = true;
        held[current] = true;
    }
}

fn reconcile(a: &History, b: &History, now: u64) -> Result<Value> {
    ensure!(a.meta == b.meta, "different ledger metadata");
    ensure!(a.tip != b.tip, "identical tips");
    let common = fork_height(a.height.min(b.height), |height| {
        Ok(a.tip_at(height, now)? == b.tip_at(height, now)?)
    })?;

    let mut view = View::default();
    view.collect(a, common)?;
    view.collect(b, common)?;
    let mut tips = [&a.tip, &b.tip];
    tips.sort_unstable();

    let mut result = json!({
        "chain_id": text(&a.meta, "chain_id")?,
        "genesis": genesis(&a.meta)?,
        "common_height": common,
        "common_tip": a.tip_at(common, now)?,
        "tips": tips,
        "nonwork_changes": view.changed,
        "items": view.render(common)?,
    });
    let digest = wire::sha(&wire::canonical(&result));
    result["digest"] = Value::String(digest);
    Ok(result)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        args.len() == 4,
        "usage: awl-reconcile history1.json pins1.json history2.json pins2.json"
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut files = BTreeSet::new();
    let mut load = |index: usize| -> Result<History> {
        let input = read_input(Path::new(&args[index]), HISTORY_LIMIT, &mut files)?;
        let pin = read_input(Path::new(&args[index + 1]), PIN_LIMIT, &mut files)?;
        History::validate(input, &pin, now)
    };
    let a = load(0)?;
    let b = load(2)?;
    let result = reconcile(&a, &b, now)?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &result)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Projection fixtures bypass consensus validation only in these tests.
    fn record(kind: &str, sender: &str, nonce: u64, payload: Value) -> Value {
        json!({
            "body": {
                "type": kind,
                "sender": sender,
                "nonce": nonce,
                "payload": payload,
            },
            "signature": "first",
        })
    }

    fn claim(sender: &str, nonce: u64, output: &str) -> Value {
        record(
            "WORK_CLAIM",
            sender,
            nonce,
            json!({"commitment_scheme": "v1", "output_commit": output}),
        )
    }

    fn attest(sender: &str, nonce: u64, work: &Value, verdict: &str) -> Value {
        record(
            "ATTEST",
            sender,
            nonce,
            json!({"work_id": wire::id(work), "verdict": verdict}),
        )
    }

    fn project(left: &[Value], right: &[Value]) -> Vec<Value> {
        let mut view = View::default();
        for (tip, branch) in [("left", left), ("right", right)] {
            for (i, record) in branch.iter().enumerate() {
                view.add(record, (tip, 2 + i as u64, 0), 1).unwrap();
            }
        }
        view.render(1).unwrap()
    }

    #[test]
    fn requires_independent_matching_pin_fields() {
        let meta = json!({"chain_id": "c", "genesis": {"hash": "g"}});
        let summary = json!({"height": 7, "tip": "t"});
        let pin = json!({"chain_id": "c", "genesis": "g", "height": 7, "tip": "t"});
        check_pin(&meta, &summary, &pin).unwrap();
        for key in ["chain_id", "genesis", "height", "tip"] {
            let mut bad = pin.clone();
            bad[key] = Value::Null;
            assert!(check_pin(&meta, &summary, &bad).is_err());
        }
        let mut bad = pin;
        bad["tip"] = json!("other");
        assert!(check_pin(&meta, &summary, &bad).is_err());
    }

    #[test]
    fn rejects_identical_and_ancestor_histories() {
        assert!(fork_height(0, |_| Ok(true)).is_err());
        assert!(fork_height(5, |_| Ok(true)).is_err());
        assert_eq!(fork_height(5, |h| Ok(h <= 3)).unwrap(), 3);
        assert_eq!(fork_height(1, |_| Ok(false)).unwrap(), 0);
    }

    #[test]
    fn independent_work_survives_normal_coinbases() {
        let left = [json!({"sender": "COINBASE"}), claim("a", 0, "x")];
        let right = [json!({"body": {"sender": "COINBASE"}}), claim("b", 0, "y")];
        let items = project(&left, &right);
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|item| item["status"] == "recovered"));
    }

    #[test]
    fn exact_duplicates_share_sources_but_signed_variants_survive() {
        let original = claim("a", 0, "x");
        let mut variant = original.clone();
        variant["signature"] = json!("second");
        let rows = project(
            std::slice::from_ref(&original),
            std::slice::from_ref(&original),
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["sources"].as_array().unwrap().len(), 2);
        assert_eq!(rows[0]["status"], "recovered");

        let rows = project(&[original.clone()], &[variant.clone()]);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|r| r["record"] == original));
        assert!(rows.iter().any(|r| r["record"] == variant));
        assert!(rows.iter().all(|r| r["status"] == "held"));
    }

    #[test]
    fn conflict_propagates_across_senders_and_later_work() {
        let first = claim("a", 0, "x");
        let child = attest("b", 0, &first, "pass");
        let later = claim("b", 1, "z");
        let last = attest("c", 0, &later, "pass");
        let left = [first, child, later, last];
        let right = [claim("a", 0, "y")];
        let rows = project(&left, &right);
        assert_eq!(rows.len(), 5);
        assert!(rows.iter().all(|r| r["status"] == "held"));
    }

    #[test]
    fn task_alternatives_hold_all_matching_commitment_dependents() {
        let mut a = claim("a", 0, "x");
        let mut b = claim("b", 0, "y");
        for work in [&mut a, &mut b] {
            work["body"]["payload"]["task_ref"] = json!("task");
        }
        let dependent = |sender: &str, scheme: &str, input: &str| {
            let mut work = claim(sender, 0, sender);
            work["body"]["payload"]["input_commit"] = json!({"scheme": scheme, "value": input});
            work
        };
        let mut unrelated = claim("u", 0, "u");
        unrelated["body"]["payload"]["task_ref"] = Value::Null;
        let left = [
            a,
            dependent("c", "v1", "x"),
            dependent("d", "v1", "c"),
            unrelated,
        ];
        let right = [b, dependent("e", "v1", "y"), dependent("f", "v2", "x")];
        let rows = project(&left, &right);
        assert_eq!(rows.len(), 7);
        for row in rows {
            let sender = row["record"]["body"]["sender"].as_str().unwrap();
            let expected = match sender {
                "u" | "f" => "recovered",
                _ => "held",
            };
            assert_eq!(row["status"], expected, "sender {sender}");
        }
    }

    #[test]
    fn disputed_output_and_missing_parent_are_held() {
        let a = claim("a", 0, "same");
        let b = claim("b", 0, "same");
        let orphan = attest("c", 0, &claim("d", 0, "absent"), "pass");
        let rows = project(&[a, orphan], &[b]);
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|r| r["status"] == "held"));
    }

    #[test]
    fn contradictory_verdicts_hold_the_claim_and_both_attestations() {
        let work = claim("a", 0, "x");
        let yes = attest("b", 0, &work, "pass");
        let no = attest("c", 0, &work, "fail");
        let rows = project(&[work.clone(), yes], &[work, no]);
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|r| r["status"] == "held"));
    }

    #[test]
    fn common_registration_is_distinct_from_branch_changes() {
        let registration = record("AI_REGISTER", "owner", 0, json!({"agent_address": "a"}));
        let work = claim("a", 0, "x");
        let mut view = View::default();
        view.add(&registration, ("left", 1, 0), 1).unwrap();
        view.add(&work, ("left", 2, 0), 1).unwrap();
        assert_eq!(view.render(1).unwrap()[0]["status"], "recovered");

        for kind in ["AI_REGISTER", "HUMAN_REGISTER", "AI_REVOKE", "TRANSFER"] {
            let change = record(kind, "owner", 1, json!({}));
            let rows = project(std::slice::from_ref(&work), &[change]);
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|r| r["status"] == "held"));
        }
    }

    #[test]
    fn source_order_does_not_change_projection_or_digest() {
        let a = claim("a", 0, "x");
        let b = claim("b", 0, "y");
        let entries = [(&a, ("z", 2, 0)), (&b, ("a", 2, 0)), (&a, ("a", 3, 0))];
        let mut forward = View::default();
        let mut reverse = View::default();
        for &(record, source) in &entries {
            forward.add(record, source, 1).unwrap();
        }
        for &(record, source) in entries.iter().rev() {
            reverse.add(record, source, 1).unwrap();
        }
        let x = Value::Array(forward.render(1).unwrap());
        let y = Value::Array(reverse.render(1).unwrap());
        assert_eq!(x, y);
        assert_eq!(
            wire::sha(&wire::canonical(&x)),
            wire::sha(&wire::canonical(&y))
        );
    }
}
