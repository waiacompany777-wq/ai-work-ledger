use super::*;
use crate::{ledger, wire};
use serde_json::{Value, json};

const SETTINGS: &[u8] = include_bytes!("../../../../fixtures-store/ledger.json");
const ROWS: &[u8] = include_bytes!("../../../../fixtures-store/blocks.jsonl");
const EXPECTED: &[u8] = include_bytes!("../../../../fixtures-store/expected.json");
const NOW: u64 = 1_797_565_489;
const LIMIT: usize = 4 * 1024 * 1024;
const MINER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
type Seal = (Vec<u8>, String);

fn parse(raw: &[u8]) -> Value {
    wire::parse(raw).unwrap()
}

fn blocks(rows: &[u8]) -> Vec<Value> {
    rows.split_inclusive(|&c| c == b'\n').map(parse).collect()
}

fn line(v: &Value) -> Vec<u8> {
    let mut bytes = wire::canonical(v);
    bytes.push(b'\n');
    bytes
}

fn encode(b: &[Value]) -> Vec<u8> {
    b.iter().flat_map(line).collect()
}

fn prefix(rows: &[u8], height: usize) -> &[u8] {
    let end = rows
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c == b'\n')
        .nth(height)
        .unwrap()
        .0;
    &rows[..=end]
}

fn pin<'a>(doc: &'a Value, last: &'a Value) -> Tip<'a> {
    Tip {
        chain: doc["chain_id"].as_str().unwrap(),
        genesis: doc["genesis"].as_str().unwrap(),
        height: last["index"].as_u64().unwrap(),
        tip: last["hash"].as_str().unwrap(),
    }
}

fn latest(expected: &Value) -> Tip<'_> {
    Tip {
        chain: expected["chain"].as_str().unwrap(),
        genesis: expected["genesis"].as_str().unwrap(),
        height: expected["height"].as_u64().unwrap(),
        tip: expected["tip"].as_str().unwrap(),
    }
}

fn trimmed_seal() -> Seal {
    let doc = parse(SETTINGS);
    let b = blocks(ROWS);
    issue(SETTINGS, prefix(ROWS, 32), &pin(&doc, &b[32]), 32, NOW).unwrap()
}

#[derive(Clone, Copy)]
struct Input<'a> {
    settings: &'a [u8],
    rows: &'a [u8],
    current: &'a Tip<'a>,
    now: u64,
}

fn fixture<'a>(current: &'a Tip<'a>) -> Input<'a> {
    Input {
        settings: SETTINGS,
        rows: ROWS,
        current,
        now: NOW + 60,
    }
}

impl Input<'_> {
    fn read(self, bytes: Option<&[u8]>, digest: Option<&str>) -> (anyhow::Result<Report>, usize) {
        let before = wire::signature_count();
        let result = load(
            self.settings,
            self.rows,
            self.current,
            self.now,
            bytes,
            digest,
        );
        let after = wire::signature_count();
        (result, after - before)
    }

    fn checked(self, seal: Option<&Seal>, reused: u64) -> (Value, usize) {
        let (result, calls) = self.read(seal.map(|s| s.0.as_slice()), seal.map(|s| s.1.as_str()));
        let report = result.unwrap();
        assert_eq!(report.reused, reused);
        assert_eq!(report.checked, (self.current.height - reused) as usize);
        (report.summary, calls)
    }

    fn reject(self, seal: &Seal) {
        assert!(self.read(None, None).0.is_err());
        assert!(self.read(Some(&seal.0), Some(&seal.1)).0.is_err());
        assert!(issue(self.settings, self.rows, self.current, 32, self.now).is_err());
    }
}

#[test]
fn independent_bytes_resume_after_append_and_clock_change() {
    let expected = parse(EXPECTED);
    let current = latest(&expected);
    let input = fixture(&current);
    assert_eq!(blocks(ROWS).len(), 51);
    let (cold, calls) = input.checked(None, 0);
    assert_eq!(calls, 147);
    assert_eq!(cold["balances"], expected["balances"]);
    assert_eq!(cold["cumulative_work"], expected["work"]);
    assert_eq!(cold["tip"], expected["tip"]);

    let (bytes, digest) = trimmed_seal();
    assert_eq!(digest, wire::sha(&bytes));
    let persisted = bytes.clone();
    drop(bytes);
    let seal = (persisted, digest);
    assert_eq!(input.checked(Some(&seal), 32), (cold.clone(), 54));
    let issued = issue(SETTINGS, ROWS, &current, 32, NOW).unwrap();
    assert_eq!(issued, issue(SETTINGS, ROWS, &current, 32, NOW).unwrap());
    assert_eq!(input.checked(Some(&issued), 32), (cold, 54));
}

#[test]
fn future_limit_uses_actual_tip_even_without_suffix() {
    let doc = parse(SETTINGS);
    let b = blocks(ROWS);
    let seal = trimmed_seal();
    for h in [32, 50] {
        let current = pin(&doc, &b[h]);
        let timestamp = b[h]["timestamp"].as_u64().unwrap();
        let input = Input {
            rows: prefix(ROWS, h),
            now: timestamp - 7200,
            ..fixture(&current)
        };
        let (cold, _) = input.checked(None, 0);
        assert_eq!(
            input.checked(Some(&seal), 32),
            (cold, if h == 32 { 0 } else { 54 })
        );
        for now in [timestamp - 7201, 1u64 << 63, u64::MAX] {
            Input { now, ..input }.reject(&seal);
        }
    }
}

#[test]
fn missing_corrupt_or_unpinned_capsule_requires_full_signatures() {
    let expected = parse(EXPECTED);
    let current = latest(&expected);
    let input = fixture(&current);
    let (bytes, digest) = trimmed_seal();
    let mut flipped = bytes.clone();
    flipped[bytes.len() / 2] ^= 1;
    let wrong = "0".repeat(64);
    let cold = input.checked(None, 0);
    for (candidate, trusted) in [
        (None, Some(digest.as_str())),
        (Some(bytes.as_slice()), None),
        (Some(bytes.as_slice()), Some(wrong.as_str())),
        (Some(bytes.as_slice()), Some("invalid")),
        (Some(flipped.as_slice()), Some(digest.as_str())),
        (Some(&bytes[..bytes.len() - 1]), Some(digest.as_str())),
        (Some(b"{".as_slice()), Some(digest.as_str())),
    ] {
        let (report, calls) = input.read(candidate, trusted);
        let report = report.unwrap();
        assert_eq!((report.reused, report.checked, calls), (0, 50, 147));
        assert_eq!(report.summary, cold.0);
    }
}

#[test]
fn valid_lexical_changes_invalidate_raw_identity() {
    let expected = parse(EXPECTED);
    let current = latest(&expected);
    let input = fixture(&current);
    let seal = trimmed_seal();
    let cold = input.checked(None, 0);
    let first = prefix(ROWS, 0);
    let genesis = parse(first);
    let fields = genesis
        .as_object()
        .unwrap()
        .iter()
        .rev()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect::<Vec<_>>();
    let reordered = format!("{{{}}}\n", fields.join(","));
    assert_ne!(first, reordered.as_bytes());
    let reordered = [reordered.as_bytes(), &ROWS[first.len()..]].concat();
    let crlf = std::str::from_utf8(ROWS).unwrap().replace('\n', "\r\n");
    let padded = [b" ".as_slice(), ROWS].concat();
    let settings = [SETTINGS, b" \t"].concat();
    for changed in [
        Input {
            rows: &reordered,
            ..input
        },
        Input {
            rows: crlf.as_bytes(),
            ..input
        },
        Input {
            rows: &padded,
            ..input
        },
        Input {
            settings: &settings,
            ..input
        },
    ] {
        assert_eq!(changed.checked(Some(&seal), 0), cold);
    }
    let mut suffix = ROWS.to_vec();
    suffix.insert(prefix(ROWS, 32).len(), b' ');
    assert_eq!(
        Input {
            rows: &suffix,
            ..input
        }
        .checked(Some(&seal), 32),
        (cold.0, 54)
    );
}

#[test]
fn rejects_early_suffix_corruption_and_invalid_issuance() {
    let expected = parse(EXPECTED);
    let current = latest(&expected);
    let input = fixture(&current);
    let seal = trimmed_seal();
    let original = blocks(ROWS);
    for kind in 0..3 {
        let mut b = original.clone();
        match kind {
            0 => {
                let signatures = &mut b[34]["transactions"][1]["signatures"];
                let key = signatures
                    .as_object()
                    .unwrap()
                    .keys()
                    .next()
                    .unwrap()
                    .clone();
                let mut sig = signatures[&key].as_str().unwrap().to_owned();
                let replacement = if sig.starts_with('0') { "1" } else { "0" };
                sig.replace_range(..1, replacement);
                signatures[&key] = json!(sig);
            }
            1 => b[34]["prev_hash"] = original[0]["hash"].clone(),
            _ => b[34]["timestamp"] = original[33]["timestamp"].clone(),
        }
        let hash = wire::block_hash(&b[34]);
        b[34]["hash"] = json!(hash);
        let doc = parse(SETTINGS);
        let current = pin(&doc, &b[34]);
        let rows = [prefix(ROWS, 32), &encode(&b[33..35])].concat();
        Input {
            current: &current,
            rows: &rows,
            ..input
        }
        .reject(&seal);
    }
    for h in [0, 1, 31, 33, 50, 64, u64::MAX] {
        assert!(issue(SETTINGS, ROWS, &current, h, NOW).is_err());
    }
}

#[test]
fn independent_current_pin_prevents_substitution_and_rewind() {
    let expected = parse(EXPECTED);
    let current = latest(&expected);
    let input = fixture(&current);
    let seal = trimmed_seal();
    for bad in [
        Tip {
            chain: "other",
            ..current
        },
        Tip {
            genesis: current.tip,
            ..current
        },
        Tip {
            tip: current.genesis,
            ..current
        },
        Tip {
            height: 49,
            ..current
        },
        Tip {
            height: 51,
            ..current
        },
        Tip {
            height: u64::MAX,
            ..current
        },
    ] {
        Input {
            current: &bad,
            ..input
        }
        .reject(&seal);
    }
    for h in [0, 31, 32, 49] {
        Input {
            rows: prefix(ROWS, h),
            ..input
        }
        .reject(&seal);
    }
}

#[test]
fn strict_json_and_size_limits_apply_on_hits_and_misses() {
    let expected = parse(EXPECTED);
    let current = latest(&expected);
    let input = fixture(&current);
    let seal = trimmed_seal();
    let mut settings = SETTINGS.to_vec();
    settings.resize(4096, b' ');
    assert_eq!(
        Input {
            settings: &settings,
            ..input
        }
        .checked(Some(&seal), 0)
        .1,
        147
    );
    settings.push(b' ');
    Input {
        settings: &settings,
        ..input
    }
    .reject(&seal);
    let duplicate = std::str::from_utf8(SETTINGS)
        .unwrap()
        .replacen('{', "{\"version\":1,", 1);
    Input {
        settings: duplicate.as_bytes(),
        ..input
    }
    .reject(&seal);
    let cut = prefix(ROWS, 32).len();
    let duplicate = std::str::from_utf8(&ROWS[cut..])
        .unwrap()
        .replacen('{', "{\"index\":33,", 1);
    let duplicate = [&ROWS[..cut], duplicate.as_bytes()].concat();
    for rows in [
        &ROWS[..ROWS.len() - 1],
        duplicate.as_slice(),
        b"\n".as_slice(),
    ] {
        Input { rows, ..input }.reject(&seal);
    }
    let end = prefix(ROWS, 33).len();
    let mut padded = ROWS.to_vec();
    padded.splice(cut..cut, vec![b' '; 3 * 4096 + 1025 - (end - cut)]);
    assert_eq!(
        Input {
            rows: &padded,
            ..input
        }
        .checked(Some(&seal), 32)
        .1,
        54
    );
    padded.insert(cut, b' ');
    Input {
        rows: &padded,
        ..input
    }
    .reject(&seal);
}

#[test]
fn mixed_record_state_matches_full_replay() {
    let settings = include_bytes!("../../../../fixtures-checkpoint/ledger.json");
    let rows = include_bytes!("../../../../fixtures-checkpoint/blocks.jsonl");
    let doc = parse(settings);
    let b = blocks(rows);
    assert_eq!(b.len(), 33);
    let current = pin(&doc, b.last().unwrap());
    let now = b.last().unwrap()["timestamp"].as_u64().unwrap() + 60;
    let seal = issue(settings, prefix(rows, 32), &pin(&doc, &b[32]), 32, now).unwrap();
    let input = Input {
        settings,
        rows,
        current: &current,
        now: now + 1,
    };
    let mut meta = doc.clone();
    meta.as_object_mut().unwrap().remove("format");
    meta.as_object_mut().unwrap().remove("version");
    let expected = ledger::replay(&meta, &b, input.now).unwrap();
    assert_eq!(input.checked(None, 0).0, expected);
    assert_eq!(input.checked(Some(&seal), 32).0, expected);
    let at_seal = pin(&doc, &b[32]);
    let empty = Input {
        rows: prefix(rows, 32),
        current: &at_seal,
        ..input
    };
    assert_eq!(
        empty.checked(Some(&seal), 32),
        (empty.checked(None, 0).0, 0)
    );
}

#[test]
fn mined_retarget_preserves_complete_history_across_seals() {
    let mut settings = parse(SETTINGS)["settings"].clone();
    settings["difficulty"] = json!(1);
    settings["adjust_interval"] = json!(32);
    let (meta, genesis) = ledger::init("store-test", &settings, 100_000).unwrap();
    let mut doc = meta.clone();
    doc["format"] = json!("ai-work-ledger-chain");
    doc["version"] = json!(1);
    let raw = line(&doc);
    let mut b = vec![genesis];
    for _ in 0..66 {
        let next = ledger::mine(&meta, &b, &[], MINER, 12_000, 100_000).unwrap();
        b.push(next);
    }
    let rows = encode(&b);
    for split in [32, 64] {
        let seal = issue(
            &raw,
            prefix(&rows, split),
            &pin(&doc, &b[split]),
            split as u64,
            12_000,
        )
        .unwrap();
        for h in [33, 34, 35, 66].into_iter().filter(|&h| h > split) {
            let current = pin(&doc, &b[h]);
            let input = Input {
                settings: &raw,
                rows: prefix(&rows, h),
                current: &current,
                now: 12_001,
            };
            let expected = ledger::replay(&meta, &b[..=h], input.now).unwrap();
            assert_eq!(input.checked(None, 0).0, expected);
            assert_eq!(input.checked(Some(&seal), split as u64), (expected, 0));
        }
    }
}

#[test]
fn raw_and_normalized_document_caps() {
    let doc = parse(SETTINGS);
    let mut meta = doc.clone();
    meta.as_object_mut().unwrap().remove("format");
    meta.as_object_mut().unwrap().remove("version");
    let b = blocks(ROWS);
    let seal = trimmed_seal();
    let mut rows = prefix(ROWS, 32).to_vec();
    let mut normalized = wire::canonical(&json!({"ledger": meta, "blocks": &b[..=32]})).len();
    let mut last = b[32].clone();
    let mut next = ledger::mine(&meta, &b[..=32], &[], MINER, NOW, 1).unwrap();
    let mut tested_raw = false;
    let now = NOW + 100_000;
    while normalized <= LIMIT {
        let height = last["index"].as_u64().unwrap() + 1;
        next["index"] = json!(height);
        next["transactions"][0]["nonce"] = json!(height);
        next["timestamp"] = json!(last["timestamp"].as_u64().unwrap() + 1);
        next["prev_hash"] = last["hash"].clone();
        let hash = wire::block_hash(&next);
        next["hash"] = json!(hash);
        let raw = line(&next);
        if !tested_raw && SETTINGS.len() + rows.len() + raw.len() > LIMIT {
            let current = pin(&doc, &last);
            let mut exact = rows.clone();
            exact.pop();
            exact.resize(LIMIT - SETTINGS.len() - 1, b' ');
            exact.push(b'\n');
            let input = Input {
                settings: SETTINGS,
                rows: &exact,
                current: &current,
                now,
            };
            assert_eq!(input.checked(Some(&seal), 32).0, input.checked(None, 0).0);
            exact.insert(exact.len() - 1, b' ');
            Input {
                settings: SETTINGS,
                rows: &exact,
                current: &current,
                now,
            }
            .reject(&seal);
            tested_raw = true;
        }
        // Each appended canonical JSONL line replaces its LF with an array comma.
        normalized += raw.len();
        rows.extend(raw);
        last = next.clone();
    }
    assert!(tested_raw);
    assert_eq!(
        wire::canonical(&json!({"ledger": meta, "blocks": blocks(&rows)})).len(),
        normalized
    );
    assert!(normalized > LIMIT);
    let current = pin(&doc, &last);
    Input {
        settings: SETTINGS,
        rows: &rows,
        current: &current,
        now,
    }
    .reject(&seal);
}
