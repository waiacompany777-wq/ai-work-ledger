use super::*;
use awl::wire;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

const TAG: &str = "70e184c0b23dbd1d5ad3bebe61a928de05c43162c611b0d7378f8075db1a878e";
const CACHE: &str = "verified_state.json";
const TMP: &str = "verified_state.json.tmp";
const PYTHON: &[u8] = include_bytes!("../../../fixtures-checkpoint/transfers.json");

trait FixturePlan {
    fn into_plan(self) -> Result<Plan>;
}
impl FixturePlan for Plan {
    fn into_plan(self) -> Result<Plan> {
        Ok(self)
    }
}
impl FixturePlan for Result<Plan> {
    fn into_plan(self) -> Result<Plan> {
        self
    }
}

fn fixture() -> Result<(Plan, Lab, PathBuf)> {
    let p = crate::tests::cache_crash::plan().into_plan()?;
    let lab = Lab::create(&p)?;
    let dir = path(lab.root.path());
    Ok((p, lab, dir))
}

fn parse(settings: &[u8], rows: &[u8]) -> Result<(Value, Vec<Value>)> {
    let mut meta: Value = serde_json::from_slice(settings)?;
    let fields = meta.as_object_mut().unwrap();
    fields.remove("format");
    fields.remove("version");
    assert!(rows.ends_with(b"\n"));
    let blocks = rows
        .split_inclusive(|&b| b == b'\n')
        .map(serde_json::from_slice)
        .collect::<serde_json::Result<Vec<Value>>>()?;
    Ok((meta, blocks))
}

fn fresh(file: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    assert_eq!(f.metadata()?.mode() & 0o7777, 0o600);
    Ok(())
}

fn unchanged<T>(dir: &Path, action: impl FnOnce() -> T) -> T {
    let capture = || {
        let mut files = BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let e = entry.unwrap();
            let m = fs::symlink_metadata(e.path()).unwrap();
            assert!(m.is_file() && m.nlink() == 1);
            files.insert(
                e.file_name(),
                (
                    m.dev(),
                    m.ino(),
                    m.mode(),
                    m.mtime(),
                    m.mtime_nsec(),
                    fs::read(e.path()).unwrap(),
                ),
            );
        }
        files
    };
    let before = capture();
    let result = action();
    assert_eq!(capture(), before);
    result
}

#[test]
fn verified_prefix_binds_history_clock_and_validates_tail() -> Result<()> {
    let p = crate::tests::cache_crash::plan().into_plan()?;
    let (meta, blocks) = parse(&p.settings, &p.after)?;
    let prefix = ledger::VerifiedPrefix::verify(&meta, &blocks[..33], NOW)?;
    for end in [33, 50, 51, 51] {
        let (summary, checked) = prefix.resume(&meta, &blocks[..end], NOW)?;
        assert_eq!(checked, end - 33);
        assert_eq!(summary, ledger::replay(&meta, &blocks[..end], NOW)?);
    }
    assert!(prefix.resume(&meta, &blocks[..32], NOW).is_err());
    for now in [NOW - 1, NOW + 1, 0] {
        assert!(prefix.resume(&meta, &blocks[..33], now).is_err());
    }
    let mut other = meta.clone();
    other["chain_id"] = json!("different-chain");
    assert!(prefix.resume(&other, &blocks, NOW).is_err());
    for case in 0..5 {
        let mut bad = blocks.clone();
        match case {
            0 => bad[12]["nonce"] = json!(u64::MAX),
            1 => bad[33]["prev_hash"] = json!("f".repeat(64)),
            2 => bad[40]["hash"] = json!("f".repeat(64)),
            3 => bad[50]["timestamp"] = json!(NOW + 7201),
            _ => bad[50]["transactions"][0]["amount"] = json!(u64::MAX),
        }
        assert!(ledger::replay(&meta, &bad, NOW).is_err());
        assert!(prefix.resume(&meta, &bad, NOW).is_err());
    }
    Ok(())
}

#[test]
fn resume_crosses_retarget_boundary() -> Result<()> {
    let mut settings = serde_json::from_slice::<Value>(SETTINGS)?["settings"].clone();
    settings["difficulty"] = json!(1);
    settings["adjust_interval"] = json!(2);
    settings["target_seconds"] = json!(60);
    settings["max_adjust_factor"] = json!(4);
    let (meta, genesis) = ledger::init(CHAIN, &settings, 1_000_000)?;
    let mut blocks = vec![genesis];
    for _ in 0..5 {
        let b = ledger::mine(&meta, &blocks, &[], &"b".repeat(40), NOW, 1_000_000)?;
        blocks.push(b);
    }
    let prefix = ledger::VerifiedPrefix::verify(&meta, &blocks[..4], NOW)?;
    assert_eq!(
        prefix.resume(&meta, &blocks, NOW)?,
        (ledger::replay(&meta, &blocks, NOW)?, 2)
    );
    Ok(())
}

#[test]
fn exact_python_prefix_survives_append_and_repeated_save() -> Result<()> {
    let (p, lab, dir) = fixture()?;
    let warm = lab.save_checkpoint(&p, 32, TAG, NOW)?;
    assert_eq!(fs::read(dir.join(CACHE))?, PYTHON);
    for (rows, tail) in [(&p.before, 17), (&p.after, 18)] {
        if tail == 18 {
            assert_eq!(lab.apply(&p)?, Outcome::Committed);
        }
        let (meta, blocks) = parse(&p.settings, rows)?;
        let expected = ledger::replay(&meta, &blocks, NOW)?;
        let r = unchanged(&dir, || lab.load_checkpoint(&p, 32, TAG, NOW, Some(&warm)))?;
        assert_eq!((r.reused, r.checked, r.cache_matches), (32, tail, true));
        assert_eq!(r.summary, expected);
        let cold = unchanged(&dir, || lab.load_checkpoint(&p, 32, TAG, NOW, None))?;
        assert_eq!(
            (cold.reused, cold.checked, cold.cache_matches),
            (0, 32 + tail, true)
        );
        assert_eq!(cold.summary, expected);
        unchanged(&dir, || lab.save_checkpoint(&p, 32, TAG, NOW))?;
    }
    Ok(())
}

#[test]
fn mixed_python_vector_empty_tail_and_clock_fallback() -> Result<()> {
    let settings = include_bytes!("../../../fixtures-checkpoint/ledger.json");
    let rows = include_bytes!("../../../fixtures-checkpoint/blocks.jsonl");
    let expected: &[u8] = include_bytes!("../../../fixtures-checkpoint/verified_state.json");
    let (meta, blocks) = parse(settings, rows)?;
    assert_eq!(blocks.len(), 33);
    let pin = |i: usize| Pin {
        chain: meta["chain_id"].as_str().unwrap().into(),
        genesis: meta["genesis"].as_str().unwrap().into(),
        height: i as u64,
        tip: blocks[i]["hash"].as_str().unwrap().into(),
    };
    let after = rows
        .split_inclusive(|&b| b == b'\n')
        .take(32)
        .collect::<Vec<_>>()
        .concat();
    let p = Plan::new(settings, rows, &after, &pin(32), &pin(31), NOW)?;
    let lab = Lab::create(&p)?;
    let dir = lab.root.path().join(&p.chain).join("ledger");
    let warm = lab.save_checkpoint(&p, 32, TAG, NOW)?;
    assert_eq!(fs::read(dir.join(CACHE))?, expected);
    for (now, reused, checked) in [(NOW, 32, 0), (NOW + 1, 0, 32), (NOW - 1, 0, 32)] {
        let r = unchanged(&dir, || lab.load_checkpoint(&p, 32, TAG, now, Some(&warm)))?;
        assert_eq!((r.reused, r.checked), (reused, checked));
        assert_eq!(r.summary, ledger::replay(&meta, &blocks, now)?);
    }
    assert!(ledger::replay(&meta, &blocks, 0).is_err());
    unchanged(&dir, || {
        assert!(lab.load_checkpoint(&p, 32, TAG, 0, Some(&warm)).is_err())
    });
    fresh(&dir.join("blocks.jsonl.undo"), p.undo.as_deref().unwrap())?;
    unchanged(&dir, || {
        assert!(lab.load_checkpoint(&p, 32, TAG, NOW, Some(&warm)).is_err());
        assert!(lab.save_checkpoint(&p, 32, TAG, NOW).is_err());
    });
    Ok(())
}

#[test]
fn missing_stale_wrong_tag_and_rehashed_forgery_replay_every_block() -> Result<()> {
    let (p, lab, dir) = fixture()?;
    let (meta, blocks) = parse(&p.settings, &p.before)?;
    let expected = ledger::replay(&meta, &blocks, NOW)?;
    let other = "0".repeat(64);
    let stale = lab.checkpoint_bytes(&p, 32, &other, NOW)?;
    let warm = lab.save_checkpoint(&p, 32, TAG, NOW)?;
    let miss = |tag: &str| -> Result<()> {
        let r = unchanged(&dir, || lab.load_checkpoint(&p, 32, tag, NOW, Some(&warm)))?;
        assert_eq!((r.reused, r.checked, r.cache_matches), (0, 49, false));
        assert_eq!(r.summary, expected);
        Ok(())
    };
    miss(&other)?;
    let mut lines = PYTHON.split(|&b| b == b'\n');
    let mut header: Value = serde_json::from_slice(lines.next().unwrap())?;
    let mut body: Value = serde_json::from_slice(lines.next().unwrap())?;
    body["minted"] = json!(body["minted"].as_u64().unwrap() + 1);
    let body = wire::canonical(&body);
    header["state_bytes"] = json!(body.len());
    header["state_sha256"] = json!(wire::sha(&body));
    let forged = [wire::canonical(&header).as_slice(), b"\n", &body, b"\n"].concat();
    let file = dir.join(CACHE);
    for bytes in [stale, forged] {
        fs::write(&file, bytes)?;
        miss(TAG)?;
        unchanged(&dir, || {
            assert!(lab.save_checkpoint(&p, 32, TAG, NOW).is_err())
        });
    }
    fs::remove_file(file)?;
    miss(TAG)?;
    Ok(())
}

#[test]
fn busy_tampered_and_conflicting_images_are_untouched() -> Result<()> {
    let (p, lab, dir) = fixture()?;
    let warm = lab.save_checkpoint(&p, 32, TAG, NOW)?;
    let refuse = || {
        unchanged(&dir, || {
            assert!(lab.load_checkpoint(&p, 32, TAG, NOW, Some(&warm)).is_err());
            assert!(lab.save_checkpoint(&p, 32, TAG, NOW).is_err());
        })
    };
    let held = Disk::lock(lab.root.path(), CHAIN)?;
    refuse();
    drop(held);
    for (name, original) in [("blocks.jsonl", &p.before), ("ledger.json", &p.settings)] {
        let mut changed = original.clone();
        changed.insert(changed.iter().position(|&b| b == b'\n').unwrap_or(0), b' ');
        fs::write(dir.join(name), changed)?;
        refuse();
        fs::write(dir.join(name), original)?;
    }
    fresh(&dir.join(TMP), &PYTHON[..16])?;
    unchanged(&dir, || {
        assert!(lab.save_checkpoint(&p, 32, TAG, NOW).is_err())
    });
    fs::remove_file(dir.join(CACHE))?;
    fs::write(dir.join(TMP), b"unknown")?;
    unchanged(&dir, || {
        assert!(lab.save_checkpoint(&p, 32, TAG, NOW).is_err())
    });
    fs::write(dir.join(TMP), &PYTHON[..16])?;
    assert!(lab.checkpoint_bytes(&p, 32, TAG, NOW).is_err());
    assert!(lab.check_checkpoint(&p, 32, TAG, NOW).is_err());
    lab.save_checkpoint(&p, 32, TAG, NOW)?;
    assert!(!dir.join(TMP).try_exists()?);
    assert_eq!(fs::read(dir.join(CACHE))?, PYTHON);
    Ok(())
}
