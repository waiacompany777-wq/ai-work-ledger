use super::*;
use awl::wire;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, symlink};

const TAG: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CACHE: &str = "verified_state.json";
const LIMIT: usize = 4 * 1024 * 1024;

fn fixture() -> Result<(Plan, Lab, PathBuf)> {
    let rows: Vec<_> = BLOCKS.split_inclusive(|&b| b == b'\n').take(51).collect();
    assert_eq!(rows.len(), 51);
    assert!(rows.iter().all(|row| row.ends_with(b"\n")));
    let meta: Value = serde_json::from_slice(SETTINGS)?;
    let pin = |height: usize| -> Result<Pin> {
        let block: Value = serde_json::from_slice(rows[height])?;
        assert_eq!(block["index"], json!(height));
        Ok(Pin {
            chain: CHAIN.to_owned(),
            genesis: meta["genesis"].as_str().unwrap().to_owned(),
            height: height as u64,
            tip: block["hash"].as_str().unwrap().to_owned(),
        })
    };
    let p = Plan::new(
        SETTINGS,
        &rows.concat(),
        &rows[..50].concat(),
        &pin(50)?,
        &pin(49)?,
        NOW,
    )?;
    let lab = Lab::create(&p)?;
    let dir = path(lab.root.path());
    Ok((p, lab, dir))
}

fn put(file: &Path, bytes: &[u8]) -> Result<()> {
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(file)?
        .write_all(bytes)?;
    Ok(())
}

// Independent of Lab::snapshot, including when the lock or layout is invalid.
fn unchanged<T>(dir: &Path, action: impl FnOnce() -> T) -> T {
    let capture = || {
        let mut files = BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let file = entry.path();
            let m = fs::symlink_metadata(&file).unwrap();
            let content = if m.file_type().is_symlink() {
                Err(fs::read_link(&file).unwrap())
            } else {
                Ok(wire::sha(&fs::read(&file).unwrap()))
            };
            files.insert(
                entry.file_name(),
                (m.ino(), m.mode(), m.mtime(), m.mtime_nsec(), content),
            );
        }
        files
    };
    let before = capture();
    let result = action();
    assert_eq!(capture(), before);
    result
}

fn refuse(lab: &Lab, p: &Plan, height: u64, tag: &str) {
    unchanged(&path(lab.root.path()), || {
        assert!(lab.checkpoint_bytes(p, height, tag, NOW).is_err());
        assert!(lab.check_checkpoint(p, height, tag, NOW).is_err());
    });
}

#[test]
fn snapshot_hashes_bytes_but_only_measures_lock() -> Result<()> {
    let (p, lab, dir) = fixture()?;
    let lock = dir.join("node.lock");
    put(&lock, b"abc")?;
    let first = unchanged(&dir, || lab.snapshot())?;
    assert_eq!(
        first,
        json!({
            "node.lock": ["size", 3],
            "ledger.json": wire::sha(&p.settings),
            "blocks.jsonl": wire::sha(&p.before),
        })
    );
    put(&lock, b"xyz")?;
    assert_eq!(lab.snapshot()?, first);
    put(&lock, b"xy")?;
    assert_eq!(lab.snapshot()?["node.lock"], json!(["size", 2]));
    put(&dir.join(CACHE), b"abc")?;
    let a = lab.snapshot()?;
    assert_eq!(a[CACHE], json!(wire::sha(b"abc")));
    put(&dir.join(CACHE), b"abd")?;
    let b = lab.snapshot()?;
    assert_ne!(a[CACHE], b[CACHE]);
    assert_eq!(b[CACHE], json!(wire::sha(b"abd")));
    Ok(())
}

#[test]
fn checkpoint_exact_prefix_pre_and_post() -> Result<()> {
    let (p, lab, dir) = fixture()?;
    let bytes = unchanged(&dir, || lab.checkpoint_bytes(&p, 32, TAG, NOW))?;
    unchanged(&dir, || {
        assert!(lab.check_checkpoint(&p, 32, TAG, NOW).is_err())
    });
    let lines: Vec<_> = bytes.split(|&b| b == b'\n').collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[2].is_empty());
    let rows: Vec<_> = BLOCKS.split_inclusive(|&b| b == b'\n').take(33).collect();
    let tip: Value = serde_json::from_slice(rows[32])?;
    let meta: Value = serde_json::from_slice(SETTINGS)?;
    let mut prefix = Sha256::new();
    for row in &rows {
        prefix.update(Sha256::digest(row));
    }
    let header = json!({
        "format": "ai-work-ledger-verified-state", "version": 1,
        "chain_id": CHAIN, "genesis": meta["genesis"], "code_tag": TAG,
        "height": 32, "tip_hash": tip["hash"], "offset": rows.concat().len(),
        "prefix_sha256": format!("{:x}", prefix.finalize()),
        "state_bytes": lines[1].len(), "state_sha256": wire::sha(lines[1]),
    });
    assert_eq!(lines[0], wire::canonical(&header));
    put(&dir.join(CACHE), &bytes)?;
    unchanged(&dir, || lab.check_checkpoint(&p, 32, TAG, NOW))?;
    for h in [0, 31, 33, 49, 50, 64, u64::MAX] {
        refuse(&lab, &p, h, TAG);
    }
    for tag in ["", &TAG[..63], &TAG.to_uppercase(), &"g".repeat(64)] {
        refuse(&lab, &p, 32, tag);
    }
    unchanged(&dir, || {
        assert!(lab.check_checkpoint(&p, 32, &"a".repeat(64), NOW).is_err())
    });
    assert_eq!(lab.apply(&p)?, Outcome::Committed);
    assert_eq!(fs::read(dir.join("blocks.jsonl"))?, p.after);
    assert_eq!(lab.checkpoint_bytes(&p, 32, TAG, NOW)?, bytes);
    unchanged(&dir, || lab.check_checkpoint(&p, 32, TAG, NOW))?;
    Ok(())
}

#[test]
fn checkpoint_rejects_forged_and_malformed_cache() -> Result<()> {
    let (p, lab, dir) = fixture()?;
    let bytes = lab.checkpoint_bytes(&p, 32, TAG, NOW)?;
    let mut lines = bytes.split(|&b| b == b'\n');
    let mut header: Value = serde_json::from_slice(lines.next().unwrap())?;
    let body = lines.next().unwrap();
    let encode = |h: &Value, b: &[u8]| [wire::canonical(h).as_slice(), b"\n", b, b"\n"].concat();
    let mut bad = header.clone();
    bad["offset"] = json!(header["offset"].as_u64().unwrap() + 1);
    let mut forged = body.to_vec();
    let key = b"\"minted\":";
    let i = body.windows(key.len()).position(|w| w == key).unwrap() + key.len();
    assert!(forged[i].is_ascii_digit());
    forged[i] = if forged[i] == b'1' { b'2' } else { b'1' };
    header["state_sha256"] = json!(wire::sha(&forged));
    for data in [
        encode(&bad, body),
        encode(&header, &forged),
        b"{}\n\xff\n".to_vec(),
        bytes[..bytes.len() - 1].to_vec(),
        vec![b'x'; LIMIT + 1],
    ] {
        put(&dir.join(CACHE), &data)?;
        unchanged(&dir, || {
            assert!(lab.check_checkpoint(&p, 32, TAG, NOW).is_err())
        });
        if data.len() > LIMIT {
            unchanged(&dir, || assert!(lab.snapshot().is_err()));
        }
    }
    Ok(())
}

#[test]
fn checkpoint_requires_clean_exact_images_and_exclusive_lock() -> Result<()> {
    let (p, lab, dir) = fixture()?;
    let cache = dir.join(CACHE);
    put(&cache, &lab.checkpoint_bytes(&p, 32, TAG, NOW)?)?;
    for (name, original) in [("ledger.json", &p.settings), ("blocks.jsonl", &p.before)] {
        let mut changed = original.clone();
        changed.insert(changed.len() - 1, b' ');
        put(&dir.join(name), &changed)?;
        refuse(&lab, &p, 32, TAG);
        put(&dir.join(name), original)?;
    }
    for name in [
        "blocks.jsonl.undo",
        "blocks.jsonl.undo.tmp",
        "verified_state.json.tmp",
    ] {
        put(&dir.join(name), b"pending")?;
        refuse(&lab, &p, 32, TAG);
        fs::remove_file(dir.join(name))?;
    }
    let held = Disk::lock(lab.root.path(), CHAIN)?;
    refuse(&lab, &p, 32, TAG);
    unchanged(&dir, || assert!(lab.snapshot().is_err()));
    drop(held);
    lab.check_checkpoint(&p, 32, TAG, NOW)?;
    let target = lab.root.path().join("saved-cache");
    fs::rename(&cache, &target)?;
    symlink(&target, &cache)?;
    refuse(&lab, &p, 32, TAG);
    unchanged(&dir, || assert!(lab.snapshot().is_err()));
    Ok(())
}
