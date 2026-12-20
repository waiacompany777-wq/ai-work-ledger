use super::*;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

const TAG: &str = "70e184c0b23dbd1d5ad3bebe61a928de05c43162c611b0d7378f8075db1a878e";
const EXPECTED: &[u8] = include_bytes!("../../../fixtures-checkpoint/transfers.json");
const CACHE: &str = "verified_state.json";
const CACHE_TMP: &str = "verified_state.json.tmp";
const UNDO: &str = "blocks.jsonl.undo";
const UNDO_TMP: &str = "blocks.jsonl.undo.tmp";

const POINTS: [&str; 7] = [
    "cache_create",
    "cache_part",
    "cache_written",
    "cache_file_sync",
    "cache_rename",
    "cache_dir_sync",
    "cache_tmp_removed",
];

pub(super) fn plan() -> Plan {
    let rows: Vec<_> = BLOCKS.split_inclusive(|&b| b == b'\n').take(51).collect();
    assert_eq!(rows.len(), 51, "incomplete trusted store fixture");
    assert!(rows.iter().all(|row| row.ends_with(b"\n")));

    let meta: Value = serde_json::from_slice(SETTINGS).expect("parse trusted settings");
    assert_eq!(meta["chain_id"].as_str(), Some(CHAIN));
    let genesis = meta["genesis"].as_str().expect("trusted genesis");
    let first: Value = serde_json::from_slice(rows[0]).expect("parse trusted genesis");
    assert_eq!(first["hash"].as_str(), Some(genesis));

    let pin = |height: usize| {
        let block: Value = serde_json::from_slice(rows[height]).expect("parse trusted block");
        assert_eq!(block["index"].as_u64(), Some(height as u64));
        Pin {
            chain: CHAIN.to_owned(),
            genesis: genesis.to_owned(),
            height: height as u64,
            tip: block["hash"].as_str().expect("trusted tip").to_owned(),
        }
    };
    let p = Plan::new(
        SETTINGS,
        &rows[..50].concat(),
        &rows.concat(),
        &pin(49),
        &pin(50),
        NOW,
    )
    .expect("validate trusted checkpoint append");
    assert!(p.undo.is_none());
    assert_eq!(p.cut, p.before.len());
    p
}

pub(super) fn child(root: &Path, p: &Plan) {
    match crate::disk::checkpoint::save_at(root, p, 32, TAG, NOW) {
        Ok(_) => panic!("checkpoint publication missed the requested crash point"),
        Err(error) => panic!("checkpoint failed before the requested crash point: {error:#}"),
    }
}

fn save(root: &Path, p: &Plan) -> Result<()> {
    crate::disk::checkpoint::save_at(root, p, 32, TAG, NOW)?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct FileImage {
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    bytes: Vec<u8>,
}

type Files = BTreeMap<OsString, FileImage>;

// Inspect the actual directory independently of the checkpoint reader, including
// states in which that reader must refuse to open the ledger.
fn capture(dir: &Path) -> Result<Files> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file = entry.path();
        let m = fs::symlink_metadata(&file)?;
        assert!(m.file_type().is_file(), "unexpected non-file: {file:?}");
        let image = FileImage {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            nlink: m.nlink(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
            bytes: fs::read(&file)?,
        };
        assert!(files.insert(entry.file_name(), image).is_none());
    }
    Ok(files)
}

fn clean_source(dir: &Path, rows: &[u8]) -> Result<Files> {
    let files = capture(dir)?;
    assert_eq!(files.len(), 3);
    assert_eq!(files[OsStr::new("ledger.json")].bytes, SETTINGS);
    assert_eq!(files[OsStr::new("blocks.jsonl")].bytes, rows);
    assert!(files[OsStr::new("node.lock")].bytes.is_empty());
    assert!(!files.contains_key(OsStr::new(UNDO)));
    assert!(!files.contains_key(OsStr::new(UNDO_TMP)));
    Ok(files)
}

fn seed(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    assert!(matches!(
        name,
        CACHE_TMP | UNDO | UNDO_TMP | "unknown-marker"
    ));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(name))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn prefix() -> &'static [u8] {
    assert!(EXPECTED.len() > 1);
    &EXPECTED[..EXPECTED.len() / 2]
}

fn prepare(root: &Path, p: &Plan, point: &str) -> Result<Files> {
    Disk::create(root, p)?;
    let dir = path(root);
    let source = clean_source(&dir, &p.before)?;
    if point == "cache_tmp_removed" {
        seed(&dir, CACHE_TMP, prefix())?;
    }
    Ok(source)
}

fn check_interrupted(dir: &Path, source: &Files, point: &str) -> Result<Option<FileImage>> {
    let mut files = capture(dir)?;
    let installed = files.remove(OsStr::new(CACHE));
    let staged = files.remove(OsStr::new(CACHE_TMP));

    // Exact membership also establishes that neither undo marker appeared.
    assert_eq!(&files, source, "source changed at {point}");

    match point {
        "cache_tmp_removed" => {
            assert!(installed.is_none());
            assert!(staged.is_none());
        }
        "cache_create" | "cache_part" | "cache_written" | "cache_file_sync" => {
            assert!(installed.is_none(), "premature publication at {point}");
            let tmp = staged.expect("missing staged checkpoint");
            assert_eq!(tmp.mode & 0o7777, 0o600);
            assert_eq!(tmp.nlink, 1);
            match point {
                "cache_create" => assert!(tmp.bytes.is_empty()),
                "cache_part" => {
                    assert!(!tmp.bytes.is_empty());
                    assert!(tmp.bytes.len() < EXPECTED.len());
                    assert!(EXPECTED.starts_with(&tmp.bytes));
                }
                "cache_written" | "cache_file_sync" => {
                    assert_eq!(tmp.bytes, EXPECTED);
                }
                _ => unreachable!(),
            }
        }
        "cache_rename" | "cache_dir_sync" => {
            assert!(
                staged.is_none(),
                "temporary survived publication at {point}"
            );
            let cache = installed.as_ref().expect("missing published checkpoint");
            assert_eq!(cache.mode & 0o7777, 0o600);
            assert_eq!(cache.nlink, 1);
            assert_eq!(cache.bytes, EXPECTED);
        }
        _ => panic!("unknown checkpoint point: {point}"),
    }
    Ok(installed)
}

fn check_published(dir: &Path, source: &Files) -> Result<FileImage> {
    let mut files = capture(dir)?;
    let cache = files
        .remove(OsStr::new(CACHE))
        .expect("missing recovered checkpoint");
    assert_eq!(&files, source, "unexpected source or temporary change");
    assert_eq!(cache.mode & 0o7777, 0o600);
    assert_eq!(cache.nlink, 1);
    assert_eq!(cache.bytes, EXPECTED);
    Ok(cache)
}

fn retry(root: &Path, p: &Plan, source: &Files, point: &str) -> Result<()> {
    let dir = path(root);
    let installed = check_interrupted(&dir, source, point)?;

    // Each retry must acquire its own lease after the failed attempt.
    save(root, p)?;
    let recovered = check_published(&dir, source)?;
    if let Some(previous) = installed {
        assert_eq!(recovered, previous, "replaced published cache at {point}");
    }

    save(root, p)?;
    assert_eq!(
        check_published(&dir, source)?,
        recovered,
        "repeat save changed the installed cache at {point}"
    );
    Ok(())
}

#[test]
fn checkpoint_sigkill_and_retry_at_every_publication_boundary() -> Result<()> {
    let p = plan();
    for point in POINTS {
        let root = temp();
        let source = prepare(root.path(), &p, point)?;
        kill_at(root.path(), "cache", point, false);
        retry(root.path(), &p, &source, point)?;
    }
    Ok(())
}

#[test]
fn checkpoint_enospc_propagates_and_requires_separate_retry() -> Result<()> {
    let p = plan();
    for point in POINTS {
        let root = temp();
        let source = prepare(root.path(), &p, point)?;
        let (result, trace) = fail_at(&[point], || save(root.path(), &p));
        let error = result
            .err()
            .unwrap_or_else(|| panic!("checkpoint swallowed injected failure at {point}"));
        assert_eq!(
            trace.iter().filter(|name| name.as_str() == point).count(),
            1,
            "unexpected failure trace at {point}: {trace:?}"
        );
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(rustix::io::Errno::NOSPC.raw_os_error()),
            "wrong failure at {point}: {error:#}"
        );
        retry(root.path(), &p, &source, point)?;
    }
    Ok(())
}

fn refuse_unchanged(dir: &Path, action: impl FnOnce() -> Result<()>) -> Result<()> {
    let stamp = || -> Result<_> {
        let m = fs::symlink_metadata(dir)?;
        Ok((
            m.dev(),
            m.ino(),
            m.mode(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ))
    };
    let before = capture(dir)?;
    let directory = stamp()?;
    let (result, trace) = fail_at(&[], action);
    assert!(result.is_err(), "conflicting checkpoint save succeeded");
    assert!(
        !trace.iter().any(|name| POINTS.contains(&name.as_str())),
        "conflicting save reached a mutation boundary: {trace:?}"
    );
    assert_eq!(capture(dir)?, before);
    assert_eq!(stamp()?, directory);
    Ok(())
}

#[test]
fn checkpoint_refuses_unrecognized_temporary_bytes_without_cleanup() -> Result<()> {
    let p = plan();
    let mut damaged = prefix().to_vec();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let mut overlong = EXPECTED.to_vec();
    overlong.push(b'\n');

    for bytes in [damaged, overlong] {
        assert!(!EXPECTED.starts_with(&bytes));
        let root = temp();
        Disk::create(root.path(), &p)?;
        let dir = path(root.path());
        clean_source(&dir, &p.before)?;
        seed(&dir, CACHE_TMP, &bytes)?;
        refuse_unchanged(&dir, || save(root.path(), &p))?;
    }
    Ok(())
}

#[test]
fn checkpoint_refuses_conflicting_installed_cache_and_both_names() -> Result<()> {
    let p = plan();
    let root = temp();
    Disk::create(root.path(), &p)?;
    let dir = path(root.path());
    let source = clean_source(&dir, &p.before)?;

    save(root.path(), &p)?;
    let installed = check_published(&dir, &source)?;

    let other_tag = "a".repeat(64);
    assert_ne!(other_tag, TAG);
    refuse_unchanged(&dir, || {
        crate::disk::checkpoint::save_at(root.path(), &p, 32, &other_tag, NOW)?;
        Ok(())
    })?;
    assert_eq!(check_published(&dir, &source)?, installed);

    // Even a recognized prefix cannot be discarded alongside an installed file.
    seed(&dir, CACHE_TMP, prefix())?;
    refuse_unchanged(&dir, || save(root.path(), &p))?;
    Ok(())
}

#[test]
fn checkpoint_refuses_pending_undo_and_unknown_members_before_cleanup() -> Result<()> {
    let p = plan();
    let undo = sample(true).undo.expect("trusted replacement undo");
    assert!(undo.len() > 1);
    for (name, bytes) in [
        (UNDO, undo.as_slice()),
        (UNDO_TMP, &undo[..undo.len() / 2]),
        ("unknown-marker", b"unknown".as_slice()),
    ] {
        let root = temp();
        Disk::create(root.path(), &p)?;
        let dir = path(root.path());
        clean_source(&dir, &p.before)?;
        seed(&dir, name, bytes)?;
        seed(&dir, CACHE_TMP, prefix())?;
        refuse_unchanged(&dir, || save(root.path(), &p))?;
    }
    Ok(())
}

#[test]
fn checkpoint_lock_contention_preserves_temporary_until_retry() -> Result<()> {
    let p = plan();
    let root = temp();
    let source = prepare(root.path(), &p, "cache_tmp_removed")?;
    let dir = path(root.path());

    let held = Disk::lock(root.path(), CHAIN)?;
    refuse_unchanged(&dir, || save(root.path(), &p))?;
    drop(held);

    save(root.path(), &p)?;
    let installed = check_published(&dir, &source)?;
    save(root.path(), &p)?;
    assert_eq!(check_published(&dir, &source)?, installed);
    Ok(())
}

#[test]
fn checkpoint_post_image_retries_preserve_exact_appended_ledger() -> Result<()> {
    let p = plan();
    let lab = Lab::create(&p)?;
    assert_eq!(lab.apply(&p)?, Outcome::Committed);
    let root = lab.root.path();
    let dir = path(root);
    let source = clean_source(&dir, &p.after)?;

    seed(&dir, CACHE_TMP, EXPECTED)?;
    let (result, trace) = fail_at(&["cache_tmp_removed"], || save(root, &p));
    assert!(result.is_err());
    assert!(trace.iter().any(|name| name == "cache_tmp_removed"));
    retry(root, &p, &source, "cache_tmp_removed")?;
    lab.check_checkpoint(&p, 32, TAG, NOW)?;
    assert_eq!(lab.checkpoint_bytes(&p, 32, TAG, NOW)?, EXPECTED);
    check_published(&dir, &source)?;
    Ok(())
}
