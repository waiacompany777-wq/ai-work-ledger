use super::{fail_at, kill_at, path, sample, sample_for, stage, temp};
use crate::{Lab, Outcome, Plan, disk::Disk, transaction::run};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

const DATA: &str = "blocks.jsonl";
const UNDO: &str = "blocks.jsonl.undo";
const TMP: &str = "blocks.jsonl.undo.tmp";

fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u32, u64, u64, Vec<u8>)> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(root).unwrap() {
        let file = entry.unwrap().path();
        let m = fs::symlink_metadata(&file).unwrap();
        let bytes = if m.is_file() {
            fs::read(&file).unwrap()
        } else if m.is_symlink() {
            fs::read_link(&file)
                .unwrap()
                .as_os_str()
                .as_encoded_bytes()
                .to_vec()
        } else {
            Vec::new()
        };
        if m.is_dir() {
            out.extend(snapshot(&file));
        }
        out.insert(file, (m.mode(), m.ino(), m.nlink(), bytes));
    }
    out
}

fn denied(root: &Path, p: &Plan) {
    let original = snapshot(root);
    for apply in [false, true] {
        assert!(run(root, p, apply).is_err(), "apply={apply}");
        assert_eq!(snapshot(root), original);
    }
}

fn put(file: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

#[test]
fn unauthorized_images_and_settings_are_preserved() {
    let p = sample(false);
    let mut forged = p.after[..p.before.len() + 8].to_vec();
    forged[0] ^= 1;
    let mut torn = p.after[..p.before.len() + 8].to_vec();
    torn[p.before.len() + 3] ^= 1;
    for bytes in [
        forged,
        torn,
        p.before[..p.before.len() - 1].to_vec(),
        sample(true).after,
        [p.after.as_slice(), b"x"].concat(),
    ] {
        let lab = Lab::create(&p).unwrap();
        fs::write(path(lab.root.path()).join(DATA), bytes).unwrap();
        denied(lab.root.path(), &p);
    }
    let lab = Lab::create(&p).unwrap();
    fs::write(path(lab.root.path()).join("ledger.json"), b"{}\n").unwrap();
    denied(lab.root.path(), &p);
}

#[test]
fn damaged_undo_mixed_markers_and_unreachable_tails() {
    let p = sample(true);
    let undo = p.undo.as_ref().unwrap();
    for case in 0..6 {
        let lab = Lab::create(&p).unwrap();
        let dir = path(lab.root.path());
        let mut body = undo.clone();
        let mut data = p.after.clone();
        match case {
            0 => body[0] ^= 1,
            1 => *body.last_mut().unwrap() ^= 1,
            2 => put(&dir.join(TMP), undo),
            3 => data[0] ^= 1,
            4 => data.extend_from_slice(&p.before[p.cut..]),
            _ => put(&dir.join(TMP), &undo[..undo.len() / 2]),
        }
        if case != 5 {
            put(&dir.join(UNDO), &body);
        }
        fs::write(dir.join(DATA), data).unwrap();
        denied(lab.root.path(), &p);
    }
}

#[test]
fn interrupted_append_and_failed_rollback_reopen_cleanly() {
    let p = sample(false);
    for fault in ["rollback_trim", "rollback_sync"] {
        let lab = Lab::create(&p).unwrap();
        let (result, trace) = fail_at(&["append_half", fault], || lab.apply(&p));
        assert!(result.is_err());
        assert!(trace.iter().any(|s| s == "append_half"));
        assert!(trace.iter().any(|s| s == fault));
        let file = path(lab.root.path()).join(DATA);
        let raw = fs::read(&file).unwrap();
        assert!(raw.starts_with(&p.before) && p.after.starts_with(&raw));
        assert_eq!(raw.len() > p.before.len(), fault == "rollback_trim");
        lab.recover(&p).unwrap();
        assert_eq!(fs::read(&file).unwrap(), p.before);
        assert_eq!(lab.apply(&p).unwrap(), Outcome::Committed);
        assert_eq!(fs::read(file).unwrap(), p.after);
    }
}

#[test]
fn interrupted_restore_keeps_authority_until_retry() {
    let p = sample(true);
    for fault in ["restore_cut", "restore_half", "restore_sync"] {
        let root = temp();
        stage(root.path(), &p);
        kill_at(root.path(), "replace", "replace_sync", true);
        let dir = path(root.path());
        let (result, trace) = fail_at(&[fault], || run(root.path(), &p, false));
        assert!(result.is_err() && trace.iter().any(|s| s == fault));
        assert_eq!(fs::read(dir.join(UNDO)).unwrap(), *p.undo.as_ref().unwrap());
        assert!(p.before.starts_with(&fs::read(dir.join(DATA)).unwrap()));
        assert_eq!(run(root.path(), &p, false).unwrap(), Outcome::Restored);
        assert_eq!(fs::read(dir.join(DATA)).unwrap(), p.before);
        assert!(!dir.join(UNDO).try_exists().unwrap());
        assert_eq!(run(root.path(), &p, true).unwrap(), Outcome::Committed);
        assert_eq!(fs::read(dir.join(DATA)).unwrap(), p.after);
    }
}

#[test]
fn directory_barrier_errors_and_lost_ack() {
    let p = sample_for("extend");
    for fault in ["undo_sync", "unlink", "commit_sync"] {
        let lab = Lab::create(&p).unwrap();
        let (result, trace) = fail_at(&[fault], || lab.apply(&p));
        assert!(result.is_err() && trace.iter().any(|s| s == fault));
        let dir = path(lab.root.path());
        if fault == "undo_sync" {
            lab.recover(&p).unwrap();
            assert_eq!(fs::read(dir.join(DATA)).unwrap(), p.before);
            assert_eq!(lab.apply(&p).unwrap(), Outcome::Committed);
        }
        assert_eq!(lab.recover(&p).unwrap(), Outcome::Already);
        assert_eq!(lab.apply(&p).unwrap(), Outcome::Already);
        assert_eq!(fs::read(dir.join(DATA)).unwrap(), p.after);
        assert!(!dir.join(UNDO).try_exists().unwrap());
    }
}

#[test]
fn exclusive_lock_and_conflicting_plan() {
    let p = sample(false);
    let lab = Lab::create(&p).unwrap();
    let dir = path(lab.root.path());
    let lock = dir
        .ancestors()
        .take(3)
        .map(|d| d.join("node.lock"))
        .find(|f| f.is_file())
        .unwrap();
    let held = fs::File::options()
        .read(true)
        .write(true)
        .open(lock)
        .unwrap();
    held.try_lock().unwrap();
    denied(lab.root.path(), &p);
    held.unlock().unwrap();
    drop(held);
    assert_eq!(lab.apply(&p).unwrap(), Outcome::Committed);
    denied(lab.root.path(), &sample(true));
}

#[test]
fn reject_links_fifo_permissions_directories_and_salvage() {
    let p = sample(false);
    for case in 0..8 {
        let lab = Lab::create(&p).unwrap();
        let dir = path(lab.root.path());
        let file = dir.join(DATA);
        let other = temp();
        let saved = other.path().join("saved");
        match case {
            0 => {
                fs::rename(&file, &saved).unwrap();
                symlink(&saved, &file).unwrap();
            }
            1 => fs::hard_link(&file, &saved).unwrap(),
            2 => {
                fs::remove_file(&file).unwrap();
                assert!(
                    Command::new("mkfifo")
                        .arg("-m")
                        .arg("600")
                        .arg(&file)
                        .status()
                        .unwrap()
                        .success()
                );
            }
            3 => fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap(),
            4 => fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap(),
            5 => {
                fs::rename(&dir, &saved).unwrap();
                put(&dir, b"collision");
            }
            6 => put(&dir.join("blocks.jsonl.salvage"), b"retain"),
            _ => fs::create_dir(dir.join(UNDO)).unwrap(),
        }
        let original = snapshot(other.path());
        denied(lab.root.path(), &p);
        assert_eq!(snapshot(other.path()), original);
    }
}

#[test]
fn creation_and_publication_never_replace_competitors() {
    let p = sample(true);
    let root = temp();
    stage(root.path(), &p);
    let dir = path(root.path());
    let original = snapshot(&dir);
    assert!(Disk::create(root.path(), &p).is_err());
    assert_eq!(snapshot(&dir), original);
    let disk = Disk::lock(root.path(), &p.chain).unwrap();
    put(&dir.join(TMP), p.undo.as_ref().unwrap());
    put(&dir.join(UNDO), b"competitor");
    let original = snapshot(&dir);
    assert!(disk.publish().is_err());
    assert_eq!(snapshot(&dir), original);
}
