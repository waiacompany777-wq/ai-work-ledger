use super::{kill_at, path, sample, sample_for, stage, temp};
use crate::{Outcome, Plan, disk::Disk, transaction::run};
use std::env;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(10);

fn absolute_env(name: &str) -> PathBuf {
    let value = env::var_os(name).unwrap_or_else(|| panic!("missing {name}"));
    let value = PathBuf::from(value);
    assert!(value.is_absolute(), "{name} must be absolute");
    value
}

fn write_new(file: &Path, bytes: &[u8]) {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .unwrap();
    out.write_all(bytes).unwrap();
}

fn fixture(p: &Plan) -> TempDir {
    let dir = temp();
    let root = dir.path();
    assert!(root.is_absolute());
    write_new(&root.join("settings.bin"), &p.settings);
    write_new(&root.join("before.bin"), &p.before);
    write_new(&root.join("after.bin"), &p.after);
    if let Some(undo) = &p.undo {
        write_new(&root.join("expected-undo.bin"), undo);
    }
    dir
}

struct PythonChild {
    child: Child,
    mode: &'static str,
    deadline: Instant,
}

impl PythonChild {
    fn start(root: &Path, mode: &'static str) -> Self {
        let python = absolute_env("AWL_PY");
        let script = absolute_env("AWL_STORE_ORACLE");
        let reference = env::var_os("AWL_REFERENCE").expect("missing AWL_REFERENCE");
        assert!(
            !reference.is_empty() && env::split_paths(&reference).all(|p| p.is_absolute()),
            "AWL_REFERENCE must contain only absolute paths"
        );
        let deadline = Instant::now() + TIMEOUT;
        let child = Command::new(python)
            .args([OsStr::new("-B"), script.as_os_str(), OsStr::new(mode)])
            .current_dir(root)
            .env_clear()
            .env("HOME", root)
            .env("TMPDIR", root)
            .env("LEDGER_TEST_ROOT", root)
            .env("PYTHONPATH", reference)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .stdin(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("Python {mode} spawn failed: {e}"));
        Self {
            child,
            mode,
            deadline,
        }
    }

    fn poll(&mut self) -> Option<ExitStatus> {
        assert!(
            Instant::now() < self.deadline,
            "Python {} timed out",
            self.mode
        );
        self.child
            .try_wait()
            .unwrap_or_else(|e| panic!("Python {} wait failed: {e}", self.mode))
    }

    fn finish(mut self) {
        let status = loop {
            if let Some(status) = self.poll() {
                break status;
            }
            thread::sleep(POLL);
        };
        match self.mode {
            "die-undo" | "die-append" | "die-pair" => {
                // SIGKILL is signal 9 on both supported Unix platforms.
                assert_eq!(
                    status.signal(),
                    Some(9),
                    "Python {} expected SIGKILL, got {status}",
                    self.mode
                );
            }
            _ => assert!(status.success(), "Python {} failed: {status}", self.mode),
        }
    }
}

impl Drop for PythonChild {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        if let Err(e) = self.child.kill() {
            eprintln!("Python {} cleanup kill failed: {e}", self.mode);
        }
        if let Err(e) = self.child.wait() {
            eprintln!("Python {} cleanup wait failed: {e}", self.mode);
        }
    }
}

fn python(root: &Path, mode: &'static str) {
    PythonChild::start(root, mode).finish();
}

fn check_image(root: &Path, p: &Plan, rows: &[u8], undo: Option<&[u8]>, tmp: Option<&[u8]>) {
    let disk = Disk::lock(root, &p.chain).unwrap();
    for (name, expected) in [
        ("ledger.json", Some(p.settings.as_slice())),
        ("blocks.jsonl", Some(rows)),
        ("blocks.jsonl.undo", undo),
        ("blocks.jsonl.undo.tmp", tmp),
    ] {
        let actual = disk.read(name).unwrap();
        assert!(
            actual.as_deref() == expected,
            "{name} mismatch, actual bytes {:?}, expected bytes {:?}",
            actual.as_ref().map(Vec::len),
            expected.map(<[u8]>::len)
        );
    }
}

#[test]
#[ignore = "needs explicit Python baseline adapter"]
fn oracle() {
    let mut committed = 0;
    for kind in ["append", "replace"] {
        let p = sample_for(kind);
        let dir = fixture(&p);
        let root = dir.path();
        python(root, "init");
        check_image(root, &p, &p.before, None, None);
        assert_eq!(run(root, &p, true).unwrap(), Outcome::Committed);
        check_image(root, &p, &p.after, None, None);
        python(root, "check-after");
        committed += 1;
        eprintln!(
            "interop Python init -> Rust {kind} -> Python check-after: 1 passed, {} -> {} bytes",
            p.before.len(),
            p.after.len()
        );
    }

    {
        let p = sample(true);
        let undo = p.undo.as_deref().expect("replacement needs undo");
        let dir = fixture(&p);
        let root = dir.path();
        python(root, "init");
        python(root, "die-undo");
        check_image(root, &p, &p.after, Some(undo), None);
        assert_eq!(run(root, &p, false).unwrap(), Outcome::Restored);
        check_image(root, &p, &p.before, None, None);
        python(root, "check-before");
        eprintln!(
            "interop Python die-undo -> Rust Restored: 1 passed, {} undo bytes",
            undo.len()
        );
    }

    {
        let p = sample(false);
        assert!(p.undo.is_none());
        let dir = fixture(&p);
        let root = dir.path();
        python(root, "init");
        python(root, "die-append");
        check_image(root, &p, &p.after, None, None);
        assert_eq!(run(root, &p, false).unwrap(), Outcome::Already);
        check_image(root, &p, &p.after, None, None);
        python(root, "check-after");
        eprintln!(
            "interop Python die-append -> Rust Already: 1 passed, {} appended bytes",
            p.after.len() - p.before.len()
        );
    }

    let mut before_count = 0;
    let mut after_count = 0;
    for (kind, point, mode) in [
        ("append", "append_half", "check-before"),
        ("append", "append_sync", "check-after"),
        ("replace", "tmp_sync", "check-before"),
        ("replace", "undo_sync", "check-before"),
        ("replace", "cut", "check-before"),
        ("replace", "replace_half", "check-before"),
        ("replace", "replace_sync", "check-before"),
        ("replace", "unlink", "check-after"),
        ("replace", "restore_half", "check-before"),
    ] {
        let p = sample_for(kind);
        let dir = fixture(&p);
        let root = dir.path();
        stage(root, &p);
        if point == "restore_half" {
            kill_at(root, kind, "replace_sync", true);
            kill_at(root, kind, point, false);
        } else {
            kill_at(root, kind, point, true);
        }

        let undo = p.undo.as_deref();
        match point {
            "append_half" => {
                let end = p.before.len() + (p.after.len() - p.before.len()) / 2;
                check_image(root, &p, &p.after[..end], None, None);
            }
            "append_sync" | "unlink" => {
                check_image(root, &p, &p.after, None, None);
            }
            "tmp_sync" => check_image(root, &p, &p.before, None, undo),
            "undo_sync" => check_image(root, &p, &p.before, undo, None),
            "cut" => check_image(root, &p, &p.before[..p.cut], undo, None),
            "replace_half" => {
                let end = p.cut + (p.after.len() - p.cut) / 2;
                check_image(root, &p, &p.after[..end], undo, None);
            }
            "replace_sync" => check_image(root, &p, &p.after, undo, None),
            "restore_half" => {
                let end = p.cut + (p.before.len() - p.cut) / 2;
                check_image(root, &p, &p.before[..end], undo, None);
            }
            _ => unreachable!(),
        }

        python(root, mode);
        let expected = if mode == "check-after" {
            after_count += 1;
            &p.after
        } else {
            before_count += 1;
            &p.before
        };
        let disk = Disk::lock(root, &p.chain).unwrap();
        assert!(
            disk.read("blocks.jsonl").unwrap().as_deref() == Some(expected.as_slice()),
            "Python {mode} left unexpected bytes after {point}"
        );
        assert!(
            disk.read("blocks.jsonl.undo").unwrap().is_none(),
            "Python left published undo after {point}"
        );
        eprintln!("interop Rust SIGKILL {point} -> Python {mode}: 1 passed");
    }
    assert_eq!((before_count, after_count), (7, 2));

    {
        let demo = sample(true);
        let e: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../fixtures-store/expected.json"))
                .unwrap();
        let old = crate::Pin {
            chain: demo.chain.clone(),
            genesis: e["genesis"].as_str().unwrap().into(),
            height: 50,
            tip: e["tip"].as_str().unwrap().into(),
        };
        let last: serde_json::Value = serde_json::from_slice(
            demo.after
                .split_inclusive(|b| *b == b'\n')
                .next_back()
                .unwrap(),
        )
        .unwrap();
        let new = crate::Pin {
            height: 3,
            tip: last["hash"].as_str().unwrap().into(),
            ..old.clone()
        };
        let p = crate::Plan::new(
            &demo.settings,
            super::BLOCKS,
            &demo.after,
            &old,
            &new,
            super::NOW,
        )
        .unwrap();
        let dir = fixture(&p);
        let root = dir.path();
        stage(root, &p);
        python(root, "seed-cache");
        let ledger = path(root);
        let cache = ledger.join("verified_state.json");
        let tmp = ledger.join("verified_state.json.tmp");
        let cached_bytes = fs::read(&cache).unwrap();
        let tmp_bytes = fs::read(&tmp).unwrap();
        assert!(!cached_bytes.is_empty(), "empty Python verified cache");
        assert_eq!(run(root, &p, true).unwrap(), Outcome::Committed);
        assert!(
            fs::read(&cache).unwrap() == cached_bytes,
            "Rust changed Python verified cache"
        );
        assert!(
            fs::read(&tmp).unwrap() == tmp_bytes,
            "Rust changed Python temporary cache"
        );
        check_image(root, &p, &p.after, None, None);
        python(root, "check-cache");
        assert!(!tmp.try_exists().unwrap(), "Python left temporary cache");
        check_image(root, &p, &p.after, None, None);
        eprintln!("interop cache: 2 preserved, 1 temporary cleaned, 2 Python read modes verified");
    }

    {
        let p = sample(false);
        let dir = fixture(&p);
        let root = dir.path();
        stage(root, &p);
        let disk = Disk::lock(root, &p.chain).unwrap();
        python(root, "locked");
        drop(disk);
        check_image(root, &p, &p.before, None, None);

        let held = root.join("held.flag");
        let done = root.join("done.flag");
        assert!(!held.try_exists().unwrap());
        assert!(!done.try_exists().unwrap());
        let mut child = PythonChild::start(root, "hold");
        while !held.try_exists().unwrap() {
            if let Some(status) = child.poll() {
                panic!("Python hold exited before acquiring lock: {status}");
            }
            thread::sleep(POLL);
        }
        assert!(child.poll().is_none(), "Python hold exited prematurely");
        let error = Disk::lock(root, &p.chain)
            .err()
            .expect("Rust acquired Python-held node.lock");
        assert!(
            error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::AGAIN)
                || error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
            "unexpected lock failure: {error:#}"
        );
        write_new(&done, b"");
        child.finish();
        check_image(root, &p, &p.before, None, None);
        eprintln!("interop locks: 2 contention directions passed, 2 releases verified");
    }

    eprintln!(
        "interop complete: commits={committed}, Python crashes=2, Rust crashes before={before_count} after={after_count}, cache=1, lock directions=2"
    );
}

#[test]
#[ignore = "needs explicit Python baseline adapter"]
fn preserve_and_finish_both_ways() {
    for rust_first in [true, false] {
        let p = sample(false);
        let dir = fixture(&p);
        let root = dir.path();
        stage(root, &p);
        let d = path(root);
        let rows = d.join("blocks.jsonl");
        let saved = d.join("blocks.jsonl.corrupt-20261218T000000");
        let copy = d.join("blocks.jsonl.salvage-20261218T000000");
        let image = super::damaged(&p);
        fs::write(&rows, &image).unwrap();
        if rust_first {
            kill_at(root, "append", "saved_pair_sync", true);
        } else {
            python(root, "die-pair");
        }
        assert!(!rows.try_exists().unwrap());
        assert_eq!(fs::read(&saved).unwrap(), image);
        assert_eq!(fs::read(&copy).unwrap(), p.before);
        assert!(Disk::lock(root, &p.chain).is_err());
        if rust_first {
            python(root, "finish-preserved");
        } else {
            crate::disk::salvage::run(root, &p, &image, true).unwrap();
        }
        assert!(Disk::lock(root, &p.chain).is_err());
        python(root, "check-preserved");
        assert_eq!(fs::read(&saved).unwrap(), image);
        assert_eq!(fs::read(&rows).unwrap(), p.before);
        assert!(!copy.try_exists().unwrap());
        eprintln!(
            "preserve pair rust_first={rust_first} exact original={} prefix={}",
            image.len(),
            p.before.len()
        );
    }
}
