use super::*;
use crate::disk::Disk;
use anyhow::Result;
use awl::ledger;
use serde_json::Value;
use std::cell::RefCell;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

mod cache_crash;
mod checkpoint;
mod controls;
mod crashes;
mod interop;
mod reuse;
mod salvage;
mod vectors;

fn damaged(plan: &Plan) -> Vec<u8> {
    let tail = plan.after.strip_prefix(plan.before.as_slice()).unwrap();
    [plan.before.as_slice(), b"\xff\n", tail].concat()
}

const NOW: u64 = 1_900_000_000;
const CHAIN: &str = "store-test";
const SETTINGS: &[u8] = include_bytes!("../../fixtures-store/ledger.json");
const BLOCKS: &[u8] = include_bytes!("../../fixtures-store/blocks.jsonl");
const CHILD_ARGS: [&str; 3] = ["--exact", "tests::crash_child", "--test-threads=1"];
const CHILD_MARKER: &str = "awl-recovery-crash-child-v1";
const ROOT_PREFIX: &str = "awl-recovery-";
const ROOT_RANDOM_BYTES: usize = 24;

enum Hook {
    Fail {
        names: Vec<String>,
        trace: Vec<String>,
    },
    Kill(String),
}

thread_local! {
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

struct HookGuard;

impl Drop for HookGuard {
    fn drop(&mut self) {
        HOOK.with(|slot| {
            slot.borrow_mut().take();
        });
    }
}

fn install_hook(hook: Hook) -> HookGuard {
    HOOK.with(|slot| {
        let mut active = slot.borrow_mut();
        assert!(active.is_none(), "nested recovery test hook");
        *active = Some(hook);
    });
    HookGuard
}

pub(super) fn hit(name: &str) -> Result<()> {
    HOOK.with(|slot| {
        match slot.borrow_mut().as_mut() {
            Some(Hook::Fail { names, trace }) => {
                trace.push(name.to_owned());
                if names.iter().any(|target| target == name) {
                    return Err(io::Error::from_raw_os_error(
                        rustix::io::Errno::NOSPC.raw_os_error(),
                    )
                    .into());
                }
            }
            Some(Hook::Kill(target)) if target.as_str() == name => {
                rustix::process::kill_process(
                    rustix::process::getpid(),
                    rustix::process::Signal::KILL,
                )
                .expect("send SIGKILL to crash child");
                unreachable!("crash child survived SIGKILL");
            }
            _ => {}
        }
        Ok(())
    })
}

fn fail_at<T>(names: &[&str], f: impl FnOnce() -> T) -> (T, Vec<String>) {
    let _guard = install_hook(Hook::Fail {
        names: names.iter().map(|name| (*name).to_owned()).collect(),
        trace: Vec::new(),
    });
    let result = f();
    let trace = HOOK.with(|slot| match slot.borrow_mut().take() {
        Some(Hook::Fail { trace, .. }) => trace,
        _ => panic!("missing recovery failure trace"),
    });
    (result, trace)
}

pub(crate) fn sample(replace: bool) -> Plan {
    sample_for(if replace { "replace" } else { "append" })
}

fn sample_for(kind: &str) -> Plan {
    if kind == "cache" {
        return cache_crash::plan();
    }
    let rows: Vec<&[u8]> = BLOCKS
        .split_inclusive(|&byte| byte == b'\n')
        .take(5)
        .collect();
    assert_eq!(rows.len(), 5, "incomplete trusted store fixture");
    assert!(rows.iter().all(|row| row.ends_with(b"\n")));

    let fixture: Vec<Value> = rows
        .iter()
        .map(|row| serde_json::from_slice(row).expect("parse trusted fixture block"))
        .collect();
    let mut meta: Value = serde_json::from_slice(SETTINGS).expect("parse fixture settings");
    assert_eq!(meta["chain_id"].as_str(), Some(CHAIN));
    let genesis = meta["genesis"]
        .as_str()
        .expect("fixture genesis")
        .to_owned();
    assert_eq!(fixture[0]["hash"].as_str(), Some(genesis.as_str()));

    // Retain pins from the embedded fixture independently of the staged files.
    let pin = |height: u64, block: &Value| {
        assert_eq!(block["index"].as_u64(), Some(height));
        Pin {
            chain: CHAIN.to_owned(),
            genesis: genesis.clone(),
            height,
            tip: block["hash"]
                .as_str()
                .expect("trusted block hash")
                .to_owned(),
        }
    };
    let old = pin(2, &fixture[2]);
    let before = rows[..3].concat();
    let (after, new) = match kind {
        "append" => (rows[..4].concat(), pin(3, &fixture[3])),
        "extend" => (rows[..5].concat(), pin(4, &fixture[4])),
        "replace" => {
            let fields = meta.as_object_mut().expect("fixture metadata object");
            fields.remove("format");
            fields.remove("version");

            let mut history = fixture[..2].to_vec();
            let mut after = rows[..2].concat();
            for timestamp in [NOW, NOW + 60] {
                let block = ledger::mine(
                    &meta,
                    &history,
                    &[],
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    timestamp,
                    1_000_000,
                )
                .expect("mine synthetic replacement block");
                serde_json::to_writer(&mut after, &block).expect("encode replacement block");
                after.push(b'\n');
                history.push(block);
            }
            (after, pin(3, &history[3]))
        }
        _ => panic!("unknown recovery fixture kind: {kind}"),
    };

    Plan::new(SETTINGS, &before, &after, &old, &new, NOW)
        .expect("validate trusted recovery fixture")
}

fn path(root: &Path) -> PathBuf {
    root.join(CHAIN).join("ledger")
}

fn check_root(root: &Path) {
    assert!(root.is_absolute(), "test root must be absolute");
    let canonical = fs::canonicalize(root).expect("resolve test root");
    assert_eq!(
        canonical.as_os_str(),
        root.as_os_str(),
        "test root must have no symlink or relative components"
    );

    let metadata = fs::symlink_metadata(root).expect("inspect test root");
    assert!(
        metadata.file_type().is_dir(),
        "test root must be a directory"
    );
    assert_eq!(
        metadata.uid(),
        rustix::process::geteuid().as_raw(),
        "test root owner mismatch"
    );
    assert_eq!(metadata.mode() & 0o7777, 0o700, "test root must be private");

    let suffix = root
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|name| name.strip_prefix(ROOT_PREFIX))
        .expect("unexpected recovery test root name");
    assert_eq!(suffix.len(), ROOT_RANDOM_BYTES);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()));
}

fn temp() -> tempfile::TempDir {
    let base = fs::canonicalize(env::temp_dir()).expect("resolve temporary directory");
    let root = tempfile::Builder::new()
        .prefix(ROOT_PREFIX)
        .rand_bytes(ROOT_RANDOM_BYTES)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(base)
        .expect("create private recovery test root");
    check_root(root.path());
    root
}

fn stage(root: &Path, p: &Plan) {
    Disk::create(root, p).expect("stage recovery fixture");
}

fn kill_at(root: &Path, kind: &str, point: &str, apply: bool) {
    check_root(root);
    let base = fs::canonicalize(env::temp_dir()).expect("resolve temporary directory");
    assert_eq!(root.parent(), Some(base.as_path()));
    assert!(matches!(kind, "append" | "replace" | "extend" | "cache"));
    assert!(!point.is_empty());

    let binary = fs::canonicalize(env::current_exe().expect("locate recovery test binary"))
        .expect("resolve recovery test binary");
    assert!(binary.is_absolute());

    // Bind the child to the parent's open directory as well as its pathname.
    let root_handle = fs::File::open(root).expect("open private test root");
    let started = Instant::now();
    let mut child = Command::new(binary)
        .args(CHILD_ARGS)
        .current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("TMPDIR", root)
        .env("LEDGER_TEST_ROOT", root)
        .env("AWL_RECOVERY_CHILD", CHILD_MARKER)
        .env("AWL_RECOVERY_KIND", kind)
        .env("AWL_RECOVERY_POINT", point)
        .env("AWL_RECOVERY_APPLY", if apply { "1" } else { "0" })
        .stdin(Stdio::from(root_handle))
        .spawn()
        .expect("spawn isolated recovery crash child");

    let timeout = Duration::from_secs(10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let killed = child.kill();
                let reaped = child.wait();
                panic!(
                    "cannot observe crash child at {point}: {error}; \
                     cleanup kill={killed:?}, wait={reaped:?}"
                );
            }
        }

        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            let killed = child.kill();
            let reaped = child.wait();
            panic!(
                "crash child timed out after 10s at {point}; \
                 cleanup kill={killed:?}, wait={reaped:?}"
            );
        }
        thread::sleep(remaining.min(Duration::from_millis(10)));
    };

    assert_eq!(
        status.signal(),
        Some(rustix::process::Signal::KILL.as_raw()),
        "expected SIGKILL at {point} for {kind}, got {status}"
    );
}

#[test]
fn crash_child() {
    if !env::args_os().skip(1).eq(CHILD_ARGS.map(OsString::from)) {
        return;
    }
    if env::var_os("AWL_RECOVERY_CHILD").as_deref() != Some(OsStr::new(CHILD_MARKER)) {
        return;
    }

    let root = PathBuf::from(env::var_os("LEDGER_TEST_ROOT").expect("missing child root"));
    check_root(&root);
    assert_eq!(
        env::current_dir()
            .expect("read child working directory")
            .as_os_str(),
        root.as_os_str(),
        "child working directory mismatch"
    );
    for key in ["HOME", "TMPDIR"] {
        assert_eq!(
            env::var_os(key).as_deref(),
            Some(root.as_os_str()),
            "child {key} is not isolated"
        );
    }

    let inherited = rustix::fs::fstat(io::stdin()).expect("inspect inherited root handle");
    let current = rustix::fs::stat(".").expect("inspect child working directory");
    assert_eq!(
        (inherited.st_dev, inherited.st_ino),
        (current.st_dev, current.st_ino),
        "child root differs from the directory opened by the parent"
    );

    let kind = env::var("AWL_RECOVERY_KIND").expect("missing child fixture kind");
    let point = env::var("AWL_RECOVERY_POINT").expect("missing child crash point");
    assert!(!point.is_empty());
    let apply = match env::var("AWL_RECOVERY_APPLY").as_deref() {
        Ok("1") => true,
        Ok("0") => false,
        _ => panic!("invalid child operation"),
    };
    let plan = sample_for(&kind);
    let _guard = install_hook(Hook::Kill(point.clone()));

    if kind == "cache" {
        cache_crash::child(&root, &plan);
        panic!("cache child survived");
    } else if point.starts_with("saved_") {
        assert_eq!(kind, "append");
        let result = crate::disk::salvage::run(&root, &plan, &damaged(&plan), !apply);
        panic!("preservation failed to reach {point}: {result:?}");
    } else if point.starts_with("create") {
        let result = Disk::create(&root, &plan);
        panic!("creation failed to reach crash point {point}: {result:?}");
    } else {
        let result = transaction::run(&root, &plan, apply);
        panic!("transaction failed to reach crash point {point}: {result:?}");
    }
}
