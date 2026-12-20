use super::{kill_at, path, sample_for, stage, temp};
use crate::{Outcome, Plan, disk::Disk, transaction::run};
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const DATA: &str = "blocks.jsonl";
const UNDO: &str = "blocks.jsonl.undo";
const TMP: &str = "blocks.jsonl.undo.tmp";

const CACHES: [(&str, &[u8]); 2] = [
    ("verified_state.json", b"{\"sentinel\":\"original\"}\n"),
    ("verified_state.json.tmp", b"unfinished cache sentinel\n"),
];

#[derive(Default)]
struct Kills(usize);

impl Kills {
    fn at(&mut self, root: &Path, kind: &str, point: &str, apply: bool) {
        kill_at(root, kind, point, apply);
        self.0 += 1;
    }

    fn report(&self, test: &str) {
        println!("{test}: {} SIGKILL", self.0);
    }
}

fn read_optional(root: &Path, name: &str) -> Option<Vec<u8>> {
    match fs::read(path(root).join(name)) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => panic!("reading {name}: {e}"),
    }
}

fn seed_cache(root: &Path, plan: &Plan) {
    let _lock = Disk::lock(root, &plan.chain).unwrap();
    for (name, bytes) in CACHES {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path(root).join(name))
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    _lock.sync().unwrap();
}

fn check_preserved(root: &Path, plan: &Plan) {
    assert_eq!(
        fs::read(path(root).join("ledger.json")).unwrap(),
        plan.settings
    );
    for (name, bytes) in CACHES {
        assert_eq!(
            read_optional(root, name).as_deref(),
            Some(bytes),
            "cache changed: {name}"
        );
    }
}

fn check_clean(root: &Path, plan: &Plan, expected: &[u8]) {
    check_preserved(root, plan);
    assert_eq!(fs::read(path(root).join(DATA)).unwrap(), expected);
    assert_eq!(read_optional(root, UNDO), None);
    assert_eq!(read_optional(root, TMP), None);
}

fn staged(plan: &Plan) -> tempfile::TempDir {
    let root = temp();
    stage(root.path(), plan);
    seed_cache(root.path(), plan);
    check_clean(root.path(), plan, &plan.before);
    root
}

#[track_caller]
fn check_partial(data: &[u8], full: &[u8], start: usize, point: &str) {
    assert!(
        start < data.len() && data.len() < full.len() && full.starts_with(data),
        "{point}: expected a strict authorized prefix, start={start}, actual={}, full={}",
        data.len(),
        full.len()
    );
}

#[track_caller]
fn check_interrupted(root: &Path, plan: &Plan, point: &str) {
    check_preserved(root, plan);
    let data = fs::read(path(root).join(DATA)).unwrap();
    let undo = read_optional(root, UNDO);
    let tmp = read_optional(root, TMP);

    match point {
        "tmp_half" | "undo_write" | "tmp_sync" => {
            assert_eq!(undo, None, "{point}");
            let expected = plan.undo.as_deref().unwrap();
            let actual = tmp.as_deref().expect("missing unpublished undo");
            if point == "tmp_half" {
                check_partial(actual, expected, 0, point);
            } else if point == "tmp_sync" {
                assert_eq!(actual, expected, "{point}");
            } else {
                assert!(expected.starts_with(actual), "{point}");
            }
        }
        "undo_publish" | "undo_sync" | "cut" | "cut_sync" | "replace_data" | "replace_half"
        | "replace_full" | "replace_sync" | "restore_cut" | "restore_half" | "restore_sync" => {
            assert_eq!(tmp, None, "{point}");
            assert_eq!(
                undo.as_deref(),
                Some(plan.undo.as_deref().unwrap()),
                "{point}"
            );
        }
        "append_pending" | "append_half" | "append_full" | "append_sync" | "unlink"
        | "commit_sync" | "restore_unlink" | "restore_done" => {
            assert_eq!(undo, None, "{point}");
            assert_eq!(tmp, None, "{point}");
        }
        _ => panic!("unknown crash point: {point}"),
    }

    match point {
        "append_pending" | "tmp_half" | "undo_write" | "tmp_sync" | "undo_publish"
        | "undo_sync" | "restore_sync" | "restore_unlink" | "restore_done" => {
            assert_eq!(data, plan.before, "{point}");
        }
        "append_half" => {
            check_partial(&data, &plan.after, plan.before.len(), point);
        }
        "cut" | "cut_sync" | "replace_data" | "restore_cut" => {
            assert_eq!(data, &plan.before[..plan.cut], "{point}");
        }
        "replace_half" => {
            check_partial(&data, &plan.after, plan.cut, point);
        }
        "restore_half" => {
            check_partial(&data, &plan.before, plan.cut, point);
        }
        "append_full" | "append_sync" | "replace_full" | "replace_sync" | "unlink"
        | "commit_sync" => {
            assert_eq!(data, plan.after, "{point}");
        }
        _ => panic!("unknown crash point: {point}"),
    }

    assert!(plan.reachable(&data), "{point}: unreachable data");
}

#[track_caller]
fn reconcile(root: &Path, plan: &Plan, expected: Outcome, point: &str) {
    assert_eq!(
        run(root, plan, false).unwrap_or_else(|err| panic!("{point}: first recovery: {err:#}")),
        expected,
        "{point}: first recovery"
    );

    let retry = match expected {
        Outcome::Ready | Outcome::Restored => {
            check_clean(root, plan, &plan.before);
            assert_eq!(
                run(root, plan, false)
                    .unwrap_or_else(|err| panic!("{point}: second recovery: {err:#}")),
                Outcome::Ready,
                "{point}: repeated recovery"
            );
            check_clean(root, plan, &plan.before);
            Outcome::Committed
        }
        Outcome::Already => {
            check_clean(root, plan, &plan.after);
            Outcome::Already
        }
        Outcome::Committed => panic!("recovery must never commit"),
    };

    assert_eq!(
        run(root, plan, true).unwrap_or_else(|err| panic!("{point}: authorized retry: {err:#}")),
        retry,
        "{point}: explicit retry"
    );
    check_clean(root, plan, &plan.after);

    let committed = fs::read(path(root).join(DATA)).unwrap();
    for apply in [true, false, true] {
        assert_eq!(
            run(root, plan, apply)
                .unwrap_or_else(|err| panic!("{point}: already applied: {err:#}")),
            Outcome::Already,
            "{point}: repeated operation, apply={apply}"
        );
        check_clean(root, plan, &committed);
    }
}

#[test]
fn create_sigkill() {
    let plan = sample_for("append");
    let mut kills = Kills::default();

    for point in [
        "create_settings",
        "create_blocks",
        "create_data",
        "create_publish",
        "created",
    ] {
        let root = temp();
        let root = root.path();
        kills.at(root, "append", point, true);

        if point != "created" {
            assert_eq!(
                fs::symlink_metadata(path(root)).unwrap_err().kind(),
                ErrorKind::NotFound,
                "{point}: incomplete ledger was published"
            );
            // Abandon this private staging area. Never reuse a failed create.
            continue;
        }

        assert_eq!(
            fs::read(path(root).join("ledger.json")).unwrap(),
            plan.settings
        );
        assert_eq!(fs::read(path(root).join(DATA)).unwrap(), plan.before);
        assert_eq!(read_optional(root, UNDO), None);
        assert_eq!(read_optional(root, TMP), None);
        for (name, _) in CACHES {
            assert_eq!(read_optional(root, name), None);
        }
        seed_cache(root, &plan);
        reconcile(root, &plan, Outcome::Ready, point);
    }

    kills.report("create_sigkill");
}

#[test]
fn append_sigkill() {
    let plan = sample_for("append");
    assert!(plan.undo.is_none());
    assert_eq!(plan.cut, plan.before.len());
    let mut kills = Kills::default();

    for (point, expected) in [
        ("append_pending", Outcome::Ready),
        ("append_half", Outcome::Restored),
        ("append_full", Outcome::Already),
        ("append_sync", Outcome::Already),
    ] {
        let root = staged(&plan);
        let root = root.path();
        kills.at(root, "append", point, true);
        check_interrupted(root, &plan, point);
        reconcile(root, &plan, expected, point);
    }

    kills.report("append_sigkill");
}

#[test]
fn undo_sigkill() {
    let mut kills = Kills::default();

    for kind in ["replace", "extend"] {
        let plan = sample_for(kind);
        assert!(plan.undo.is_some());
        assert_eq!(plan.cut == plan.before.len(), kind == "extend");

        for (point, expected) in [
            ("tmp_half", Outcome::Restored),
            ("undo_write", Outcome::Restored),
            ("tmp_sync", Outcome::Restored),
            ("undo_publish", Outcome::Restored),
            ("undo_sync", Outcome::Restored),
            ("cut", Outcome::Restored),
            ("cut_sync", Outcome::Restored),
            ("replace_data", Outcome::Restored),
            ("replace_half", Outcome::Restored),
            ("replace_full", Outcome::Restored),
            ("replace_sync", Outcome::Restored),
            ("unlink", Outcome::Already),
            ("commit_sync", Outcome::Already),
        ] {
            let root = staged(&plan);
            let root = root.path();
            kills.at(root, kind, point, true);
            check_interrupted(root, &plan, point);
            // Published undo wins even when the entire POST is on disk.
            reconcile(root, &plan, expected, point);
        }
    }

    kills.report("undo_sigkill");
}

fn seed_recovery(kills: &mut Kills, root: &Path, plan: &Plan) {
    kills.at(root, "replace", "replace_sync", true);
    check_interrupted(root, plan, "replace_sync");
}

#[test]
fn recovery_sigkill() {
    let plan = sample_for("replace");
    assert!(plan.cut < plan.before.len());
    let mut kills = Kills::default();

    for (point, expected) in [
        ("restore_cut", Outcome::Restored),
        ("restore_half", Outcome::Restored),
        ("restore_sync", Outcome::Restored),
        ("restore_unlink", Outcome::Ready),
        ("restore_done", Outcome::Ready),
    ] {
        let root = staged(&plan);
        let root = root.path();
        seed_recovery(&mut kills, root, &plan);
        kills.at(root, "replace", point, false);
        check_interrupted(root, &plan, point);
        reconcile(root, &plan, expected, point);
    }

    kills.report("recovery_sigkill");
}

#[test]
fn triple_recovery_sigkill() {
    let plan = sample_for("replace");
    let root = staged(&plan);
    let root = root.path();
    let mut kills = Kills::default();

    seed_recovery(&mut kills, root, &plan);
    for point in ["restore_cut", "restore_half", "restore_sync"] {
        kills.at(root, "replace", point, false);
        check_interrupted(root, &plan, point);
    }

    reconcile(root, &plan, Outcome::Restored, "triple recovery");
    kills.report("triple_recovery_sigkill");
}

// Model loss of a suffix of the actual unsynced write only. Never invent
// bytes, trim the previously synced prefix, or alter a completed operation.
fn lose_unsynced_suffix(root: &Path, plan: &Plan, floor: usize, keep: usize) {
    let disk = Disk::lock(root, &plan.chain).unwrap();
    let current = disk.read(DATA).unwrap().unwrap();
    assert!(floor <= keep && keep < current.len());
    assert!(plan.reachable(&current));
    assert!(plan.reachable(&current[..keep]));

    let file = disk.data().unwrap();
    file.set_len(u64::try_from(keep).unwrap()).unwrap();
    file.sync_all().unwrap();
    assert_eq!(disk.read(DATA).unwrap().unwrap(), &current[..keep]);
}

#[test]
fn lost_unsynced_append_tail() {
    let plan = sample_for("append");
    let mut kills = Kills::default();

    for point in ["append_half", "append_full"] {
        for retain_prefix in [false, true] {
            let root = staged(&plan);
            let root = root.path();
            kills.at(root, "append", point, true);
            check_interrupted(root, &plan, point);

            let floor = plan.before.len();
            let written = fs::read(path(root).join(DATA)).unwrap();
            let keep = if retain_prefix {
                written.len() - 1
            } else {
                floor
            };
            assert_eq!(keep > floor, retain_prefix);
            lose_unsynced_suffix(root, &plan, floor, keep);
            check_preserved(root, &plan);

            let expected = if retain_prefix {
                Outcome::Restored
            } else {
                Outcome::Ready
            };
            reconcile(root, &plan, expected, point);
        }
    }

    kills.report("lost_unsynced_append_tail");
}

#[test]
fn lost_unsynced_replacement_tail() {
    let mut kills = Kills::default();

    for kind in ["replace", "extend"] {
        let plan = sample_for(kind);
        for point in ["replace_half", "replace_full"] {
            for retain_prefix in [false, true] {
                let root = staged(&plan);
                let root = root.path();
                kills.at(root, kind, point, true);
                check_interrupted(root, &plan, point);

                let written = fs::read(path(root).join(DATA)).unwrap();
                let keep = if retain_prefix {
                    written.len() - 1
                } else {
                    plan.cut
                };
                assert_eq!(keep > plan.cut, retain_prefix);
                lose_unsynced_suffix(root, &plan, plan.cut, keep);
                assert_eq!(read_optional(root, UNDO), plan.undo);
                assert_eq!(read_optional(root, TMP), None);
                check_preserved(root, &plan);

                reconcile(root, &plan, Outcome::Restored, point);
            }
        }
    }

    kills.report("lost_unsynced_replacement_tail");
}

#[test]
fn lost_unsynced_restore_tail() {
    let plan = sample_for("replace");
    let mut kills = Kills::default();

    for retain_prefix in [false, true] {
        let root = staged(&plan);
        let root = root.path();
        seed_recovery(&mut kills, root, &plan);
        kills.at(root, "replace", "restore_half", false);
        check_interrupted(root, &plan, "restore_half");

        let written = fs::read(path(root).join(DATA)).unwrap();
        let keep = if retain_prefix {
            written.len() - 1
        } else {
            plan.cut
        };
        assert_eq!(keep > plan.cut, retain_prefix);
        lose_unsynced_suffix(root, &plan, plan.cut, keep);
        assert_eq!(read_optional(root, UNDO), plan.undo);
        assert_eq!(read_optional(root, TMP), None);
        check_preserved(root, &plan);

        reconcile(root, &plan, Outcome::Restored, "lost restore suffix");
    }

    kills.report("lost_unsynced_restore_tail");
}

#[test]
fn completed_write_survives_later_sigkill() {
    let mut kills = Kills::default();

    for kind in ["append", "replace", "extend"] {
        let plan = sample_for(kind);
        let root = staged(&plan);
        let root = root.path();

        assert_eq!(run(root, &plan, true).unwrap(), Outcome::Committed);
        check_clean(root, &plan, &plan.after);
        let acknowledged = fs::read(path(root).join(DATA)).unwrap();

        for apply in [false, true] {
            kills.at(root, kind, "locked", apply);
            check_clean(root, &plan, &acknowledged);
            reconcile(root, &plan, Outcome::Already, "after acknowledged write");
            check_clean(root, &plan, &acknowledged);
        }
    }

    kills.report("completed_write_survives_later_sigkill");
}
