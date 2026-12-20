use super::{damaged, kill_at, path, sample, stage, temp};
use crate::Plan;
use crate::disk::{Disk, salvage::run};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};

const DATA: &str = "blocks.jsonl";
const SAVED: &str = "blocks.jsonl.salvage-20261218T000000";
const CORRUPT: &str = "blocks.jsonl.corrupt-20261218T000000";
const LOCK: &str = "node.lock";
const SETTINGS: &str = "ledger.json";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Ready,
    Partial,
    Staged,
    Pair,
    Done,
}

const POINTS: [(&str, State); 8] = [
    ("saved_half", State::Partial),
    ("saved_full", State::Staged),
    ("saved_sync", State::Staged),
    ("saved_pre_move", State::Staged),
    ("saved_pair", State::Pair),
    ("saved_pair_sync", State::Pair),
    ("saved_install", State::Done),
    ("saved_done", State::Done),
];

#[derive(Clone, Debug, Eq, PartialEq)]
struct Entry {
    mode: u32,
    uid: u32,
    dev: u64,
    ino: u64,
    links: u64,
    bytes: Vec<u8>,
}

type Snapshot = BTreeMap<PathBuf, Entry>;

fn snapshot(root: &Path) -> Snapshot {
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
        out.insert(
            file,
            Entry {
                mode: m.mode(),
                uid: m.uid(),
                dev: m.dev(),
                ino: m.ino(),
                links: m.nlink(),
                bytes,
            },
        );
    }
    out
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

fn append(file: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .append(true)
        .open(file)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn flip(file: &Path, offset: usize) {
    let byte = fs::read(file).unwrap()[offset] ^ 1;
    let handle = fs::OpenOptions::new().write(true).open(file).unwrap();
    assert_eq!(handle.write_at(&[byte], offset as u64).unwrap(), 1);
}

fn fixture(p: &Plan, image: &[u8], state: State) -> tempfile::TempDir {
    let root = temp();
    stage(root.path(), p);
    let dir = path(root.path());
    let data = dir.join(DATA);
    if state == State::Done {
        put(&dir.join(CORRUPT), image);
    } else {
        assert!(image.starts_with(&p.before));
        append(&data, &image[p.before.len()..]);
        match state {
            State::Ready => {}
            State::Partial => put(&dir.join(SAVED), &p.before[..p.before.len() / 2]),
            State::Staged => put(&dir.join(SAVED), &p.before),
            State::Pair => {
                put(&dir.join(SAVED), &p.before);
                fs::rename(&data, dir.join(CORRUPT)).unwrap();
            }
            State::Done => unreachable!(),
        }
    }
    root
}

fn assert_unlocked(root: &Path) {
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path(root).join(LOCK))
        .unwrap();
    lock.try_lock().expect("salvage retained node.lock");
    lock.unlock().unwrap();
}

fn rejected(root: &Path, p: &Plan, image: &[u8], finish: bool) {
    let original = snapshot(root);
    assert!(
        run(root, p, image, finish).is_err(),
        "unexpected salvage success, finish={finish}"
    );
    assert_eq!(
        snapshot(root),
        original,
        "mutation on refusal, finish={finish}"
    );
}

fn denied(root: &Path, p: &Plan, image: &[u8]) {
    for finish in [false, true] {
        rejected(root, p, image, finish);
        assert_unlocked(root);
    }
}

fn assert_state(root: &Path, p: &Plan, image: &[u8], initial: &Snapshot, state: State) {
    let dir = path(root);
    let mut expected = initial.clone();
    let actual = snapshot(root);
    let original = initial.get(&dir.join(DATA)).unwrap();
    assert_eq!(original.bytes, image);
    assert_eq!(initial[&dir.join(SETTINGS)].bytes, p.settings);

    if matches!(state, State::Pair | State::Done) {
        let moved = expected.remove(&dir.join(DATA)).unwrap();
        assert!(expected.insert(dir.join(CORRUPT), moved).is_none());
    }

    if state != State::Ready {
        let name = if state == State::Done { DATA } else { SAVED };
        let copy = actual.get(&dir.join(name)).expect("missing prefix copy");
        assert_eq!(copy.mode, original.mode);
        assert_eq!(copy.uid, original.uid);
        assert_eq!(copy.dev, original.dev);
        assert_eq!(copy.links, 1);
        assert_ne!(copy.ino, original.ino);
        if state == State::Partial {
            assert!(!copy.bytes.is_empty());
            assert!(copy.bytes.len() < p.before.len());
            assert!(p.before.starts_with(&copy.bytes));
        } else {
            assert_eq!(copy.bytes, p.before);
        }
        assert!(expected.insert(dir.join(name), copy.clone()).is_none());
        // One new regular file. Some filesystems include it in the directory
        // link count, others only count subdirectories. Preserve file checks.
        let parent = expected.get_mut(&dir).unwrap();
        let observed = actual[&dir].links;
        assert!(observed == parent.links || observed == parent.links + 1);
        parent.links = observed;
    }

    assert_eq!(actual, expected, "unexpected disk state {state:?}");
    if state != State::Ready {
        assert!(Disk::lock(root, &p.chain).is_err());
        assert_eq!(snapshot(root), actual);
    }
    assert_unlocked(root);
}

fn stable(root: &Path, p: &Plan, image: &[u8]) {
    let original = snapshot(root);
    let dir = path(root);
    assert_eq!(original[&dir.join(DATA)].bytes, p.before);
    assert_eq!(original[&dir.join(CORRUPT)].bytes, image);
    assert!(!original.contains_key(&dir.join(SAVED)));
    for _ in 0..2 {
        run(root, p, image, true).expect("reconfirm completed salvage");
        assert_eq!(snapshot(root), original);
        assert_unlocked(root);
    }
    let _ = run(root, p, image, false);
    assert_eq!(snapshot(root), original);
    assert_unlocked(root);
    assert!(Disk::lock(root, &p.chain).is_err());
    assert_eq!(snapshot(root), original);
    run(root, p, image, true).unwrap();
    assert_eq!(snapshot(root), original);
    assert_unlocked(root);
}

fn reopen(root: &Path, p: &Plan, image: &[u8], initial: &Snapshot, state: State) {
    assert_state(root, p, image, initial, state);
    match state {
        State::Partial | State::Staged => {
            denied(root, p, image);
            denied(root, p, image);
            assert_state(root, p, image, initial, state);
        }
        State::Pair => {
            rejected(root, p, image, false);
            assert_unlocked(root);
            let dir = path(root);
            let mut expected = snapshot(root);
            let prefix = expected.remove(&dir.join(SAVED)).unwrap();
            assert!(expected.insert(dir.join(DATA), prefix).is_none());
            run(root, p, image, true).expect("finish exact salvage pair");
            assert_eq!(snapshot(root), expected);
            assert_state(root, p, image, initial, State::Done);
            stable(root, p, image);
        }
        State::Done => stable(root, p, image),
        State::Ready => panic!("unexpected pre-staging crash state"),
    }
}

#[test]
fn explicit_start_preserves_original_and_reconfirms_terminal_state() {
    let p = sample(false);
    let image = damaged(&p);
    let mut expected = p.before.clone();
    expected.extend_from_slice(b"\xff\n");
    expected.extend_from_slice(&p.after[p.before.len()..]);
    assert_eq!(image, expected);
    assert!(p.after.starts_with(&p.before));
    assert_eq!(
        p.after[p.before.len()..]
            .iter()
            .filter(|&&b| b == b'\n')
            .count(),
        1
    );

    let root = fixture(&p, &image, State::Ready);
    let root = root.path();
    let initial = snapshot(root);
    assert_state(root, &p, &image, &initial, State::Ready);
    rejected(root, &p, &image, true);
    assert_unlocked(root);
    run(root, &p, &image, false).expect("explicit salvage start");
    assert_state(root, &p, &image, &initial, State::Done);
    stable(root, &p, &image);
}

#[test]
fn sigkill_at_every_salvage_boundary() {
    let p = sample(false);
    let image = damaged(&p);
    for (point, state) in POINTS {
        let root = fixture(&p, &image, State::Ready);
        let root = root.path();
        let initial = snapshot(root);
        kill_at(root, "append", point, true);
        reopen(root, &p, &image, &initial, state);
    }
}

#[test]
fn sigkill_during_finish_preserves_both_file_identities() {
    let p = sample(false);
    let image = damaged(&p);
    for point in ["saved_install", "saved_done"] {
        let root = fixture(&p, &image, State::Ready);
        let root = root.path();
        let initial = snapshot(root);
        kill_at(root, "append", "saved_pair_sync", true);
        assert_state(root, &p, &image, &initial, State::Pair);
        let dir = path(root);
        let mut expected = snapshot(root);
        let prefix = expected.remove(&dir.join(SAVED)).unwrap();
        assert!(expected.insert(dir.join(DATA), prefix).is_none());
        kill_at(root, "append", point, false);
        assert_eq!(snapshot(root), expected);
        reopen(root, &p, &image, &initial, State::Done);
    }
}

#[test]
fn injected_errors_preserve_reopenable_or_held_states_and_release_lock() {
    let p = sample(false);
    let image = damaged(&p);
    for (point, state) in POINTS {
        let root = fixture(&p, &image, State::Ready);
        let root = root.path();
        let initial = snapshot(root);
        let (result, trace) = super::fail_at(&[point], || run(root, &p, &image, false));
        assert!(result.is_err(), "ignored error at {point}");
        assert!(trace.iter().any(|name| name == point), "missed {point}");
        reopen(root, &p, &image, &initial, state);
    }

    for point in ["saved_install", "saved_done"] {
        let root = fixture(&p, &image, State::Pair);
        let root = root.path();
        let dir = path(root);
        let mut expected = snapshot(root);
        let prefix = expected.remove(&dir.join(SAVED)).unwrap();
        assert!(expected.insert(dir.join(DATA), prefix).is_none());
        let (result, trace) = super::fail_at(&[point], || run(root, &p, &image, true));
        assert!(result.is_err(), "ignored finish error at {point}");
        assert!(trace.iter().any(|name| name == point), "missed {point}");
        assert_eq!(snapshot(root), expected);
        assert_unlocked(root);
        stable(root, &p, &image);
    }
}

#[test]
fn clean_valid_and_torn_ledgers_cannot_be_rolled_back() {
    let p = sample(false);
    let image = damaged(&p);
    let extension = &p.after[p.before.len()..];
    assert!(extension.len() > 1);
    for bytes in [
        p.before.clone(),
        p.after.clone(),
        p.after[..p.after.len() - 1].to_vec(),
        [p.before.as_slice(), b"\xff"].concat(),
        [p.before.as_slice(), b"\xff\n"].concat(),
        [p.after.as_slice(), b"\xff\n", extension].concat(),
    ] {
        let root = fixture(&p, &bytes, State::Ready);
        denied(root.path(), &p, &bytes);
        denied(root.path(), &p, &image);
        let disk = Disk::lock(root.path(), &p.chain).unwrap();
        assert_eq!(disk.read(DATA).unwrap().unwrap(), bytes);
    }
}

#[test]
fn exact_damage_proof_is_required_even_when_disk_and_argument_agree() {
    let p = sample(false);
    let image = damaged(&p);
    let cut = p.before.len();
    let mut wrong_first = image.clone();
    wrong_first[cut] = 0xfe;
    let mut wrong_separator = image.clone();
    wrong_separator[cut + 1] = b' ';
    let mut wrong_extension = image.clone();
    wrong_extension[cut + 2] ^= 1;
    let mut wrong_last = image.clone();
    *wrong_last.last_mut().unwrap() ^= 1;

    for bytes in [
        wrong_first,
        wrong_separator,
        wrong_extension,
        wrong_last,
        image[..image.len() - 1].to_vec(),
        [image.as_slice(), b"\n"].concat(),
        [p.before.as_slice(), b"\xff\n\xff\n", &p.after[cut..]].concat(),
        [p.before.as_slice(), b"invalid\n", &p.after[cut..]].concat(),
    ] {
        for state in [State::Ready, State::Pair, State::Done] {
            let root = fixture(&p, &bytes, state);
            denied(root.path(), &p, &bytes);
            denied(root.path(), &p, &image);
            let correct = fixture(&p, &image, state);
            denied(correct.path(), &p, &bytes);
        }
    }
}

#[test]
fn changed_prefix_settings_and_preserved_image_are_rejected() {
    let p = sample(false);
    let image = damaged(&p);
    for state in [State::Ready, State::Pair, State::Done] {
        let root = fixture(&p, &image, state);
        let dir = path(root.path());
        flip(&dir.join(SETTINGS), 0);
        denied(root.path(), &p, &image);

        let root = fixture(&p, &image, state);
        let dir = path(root.path());
        let original = if state == State::Ready { DATA } else { CORRUPT };
        flip(&dir.join(original), p.before.len() - 1);
        let forged = fs::read(dir.join(original)).unwrap();
        denied(root.path(), &p, &image);
        denied(root.path(), &p, &forged);

        let root = fixture(&p, &image, state);
        let dir = path(root.path());
        flip(&dir.join(original), image.len() - 2);
        denied(root.path(), &p, &image);
    }

    for state in [State::Pair, State::Done] {
        let root = fixture(&p, &image, state);
        let dir = path(root.path());
        let prefix = if state == State::Pair { SAVED } else { DATA };
        flip(&dir.join(prefix), p.before.len() / 2);
        denied(root.path(), &p, &image);

        let root = fixture(&p, &image, state);
        append(&path(root.path()).join(prefix), b"\n");
        denied(root.path(), &p, &image);
    }
}

#[test]
fn incomplete_or_competing_staging_never_implies_consent() {
    let p = sample(false);
    let image = damaged(&p);
    let mut different = p.before.clone();
    different[0] ^= 1;
    for bytes in [
        Vec::new(),
        p.before[..1].to_vec(),
        p.before[..p.before.len() / 2].to_vec(),
        p.before[..p.before.len() - 1].to_vec(),
        p.before.clone(),
        different,
        [p.before.as_slice(), b"x"].concat(),
        image.clone(),
    ] {
        let root = fixture(&p, &image, State::Ready);
        put(&path(root.path()).join(SAVED), &bytes);
        denied(root.path(), &p, &image);
        denied(root.path(), &p, &image);
        assert!(Disk::lock(root.path(), &p.chain).is_err());
    }

    for bytes in [
        Vec::new(),
        p.before[..p.before.len() / 2].to_vec(),
        p.before[..p.before.len() - 1].to_vec(),
    ] {
        let root = fixture(&p, &image, State::Ready);
        let dir = path(root.path());
        fs::rename(dir.join(DATA), dir.join(CORRUPT)).unwrap();
        put(&dir.join(SAVED), &bytes);
        denied(root.path(), &p, &image);
    }
}

#[test]
fn contradictory_records_and_occupied_destinations_are_preserved() {
    let p = sample(false);
    let image = damaged(&p);
    for bytes in [image.as_slice(), p.before.as_slice(), b"competitor"] {
        let root = fixture(&p, &image, State::Ready);
        put(&path(root.path()).join(CORRUPT), bytes);
        denied(root.path(), &p, &image);

        let root = fixture(&p, &image, State::Pair);
        put(&path(root.path()).join(DATA), bytes);
        denied(root.path(), &p, &image);

        let root = fixture(&p, &image, State::Done);
        put(&path(root.path()).join(SAVED), bytes);
        denied(root.path(), &p, &image);
    }

    for name in [CORRUPT, SAVED] {
        let root = fixture(&p, &image, State::Ready);
        let dir = path(root.path());
        fs::rename(dir.join(DATA), dir.join(name)).unwrap();
        denied(root.path(), &p, &image);
        assert!(Disk::lock(root.path(), &p.chain).is_err());
    }

    let root = fixture(&p, &image, State::Pair);
    let dir = path(root.path());
    let spare = root.path().join("spare");
    fs::rename(dir.join(SAVED), &spare).unwrap();
    fs::rename(dir.join(CORRUPT), dir.join(SAVED)).unwrap();
    fs::rename(&spare, dir.join(CORRUPT)).unwrap();
    denied(root.path(), &p, &image);
}

#[test]
fn other_stamps_cache_undo_and_unknown_artifacts_block_every_entry() {
    let p = sample(false);
    let image = damaged(&p);
    for state in [State::Ready, State::Pair, State::Done] {
        for name in [
            "verified_state.json",
            "verified_state.json.tmp",
            "blocks.jsonl.undo",
            "blocks.jsonl.undo.tmp",
            "blocks.jsonl.salvage-20261218T000001",
            "blocks.jsonl.corrupt-20261218T000001",
            "blocks.jsonl.salvage-20260229T000000",
            "blocks.jsonl.corrupt-20261218T000000.tmp",
            "blocks.jsonl.salvage",
            "blocks.jsonl.corrupt",
            ".ledger.stage",
            "unexpected",
        ] {
            let root = fixture(&p, &image, state);
            let bytes = if name.contains("corrupt") {
                image.as_slice()
            } else {
                p.before.as_slice()
            };
            put(&path(root.path()).join(name), bytes);
            denied(root.path(), &p, &image);
        }

        let root = fixture(&p, &image, state);
        let dir = path(root.path());
        put(&dir.join("blocks.jsonl.undo"), b"undo");
        put(&dir.join("blocks.jsonl.undo.tmp"), b"temporary undo");
        denied(root.path(), &p, &image);
    }
}

#[test]
fn links_are_refused_without_changing_targets_or_aliases() {
    let p = sample(false);
    let image = damaged(&p);
    for (state, names) in [
        (State::Ready, [SETTINGS, LOCK, DATA, DATA]),
        (State::Pair, [SETTINGS, LOCK, SAVED, CORRUPT]),
        (State::Done, [SETTINGS, LOCK, DATA, CORRUPT]),
    ] {
        for (index, name) in names.into_iter().enumerate() {
            if state == State::Ready && index == 3 {
                continue;
            }
            for symbolic in [false, true] {
                let root = fixture(&p, &image, state);
                let other = temp();
                let file = path(root.path()).join(name);
                let target = other.path().join("retained");
                if symbolic {
                    fs::rename(&file, &target).unwrap();
                    symlink(&target, &file).unwrap();
                } else {
                    fs::hard_link(&file, &target).unwrap();
                }
                let outside = snapshot(other.path());
                for finish in [false, true] {
                    rejected(root.path(), &p, &image, finish);
                    assert_eq!(snapshot(other.path()), outside);
                    if name != LOCK {
                        assert_unlocked(root.path());
                    }
                }
            }
        }
    }

    for name in [SAVED, CORRUPT] {
        let root = fixture(&p, &image, State::Ready);
        let other = temp();
        let target = other.path().join("absent");
        symlink(&target, path(root.path()).join(name)).unwrap();
        denied(root.path(), &p, &image);
        assert!(snapshot(other.path()).is_empty());
    }

    let root = fixture(&p, &image, State::Pair);
    let other = temp();
    let target = other.path().join("absent");
    symlink(&target, path(root.path()).join(DATA)).unwrap();
    denied(root.path(), &p, &image);
    assert!(snapshot(other.path()).is_empty());
}

#[test]
fn missing_required_records_and_directory_collisions_are_preserved() {
    let p = sample(false);
    let image = damaged(&p);
    for state in [State::Ready, State::Pair, State::Done] {
        for name in [SETTINGS, LOCK] {
            let root = fixture(&p, &image, state);
            let dir = path(root.path());
            fs::rename(dir.join(name), root.path().join("retained")).unwrap();
            for finish in [false, true] {
                rejected(root.path(), &p, &image, finish);
            }
        }
    }

    for (state, name) in [
        (State::Ready, SAVED),
        (State::Ready, CORRUPT),
        (State::Pair, DATA),
    ] {
        let root = fixture(&p, &image, state);
        let collision = path(root.path()).join(name);
        fs::create_dir(&collision).unwrap();
        put(&collision.join("retained"), b"do not replace");
        denied(root.path(), &p, &image);
    }
}

#[test]
fn lock_contention_preserves_all_states_and_retry_requires_authority() {
    let p = sample(false);
    let image = damaged(&p);
    for state in [State::Ready, State::Pair, State::Done] {
        let root = fixture(&p, &image, state);
        let root = root.path();
        let dir = path(root);
        let held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(LOCK))
            .unwrap();
        held.try_lock().unwrap();
        let original = snapshot(root);
        for finish in [false, true] {
            rejected(root, &p, &image, finish);
        }
        assert_eq!(snapshot(root), original);
        held.unlock().unwrap();
        drop(held);
        assert_unlocked(root);

        match state {
            State::Ready => {
                rejected(root, &p, &image, true);
                assert_unlocked(root);
                run(root, &p, &image, false).unwrap();
                assert_state(root, &p, &image, &original, State::Done);
            }
            State::Pair => {
                rejected(root, &p, &image, false);
                assert_unlocked(root);
                let mut expected = original;
                let prefix = expected.remove(&dir.join(SAVED)).unwrap();
                assert!(expected.insert(dir.join(DATA), prefix).is_none());
                run(root, &p, &image, true).unwrap();
                assert_eq!(snapshot(root), expected);
            }
            State::Done => {
                run(root, &p, &image, true).unwrap();
                assert_eq!(snapshot(root), original);
            }
            State::Partial | State::Staged => unreachable!(),
        }
        stable(root, &p, &image);
    }
}
