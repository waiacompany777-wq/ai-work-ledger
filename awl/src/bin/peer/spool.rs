use super::LINE_LIMIT;
use anyhow::{Context, Result, ensure};
use awl::wire;
use serde_json::Value;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const EVENT_LIMIT: usize = LINE_LIMIT + 1024;

pub(super) struct Store {
    dir: PathBuf,
    // Keep the exclusively locked descriptor alive for the entire session.
    // Closing its sole owner releases the lock, including on error paths.
    directory: File,
    len: u64,
}

fn event_name(seq: u64) -> String {
    format!("{seq:020}.json")
}

fn parse_name(name: &str) -> Result<u64> {
    let digits = name
        .strip_suffix(".json")
        .context("invalid journal entry")?;
    ensure!(
        digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()),
        "invalid journal filename"
    );
    let seq = digits.parse::<u64>().context("invalid journal sequence")?;
    ensure!(seq != 0, "zero journal sequence");
    Ok(seq)
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn has_part_link(dir: &Path, committed: &Metadata) -> Result<bool> {
    // A crash between hard_link and unlink can leave both names durable.
    // Only the numbered name participates in replay.
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| s.ends_with(".part")) {
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.is_file() && same_file(&meta, committed) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn check_committed(dir: &Path, meta: &Metadata) -> Result<()> {
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o7777 == 0o600,
        "invalid journal file type or permissions"
    );
    ensure!(
        meta.len() != 0 && meta.len() <= EVENT_LIMIT as u64,
        "invalid journal event size"
    );
    ensure!(
        meta.nlink() == 1 || (meta.nlink() == 2 && has_part_link(dir, meta)?),
        "unexpected journal file link"
    );
    Ok(())
}

fn decode_event(bytes: &[u8], seq: u64) -> Result<Value> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= EVENT_LIMIT,
        "invalid journal event size"
    );
    let event = wire::parse_peer_state(std::str::from_utf8(bytes)?.as_ref())
        .context("invalid journal event JSON")?;
    ensure!(
        event.get("seq").and_then(Value::as_u64) == Some(seq),
        "journal event sequence mismatch"
    );
    ensure!(
        wire::canonical(&event).as_slice() == bytes,
        "noncanonical journal event"
    );
    Ok(event)
}

fn read_event(dir: &Path, seq: u64) -> Result<Value> {
    let path = dir.join(event_name(seq));
    let meta = fs::symlink_metadata(&path)?;
    check_committed(dir, &meta)?;

    let file = File::open(&path)?;
    let opened = file.metadata()?;
    ensure!(same_file(&meta, &opened), "journal file changed");
    ensure!(opened.len() == meta.len(), "journal file size changed");

    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(EVENT_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == meta.len(),
        "journal file length mismatch"
    );
    decode_event(&bytes, seq)
}

fn part_path(dir: &Path, seq: u64, attempt: u64) -> PathBuf {
    dir.join(format!(".{seq:020}.{}.{attempt}.part", std::process::id()))
}

fn create_part(dir: &Path, seq: u64) -> Result<(PathBuf, File)> {
    let mut attempt = 0_u64;
    loop {
        let path = part_path(dir, seq, attempt);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                attempt = attempt
                    .checked_add(1)
                    .context("journal part name exhaustion")?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

impl Store {
    pub(super) fn open(dir: &Path, init: bool) -> Result<Self> {
        let dir: PathBuf = dir.components().collect();
        ensure!(!dir.as_os_str().is_empty(), "empty journal directory path");

        if init {
            DirBuilder::new().mode(0o700).create(&dir)?;
        }

        let meta = fs::symlink_metadata(&dir)?;
        ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o7777 == 0o700,
            "invalid journal directory type or permissions"
        );

        let directory = File::open(&dir)?;
        ensure!(
            same_file(&meta, &directory.metadata()?),
            "journal directory changed"
        );
        directory
            .try_lock()
            .map_err(io::Error::from)
            .context("cannot exclusively lock journal directory")?;

        // Also flush an existing directory before accepting its contents.
        directory.sync_all()?;
        if init {
            let parent = dir
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            File::open(parent)?.sync_all()?;
        }

        let mut count = 0_u64;
        let mut highest = 0_u64;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            ensure!(!init, "new journal directory is not empty");

            let name = entry.file_name();
            let name = name.to_str().context("invalid journal filename encoding")?;
            let meta = fs::symlink_metadata(entry.path())?;
            if name.ends_with(".part") {
                ensure!(meta.is_file(), "invalid journal part type");
                continue;
            }

            let seq = parse_name(name)?;
            check_committed(&dir, &meta)?;
            count = count.checked_add(1).context("journal count overflow")?;
            highest = highest.max(seq);
        }

        // Strict filenames give each positive sequence exactly one spelling.
        // Thus count == maximum proves contiguity without allocating an index.
        ensure!(count == highest, "journal sequence gap");

        Ok(Self {
            dir,
            directory,
            len: count,
        })
    }

    pub(super) fn len(&self) -> u64 {
        self.len
    }

    pub(super) fn read(&self, seq: u64) -> Result<Value> {
        ensure!(seq != 0 && seq <= self.len, "journal sequence out of range");
        read_event(&self.dir, seq)
    }

    pub(super) fn append(&mut self, seq: u64, event: &Value) -> Result<()> {
        let next = self
            .len
            .checked_add(1)
            .context("journal sequence overflow")?;
        ensure!(seq == next, "unexpected journal append sequence");

        let expected = wire::canonical(event);
        ensure!(
            expected.len() <= EVENT_LIMIT,
            "journal event exceeds byte limit"
        );
        ensure!(
            &decode_event(&expected, seq)? == event,
            "journal event round-trip mismatch"
        );

        let target = self.dir.join(event_name(seq));
        let (part, mut file) = create_part(&self.dir, seq)?;

        let publication = (|| -> Result<()> {
            let meta = file.metadata()?;
            ensure!(
                meta.is_file() && meta.permissions().mode() & 0o7777 == 0o600 && meta.nlink() == 1,
                "invalid new journal part"
            );
            file.write_all(&expected)?;
            file.sync_all()?;

            // link(2) publishes atomically and cannot replace an existing name.
            fs::hard_link(&part, &target)?;
            Ok(())
        })();

        drop(file);
        // Only remove the scratch name successfully created by this invocation.
        let cleanup = fs::remove_file(&part);
        publication?;
        cleanup?;

        // Any failure after publication is terminal for the caller. The event
        // may already exist and must be reconciled through inspect and a pin.
        self.directory.sync_all()?;
        let restored = read_event(&self.dir, seq)?;
        ensure!(&restored == event, "saved journal event mismatch");
        ensure!(
            wire::canonical(&restored) == expected,
            "saved journal bytes mismatch"
        );

        self.len = seq;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn event(seq: u64) -> Value {
        json!({
            "seq": seq,
            "prev": "0".repeat(64),
            "local_now": 1234,
            "bound_peer": null,
            "request": {"op": "submit", "record": {"id": seq}}
        })
    }

    #[test]
    fn durable_restart_and_continued_append() -> Result<()> {
        let temp = tempdir()?;
        let dir = temp.path().join("journal");
        {
            let mut store = Store::open(&dir, true)?;
            assert_eq!(store.len(), 0);
            assert!(store.read(0).is_err());
            assert!(store.append(2, &event(2)).is_err());
            store.append(1, &event(1))?;
            assert!(store.append(1, &event(1)).is_err());
            store.append(2, &event(2))?;
            assert_eq!(store.len(), 2);
        }

        assert!(Store::open(&dir, true).is_err());
        assert_eq!(fs::metadata(&dir)?.permissions().mode() & 0o7777, 0o700);
        let path = dir.join(event_name(1));
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o600);
        assert_eq!(fs::read(path)?, wire::canonical(&event(1)));

        {
            let mut store = Store::open(&dir, false)?;
            assert_eq!(store.len(), 2);
            assert_eq!(store.read(1)?, event(1));
            assert_eq!(store.read(2)?, event(2));
            assert!(store.read(3).is_err());
            store.append(3, &event(3))?;
        }

        let store = Store::open(&dir, false)?;
        assert_eq!(store.len(), 3);
        assert_eq!(store.read(3)?, event(3));
        Ok(())
    }

    #[test]
    fn rejects_gaps_and_noncanonical_names() -> Result<()> {
        let temp = tempdir()?;
        let dir = temp.path().join("journal");
        {
            let mut store = Store::open(&dir, true)?;
            store.append(1, &event(1))?;
            store.append(2, &event(2))?;
        }

        fs::rename(dir.join(event_name(2)), dir.join(event_name(3)))?;
        assert!(Store::open(&dir, false).is_err());

        fs::rename(dir.join(event_name(3)), dir.join("2.json"))?;
        assert!(Store::open(&dir, false).is_err());

        fs::rename(dir.join("2.json"), dir.join(event_name(0)))?;
        assert!(Store::open(&dir, false).is_err());
        Ok(())
    }

    #[test]
    fn rejects_tampered_format_sequence_and_size() -> Result<()> {
        let temp = tempdir()?;
        let dir = temp.path().join("journal");
        {
            let mut store = Store::open(&dir, true)?;
            store.append(1, &event(1))?;
        }

        let path = dir.join(event_name(1));
        let mut bytes = wire::canonical(&event(1));
        bytes.push(b'\n');
        fs::write(&path, bytes)?;
        assert!(Store::open(&dir, false)?.read(1).is_err());

        fs::write(&path, wire::canonical(&event(2)))?;
        assert!(Store::open(&dir, false)?.read(1).is_err());

        fs::write(&path, b"{")?;
        assert!(Store::open(&dir, false)?.read(1).is_err());

        OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_len(EVENT_LIMIT as u64 + 1)?;
        assert!(Store::open(&dir, false).is_err());
        Ok(())
    }

    #[test]
    fn exclusive_lock_is_released_on_drop_and_failed_open() -> Result<()> {
        let temp = tempdir()?;
        let dir = temp.path().join("journal");
        let store = Store::open(&dir, true)?;
        assert!(Store::open(&dir, false).is_err());
        drop(store);

        let store = Store::open(&dir, false)?;
        assert!(Store::open(&dir, false).is_err());
        drop(store);

        let invalid = dir.join("unexpected");
        fs::write(&invalid, b"scratch")?;
        assert!(Store::open(&dir, false).is_err());
        fs::rename(&invalid, dir.join("interrupted.part"))?;
        assert_eq!(Store::open(&dir, false)?.len(), 0);
        Ok(())
    }

    #[test]
    fn interrupted_parts_are_never_adopted_or_overwritten() -> Result<()> {
        let temp = tempdir()?;
        let dir = temp.path().join("journal");
        drop(Store::open(&dir, true)?);

        let partial = part_path(&dir, 1, 0);
        let complete = part_path(&dir, 1, 1);
        fs::write(&partial, b"{")?;
        fs::write(&complete, wire::canonical(&event(1)))?;

        {
            let mut store = Store::open(&dir, false)?;
            assert_eq!(store.len(), 0);
            assert!(store.read(1).is_err());
            store.append(1, &event(1))?;
        }

        assert_eq!(fs::read(&partial)?, b"{");
        assert_eq!(fs::read(&complete)?, wire::canonical(&event(1)));
        assert!(!same_file(
            &fs::metadata(&complete)?,
            &fs::metadata(dir.join(event_name(1)))?
        ));

        // Simulate interruption immediately after publication.
        let linked = part_path(&dir, 1, 2);
        fs::hard_link(dir.join(event_name(1)), &linked)?;
        let store = Store::open(&dir, false)?;
        assert_eq!(store.len(), 1);
        assert_eq!(store.read(1)?, event(1));
        assert!(linked.exists());
        Ok(())
    }

    #[test]
    fn publication_does_not_replace_an_existing_target() -> Result<()> {
        let temp = tempdir()?;
        let dir = temp.path().join("journal");
        let mut store = Store::open(&dir, true)?;
        let target = dir.join(event_name(1));
        fs::write(&target, b"existing")?;

        assert!(store.append(1, &event(1)).is_err());
        assert_eq!(store.len(), 0);
        assert_eq!(fs::read(&target)?, b"existing");
        Ok(())
    }
}
