use crate::{Plan, mark};
use anyhow::{Context, Result, ensure};
use rustix::fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use rustix::process::getuid;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::{Component, Path};

pub(crate) const MAX: usize = 4 * 1024 * 1024 + 4096;
const SETTINGS: &str = "ledger.json";
const DATA: &str = "blocks.jsonl";
const LOCK: &str = "node.lock";
const UNDO: &str = "blocks.jsonl.undo";
const TMP: &str = "blocks.jsonl.undo.tmp";
const STAGE: &str = ".ledger.stage";

pub(crate) struct Disk {
    dir: File,
    _lock: Lease,
}

fn check(st: &fs::Stat, directory: bool) -> Result<()> {
    ensure!(st.st_uid == getuid().as_raw(), "unexpected owner");
    let kind = FileType::from_raw_mode(st.st_mode);
    if directory {
        ensure!(kind == FileType::Directory, "expected directory");
        ensure!(
            st.st_mode & 0o7777 == 0o700,
            "invalid directory permissions"
        );
    } else {
        ensure!(kind == FileType::RegularFile, "expected regular file");
        ensure!(st.st_mode & 0o7777 == 0o600, "invalid file permissions");
        ensure!(st.st_nlink == 1, "unexpected file link count");
    }
    Ok(())
}

fn directory(parent: impl AsFd, path: &Path, create: bool) -> Result<File> {
    if create {
        fs::mkdirat(&parent, path, Mode::from_raw_mode(0o700))?;
    }
    let before = fs::statat(&parent, path, AtFlags::SYMLINK_NOFOLLOW)?;
    check(&before, true)?;
    let flags =
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let dir = File::from(fs::openat(parent, path, flags, Mode::empty())?);
    let after = fs::fstat(&dir)?;
    check(&after, true)?;
    ensure!(
        before.st_dev == after.st_dev && before.st_ino == after.st_ino,
        "directory identity changed"
    );
    Ok(dir)
}

fn chain_dir(root: &Path, chain: &str, create: bool) -> Result<File> {
    ensure!(
        (1..=64).contains(&chain.len())
            && chain
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "invalid chain name"
    );
    ensure!(
        root.file_name().is_some() && !root.components().any(|c| c == Component::ParentDir),
        "invalid lab root"
    );
    let base = directory(fs::CWD, root.components().as_path(), false)?;
    let dir = directory(&base, Path::new(chain), create)?;
    if create {
        base.sync_all()?;
    }
    Ok(dir)
}

fn inspect(dir: &File, name: &str) -> Result<Option<fs::Stat>> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            check(&st, false)?;
            Ok(Some(st))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn existing(dir: &File, name: &str, access: OFlags) -> Result<Option<File>> {
    let Some(before) = inspect(dir, name)? else {
        return Ok(None);
    };
    let flags = access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(fs::openat(dir, name, flags, Mode::empty())?);
    let after = fs::fstat(&file)?;
    check(&after, false)?;
    ensure!(
        before.st_dev == after.st_dev && before.st_ino == after.st_ino,
        "file identity changed"
    );
    Ok(Some(file))
}

fn new_file(dir: &File, name: &str) -> Result<File> {
    let flags = OFlags::RDWR
        | OFlags::CREATE
        | OFlags::EXCL
        | OFlags::NOFOLLOW
        | OFlags::NONBLOCK
        | OFlags::CLOEXEC;
    let file = File::from(fs::openat(dir, name, flags, Mode::from_raw_mode(0o600))?);
    check(&fs::fstat(&file)?, false)?;
    Ok(file)
}

/// Takes a fresh, private open file description for each acquisition.
#[must_use = "keep the lease alive until all ledger I/O is complete"]
struct Lease(File);

impl Lease {
    fn acquire(file: File) -> Result<Self> {
        Self::acquire_with(file, mark)
    }

    fn acquire_with(
        file: File,
        on_locked: impl FnOnce(&'static str) -> Result<()>,
    ) -> Result<Self> {
        fs::flock(&file, FlockOperation::NonBlockingLockExclusive)
            .context("node.lock: flock(LOCK_EX | LOCK_NB)")?;
        let lease = Self(file);
        on_locked("locked")?;
        Ok(lease)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // CLOEXEC does not prevent a passive duplicate from surviving fork.
        // Unlock before File closes. If unlock fails, close alone may leave
        // the lock held by a duplicate. SIGKILL bypasses Drop entirely.
        let _ = fs::flock(&self.0, FlockOperation::Unlock);
    }
}

fn validate(dir: &File) -> Result<()> {
    let mut required = 0;
    let mut markers = 0;
    for entry in fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_str()?;
        match name {
            "." | ".." => continue,
            SETTINGS | DATA | LOCK => required += 1,
            UNDO | TMP => markers += 1,
            "verified_state.json" | "verified_state.json.tmp" => {}
            _ => anyhow::bail!("unexpected ledger artifact"),
        }
        inspect(dir, name)?.context("ledger entry disappeared")?;
    }
    ensure!(required == 3, "incomplete ledger");
    ensure!(markers <= 1, "conflicting undo markers");
    Ok(())
}

impl Disk {
    pub(crate) fn create(root: &Path, plan: &Plan) -> Result<()> {
        ensure!(
            plan.settings.len() <= 4096
                && plan.before.len() <= 4 * 1024 * 1024 - plan.settings.len(),
            "oversized initial ledger"
        );
        let parent = chain_dir(root, &plan.chain, true)?;
        let stage = directory(&parent, Path::new(STAGE), true)?;
        let lease = Lease::acquire(new_file(&stage, LOCK)?)?;
        lease.0.sync_all()?;
        let mut settings = new_file(&stage, SETTINGS)?;
        settings.write_all(&plan.settings)?;
        mark("create_settings")?;
        settings.sync_all()?;
        mark("create_blocks")?;
        let mut data = new_file(&stage, DATA)?;
        data.write_all(&plan.before)?;
        data.sync_all()?;
        mark("create_data")?;
        validate(&stage)?;
        stage.sync_all()?;
        mark("create_publish")?;
        fs::renameat_with(&parent, STAGE, &parent, "ledger", RenameFlags::NOREPLACE)?;
        parent.sync_all()?;
        mark("created")
    }

    pub(crate) fn lock(root: &Path, chain: &str) -> Result<Self> {
        let parent = chain_dir(root, chain, false)?;
        let dir = directory(&parent, Path::new("ledger"), false)?;
        let lock = existing(&dir, LOCK, OFlags::RDWR)?.context("missing node lock")?;
        let lock = Lease::acquire(lock)?;
        validate(&dir)?;
        Ok(Self { dir, _lock: lock })
    }

    pub(crate) fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let limit = match name {
            SETTINGS => 4096,
            DATA => 4 * 1024 * 1024,
            UNDO | TMP => MAX,
            _ => anyhow::bail!("unsupported read"),
        };
        let Some(file) = existing(&self.dir, name, OFlags::RDONLY)? else {
            return Ok(None);
        };
        let size = file.metadata()?.len();
        ensure!(size <= limit as u64, "oversized ledger file");
        let mut bytes = Vec::with_capacity(size as usize);
        file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 == size, "ledger file size changed");
        Ok(Some(bytes))
    }

    pub(crate) fn data(&self) -> Result<File> {
        existing(&self.dir, DATA, OFlags::RDWR)?.context("missing block data")
    }

    pub(crate) fn fresh(&self, name: &str) -> Result<File> {
        ensure!(name == TMP, "unsupported creation");
        ensure!(inspect(&self.dir, UNDO)?.is_none(), "undo already present");
        new_file(&self.dir, TMP)
    }

    pub(crate) fn publish(&self) -> Result<()> {
        inspect(&self.dir, TMP)?.context("missing temporary undo")?;
        fs::renameat_with(&self.dir, TMP, &self.dir, UNDO, RenameFlags::NOREPLACE)?;
        Ok(())
    }

    pub(crate) fn remove(&self, name: &str) -> Result<()> {
        ensure!(matches!(name, UNDO | TMP), "unsupported removal");
        let other = if name == TMP { UNDO } else { TMP };
        ensure!(
            inspect(&self.dir, other)?.is_none(),
            "conflicting undo markers"
        );
        inspect(&self.dir, name)?.context("missing undo marker")?;
        fs::unlinkat(&self.dir, name, AtFlags::empty())?;
        Ok(())
    }

    pub(crate) fn sync(&self) -> Result<()> {
        self.dir.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod salvage;

#[cfg(test)]
mod lease_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const CHAIN: &str = "lease-test";

    fn fixture() -> Result<(tempfile::TempDir, File)> {
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let parent = chain_dir(root.path(), CHAIN, true)?;
        let dir = directory(&parent, Path::new("ledger"), true)?;
        drop(new_file(&dir, SETTINGS)?);
        new_file(&dir, DATA)?.write_all(b"original")?;
        let lock = new_file(&dir, LOCK)?;
        Ok((root, lock))
    }

    fn assert_contended(root: &Path) {
        let error = Disk::lock(root, CHAIN)
            .err()
            .expect("separate open acquired a live owner's lock");
        assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::AGAIN));
        assert_eq!(error.to_string(), "node.lock: flock(LOCK_EX | LOCK_NB)");
    }

    #[test]
    fn passive_duplicate_outlives_lease_without_retaining_lock() -> Result<()> {
        let (root, file) = fixture()?;
        // Simulate a child retaining the same open file description across fork.
        let passive = file.try_clone()?;
        let owner = Lease::acquire(file)?;
        assert_contended(root.path());
        assert_contended(root.path()); // The first failed contender did not release the owner.
        drop(owner);

        let next = Disk::lock(root.path(), CHAIN)?;
        assert_eq!(next.read(DATA)?.as_deref(), Some(&b"original"[..]));
        assert_contended(root.path());
        drop(passive);
        Ok(())
    }

    #[test]
    fn locked_hook_error_releases_before_passive_duplicate_closes() -> Result<()> {
        let (root, file) = fixture()?;
        let passive = file.try_clone()?;
        let error = Lease::acquire_with(file, |point| {
            assert_eq!(point, "locked");
            assert_contended(root.path());
            anyhow::bail!("injected locked failure")
        })
        .err()
        .expect("locked hook failure was ignored");
        assert_eq!(error.to_string(), "injected locked failure");

        let _next = Disk::lock(root.path(), CHAIN)?;
        drop(passive);
        Ok(())
    }
}

#[cfg(test)]
mod child_test;

pub(crate) mod checkpoint;
