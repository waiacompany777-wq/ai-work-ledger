use anyhow::{Context, Result, ensure};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX: usize = 4 * 1024 * 1024;
const ROOT_PREFIX: &str = "awl-restart-";
const ROOT_RANDOM_BYTES: usize = 24;
const STAGE_PREFIX: &str = ".capsule-stage-";

pub(super) struct Vault {
    dir: File,
    _root: tempfile::TempDir,
}

fn check(st: &fs::Stat, directory: bool) -> Result<()> {
    ensure!(
        st.st_uid == rustix::process::geteuid().as_raw(),
        "unexpected vault owner"
    );
    let kind = FileType::from_raw_mode(st.st_mode);
    if directory {
        ensure!(kind == FileType::Directory, "expected vault directory");
        ensure!(st.st_mode & 0o7777 == 0o700, "invalid vault permissions");
    } else {
        ensure!(kind == FileType::RegularFile, "expected regular file");
        ensure!(st.st_mode & 0o7777 == 0o600, "invalid file permissions");
        ensure!(st.st_nlink == 1, "unexpected file link count");
    }
    Ok(())
}

fn same(a: &fs::Stat, b: &fs::Stat) -> Result<()> {
    ensure!(
        a.st_dev == b.st_dev && a.st_ino == b.st_ino,
        "vault entry identity changed"
    );
    Ok(())
}

fn validate_digest(digest: &str) -> Result<()> {
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid capsule digest"
    );
    Ok(())
}

fn check_binding(dir: &File, name: &str, file: &File) -> Result<()> {
    let opened = fs::fstat(file)?;
    let named = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    check(&opened, false)?;
    check(&named, false)?;
    same(&opened, &named)
}

// An independent issuer supplies the digest. A filename is never a trust pin.
fn candidate(dir: &File, digest: &str, expected: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
    validate_digest(digest)?;
    check(&fs::fstat(dir)?, true)?;

    let before = match fs::statat(dir, digest, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check(&before, false)?;

    let access = if expected.is_some() {
        OFlags::RDWR
    } else {
        OFlags::RDONLY
    };
    let flags = access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut file = File::from(fs::openat(dir, digest, flags, Mode::empty())?);
    let opened = fs::fstat(&file)?;
    check(&opened, false)?;
    same(&before, &opened)?;

    let size = file.metadata()?.len();
    ensure!(size <= MAX as u64, "oversized capsule");
    let mut bytes = Vec::with_capacity(size as usize);
    (&mut file).take(MAX as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == size, "capsule size changed");
    ensure!(awl::wire::sha(&bytes) == digest, "capsule digest mismatch");

    if let Some(blob) = expected {
        ensure!(bytes.as_slice() == blob, "conflicting capsule");
        file.sync_all()?;
    }
    check_binding(dir, digest, &file)?;
    if expected.is_some() {
        dir.sync_all()?;
    }
    Ok(Some(bytes))
}

fn fresh_stage(dir: &File) -> Result<(String, File)> {
    static NEXT: AtomicU64 = AtomicU64::new(0);

    let flags = OFlags::RDWR
        | OFlags::CREATE
        | OFlags::EXCL
        | OFlags::NOFOLLOW
        | OFlags::NONBLOCK
        | OFlags::CLOEXEC;

    for _ in 0..128 {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{STAGE_PREFIX}{}-{serial:016x}", std::process::id());
        match fs::openat(dir, name.as_str(), flags, Mode::from_raw_mode(0o600)) {
            Ok(fd) => {
                let file = File::from(fd);
                check_binding(dir, &name, &file)?;
                return Ok((name, file));
            }
            Err(Errno::EXIST) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("cannot allocate a fresh staging name")
}

fn publish_at(
    dir: &File,
    blob: &[u8],
    trusted_digest: &str,
    #[cfg(test)] stop: Option<tests::Point>,
) -> Result<()> {
    validate_digest(trusted_digest)?;
    ensure!(blob.len() <= MAX, "oversized capsule");
    ensure!(
        awl::wire::sha(blob) == trusted_digest,
        "untrusted capsule bytes"
    );

    if candidate(dir, trusted_digest, Some(blob))?.is_some() {
        return Ok(());
    }

    // An interrupted or losing writer leaves its private stage intact.
    let (name, mut file) = fresh_stage(dir)?;

    #[cfg(test)]
    if stop == Some(tests::Point::MidWrite) {
        ensure!(blob.len() >= 2, "crash fixture too short");
        file.write_all(&blob[..blob.len() / 2])?;
        tests::kill_now();
    }

    file.write_all(blob)?;
    file.sync_all()?;
    check_binding(dir, &name, &file)?;
    ensure!(
        file.metadata()?.len() == blob.len() as u64,
        "staging size changed"
    );

    #[cfg(test)]
    if stop == Some(tests::Point::BeforeRename) {
        tests::kill_now();
    }

    match fs::renameat_with(
        dir,
        name.as_str(),
        dir,
        trusted_digest,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            #[cfg(test)]
            if stop == Some(tests::Point::AfterRename) {
                tests::kill_now();
            }

            check_binding(dir, trusted_digest, &file)?;
            dir.sync_all()?;
            Ok(())
        }
        Err(Errno::EXIST) => {
            candidate(dir, trusted_digest, Some(blob))?
                .context("competing publication disappeared")?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

impl Vault {
    pub(super) fn new() -> Result<Self> {
        let base = std::fs::canonicalize(std::env::temp_dir())?;
        let root = tempfile::Builder::new()
            .prefix(ROOT_PREFIX)
            .rand_bytes(ROOT_RANDOM_BYTES)
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(base)?;

        let before = fs::statat(fs::CWD, root.path(), AtFlags::SYMLINK_NOFOLLOW)?;
        check(&before, true)?;
        let flags = OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC;
        let dir = File::from(fs::openat(fs::CWD, root.path(), flags, Mode::empty())?);
        let after = fs::fstat(&dir)?;
        check(&after, true)?;
        same(&before, &after)?;

        Ok(Self { dir, _root: root })
    }

    pub(super) fn publish(&self, blob: &[u8], trusted_digest: &str) -> Result<()> {
        publish_at(
            &self.dir,
            blob,
            trusted_digest,
            #[cfg(test)]
            None,
        )
    }

    pub(super) fn read(&self, digest: &str) -> Result<Vec<u8>> {
        candidate(&self.dir, digest, None)?.context("missing capsule")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    use std::sync::Barrier;
    use std::thread;
    use std::time::{Duration, Instant};

    const BLOB: &[u8] = b"abc";
    const DIGEST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const CHILD_ARGS: [&str; 3] = [
        "--exact",
        "publication::tests::crash_child",
        "--test-threads=1",
    ];
    const MARKER: &str = "awl-restart-publication-child-v1";
    const RETRIED: i32 = 42;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Point {
        MidWrite,
        BeforeRename,
        AfterRename,
        Retry,
    }

    impl Point {
        fn label(self) -> &'static str {
            match self {
                Self::MidWrite => "midwrite",
                Self::BeforeRename => "before-rename",
                Self::AfterRename => "after-rename",
                Self::Retry => "retry",
            }
        }
    }

    pub(super) fn kill_now() -> ! {
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL)
            .expect("send SIGKILL");
        unreachable!("publication child survived SIGKILL")
    }

    fn check_root(root: &std::path::Path, dir: &File) -> Result<()> {
        ensure!(root.is_absolute(), "relative test root");
        ensure!(
            std::fs::canonicalize(root)?.as_os_str() == root.as_os_str(),
            "noncanonical test root"
        );
        let suffix = root
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|s| s.strip_prefix(ROOT_PREFIX))
            .context("unexpected test root name")?;
        ensure!(
            suffix.len() == ROOT_RANDOM_BYTES && suffix.bytes().all(|b| b.is_ascii_alphanumeric()),
            "invalid test root suffix"
        );

        let named = fs::statat(fs::CWD, root, AtFlags::SYMLINK_NOFOLLOW)?;
        let opened = fs::fstat(dir)?;
        check(&named, true)?;
        check(&opened, true)?;
        same(&named, &opened)
    }

    fn run_child(vault: &Vault, point: Point) -> Result<()> {
        let root = vault._root.path();
        check_root(root, &vault.dir)?;
        let base = std::fs::canonicalize(env::temp_dir())?;
        ensure!(
            root.parent() == Some(base.as_path()),
            "unexpected test base"
        );

        let binary = std::fs::canonicalize(env::current_exe()?)?;
        let started = Instant::now();
        let mut child = Command::new(binary)
            .args(CHILD_ARGS)
            .current_dir(root)
            .env_clear()
            .env("HOME", root)
            .env("TMPDIR", root)
            .env("AWL_PUBLICATION_CHILD", MARKER)
            .env("AWL_PUBLICATION_PARENT", std::process::id().to_string())
            .env("AWL_PUBLICATION_POINT", point.label())
            .stdin(Stdio::from(vault.dir.try_clone()?))
            .spawn()?;

        let timeout = Duration::from_secs(10);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() < timeout => {
                    thread::sleep(
                        Duration::from_millis(10).min(timeout.saturating_sub(started.elapsed())),
                    );
                }
                result => {
                    let killed = child.kill();
                    let reaped = child.wait();
                    anyhow::bail!(
                        "child timeout or wait failure at {point:?}: {result:?}, \
                         kill={killed:?}, wait={reaped:?}"
                    );
                }
            }
        };

        if point == Point::Retry {
            ensure!(status.code() == Some(RETRIED), "retry failed: {status}");
        } else {
            ensure!(
                status.signal() == Some(rustix::process::Signal::KILL.as_raw()),
                "expected SIGKILL at {point:?}, got {status}"
            );
        }
        Ok(())
    }

    #[test]
    fn crash_child() -> Result<()> {
        if !env::args_os().skip(1).eq(CHILD_ARGS.map(OsString::from))
            || env::var_os("AWL_PUBLICATION_CHILD").as_deref() != Some(OsStr::new(MARKER))
        {
            return Ok(());
        }

        let parent = rustix::process::getppid().context("missing test parent")?;
        ensure!(
            env::var("AWL_PUBLICATION_PARENT")? == parent.as_raw_pid().to_string(),
            "test parent mismatch"
        );
        let root = env::current_dir()?;
        for key in ["HOME", "TMPDIR"] {
            ensure!(
                env::var_os(key).as_deref() == Some(root.as_os_str()),
                "child environment is not isolated"
            );
        }

        let dir = File::from(rustix::io::dup(std::io::stdin())?);
        check_root(&root, &dir)?;
        same(&fs::fstat(&dir)?, &fs::stat(".")?)?;

        let point = match env::var("AWL_PUBLICATION_POINT")?.as_str() {
            "midwrite" => Point::MidWrite,
            "before-rename" => Point::BeforeRename,
            "after-rename" => Point::AfterRename,
            "retry" => Point::Retry,
            _ => anyhow::bail!("unknown publication test operation"),
        };

        ensure!(awl::wire::sha(BLOB) == DIGEST, "invalid synthetic fixture");
        if point != Point::Retry {
            ensure!(
                std::fs::read_dir(".")?.next().is_none(),
                "crash test requires an empty vault"
            );
        }
        ensure!(
            rustix::process::getppid() == Some(parent),
            "test parent exited"
        );

        publish_at(&dir, BLOB, DIGEST, Some(point))?;
        ensure!(point == Point::Retry, "crash point was not reached");
        ensure!(
            candidate(&dir, DIGEST, None)?.as_deref() == Some(BLOB),
            "retry did not recover exact bytes"
        );
        std::process::exit(RETRIED);
    }

    fn stages(vault: &Vault) -> Result<Vec<(String, u64, Vec<u8>)>> {
        let mut result = Vec::new();
        for entry in std::fs::read_dir(vault._root.path())? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 test entry"))?;
            if name == DIGEST {
                continue;
            }
            ensure!(name.starts_with(STAGE_PREFIX), "unexpected test entry");
            let metadata = std::fs::symlink_metadata(entry.path())?;
            ensure!(metadata.is_file(), "invalid stage type");
            ensure!(metadata.mode() & 0o7777 == 0o600, "invalid stage mode");
            ensure!(metadata.nlink() == 1, "invalid stage link count");
            ensure!(metadata.len() <= BLOB.len() as u64, "oversized stage");
            result.push((name, metadata.ino(), std::fs::read(entry.path())?));
        }
        result.sort();
        Ok(result)
    }

    fn crash_and_retry(point: Point) -> Result<()> {
        let vault = Vault::new()?;
        run_child(&vault, point)?;
        let stale = stages(&vault)?;

        match point {
            Point::MidWrite | Point::BeforeRename => {
                assert_eq!(
                    fs::statat(&vault.dir, DIGEST, AtFlags::SYMLINK_NOFOLLOW).err(),
                    Some(Errno::NOENT)
                );
                assert_eq!(stale.len(), 1);
                let expected = if point == Point::MidWrite {
                    &BLOB[..BLOB.len() / 2]
                } else {
                    BLOB
                };
                assert_eq!(stale[0].2.as_slice(), expected);
            }
            Point::AfterRename => {
                assert!(stale.is_empty());
                assert_eq!(vault.read(DIGEST)?, BLOB);
            }
            Point::Retry => unreachable!(),
        }

        let original = if point == Point::AfterRename {
            Some(fs::statat(&vault.dir, DIGEST, AtFlags::SYMLINK_NOFOLLOW)?)
        } else {
            None
        };
        run_child(&vault, Point::Retry)?;
        assert_eq!(vault.read(DIGEST)?, BLOB);
        assert_eq!(stages(&vault)?, stale);
        if let Some(before) = original {
            same(
                &before,
                &fs::statat(&vault.dir, DIGEST, AtFlags::SYMLINK_NOFOLLOW)?,
            )?;
        }
        Ok(())
    }

    #[test]
    fn kill_midwrite() -> Result<()> {
        crash_and_retry(Point::MidWrite)
    }

    #[test]
    fn kill_before_rename() -> Result<()> {
        crash_and_retry(Point::BeforeRename)
    }

    #[test]
    fn kill_after_rename() -> Result<()> {
        crash_and_retry(Point::AfterRename)
    }

    #[test]
    fn concurrent_identical_publication() -> Result<()> {
        let vault = Vault::new()?;
        let barrier = Barrier::new(8);
        thread::scope(|scope| -> Result<()> {
            let writers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        vault.publish(BLOB, DIGEST)
                    })
                })
                .collect();
            for writer in writers {
                writer.join().expect("publication writer panicked")?;
            }
            Ok(())
        })?;

        assert_eq!(vault.read(DIGEST)?, BLOB);
        let before = fs::statat(&vault.dir, DIGEST, AtFlags::SYMLINK_NOFOLLOW)?;
        vault.publish(BLOB, DIGEST)?;
        same(
            &before,
            &fs::statat(&vault.dir, DIGEST, AtFlags::SYMLINK_NOFOLLOW)?,
        )?;
        for (_, _, bytes) in stages(&vault)? {
            assert_eq!(bytes, BLOB);
        }
        Ok(())
    }

    #[test]
    fn corrupt_final_is_preserved() -> Result<()> {
        let vault = Vault::new()?;
        let path = vault._root.path().join(DIGEST);
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
        let mut file = File::from(fs::openat(
            &vault.dir,
            DIGEST,
            flags,
            Mode::from_raw_mode(0o600),
        )?);
        file.write_all(b"abd")?;
        file.sync_all()?;
        let before = fs::fstat(&file)?;
        drop(file);

        assert!(vault.read(DIGEST).is_err());
        assert!(vault.publish(BLOB, DIGEST).is_err());
        assert_eq!(std::fs::read(path)?, b"abd");
        same(
            &before,
            &fs::statat(&vault.dir, DIGEST, AtFlags::SYMLINK_NOFOLLOW)?,
        )?;
        assert!(stages(&vault)?.is_empty());
        Ok(())
    }

    #[test]
    fn bounds_and_digest_are_checked_before_creation() -> Result<()> {
        let vault = Vault::new()?;
        let upper = DIGEST.to_ascii_uppercase();
        for invalid in ["", ".", "../capsule", &upper, &DIGEST[..63]] {
            assert!(vault.publish(BLOB, invalid).is_err());
            assert!(vault.read(invalid).is_err());
        }
        assert!(vault.publish(b"abd", DIGEST).is_err());

        let oversized = vec![0u8; MAX + 1];
        assert!(
            vault
                .publish(&oversized, &awl::wire::sha(&oversized))
                .is_err()
        );
        assert!(std::fs::read_dir(vault._root.path())?.next().is_none());

        let exact = &oversized[..MAX];
        let digest = awl::wire::sha(exact);
        vault.publish(exact, &digest)?;
        assert_eq!(vault.read(&digest)?, exact);
        Ok(())
    }

    #[test]
    fn reject_symlink_and_multiple_links() -> Result<()> {
        let vault = Vault::new()?;
        let root = vault._root.path();
        let (name, mut target) = fresh_stage(&vault.dir)?;
        target.write_all(BLOB)?;
        target.sync_all()?;
        std::os::unix::fs::symlink(&name, root.join(DIGEST))?;

        assert!(vault.read(DIGEST).is_err());
        assert!(vault.publish(BLOB, DIGEST).is_err());
        assert_eq!(
            std::fs::read_link(root.join(DIGEST))?,
            std::path::Path::new(&name)
        );
        assert_eq!(std::fs::read(root.join(&name))?, BLOB);

        let other = Vault::new()?;
        other.publish(BLOB, DIGEST)?;
        let root = other._root.path();
        std::fs::hard_link(root.join(DIGEST), root.join("extra-link"))?;
        assert!(other.read(DIGEST).is_err());
        assert!(other.publish(BLOB, DIGEST).is_err());
        assert_eq!(std::fs::read(root.join("extra-link"))?, BLOB);
        Ok(())
    }
}
