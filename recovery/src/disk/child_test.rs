use super::{DATA, Disk, LOCK, SETTINGS, TMP, UNDO, chain_dir, check, directory, inspect};
use crate::{Plan, tests::sample, transaction::Lab};
use anyhow::{Context, Result, ensure};
use rustix::fs;
use rustix::io::Errno;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const ARGS: [&str; 4] = [
    "--exact",
    "disk::child_test::holder",
    "--nocapture",
    "--test-threads=1",
];
const CHILD_MARKER: &str = "awl-recovery-lock-holder-v1";
const CHAIN: &str = "store-test";
const TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(10);

struct Holder {
    child: Child,
    control: UnixStream,
}

impl Holder {
    fn start(root: &Path, disk: &Disk) -> Result<Self> {
        let binary = std::fs::canonicalize(env::current_exe()?)?;
        let (control, peer) = UnixStream::pair()?;
        control.set_read_timeout(Some(TIMEOUT))?;
        control.set_write_timeout(Some(TIMEOUT))?;

        // The temporary Command must drop its own copy of the cloned lock
        // immediately after spawn. Only the child should retain that copy.
        let child = Command::new(binary)
            .args(ARGS)
            .current_dir(root)
            .env_clear()
            .env("HOME", root)
            .env("TMPDIR", root)
            .env("LEDGER_TEST_ROOT", root)
            .env("AWL_RECOVERY_LOCK_CHILD", CHILD_MARKER)
            .stdin(Stdio::from(disk._lock.0.try_clone()?))
            .stdout(Stdio::null())
            .stderr(Stdio::from(OwnedFd::from(peer)))
            .spawn()
            .context("spawn isolated lock holder")?;

        // Install the cleanup guard before any fallible handshake operation.
        let mut holder = Self { child, control };
        let mut ready = [0u8; 1];
        holder
            .control
            .read_exact(&mut ready)
            .context("wait for inherited lock validation")?;
        ensure!(ready == [b'R'], "invalid holder readiness signal");
        holder.ensure_alive()?;
        Ok(holder)
    }

    fn ensure_alive(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!("lock holder exited prematurely: {status}");
        }
        Ok(())
    }

    fn wait_until(&mut self, deadline: Instant) -> io::Result<Option<ExitStatus>> {
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Ok(Some(status)),
                Ok(None) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            thread::sleep(POLL.min(remaining));
        }
    }

    fn finish(mut self) -> Result<()> {
        self.ensure_alive()?;
        self.control
            .write_all(b"D")
            .context("signal lock holder to exit")?;
        let status = self
            .wait_until(Instant::now() + TIMEOUT)?
            .context("lock holder exit timed out")?;
        ensure!(status.success(), "lock holder failed: {status}");
        Ok(())
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        // Also runs when the pre-fix reacquisition assertion fails.
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }

        let killed = self.child.kill();
        match self.wait_until(Instant::now() + TIMEOUT) {
            Ok(Some(_)) => {}
            Ok(None) => {
                eprintln!("lock holder cleanup timed out, kill={killed:?}");
            }
            Err(error) => {
                eprintln!("lock holder cleanup failed: {error}, kill={killed:?}");
            }
        }
    }
}

fn check_inherited_lock(root: &Path) -> Result<()> {
    let parent = chain_dir(root, CHAIN, false)?;
    let dir = directory(&parent, Path::new("ledger"), false)?;
    let expected = inspect(&dir, LOCK)?.context("missing fixture lock")?;
    let inherited = fs::fstat(io::stdin())?;
    check(&inherited, false)?;
    ensure!(
        (inherited.st_dev, inherited.st_ino) == (expected.st_dev, expected.st_ino),
        "stdin does not reference the private fixture lock"
    );
    ensure!(
        inherited.st_size == 0 && expected.st_size == 0,
        "unexpected node.lock contents"
    );
    Ok(())
}

#[test]
fn holder() -> Result<()> {
    if !env::args_os().skip(1).eq(ARGS.map(OsString::from))
        || env::var_os("AWL_RECOVERY_LOCK_CHILD").as_deref() != Some(OsStr::new(CHILD_MARKER))
    {
        return Ok(());
    }

    let root = PathBuf::from(env::var_os("LEDGER_TEST_ROOT").context("missing holder root")?);
    ensure!(root.is_absolute(), "holder root must be absolute");
    ensure!(
        std::fs::canonicalize(&root)?.as_os_str() == root.as_os_str(),
        "noncanonical holder root"
    );
    ensure!(
        env::current_dir()?.as_os_str() == root.as_os_str(),
        "holder working directory mismatch"
    );
    for key in ["HOME", "TMPDIR"] {
        ensure!(
            env::var_os(key).as_deref() == Some(root.as_os_str()),
            "holder {key} mismatch"
        );
    }

    // Use a separate full-duplex socket for synchronization. Stdin remains
    // the inherited lock descriptor, untouched throughout the handshake.
    let mut control = UnixStream::from(io::stderr().as_fd().try_clone_to_owned()?);
    control.set_read_timeout(Some(TIMEOUT))?;
    control.set_write_timeout(Some(TIMEOUT))?;

    check_inherited_lock(&root)?;
    control.write_all(b"R")?;

    let mut done = [0u8; 1];
    control.read_exact(&mut done)?;
    ensure!(done == [b'D'], "invalid holder completion signal");
    check_inherited_lock(&root)?;
    Ok(())
}

fn check_image(disk: &Disk, plan: &Plan, original: &fs::Stat) -> Result<()> {
    ensure!(
        disk.read(SETTINGS)?.as_deref() == Some(plan.settings.as_slice()),
        "settings changed during lock exercise"
    );
    ensure!(
        disk.read(DATA)?.as_deref() == Some(plan.before.as_slice()),
        "block data changed during lock exercise"
    );
    ensure!(disk.read(UNDO)?.is_none(), "unexpected undo marker");
    ensure!(disk.read(TMP)?.is_none(), "unexpected temporary marker");

    let current = inspect(&disk.dir, LOCK)?.context("fixture lock disappeared")?;
    ensure!(
        (current.st_dev, current.st_ino) == (original.st_dev, original.st_ino),
        "node.lock was replaced"
    );
    ensure!(
        current.st_size == 0 && current.st_mode == original.st_mode,
        "node.lock contents or permissions changed"
    );
    Ok(())
}

#[test]
fn release_while_child_retains_duplicate() -> Result<()> {
    let plan = sample(false);
    let lab = Lab::create(&plan)?;
    let root = std::fs::canonicalize(lab.root.path())?;
    ensure!(lab.chain == CHAIN, "unexpected fixture chain");

    let owner = Disk::lock(&root, &lab.chain)?;
    let original = inspect(&owner.dir, LOCK)?.context("missing original lock")?;
    check_image(&owner, &plan, &original)?;

    let mut holder = Holder::start(&root, &owner)?;

    let error = Disk::lock(&root, &lab.chain)
        .err()
        .context("a second opener acquired the live exclusive lock")?;
    ensure!(
        error.downcast_ref::<Errno>() == Some(&Errno::AGAIN)
            || error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(Errno::AGAIN.raw_os_error()),
        "expected real EAGAIN from live lock contention: {error:#}"
    );
    check_image(&owner, &plan, &original)?;
    holder.ensure_alive()?;

    drop(owner);

    // Exactly one nonblocking attempt while the child still holds the
    // duplicate. Closing the original without LOCK_UN fails here.
    let reacquired = Disk::lock(&root, &lab.chain)
        .context("could not reacquire after owner drop with child duplicate still open")?;
    holder.ensure_alive()?;
    check_image(&reacquired, &plan, &original)?;

    holder.finish()?;
    check_image(&reacquired, &plan, &original)?;
    Ok(())
}
