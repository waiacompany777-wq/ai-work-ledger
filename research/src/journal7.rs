use super::*;
use openssl::rand::rand_bytes;
use std::{
    env,
    ffi::{CString, OsStr, c_char, c_int, c_uint},
    fs::{self, File, Metadata, OpenOptions},
    io::Seek,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    thread,
};

fn pause(stage: &str) -> Result<()> {
    if env::var_os("LAB_PAUSE").as_deref() == Some(OsStr::new(stage)) {
        let mut stderr = io::stderr().lock();
        stderr.write_all(b"PAUSED\n")?;
        stderr.flush()?;
        loop {
            thread::park();
        }
    }
    Ok(())
}

fn options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).mode(0o600);
    #[cfg(target_os = "macos")]
    opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
    opts
}

fn check(meta: &Metadata, root: &Metadata) -> Result<()> {
    ensure!(
        meta.is_file()
            && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == 1
            && meta.uid() == root.uid()
            && meta.dev() == root.dev(),
        "unsafe journal file"
    );
    Ok(())
}

fn info(path: &str, root: &Metadata) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            check(&meta, root)?;
            Ok(Some(meta))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn check_open(path: &str, file: &File, root: &Metadata) -> Result<Metadata> {
    let named = fs::symlink_metadata(path)?;
    let opened = file.metadata()?;
    check(&named, root)?;
    check(&opened, root)?;
    ensure!(
        named.dev() == opened.dev() && named.ino() == opened.ino(),
        "journal file changed"
    );
    Ok(opened)
}

fn lock(job: usize, root: &Metadata) -> Result<File> {
    let path = format!(".journal7-{job}.lock");
    if let Some(meta) = info(&path, root)? {
        ensure!(meta.len() == 0, "invalid journal lock");
    }
    // Retain the permanent v7 lock inode across all state transitions.
    let guard = options().create(true).truncate(false).open(&path)?;
    guard.lock()?;
    ensure!(
        check_open(&path, &guard, root)?.len() == 0,
        "invalid journal lock"
    );
    Ok(guard)
}

fn read_bytes(path: &str, file: &mut File, root: &Metadata) -> Result<Vec<u8>> {
    let meta = check_open(path, file, root)?;
    ensure!(meta.len() <= LIMIT as u64, "oversized journal record");
    file.rewind()?;
    let mut bytes = Vec::new();
    (&mut *file)
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == meta.len() && check_open(path, file, root)?.len() == meta.len(),
        "journal record changed"
    );
    Ok(bytes)
}

fn load(path: &str, root: &Metadata, append: bool) -> Result<Option<File>> {
    let Some(before) = info(path, root)? else {
        return Ok(None);
    };
    ensure!(before.len() <= LIMIT as u64, "oversized journal record");
    let file = options().append(append).open(path)?;
    let opened = check_open(path, &file, root)?;
    ensure!(
        before.ino() == opened.ino() && before.len() == opened.len(),
        "journal record changed"
    );
    Ok(Some(file))
}

fn marker_present(path: &str, expected: &[u8], root: &Metadata) -> Result<bool> {
    let Some(mut file) = load(path, root, false)? else {
        return Ok(false);
    };
    ensure!(
        read_bytes(path, &mut file, root)? == expected,
        "journal marker mismatch"
    );
    Ok(true)
}

fn rename_new(from: &str, to: &str) -> Result<()> {
    unsafe extern "C" {
        fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
    }
    const RENAME_EXCL: c_uint = 0x00000004;
    let from = CString::new(from)?;
    let to = CString::new(to)?;
    // SAFETY: Both NUL-terminated paths remain alive throughout the Darwin call.
    if unsafe { renamex_np(from.as_ptr(), to.as_ptr(), RENAME_EXCL) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn write_new(path: &str, bytes: &[u8], root: &Metadata, midpoint: Option<&str>) -> Result<File> {
    ensure!((1..=LIMIT).contains(&bytes.len()), "invalid journal size");
    let mut file = options().create_new(true).open(path)?;
    ensure!(
        check_open(path, &file, root)?.len() == 0,
        "invalid new journal file"
    );
    if let Some(point) = midpoint {
        let (first, rest) = bytes.split_at(bytes.len() / 2);
        ensure!(!first.is_empty() && !rest.is_empty(), "invalid packet size");
        file.write_all(first)?;
        pause(point)?;
        file.write_all(rest)?;
    } else {
        file.write_all(bytes)?;
    }
    // The caller verifies and syncs the file, including after a written crash.
    Ok(file)
}

fn sync_exact(path: &str, file: &mut File, bytes: &[u8], root: &Metadata) -> Result<()> {
    ensure!(
        read_bytes(path, file, root)? == bytes,
        "journal readback mismatch"
    );
    file.sync_all()?;
    ensure!(
        check_open(path, file, root)?.len() == bytes.len() as u64,
        "journal file changed during sync"
    );
    Ok(())
}

fn publish_marker(path: &str, bytes: &[u8], root: &Metadata, dir: &File) -> Result<()> {
    let mut nonce = [0u8; 16];
    rand_bytes(&mut nonce)?;
    let tmp = format!(".{path}.{}.tmp", hex::encode(nonce));
    let mut file = write_new(&tmp, bytes, root, None)?;
    sync_exact(&tmp, &mut file, bytes, root)?;
    rename_new(&tmp, path)?;
    check_open(path, &file, root)?;
    dir.sync_all()?;
    Ok(())
}

pub(super) fn finish(
    job: usize,
    reference: &str,
    work: impl FnOnce() -> Result<Value>,
    validate: impl Fn(&Value) -> Result<()>,
) -> Result<Value> {
    unsafe extern "C" {
        fn geteuid() -> c_uint;
    }
    ensure!(job < 12, "invalid job");
    hex_text(&Value::String(reference.to_owned()), 64, 64)?;

    let dir = File::open(".")?;
    let root = dir.metadata()?;
    // SAFETY: geteuid takes no arguments and returns the effective user ID.
    let uid = unsafe { geteuid() };
    ensure!(
        root.is_dir() && root.mode() & 0o7777 == 0o700 && root.uid() == uid,
        "journal directory must be private and owned by the effective user"
    );

    let _guard = lock(job, &root)?;
    for old in [
        format!("claim7-{job}"),
        format!("attempt7-{job}"),
        format!("stage7-{job}.json"),
        format!("result7-{job}.json"),
    ] {
        ensure!(info(&old, &root)?.is_none(), "legacy journal present");
    }

    let claim = format!("claim8-{job}");
    let attempt = format!("attempt8-{job}");
    let started = format!("started8-{job}");
    let recover = format!("recover8-{job}.json");
    let stage = format!("stage8-{job}.json");
    let result = format!("result8-{job}.json");
    let marker = |scope: &str| canonical(&json!({"scope":scope,"job":job,"plan":reference}));
    let expected_claim = marker("claim.v8")?;
    let expected_attempt = marker("attempt.v8")?;
    let expected_started = marker("started.v8")?;

    let reserved = marker_present(&claim, &expected_claim, &root)?;
    let attempted = marker_present(&attempt, &expected_attempt, &root)?;
    let begun = marker_present(&started, &expected_started, &root)?;
    let recovered = load(&recover, &root, false)?;
    let staged = load(&stage, &root, true)?;
    let committed = load(&result, &root, false)?;

    // State bits: claim, attempt, started, recover, stage, result.
    let (mut source, bytes, signed) = match (
        reserved,
        attempted,
        begun,
        recovered,
        staged.is_some(),
        committed.is_some(),
    ) {
        // 000000, 100000 and 110000 are the only pre-work states.
        (false, false, false, None, false, false)
        | (true, false, false, None, false, false)
        | (true, true, false, None, false, false) => {
            if !reserved {
                publish_marker(&claim, &expected_claim, &root, &dir)?;
            } else {
                // Finish any interrupted pre-work marker directory sync.
                dir.sync_all()?;
            }
            if !attempted {
                pause("reserved")?;
                publish_marker(&attempt, &expected_attempt, &root, &dir)?;
            }
            pause("attempted")?;
            publish_marker(&started, &expected_started, &root, &dir)?;
            pause("started")?;

            let signed = work()?;
            pause("computed")?;
            validate(&signed)?;
            let bytes = canonical(&signed)?;
            ensure!(decode(&bytes)? == signed, "invalid signed encoding");
            let file = write_new(&recover, &bytes, &root, Some("recovery_torn"))?;
            pause("written")?;
            (file, bytes, signed)
        }

        // The worker may have run. Its output cannot be reconstructed safely.
        (true, true, true, None, false, false) => bail!("unknown work outcome"),

        // Only a complete, canonical, job-bound signed recovery copy suffices.
        (true, true, true, Some(mut file), false, false)
        | (true, true, true, Some(mut file), true, false)
        | (true, true, true, Some(mut file), false, true) => {
            let bytes = read_bytes(&recover, &mut file, &root)?;
            let signed = decode(&bytes)?;
            validate(&signed)?;
            (file, bytes, signed)
        }

        _ => bail!("invalid journal state"),
    };

    // A complete recovery copy may have survived before either sync finished.
    sync_exact(&recover, &mut source, &bytes, &root)?;
    dir.sync_all()?;

    if let Some(mut file) = committed {
        sync_exact(&result, &mut file, &bytes, &root)?;
        dir.sync_all()?;
        pause("returning")?;
        return Ok(signed);
    }

    let mut file = if let Some(mut file) = staged {
        let prefix = read_bytes(&stage, &mut file, &root)?;
        ensure!(bytes.starts_with(&prefix), "stage is not an exact prefix");
        let missing = &bytes[prefix.len()..];
        if !missing.is_empty() {
            // O_APPEND preserves every existing byte, including across retries.
            let (first, rest) = missing.split_at((missing.len() / 2).max(1));
            file.write_all(first)?;
            pause("appending")?;
            file.write_all(rest)?;
        }
        file
    } else {
        pause("saved")?;
        write_new(&stage, &bytes, &root, Some("staging"))?
    };

    sync_exact(&stage, &mut file, &bytes, &root)?;
    dir.sync_all()?;
    pause("prepared")?;
    ensure!(
        read_bytes(&recover, &mut source, &root)? == bytes
            && read_bytes(&stage, &mut file, &root)? == bytes,
        "prepared journal changed"
    );
    rename_new(&stage, &result)?;
    pause("published")?;
    ensure!(
        read_bytes(&result, &mut file, &root)? == bytes,
        "published result changed"
    );
    dir.sync_all()?;
    pause("returning")?;
    Ok(signed)
}
