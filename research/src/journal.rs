use super::*;
use openssl::rand::rand_bytes;
use std::{
    env,
    ffi::{CString, OsStr, c_char, c_int, c_uint},
    fs::{self, File, Metadata, OpenOptions},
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
    let path = format!(".journal-{job}.lock");
    if let Some(meta) = info(&path, root)? {
        ensure!(meta.len() == 0, "invalid journal lock");
    }
    // This inode is permanent and separate from both published records.
    let guard = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)?;
    guard.lock()?;
    ensure!(
        check_open(&path, &guard, root)?.len() == 0,
        "invalid journal lock"
    );
    Ok(guard)
}

fn load(path: &str, root: &Metadata) -> Result<Option<Value>> {
    let Some(before) = info(path, root)? else {
        return Ok(None);
    };
    let file = File::open(path)?;
    let meta = check_open(path, &file, root)?;
    ensure!(
        before.ino() == meta.ino() && (1..=LIMIT as u64).contains(&meta.len()),
        "invalid journal record"
    );
    let mut bytes = Vec::new();
    file.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == meta.len(), "short journal read");
    Ok(Some(decode(&bytes)?))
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

fn publish(path: &str, value: &Value, root: &Metadata, result: bool) -> Result<()> {
    let bytes = canonical(value)?;
    ensure!(decode(&bytes)? == *value, "invalid journal encoding");

    // Abandoned stages are never scanned, reused, promoted or unlinked.
    // Only the two final names participate in recovery until scratch teardown.
    let mut nonce = [0u8; 16];
    rand_bytes(&mut nonce)?;
    let tmp = format!(".{path}.{}.tmp", hex::encode(nonce));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    check(&file.metadata()?, root)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    ensure!(
        check_open(&tmp, &file, root)?.len() == bytes.len() as u64,
        "invalid journal stage"
    );
    if result {
        pause("prepared")?;
    }
    rename_new(&tmp, path)?;
    if result {
        pause("published")?;
    }
    Ok(())
}

pub(super) fn finish(
    job: usize,
    reference: &str,
    work: impl FnOnce() -> Result<Value>,
    validate: impl Fn(&Value) -> Result<()>,
) -> Result<Value> {
    ensure!(job < 12, "invalid job");
    hex_text(&Value::String(reference.to_owned()), 64, 64)?;

    let dir = File::open(".")?;
    let root = dir.metadata()?;
    ensure!(
        root.is_dir() && root.mode() & 0o7777 == 0o700,
        "journal directory must be private"
    );
    let _guard = lock(job, &root)?;
    let claim = format!("claim-{job}");
    let result = format!("result-{job}.json");
    let expected = json!({"scope":"claim.v6","job":job,"plan":reference});

    let reservation = load(&claim, &root)?;
    let cached = load(&result, &root)?;
    match reservation {
        Some(saved) => ensure!(saved == expected, "claim mismatch"),
        None => {
            ensure!(cached.is_none(), "result without claim");
            publish(&claim, &expected, &root, false)?;
        }
    }

    // Also complete a directory sync interrupted immediately after either rename.
    dir.sync_all()?;
    if let Some(saved) = cached {
        validate(&saved)?;
        return Ok(saved);
    }

    // A matching claim without a committed result permits pure recomputation.
    pause("reserved")?;
    let signed = work()?;
    validate(&signed)?;
    publish(&result, &signed, &root, true)?;
    dir.sync_all()?;
    pause("returning")?;
    Ok(signed)
}
