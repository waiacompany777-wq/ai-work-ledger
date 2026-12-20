use anyhow::{Result, anyhow, bail, ensure};
use openssl::{memcmp, rand::rand_bytes};
use rustix::{
    fs::{self, AtFlags, CWD, Mode, OFlags, RenameFlags},
    process::{geteuid, getuid},
    termios::{self, InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios},
};
use serde_json::Value;
use std::{
    ffi::OsStr,
    fmt::Write as _,
    fs::File,
    io::{self, IsTerminal, Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path},
};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

const RAW_MAX: usize = 16_384;
const NFC_MAX: usize = 1024;
const CONFIRM_MAX: usize = 128;

fn check_directory(dir: &File) -> Result<()> {
    let m = dir.metadata()?;
    ensure!(
        m.is_dir() && m.uid() == geteuid().as_raw() && m.mode() & 0o7777 == 0o700,
        "wallet directory must be owned by the user and have mode 0700"
    );
    Ok(())
}

fn location(path: &Path) -> Result<(File, &OsStr)> {
    ensure!(getuid() == geteuid(), "unexpected wallet user");
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("invalid wallet path"))?;
    ensure!(
        path.extension() == Some(OsStr::new("key"))
            && path.as_os_str().as_bytes().rsplit(|b| *b == b'/').next() == Some(name.as_bytes()),
        "expected a .key file"
    );
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let start = if path.is_absolute() { "/" } else { "." };
    let mut dir = fs::openat(CWD, start, flags, Mode::empty())?;
    for part in path
        .parent()
        .ok_or_else(|| anyhow!("missing wallet directory"))?
        .components()
    {
        match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(segment) => {
                dir = fs::openat(&dir, segment, flags, Mode::empty())?;
            }
            _ => bail!("invalid wallet directory component"),
        }
    }
    let dir = File::from(dir);
    check_directory(&dir)?;
    Ok((dir, name))
}

fn check_file(file: &File) -> Result<()> {
    let m = file.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == geteuid().as_raw()
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600,
        "wallet must be a single-link user file with mode 0600"
    );
    Ok(())
}

fn same_entry(dir: &File, name: &OsStr, file: &File) -> Result<()> {
    let entry = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let opened = fs::fstat(file)?;
    ensure!(
        entry.st_dev == opened.st_dev && entry.st_ino == opened.st_ino,
        "wallet entry changed"
    );
    Ok(())
}

fn open_entry(dir: &File, name: &OsStr, access: OFlags) -> Result<File> {
    let entry = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    ensure!(
        fs::FileType::from_raw_mode(entry.st_mode) == fs::FileType::RegularFile,
        "expected a regular wallet file"
    );
    let file = File::from(fs::openat(
        dir,
        name,
        access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    check_file(&file)?;
    same_entry(dir, name, &file)?;
    Ok(file)
}

pub(super) fn load(path: &Path) -> Result<Vec<u8>> {
    let (dir, name) = location(path)?;
    let file = open_entry(&dir, name, OFlags::RDONLY)?;
    let size = file.metadata()?.len();
    ensure!(
        (1..=crate::MAX_ENVELOPE as u64).contains(&size),
        "invalid wallet size"
    );
    let mut bytes = Vec::with_capacity(size as usize);
    (&file)
        .take(crate::MAX_ENVELOPE as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == size, "wallet size changed");
    check_file(&file)?;
    same_entry(&dir, name, &file)?;
    check_directory(&dir)?;
    Ok(bytes)
}

struct Pending<'a> {
    dir: &'a File,
    name: String,
    file: File,
    armed: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.armed && same_entry(self.dir, OsStr::new(&self.name), &self.file).is_ok() {
            let _ = fs::unlinkat(self.dir, self.name.as_str(), AtFlags::empty());
        }
    }
}

impl<'a> Pending<'a> {
    fn stage(dir: &'a File, bytes: &[u8]) -> Result<Self> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= crate::MAX_ENVELOPE,
            "invalid wallet size"
        );
        let mut random = [0u8; 16];
        rand_bytes(&mut random)?;
        let name = format!(".awl-{}.tmp", hex::encode(random));
        let file = File::from(fs::openat(
            dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        let mut pending = Self {
            dir,
            name,
            file,
            armed: true,
        };
        check_file(&pending.file)?;
        pending.file.write_all(bytes)?;
        pending.file.sync_all()?;
        Ok(pending)
    }

    fn publish(&mut self, name: &OsStr) -> Result<()> {
        check_directory(self.dir)?;
        check_file(&self.file)?;
        same_entry(self.dir, OsStr::new(&self.name), &self.file)?;
        fs::renameat_with(
            self.dir,
            self.name.as_str(),
            self.dir,
            name,
            RenameFlags::NOREPLACE,
        )?;
        // Never remove the published wallet, even if directory sync subsequently fails.
        self.armed = false;
        Ok(())
    }
}

pub(super) fn store(path: &Path, bytes: &[u8]) -> Result<()> {
    let (dir, name) = location(path)?;
    let mut pending = Pending::stage(&dir, bytes)?;
    pending.publish(name)?;
    dir.sync_all()?;
    check_directory(&dir)?;
    check_file(&pending.file)?;
    same_entry(&dir, name, &pending.file)
}

// One intact agent wallet directory is required. Never clear a conflicting
// reservation, even if its owner nonce has since been consumed.
pub(super) fn reserve(agent_key: &Path, agent: &str, id: &str) -> Result<()> {
    ensure!(awl::wire::is_hex(&serde_json::json!(agent), 40));
    ensure!(awl::wire::is_hex(&serde_json::json!(id), 64));
    let (dir, key_name) = location(agent_key)?;
    let key = open_entry(&dir, key_name, OFlags::RDONLY)?;
    let filename = format!(".awl-registration-{agent}.json");
    let name = OsStr::new(&filename);
    let expected = awl::wire::canonical(&serde_json::json!({
        "version": 1, "agent": agent, "id": id
    }));
    let slot = match open_entry(&dir, name, OFlags::RDWR) {
        Ok(file) => file,
        Err(err) if err.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => {
            let mut pending = Pending::stage(&dir, &expected)?;
            match pending.publish(name) {
                Ok(()) => same_entry(&dir, name, &pending.file)?,
                Err(err)
                    if err.downcast_ref::<rustix::io::Errno>()
                        == Some(&rustix::io::Errno::EXIST) => {}
                Err(err) => return Err(err),
            }
            open_entry(&dir, name, OFlags::RDWR)?
        }
        Err(err) => return Err(err),
    };
    ensure!(
        slot.metadata()?.len() == expected.len() as u64,
        "registration reservation HOLD"
    );
    // A prior process may have stopped immediately after NOREPLACE.
    slot.sync_all()?;
    dir.sync_all()?;
    let mut actual = Vec::with_capacity(expected.len());
    (&slot)
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut actual)?;
    ensure!(actual == expected, "registration reservation HOLD");
    check_file(&slot)?;
    check_file(&key)?;
    check_directory(&dir)?;
    same_entry(&dir, name, &slot)?;
    same_entry(&dir, key_name, &key)?;
    let (current, current_name) = location(agent_key)?;
    same_entry(&current, current_name, &key)?;
    same_entry(&current, name, &slot)
}

struct Restore<'a> {
    input: &'a io::Stdin,
    original: Termios,
    active: bool,
}

impl Restore<'_> {
    fn restore(&mut self) -> Result<()> {
        while self.active {
            match termios::tcsetattr(self.input, OptionalActions::Flush, &self.original) {
                Ok(()) => self.active = false,
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn retry_intr<T>(mut operation: impl FnMut() -> rustix::io::Result<T>) -> rustix::io::Result<T> {
    loop {
        match operation() {
            Err(rustix::io::Errno::INTR) => continue,
            result => return result,
        }
    }
}

fn read_hidden(
    raw_limit: usize,
    mut read: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(raw_limit));
    let mut byte = Zeroizing::new([0u8; 1]);
    let mut rejected = false;
    loop {
        ensure!(retry_intr(|| read(&mut byte[..]))? == 1, "input cancelled");
        if byte[0] == b'\n' {
            ensure!(!rejected, "input cancelled, invalid or too long");
            return Ok(bytes);
        }
        // Keep echo disabled until Return, including across a split paste.
        if rejected || byte[0].is_ascii_control() || bytes.len() == raw_limit {
            rejected = true;
            continue;
        }
        bytes.push(byte[0]);
    }
}

fn line(prompt: &str, raw_limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let input = io::stdin();
    let output = io::stderr();
    ensure!(
        input.is_terminal() && output.is_terminal(),
        "interactive terminal required"
    );
    ensure!(
        retry_intr(|| fs::fstat(&input))?.st_rdev == retry_intr(|| fs::fstat(&output))?.st_rdev,
        "input and prompts must use the same terminal"
    );
    let _input_lock = input.lock();
    let mut output = output.lock();
    let original = retry_intr(|| termios::tcgetattr(&input))?;
    let mut hidden = original.clone();
    // Read bytes directly, without canonical truncation, editing, echo or signal characters.
    hidden.local_modes = LocalModes::empty();
    hidden.input_modes = InputModes::ICRNL;
    hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
    hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
    let mut guard = Restore {
        input: &input,
        original,
        active: true,
    };
    let result = (|| -> Result<Zeroizing<Vec<u8>>> {
        retry_intr(|| termios::tcsetattr(&input, OptionalActions::Flush, &hidden))?;
        let actual = retry_intr(|| termios::tcgetattr(&input))?;
        ensure!(
            !actual.local_modes.intersects(
                LocalModes::ECHO
                    | LocalModes::ECHONL
                    | LocalModes::ICANON
                    | LocalModes::ISIG
                    | LocalModes::IEXTEN
            ) && actual.input_modes == InputModes::ICRNL
                && actual.special_codes[SpecialCodeIndex::VMIN] == 1
                && actual.special_codes[SpecialCodeIndex::VTIME] == 0,
            "cannot establish hidden terminal input"
        );
        output.write_all(
            b"Always finish with Return, even when cancelling. To cancel, press Ctrl-C then Return.\n",
        )?;
        output.write_all(prompt.as_bytes())?;
        output.flush()?;
        read_hidden(raw_limit, |byte| rustix::io::read(&input, byte))
    })();
    guard.restore()?;
    output.write_all(b"\n")?;
    output.flush()?;
    result
}

fn normalize(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(raw.len() <= RAW_MAX, "password input too long");
    let text = std::str::from_utf8(raw).map_err(|_| anyhow!("invalid password encoding"))?;
    let mut normalized = Zeroizing::new(Vec::with_capacity(NFC_MAX));
    let mut scratch = Zeroizing::new([0u8; 4]);
    let mut count = 0;
    for ch in text.nfc() {
        ensure!(
            !ch.is_control() && normalized.len() + ch.len_utf8() <= NFC_MAX,
            "invalid password characters or length"
        );
        normalized.extend_from_slice(ch.encode_utf8(&mut *scratch).as_bytes());
        count += 1;
    }
    ensure!(count >= 12, "password requires at least 12 characters");
    Ok(normalized)
}

pub(super) fn password(confirm: bool) -> Result<Zeroizing<Vec<u8>>> {
    let first = normalize(line("Password: ", RAW_MAX)?.as_slice())?;
    if confirm {
        let second = normalize(line("Repeat: ", RAW_MAX)?.as_slice())?;
        ensure!(
            first.len() == second.len() && memcmp::eq(first.as_slice(), second.as_slice()),
            "passwords differ"
        );
    }
    Ok(first)
}

fn display_json(value: &Value) -> Result<String> {
    let canonical = awl::wire::canonical(value);
    let mut escaped = String::with_capacity(canonical.len());
    // JSON UTF-16 escapes keep bidi controls, invisible Unicode and DEL off the terminal.
    for unit in std::str::from_utf8(&canonical)?.encode_utf16() {
        if (0x20..=0x7e).contains(&unit) {
            escaped.push(unit as u8 as char);
        } else {
            write!(&mut escaped, "\\u{unit:04x}")?;
        }
    }
    Ok(escaped)
}

pub(super) fn confirm(body: &Value, head: &str) -> Result<()> {
    let prompt = format!(
        "Body to sign: {}\nExpected journal head (unsigned): {}\nType YES: ",
        display_json(body)?,
        display_json(&Value::String(head.to_owned()))?,
    );
    let answer = line(&prompt, CONFIRM_MAX)?;
    ensure!(answer.as_slice() == b"YES", "signing cancelled");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env,
        fs::{self as stdfs, DirBuilder, Permissions},
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        path::PathBuf,
        process::{self, Command},
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Result<Self> {
            let mut random = [0u8; 16];
            rand_bytes(&mut random)?;
            let path = env::temp_dir()
                .canonicalize()?
                .join(format!("awl-io-{}", hex::encode(random)));
            DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = stdfs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn permissions_links_and_no_replace() -> Result<()> {
        let root = Scratch::new()?;
        let key = root.0.join("wallet.key");
        let envelope = crate::AgentEnvelope::generate()?;
        store(&key, envelope.as_bytes())?;
        assert_eq!(load(&key)?, envelope.as_bytes());
        assert_eq!(stdfs::metadata(&key)?.mode() & 0o7777, 0o600);
        assert!(store(&key, b"replacement").is_err());
        assert_eq!(load(&key)?, envelope.as_bytes());
        assert_eq!(stdfs::read_dir(&root.0)?.count(), 1);
        let alias = root.0.join("alias.key");
        symlink(&key, &alias)?;
        assert!(load(&alias).is_err());
        assert!(store(&alias, envelope.as_bytes()).is_err());
        let linked_dir = root.0.join("linked");
        symlink(&root.0, &linked_dir)?;
        assert!(load(&linked_dir.join("wallet.key")).is_err());
        assert!(store(&linked_dir.join("other.key"), envelope.as_bytes()).is_err());
        let hard = root.0.join("hard.key");
        stdfs::hard_link(&key, &hard)?;
        assert!(load(&key).is_err() && load(&hard).is_err());
        stdfs::remove_file(hard)?;
        stdfs::set_permissions(&key, Permissions::from_mode(0o640))?;
        assert!(load(&key).is_err());
        stdfs::set_permissions(&key, Permissions::from_mode(0o600))?;
        stdfs::set_permissions(&root.0, Permissions::from_mode(0o750))?;
        assert!(load(&key).is_err());
        assert!(store(&root.0.join("other.key"), envelope.as_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn registration_race_and_permanent_conflict() -> Result<()> {
        let root = Scratch::new()?;
        let key = root.0.join("agent.key");
        store(&key, b"test-only")?;
        let agent = "a".repeat(40);
        let first = "b".repeat(64);
        let second = "c".repeat(64);
        let barrier = std::sync::Barrier::new(2);
        let (left, right) = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                barrier.wait();
                reserve(&key, &agent, &first)
            });
            barrier.wait();
            let right = reserve(&key, &agent, &second);
            (worker.join().unwrap(), right)
        });
        assert_ne!(left.is_ok(), right.is_ok());
        let (winner, loser) = if left.is_ok() {
            (&first, &second)
        } else {
            (&second, &first)
        };
        let slot = root.0.join(format!(".awl-registration-{agent}.json"));
        let bytes = stdfs::read(&slot)?;
        assert_eq!(stdfs::metadata(&slot)?.mode() & 0o7777, 0o600);
        assert_eq!(
            bytes,
            awl::wire::canonical(&serde_json::json!({
                "version": 1, "agent": agent, "id": winner
            }))
        );
        reserve(&key, &agent, winner)?;
        assert!(reserve(&key, &agent, loser).is_err());
        assert_eq!(stdfs::read(&slot)?, bytes);
        assert_eq!(stdfs::read_dir(&root.0)?.count(), 2);
        assert!(reserve(&key, "../invalid", winner).is_err());
        assert!(reserve(&key, &agent, "invalid").is_err());
        stdfs::write(&slot, b"{}")?;
        assert!(reserve(&key, &agent, winner).is_err());
        assert_eq!(stdfs::read(&slot)?, b"{}");
        Ok(())
    }

    #[test]
    fn registration_retry_after_publish_and_unsafe_entries() -> Result<()> {
        let root = Scratch::new()?;
        let key = root.0.join("agent.key");
        store(&key, b"test-only")?;
        let agent = "1".repeat(40);
        let id = "2".repeat(64);
        let filename = format!(".awl-registration-{agent}.json");
        let slot = root.0.join(&filename);
        let bytes = awl::wire::canonical(&serde_json::json!({
            "version": 1, "agent": agent, "id": id
        }));
        {
            let (dir, _) = location(&key)?;
            let mut pending = Pending::stage(&dir, &bytes)?;
            pending.publish(OsStr::new(&filename))?;
            // Simulate interruption before directory sync.
        }
        let inode = stdfs::metadata(&slot)?.ino();
        reserve(&key, &agent, &id)?;
        assert_eq!(stdfs::metadata(&slot)?.ino(), inode);
        assert!(reserve(&key, &agent, &"3".repeat(64)).is_err());
        stdfs::set_permissions(&slot, Permissions::from_mode(0o640))?;
        assert!(reserve(&key, &agent, &id).is_err());
        stdfs::set_permissions(&slot, Permissions::from_mode(0o600))?;
        let alias = root.0.join("alias");
        stdfs::hard_link(&slot, &alias)?;
        assert!(reserve(&key, &agent, &id).is_err());
        stdfs::remove_file(&slot)?;
        symlink(&alias, &slot)?;
        assert!(reserve(&key, &agent, &id).is_err());
        assert!(stdfs::symlink_metadata(&slot)?.is_symlink());
        assert_eq!(stdfs::read(&alias)?, bytes);
        Ok(())
    }

    #[test]
    fn interrupted_publish() -> Result<()> {
        const MARKER: &str = "AWL_WALLET_IO_TEST_INTERRUPT";
        if let Some(point) = env::var_os(MARKER) {
            let cwd = env::current_dir()?;
            ensure!(
                cwd.file_name()
                    .is_some_and(|s| s.as_bytes().starts_with(b"awl-io-"))
            );
            ensure!(point == "before" || point == "after");
            let path = cwd.join("crash.key");
            let (dir, name) = location(&path)?;
            let envelope = crate::AgentEnvelope::generate()?;
            let mut pending = Pending::stage(&dir, envelope.as_bytes())?;
            if point == "after" {
                pending.publish(name)?;
            }
            // Exit without running destructors or syncing the directory.
            process::exit(77);
        }
        let module = module_path!()
            .split_once("::")
            .ok_or_else(|| anyhow!("test module"))?
            .1;
        for point in ["before", "after"] {
            let root = Scratch::new()?;
            let status = Command::new(env::current_exe()?)
                .arg("--exact")
                .arg(format!("{module}::interrupted_publish"))
                .current_dir(&root.0)
                .env(MARKER, point)
                .status()?;
            assert_eq!(status.code(), Some(77));
            let key = root.0.join("crash.key");
            let entries = stdfs::read_dir(&root.0)?.collect::<io::Result<Vec<_>>>()?;
            assert_eq!(entries.len(), 1);
            if point == "before" {
                assert!(!key.exists() && load(&key).is_err());
                let tmp = entries[0].path();
                assert_eq!(tmp.extension(), Some(OsStr::new("tmp")));
                assert!(load(&tmp).is_err());
                let fresh = crate::AgentEnvelope::generate()?;
                store(&key, fresh.as_bytes())?;
                assert_eq!(load(&key)?, fresh.as_bytes());
                assert!(tmp.exists());
            } else {
                let bytes = load(&key)?;
                crate::parse::<crate::AgentPrompt<'_>>(&bytes)?;
                assert!(store(&key, b"replacement").is_err());
                assert_eq!(load(&key)?, bytes);
            }
        }
        Ok(())
    }

    #[test]
    fn canonical_decomposition_fits_raw_bound() {
        // Each NFC scalar occupies at least one byte and decomposes into at
        // most four scalars, each encoded in at most four UTF-8 bytes.
        let mut maximum = 0usize;
        for ch in (0..=char::MAX as u32).filter_map(char::from_u32) {
            let mut count = 0usize;
            unicode_normalization::char::decompose_canonical(ch, |_| count += 1);
            assert!(
                (1..=4).contains(&count),
                "unexpected decomposition for {ch:?}"
            );
            maximum = maximum.max(count);
        }
        assert!(NFC_MAX * maximum * 4 <= RAW_MAX);
    }

    #[test]
    fn password_limits_apply_after_nfc() -> Result<()> {
        for size in [128, 129, 200, 1024] {
            let raw = vec![b'a'; size];
            assert_eq!(normalize(&raw)?.as_slice(), raw.as_slice());
        }
        let decomposed = "e\u{301}".repeat(512);
        assert_eq!(
            normalize(decomposed.as_bytes())?.as_slice(),
            "é".repeat(512).as_bytes()
        );
        assert!(normalize(format!("{decomposed}a").as_bytes()).is_err());
        let jamo = "\u{1100}\u{1161}\u{11a8}".repeat(341);
        assert_eq!(
            normalize(format!("{jamo}a").as_bytes())?.as_slice(),
            format!("{}a", "각".repeat(341)).as_bytes()
        );
        assert!(normalize(format!("{jamo}aa").as_bytes()).is_err());
        assert!(normalize("e\u{301}".repeat(11).as_bytes()).is_err());
        assert!(normalize("\u{344}".repeat(257).as_bytes()).is_err());
        assert!(normalize(&[b'a'; RAW_MAX + 1]).is_err());
        Ok(())
    }

    #[test]
    fn hidden_input_bounds_and_incomplete_lines() -> Result<()> {
        for limit in [CONFIRM_MAX, RAW_MAX] {
            let mut input = std::iter::repeat_n(b'a', limit).chain([b'\n', b'Z']);
            let accepted = read_hidden(limit, |byte| {
                byte[0] = input.next().unwrap();
                Ok(1)
            })?;
            assert_eq!(accepted.as_slice(), vec![b'a'; limit].as_slice());
            assert_eq!(input.next(), Some(b'Z'));
        }
        let mut incomplete = b"YES".iter().copied();
        assert!(
            read_hidden(CONFIRM_MAX, |byte| {
                let Some(next) = incomplete.next() else {
                    return Ok(0);
                };
                byte[0] = next;
                Ok(1)
            })
            .is_err()
        );
        assert!(read_hidden(RAW_MAX, |_| Err(rustix::io::Errno::IO)).is_err());
        Ok(())
    }

    #[test]
    fn rejected_input_drains_delayed_suffix_through_return() {
        for (limit, prefix) in [
            (RAW_MAX, b"abcdefghijkl\x03".to_vec()),
            (RAW_MAX, b"abcdefghijkl\x00".to_vec()),
            (RAW_MAX, b"abcdefghijkl\x7f".to_vec()),
            (RAW_MAX, vec![b'a'; RAW_MAX + 1]),
            (CONFIRM_MAX, b"YES\x03".to_vec()),
            (CONFIRM_MAX, vec![b'a'; CONFIRM_MAX + 1]),
        ] {
            let mut first = prefix.into_iter();
            let mut interrupted = false;
            let mut suffix = b"delayed-secret\nNEXT\n".iter().copied();
            let result = read_hidden(limit, |byte| {
                if let Some(next) = first.next() {
                    byte[0] = next;
                } else if !interrupted {
                    interrupted = true;
                    return Err(rustix::io::Errno::INTR);
                } else {
                    byte[0] = suffix.next().unwrap();
                }
                Ok(1)
            });
            assert!(result.is_err());
            assert!(interrupted);
            assert_eq!(suffix.collect::<Vec<_>>(), b"NEXT\n");
        }
    }

    #[test]
    fn interrupted_valid_input_is_not_truncated() -> Result<()> {
        let mut input = [
            Ok(b'Y'),
            Err(rustix::io::Errno::INTR),
            Ok(b'E'),
            Ok(b'S'),
            Ok(b'\n'),
        ]
        .into_iter();
        let answer = read_hidden(CONFIRM_MAX, |byte| {
            byte[0] = input.next().unwrap()?;
            Ok(1)
        })?;
        assert_eq!(answer.as_slice(), b"YES");
        Ok(())
    }

    #[test]
    fn normalized_character_limits_and_safe_display() -> Result<()> {
        let decomposed = "e\u{301}".repeat(12);
        assert_eq!(
            normalize(decomposed.as_bytes())?.as_slice(),
            "é".repeat(12).as_bytes()
        );
        assert!(normalize("é".repeat(11).as_bytes()).is_err());
        assert!(normalize(&[b'a'; NFC_MAX + 1]).is_err());
        assert!(normalize(b"abcdefghijkl\x03").is_err());
        assert!(normalize("abcdefghijkl\u{85}".as_bytes()).is_err());
        assert!(normalize(&[0xff; 12]).is_err());
        let value = serde_json::json!({"name":"\u{202e}YES\u{1b}\n\u{7f}😀", "fee":2});
        let shown = display_json(&value)?;
        assert!(shown.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        assert_eq!(serde_json::from_str::<Value>(&shown)?, value);
        Ok(())
    }
}
