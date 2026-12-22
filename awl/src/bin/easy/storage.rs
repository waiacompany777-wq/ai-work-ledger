use crate::corelogic::{self, Event, Log};
use crate::crypto::{self, Keys};
use crate::{bank, probe};
use anyhow::{Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

#[path = "chat.rs"]
mod chat;

const MAX_ENTRIES: usize = 2048;
const MAX_PACKET: usize = 16 * 1024;
const MAX_EVENTS: usize = 775;
const MAX_STATE: usize = MAX_EVENTS * MAX_PACKET + 128 * 1024;

// Darwin arm64 ABI.
const NONBLOCK: c_int = 0x0004;
const NOFOLLOW: c_int = 0x0100;
const CREAT: c_int = 0x0200;
const EXCL: c_int = 0x0800;
const DIRECTORY: c_int = 0x0010_0000;
const CLOEXEC: c_int = 0x0100_0000;
const SAFE: c_int = NONBLOCK | NOFOLLOW | CLOEXEC;
const NEW: c_int = 2 | CREAT | EXCL;
const RENAME_EXCL: c_uint = 4;

#[repr(C)]
struct Dirent {
    ino: u64,
    seekoff: u64,
    reclen: u16,
    namlen: u16,
    kind: u8,
    name: [c_char; 1024],
}

unsafe extern "C" {
    fn openat(fd: c_int, name: *const c_char, flags: c_int, ...) -> c_int;
    fn mkdirat(fd: c_int, name: *const c_char, mode: u16) -> c_int;
    fn unlinkat(fd: c_int, name: *const c_char, flags: c_int) -> c_int;
    fn renameatx_np(
        from: c_int,
        old: *const c_char,
        to: c_int,
        new: *const c_char,
        flags: c_uint,
    ) -> c_int;
    fn fdopendir(fd: c_int) -> *mut c_void;
    fn readdir(dir: *mut c_void) -> *mut Dirent;
    fn closedir(dir: *mut c_void) -> c_int;
    fn __error() -> *mut c_int;
    fn geteuid() -> u32;
}

fn leaf(name: &[u8]) -> io::Result<CString> {
    if name.is_empty() || name.contains(&b'/') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    CString::new(name).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn open(dir: &File, name: &[u8], flags: c_int) -> io::Result<File> {
    let name = leaf(name)?;
    // The variadic mode argument is promoted to an int on Darwin.
    let fd = unsafe { openat(dir.as_raw_fd(), name.as_ptr(), flags | SAFE, 0o600 as c_int) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn directory(path: &Path) -> Result<File> {
    ensure!(path.is_absolute(), "absolute directory required");
    let mut dir = File::open("/")?;
    // Resolve only the fixed system aliases used by macOS temporary paths.
    let mut parts = path.components();
    ensure!(parts.next() == Some(Component::RootDir), "invalid path");
    for (i, part) in parts.enumerate() {
        let Component::Normal(name) = part else {
            bail!("invalid directory component");
        };
        if i == 0 && (name == "var" || name == "tmp") {
            dir = open(&dir, b"private", DIRECTORY)?;
        }
        dir = open(&dir, name.as_bytes(), DIRECTORY)?;
    }
    Ok(dir)
}

fn private(meta: &Metadata, dir: bool) -> Result<()> {
    let expected = if dir { 0o700 } else { 0o600 };
    ensure!(
        meta.uid() == unsafe { geteuid() }
            && meta.mode() & 0o7777 == expected
            && if dir {
                meta.is_dir()
            } else {
                meta.is_file() && meta.nlink() == 1
            },
        "unsafe private storage"
    );
    Ok(())
}

fn identity(f: &File) -> io::Result<(u64, u64)> {
    let m = f.metadata()?;
    Ok((m.dev(), m.ino()))
}

fn contains(ancestor: &File, child: &File) -> Result<bool> {
    let target = identity(ancestor)?;
    let mut current = child.try_clone()?;
    for _ in 0..1024 {
        let here = identity(&current)?;
        if here == target {
            return Ok(true);
        }
        let parent = open(&current, b"..", DIRECTORY)?;
        if identity(&parent)? == here {
            return Ok(false);
        }
        current = parent;
    }
    bail!("directory ancestry too deep")
}

fn separate(local: &File, shared: &File) -> Result<()> {
    ensure!(
        !contains(local, shared)? && !contains(shared, local)?,
        "private and shared directories overlap"
    );
    Ok(())
}

struct Listing(*mut c_void);

impl Drop for Listing {
    fn drop(&mut self) {
        unsafe { closedir(self.0) };
    }
}

fn names(dir: &File) -> Result<Vec<Vec<u8>>> {
    // Use a new file description so scans never share a directory offset.
    let handle = open(dir, b".", DIRECTORY)?;
    let ptr = unsafe { fdopendir(handle.as_raw_fd()) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    std::mem::forget(handle);
    let listing = Listing(ptr);
    let mut out = Vec::new();
    loop {
        unsafe { *__error() = 0 };
        let entry = unsafe { readdir(listing.0) };
        if entry.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(0) {
                return Err(err.into());
            }
            break;
        }
        let name = unsafe { CStr::from_ptr(std::ptr::addr_of!((*entry).name).cast::<c_char>()) }
            .to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        ensure!(out.len() < MAX_ENTRIES, "directory entry limit exceeded");
        out.push(name.to_vec());
    }
    out.sort_unstable();
    Ok(out)
}

fn read_file(file: &File, limit: usize, local: bool) -> Result<Vec<u8>> {
    let before = file.metadata()?;
    if local {
        private(&before, false)?;
    }
    ensure!(
        before.is_file() && before.nlink() == 1 && before.len() > 0 && before.len() <= limit as u64,
        "invalid file"
    );
    let mut bytes = Vec::with_capacity(before.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    ensure!(
        bytes.len() as u64 == before.len()
            && after.len() == before.len()
            && after.nlink() == 1
            && after.mtime() == before.mtime()
            && after.mtime_nsec() == before.mtime_nsec(),
        "file changed during read"
    );
    Ok(bytes)
}

fn temp_name() -> Result<String> {
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(format!(".awl-{:032x}.tmp", u128::from_be_bytes(random)))
}

fn atomic(dir: &File, name: &str, bytes: &[u8], replace: bool) -> Result<()> {
    let target = leaf(name.as_bytes())?;
    let tmp = temp_name()?;
    let source = leaf(tmp.as_bytes())?;
    let mut file = open(dir, tmp.as_bytes(), NEW)?;
    let fd = dir.as_raw_fd();
    let result = (|| -> Result<()> {
        private(&file.metadata()?, false)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let check = open(dir, tmp.as_bytes(), 0)?;
        ensure!(
            identity(&check)? == identity(&file)?,
            "temporary file changed"
        );
        // The pending packet already occupies one entry. A concurrent
        // publisher may have taken the last slot since the initial scan.
        if name.ends_with(".awl") {
            names(dir)?;
        }
        let flags = if replace { 0 } else { RENAME_EXCL };
        if unsafe { renameatx_np(fd, source.as_ptr(), fd, target.as_ptr(), flags) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    })();
    if result.is_err() {
        if let Ok(check) = open(dir, tmp.as_bytes(), 0) {
            if identity(&check)
                .ok()
                .zip(identity(&file).ok())
                .is_some_and(|(a, b)| a == b)
            {
                unsafe { unlinkat(fd, source.as_ptr(), 0) };
            }
        }
    }
    result?;
    dir.sync_all()?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    keys: Keys,
    peer: String,
    log: Log,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trial_secret: Option<String>,
}

fn encode(state: &State) -> Result<Vec<u8>> {
    ensure!(
        state.log.len() <= MAX_EVENTS && corelogic::within(&state.log),
        "ledger capacity exceeded"
    );
    let payload = serde_json::to_vec(state)?;
    let mut bytes = awl::wire::sha(&payload).into_bytes();
    bytes.push(b'\n');
    bytes.extend_from_slice(&payload);
    ensure!(bytes.len() <= MAX_STATE, "private state too large");
    Ok(bytes)
}

fn checked(me: &str, peer: &str, id: &str, event: &Event) -> Result<()> {
    corelogic::validate(&event.body)?;
    ensure!(
        event.body.pair == crypto::pair(me, peer)?
            && (event.body.author == me || event.body.author == peer)
            && corelogic::id(&event.body)? == id,
        "invalid event binding"
    );
    crypto::verify(me, peer, event)
}

fn load(dir: &File) -> Result<State> {
    let bytes = read_file(&open(dir, b"state", 0)?, MAX_STATE, true)?;
    ensure!(
        bytes.len() > 65
            && bytes[64] == b'\n'
            && awl::wire::sha(&bytes[65..]).as_bytes() == &bytes[..64],
        "private state checksum mismatch"
    );
    let state: State =
        serde_json::from_slice(&bytes[65..]).map_err(|_| anyhow!("invalid private state"))?;
    ensure!(encode(&state)? == bytes, "noncanonical private state");
    let me = state.keys.contact()?;
    if state.peer.is_empty() {
        ensure!(state.log.is_empty(), "unpaired ledger contains events");
    } else {
        crypto::pair(&me, &state.peer)?;
        for (id, event) in &state.log {
            checked(&me, &state.peer, id, event)?;
        }
    }
    Ok(state)
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    LegacyInfo,
    CreateExclusive,
    OpenExisting,
}

fn reserved_profile(name: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    match lower.as_slice() {
        b"awl-easy-trial" | b"awl-easy-recovery" => true,
        name if name.starts_with(b"awl-easy-trial-") => {
            let suffix = &name[b"awl-easy-trial-".len()..];
            std::str::from_utf8(suffix)
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .is_some_and(|n| n >= 2 && n.to_string().as_bytes() == suffix)
        }
        name => name.strip_prefix(b"awl-easy-staging-").is_some_and(|id| {
            id.len() == 36
                && id.iter().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => *b == b'-',
                    _ => b.is_ascii_hexdigit(),
                })
        }),
    }
}

// Use the actual opened directory, including its filesystem spelling. Do not
// equate an unrelated application lock or a file called "state" with a ledger.
fn outside_profiles(opened: &File) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::unix::fs::FileExt;
    unsafe extern "C" {
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    }
    const F_GETPATH: c_int = 50; // Darwin, MAXPATHLEN buffer
    let mut path = [0_u8; 1024];
    if unsafe { fcntl(opened.as_raw_fd(), F_GETPATH, path.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error().into());
    }
    let path = Path::new(OsStr::from_bytes(CStr::from_bytes_until_nul(&path)?.to_bytes()));
    let mut current = opened.try_clone()?;
    for ancestor in path.ancestors() {
        let Some(name) = ancestor.file_name() else {
            break;
        };
        ensure!(!reserved_profile(name.as_bytes()), "reserved profile directory");
        let meta = current.metadata()?;
        if meta.mode() & 0o7777 == 0o700 {
            let private_file = |name: &str| -> Result<Option<Metadata>> {
                match std::fs::symlink_metadata(ancestor.join(name)) {
                    Ok(m) if m.is_file() && m.mode() & 0o7777 == 0o600 => Ok(Some(m)),
                    Ok(_) => Ok(None),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e.into()),
                }
            };
            if let Some(state) = private_file("state")? {
                ensure!(private_file("lock")?.is_none(), "nested profile");
                // A legacy helper root may have lost its lock. Recognize the
                // envelope without decoding its keys, wallet or event data.
                if state.len() >= 73 && state.len() <= MAX_STATE as u64 {
                    let file = open(&current, b"state", 0)?;
                    ensure!(identity(&file)? == (state.dev(), state.ino()), "state moved");
                    let mut header = [0_u8; 73];
                    file.read_exact_at(&mut header, 0)?;
                    ensure!(
                        !header[..64].iter().all(u8::is_ascii_hexdigit)
                            || &header[64..] != b"\n{\"keys\":",
                        "nested legacy profile"
                    );
                }
            }
        }
        current = open(&current, b"..", DIRECTORY)?;
    }
    ensure!(identity(&directory(path)?)? == identity(opened)?, "directory moved");
    Ok(())
}

fn profile(
    root: &Path,
    mode: Mode,
    shared: Option<&File>,
    expected: Option<&str>,
) -> Result<(File, File, State)> {
    ensure!(root.is_absolute(), "absolute private directory required");
    let parent_path = root.parent().ok_or_else(|| anyhow!("invalid root"))?;
    let parent = directory(parent_path)?;
    outside_profiles(&parent)?;
    let init = mode != Mode::OpenExisting;
    ensure!(
        !init || expected.is_none(),
        "cannot initialize a pinned profile"
    );
    let name = root
        .file_name()
        .ok_or_else(|| anyhow!("invalid root"))?
        .as_bytes();
    let dir = match open(&parent, name, DIRECTORY) {
        Ok(_) if mode == Mode::CreateExclusive => bail!("profile already exists"),
        Ok(dir) => dir,
        Err(e) if init && e.kind() == io::ErrorKind::NotFound => {
            if let Some(folder) = shared {
                ensure!(
                    !contains(folder, &parent)?,
                    "private directory inside shared folder"
                );
            }
            let child = leaf(name)?;
            if unsafe { mkdirat(parent.as_raw_fd(), child.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            parent.sync_all()?;
            open(&parent, name, DIRECTORY)?
        }
        Err(e) => return Err(e.into()),
    };
    private(&dir.metadata()?, true)?;
    if let Some(folder) = shared {
        separate(&dir, folder)?;
    }

    // The persistent lock also distinguishes lost state from an empty new profile.
    let (lock, fresh) = match open(&dir, b"lock", 2) {
        Ok(_) if mode == Mode::CreateExclusive => bail!("unexpected profile lock"),
        Ok(file) => (file, false),
        Err(e) if init && e.kind() == io::ErrorKind::NotFound => {
            ensure!(names(&dir)?.is_empty(), "incomplete private profile");
            (open(&dir, b"lock", NEW)?, true)
        }
        Err(e) => return Err(e.into()),
    };
    private(&lock.metadata()?, false)?;
    let mut delays = [1_u64, 2, 4, 8, 16, 32].into_iter();
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) => {
                let Some(ms) = delays.next() else {
                    bail!("private profile busy");
                };
                std::thread::sleep(std::time::Duration::from_millis(ms));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
    }
    ensure!(
        identity(&lock)? == identity(&open(&dir, b"lock", 0)?)?,
        "lock changed"
    );
    let state = if fresh {
        lock.sync_all()?;
        dir.sync_all()?;
        let state = State {
            keys: crypto::generate()?,
            peer: String::new(),
            log: Log::new(),
            trial_secret: None,
        };
        state.keys.contact()?;
        atomic(&dir, "state", &encode(&state)?, false)?;
        state
    } else {
        load(&dir).map_err(|_| anyhow!("private state missing or corrupt"))?
    };
    if let Some(contact) = expected {
        ensure!(state.keys.contact()? == contact, "profile identity changed");
    }
    ensure!(
        identity(&dir)? == identity(&open(&parent, name, DIRECTORY)?)?,
        "profile moved"
    );
    Ok((dir, lock, state))
}

fn packet(file: &File, state: &State, me: &str, id: &str) -> Result<Event> {
    let bytes = read_file(file, MAX_PACKET, false)?;
    let event = state.keys.open(&state.peer, &bytes)?;
    checked(me, &state.peer, id, &event)?;
    Ok(event)
}

#[derive(Default)]
struct Intake {
    blocked: bool,
    failed: bool,
    rejected: usize,
}

impl Intake {
    fn fail(&mut self) {
        self.blocked = true;
        self.failed = true;
    }

    fn expire(&mut self, state: &mut State, me: &str) {
        let result = bank::expire(
            &state.keys,
            &state.peer,
            &mut state.log,
            &mut state.trial_secret,
        )
        .and_then(|()| bank::receipt_frozen(me, &state.peer, &state.log, &state.trial_secret));
        match result {
            Ok(frozen) => self.blocked |= frozen,
            Err(_) => self.fail(),
        }
    }

    fn report(&self, state: &State, me: &str) -> Value {
        let render = if self.failed {
            bank::held_report
        } else {
            bank::report
        };
        render(me, &state.peer, &state.log, &state.trial_secret)
    }
}

fn merge(dir: &File, state: &mut State, me: &str, intake: &mut Intake) -> Result<usize> {
    let mut rejected = 0;
    let mut findings = Vec::new();
    for name in names(dir)? {
        let Some(stem) = name.strip_suffix(b".awl") else {
            continue;
        };
        if stem.len() != 64
            || !stem
                .iter()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            rejected += 1;
            continue;
        }
        let id = std::str::from_utf8(stem)?;
        let imported = (|| -> Result<Event> { packet(&open(dir, &name, 0)?, state, me, id) })();
        match imported {
            Ok(event) => match bank::finding_task(&event.body) {
                Ok(Some(task)) => {
                    ensure!(findings.len() < MAX_ENTRIES, "too many folder findings");
                    findings.push((id.to_owned(), event, task));
                }
                Ok(None) => receive(state, intake, id.to_owned(), event, None)?,
                Err(_) => rejected += 1,
            },
            Err(_) => rejected += 1,
        }
    }
    for (id, event, task) in findings {
        receive(state, intake, id, event, Some(&task))?;
    }
    Ok(rejected + intake.rejected)
}

fn export(dir: &File, state: &State, me: &str, id: &str, event: &Event) -> Result<()> {
    let name = format!("{id}.awl");
    let file = match open(dir, name.as_bytes(), 0) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure!(names(dir)?.len() < MAX_ENTRIES, "shared folder full");
            let bytes = state.keys.seal(&state.peer, event)?;
            ensure!(
                !bytes.is_empty() && bytes.len() <= MAX_PACKET,
                "invalid packet size"
            );
            // A concurrent publisher may win. Only verified contents count as sent.
            let published = atomic(dir, &name, &bytes, false);
            let file = open(dir, name.as_bytes(), 0)?;
            if let Err(err) = published {
                if !err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
                {
                    return Err(err);
                }
            }
            file
        }
        Err(e) => return Err(e.into()),
    };
    let found = packet(&file, state, me, id)?;
    ensure!(
        serde_json::to_vec(&found.body)? == serde_json::to_vec(&event.body)?
            && identity(&file)? == identity(&open(dir, name.as_bytes(), 0)?)?,
        "shared packet conflict"
    );
    Ok(())
}

fn lan_packet(encoded: &str) -> Result<Vec<u8>> {
    use openssl::base64::{decode_block, encode_block};

    let len = encoded.len();
    ensure!(
        len > 0 && len <= MAX_PACKET.div_ceil(3) * 4 && len % 4 == 0,
        "invalid encoded packet size"
    );
    let data = encoded.trim_end_matches('=');
    let padding = len - data.len();
    ensure!(
        padding <= 2
            && data
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')),
        "invalid packet encoding"
    );
    let expected = len / 4 * 3 - padding;
    ensure!(
        expected > 0 && expected <= MAX_PACKET,
        "invalid packet size"
    );
    let bytes = decode_block(encoded)?;
    ensure!(
        bytes.len() == expected
            && bytes.len().div_ceil(3) * 4 == len
            && encode_block(&bytes) == encoded,
        "noncanonical packet encoding"
    );
    Ok(bytes)
}

fn field<'a>(req: &'a Value, key: &str) -> Result<&'a str> {
    req.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("invalid request field"))
}

fn lan_hex<'a>(req: &'a Value, key: &str, len: usize) -> Result<&'a str> {
    let value = field(req, key)?;
    ensure!(
        value.len() == len
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
        "invalid LAN hex field"
    );
    Ok(value)
}

fn lan_auth(state: &State, op: &str, req: &Value) -> Result<Value> {
    let local = lan_hex(req, "local", 64)?;
    let remote = lan_hex(req, "remote", 64)?;
    ensure!(local != remote, "identical LAN nonces");
    let keys = &state.keys;
    let peer = &state.peer;
    match op {
        "proof" => {
            let proof = keys.lan_proof(peer, local, remote)?;
            Ok(json!({"proof": proof}))
        }
        "verify" => {
            let proof = lan_hex(req, "proof", 128)?;
            let valid = keys.lan_verify(peer, local, remote, proof).is_ok();
            Ok(json!({"valid": valid}))
        }
        "ready" => {
            let proof = lan_hex(req, "proof", 128)?;
            keys.lan_verify(peer, local, remote, proof)?;
            let ready = keys.lan_ready(peer, local, remote, proof)?;
            Ok(json!({"ready": ready}))
        }
        "verify-ready" => {
            let proof = lan_hex(req, "proof", 128)?;
            let ready = lan_hex(req, "ready", 128)?;
            let valid = keys.lan_verify(peer, local, remote, proof).is_ok()
                && keys
                    .lan_verify_ready(peer, local, remote, proof, ready)
                    .is_ok();
            Ok(json!({"valid": valid}))
        }
        _ => bail!("unknown LAN authentication operation"),
    }
}

fn open_peer_event(state: &State, me: &str, encoded: &str) -> Result<(String, Event)> {
    let bytes = lan_packet(encoded)?;
    let event = state.keys.open(&state.peer, &bytes)?;
    let id = corelogic::id(&event.body)?;
    checked(me, &state.peer, &id, &event)?;
    ensure!(event.body.author == state.peer, "foreign packet author");
    Ok((id, event))
}

fn lan_accept(state: &mut State, me: &str, encoded: &str, intake: &mut Intake) -> Result<()> {
    let (id, event) = open_peer_event(state, me, encoded)?;
    let task = bank::finding_task(&event.body)?;
    intake.expire(state, me);
    receive(state, intake, id, event, task.as_deref())
}

fn receive(
    state: &mut State,
    intake: &mut Intake,
    id: String,
    event: Event,
    task: Option<&str>,
) -> Result<()> {
    if let Some(existing) = state.log.get(&id) {
        ensure!(
            serde_json::to_vec(&existing.body)? == serde_json::to_vec(&event.body)?,
            "event id conflict"
        );
    } else {
        if let Some(task) = task {
            let allowed = match bank::admit_finding(
                &state.keys,
                &state.peer,
                &mut state.log,
                &mut state.trial_secret,
                &event.body.author,
                task,
                intake.failed,
            ) {
                Ok(allowed) => allowed,
                Err(_) => {
                    intake.fail();
                    false
                }
            };
            if !allowed {
                intake.blocked = true;
                intake.rejected += 1;
                return Ok(());
            }
        }
        ensure!(state.log.len() < MAX_EVENTS, "ledger capacity exceeded");
        ensure!(!state.log.contains_key(&id), "event id conflict");
        state.log.insert(id, event);
        ensure!(corelogic::within(&state.log), "ledger capacity exceeded");
    }
    Ok(())
}

fn lan_wrap(state: &State, me: &str, req: &Value) -> Result<Value> {
    let id = lan_hex(req, "id", 64)?;
    let event = state.log.get(id).ok_or_else(|| anyhow!("unknown event"))?;
    ensure!(event.body.author == me, "local author required");
    checked(me, &state.peer, id, event)?;
    let bytes = state.keys.seal(&state.peer, event)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_PACKET,
        "invalid packet size"
    );
    let packet = openssl::base64::encode_block(&bytes);
    ensure!(
        packet.len() == bytes.len().div_ceil(3) * 4,
        "invalid encoded packet size"
    );
    Ok(json!({"packet": packet}))
}

fn lan_ledger(dir: &File, state: &mut State, me: &str, op: &str, req: &Value) -> Result<Value> {
    let before = encode(state)?;
    let mut intake = Intake::default();
    if op == "direct" {
        intake.expire(state, me);
    }
    let action = match op {
        "direct" | "trial" => json!({"op": "sync"}),
        "post" => json!({
            "op": "send",
            "kind": field(req, "kind")?,
            "text": field(req, "text")?,
        }),
        "reply" => json!({
            "op": "answer",
            "id": lan_hex(req, "id", 64)?,
            "answer": field(req, "answer")?,
        }),
        "accept" => {
            lan_accept(state, me, field(req, "packet")?, &mut intake)?;
            json!({"op": "sync"})
        }
        _ => bail!("unknown LAN ledger operation"),
    };
    let mut reply = corelogic::apply(&state.keys, &state.peer, &mut state.log, &action)?;
    ensure!(reply.is_object(), "invalid ledger response");
    let prior_count = state.log.len();
    match op {
        "trial" => {
            let command = field(req, "command")?;
            ensure!(
                !command.is_empty() && command.is_ascii(),
                "invalid trial command"
            );
            bank::process(
                &state.keys,
                &state.peer,
                &mut state.log,
                &mut state.trial_secret,
                Some(command),
            )?;
        }
        "direct" | "accept" if !intake.blocked => {
            // Keep authenticated incoming events even if automatic issuance fails.
            let checkpoint = serde_json::to_vec(&state.log)?;
            let mut secret = state.trial_secret.clone();
            if bank::process(&state.keys, &state.peer, &mut state.log, &mut secret, None).is_ok() {
                state.trial_secret = secret;
            } else {
                intake.fail();
                state.log = serde_json::from_slice(&checkpoint)
                    .map_err(|_| anyhow!("invalid ledger checkpoint"))?;
            }
        }
        _ => {}
    }
    if state.log.len() != prior_count {
        let history = corelogic::history(&state.log, me)?;
        let fields = history
            .as_object()
            .ok_or_else(|| anyhow!("invalid ledger history"))?;
        reply
            .as_object_mut()
            .ok_or_else(|| anyhow!("invalid ledger response"))?
            .extend(fields.clone());
    }
    reply["bank"] = intake.report(state, me);
    let after = encode(state)?;
    if after != before {
        for (id, event) in &state.log {
            checked(me, &state.peer, id, event)?;
        }
        atomic(dir, "state", &after, true)?;
    }
    let outbox: Vec<&str> = state
        .log
        .iter()
        .filter(|(_, event)| event.body.author == me)
        .map(|(id, _)| id.as_str())
        .collect();
    reply["outbox"] = json!(outbox);
    reply["rejected"] = json!(intake.rejected);
    reply["unsent"] = json!(0);
    Ok(reply)
}

fn run_lan(
    root: &Path,
    req: &Value,
    op: &str,
    fields: &[&str],
    expected: Option<&str>,
) -> Result<Value> {
    ensure!(
        req.as_object().map(|o| o.len()) == Some(fields.len()),
        "invalid request"
    );
    for key in fields {
        field(req, key)?;
    }
    if op == "observe" {
        let _pinned = expected
            .map(|_| profile(root, Mode::OpenExisting, None, expected))
            .transpose()?;
        let (minimum, _) = probe::read("00000000000000000000000000000000")?;
        return Ok(json!({"minimum": minimum}));
    }
    let (dir, _lock, mut state) = profile(root, Mode::OpenExisting, None, expected)?;
    ensure!(!state.peer.is_empty(), "pair approval required");
    let me = state.keys.contact()?;
    let fingerprint = crypto::pair(&me, &state.peer)?;
    let mut reply = match op {
        "proof" | "verify" | "ready" | "verify-ready" => lan_auth(&state, op, req)?,
        "wrap" => lan_wrap(&state, &me, req)?,
        "direct" | "post" | "reply" | "accept" | "trial" => {
            lan_ledger(&dir, &mut state, &me, op, req)?
        }
        _ => bail!("unknown LAN operation"),
    };
    if reply.get("events").is_some() {
        reply["capacity"] = json!(corelogic::capacity(&state.log, &me)?);
    }
    reply["me"] = json!(me);
    reply["peer"] = json!(state.peer);
    reply["pair"] = json!(fingerprint);
    Ok(reply)
}

pub fn run(root: &Path, request: &Value) -> Result<Value> {
    if field(request, "op")? == "chat" {
        return chat::run(root, request);
    }
    // Keep the pin out of the operation schema, signed bodies and LAN frames.
    let mut stripped;
    let (req, expected) = if request.get("expectedMe").is_some() {
        let expected = lan_hex(request, "expectedMe", 128)?;
        stripped = request.clone();
        stripped
            .as_object_mut()
            .ok_or_else(|| anyhow!("invalid request"))?
            .remove("expectedMe");
        (&stripped, Some(expected))
    } else {
        (request, None)
    };
    let op = field(req, "op")?;
    if op == "coin" {
        let _pinned = expected
            .map(|_| profile(root, Mode::OpenExisting, None, expected))
            .transpose()?;
        return crate::coin::snapshot(req);
    }
    let lan_fields: &[&str] = match op {
        "proof" => &["op", "local", "remote"],
        "verify" | "ready" => &["op", "local", "remote", "proof"],
        "verify-ready" => &["op", "local", "remote", "proof", "ready"],
        "direct" | "observe" => &["op"],
        "trial" => &["op", "command"],
        "post" => &["op", "kind", "text"],
        "reply" => &["op", "id", "answer"],
        "accept" => &["op", "packet"],
        "wrap" => &["op", "id"],
        _ => &[],
    };
    if !lan_fields.is_empty() {
        return run_lan(root, req, op, lan_fields, expected);
    }
    let fields: &[&str] = match op {
        "info" | "volume-new" | "volume-open" | "history" => &["op"],
        "preview" => &["op", "peer"],
        "pair" => &["op", "peer", "pair"],
        "sync" => &["op", "folder"],
        "send" => &["op", "folder", "kind", "text"],
        "answer" => &["op", "folder", "id", "answer"],
        _ => bail!("unknown operation"),
    };
    ensure!(
        req.as_object().map(|o| o.len()) == Some(fields.len()),
        "invalid request"
    );
    for key in fields {
        field(req, key)?;
    }
    let shared = if fields.contains(&"folder") {
        let path = Path::new(field(req, "folder")?);
        let dir = directory(path)?;
        outside_profiles(&dir)?;
        Some(dir)
    } else {
        None
    };
    let mode = match op {
        "volume-new" => Mode::CreateExclusive,
        "info" if expected.is_none() => Mode::LegacyInfo,
        _ => Mode::OpenExisting,
    };
    let (local, _lock, mut state) = profile(root, mode, shared.as_ref(), expected)?;
    let me = state.keys.contact()?;
    let mut reply = json!({"rejected": 0, "unsent": 0});
    let mut fingerprint = if state.peer.is_empty() {
        String::new()
    } else {
        crypto::pair(&me, &state.peer)?
    };

    match op {
        "info" | "volume-open" | "volume-new" => {}
        "history" => {
            ensure!(!state.peer.is_empty(), "pair approval required");
            reply = corelogic::history(&state.log, &me)?;
            reply["bank"] = bank::report(&me, &state.peer, &state.log, &state.trial_secret);
            reply["rejected"] = json!(0);
            reply["unsent"] = json!(0);
        }
        "preview" | "pair" => {
            let peer = field(req, "peer")?;
            ensure!(
                state.peer.is_empty() || state.peer == peer,
                "contact already pinned"
            );
            fingerprint = crypto::pair(&me, peer)?;
            if op == "pair" {
                ensure!(field(req, "pair")? == fingerprint, "fingerprint mismatch");
                if state.peer.is_empty() {
                    state.peer = peer.to_owned();
                    atomic(&local, "state", &encode(&state)?, true)?;
                }
            }
        }
        _ => {
            ensure!(!state.peer.is_empty(), "pair approval required");
            let folder = shared.as_ref().ok_or_else(|| anyhow!("folder required"))?;
            let before = encode(&state)?;
            let mut intake = Intake::default();
            intake.expire(&mut state, &me);
            let rejected = merge(folder, &mut state, &me, &mut intake)?;
            reply = corelogic::apply(&state.keys, &state.peer, &mut state.log, req)?;
            ensure!(reply.is_object(), "invalid ledger response");
            let after = encode(&state)?;
            if after != before {
                for (id, event) in &state.log {
                    checked(&me, &state.peer, id, event)?;
                }
                separate(&local, folder)?;
                atomic(&local, "state", &after, true)?;
            }
            separate(&local, folder)?;
            let mut unsent = 0;
            for (id, event) in &state.log {
                if event.body.author == me && export(folder, &state, &me, id, event).is_err() {
                    unsent += 1;
                }
            }
            reply["bank"] = intake.report(&state, &me);
            reply["rejected"] = json!(rejected);
            reply["unsent"] = json!(unsent);
        }
    }
    reply["capacity"] = json!(corelogic::capacity(&state.log, &me)?);
    reply["me"] = json!(me);
    reply["peer"] = json!(state.peer);
    reply["pair"] = json!(fingerprint);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, symlink};
    use std::path::PathBuf;

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(temp_name().unwrap());
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn pair(a: &Path, b: &Path) {
        let x = run(a, &json!({"op":"info"})).unwrap();
        let y = run(b, &json!({"op":"info"})).unwrap();
        for (root, other) in [(a, &y), (b, &x)] {
            let p = run(root, &json!({"op":"preview","peer":other["me"]})).unwrap();
            assert_eq!(run(root, &json!({"op":"info"})).unwrap()["peer"], "");
            run(
                root,
                &json!({"op":"pair","peer":other["me"],"pair":p["pair"]}),
            )
            .unwrap();
        }
    }

    #[test]
    fn exclusive_creation_pinned_return_and_independent_volumes() -> Result<()> {
        let t = Temp::new();
        let a = t.0.join("AWL-Easy-Trial");
        let b = t.0.join("AWL-Easy-Trial-2");
        let new = json!({"op":"volume-new"});
        let open = json!({"op":"volume-open"});
        assert!(run(&a, &open).is_err() && !a.exists());
        let legacy = run(&a, &json!({"op":"info"}))?;
        let saved = fs::read(a.join("state"))?;
        let pin = &legacy["me"];
        let back = json!({"op":"volume-open","expectedMe":pin});
        assert_eq!(run(&a, &back)?, legacy);
        assert!(run(&a, &new).is_err());
        assert!(run(&a.join("nested"), &new).is_err());
        for op in ["info", "volume-new", "volume-open"] {
            assert!(run(&b, &json!({"op":op,"expectedMe":pin})).is_err());
            assert!(!b.exists());
        }
        let other = run(&b, &new)?;
        assert_ne!(pin, &other["me"]);
        assert_eq!(other["capacity"]["requests"], 170);
        assert!(run(&b, &back).is_err());
        assert!(run(&b, &new).is_err());
        assert_eq!(fs::read(a.join("state"))?, saved);
        let empty = t.0.join("empty");
        fs::DirBuilder::new().mode(0o700).create(&empty)?;
        assert!(run(&empty, &new).is_err() && run(&empty, &open).is_err());
        assert_eq!(fs::read_dir(&empty)?.count(), 0);
        pair(&a, &b);
        let before = fs::read(a.join("state"))?;
        for op in [
            "post",
            "direct",
            "history",
            "observe",
            "info",
            "volume-open",
        ] {
            let mut q = json!({"op":op, "expectedMe":other["me"]});
            if op == "post" {
                q["kind"] = json!("sum");
                q["text"] = json!("1 + 2");
            }
            assert!(run(&a, &q).is_err());
        }
        for bad in [json!(null), json!(""), json!(false)] {
            assert!(run(&a, &json!({"op":"info","expectedMe":bad})).is_err());
        }
        for path in [&b, &b.join("child")] {
            fs::create_dir_all(path)?;
            assert!(run(&a, &json!({"op":"sync","folder":path})).is_err());
        }
        assert_eq!(run(&a, &back)?["peer"], other["me"]);
        assert_eq!(fs::read(a.join("state"))?, before);
        fs::rename(a.join("state"), t.0.join("saved"))?;
        assert!(run(&a, &back).is_err() && !a.join("state").exists());
        Ok(())
    }

    #[test]
    fn pinned_brief_hold_once_and_wallet_stays_in_original_volume() -> Result<()> {
        let t = Temp::new();
        let a = t.0.join("AWL-Easy-Trial");
        let b = t.0.join("remote");
        let next = t.0.join("AWL-Easy-Trial-2");
        pair(&a, &b);
        let me = run(&a, &json!({"op":"volume-open"}))?["me"].clone();
        let peer = run(&b, &json!({"op":"info"}))?["me"].clone();
        let wallet = run(&a, &json!({"op":"trial","command":"payer","expectedMe":me}))?;
        assert_eq!(wallet["bank"]["role"], "payer");

        let text = "AB|3|업무|A:-:이전|B:-:확인|C:-:참고|D:A:최신";
        let post = run(
            &b,
            &json!({"op":"post","expectedMe":peer,"kind":"brief-v1","text":text}),
        )?;
        let id = &post["jobs"][0]["id"];
        let packet = run(&b, &json!({"op":"wrap","id":id,"expectedMe":peer}))?;
        let received = run(
            &a,
            &json!({"op":"accept","expectedMe":me,"packet":packet["packet"]}),
        )?;
        assert_eq!(received["jobs"][0]["text"], text);
        let before = fs::read(a.join("state"))?;
        let reply = |answer: &str| json!({"op":"reply","id":id,"answer":answer,"expectedMe":me});
        for error in ["", "unsupportedLanguageOrLocale", "refusal", "timeout"] {
            assert!(run(&a, &reply(error)).is_err());
            assert_eq!(fs::read(a.join("state"))?, before);
        }
        let held = run(&a, &reply("HOLD"))?;
        assert_eq!(held["jobs"][0]["status"], "unverified");
        assert_eq!(held["jobs"][0]["answer"], "HOLD");
        assert_eq!(held["jobs"][0]["text"], text);
        assert_eq!(
            held["events"].as_u64(),
            received["events"].as_u64().map(|v| v + 1)
        );
        assert_eq!(
            held["outbox"].as_array().unwrap().len(),
            received["outbox"].as_array().unwrap().len() + 1
        );
        let saved = fs::read(a.join("state"))?;
        assert!(run(&a, &reply("HOLD")).is_err());
        let other = run(&next, &json!({"op":"volume-new"}))?;
        assert_ne!(other["me"], me);
        assert_eq!(other["peer"], "");
        assert_eq!(other["capacity"]["events"], 0);
        let (_, lock, empty) = profile(&next, Mode::OpenExisting, None, None)?;
        assert!(empty.trial_secret.is_none());
        drop(lock);
        run(&a, &json!({"op":"volume-open","expectedMe":me}))?;
        let history = run(&a, &json!({"op":"history","expectedMe":me}))?;
        assert_eq!(history["bank"], held["bank"]);
        assert_eq!(history["jobs"], held["jobs"]);
        assert_eq!(fs::read(a.join("state"))?, saved);
        Ok(())
    }

    #[test]
    fn folder_last_slot_and_unsent_without_replacement() -> Result<()> {
        let t = Temp::new();
        let a = t.0.join("a");
        let b = t.0.join("b");
        pair(&a, &b);
        let folder = t.0.join("shared");
        fs::create_dir(&folder)?;
        for n in 0..MAX_ENTRIES - 1 {
            File::create(folder.join(n.to_string()))?;
        }
        let send = json!({"op":"send","folder":folder,"kind":"sum","text":"13 + -2"});
        let first = run(&a, &send)?;
        assert_eq!(first["unsent"], 0);
        let path = folder.join(format!("{}.awl", first["jobs"][0]["id"].as_str().unwrap()));
        let bytes = fs::read(&path)?;
        let second = run(&a, &send)?;
        assert_eq!(second["unsent"], 1);
        assert_eq!(second["events"], 2);
        assert_eq!(second["capacity"]["free"], 506);
        assert_eq!(fs::read_dir(&folder)?.count(), MAX_ENTRIES);
        assert_eq!(fs::read(path)?, bytes);
        let state = fs::read(a.join("state"))?;
        File::create(folder.join("overflow"))?;
        assert!(run(&a, &send).is_err());
        assert_eq!(fs::read(a.join("state"))?, state);
        Ok(())
    }

    #[test]
    fn corruption_and_loss_do_not_reset_identity() {
        let t = Temp::new();
        let root = t.0.join("private");
        let info = json!({"op":"info"});
        run(&root, &info).unwrap();
        let state = root.join("state");
        fs::write(&state, b"broken").unwrap();
        assert!(run(&root, &info).is_err());
        fs::remove_file(state).unwrap();
        assert!(run(&root, &info).is_err());
    }

    #[test]
    fn rejects_overlap_symlinks_and_concurrent_access() {
        let t = Temp::new();
        let a = t.0.join("a");
        let b = t.0.join("b");
        pair(&a, &b);
        let child = a.join("child");
        fs::create_dir(&child).unwrap();
        let link = t.0.join("link");
        symlink(&b, &link).unwrap();
        for folder in [&t.0, &a, &child, &link] {
            assert!(run(&a, &json!({"op":"sync","folder":folder})).is_err());
        }
        let lock = File::open(a.join("lock")).unwrap();
        lock.try_lock().unwrap();
        assert!(run(&a, &json!({"op":"info"})).is_err());
    }

    #[test]
    fn outside_profiles_distinguishes_ordinary_parents_and_real_profiles() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let t = Temp::new();
        let a = t.0.join("local");
        let b = t.0.join("legacy");
        pair(&a, &b);
        for (name, file) in [("AWL-Easy-Trial-backup", "state"), ("AWL-Easy-Trial-01", "lock")] {
            let parent = t.0.join(name);
            fs::DirBuilder::new().mode(0o700).create(&parent)?;
            let foreign = parent.join(file);
            fs::write(&foreign, [b'x'; 128])?;
            fs::set_permissions(&foreign, fs::Permissions::from_mode(0o600))?;
            let share = parent.join("share");
            fs::create_dir(&share)?;
            run(&a, &json!({"op":"sync","folder":share}))?;
            run(&parent.join("local"), &json!({"op":"volume-new"}))?;
            assert_eq!(fs::read(foreign)?, vec![b'x'; 128]);
        }
        for name in [
            "AWL-Easy-Trial", "awl-easy-trial-2", "AWL-Easy-Recovery",
            "AWL-Easy-Staging-12345678-1234-1234-1234-123456789abc",
        ] {
            let child = t.0.join(name).join("share");
            fs::create_dir_all(&child)?;
            assert!(run(&a, &json!({"op":"sync","folder":child})).is_err());
            assert!(run(&child.join("local"), &json!({"op":"volume-new"})).is_err());
        }
        let nested = b.join("share");
        fs::create_dir(&nested)?;
        let before = fs::read(b.join("state"))?;
        assert!(run(&a, &json!({"op":"sync","folder":nested})).is_err());
        fs::rename(b.join("lock"), t.0.join("saved-lock"))?;
        assert!(run(&a, &json!({"op":"sync","folder":nested})).is_err());
        assert_eq!(fs::read(b.join("state"))?, before);
        Ok(())
    }

    #[test]
    fn history_survives_shared_directory_limit_without_publishing() {
        let t = Temp::new();
        let a = t.0.join("a");
        let b = t.0.join("b");
        let folder = t.0.join("shared");
        fs::create_dir(&folder).unwrap();
        let history = json!({"op":"history"});
        assert!(run(&a, &history).is_err());
        assert!(!a.exists());
        run(&a, &json!({"op":"info"})).unwrap();
        assert!(run(&a, &history).is_err());
        pair(&a, &b);
        let sent = run(
            &a,
            &json!({"op":"send","folder":folder,"kind":"sum","text":"13 + -2"}),
        )
        .unwrap();
        let path = folder.join(format!("{}.awl", sent["jobs"][0]["id"].as_str().unwrap()));
        fs::remove_file(&path).unwrap();
        for i in 0..2049 {
            File::create(folder.join(format!("unrelated-{i}"))).unwrap();
        }
        let before = fs::read(a.join("state")).unwrap();
        let err = run(&a, &json!({"op":"sync","folder":folder})).unwrap_err();
        assert_eq!(err.to_string(), "directory entry limit exceeded");
        assert!(run(&a, &json!({"op":"history","folder":folder})).is_err());
        assert_eq!(run(&a, &history).unwrap(), sent);
        assert_eq!(fs::read(a.join("state")).unwrap(), before);
        assert!(!path.exists());
        fs::remove_file(a.join("state")).unwrap();
        assert!(run(&a, &history).is_err());
        assert!(!a.join("state").exists());
    }

    #[test]
    fn restore_missing_export_and_preserve_conflicting_file() {
        let t = Temp::new();
        let a = t.0.join("a");
        let b = t.0.join("b");
        let folder = t.0.join("shared");
        fs::create_dir(&folder).unwrap();
        pair(&a, &b);
        let sync = json!({"op":"sync","folder":folder});
        let sent = run(
            &a,
            &json!({
                "op":"send","folder":folder,"kind":"sum","text":"13 + -2"
            }),
        )
        .unwrap();
        assert_eq!(sent["unsent"], 0);
        let path = folder.join(format!("{}.awl", sent["jobs"][0]["id"].as_str().unwrap()));
        fs::remove_file(&path).unwrap();
        assert_eq!(run(&a, &sync).unwrap()["unsent"], 0);
        assert_eq!(run(&b, &sync).unwrap()["digest"], sent["digest"]);
        fs::write(&path, b"corrupt").unwrap();
        let conflict = run(&a, &sync).unwrap();
        assert_eq!(conflict["unsent"], 1);
        assert_eq!(conflict["rejected"], 1);
        assert_eq!(fs::read(&path).unwrap(), b"corrupt");
        fs::remove_file(&path).unwrap();
        symlink(a.join("state"), &path).unwrap();
        assert_eq!(run(&a, &sync).unwrap()["unsent"], 1);
        assert!(path.is_symlink());
    }
}

#[cfg(test)]
mod lan_tests {
    use super::*;
    use serde_json::{Value, json};
    use std::fs::{self, DirBuilder, File};
    use std::io::Read;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;

    struct Profile(PathBuf);

    impl Drop for Profile {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    trait RequestArg<'a> {
        fn from_json(q: &'a Value) -> Self;
    }

    impl<'a> RequestArg<'a> for &'a Value {
        fn from_json(q: &'a Value) -> Self {
            q
        }
    }

    impl<'a> RequestArg<'a> for Value {
        fn from_json(q: &'a Value) -> Self {
            q.clone()
        }
    }

    #[test]
    fn second_wallet_declaration_holds_bank_but_preserves_direct_sum_exchange() {
        let (a, b) = Profile::paired();
        let fork = Profile::new();
        let source = a.0.join("state");
        let target = fork.0.join("state");
        let owner = fs::metadata(&target).unwrap().uid();
        let original = fs::metadata(&source).unwrap();
        assert_eq!(original.uid(), owner);
        assert_eq!(original.mode() & 0o7777, 0o600);
        fs::copy(&source, &target).unwrap();
        let copied = fs::metadata(&target).unwrap();
        assert_eq!(copied.uid(), owner);
        assert_eq!(copied.mode() & 0o7777, 0o600);
        assert_eq!(fork.me(), a.me());

        let deliver = |from: &Profile, to: &Profile| {
            for id in outbox(&from.direct()) {
                to.accept(&from.wrap(&id));
            }
        };
        let assert_held = |profile: &Profile| {
            for report in [profile.call(json!({"op":"history"})), profile.direct()] {
                let bank = &report["bank"];
                assert_eq!(bank["status"], "held");
                assert!(bank.get("recovery").is_none());
                assert!(bank.get("payer").is_none());
            }
        };

        a.call(json!({"op":"trial","command":"payer"}));
        b.call(json!({"op":"trial","command":"worker"}));
        deliver(&a, &b);
        deliver(&b, &a);
        assert_eq!(a.direct()["bank"]["status"], "ready");
        assert_eq!(b.direct()["bank"]["status"], "ready");
        assert_eq!(b.call(json!({"op":"history"}))["bank"]["status"], "ready");

        fork.call(json!({"op":"trial","command":"payer"}));
        let original_ids = outbox(&a.direct());
        let fork_ids = outbox(&fork.direct());
        assert!(fork_ids.iter().any(|id| !original_ids.contains(id)));
        deliver(&fork, &b);
        assert_held(&b);
        deliver(&fork, &b);
        assert_held(&b);

        let before_request = outbox(&a.direct());
        let before_answer = outbox(&b.direct());
        let posted = a.call(json!({"op":"post","kind":"sum","text":"6 + 4"}));
        let request_ids: Vec<_> = outbox(&posted)
            .into_iter()
            .filter(|id| !before_request.contains(id))
            .collect();
        assert_eq!(request_ids.len(), 1);
        let request = a.wrap(&request_ids[0]);
        let received = b.accept(&request);
        let job = only_job(&received);
        assert_eq!(job["text"], "6 + 4");
        assert_eq!(job["mine"], false);
        let job_id = field(job, "id");
        assert_eq!(outbox(&received), before_answer);
        assert_held(&b);
        unchanged(&received, &b.accept(&request));

        let replied = b.call(json!({"op":"reply","id":job_id,"answer":""}));
        let answer_ids: Vec<_> = outbox(&replied)
            .into_iter()
            .filter(|id| !before_answer.contains(id))
            .collect();
        assert_eq!(answer_ids.len(), 1);
        let answer = b.wrap(&answer_ids[0]);
        let completed = a.accept(&answer);
        unchanged(&completed, &a.accept(&answer));

        for profile in [&a, &b] {
            let history = profile.call(json!({"op":"history"}));
            let job = only_job(&history);
            assert_eq!(job["id"], job_id);
            assert_eq!(job["text"], "6 + 4");
            assert_eq!(job["result"], "10");
        }
        assert_eq!(a.direct()["bank"]["status"], "ready");
        assert_held(&b);
        assert_eq!(outbox(&b.direct()), outbox(&replied));
        assert_held(&b);
    }

    #[test]
    fn conflicting_transfer_nonce_holds_bank_but_preserves_direct_sum_exchange() {
        let (a, b) = Profile::paired();
        let deliver = |from: &Profile, to: &Profile| {
            for id in outbox(&from.direct()) {
                to.accept(&from.wrap(&id));
            }
        };
        let assert_held = |profile: &Profile| {
            for report in [profile.call(json!({"op":"history"})), profile.direct()] {
                let bank = &report["bank"];
                assert_eq!(bank["status"], "held");
                assert!(bank.get("recovery").is_none());
                assert!(bank.get("payer").is_none());
            }
        };

        a.call(json!({"op":"trial","command":"payer"}));
        b.call(json!({"op":"trial","command":"worker"}));
        deliver(&a, &b);
        deliver(&b, &a);
        assert_eq!(a.direct()["bank"]["status"], "ready");
        assert_eq!(b.direct()["bank"]["status"], "ready");

        let fork = Profile::new();
        let source = a.0.join("state");
        let target = fork.0.join("state");
        let owner = fs::metadata(&target).unwrap().uid();
        let original = fs::metadata(&source).unwrap();
        assert_eq!(original.uid(), owner);
        assert_eq!(original.mode() & 0o7777, 0o600);
        fs::copy(&source, &target).unwrap();
        let copied = fs::metadata(&target).unwrap();
        assert_eq!(copied.uid(), owner);
        assert_eq!(copied.mode() & 0o7777, 0o600);
        assert_eq!(fork.me(), a.me());
        assert_eq!(fork.direct()["bank"]["status"], "ready");

        let to = field(&a.call(json!({"op":"history"}))["bank"], "to");
        let original_ids = outbox(&a.direct());
        assert_eq!(outbox(&fork.direct()), original_ids);
        for (profile, transfer_id) in [
            (&a, "11111111111141118111111111111111"),
            (&fork, "22222222222242228222222222222222"),
        ] {
            profile.call(json!({
                "op":"trial",
                "command":format!("send|{transfer_id}|{to}")
            }));
        }

        deliver(&a, &b);
        let prior = b.call(json!({"op":"history"}));
        assert_eq!(prior["bank"]["status"], "ready");
        assert_eq!(prior["bank"]["count"], 1);
        let fork_ids: Vec<_> = outbox(&fork.direct())
            .into_iter()
            .filter(|id| !original_ids.contains(id))
            .collect();
        assert_eq!(fork_ids.len(), 1);
        assert!(!outbox(&a.direct()).contains(&fork_ids[0]));
        let conflict = fork.wrap(&fork_ids[0]);
        b.accept(&conflict);
        assert_held(&b);
        b.accept(&conflict);
        assert_held(&b);

        let before_request = outbox(&a.direct());
        let before_answer = outbox(&b.direct());
        let posted = a.call(json!({"op":"post","kind":"sum","text":"8 + 9"}));
        let request_ids: Vec<_> = outbox(&posted)
            .into_iter()
            .filter(|id| !before_request.contains(id))
            .collect();
        assert_eq!(request_ids.len(), 1);
        let request = a.wrap(&request_ids[0]);
        let received = b.accept(&request);
        let job = only_job(&received);
        assert_eq!(job["text"], "8 + 9");
        assert_eq!(job["mine"], false);
        let job_id = field(job, "id");
        assert_eq!(outbox(&received), before_answer);
        assert_held(&b);
        unchanged(&received, &b.accept(&request));

        let replied = b.call(json!({"op":"reply","id":job_id,"answer":""}));
        let answer_ids: Vec<_> = outbox(&replied)
            .into_iter()
            .filter(|id| !before_answer.contains(id))
            .collect();
        assert_eq!(answer_ids.len(), 1);
        let answer = b.wrap(&answer_ids[0]);
        let completed = a.accept(&answer);
        unchanged(&completed, &a.accept(&answer));

        for profile in [&a, &b] {
            let history = profile.call(json!({"op":"history"}));
            let job = only_job(&history);
            assert_eq!(job["id"], job_id);
            assert_eq!(job["text"], "8 + 9");
            assert_eq!(job["result"], "17");
        }
        assert_eq!(a.direct()["bank"]["status"], "ready");
        assert_eq!(a.call(json!({"op":"history"}))["bank"]["count"], 1);
        assert_held(&b);
        assert_eq!(outbox(&b.direct()), outbox(&replied));
        assert_held(&b);
    }
    #[test]
    fn payer_clock_rollback_accepts_ordinary_work_but_rejects_finding() -> Result<()> {
        let (a, b) = Profile::paired();
        a.call(json!({"op":"trial","command":"payer"}));
        b.call(json!({"op":"trial","command":"worker"}));
        for id in outbox(&a.direct()) {
            b.accept(&a.wrap(&id));
        }
        for id in outbox(&b.direct()) {
            a.accept(&b.wrap(&id));
        }

        let to = field(&a.call(json!({"op":"history"}))["bank"], "to");
        let id = {
            let (dir, _lock, mut state) = profile(&a.0, Mode::OpenExisting, None, None)?;
            let before = state.log.clone();
            bank::process_at(
                &state.keys,
                &state.peer,
                &mut state.log,
                &mut state.trial_secret,
                Some(&format!("audit|25.0|same|{to}|{}", "a".repeat(32))),
                |_| Ok(("26.0".to_owned(), "a".repeat(64))),
                4_102_444_800,
            )?;
            let added: Vec<_> = state
                .log
                .keys()
                .filter(|id| !before.contains_key(*id))
                .cloned()
                .collect();
            assert_eq!(added.len(), 1);
            atomic(&dir, "state", &encode(&state)?, true)?;
            added[0].clone()
        };

        b.accept(&a.wrap(&id));
        let finding = {
            let (dir, _lock, mut state) = profile(&b.0, Mode::OpenExisting, None, None)?;
            let before = state.log.clone();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            assert!(now < 4_102_444_800);
            bank::process_at(
                &state.keys,
                &state.peer,
                &mut state.log,
                &mut state.trial_secret,
                Some(&format!("find|{id}|same")),
                |_| Ok(("26.0".to_owned(), "a".repeat(64))),
                now,
            )?;
            let added: Vec<_> = state
                .log
                .keys()
                .filter(|id| !before.contains_key(*id))
                .cloned()
                .collect();
            assert_eq!(added.len(), 1);
            atomic(&dir, "state", &encode(&state)?, true)?;
            added[0].clone()
        };

        let prior = outbox(&b.direct());
        let posted = b.call(json!({"op":"post","kind":"sum","text":"6 + 4"}));
        let added: Vec<_> = outbox(&posted)
            .into_iter()
            .filter(|id| !prior.contains(id))
            .collect();
        assert_eq!(added.len(), 1);
        let received = a.accept(&b.wrap(&added[0]));
        assert_eq!(only_job(&received)["text"], "6 + 4");
        assert_eq!(only_job(&received)["mine"], false);

        let before = {
            let (_dir, _lock, state) = profile(&a.0, Mode::OpenExisting, None, None)?;
            assert!(state.log.contains_key(&added[0]));
            assert!(!state.log.contains_key(&finding));
            encode(&state)?
        };
        let packet = b.wrap(&finding);
        let rejected = a.accept(&packet);
        assert_eq!(rejected["rejected"], 1);

        let history = a.call(json!({"op":"history"}));
        assert_eq!(only_job(&history)["text"], "6 + 4");
        assert_eq!(history["bank"]["count"], 0);
        let mut pending = vec![&history["bank"]];
        let mut workers = Vec::new();
        while let Some(value) = pending.pop() {
            match value {
                Value::Object(fields) => {
                    if let Some(worker) = fields.get("workerAI") {
                        workers.push(worker);
                    }
                    pending.extend(fields.values());
                }
                Value::Array(items) => pending.extend(items.iter()),
                _ => {}
            }
        }
        assert_eq!(workers.len(), 1);
        assert_eq!(workers[0], "");

        let reopened = a.direct();
        assert_eq!(reopened["bank"]["count"], 0);
        assert_eq!(only_job(&reopened)["text"], "6 + 4");
        let (_dir, _lock, state) = profile(&a.0, Mode::OpenExisting, None, None)?;
        assert!(!state.log.contains_key(&finding));
        assert_eq!(encode(&state)?, before);
        Ok(())
    }

    impl Profile {
        fn new() -> Self {
            let mut bytes = [0u8; 16];
            File::open("/dev/urandom")
                .unwrap()
                .read_exact(&mut bytes)
                .unwrap();
            let path = PathBuf::from("/private/tmp")
                .join(format!("ledger-lan-{:032x}", u128::from_ne_bytes(bytes)));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            let p = Self(path);
            p.call(json!({"op":"info"}));
            p
        }

        fn attempt(&self, q: Value) -> Option<Value> {
            run(&self.0, RequestArg::from_json(&q)).ok()
        }

        fn call(&self, q: Value) -> Value {
            self.attempt(q).expect("operation failed")
        }

        fn me(&self) -> String {
            field(&self.call(json!({"op":"info"})), "me")
        }

        fn pair_with(&self, other: &Self) -> String {
            let peer = other.me();
            let pair = field(&self.call(json!({"op":"preview","peer":peer})), "pair");
            let r = self.call(json!({"op":"pair","peer":peer,"pair":pair}));
            assert!(r["peer"] == peer && r["pair"] == pair);
            pair
        }

        fn paired() -> (Self, Self) {
            let a = Self::new();
            let b = Self::new();
            assert!(a.pair_with(&b) == b.pair_with(&a));
            (a, b)
        }

        fn direct(&self) -> Value {
            self.call(json!({"op":"direct"}))
        }

        fn wrap(&self, id: &str) -> String {
            field(&self.call(json!({"op":"wrap","id":id})), "packet")
        }

        fn accept(&self, packet: &str) -> Value {
            self.call(json!({"op":"accept","packet":packet}))
        }

        fn reject_packet(&self, packet: &str) {
            let before = self.direct();
            if let Some(r) = self.attempt(json!({"op":"accept","packet":packet})) {
                let rejected = &r["rejected"];
                assert!(
                    rejected.as_u64().unwrap_or(0) > 0
                        || rejected.as_array().map_or(false, |v| !v.is_empty())
                        || rejected == true
                );
            }
            unchanged(&before, &self.direct());
        }

        fn proof(&self, local: &str, remote: &str) -> String {
            let r = self.call(json!({"op":"proof","local":local,"remote":remote}));
            signature(&r, "proof")
        }

        fn ready(&self, local: &str, remote: &str, proof: &str) -> String {
            let r = self.call(json!({
                "op":"ready","local":local,"remote":remote,"proof":proof
            }));
            signature(&r, "ready")
        }

        fn valid(&self, q: Value) -> bool {
            self.attempt(q).map_or(false, |r| r["valid"] == true)
        }
    }

    fn field(r: &Value, key: &str) -> String {
        let s = r[key].as_str().expect("missing string field");
        assert!(!s.is_empty());
        s.to_owned()
    }

    fn signature(r: &Value, key: &str) -> String {
        let s = field(r, key);
        assert!(
            s.len() == 128
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        s
    }

    fn outbox(r: &Value) -> Vec<String> {
        r["outbox"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    }

    fn only_id(r: &Value) -> String {
        let ids = outbox(r);
        assert!(ids.len() == 1);
        ids[0].clone()
    }

    fn only_job(r: &Value) -> &Value {
        let jobs = r["jobs"].as_array().unwrap();
        assert!(jobs.len() == 1);
        &jobs[0]
    }

    fn unchanged(before: &Value, after: &Value) {
        for key in ["digest", "events", "jobs", "pending", "outbox"] {
            assert!(before.get(key).is_some() && before[key] == after[key]);
        }
    }

    fn corrupt(s: &str) -> String {
        let mut bytes = s.as_bytes().to_vec();
        let i = bytes.len() / 2;
        bytes[i] = if bytes[i] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn unilateral_pairing_cannot_complete_handshake() {
        let a = Profile::new();
        let b = Profile::new();
        let x = "11".repeat(32);
        let y = "22".repeat(32);
        let pair = a.pair_with(&b);
        let pa = a.proof(&x, &y);

        b.call(json!({"op":"preview","peer":a.me()}));
        assert!(
            b.attempt(json!({"op":"proof","local":y,"remote":x}))
                .is_none()
        );
        assert!(
            b.attempt(json!({
                "op":"ready","local":y,"remote":x,"proof":pa
            }))
            .is_none()
        );
        assert!(!b.valid(json!({
            "op":"verify","local":y,"remote":x,"proof":pa
        })));
        assert!(a.direct()["jobs"].as_array().unwrap().is_empty());
        assert!(b.pair_with(&a) == pair);
        assert!(b.valid(json!({
            "op":"verify","local":y,"remote":x,"proof":pa
        })));
    }

    #[test]
    fn authenticated_ready_binds_pair_direction_proofs_and_nonces() {
        let (a, b) = Profile::paired();
        let (c, d) = Profile::paired();
        let x = "11".repeat(32);
        let y = "22".repeat(32);
        let fresh = "33".repeat(32);
        let pa = a.proof(&x, &y);
        let pb = b.proof(&y, &x);

        assert!(a.valid(json!({"op":"verify","local":x,"remote":y,"proof":pb})));
        assert!(b.valid(json!({"op":"verify","local":y,"remote":x,"proof":pa})));
        for bad in [corrupt(&pb), pa.clone(), d.proof(&y, &x)] {
            assert!(!a.valid(json!({
                "op":"verify","local":x,"remote":y,"proof":bad
            })));
            assert!(
                a.attempt(json!({
                    "op":"ready","local":x,"remote":y,"proof":bad
                }))
                .is_none()
            );
        }

        let ra = a.ready(&x, &y, &pb);
        let rb = b.ready(&y, &x, &pa);
        let check = |p: &Profile, l: &str, r: &str, proof: &str, ready: &str| {
            p.valid(json!({
                "op":"verify-ready","local":l,"remote":r,
                "proof":proof,"ready":ready
            }))
        };

        assert!(check(&a, &x, &y, &pb, &rb));
        assert!(check(&b, &y, &x, &pa, &ra));
        assert!(!check(&a, &x, &y, &pb, &corrupt(&rb)));
        assert!(!check(&a, &x, &y, &pb, &"00".repeat(64)));
        assert!(!check(&a, &x, &y, &pb, &ra));
        assert!(!check(&a, &x, &y, &pb, &pb));
        assert!(!check(&a, &x, &y, &corrupt(&pb), &rb));
        assert!(!check(&a, &y, &x, &pb, &rb));
        assert!(!check(&c, &x, &y, &d.proof(&y, &x), &rb));
        assert!(!a.valid(json!({
            "op":"verify","local":x,"remote":y,"proof":rb
        })));

        assert!(!a.valid(json!({
            "op":"verify","local":fresh,"remote":y,"proof":pb
        })));
        assert!(!check(&a, &fresh, &y, &pb, &rb));
        let pa2 = a.proof(&fresh, &y);
        let pb2 = b.proof(&y, &fresh);
        assert!(!check(&a, &fresh, &y, &pb2, &rb));
        assert!(check(&a, &fresh, &y, &pb2, &b.ready(&y, &fresh, &pa2)));
    }

    #[test]
    fn encrypted_direction_pair_integrity_and_persistent_union() {
        let (a, b) = Profile::paired();
        let (c, _d) = Profile::paired();
        let text = "44|beans g 3 1:101 2:-48 3:7";
        let posted = a.call(json!({"op":"post","kind":"tally-v1","text":text}));
        let id = only_id(&posted);
        assert!(only_job(&posted)["mine"] == true);
        assert!(only_job(&posted)["text"] == text);
        assert!(only_id(&a.direct()) == id);

        let packet = a.wrap(&id);
        a.reject_packet(&packet);
        c.reject_packet(&packet);
        b.reject_packet(&corrupt(&packet));
        assert!(b.direct()["jobs"].as_array().unwrap().is_empty());

        let received = b.accept(&packet);
        assert!(only_job(&received)["mine"] == false);
        assert!(only_job(&received)["text"] == text);
        assert!(outbox(&received).is_empty());
        assert!(b.attempt(json!({"op":"wrap","id":id})).is_none());
        assert!(c.attempt(json!({"op":"wrap","id":id})).is_none());
        assert!(field(&posted, "digest") == field(&received, "digest"));

        b.call(json!({"op":"info"}));
        let reopened = b.direct();
        unchanged(&received, &reopened);
        unchanged(&reopened, &b.accept(&packet));
        unchanged(&reopened, &b.accept(&a.wrap(&id)));
        unchanged(&reopened, &b.direct());
    }

    #[test]
    fn wrong_answer_late_signed_correction_and_replay_converge() {
        let (a, b) = Profile::paired();
        let text = "44|beans g 3 1:101 2:-48 3:7";
        let posted = a.call(json!({"op":"post","kind":"tally-v1","text":text}));
        let request_id = only_id(&posted);
        let request = a.wrap(&request_id);
        let received = b.accept(&request);
        let job_id = field(only_job(&received), "id");

        let replied = b.call(json!({"op":"reply","id":job_id,"answer":"44"}));
        let answer_id = only_id(&replied);
        assert!(answer_id != request_id);
        let answer = b.wrap(&answer_id);
        let corrected = a.accept(&answer);
        let ids = outbox(&corrected);
        assert!(ids.len() == 2 && ids.contains(&request_id));
        assert!(!ids.contains(&answer_id));
        let correction_id = ids.iter().find(|id| *id != &request_id).unwrap();
        let correction = a.wrap(correction_id);
        assert!(a.attempt(json!({"op":"wrap","id":answer_id})).is_none());
        unchanged(&corrected, &a.accept(&answer));

        b.call(json!({"op":"info"}));
        unchanged(&replied, &b.accept(&request));
        b.reject_packet(&corrupt(&correction));
        let settled = b.accept(&correction);
        assert!(only_id(&settled) == answer_id);
        assert!(b.attempt(json!({"op":"wrap","id":correction_id})).is_none());

        for report in [&corrected, &settled] {
            let job = only_job(report);
            assert!(job["id"] == job_id);
            assert!(job["text"] == text);
            assert!(job["result"] == "60" || job["result"] == 60);
            assert!(!job["status"].is_null());
        }
        assert!(field(&corrected, "digest") == field(&settled, "digest"));

        a.call(json!({"op":"info"}));
        b.call(json!({"op":"info"}));
        unchanged(&settled, &b.accept(&correction));
        unchanged(&settled, &b.accept(&request));
        unchanged(&corrected, &a.accept(&answer));
        unchanged(&corrected, &a.direct());
        unchanged(&settled, &b.direct());
    }

    #[test]
    fn legacy_language_and_sum_survive_direct_exchange() {
        for (kind, text, answer) in [
            ("language", "Review this sentence.", "en"),
            ("sum", "3 + 4", ""),
        ] {
            let (a, b) = Profile::paired();
            let posted = a.call(json!({"op":"post","kind":kind,"text":text}));
            let received = b.accept(&a.wrap(&only_id(&posted)));
            let job = only_job(&received);
            assert!(job["text"] == text && job["mine"] == false);
            let id = field(job, "id");
            let replied = b.call(json!({"op":"reply","id":id,"answer":answer}));
            let settled = a.accept(&b.wrap(&only_id(&replied)));
            assert!(only_job(&settled)["id"] == id);
            assert!(only_job(&settled)["mine"] == true);
            let row = only_job(&settled);
            if kind == "sum" {
                assert_eq!(row["status"], "verified");
                assert_eq!(row["result"], "7");
            } else {
                assert_eq!(row["status"], "unverified");
                assert_eq!(row["answer"], "en");
            }
            assert!(field(&settled, "digest") == field(&b.direct(), "digest"));
        }
    }
}
