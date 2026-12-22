// One OS lock per grant, held for the lifetime of the bridge and its current
// signer child. An inherited descriptor keeps restart behind an orphaned write.
use crate::strict::{hex_str, name, parse};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

pub fn random() -> Option<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).ok()?;
    Some(hex::encode(b))
}

fn digest(domain: &str, parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    hash.update(domain.as_bytes());
    for p in parts {
        hash.update((p.len() as u64).to_be_bytes());
        hash.update(p.as_bytes());
    }
    hex::encode(hash.finalize())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    root: PathBuf,
    #[serde(rename = "expectedMe")]
    pub me: String,
    #[serde(rename = "expectedPeer")]
    pub peer: String,
    pub subject: String,
    pub grant: String,
    pub ledger: String,
    pub scope: String,
    pub expires_at: u64,
    bearer: String,
}

impl Config {
    fn binding(&self) -> String {
        digest(
            "awl-chat/grant/v1",
            &[
                &self.subject,
                &self.grant,
                &self.ledger,
                &self.me,
                &self.peer,
                &self.scope,
                &self.expires_at.to_string(),
            ],
        )
    }
    pub fn writable(&self) -> bool {
        self.scope == "write"
    }
    pub fn slot(&self, operation: &str) -> String {
        digest("awl-chat/post/v1", &[&self.binding(), operation])[..32].to_owned()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    pub jobs: Vec<Job>,
    pub outbox: Vec<String>,
    pub events: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub id: String,
    pub slot: String,
    pub mine: bool,
    pub kind: String,
    pub text: String,
    pub answer: String,
    pub result: String,
    pub status: String,
    pub proof: String,
}

pub fn kind(s: &str) -> bool {
    matches!(s, "sum" | "tally-v1" | "brief-v1")
}

impl History {
    fn checked(v: Value) -> Option<Self> {
        let h: Self = serde_json::from_value(v).ok()?;
        if h.jobs.len() > h.events
            || h.outbox.len() > h.events
            || !h.outbox.iter().all(|s| hex_str(s, 64))
        {
            return None;
        }
        for j in &h.jobs {
            if !hex_str(&j.id, 64)
                || !hex_str(&j.slot, 32)
                || !matches!(
                    j.status.as_str(),
                    "waiting" | "pending" | "conflict" | "verified" | "corrected" | "unverified"
                )
                || !(kind(&j.kind)
                    || (matches!(j.kind.as_str(), "answer" | "correct")
                        && matches!(j.status.as_str(), "pending" | "conflict")
                        && j.text.is_empty()))
            {
                return None;
            }
        }
        Some(h)
    }
}

pub struct Store {
    pub cfg: Config,
    pub bearer_hash: [u8; 32],
    backend: PathBuf,
    marker: PathBuf,
    lock: File,
    binding: String,
    root: File,
    deadline: Instant,
    stopped: bool,
}

fn private(path: &Path, file: &File, dir: bool) -> Option<()> {
    let m = file.metadata().ok()?;
    let named = fs::symlink_metadata(path).ok()?;
    // SAFETY: geteuid takes no arguments and does not dereference memory.
    (m.uid() == unsafe { libc::geteuid() }
        && (m.dev(), m.ino()) == (named.dev(), named.ino())
        && if dir {
            m.is_dir() && m.mode() & 0o7777 == 0o700
        } else {
            m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600
        })
    .then_some(())
}

impl Store {
    pub fn open(value: Value) -> Option<Self> {
        let mut cfg: Config = serde_json::from_value(value).ok()?;
        if !cfg.root.is_absolute()
            || ![&cfg.subject, &cfg.grant, &cfg.ledger]
                .iter()
                .all(|s| name(s))
            || !matches!(cfg.scope.as_str(), "read" | "write")
            || !hex_str(&cfg.bearer, 64)
            || !hex_str(&cfg.me, 128)
            || !hex_str(&cfg.peer, 128)
            || cfg.me == cfg.peer
        {
            return None;
        }
        let deadline =
            Instant::now().checked_add(Duration::from_secs(cfg.expires_at.checked_sub(now())?))?;
        if now() >= cfg.expires_at {
            return None;
        }
        let bearer_hash = Sha256::digest(cfg.bearer.as_bytes()).into();
        cfg.bearer = String::new();
        let backend = env::current_exe().ok()?.parent()?.join("awl-easy");
        if !fs::symlink_metadata(&backend).ok()?.is_file() {
            return None;
        }
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&cfg.root)
            .ok()?;
        private(&cfg.root, &root, true)?;
        let binding = cfg.binding();
        let marker = cfg.root.join(format!(
            ".awl-chat-{}",
            digest("awl-chat/marker/v1", &[&cfg.grant])
        ));
        let mut opts = OpenOptions::new();
        opts.read(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let (mut lock, new) = match opts.open(&marker) {
            Ok(f) => (f, false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Validate a new grant's complete profile path before writing
                // anything. Never recreate a bad, empty or revoked marker.
                History::checked(run(&cfg, &backend, None, json!({"action":"history"}))?)?;
                private(&cfg.root, &root, true)?;
                (opts.create_new(true).open(&marker).ok()?, true)
            }
            _ => return None,
        };
        private(&marker, &lock, false)?;
        lock.try_lock().ok()?;
        if new {
            lock.write_all(binding.as_bytes()).ok()?;
            lock.sync_all().ok()?;
            root.sync_all().ok()?;
        }
        let store = Self {
            cfg,
            backend,
            marker,
            lock,
            root,
            binding,
            deadline,
            bearer_hash,
            stopped: false,
        };
        if !new {
            // An old grant must pass the durable revocation check before
            // even the first history read.
            store.history()?;
        }
        store.active().then_some(store)
    }

    fn intact(&self) -> bool {
        let mut bytes = [0u8; 64];
        private(&self.cfg.root, &self.root, true).is_some()
            && private(&self.marker, &self.lock, false).is_some()
            && self.lock.metadata().is_ok_and(|m| m.len() == 64)
            && self.lock.read_exact_at(&mut bytes, 0).is_ok()
            && bytes.as_slice() == self.binding.as_bytes()
    }

    pub fn active(&self) -> bool {
        !self.stopped
            && now() < self.cfg.expires_at
            && Instant::now() < self.deadline
            && self.intact()
    }

    pub fn stop(&mut self, revoke: bool) -> bool {
        self.stopped = true;
        !revoke
            || (self.intact()
                && self.lock.write_all(b"!").is_ok()
                && self.lock.sync_all().is_ok()
                && self.root.sync_all().is_ok())
    }

    pub fn call(&self, req: Value) -> Option<Value> {
        if !self.active() || (!self.cfg.writable() && req["action"] != "history") {
            return None;
        }
        run(&self.cfg, &self.backend, Some(&self.lock), req)
    }
    pub fn history(&self) -> Option<History> {
        let h = History::checked(self.call(json!({"action":"history"}))?)?;
        self.active().then_some(h)
    }
}

fn run(cfg: &Config, exe: &Path, lock: Option<&File>, mut req: Value) -> Option<Value> {
    req["op"] = json!("chat");
    req["expectedMe"] = json!(cfg.me);
    req["expectedPeer"] = json!(cfg.peer);
    let bytes = serde_json::to_vec(&req).ok()?;
    let mut cmd = Command::new(exe);
    cmd.arg(&cfg.root)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(f) = lock {
        let fd = f.as_raw_fd();
        // SAFETY: the child only calls async-signal-safe fcntl here. Do not
        // clear close-on-exec in the parent, which has concurrent threads.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    if now() >= cfg.expires_at {
        return None;
    }
    let mut child = cmd.spawn().ok()?;
    let sent = child.stdin.take()?.write_all(&bytes);
    let out = child.wait_with_output().ok()?;
    sent.ok()?;
    if !out.status.success() {
        return None;
    }
    parse(&out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slots_are_scoped_and_stable() {
        let mut c = Config {
            root: "/unused".into(),
            me: "a".repeat(128),
            peer: "b".repeat(128),
            subject: "alice".into(),
            grant: "abc".into(),
            ledger: "one".into(),
            scope: "write".into(),
            expires_at: 42,
            bearer: "".into(),
        };
        let s = c.slot("1");
        assert!(hex_str(&s, 32));
        assert_ne!(s, c.slot("2"));
        c.bearer = "new".into();
        assert_eq!(s, c.slot("1"));
        c.grant = "other".into();
        assert_ne!(s, c.slot("1"));
    }
}
