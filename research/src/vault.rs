use anyhow::{Context, Result, bail, ensure};
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    nid::Nid,
    pkey::{PKey, Private, Public},
    rand::rand_bytes,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    thread,
};

const KEY: &str = "key.der";
const PIN: &str = "pin.json";
const READY: &str = "ready.json";
const LOCK: &str = ".vault.lock";
const MAX_FILE: u64 = 4096;

pub fn public(k: &PKey<Private>) -> Result<String> {
    let ec = k.ec_key()?;
    ensure!(
        ec.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
        "wrong curve"
    );
    ec.check_key()?;
    let mut ctx = BigNumContext::new()?;
    let bytes = ec
        .public_key()
        .to_bytes(ec.group(), PointConversionForm::COMPRESSED, &mut ctx)?;
    ensure!(
        bytes.len() == 33 && matches!(bytes[0], 2 | 3),
        "invalid key"
    );
    Ok(hex::encode(bytes))
}

pub fn parse_pub(s: &str) -> Result<PKey<Public>> {
    ensure!(s.len() == 66, "invalid public key length");
    let bytes = hex::decode(s)?;
    ensure!(
        matches!(bytes[0], 2 | 3) && hex::encode(&bytes) == s,
        "noncanonical public key"
    );
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut ctx = BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, &bytes, &mut ctx)?;
    ensure!(
        !point.is_infinity(&group) && point.is_on_curve(&group, &mut ctx)?,
        "invalid public point"
    );
    ensure!(
        point.to_bytes(&group, PointConversionForm::COMPRESSED, &mut ctx)? == bytes,
        "noncanonical public point"
    );
    let ec = EcKey::from_public_key(&group, &point)?;
    ec.check_key()?;
    Ok(PKey::from_ec_key(ec)?)
}

fn pause(stage: &str) -> Result<()> {
    if env::var_os("LAB_PAUSE").as_deref() == Some(std::ffi::OsStr::new(stage)) {
        let mut stderr = io::stderr().lock();
        stderr.write_all(b"PAUSED\n")?;
        stderr.flush()?;
        loop {
            thread::park();
        }
    }
    Ok(())
}

fn check_file(meta: &Metadata) -> Result<()> {
    ensure!(
        meta.is_file() && meta.mode() & 0o7777 == 0o600,
        "unsafe vault file"
    );
    Ok(())
}

fn file_info(path: &str) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            check_file(&meta)?;
            Ok(Some(meta))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn lock() -> Result<File> {
    let dir = fs::symlink_metadata(".")?;
    ensure!(
        dir.is_dir() && dir.mode() & 0o7777 == 0o700,
        "vault directory must be private"
    );
    if let Some(meta) = file_info(LOCK)? {
        ensure!(meta.nlink() == 1, "invalid lock links");
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(LOCK)?;
    let meta = file.metadata()?;
    check_file(&meta)?;
    ensure!(meta.nlink() == 1, "invalid lock links");
    ensure!(
        meta.uid() == dir.uid() && meta.dev() == dir.dev(),
        "invalid lock owner or device"
    );
    file.try_lock().context("vault lock unavailable")?;
    Ok(file)
}

// A kill between hard_link and unlink can leave exactly one staging alias.
fn recover_link(path: &str, live: &Metadata) -> Result<()> {
    ensure!(path == PIN || path == READY, "unrecorded key link");
    ensure!(live.nlink() == 2, "unexpected vault links");
    let prefix = format!(".{path}.");
    for entry in fs::read_dir(".")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(nonce) = name
            .to_str()
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| s.strip_suffix(".tmp"))
        else {
            continue;
        };
        if nonce.len() != 32
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.dev() == live.dev() && meta.ino() == live.ino() {
            check_file(&meta)?;
            fs::remove_file(entry.path())?;
            File::open(".")?.sync_all()?;
            return Ok(());
        }
    }
    bail!("unrecognized vault link")
}

fn read_file(path: &str) -> Result<Option<Vec<u8>>> {
    let Some(meta) = file_info(path)? else {
        return Ok(None);
    };
    if meta.nlink() != 1 {
        recover_link(path, &meta)?;
    }
    let file = File::open(path)?;
    let opened = file.metadata()?;
    check_file(&opened)?;
    ensure!(
        opened.dev() == meta.dev()
            && opened.ino() == meta.ino()
            && opened.nlink() == 1
            && opened.len() <= MAX_FILE,
        "invalid vault file"
    );
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == opened.len() && !bytes.is_empty(),
        "invalid vault file size"
    );
    Ok(Some(bytes))
}

// The locked descriptor holds a native nonce/ino/dev payload and its checksum.
const KEY_RECORD_LEN: usize = 64;

fn record_key(guard: &File, nonce: &[u8; 16], meta: &Metadata) -> Result<()> {
    let lock_meta = guard.metadata()?;
    ensure!(lock_meta.len() == 0, "pending key journal");
    ensure!(
        meta.uid() == lock_meta.uid()
            && meta.dev() == lock_meta.dev()
            && meta.ino() != 0
            && meta.len() == 0
            && meta.nlink() == 1,
        "invalid key stage"
    );
    let mut record = [0u8; KEY_RECORD_LEN];
    record[..16].copy_from_slice(nonce);
    record[16..24].copy_from_slice(&meta.ino().to_ne_bytes());
    record[24..32].copy_from_slice(&meta.dev().to_ne_bytes());
    let checksum = Sha256::digest(&record[..32]);
    record[32..].copy_from_slice(&checksum);
    guard.write_all_at(&record, 0)?;
    guard.sync_all()?;
    File::open(".")?.sync_all()?;
    Ok(())
}

// None on open, Some on the successful hard-link publication path.
fn finish_key(guard: &File, publishing: Option<&str>) -> Result<()> {
    let lock_meta = guard.metadata()?;
    let mut record = [0u8; KEY_RECORD_LEN];
    let expected = match lock_meta.len() {
        0 => None,
        len if len == KEY_RECORD_LEN as u64 => {
            guard.read_exact_at(&mut record, 0)?;
            let checksum = Sha256::digest(&record[..32]);
            ensure!(
                record[32..] == checksum[..]
                    && record[16..24] != [0u8; 8]
                    && record[24..32] == lock_meta.dev().to_ne_bytes(),
                "invalid key journal"
            );
            Some(format!(".{KEY}.{}.tmp", hex::encode(&record[..16])))
        }
        _ => bail!("invalid key journal size"),
    };
    if let Some(tmp) = publishing {
        ensure!(expected.as_deref() == Some(tmp), "key journal mismatch");
    }

    // Inspect every candidate before unlinking even a recorded stage.
    let prefix = format!(".{KEY}.");
    let mut found = false;
    for entry in fs::read_dir(".")? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(nonce) = name
            .strip_prefix(&prefix)
            .and_then(|s| s.strip_suffix(".tmp"))
        else {
            continue;
        };
        if nonce.len() == 32
            && nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            ensure!(
                expected.as_deref() == Some(name) && !found,
                "unowned key stage"
            );
            found = true;
        }
    }

    let live = file_info(KEY)?;
    if let Some(meta) = &live {
        ensure!(
            meta.uid() == lock_meta.uid() && meta.dev() == lock_meta.dev(),
            "invalid key owner or device"
        );
    }
    let Some(tmp) = expected else {
        if let Some(meta) = &live {
            ensure!(meta.nlink() == 1, "unowned key links");
        }
        return Ok(());
    };
    let matches_record = |meta: &Metadata| {
        meta.uid() == lock_meta.uid()
            && record[16..24] == meta.ino().to_ne_bytes()
            && record[24..32] == meta.dev().to_ne_bytes()
    };
    if let Some(meta) = &live {
        ensure!(matches_record(meta), "live key journal mismatch");
    }
    let stage = file_info(&tmp)?;
    ensure!(found == stage.is_some(), "noncanonical key stage name");
    if publishing.is_some() {
        ensure!(found && live.is_some(), "incomplete key publication");
    }
    if let Some(meta) = &stage {
        ensure!(matches_record(meta), "key stage journal mismatch");
        match &live {
            None => ensure!(meta.nlink() == 1, "unexpected key stage links"),
            Some(key) => ensure!(
                meta.nlink() == 2
                    && key.nlink() == 2
                    && meta.dev() == key.dev()
                    && meta.ino() == key.ino(),
                "invalid key publication links"
            ),
        }
        fs::remove_file(&tmp)?;
        if publishing.is_none() {
            pause("key_recover")?;
        }
    } else if let Some(key) = &live {
        ensure!(key.nlink() == 1, "unexpected live key links");
    }
    // Persist the unlink before discarding its ownership evidence.
    File::open(".")?.sync_all()?;
    guard.set_len(0)?;
    guard.sync_all()?;
    Ok(())
}

fn publish(path: &str, bytes: &[u8], stage: &str, guard: &File) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= MAX_FILE,
        "invalid size"
    );
    let mut nonce = [0u8; 16];
    rand_bytes(&mut nonce)?;
    let tmp = format!(".{path}.{}.tmp", hex::encode(nonce));
    let dir = File::open(".")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| -> Result<()> {
        let meta = file.metadata()?;
        check_file(&meta)?;
        ensure!(meta.nlink() == 1, "invalid staging links");
        if path == KEY {
            record_key(guard, &nonce, &meta)?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        dir.sync_all()?;
        pause(&format!("{stage}_tmp"))?;
        fs::hard_link(&tmp, path)?;
        if path == KEY {
            pause("key_linked")?;
        }
        Ok(())
    })();
    if path == KEY {
        // Leave failed stages for checked recovery under the next lock.
        result?;
        finish_key(guard, Some(&tmp))?;
        return pause("key_live");
    }
    let cleanup = fs::remove_file(&tmp);
    result?;
    cleanup?;
    dir.sync_all()?;
    pause(&format!("{stage}_live"))
}

fn pin_bytes(key: &PKey<Private>, role: usize, pair: &Value) -> Result<Vec<u8>> {
    let keys = pair.as_array().context("invalid pair")?;
    ensure!(role < 2 && keys.len() == 2, "invalid role or pair");
    let a = keys[0].as_str().context("invalid public key")?;
    let b = keys[1].as_str().context("invalid public key")?;
    parse_pub(a)?;
    parse_pub(b)?;
    ensure!(a != b, "peer must be distinct");
    ensure!([a, b][role] == public(key)?, "local key mismatch");
    Ok(serde_json::to_vec(&json!({"pair": pair, "role": role}))?)
}

fn marker(pin: &[u8]) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&json!({
        "pin": hex::encode(Sha256::digest(pin))
    }))?)
}

struct Vault {
    _lock: File,
    key: PKey<Private>,
    binding: Option<(usize, Value)>,
    ready: bool,
}

impl Vault {
    fn open(allow_init: bool) -> Result<Self> {
        let guard = lock()?;
        finish_key(&guard, None)?;
        let pin = read_file(PIN)?;
        let mark = read_file(READY)?;
        let key = match read_file(KEY)? {
            Some(der) => {
                let ec = EcKey::private_key_from_der(&der)?;
                ensure!(ec.private_key_to_der()? == der, "noncanonical private key");
                let key = PKey::from_ec_key(ec)?;
                public(&key)?;
                key
            }
            None => {
                ensure!(
                    allow_init && pin.is_none() && mark.is_none(),
                    "missing vault key"
                );
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
                let ec = EcKey::generate(&group)?;
                ec.check_key()?;
                let der = ec.private_key_to_der()?;
                let key = PKey::from_ec_key(ec)?;
                publish(KEY, &der, "key", &guard)?;
                key
            }
        };
        let binding = if let Some(bytes) = pin {
            let value: Value = serde_json::from_slice(&bytes)?;
            let role = usize::try_from(
                value
                    .get("role")
                    .and_then(Value::as_u64)
                    .context("invalid pin role")?,
            )?;
            let pair = value.get("pair").context("missing pin pair")?;
            ensure!(pin_bytes(&key, role, pair)? == bytes, "invalid pin");
            if let Some(saved) = &mark {
                ensure!(*saved == marker(&bytes)?, "ready marker mismatch");
            }
            Some((role, pair.clone()))
        } else {
            ensure!(mark.is_none(), "ready marker without pin");
            None
        };
        Ok(Self {
            _lock: guard,
            key,
            binding,
            ready: mark.is_some(),
        })
    }
}

pub fn init() -> Result<Value> {
    let vault = Vault::open(true)?;
    Ok(json!({"public": public(&vault.key)?}))
}

pub fn bind(role: usize, pair: &Value) -> Result<Value> {
    let vault = Vault::open(false)?;
    let bytes = pin_bytes(&vault.key, role, pair)?;
    if let Some((saved_role, saved_pair)) = &vault.binding {
        ensure!(
            *saved_role == role && saved_pair == pair,
            "binding mismatch"
        );
    } else {
        publish(PIN, &bytes, "pin", &vault._lock)?;
    }
    if !vault.ready {
        publish(READY, &marker(&bytes)?, "ready", &vault._lock)?;
    }
    Ok(json!({"ready": true}))
}

pub fn ready() -> Result<(PKey<Private>, usize, Value)> {
    let vault = Vault::open(false)?;
    ensure!(vault.ready, "vault not ready");
    let (role, pair) = vault.binding.context("missing binding")?;
    Ok((vault.key, role, pair))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_key_validation() {
        let g = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
        assert!(parse_pub(g).is_ok());
        assert!(parse_pub(&g.to_ascii_uppercase()).is_err());
        assert!(parse_pub(&format!("04{}", &g[2..])).is_err());
        assert!(parse_pub(&format!("02{}", "ff".repeat(32))).is_err());
        assert!(parse_pub("00").is_err());
        assert!(parse_pub(&g[..64]).is_err());
    }
}
