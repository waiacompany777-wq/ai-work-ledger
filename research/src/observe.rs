use super::*;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const MAX_ARTIFACT: u64 = 8192;

#[cfg(target_os = "macos")]
const READ_FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
#[cfg(target_os = "linux")]
const READ_FLAGS: i32 = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK

fn watcher_keys(pubs: &Keys, watchers: &Value) -> Result<Keys> {
    let observers = keys(watchers)?;
    for observer in &observers {
        ensure!(
            pubs.iter().all(|key| !observer.public_eq(key)),
            "observer overlaps peer"
        );
    }
    Ok(observers)
}

fn check_file(meta: &fs::Metadata) -> Result<()> {
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.len() <= MAX_ARTIFACT,
        "invalid artifact file"
    );
    Ok(())
}

fn read_artifact(job: usize) -> Result<Value> {
    let path = format!("drop-{job}.json");
    let before = fs::symlink_metadata(&path)?;
    check_file(&before)?;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(READ_FLAGS)
        .open(&path)?;
    let opened = file.metadata()?;
    check_file(&opened)?;
    ensure!(
        (before.dev(), before.ino()) == (opened.dev(), opened.ino()),
        "artifact replaced"
    );

    let mut raw = Vec::new();
    (&mut file).take(MAX_ARTIFACT + 1).read_to_end(&mut raw)?;
    let after = file.metadata()?;
    let named = fs::symlink_metadata(&path)?;
    check_file(&after)?;
    check_file(&named)?;
    ensure!(
        (named.dev(), named.ino()) == (opened.dev(), opened.ino())
            && raw.len() as u64 == opened.len()
            && after.len() == opened.len()
            && named.len() == opened.len()
            && after.mtime() == opened.mtime()
            && after.mtime_nsec() == opened.mtime_nsec()
            && after.ctime() == opened.ctime()
            && after.ctime_nsec() == opened.ctime_nsec(),
        "artifact changed"
    );
    decode(&raw)
}

fn observation_body(
    pair: &Value,
    watchers: &Value,
    pubs: &Keys,
    q: &Value,
    proof: &Value,
    nonce: &Value,
) -> Result<Value> {
    hex_text(nonce, 64, 64)?;
    ensure!(&proof["request"] == q, "different signed request");
    let bytes = canonical(proof)?.len();
    ensure!(bytes as u64 <= MAX_ARTIFACT, "oversized proof");

    let input = json!({"request":q,"proofs":[proof]});
    let verdict = judge(&input, pair, pubs, None)?;
    ensure!(verdict["state"] == "complete", "incomplete proof");

    Ok(json!({
        "scope":"read.v3",
        "pair":pair,
        "watchers":watchers,
        "job":q["body"]["job"],
        "nonce":nonce,
        "request":digest(&q["body"])?,
        "artifact":digest(proof)?,
        "bytes":bytes
    }))
}

/// Authenticates the observer's statement about a single read. A dishonest
/// observer can sign without reading. Freshness requires an independently
/// retained challenge, and the statement establishes no future retention.
pub(super) fn validate(pair: &Value, watchers: &Value, record: &Value) -> Result<usize> {
    fields(record, &["proof", "nonce", "observation"])?;
    let pubs = keys(pair)?;
    let observers = watcher_keys(&pubs, watchers)?;
    let proof = &record["proof"];
    let q = &proof["request"];
    let expected = observation_body(pair, watchers, &pubs, q, proof, &record["nonce"])?;
    let job = number(&q["body"]["job"], 0, 11)? as usize;
    let body = verify(&record["observation"], &observers[job / 6])?;
    ensure!(body == &expected, "wrong observation context");
    Ok(job)
}

pub(super) fn run(c: &Value) -> Result<Value> {
    match c["op"].as_str() {
        Some("observe") => {
            fields(c, &["op", "pair", "request", "nonce"])?;
            let pair = &c["pair"];
            let q = &c["request"];
            let nonce = &c["nonce"];
            hex_text(nonce, 64, 64)?;
            let pubs = keys(pair)?;
            let requester = request(q, pair, &pubs)?;
            let job = number(&q["body"]["job"], 0, 11)? as usize;

            let (key, role, watchers) = vault::ready()?;
            watcher_keys(&pubs, &watchers)?;
            ensure!(
                role == requester && watchers[role] == vault::public(&key)?,
                "wrong local observer"
            );

            let proof = read_artifact(job)?;
            let body = observation_body(pair, &watchers, &pubs, q, &proof, nonce)?;
            let observation = sign(&key, body)?;
            Ok(json!({
                "proof":proof,
                "nonce":nonce,
                "observation":observation
            }))
        }
        Some("inspect") => {
            fields(c, &["op", "pair", "watchers", "request", "nonce", "record"])?;
            let record = &c["record"];
            hex_text(&c["nonce"], 64, 64)?;
            ensure!(
                record["proof"]["request"] == c["request"] && record["nonce"] == c["nonce"],
                "unexpected request or challenge"
            );
            validate(&c["pair"], &c["watchers"], record)?;
            Ok(json!({"ok":true}))
        }
        _ => bail!("unknown observation operation"),
    }
}
