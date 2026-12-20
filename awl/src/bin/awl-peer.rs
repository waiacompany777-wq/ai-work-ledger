use anyhow::{Context, Result, ensure};
use awl::wire;
use serde_json::{Value, json};
use std::env;
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead, Read};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[path = "peer/change.rs"]
mod change;
#[path = "peer/checkpoint.rs"]
mod checkpoint;
#[allow(dead_code)]
#[path = "guard/data.rs"]
mod disk;
mod data {
    pub(crate) use super::disk::*;
    use anyhow::Result;
    use awl::wire;
    use serde_json::Value;

    pub(crate) const STATE_LIMIT: usize = wire::PEER_STATE_LIMIT;

    pub(crate) fn head(doc: &Value, now: u64) -> Result<Value> {
        super::disk::head_bounded(doc, now, STATE_LIMIT)
    }
}
#[path = "peer/episodes.rs"]
mod episodes;
#[path = "peer/inbox.rs"]
mod inbox;
#[path = "peer/jobs.rs"]
mod jobs;
#[path = "peer/journal.rs"]
mod journal;
#[path = "peer/read.rs"]
mod read;
#[allow(dead_code)]
#[path = "guard/report.rs"]
mod report;
#[path = "peer/segments.rs"]
mod segments;
#[path = "peer/spool.rs"]
mod spool;
#[allow(dead_code)]
#[path = "correction/state.rs"]
mod state;
#[path = "peer/v2/mod.rs"]
mod v2;
#[path = "peer/vault.rs"]
mod vault;
#[path = "peer/wait.rs"]
mod wait;

const LINE_LIMIT: usize = 4 * 1024 * 1024;
const REQUEST_LIMIT: usize = 256;
const PAGE_SIZE: usize = 1024 * 1024;

enum Effect {
    None,
    Bind(String),
    Save(Value),
    Stop,
}

fn next_line(input: &mut impl BufRead, line: &mut Vec<u8>) -> Result<bool> {
    line.clear();
    let size = Read::by_ref(input)
        .take(LINE_LIMIT as u64)
        .read_until(b'\n', line)?;

    if size == 0 {
        return Ok(false);
    }

    ensure!(
        line.last() == Some(&b'\n'),
        "truncated or oversized request"
    );
    line.pop();
    Ok(true)
}

fn parse_request(line: &[u8]) -> Result<Value> {
    let req = wire::parse(std::str::from_utf8(line)?.as_ref()).context("invalid wire JSON")?;
    ensure!(req.is_object(), "expected request object");
    Ok(req)
}

fn snapshot_page(current: &Value, req: &Value, generation: u64) -> Result<Value> {
    data::fields(req, &["op", "generation", "index"])?;
    ensure!(
        req.get("generation").and_then(Value::as_u64) == Some(generation),
        "snapshot generation mismatch"
    );
    let index = req
        .get("index")
        .and_then(Value::as_u64)
        .context("invalid snapshot page index")?;
    let index = usize::try_from(index).context("snapshot page index out of range")?;

    let bytes = wire::canonical(current);
    ensure!(
        bytes.len() <= data::STATE_LIMIT,
        "snapshot exceeds byte limit"
    );
    let mut pages = bytes.chunks(PAGE_SIZE);
    let count = pages.len();
    ensure!(index < count, "snapshot page index out of range");
    let page = pages.nth(index).context("missing snapshot page")?;

    Ok(json!({
        "index": index,
        "count": count,
        "size": bytes.len(),
        "sha256": wire::sha(&bytes),
        "hex": hex::encode(page)
    }))
}

fn capacity(current: &Value, now: u64) -> Result<Value> {
    let used_bytes = wire::canonical(current).len();
    let remaining_bytes = data::STATE_LIMIT
        .checked_sub(used_bytes)
        .context("state exceeds byte limit")?;
    let part_count = if used_bytes <= data::LIMIT {
        0
    } else {
        used_bytes.div_ceil(PAGE_SIZE)
    };

    // Legacy v2 may contain records that belong in the derived archive.
    let held = vault::query(current, now)?["count"]
        .as_u64()
        .context("invalid held count")?;
    let pending = current["pending"]
        .as_array()
        .context("invalid pending list")?
        .len();

    Ok(json!({
        "used_bytes": used_bytes,
        "limit_bytes": data::STATE_LIMIT,
        "remaining_bytes": remaining_bytes,
        "part_count": part_count,
        "held": held,
        "held_limit": 16,
        "pending": pending,
        "pending_limit": 128
    }))
}

fn dispatch(
    current: &Value,
    status: &Value,
    req: &Value,
    peer: Option<&str>,
    now: u64,
    generation: u64,
    jobs: &mut jobs::Jobs,
) -> Result<(Effect, Value)> {
    let op = req
        .get("op")
        .and_then(Value::as_str)
        .context("invalid operation")?;

    match op {
        "peer" => {
            data::fields(req, &["op", "name"])?;
            let name = req
                .get("name")
                .and_then(Value::as_str)
                .context("invalid peer name")?;
            ensure!(
                (1..=32).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
                "invalid peer name"
            );

            let effect = match peer {
                Some(bound) => {
                    ensure!(bound == name, "peer already bound");
                    Effect::None
                }
                None => Effect::Bind(name.to_owned()),
            };
            Ok((effect, json!({"name": name})))
        }
        "stop" => {
            data::fields(req, &["op"])?;
            Ok((Effect::Stop, json!({"stopped": true})))
        }
        "inbox" => {
            data::fields(req, &["op"])?;
            Ok((Effect::None, vault::query(current, now)?))
        }
        "quarantine" => {
            data::fields(req, &["op"])?;
            Ok((Effect::None, vault::quarantine(current, now)?))
        }
        "capacity" => {
            data::fields(req, &["op"])?;
            Ok((Effect::None, capacity(current, now)?))
        }
        "checkpoint" => {
            data::fields(req, &["op", "height"])?;
            let height = req["height"]
                .as_u64()
                .context("invalid checkpoint height")?;
            Ok((Effect::None, checkpoint::export(current, height, now)?))
        }
        "verification" => {
            data::fields(req, &["op"])?;
            Ok((Effect::None, jobs.observation(generation)))
        }
        "snapshot_page" => Ok((Effect::None, snapshot_page(current, req, generation)?)),
        "record" | "submit" | "block" | "mine" | "resolve" => {
            match op {
                "block" => {
                    data::fields(req, &["op", "sender", "block"])?;
                    let bound = peer.context("peer not registered")?;
                    ensure!(
                        req.get("sender").and_then(Value::as_str) == Some(bound),
                        "unexpected block sender"
                    );
                }
                "resolve" => {
                    data::fields(req, &["op", "peer", "blocks"])?;
                    let bound = peer.context("peer not registered")?;
                    ensure!(
                        req.get("peer").and_then(Value::as_str) == Some(bound),
                        "unexpected resolution peer"
                    );
                }
                _ => {}
            }

            let (candidate, result) = vault::apply(current, req, peer, now)?;
            match candidate {
                Some(candidate) => {
                    ensure!(candidate.is_object(), "invalid candidate state");
                    vault::validate(&candidate, now)?;
                    Ok((Effect::Save(candidate), result))
                }
                None => Ok((Effect::None, result)),
            }
        }
        "head" | "status" | "headers" | "chain" | "account" | "reputation" | "verify"
        | "notice" | "snapshot" => {
            let result = read::query(current, status, req, peer, now)?;
            Ok((Effect::None, result))
        }
        _ => anyhow::bail!("unknown operation"),
    }
}

fn encode_reply(reply: &Value) -> Result<Vec<u8>> {
    let mut bytes = wire::canonical(reply);
    ensure!(bytes.len() < LINE_LIMIT, "response exceeds byte limit");
    bytes.push(b'\n');
    Ok(bytes)
}

fn emit_error(generation: u64, label: &'static str) -> Result<()> {
    let reply = json!({
        "ok": false,
        "op": "error",
        "result": null,
        "error": label,
        "generation": generation,
        "freshness": "unknown",
        "authorization": false,
        "finality": "none"
    });
    report::emit(&encode_reply(&reply)?)?;
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.permissions().mode() & 0o7777 == 0o700,
        "invalid output directory permissions"
    );
    Ok(())
}

fn persist(dir: &Path, generation: u64, candidate: &Value, now: u64) -> Result<()> {
    let path = dir.join(format!("{generation:06}.json"));
    let expected = wire::canonical(candidate);
    ensure!(
        expected.len() <= data::STATE_LIMIT,
        "state exceeds byte limit"
    );

    if expected.len() <= data::LIMIT {
        vault::save(&path, candidate, now)?;
        File::open(dir)?.sync_all()?;

        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            meta.is_file()
                && meta.permissions().mode() & 0o7777 == 0o600
                && meta.len() == expected.len() as u64,
            "invalid saved state file"
        );

        let restored = data::read(&path)?;
        ensure!(restored.is_object(), "invalid saved state");
        vault::validate(&restored, now)?;
        ensure!(&restored == candidate, "saved state value mismatch");
        ensure!(fs::read(&path)? == expected, "saved state byte mismatch");
    } else {
        // The candidate was fully validated before dispatch returned Save.
        // Publish the manifest only after all physical parts are durable.
        segments::store(&path, &expected)?;

        let restored = segments::read(&path)?;
        ensure!(restored.is_object(), "invalid saved state");
        vault::validate(&restored, now)?;
        ensure!(&restored == candidate, "saved state value mismatch");
        ensure!(
            wire::canonical(&restored) == expected,
            "saved state byte mismatch"
        );
    }
    Ok(())
}

fn serve_port(value: &std::ffi::OsStr, allow_zero: bool) -> Result<u16> {
    let text = value.to_str().context("invalid port")?;
    ensure!(
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()),
        "invalid port"
    );
    let port = text.parse::<u16>().context("invalid port")?;
    ensure!(allow_zero || port != 0, "invalid port");
    Ok(port)
}

fn run() -> Result<()> {
    let mut args = env::args_os().skip(1).peekable();
    let source = PathBuf::from(args.next().context("missing state path")?);
    let dir = PathBuf::from(args.next().context("missing output directory")?);
    let mode = match args.peek().and_then(|arg| arg.to_str()) {
        Some(
            "--journal-init"
            | "--journal-inspect"
            | "--journal-resume"
            | "--journal-v2-init"
            | "--journal-v2-inspect"
            | "--journal-v2-resume"
            | "--journal-v2-serve-init"
            | "--journal-v2-serve-resume",
        ) => args.next(),
        _ => None,
    };
    let mode = mode.as_deref().and_then(|arg| arg.to_str());
    let expected = if matches!(
        mode,
        Some("--journal-resume" | "--journal-v2-resume" | "--journal-v2-serve-resume")
    ) {
        let head = args
            .next()
            .context("missing journal head")?
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid journal head"))?;
        ensure!(
            wire::is_hex(&Value::String(head.clone()), 64),
            "invalid journal head"
        );
        Some(head)
    } else {
        None
    };
    if let Some(serve_mode @ ("--journal-v2-serve-init" | "--journal-v2-serve-resume")) = mode {
        let mut checkpoint = None;
        let mut feed = None;
        let mut pull = None;
        while let Some(flag) = args.next() {
            let value = args.next().context("missing server option value")?;
            match flag.to_str() {
                Some("--checkpoint") if checkpoint.is_none() => {
                    checkpoint = Some(PathBuf::from(value));
                }
                Some("--feed") if feed.is_none() => feed = Some(serve_port(&value, true)?),
                Some("--pull") if pull.is_none() => pull = Some(serve_port(&value, false)?),
                _ => anyhow::bail!("unexpected or duplicate server option"),
            }
        }
        return journal::serve(
            &source,
            &dir,
            serve_mode,
            expected.as_deref(),
            checkpoint.as_deref(),
            feed,
            pull,
        );
    }
    let checkpoint_path = match args.next() {
        Some(flag) => {
            ensure!(flag == "--checkpoint", "unexpected argument");
            Some(PathBuf::from(
                args.next().context("missing checkpoint path")?,
            ))
        }
        None => None,
    };
    ensure!(args.next().is_none(), "unexpected argument");

    if let Some(mode) = mode {
        return journal::run(
            &source,
            &dir,
            mode,
            expected.as_deref(),
            checkpoint_path.as_deref(),
        );
    }

    let mut current = segments::read(&source)?;
    ensure!(current.is_object(), "invalid initial state");
    let now = data::now()?;
    vault::validate(&current, now)?;
    let guard = checkpoint::Guard::load(checkpoint_path.as_deref(), &current, now)?;
    create_private_dir(&dir)?;

    let mut peer: Option<String> = None;
    let mut generation = 0_u64;
    let mut jobs = jobs::Jobs::new(guard);
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut line = Vec::new();

    for _ in 0..REQUEST_LIMIT {
        if !next_line(&mut input, &mut line)? {
            return Ok(());
        }

        let req = match parse_request(&line) {
            Ok(req) => req,
            Err(_) => {
                emit_error(generation, "invalid_request")?;
                continue;
            }
        };

        let now = data::now()?;
        let op = req.get("op").and_then(Value::as_str);
        let status = match op {
            Some("verify_start" | "verify_status") => None,
            _ => Some(vault::validate(&current, now)?),
        };

        // Join outstanding verification before mutations or synchronous verify.
        // No new worker can start between this barrier and persistence.
        if op.is_some_and(|op| jobs.denies(op, generation)) {
            emit_error(generation, "ledger_failed")?;
            continue;
        }

        let response = match status {
            None => jobs
                .request(&req, &current, generation, now)
                .map(|result| (Effect::None, result)),
            Some(status) => dispatch(
                &current,
                &status,
                &req,
                peer.as_deref(),
                now,
                generation,
                &mut jobs,
            ),
        };
        let (effect, result) = match response {
            Ok(response) => response,
            Err(error) => {
                let label = if error.is::<data::StateLimit>() {
                    "state_too_large"
                } else if error.is::<data::QueueLimit>() {
                    "queue_full"
                } else {
                    "invalid_request"
                };
                emit_error(generation, label)?;
                continue;
            }
        };

        let next_generation = if matches!(&effect, Effect::Save(_)) {
            generation.checked_add(1).context("generation overflow")?
        } else {
            generation
        };

        // Check the complete response size before binding or saving anything.
        let reply = match encode_reply(&json!({
            "ok": true,
            "op": op,
            "result": result,
            "generation": next_generation,
            "freshness": "unknown",
            "authorization": false,
            "finality": "none"
        })) {
            Ok(reply) => reply,
            Err(_) => {
                emit_error(generation, "response_too_large")?;
                continue;
            }
        };

        match effect {
            Effect::None => {}
            Effect::Bind(name) => peer = Some(name),
            Effect::Save(candidate) => {
                if let Err(error) = persist(&dir, next_generation, &candidate, now) {
                    // Files may remain. Never adopt them or retry this generation.
                    emit_error(generation, "store_failed")?;
                    return Err(error);
                }
                current = candidate;
                generation = next_generation;
            }
            Effect::Stop => {
                report::emit(&reply)?;
                return Ok(());
            }
        }

        // An output failure is terminal even after a successful save.
        report::emit(&reply)?;
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
