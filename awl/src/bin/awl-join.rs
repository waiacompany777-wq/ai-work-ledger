// Private S5 evidence verifier. The caller must retain PINS independently
// and protect it against replacement and rollback. Matching a checkpoint
// cannot establish freshness, worker execution, or real-world approval.
//
// This binary has no signing, vault, network, or operation-dispatch interface.

use anyhow::{Context, Result, ensure};
use awl::{export, ledger, receipt, wire};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const HISTORY_LIMIT: u64 = 4 * 1024 * 1024;
const RESEARCH_LIMIT: u64 = 262_144;
const SALT_LIMIT: u64 = 4096;
const PINS_LIMIT: u64 = 16_384;
const JOBS: usize = 12;

mod lab {
    #![allow(dead_code)]

    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../research/src/main.rs"
    ));

    // The sole bridge into the unchanged research implementation.
    // Never expose execute(), accept an operation name, or dispatch a
    // caller-supplied command. Only authenticated v7 history is reachable.
    pub(super) fn verify_history(
        raw: &[u8],
        pinned_pair: &Value,
        pinned_heads: &Value,
    ) -> Result<(Vec<usize>, Vec<usize>)> {
        // Preserve the original signing bytes. The strict wire parser rejects
        // duplicate keys and non-integers before canonical comparison.
        ensure!(
            raw.len() <= LIMIT && raw.is_ascii(),
            "invalid research bytes"
        );
        let evidence = awl::wire::parse(raw)?;
        ensure!(
            canonical(&evidence)?.as_slice() == raw,
            "noncanonical research evidence"
        );
        fields(&evidence, &["pair", "plan", "chains"])?;
        ensure!(&evidence["pair"] == pinned_pair, "research pair mismatch");

        let Some(chains) = evidence["chains"].as_array() else {
            bail!("invalid research chains")
        };
        ensure!(chains.len() == super::JOBS, "incomplete research history");

        // The original history protocol permits ordered subsets. This bridge
        // requires both events for every job at its exact position.
        for (job, chain) in chains.iter().enumerate() {
            let Some(events) = chain.as_array() else {
                bail!("invalid event sequence")
            };
            ensure!(events.len() == 2, "invalid event count");
            let expected = u64::try_from(job)?;
            for event in events {
                ensure!(
                    event["body"]["job"].as_u64() == Some(expected),
                    "missing or unordered research job"
                );
            }
        }

        let verified = attestation::run(&json!({
            "op": "v7_history",
            "pair": evidence["pair"],
            "plan": evidence["plan"],
            "chains": evidence["chains"]
        }))?;
        fields(&verified, &["heads"])?;
        ensure!(
            &verified["heads"] == pinned_heads,
            "research heads mismatch"
        );

        // Read dispositions only after authentication, rule recomputation,
        // link verification, and comparison with the independently held heads.
        let mut held = Vec::new();
        let mut accepted_label_jobs = Vec::new();
        for (job, chain) in chains.iter().enumerate() {
            match chain[1]["body"]["state"].as_str() {
                Some("hold") => held.push(job),
                Some("accept") => accepted_label_jobs.push(job),
                _ => bail!("invalid authenticated disposition"),
            }
        }

        Ok((held, accepted_label_jobs))
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(std::fs::metadata(path)?.is_file(), "expected regular file");

    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "invalid input file"
    );

    // Check actual bytes as well, including files that grow after metadata().
    let bound = limit.checked_add(1).context("input limit overflow")?;
    let mut raw = Vec::new();
    file.take(bound).read_to_end(&mut raw)?;
    ensure!(
        !raw.is_empty() && u64::try_from(raw.len())? <= limit,
        "empty or oversized input"
    );
    Ok(raw)
}

fn exact_fields(value: &Value, names: &[&str]) -> Result<()> {
    ensure!(
        value.as_object().is_some_and(|object| {
            object.len() == names.len() && names.iter().all(|name| object.contains_key(*name))
        }),
        "unexpected or missing fields"
    );
    Ok(())
}

fn lower_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn fixed_hex(value: &Value, digits: usize) -> Result<&str> {
    let text = value.as_str().context("expected hexadecimal string")?;
    ensure!(
        text.len() == digits && lower_hex(text.as_bytes()),
        "invalid hexadecimal value"
    );
    Ok(text)
}

fn read_salt(path: &Path) -> Result<Vec<u8>> {
    let raw = read_bounded(path, SALT_LIMIT)?;
    let line = match raw.iter().position(|byte| *byte == b'\n') {
        Some(end) => {
            let first = &raw[..end];
            first.strip_suffix(b"\r").unwrap_or(first)
        }
        None => raw.as_slice(),
    };

    // The file contains hexadecimal text. Hash its decoded bytes.
    ensure!(
        (32..=128).contains(&line.len()) && line.len() % 2 == 0 && lower_hex(line),
        "invalid salt"
    );
    Ok(hex::decode(line)?)
}

fn validate_pins(pins: &Value) -> Result<()> {
    exact_fields(
        pins,
        &[
            "chain_id", "genesis", "height", "tip", "pair", "heads", "work_id",
        ],
    )?;

    ensure!(
        pins["chain_id"].as_str().is_some_and(|s| !s.is_empty()),
        "invalid pinned chain ID"
    );
    fixed_hex(&pins["genesis"], 64)?;
    fixed_hex(&pins["tip"], 64)?;
    ensure!(pins["height"].as_u64().is_some(), "invalid pinned height");
    ensure!(
        pins["work_id"].as_str().is_some_and(|s| !s.is_empty()),
        "invalid pinned work ID"
    );

    let pair = pins["pair"].as_array().context("invalid pinned pair")?;
    ensure!(
        pair.len() == 2 && pair[0] != pair[1],
        "invalid pinned peers"
    );
    for peer in pair {
        fixed_hex(peer, 66)?;
    }

    let heads = pins["heads"].as_array().context("invalid pinned heads")?;
    ensure!(heads.len() == JOBS, "incomplete pinned heads");
    for head in heads {
        fixed_hex(head, 64)?;
    }
    Ok(())
}

fn verify_ledger(history: &Value, pins: &Value, digest: &str) -> Result<()> {
    let work_id = pins["work_id"].as_str().context("missing pinned work ID")?;
    let genesis = pins["genesis"].as_str().context("missing pinned genesis")?;
    let height = pins["height"].as_u64().context("missing pinned height")?;

    if let Some(selected) = history.get("work_id") {
        exact_fields(history, &["ledger", "blocks", "work_id"])?;
        ensure!(
            selected.as_str() == Some(work_id),
            "history work ID mismatch"
        );
    } else {
        exact_fields(history, &["ledger", "blocks"])?;
    }

    let meta = &history["ledger"];
    exact_fields(meta, &["chain_id", "settings", "genesis"])?;
    ensure!(meta["chain_id"] == pins["chain_id"], "chain ID mismatch");

    let blocks = history["blocks"].as_array().context("invalid blocks")?;
    let first = blocks.first().context("missing genesis block")?;
    let expected_count = height.checked_add(1).context("height overflow")?;
    ensure!(
        u64::try_from(blocks.len())? == expected_count,
        "history length mismatch"
    );

    // Replay the entire ordered chain. Never use a supplied state snapshot,
    // a loose header check, or an unverified subset to construct the receipt.
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let state = ledger::replay(meta, blocks, now)?;

    ensure!(
        wire::block_hash(first) == genesis,
        "replayed genesis mismatch"
    );
    ensure!(
        state["height"].as_u64() == Some(height) && state["tip"] == pins["tip"],
        "replayed checkpoint mismatch"
    );

    // Membership in replayed works establishes that the selected WORK_CLAIM
    // exists in this validated history. Never fall back to another work ID.
    let works = state["works"]
        .as_object()
        .context("missing replayed works")?;
    ensure!(works.contains_key(work_id), "pinned work claim missing");

    // Select exclusively by the pinned work ID and request the full receipt.
    // The verifier checks the selected claim against the pinned genesis and
    // the independently computed salted content digest.
    let full = export::build(meta, blocks, Some(work_id), None, false)?;
    let (status, _) = receipt::verify(&full, None, Some(genesis), Some(digest));
    ensure!(status == 0, "receipt or content commitment mismatch");

    Ok(())
}

fn join(
    history_path: &Path,
    research_path: &Path,
    salt_path: &Path,
    pins_path: &Path,
) -> Result<Value> {
    let pins = wire::parse(&read_bounded(pins_path, PINS_LIMIT)?)?;
    validate_pins(&pins)?;

    let history = wire::parse(&read_bounded(history_path, HISTORY_LIMIT)?)?;
    let research = read_bounded(research_path, RESEARCH_LIMIT)?;
    let salt = read_salt(salt_path)?;

    let (held, accepted_label_jobs) =
        lab::verify_history(&research, &pins["pair"], &pins["heads"])?;

    // Hash the exact bytes already checked above, including all signatures.
    // Re-signing a result or receipt can preserve semantic heads while
    // changing this commitment. Offer signatures also affect the plan hash.
    let mut hash = Sha256::new();
    hash.update(&salt);
    hash.update(&research);
    let digest = hex::encode(hash.finalize());

    verify_ledger(&history, &pins, &digest)?;

    // These arrays describe authenticated label dispositions only.
    Ok(json!({
        "verdict": "evidence matches trusted pin, NOT job acceptance or proof of freshness",
        "held": held,
        "accepted_label_jobs": accepted_label_jobs
    }))
}

fn run(paths: &[PathBuf; 4]) -> Result<()> {
    let result = join(&paths[0], &paths[1], &paths[2], &paths[3])?;

    // Do not emit intermediate verification results or receipt diagnostics.
    // Construct the complete success document before touching stdout.
    let mut output = serde_json::to_vec(&result)?;
    output.push(b'\n');
    let mut stdout = io::stdout().lock();
    stdout.write_all(&output)?;
    stdout.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    let paths: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let Ok(paths) = <[PathBuf; 4]>::try_from(paths) else {
        let _ = writeln!(
            io::stderr().lock(),
            "usage: awl-join HISTORY RESEARCH SALT_HEX_FILE PINS"
        );
        return ExitCode::from(2);
    };

    match run(&paths) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            // Avoid disclosing input contents, salts, or underlying errors.
            let _ = writeln!(io::stderr().lock(), "awl-join: verification failed");
            ExitCode::FAILURE
        }
    }
}
