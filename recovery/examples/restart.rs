#![forbid(unsafe_code)]

//! Offline restart demonstration using only embedded synthetic ledger data.
//!
//! The coordinator independently validates the issuer's result, publishes the
//! capsule, and retains its digest outside the vault. Each verification runs
//! in a fresh process with a separately pinned current Tip.
//!
//! This does not protect against simultaneous rollback of all trusted evidence.

#[path = "restart/publication.rs"]
mod publication;

use anyhow::{Context, Result, bail, ensure};
use awl::ledger::restart::{Report, Tip, issue, load};
use publication::Vault;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::env;
use std::io::{self, Read, Seek, Write};
use std::process::{self, Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const SETTINGS: &[u8] = include_bytes!("../../fixtures-store/ledger.json");
const BLOCKS: &[u8] = include_bytes!("../../fixtures-store/blocks.jsonl");

// Independent literals from fixtures-store/expected.json.
const LATEST: Tip<'static> = Tip {
    chain: "store-test",
    genesis: "1fe3ceb88c3080a713422a8dc1d09e4f3081be804bc8677180b45e77d259eb8d",
    height: 50,
    tip: "cfdc30873324ebcb23005edceeda69a142744d61c68a602e7680a6f0968f91f0",
};

const CHECKPOINT: u64 = 32;
const ISSUE_NOW: u64 = 1_900_000_000;
const VERIFY_NOW: u64 = ISSUE_NOW + 1;
const CAPSULE_LIMIT: usize = 8 * 1024 * 1024;
const REPORT_LIMIT: usize = 1024 * 1024;
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const REFUSED: &[u8] = b"refused\n";

fn fixture_rows(height: u64) -> Result<&'static [u8]> {
    ensure!(height <= LATEST.height, "fixture height out of range");
    let end = BLOCKS
        .iter()
        .enumerate()
        .filter(|&(_, byte)| *byte == b'\n')
        .nth(usize::try_from(height)?)
        .map(|(index, _)| index + 1)
        .context("incomplete fixture")?;
    Ok(&BLOCKS[..end])
}

fn trusted_issue() -> Result<(Vec<u8>, String)> {
    let prefix = fixture_rows(CHECKPOINT)?;
    let row = prefix
        .split_inclusive(|&byte| byte == b'\n')
        .next_back()
        .context("missing checkpoint block")?;
    let block: Value = serde_json::from_slice(row)?;
    ensure!(
        block["index"].as_u64() == Some(CHECKPOINT),
        "unexpected checkpoint height"
    );

    // Only the immutable embedded fixture supplies the height-32 pin.
    let current = Tip {
        chain: LATEST.chain,
        genesis: LATEST.genesis,
        height: CHECKPOINT,
        tip: block["hash"].as_str().context("missing checkpoint hash")?,
    };
    let (blob, digest) = issue(SETTINGS, prefix, &current, CHECKPOINT, ISSUE_NOW)?;
    ensure!(
        !blob.is_empty() && blob.len() <= CAPSULE_LIMIT,
        "invalid issued capsule length"
    );
    ensure!(
        digest == format!("{:x}", Sha256::digest(&blob)),
        "issuer digest mismatch"
    );
    Ok((blob, digest))
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn bounded_read(reader: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(u64::try_from(limit)? + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input exceeds limit");
    Ok(bytes)
}

fn bounded_write(bytes: &[u8], limit: usize) -> Result<()> {
    ensure!(bytes.len() <= limit, "output exceeds limit");
    let mut output = io::stdout().lock();
    output.write_all(bytes)?;
    output.flush()?;
    Ok(())
}

fn encode_report(report: Report) -> Result<Vec<u8>> {
    ensure!(
        report.summary["height"].as_u64() == Some(LATEST.height)
            && report.summary["tip"].as_str() == Some(LATEST.tip),
        "verification summary differs from current pin"
    );
    let bytes = serde_json::to_vec(&json!({
        "summary": report.summary,
        "reused": report.reused,
        "checked": report.checked,
    }))?;
    ensure!(bytes.len() <= REPORT_LIMIT, "oversized verification report");
    Ok(bytes)
}

// The verifier has no issuance path. Every invocation calls load exactly once.
fn verify_once(role: &str, blob: &[u8], digest: Option<&str>) -> Result<Vec<u8>> {
    ensure!(blob.len() <= CAPSULE_LIMIT, "oversized capsule");

    let mut current = LATEST;
    let (height, capsule, expect_refusal) = match role {
        "--verify" => {
            ensure!(
                !blob.is_empty() && digest.is_some(),
                "missing verifier input"
            );
            (LATEST.height, Some(blob), false)
        }
        "--no-pin" => {
            ensure!(!blob.is_empty() && digest.is_none(), "invalid no-pin input");
            (LATEST.height, Some(blob), false)
        }
        "--cold" => {
            ensure!(blob.is_empty() && digest.is_none(), "invalid cold input");
            (LATEST.height, None, false)
        }
        "--older" => {
            ensure!(
                !blob.is_empty() && digest.is_some(),
                "missing rollback input"
            );
            (CHECKPOINT, Some(blob), true)
        }
        "--wrong-tip" => {
            ensure!(
                !blob.is_empty() && digest.is_some(),
                "missing tip test input"
            );
            current.tip = LATEST.genesis;
            (LATEST.height, Some(blob), true)
        }
        _ => bail!("unknown verifier role"),
    };

    if let Some(pin) = digest {
        ensure!(valid_digest(pin), "invalid digest argument");
    }

    let rows = fixture_rows(height)?;
    let result = load(SETTINGS, rows, &current, VERIFY_NOW, capsule, digest);
    if expect_refusal {
        ensure!(result.is_err(), "invalid current ledger was accepted");
        return Ok(REFUSED.to_vec());
    }
    encode_report(result?)
}

fn issuer_child() -> Result<()> {
    let (blob, _) = trusted_issue()?;
    bounded_write(&blob, CAPSULE_LIMIT)
}

fn verifier_child(role: &str, digest: Option<&str>) -> Result<()> {
    let blob = bounded_read(io::stdin().lock(), CAPSULE_LIMIT)?;
    let report = verify_once(role, &blob, digest)?;
    bounded_write(&report, REPORT_LIMIT)
}

fn wait_for_child(child: &mut Child) -> Result<()> {
    let started = Instant::now();
    let failure = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                ensure!(status.success(), "child did not exit successfully");
                return Ok(());
            }
            Ok(None) if started.elapsed() < CHILD_TIMEOUT => {
                thread::sleep(POLL_INTERVAL);
            }
            Ok(None) => break anyhow::anyhow!("child deadline exceeded"),
            Err(error) => break anyhow::Error::from(error).context("child wait failed"),
        }
    };

    // Attempt both operations even if the child exits during the kill race.
    let killed = child.kill();
    let reaped = child.wait();
    reaped.context("failed to reap child")?;
    if let Err(error) = killed {
        return Err(failure.context(format!("child termination failed: {error}")));
    }
    Err(failure)
}

struct ChildOutput {
    pid: u32,
    bytes: Vec<u8>,
}

fn run_child(role: &str, blob: &[u8], digest: Option<&str>) -> Result<ChildOutput> {
    let limit = match role {
        "--issue" => {
            ensure!(blob.is_empty() && digest.is_none(), "invalid issuer input");
            CAPSULE_LIMIT
        }
        "--verify" | "--older" | "--wrong-tip" => {
            ensure!(
                !blob.is_empty() && digest.is_some_and(valid_digest),
                "invalid pinned child input"
            );
            REPORT_LIMIT
        }
        "--no-pin" => {
            ensure!(!blob.is_empty() && digest.is_none(), "invalid no-pin input");
            REPORT_LIMIT
        }
        "--cold" => {
            ensure!(blob.is_empty() && digest.is_none(), "invalid cold input");
            REPORT_LIMIT
        }
        _ => bail!("unknown child role"),
    };
    ensure!(blob.len() <= CAPSULE_LIMIT, "child input exceeds limit");

    // Unnamed private regular files avoid pipe backpressure in both directions.
    // The child also enforces the output cap before writing any bytes.
    let mut input = tempfile::tempfile()?;
    let mut output = tempfile::tempfile()?;
    ensure!(
        input.metadata()?.is_file() && output.metadata()?.is_file(),
        "child transport requires regular files"
    );
    input.write_all(blob)?;
    input.rewind()?;

    let mut command = Command::new(env::current_exe()?);
    command
        .env_clear()
        .arg(role)
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output.try_clone()?))
        .stderr(Stdio::null());
    if let Some(pin) = digest {
        // This argument comes from the coordinator, never from the vault.
        command.arg(pin);
    }

    let mut child = command.spawn()?;
    drop(command);
    let pid = child.id();
    wait_for_child(&mut child)?;
    drop(child);

    ensure!(
        output.metadata()?.len() <= u64::try_from(limit)?,
        "child output exceeds limit"
    );
    output.rewind()?;
    let bytes = bounded_read(output, limit)?;
    ensure!(!bytes.is_empty(), "empty child output");
    Ok(ChildOutput { pid, bytes })
}

fn publish_checked(vault: &Vault, candidate: Vec<u8>) -> Result<String> {
    // The issuer has already exited successfully. Independently replay the
    // trusted embedded prefix before accepting either its bytes or its digest.
    let (reference, trusted_digest) = trusted_issue()?;
    let issuer_digest = format!("{:x}", Sha256::digest(&candidate));
    ensure!(
        candidate == reference && issuer_digest == trusted_digest,
        "independent issuance disagrees"
    );
    vault.publish(&candidate, &trusted_digest)?;

    // No capsule or checkpoint object crosses the subsequent reopen boundary.
    drop(candidate);
    drop(reference);
    drop(issuer_digest);
    Ok(trusted_digest)
}

fn checked_report(bytes: &[u8], reused: u64, checked: usize) -> Result<Value> {
    ensure!(bytes.len() <= REPORT_LIMIT, "oversized child report");
    let report: Value = serde_json::from_slice(bytes)?;
    ensure!(
        report["reused"].as_u64() == Some(reused)
            && report["checked"].as_u64() == Some(u64::try_from(checked)?),
        "unexpected verification counts"
    );
    ensure!(
        report["summary"]["height"].as_u64() == Some(LATEST.height)
            && report["summary"]["tip"].as_str() == Some(LATEST.tip),
        "unexpected verification result"
    );
    ensure!(
        serde_json::to_vec(&report)? == bytes,
        "noncanonical verification report"
    );
    Ok(report)
}

fn coordinator() -> Result<()> {
    let vault = Vault::new()?;

    let ChildOutput {
        pid: issuer_pid,
        bytes: candidate,
    } = run_child("--issue", &[], None)?;
    let trusted_digest = publish_checked(&vault, candidate)?;

    // Reopen the published bytes only after both issuance copies are gone.
    // In particular, never derive a new trusted digest from this read.
    let persisted = vault.read(&trusted_digest)?;
    ensure!(
        !persisted.is_empty() && persisted.len() <= CAPSULE_LIMIT,
        "invalid persisted capsule length"
    );

    let warm = run_child("--verify", &persisted, Some(&trusted_digest))?;
    ensure!(
        warm.pid != issuer_pid && warm.pid != process::id(),
        "expected a fresh verifier process"
    );
    let warm_report = checked_report(&warm.bytes, CHECKPOINT, 18)?;

    let cold = run_child("--cold", &[], None)?;
    let cold_report = checked_report(&cold.bytes, 0, 50)?;
    ensure!(
        serde_json::to_vec(&warm_report["summary"])?
            == serde_json::to_vec(&cold_report["summary"])?,
        "restart summary differs from full replay"
    );

    let unpinned = run_child("--no-pin", &persisted, None)?;
    checked_report(&unpinned.bytes, 0, 50)?;
    ensure!(
        unpinned.bytes == cold.bytes,
        "unpinned candidate differs from full replay"
    );

    // Corrupt the candidate in transit without replacing the immutable file.
    let mut tampered = persisted.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 1;
    let corrupt = run_child("--verify", &tampered, Some(&trusted_digest))?;
    drop(tampered);
    checked_report(&corrupt.bytes, 0, 50)?;
    ensure!(
        corrupt.bytes == cold.bytes,
        "corrupt candidate differs from full replay"
    );

    let older = run_child("--older", &persisted, Some(&trusted_digest))?;
    ensure!(
        older.bytes == REFUSED,
        "older ledger survived the retained latest pin"
    );

    let wrong = run_child("--wrong-tip", &persisted, Some(&trusted_digest))?;
    ensure!(wrong.bytes == REFUSED, "incorrect current tip was accepted");

    let summary = json!({
        "fixture": "store-test/transfers",
        "processes": {
            "coordinator": process::id(),
            "issuer": issuer_pid,
            "verifier": warm.pid,
            "cold": cold.pid,
            "no_pin": unpinned.pid,
            "tampered": corrupt.pid,
            "older": older.pid,
            "wrong_tip": wrong.pid,
        },
        "issued": {
            "height": CHECKPOINT,
            "now": ISSUE_NOW,
            "independent_reissue_equal": true,
            "issuer_exited_before_reopen": true,
            "published_and_reopened": true,
        },
        "verified": {
            "height": LATEST.height,
            "tip": LATEST.tip,
            "now": VERIFY_NOW,
            "reused": warm_report["reused"],
            "checked": warm_report["checked"],
            "cold_reused": cold_report["reused"],
            "cold_checked": cold_report["checked"],
            "summary_bytes_equal": true,
        },
        "checks": {
            "tampered_cold_equal": true,
            "missing_pin_cold_equal": true,
            "older_ledger_refused": true,
            "wrong_current_tip_refused": true,
        },
    });
    let mut output = io::stdout().lock();
    writeln!(output, "{summary}")?;
    output.flush()?;
    Ok(())
}

fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let Some(role) = args.next() else {
        return coordinator();
    };
    let role = role.to_str().context("invalid role")?;
    let argument = args.next();
    ensure!(args.next().is_none(), "unexpected arguments");
    let digest = argument
        .as_deref()
        .map(|value| value.to_str().context("invalid digest argument"))
        .transpose()?;

    match role {
        "--issue" => {
            ensure!(digest.is_none(), "issuer takes no arguments");
            issuer_child()
        }
        "--verify" | "--older" | "--wrong-tip" => {
            ensure!(
                digest.is_some_and(valid_digest),
                "missing independent digest"
            );
            verifier_child(role, digest)
        }
        "--cold" | "--no-pin" => {
            ensure!(digest.is_none(), "unexpected digest argument");
            verifier_child(role, None)
        }
        _ => bail!("unknown role"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("restart demonstration failed");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reopened_checkpoint_matches_full_replay() -> Result<()> {
        let vault = Vault::new()?;
        let candidate = trusted_issue()?.0;
        let pin = publish_checked(&vault, candidate)?;
        let reopened = vault.read(&pin)?;

        let warm = verify_once("--verify", &reopened, Some(&pin))?;
        let cold = verify_once("--cold", &[], None)?;
        let warm = checked_report(&warm, 32, 18)?;
        let cold = checked_report(&cold, 0, 50)?;
        assert_eq!(
            serde_json::to_vec(&warm["summary"])?,
            serde_json::to_vec(&cold["summary"])?
        );
        Ok(())
    }

    #[test]
    fn tampering_missing_pin_and_wrong_pin_force_full_replay() -> Result<()> {
        let (blob, pin) = trusted_issue()?;
        let cold = verify_once("--cold", &[], None)?;
        checked_report(&cold, 0, 50)?;
        assert_eq!(verify_once("--no-pin", &blob, None)?, cold);

        let wrong_pin = "0".repeat(64);
        assert_ne!(wrong_pin, pin);
        assert_eq!(verify_once("--verify", &blob, Some(&wrong_pin))?, cold);

        let mut corrupt = blob;
        let middle = corrupt.len() / 2;
        corrupt[middle] ^= 1;
        assert_eq!(verify_once("--verify", &corrupt, Some(&pin))?, cold);
        corrupt.truncate(middle);
        assert_eq!(verify_once("--verify", &corrupt, Some(&pin))?, cold);
        Ok(())
    }

    #[test]
    fn retained_latest_pin_rejects_rollback_and_wrong_tip() -> Result<()> {
        let (blob, pin) = trusted_issue()?;
        assert_eq!(verify_once("--older", &blob, Some(&pin))?, REFUSED);
        assert_eq!(verify_once("--wrong-tip", &blob, Some(&pin))?, REFUSED);

        let older = fixture_rows(CHECKPOINT)?;
        assert!(load(SETTINGS, older, &LATEST, VERIFY_NOW, None, None).is_err());
        Ok(())
    }

    #[test]
    fn independent_reissue_rejects_modified_issuer_output() -> Result<()> {
        let vault = Vault::new()?;
        let (mut candidate, pin) = trusted_issue()?;
        candidate[0] ^= 1;
        assert!(publish_checked(&vault, candidate).is_err());
        assert!(vault.read(&pin).is_err());
        Ok(())
    }

    #[test]
    fn transport_bounds_and_digest_syntax_are_strict() -> Result<()> {
        assert_eq!(bounded_read(&b"abcd"[..], 4)?, b"abcd");
        assert!(bounded_read(&b"abcde"[..], 4).is_err());
        assert!(valid_digest(&"a".repeat(64)));
        assert!(!valid_digest(&"a".repeat(63)));
        assert!(!valid_digest(&"A".repeat(64)));
        assert!(!valid_digest(&"g".repeat(64)));
        assert!(verify_once("--verify", b"x", None).is_err());
        assert!(verify_once("--cold", b"x", None).is_err());
        assert!(verify_once("--unknown", &[], None).is_err());
        Ok(())
    }
}
