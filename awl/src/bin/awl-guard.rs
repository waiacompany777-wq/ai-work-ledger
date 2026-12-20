#[path = "guard/report.rs"]
mod report;
#[cfg(not(unix))]
compile_error!("awl-guard requires Unix file identity and permission semantics");

#[path = "guard/data.rs"]
mod data;
#[path = "guard/delta.rs"]
mod delta;
#[path = "guard/process.rs"]
mod process;
#[path = "guard/proof.rs"]
mod proof;

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "\
Usage:
  awl-guard check LOCAL PINS W1 W2 W3
  awl-guard recover LOCAL PINS W1 W2 W3 NEW
  awl-guard --help

Use five distinct regular input files in a trusted private lab.
All three witnesses must agree. A matching snapshot cannot establish freshness.
Recovery writes a separate, untrusted candidate to a new file only.
Existing histories and pins are never updated.
If recovery is output_uncertain, a partial file may exist. Do not use it.

Exit codes:
  0  Candidate written, or help requested
  1  Invalid local history or pins, candidate output failure, or status output failure
  2  Invalid usage
  3  Snapshot match, freshness unknown
  5  Verified strict extension available
  6  Local history ahead or divergent
  7  Witness veto, duplicate input, or incomplete verification

Guard status is one JSON object on stdout. Help and diagnostics use stderr.";

#[derive(Default)]
struct Status {
    local_verified: bool,
    unanimous: bool,
    received_blocks: u64,
    proposed_pins: Option<Value>,
}

impl Status {
    fn finish(self, code: u8, chain_relation: &str, recovery: &str) -> ExitCode {
        let result = json!({
            "code": code,
            "ok": code == 0 && recovery == "candidate_written"
                && self.proposed_pins.is_some(),
            "local_validation": if self.local_verified { "verified" } else { "unknown" },
            "witnesses": if self.unanimous { "unanimous" } else { "unknown" },
            "chain_relation": chain_relation,
            "recovery": recovery,
            "freshness": "unknown",
            "authorization": false,
            "finality": "none",
            "received_blocks": self.received_blocks,
            "proposed_pins": self.proposed_pins,
        });

        if report::emit(format!("{result}\n").as_bytes()).is_err() {
            let _ = writeln!(io::stderr().lock(), "Guard status output failed.");
            return ExitCode::FAILURE;
        }

        ExitCode::from(code)
    }

    fn unknown(self, code: u8) -> ExitCode {
        self.finish(code, "unknown", "unknown")
    }
}

fn local_snapshot(local_path: &Path, pins_path: &Path) -> Result<(Value, Value, u64)> {
    let now = data::now()?;
    let local = data::load(local_path, now)?;
    let pins = data::read(pins_path)?;
    data::validate_pins(&pins)?;
    let head = data::head(&local, now)?;
    ensure!(data::pins(&head) == pins, "local checkpoint mismatch");
    Ok((local, pins, now))
}

fn guard(
    local_path: &Path,
    pins_path: &Path,
    witnesses: [&Path; 3],
    output: Option<&Path>,
) -> ExitCode {
    let mut status = Status::default();

    // Distinguish a duplicate local/pins pair from an unavailable local input.
    if data::distinct(&[local_path, pins_path]).is_err() {
        let code = if data::distinct(&[local_path]).is_ok() && data::distinct(&[pins_path]).is_ok()
        {
            7
        } else {
            1
        };
        return status.unknown(code);
    }

    let Ok((local, pins, now)) = local_snapshot(local_path, pins_path) else {
        return status.unknown(1);
    };
    status.local_verified = true;

    let inputs = [
        local_path,
        pins_path,
        witnesses[0],
        witnesses[1],
        witnesses[2],
    ];
    if data::distinct(&inputs).is_err() {
        return status.unknown(7);
    }

    let Ok((head, anchor, pages)) = process::exchange(&witnesses, &pins) else {
        return status.unknown(7);
    };
    status.unanimous = true;

    let Ok(classification) = delta::classify(&local, &head, &anchor, &pages, now) else {
        return status.unknown(7);
    };

    match classification {
        ("snapshot_match", None) => status.finish(3, "snapshot_match", "none"),
        ("local_ahead", None) => status.finish(6, "local_ahead", "refused"),
        ("divergent", None) => status.finish(6, "divergent", "refused"),
        ("local_behind", Some(candidate)) => {
            let Some(missing) = head["height"]
                .as_u64()
                .zip(pins["height"].as_u64())
                .and_then(|(remote, local)| remote.checked_sub(local))
                .filter(|count| (1..=1024).contains(count))
            else {
                return status.unknown(7);
            };
            status.received_blocks = missing;

            let Some(path) = output else {
                return status.finish(5, "local_behind", "candidate_possible");
            };

            let proposed = data::pins(&head);
            if data::write_new(path, &candidate).is_err() {
                let _ = writeln!(
                    io::stderr().lock(),
                    "output_uncertain: a partial candidate file may exist. Do not use it."
                );
                return status.finish(1, "local_behind", "output_uncertain");
            }

            status.proposed_pins = Some(proposed);
            status.finish(0, "local_behind", "candidate_written")
        }
        // An unexpected relation or candidate pairing cannot authorize a write.
        _ => status.unknown(7),
    }
}

fn worker(args: &[OsString]) -> ExitCode {
    let [slot, path] = args else {
        return ExitCode::from(2);
    };
    let slot = match slot.to_str() {
        Some("0") => 0,
        Some("1") => 1,
        Some("2") => 2,
        _ => return ExitCode::from(2),
    };

    match process::witness(slot, Path::new(path)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn usage(code: u8) -> ExitCode {
    let _ = writeln!(io::stderr().lock(), "{HELP}");
    Status::default().unknown(code)
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    match args.as_slice() {
        // Worker stdout belongs exclusively to the bootstrap and reply protocol.
        [command, rest @ ..] if command == "__witness" => worker(rest),
        [command] if command == "--help" || command == "-h" => usage(0),
        [command, local, pins, w1, w2, w3] if command == "check" => guard(
            Path::new(local),
            Path::new(pins),
            [Path::new(w1), Path::new(w2), Path::new(w3)],
            None,
        ),
        [command, local, pins, w1, w2, w3, output] if command == "recover" => guard(
            Path::new(local),
            Path::new(pins),
            [Path::new(w1), Path::new(w2), Path::new(w3)],
            Some(Path::new(output)),
        ),
        _ => usage(2),
    }
}
#[cfg(test)]
#[path = "guard/suite.rs"]
mod suite;
