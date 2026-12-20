#[allow(dead_code)]
#[path = "guard/data.rs"]
mod data;
#[path = "correction/notice.rs"]
mod notice;
#[path = "guard/report.rs"]
mod report;
#[path = "correction/state.rs"]
mod state;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
Usage:
  awl-correction init HISTORY PINS PENDING NEW
  awl-correction check STATE NOTICE
  awl-correction queue STATE NOTICE NEW
  awl-correction block STATE NOTICE BLOCK NEW";

type Response = (u8, Value);

enum Operation<'a> {
    Check,
    Queue(&'a Path),
    Block(&'a Path, &'a Path),
}

struct Observation {
    status: Value,
    assessment: Value,
    code: u8,
}

fn assessment_code(assessment: &Value) -> Result<u8> {
    let correction = assessment["correction"]
        .as_str()
        .context("missing correction assessment")?;
    let floor = assessment["floor"]
        .as_str()
        .context("missing floor assessment")?;

    let code = match correction {
        "confirmed_exact" => 0,
        "confirmed_equivalent" | "none" => 3,
        "pending_exact" | "pending_equivalent" | "absent_valid" => 4,
        "nonce_conflict" => 6,
        "absent_inapplicable" | "capacity" => 7,
        _ => bail!("invalid correction assessment"),
    };

    match floor {
        "conflict" => Ok(6),
        "gap" if code != 6 => Ok(5),
        "none" | "covered" | "gap" => Ok(code),
        _ => bail!("invalid floor assessment"),
    }
}

impl Observation {
    fn inspect(state: &Value, notice: &Value, now: u64) -> Result<Self> {
        let status = state::validate(state, now)?;
        let assessment = notice::assess(state, notice, now)?;
        let code = assessment_code(&assessment)?;
        Ok(Self {
            status,
            assessment,
            code,
        })
    }

    fn response(self, action: &str, written: bool) -> Response {
        let body = json!({
            "code": self.code,
            "action": action,
            "written": written,
            "correction": self.assessment["correction"],
            "floor": self.assessment["floor"],
            "revoked": self.assessment["revoked"],
            "status": self.status,
            "freshness": "unknown",
            "authorization": false,
            "finality": "none",
            "deliver": "blocked"
        });
        (self.code, body)
    }

    fn refuse_candidate(mut self, candidate: &Self) -> Response {
        // The candidate was never adopted. Keep every observation tied to
        // the original state, including a floor gap that remains unresolved.
        self.code = 6;
        let (code, mut body) = self.response("refused", false);
        body["error"] = json!(match (
            candidate.assessment["floor"] == "conflict",
            candidate.assessment["correction"] == "nonce_conflict",
        ) {
            (true, true) => "candidate_refused_floor_and_nonce_conflict",
            (true, false) => "candidate_refused_floor_conflict",
            (false, true) => "candidate_refused_nonce_conflict",
            (false, false) => "candidate_refused_conflict",
        });
        (code, body)
    }
}

fn failure(code: u8, error: &str) -> Response {
    let observation = Observation {
        status: Value::Null,
        assessment: json!({
            "correction": "unknown",
            "floor": "unknown",
            "revoked": null
        }),
        code,
    };
    let (code, mut body) = observation.response("error", false);
    body["error"] = json!(error);
    (code, body)
}

fn initialize(history: &Path, pins: &Path, pending: &Path, output: &Path) -> Result<Response> {
    data::distinct(&[history, pins, pending])?;
    let now = data::now()?;
    let candidate = state::init(history, pins, pending, now)?;
    let status = state::validate(&candidate, now)?;
    state::save(output, &candidate, now)?;

    let observation = Observation {
        status,
        assessment: json!({
            "correction": "none",
            "floor": "none",
            "revoked": null
        }),
        code: 3,
    };
    Ok(observation.response("initialized", true))
}

fn inspect_extension_conflict(
    current: &Value,
    block: &Value,
    notice: &Value,
    now: u64,
) -> Result<Option<Observation>> {
    // A competing spend can invalidate the existing queue before append
    // returns a candidate. Replay the extension without that queue solely
    // to diagnose a notice conflict. This probe must never be saved.
    let pending = current["pending"]
        .as_array()
        .context("invalid pending queue")?;
    if pending.is_empty() {
        return Ok(None);
    }

    let mut probe = current.clone();
    probe["pending"] = json!([]);
    state::validate(&probe, now)?;
    let Some(extension) = state::append(&probe, block, now)? else {
        return Ok(None);
    };
    let observation = Observation::inspect(&extension, notice, now)?;
    Ok((observation.code == 6).then_some(observation))
}

fn operate(state_path: &Path, notice_path: &Path, operation: Operation<'_>) -> Result<Response> {
    match &operation {
        Operation::Block(block_path, _) => {
            data::distinct(&[state_path, notice_path, *block_path])?;
        }
        Operation::Check | Operation::Queue(_) => {
            data::distinct(&[state_path, notice_path])?;
        }
    }

    let now = data::now()?;
    let current = data::read(state_path)?;
    let notice = data::read(notice_path)?;
    let before = Observation::inspect(&current, &notice, now)?;

    if before.code == 6 {
        return Ok(before.response("refused", false));
    }

    let (candidate, output, action) = match operation {
        Operation::Check => return Ok(before.response("checked", false)),
        Operation::Queue(output) => {
            if before.assessment["correction"] != "absent_valid" {
                return Ok(before.response("unchanged", false));
            }

            let record = notice
                .get("record")
                .filter(|record| record.is_object())
                .context("missing correction record")?;
            let mut candidate = current.clone();
            let pending = candidate["pending"]
                .as_array_mut()
                .context("invalid pending queue")?;
            pending.push(record.clone());
            ensure!(state::capacity(pending), "pending capacity exceeded");
            (candidate, output, "queued")
        }
        Operation::Block(block_path, output) => {
            let block = data::read(block_path)?;
            let candidate = match state::append(&current, &block, now) {
                Ok(Some(candidate)) => candidate,
                Ok(None) => return Ok(before.response("duplicate", false)),
                Err(error) => {
                    if let Some(conflict) =
                        inspect_extension_conflict(&current, &block, &notice, now)?
                    {
                        return Ok(before.refuse_candidate(&conflict));
                    }
                    return Err(error);
                }
            };
            (candidate, output, "extended")
        }
    };

    let after = Observation::inspect(&candidate, &notice, now)?;
    if after.code == 6 {
        return Ok(before.refuse_candidate(&after));
    }

    if action == "queued" {
        ensure!(
            after.assessment["correction"] == "pending_exact",
            "queued correction was not preserved"
        );
    }

    state::save(output, &candidate, now)?;
    Ok(after.response(action, true))
}

fn run(args: &[OsString]) -> Result<Response> {
    match args {
        [command, history, pins, pending, output] if command == "init" => initialize(
            Path::new(history),
            Path::new(pins),
            Path::new(pending),
            Path::new(output),
        ),
        [command, state, notice] if command == "check" => {
            operate(Path::new(state), Path::new(notice), Operation::Check)
        }
        [command, state, notice, output] if command == "queue" => operate(
            Path::new(state),
            Path::new(notice),
            Operation::Queue(Path::new(output)),
        ),
        [command, state, notice, block, output] if command == "block" => operate(
            Path::new(state),
            Path::new(notice),
            Operation::Block(Path::new(block), Path::new(output)),
        ),
        _ => {
            let _ = writeln!(io::stderr().lock(), "{USAGE}");
            Ok(failure(2, "invalid arguments"))
        }
    }
}

fn main() -> ExitCode {
    // One extra argument is sufficient to reject every oversized invocation.
    let args: Vec<OsString> = env::args_os().skip(1).take(6).collect();
    let (code, body) = match run(&args) {
        Ok(response) => response,
        Err(_) => failure(1, "input, validation, or storage failure"),
    };

    let mut line = match serde_json::to_vec(&body) {
        Ok(bytes) => bytes,
        Err(_) => return ExitCode::FAILURE,
    };
    line.push(b'\n');

    match report::emit(&line) {
        Ok(()) => ExitCode::from(code),
        Err(_) => ExitCode::FAILURE,
    }
}
