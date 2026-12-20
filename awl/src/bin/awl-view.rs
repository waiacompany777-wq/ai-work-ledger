#[path = "guard/report.rs"]
mod report;
#[cfg(not(unix))]
compile_error!("awl-view requires Unix file identity semantics");

#[allow(dead_code)]
#[path = "guard/data.rs"]
mod data;

use anyhow::{Context, Result, ensure};
use awl::{ledger, wire};
use serde_json::{Value, json};
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

fn snapshot_line(
    history_path: &Path,
    pins_path: &Path,
    pending_path: &Path,
    address: &OsStr,
) -> Result<Vec<u8>> {
    let address = address.to_str().context("invalid address encoding")?;
    ensure!(
        address.len() == 40
            && address
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid address"
    );
    data::distinct(&[history_path, pins_path, pending_path])?;
    let now = data::now()?;
    let history = data::load(history_path, now)?;
    let pins = data::read(pins_path)?;
    data::validate_pins(&pins)?;
    let head = data::head(&history, now)?;
    ensure!(data::pins(&head) == pins, "snapshot mismatch");

    let queue = data::read(pending_path)?;
    let pending = queue.as_array().context("expected pending array")?;
    ensure!(pending.len() <= 128, "too many pending records");
    ensure!(
        pending.iter().all(Value::is_object),
        "invalid pending record"
    );
    let meta = history.get("ledger").context("missing ledger metadata")?;
    let blocks = history
        .get("blocks")
        .and_then(Value::as_array)
        .context("invalid block list")?;
    let view = ledger::snapshot_view(meta, blocks, pending, address, now)?;
    let account = view.get("account").context("missing account")?;
    let reputation = view.get("reputation").context("missing reputation")?;
    let result = json!({
        "ok": true,
        "snapshot": pins,
        "address": address,
        "pending_count": pending.len(),
        "account": account,
        "reputation": reputation,
        "freshness": "unknown",
        "authorization": false,
        "finality": "none",
    });
    let mut line: Vec<u8> = wire::canonical(&result).into();
    line.push(b'\n');
    Ok(line)
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let [history, pins, pending, address] = args.as_slice() else {
        let _ = writeln!(
            io::stderr().lock(),
            "Usage: awl-view HISTORY PINS PENDING ADDRESS"
        );
        return ExitCode::from(2);
    };

    let Ok(line) = snapshot_line(
        Path::new(history),
        Path::new(pins),
        Path::new(pending),
        address,
    ) else {
        let _ = writeln!(io::stderr().lock(), "Snapshot validation failed.");
        return ExitCode::FAILURE;
    };

    if report::emit(&line).is_err() {
        let _ = writeln!(io::stderr().lock(), "Snapshot output failed.");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
