use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(not(unix))]
compile_error!("awl-privacy requires Unix");

mod history;
mod rules;
mod walk;

#[derive(Default)]
pub(crate) struct Summary {
    pub(crate) counts: [u64; 10],
    pub(crate) unchecked: u64,
}

fn path_arg(arg: OsString) -> Result<PathBuf, ()> {
    let text = arg.to_str().ok_or(())?;
    if text.is_empty() || text.starts_with('-') {
        return Err(());
    }
    Ok(PathBuf::from(arg))
}

fn file_arg(arg: OsString) -> Result<PathBuf, ()> {
    // Inspect the original spelling before path components can discard
    // repeated separators, trailing separators or current-directory segments.
    let text = arg.to_str().ok_or(())?;
    if text.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err(());
    }
    path_arg(arg)
}

fn run() -> Result<ExitCode, ()> {
    let mut args = env::args_os().skip(1);
    let root = path_arg(args.next().ok_or(())?)?;
    let mut terms = None;
    let mut allow = None;
    let mut file = None;
    let mut history = None;

    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--terms-file") if terms.is_none() => {
                terms = Some(path_arg(args.next().ok_or(())?)?);
            }
            Some("--allow-file") if allow.is_none() => {
                allow = Some(path_arg(args.next().ok_or(())?)?);
            }
            Some("--history-file") if history.is_none() => {
                history = Some(path_arg(args.next().ok_or(())?)?);
            }
            Some("--file") if file.is_none() => {
                file = Some(file_arg(args.next().ok_or(())?)?);
            }
            _ => return Err(()),
        }
    }

    let summary = walk::scan_with_history(
        &root,
        terms.as_deref(),
        allow.as_deref(),
        file.as_deref(),
        history.as_deref(),
    )?;
    let mut out = io::stdout().lock();
    for (name, count) in rules::NAMES.iter().zip(summary.counts) {
        writeln!(out, "{name} {count}").map_err(|_| ())?;
    }
    writeln!(out, "unchecked {}", summary.unchecked).map_err(|_| ())?;
    out.flush().map_err(|_| ())?;

    if summary.unchecked != 0 || summary.counts.iter().any(|&count| count != 0) {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(()) => {
            let _ = writeln!(io::stderr().lock(), "awl-privacy: scan or report failed");
            ExitCode::from(2)
        }
    }
}
