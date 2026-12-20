#![cfg(unix)]

use serde_json::Value;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::{NamedTempFile, tempdir};

fn fixture(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

fn normal(cmd: &mut Command, code: i32) -> Value {
    let output = cmd.output().unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let line = output.stdout.strip_suffix(b"\n").unwrap();
    assert!(!line.contains(&b'\n'));
    serde_json::from_slice(line).unwrap()
}

fn readonly(cmd: &mut Command, diagnostic: &str) {
    let sink = NamedTempFile::new().unwrap();
    let file = File::open(sink.path()).unwrap();
    let output = cmd.stdout(Stdio::from(file)).output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.ends_with(diagnostic.as_bytes()), "{output:?}");
    assert!(fs::read(sink.path()).unwrap().is_empty());
}

fn broken_pipe(cmd: &mut Command) {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = cmd.stdout(Stdio::from(writer)).output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

#[test]
fn guard_output_failure_preserves_candidate() {
    let dir = tempdir().unwrap();
    let local = fixture("fixtures-join/prefix.json");
    let pins = fixture("examples/guard-pins.json");
    let history = fixture("fixtures-join/history.json");
    let witnesses = ["a", "b", "c"].map(|name| {
        let path = dir.path().join(name);
        fs::copy(&history, &path).unwrap();
        path
    });
    let guard = |action: &str, history: &Path, checkpoint: &Path| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_awl-guard"));
        cmd.arg(action)
            .arg(history)
            .arg(checkpoint)
            .args(&witnesses);
        cmd
    };
    let diagnostic = "Guard status output failed.\n";
    assert_eq!(normal(&mut guard("check", &local, &pins), 5)["code"], 5);
    readonly(&mut guard("check", &local, &pins), diagnostic);
    broken_pipe(&mut guard("check", &local, &pins));
    readonly(
        Command::new(env!("CARGO_BIN_EXE_awl-guard")).arg("--help"),
        diagnostic,
    );

    let reference = dir.path().join("reference.json");
    let status = normal(guard("recover", &local, &pins).arg(&reference), 0);
    assert_eq!(status["ok"], true);
    let updated = dir.path().join("updated-pins.json");
    fs::write(
        &updated,
        serde_json::to_vec(&status["proposed_pins"]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        normal(&mut guard("check", &reference, &updated), 3)["code"],
        3
    );

    let candidate = dir.path().join("candidate.json");
    readonly(guard("recover", &local, &pins).arg(&candidate), diagnostic);
    let bytes = fs::read(&candidate).unwrap();
    assert_eq!(bytes, fs::read(&reference).unwrap());
    let mut expected: Value = serde_json::from_slice(&fs::read(&history).unwrap()).unwrap();
    expected.as_object_mut().unwrap().remove("work_id");
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);

    let interrupted = dir.path().join("interrupted.json");
    broken_pipe(guard("recover", &local, &pins).arg(&interrupted));
    assert_eq!(fs::read(&interrupted).unwrap(), bytes);
}

#[test]
fn view_reports_output_failure() {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_awl-view"));
    cmd.arg(fixture("fixtures-join/prefix.json"))
        .arg(fixture("examples/guard-pins.json"))
        .arg(fixture("examples/pending-attest.json"))
        .arg("34bb04e04a29c5d4e9563c848d2989e7d4246b58");
    let snapshot = normal(&mut cmd, 0);
    assert_eq!(snapshot["ok"], true);
    assert_eq!(snapshot["pending_count"], 1);
    assert_eq!(snapshot["reputation"]["external_pass"], 1);
    readonly(&mut cmd, "Snapshot output failed.\n");
    broken_pipe(&mut cmd);
}
