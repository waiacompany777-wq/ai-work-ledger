use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const FIXTURE_LIMIT: usize = 1_000_000;
const INVENTORY_LIMIT: usize = 4_000_000;
const OVERSIZE_BYTES: u64 = 4_000_001;
const FROZEN_TEST_COUNT: usize = 989;

#[derive(Deserialize)]
struct ReceiptManifest {
    cases: Vec<ReceiptCase>,
    sha256: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct ReceiptCase {
    name: String,
    args: Vec<String>,
    code: i32,
    stdout: String,
    stdout_sha256: String,
}

#[derive(Deserialize)]
struct ParityRow {
    test: String,
    #[serde(rename = "status")]
    _status: String,
    #[serde(rename = "stage")]
    _stage: serde_json::Value,
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > limit as u64 {
        return Err(io::Error::other(format!(
            "{} exceeds {limit} bytes",
            path.display()
        )));
    }

    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other(format!(
            "{} grew beyond {limit} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

fn single_component(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['/', '\\', '\0'])
        && Path::new(name).file_name() == Some(OsStr::new(name))
}

fn check_hash(label: &str, bytes: &[u8], expected: &str, errors: &mut Vec<String>) {
    let actual = format!("{:x}", Sha256::digest(bytes));
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        errors.push(format!("{label}: invalid SHA-256 {expected:?}"));
    } else if actual != expected {
        errors.push(format!(
            "{label}: SHA-256 expected {expected}, got {actual}"
        ));
    }
}

fn load_fixtures(
    root: &Path,
    hashes: &BTreeMap<String, String>,
    manifest_size: usize,
    errors: &mut Vec<String>,
) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    let mut remaining = FIXTURE_LIMIT
        .checked_sub(manifest_size)
        .ok_or_else(|| io::Error::other("fixture manifest exceeds size limit"))?;

    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        match name.to_str() {
            Some("manifest.json") => {}
            Some(name) if hashes.contains_key(name) => {}
            _ => errors.push(format!("unexpected fixture entry {name:?}")),
        }
    }

    if hashes.is_empty() {
        errors.push("fixture SHA-256 inventory is empty".to_owned());
    }

    for (name, expected) in hashes {
        if !single_component(name)
            || matches!(
                name.as_str(),
                "manifest.json" | "oversize.json" | "absent.json" | "absent.bin"
            )
        {
            errors.push(format!("invalid or reserved fixture name {name:?}"));
            continue;
        }

        match read_bounded(&root.join(name), remaining) {
            Ok(bytes) => {
                remaining -= bytes.len();
                check_hash(name, &bytes, expected, errors);
                files.insert(name.clone(), bytes);
            }
            Err(error) => errors.push(format!("fixture {name:?}: {error}")),
        }
    }

    Ok(files)
}

fn validate_args(case: &ReceiptCase, files: &BTreeMap<String, Vec<u8>>) -> Result<bool, String> {
    let [command, action, receipt, options @ ..] = case.args.as_slice() else {
        return Err("missing receipt verify arguments".to_owned());
    };
    if command != "receipt" || action != "verify" {
        return Err(format!("unexpected command {command:?} {action:?}"));
    }

    if !single_component(receipt) || receipt.starts_with('-') {
        return Err(format!("invalid receipt filename {receipt:?}"));
    }

    let oversized = receipt == "oversize.json";
    match receipt.as_str() {
        "oversize.json" if case.name == "oversize" => {}
        "absent.json" if case.name == "missing-receipt" => {}
        _ if files.contains_key(receipt) => {}
        _ => return Err(format!("undeclared receipt input {receipt:?}")),
    }

    if options.len() % 2 != 0 {
        return Err("option without a value".to_owned());
    }

    for pair in options.chunks_exact(2) {
        let flag = pair[0].as_str();
        let value = pair[1].as_str();
        match flag {
            "--genesis" | "--commit" => {
                if value.contains('\0') {
                    return Err(format!("NUL in {flag} value"));
                }
            }
            "--file" | "--salt-file" => {
                if !single_component(value) || value.starts_with('-') {
                    return Err(format!("invalid {flag} filename {value:?}"));
                }
                let intentionally_missing =
                    flag == "--file" && value == "absent.bin" && case.name == "missing-artifact";
                if !intentionally_missing && !files.contains_key(value) {
                    return Err(format!("undeclared {flag} input {value:?}"));
                }
            }
            _ => return Err(format!("unexpected option {flag:?}")),
        }
    }

    Ok(oversized)
}

fn private_copy(
    files: &BTreeMap<String, Vec<u8>>,
    oversized: bool,
) -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("awl-parity-");
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o700));

    let directory = builder.tempdir_in(std::env::temp_dir())?;
    for (name, bytes) in files {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.path().join(name))?;
        file.write_all(bytes)?;
    }

    if oversized {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.path().join("oversize.json"))?;
        let written = io::copy(&mut io::repeat(b' ').take(OVERSIZE_BYTES), &mut file)?;
        if written != OVERSIZE_BYTES {
            return Err(io::Error::other(format!(
                "oversize.json expected {OVERSIZE_BYTES} bytes, wrote {written}"
            )));
        }
        file.flush()?;
    }

    Ok(directory)
}

fn describe_byte(byte: Option<u8>) -> String {
    match byte {
        Some(value) => format!("0x{value:02x}"),
        None => "EOF".to_owned(),
    }
}

// Drain the entire pipe while retaining only the first differing byte.
// This also detects extra bytes after an otherwise exact match.
fn compare_stream(mut stream: impl Read, expected: &[u8]) -> io::Result<Option<String>> {
    let mut buffer = [0_u8; 8192];
    let mut offset = 0_usize;
    let mut first = None;

    loop {
        let count = match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let end = offset
            .checked_add(count)
            .ok_or_else(|| io::Error::other("output length overflow"))?;

        if first.is_none() {
            for (index, &actual) in buffer[..count].iter().enumerate() {
                let position = offset + index;
                let wanted = expected.get(position).copied();
                if wanted != Some(actual) {
                    first = Some((position, wanted, Some(actual)));
                    break;
                }
            }
        }
        offset = end;
    }

    if first.is_none() && offset < expected.len() {
        first = Some((offset, expected.get(offset).copied(), None));
    }

    Ok(first.map(|(position, wanted, actual)| {
        format!(
            "first difference at byte {position}: expected {}, got {} \
             (expected {} bytes, got {offset})",
            describe_byte(wanted),
            describe_byte(actual),
            expected.len()
        )
    }))
}

fn run_case(
    case: &ReceiptCase,
    files: &BTreeMap<String, Vec<u8>>,
    oversized: bool,
    errors: &mut Vec<String>,
) -> io::Result<()> {
    let directory = private_copy(files, oversized)?;
    let root = directory.path();

    let mut child = Command::new(env!("CARGO_BIN_EXE_awl"))
        .args(&case.args)
        .current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("TMPDIR", root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr pipe"))?;

    // Read both pipes concurrently so a full stderr pipe cannot block stdout.
    let (stdout_result, stderr_result) = thread::scope(|scope| {
        let reader = scope.spawn(move || compare_stream(stderr, b""));
        let output = compare_stream(stdout, case.stdout.as_bytes());
        let diagnostic = reader
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stderr reader panicked")));
        (output, diagnostic)
    });

    let status = child.wait();
    for (stream, result) in [("stdout", stdout_result), ("stderr", stderr_result)] {
        match result {
            Ok(None) => {}
            Ok(Some(difference)) => {
                errors.push(format!("{} {stream}: {difference}", case.name));
            }
            Err(error) => {
                errors.push(format!("{} {stream} read failed: {error}", case.name));
            }
        }
    }

    match status {
        Ok(status) if status.code() == Some(case.code) => {}
        Ok(status) => errors.push(format!(
            "{} exit: expected {}, got {status}",
            case.name, case.code
        )),
        Err(error) => errors.push(format!("{} wait failed: {error}", case.name)),
    }

    directory.close()
}

#[test]
fn receipt_verify_matches_frozen_python_oracles() -> io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    if !fs::symlink_metadata(&root)?.is_dir() {
        return Err(io::Error::other("fixture root must be a real directory"));
    }

    let manifest_path = root.join("manifest.json");
    let original = read_bounded(&manifest_path, FIXTURE_LIMIT)?;
    let manifest: ReceiptManifest = serde_json::from_slice(&original).map_err(io::Error::other)?;
    let mut errors = Vec::new();
    let files = load_fixtures(&root, &manifest.sha256, original.len(), &mut errors)?;
    let mut names = BTreeSet::new();

    if manifest.cases.is_empty() {
        errors.push("receipt manifest contains no cases".to_owned());
    }

    for (index, case) in manifest.cases.iter().enumerate() {
        if case.name.trim().is_empty() {
            errors.push(format!("case {index} has an empty name"));
        }
        if !names.insert(case.name.as_str()) {
            errors.push(format!("duplicate case name {:?}", case.name));
        }
        if case.stdout.is_empty() {
            errors.push(format!("{} has an empty stdout oracle", case.name));
        }
        check_hash(
            &format!("{} stdout oracle", case.name),
            case.stdout.as_bytes(),
            &case.stdout_sha256,
            &mut errors,
        );

        let oversized = match validate_args(case, &files) {
            Ok(oversized) => oversized,
            Err(error) => {
                errors.push(format!("{} arguments: {error}", case.name));
                continue;
            }
        };

        if let Err(error) = run_case(case, &files, oversized, &mut errors) {
            errors.push(format!("{} execution: {error}", case.name));
        }
    }

    match read_bounded(&manifest_path, FIXTURE_LIMIT) {
        Ok(current) if current == original => {}
        Ok(_) => errors.push("repository fixture manifest changed during test".to_owned()),
        Err(error) => errors.push(format!("cannot recheck fixture manifest: {error}")),
    }

    assert!(
        errors.is_empty(),
        "{} receipt parity failure(s) across {} cases:\n{}",
        errors.len(),
        manifest.cases.len(),
        errors.join("\n")
    );
    Ok(())
}

fn parity_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../parity")
}

fn frozen_list() -> io::Result<String> {
    let bytes = read_bounded(&parity_root().join("tests.txt"), INVENTORY_LIMIT)?;
    String::from_utf8(bytes).map_err(io::Error::other)
}

fn inventory_errors(frozen: &[&str], listed: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    let mut expected = BTreeSet::new();
    let mut actual = BTreeSet::new();

    for (label, ids, unique) in [
        ("tests.txt", frozen, &mut expected),
        ("manifest.json", listed, &mut actual),
    ] {
        if ids.len() != FROZEN_TEST_COUNT {
            errors.push(format!(
                "{label}: expected {FROZEN_TEST_COUNT} rows, got {}",
                ids.len()
            ));
        }

        for (index, &id) in ids.iter().enumerate() {
            if id.trim().is_empty() {
                errors.push(format!("{label}: empty test ID at row {}", index + 1));
            }
            if !unique.insert(id) {
                errors.push(format!("{label}: duplicate test ID {id:?}"));
            }
        }

        if unique.len() != FROZEN_TEST_COUNT {
            errors.push(format!(
                "{label}: expected {FROZEN_TEST_COUNT} unique IDs, got {}",
                unique.len()
            ));
        }
    }

    for id in expected.difference(&actual) {
        errors.push(format!("manifest.json: missing test ID {id:?}"));
    }
    for id in actual.difference(&expected) {
        errors.push(format!("manifest.json: unexpected test ID {id:?}"));
    }

    errors
}

// This checks the frozen inventory only. Stage and status can evolve independently.
// Inventory membership provides no evidence that a ported test has passed.
#[test]
fn parity_inventory_matches_all_989_frozen_ids() -> io::Result<()> {
    let source = frozen_list()?;
    let frozen: Vec<&str> = source.lines().collect();
    let bytes = read_bounded(&parity_root().join("manifest.json"), INVENTORY_LIMIT)?;
    let rows: Vec<ParityRow> = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    let listed: Vec<&str> = rows.iter().map(|row| row.test.as_str()).collect();

    let errors = inventory_errors(&frozen, &listed);
    assert!(
        errors.is_empty(),
        "{} parity inventory failure(s):\n{}",
        errors.len(),
        errors.join("\n")
    );
    Ok(())
}

#[test]
fn parity_inventory_rejects_duplicate_replacing_another_id() -> io::Result<()> {
    let source = frozen_list()?;
    let frozen: Vec<&str> = source.lines().collect();
    let baseline = inventory_errors(&frozen, &frozen);
    assert!(
        baseline.is_empty(),
        "invalid frozen inventory:\n{}",
        baseline.join("\n")
    );

    let mut altered = frozen.clone();
    let removed = altered[1];
    let duplicated = altered[0];
    assert_ne!(removed, duplicated);
    altered[1] = duplicated;
    assert_eq!(altered.len(), FROZEN_TEST_COUNT);

    let errors = inventory_errors(&frozen, &altered);
    assert!(
        errors.contains(&format!("manifest.json: duplicate test ID {duplicated:?}")),
        "duplicate replacement escaped detection: {errors:?}"
    );
    assert!(
        errors.contains(&format!("manifest.json: missing test ID {removed:?}")),
        "displaced test ID escaped detection: {errors:?}"
    );
    Ok(())
}
