use super::*;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::process::{Command, Stdio};

const ROSTER: &str = "roster7.json";
const JOBS: usize = 12;
const LABELS: [&str; 4] = ["ko", "en", "fr", "ja"];

#[cfg(target_os = "macos")]
const NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
const NONBLOCK: i32 = 0x0004;

#[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
const NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", any(target_arch = "arm", target_arch = "aarch64")))]
const NOFOLLOW: i32 = 0x8000;
#[cfg(target_os = "linux")]
const NONBLOCK: i32 = 0x0800;

pub(super) type Texts = [String; JOBS];

pub(super) fn texts() -> Result<Texts> {
    let texts: Texts = serde_json::from_str(include_str!("../texts.json"))?;
    ensure!(
        texts.iter().all(|s| (10..=600).contains(&s.len())),
        "invalid embedded text"
    );
    Ok(texts)
}

pub(super) fn offer_body(role: usize, pair: &Value, texts: &Texts) -> Value {
    let tasks = texts.each_ref().map(|s| hex::encode(sha256(s.as_bytes())));
    let rule = hex::encode(sha256(include_bytes!("correct.rs")));
    json!({
        "scope": "offer.v7",
        "role": role,
        "pair": pair,
        "tasks": tasks,
        "rule": rule
    })
}

pub(super) fn validate_plan(
    plan: &Value,
    pair: &Value,
    pubs: &Keys,
    texts: &Texts,
) -> Result<String> {
    let Some(offers) = plan.as_array() else {
        bail!("expected plan array")
    };
    ensure!(offers.len() == 2, "invalid plan length");
    for (role, packet) in offers.iter().enumerate() {
        let body = verify(packet, &pubs[role])?;
        ensure!(
            body == &offer_body(role, pair, texts),
            "invalid offer context"
        );
    }
    digest(plan)
}

fn create_exclusive(path: &str) -> Result<File> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW)
        .open(path)?)
}

pub(super) fn read_roster() -> Result<Value> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(ROSTER)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.len() <= LIMIT as u64,
        "invalid roster file"
    );
    let mut raw = Vec::new();
    file.take((LIMIT + 1) as u64).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64 == meta.len(), "roster size changed");
    decode(&raw)
}

fn register(plan: &Value, pair: &Value, pubs: &Keys, texts: &Texts) -> Result<Value> {
    let reference = validate_plan(plan, pair, pubs, texts)?;
    let raw = canonical(plan)?;
    ensure!(
        raw.len() <= LIMIT && raw.is_ascii(),
        "invalid roster encoding"
    );

    let mut file = create_exclusive(ROSTER)?;
    file.write_all(&raw)?;
    file.sync_all()?;
    drop(file);

    let stored = read_roster()?;
    ensure!(&stored == plan, "roster readback mismatch");
    ensure!(
        validate_plan(&stored, pair, pubs, texts)? == reference,
        "roster verification mismatch"
    );
    Ok(json!({"plan": reference}))
}

fn solver(job: usize) -> usize {
    1 - job / (JOBS / 2)
}

fn classify(text: &str) -> Result<&'static str> {
    let mut child = Command::new("./worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let output = (|| -> Result<&'static str> {
        let Some(mut input) = child.stdin.take() else {
            bail!("missing worker stdin")
        };
        input.write_all(text.as_bytes())?;
        drop(input);

        let Some(stdout) = child.stdout.take() else {
            bail!("missing worker stdout")
        };
        let mut raw = Vec::with_capacity(4);
        stdout.take(4).read_to_end(&mut raw)?;
        ensure!(raw.len() == 3 && raw[2] == b'\n', "invalid worker output");
        let label = std::str::from_utf8(&raw[..2])?;
        let Some(valid) = LABELS.into_iter().find(|&s| s == label) else {
            bail!("invalid worker label")
        };
        Ok(valid)
    })();

    if output.is_err() {
        // The child may already have exited. Always reap it in either case.
        let _ = child.kill();
    }
    let status = child.wait()?;
    let label = output?;
    ensure!(status.success(), "worker failed");
    Ok(label)
}

pub(super) fn result_body(job: usize, reference: &str, text: &str, raw: &str) -> Result<Value> {
    ensure!(LABELS.contains(&raw), "invalid raw label");
    let assessment = correct::assess(text, raw)?;
    fields(&assessment, &["decision", "label"])?;
    Ok(json!({
        "scope": "route.v7",
        "role": solver(job),
        "plan": reference,
        "job": job,
        "raw": raw,
        "decision": assessment["decision"],
        "label": assessment["label"]
    }))
}

pub(super) fn validate_result(
    packet: &Value,
    job: usize,
    reference: &str,
    pubs: &Keys,
    texts: &Texts,
) -> Result<()> {
    let body = verify(packet, &pubs[solver(job)])?;
    fields(
        body,
        &["scope", "role", "plan", "job", "raw", "decision", "label"],
    )?;
    let Some(raw) = body["raw"].as_str() else {
        bail!("invalid raw label")
    };
    // Reconstruct from the expected job and pinned plan, including abstentions.
    let expected = result_body(job, reference, &texts[job], raw)?;
    ensure!(body == &expected, "invalid result context or assessment");
    Ok(())
}

fn solve(
    job: usize,
    key: &PKey<Private>,
    role: usize,
    pair: &Value,
    pubs: &Keys,
    texts: &Texts,
) -> Result<Value> {
    ensure!(solver(job) == role, "wrong solver");
    let plan = read_roster()?;
    let reference = validate_plan(&plan, pair, pubs, texts)?;

    journal7::finish(
        job,
        &reference,
        || {
            let raw = classify(&texts[job])?;
            let body = result_body(job, &reference, &texts[job], raw)?;
            sign(key, body)
        },
        |packet| validate_result(packet, job, &reference, pubs, texts),
    )
}

fn check(c: &Value) -> Result<Value> {
    fields(c, &["op", "pair", "plan", "records"])?;
    let pair = &c["pair"];
    let pubs = keys(pair)?;
    let texts = texts()?;
    let reference = validate_plan(&c["plan"], pair, &pubs, &texts)?;
    let Some(records) = c["records"].as_array() else {
        bail!("expected records array")
    };
    ensure!(records.len() <= JOBS, "too many records");

    let mut seen = [false; JOBS];
    for packet in records {
        let job = number(&packet["body"]["job"], 0, (JOBS - 1) as u64)? as usize;
        validate_result(packet, job, &reference, &pubs, &texts)?;
        ensure!(!seen[job], "duplicate job");
        seen[job] = true;
    }

    let missing: Vec<usize> = (0..JOBS).filter(|&job| !seen[job]).collect();
    Ok(json!({"missing": missing}))
}

pub(super) fn run(c: &Value) -> Result<Value> {
    let Some(op) = c["op"].as_str() else {
        bail!("missing operation")
    };
    match op {
        "v7_offer" => fields(c, &["op"])?,
        "v7_register" => fields(c, &["op", "plan"])?,
        "v7_solve" => fields(c, &["op", "job"])?,
        "v7_check" => return check(c),
        _ => bail!("unknown operation"),
    }

    let (key, role, pair) = ready7()?;
    let pubs = keys(&pair)?;
    ensure!(
        role < 2 && pair[role] == vault::public(&key)?,
        "wrong local key"
    );
    let texts = texts()?;

    match op {
        "v7_offer" => sign(&key, offer_body(role, &pair, &texts)),
        "v7_register" => register(&c["plan"], &pair, &pubs, &texts),
        "v7_solve" => {
            let job = number(&c["job"], 0, (JOBS - 1) as u64)? as usize;
            solve(job, &key, role, &pair, &pubs, &texts)
        }
        _ => bail!("unknown operation"),
    }
}
pub(super) fn ready7() -> Result<(PKey<Private>, usize, Value)> {
    use std::fs::TryLockError;
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut backoff = Duration::from_millis(2);
    loop {
        match vault::ready() {
            Err(err)
                if matches!(
                    err.downcast_ref::<TryLockError>(),
                    Some(TryLockError::WouldBlock)
                ) =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(err);
                }
                std::thread::sleep(backoff.min(remaining));
                if Instant::now() >= deadline {
                    return Err(err);
                }
                backoff = (backoff * 2).min(Duration::from_millis(20));
            }
            result => return result,
        }
    }
}
