use super::*;

const JOBS: usize = 12;

fn plan_body(pair: &Value, watchers: &Value, requests: &Value, pubs: &Keys) -> Result<Value> {
    let observers = keys(watchers)?;
    for observer in &observers {
        ensure!(
            pubs.iter().all(|key| !observer.public_eq(key)),
            "observer overlaps peer"
        );
    }

    let Some(ordered) = requests.as_array() else {
        bail!("expected requests")
    };
    ensure!(ordered.len() == JOBS, "invalid request count");
    let mut hashes = Vec::with_capacity(JOBS);
    for (job, q) in ordered.iter().enumerate() {
        request(q, pair, pubs)?;
        ensure!(
            number(&q["body"]["job"], 0, 11)? as usize == job,
            "wrong request order"
        );
        hashes.push(digest(&q["body"])?);
    }

    Ok(json!({
        "scope":"plan.v4",
        "pair":pair,
        "watchers":watchers,
        "hashes":hashes
    }))
}

/// Verify both pledges against the independently supplied requests, even
/// when no results have been published. Missing jobs remain unresolved.
pub(super) fn check(
    pair: &Value,
    watchers: &Value,
    plan: &Value,
    records: &Value,
) -> Result<Vec<usize>> {
    fields(plan, &["requests", "signatures"])?;
    let pubs = keys(pair)?;
    let requests = &plan["requests"];
    let expected = plan_body(pair, watchers, requests, &pubs)?;

    let Some(signatures) = plan["signatures"].as_array() else {
        bail!("expected pledges")
    };
    ensure!(signatures.len() == pubs.len(), "invalid pledge count");
    for (packet, key) in signatures.iter().zip(&pubs) {
        ensure!(verify(packet, key)? == &expected, "wrong pledge context");
    }

    let Some(records) = records.as_array() else {
        bail!("expected records")
    };
    ensure!(records.len() <= JOBS, "too many records");
    let mut seen = [false; JOBS];
    for record in records {
        let job = observe::validate(pair, watchers, record)?;
        ensure!(!seen[job], "duplicate job");
        ensure!(
            record["proof"]["request"]["body"] == requests[job]["body"],
            "request differs from plan"
        );
        seen[job] = true;
    }

    Ok((0..JOBS).filter(|&job| !seen[job]).collect())
}

pub(super) fn run(c: &Value) -> Result<Value> {
    match c["op"].as_str() {
        Some("pledge") => {
            fields(c, &["op", "watchers", "requests"])?;
            let (key, role, pair) = vault::ready()?;
            let pubs = keys(&pair)?;
            ensure!(
                role < pubs.len() && pair[role] == vault::public(&key)?,
                "wrong local key"
            );
            let body = plan_body(&pair, &c["watchers"], &c["requests"], &pubs)?;
            sign(&key, body)
        }
        Some("coverage") => {
            fields(c, &["op", "pair", "watchers", "plan", "records"])?;
            let missing = check(&c["pair"], &c["watchers"], &c["plan"], &c["records"])?;
            let state = if missing.is_empty() {
                "covered"
            } else {
                "pending"
            };
            Ok(json!({"state":state,"missing":missing}))
        }
        _ => bail!("unknown enrollment operation"),
    }
}
