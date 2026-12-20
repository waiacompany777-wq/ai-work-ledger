use super::*;

const JOBS: usize = 12;

fn check_evidence(
    c: &Value,
    pair: &Value,
    responder: usize,
    records: Option<&Value>,
) -> Result<()> {
    let head = &c["head"];
    let watchers = &c["watchers"];
    ensure!(
        head["body"]["hashes"]
            .as_array()
            .is_some_and(|hashes| hashes.len() == JOBS),
        "expected full manifest"
    );

    let empty = json!([]);
    let (records, state, expected_missing) = match records {
        Some(records) => {
            ensure!(
                records.as_array().is_some_and(|a| a.len() == JOBS),
                "expected all records"
            );
            (records, "full", Vec::new())
        }
        None => (&empty, "missing", (0..JOBS).collect::<Vec<usize>>()),
    };

    // Enrollment checks the independently retained requests. History checks
    // the exact signed records against the externally pinned manifest.
    let missing = enroll::check(pair, watchers, &c["plan"], records)?;
    ensure!(missing == expected_missing, "unexpected plan coverage");

    let comparison = history::run(&json!({
        "op": "compare",
        "pair": pair,
        "watchers": watchers,
        "role": responder,
        "anchor": head,
        "head": head,
        "records": records
    }))?;
    ensure!(
        comparison == json!({"state": state, "missing": expected_missing}),
        "unexpected history coverage"
    );
    Ok(())
}

fn challenge_body(c: &Value, pair: &Value, requester: usize, nonce: &str) -> Result<Value> {
    Ok(json!({
        "scope": "challenge.v4",
        "role": requester,
        "pair": pair,
        "watchers": c["watchers"],
        "kind": c["kind"],
        "plan": digest(&c["plan"])?,
        "head": digest(&c["head"])?,
        "nonce": nonce
    }))
}

fn check_challenge(c: &Value, pair: &Value, requester: usize, pubs: &Keys) -> Result<()> {
    let body = verify(&c["challenge"], &pubs[requester])?;
    let nonce = hex_text(&body["nonce"], 64, 64)?;
    ensure!(
        body == &challenge_body(c, pair, requester, nonce)?,
        "wrong challenge context"
    );
    Ok(())
}

fn response_body(challenge: &Value, records: &Value, responder: usize) -> Result<Value> {
    // Bind the complete signed challenge and the exact returned array,
    // including record signatures and ordering.
    Ok(json!({
        "scope": "response.v4",
        "role": responder,
        "challenge": digest(challenge)?,
        "records": digest(records)?
    }))
}

/// The caller retains the exact pending challenge, consumes it once, and
/// supplies independent pins. Retrieval establishes availability for this
/// exchange only. It cannot establish storage location or continuous custody.
pub(super) fn run(c: &Value) -> Result<Value> {
    let Some(op) = c["op"].as_str() else {
        bail!("expected recall operation")
    };
    match op {
        "challenge" => fields(c, &["op", "kind", "watchers", "plan", "head"])?,
        "respond" => fields(
            c,
            &[
                "op",
                "kind",
                "watchers",
                "plan",
                "head",
                "challenge",
                "records",
            ],
        )?,
        "confirm" => {
            fields(
                c,
                &[
                    "op",
                    "kind",
                    "watchers",
                    "plan",
                    "head",
                    "challenge",
                    "response",
                ],
            )?;
            fields(&c["response"], &["records", "seal"])?;
        }
        _ => bail!("unknown recall operation"),
    }
    ensure!(
        matches!(c["kind"].as_str(), Some("file" | "sql")),
        "invalid backend"
    );

    let (key, role, pair) = vault::ready()?;
    let pubs = keys(&pair)?;
    ensure!(
        role < 2 && pair[role] == vault::public(&key)?,
        "wrong local key"
    );

    let requester = if op == "respond" { 1 - role } else { role };
    let responder = 1 - requester;

    match op {
        "challenge" => {
            check_evidence(c, &pair, responder, None)?;
            let mut random = [0u8; 32];
            openssl::rand::rand_bytes(&mut random)?;
            let nonce = hex::encode(random);
            sign(&key, challenge_body(c, &pair, requester, &nonce)?)
        }
        "respond" => {
            check_challenge(c, &pair, requester, &pubs)?;
            let records = &c["records"];
            check_evidence(c, &pair, responder, Some(records))?;
            let seal = sign(&key, response_body(&c["challenge"], records, responder)?)?;
            Ok(json!({"records": records, "seal": seal}))
        }
        "confirm" => {
            check_challenge(c, &pair, requester, &pubs)?;
            let response = &c["response"];
            let records = &response["records"];
            let body = verify(&response["seal"], &pubs[responder])?;
            ensure!(
                body == &response_body(&c["challenge"], records, responder)?,
                "response binding mismatch"
            );
            check_evidence(c, &pair, responder, Some(records))?;
            Ok(json!({"state": "retrievable", "count": JOBS}))
        }
        _ => bail!("unknown recall operation"),
    }
}
