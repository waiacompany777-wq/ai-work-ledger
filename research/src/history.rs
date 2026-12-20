use super::*;

const JOBS: usize = 12;

fn identities(pair: &Value, watchers: &Value) -> Result<Keys> {
    let pubs = keys(pair)?;
    keys(watchers)?;
    for i in 0..2 {
        ensure!(
            watchers[i] != pair[0] && watchers[i] != pair[1],
            "observer overlaps peer"
        );
    }
    Ok(pubs)
}

fn seal(c: &Value) -> Result<Value> {
    fields(c, &["op", "watchers", "records"])?;
    let Some(records) = c["records"].as_array() else {
        bail!("expected records")
    };
    ensure!((1..=JOBS).contains(&records.len()), "invalid record count");

    let (key, role, pair) = vault::ready()?;
    let watchers = &c["watchers"];
    identities(&pair, watchers)?;
    ensure!(
        role < 2 && pair[role] == vault::public(&key)?,
        "wrong local key"
    );

    let mut hashes = Vec::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        let job = super::observe::validate(&pair, watchers, record)?;
        ensure!(job == index, "noncontiguous record sequence");
        hashes.push(digest(record)?);
    }

    sign(
        &key,
        json!({
            "scope": "heads.v3",
            "role": role,
            "pair": pair,
            "watchers": watchers,
            "hashes": hashes
        }),
    )
}

fn manifest<'a>(
    packet: &'a Value,
    signer: &PKey<Public>,
    role: usize,
    pair: &Value,
    watchers: &Value,
) -> Result<&'a [Value]> {
    let body = verify(packet, signer)?;
    fields(body, &["scope", "role", "pair", "watchers", "hashes"])?;
    ensure!(
        body["scope"] == "heads.v3"
            && number(&body["role"], 0, 1)? as usize == role
            && &body["pair"] == pair
            && &body["watchers"] == watchers,
        "wrong manifest context"
    );

    let Some(hashes) = body["hashes"].as_array() else {
        bail!("expected hashes")
    };
    ensure!(
        (1..=JOBS).contains(&hashes.len()),
        "invalid manifest length"
    );
    for hash in hashes {
        hex_text(hash, 64, 64)?;
    }
    Ok(hashes)
}

fn compare(c: &Value) -> Result<Value> {
    fields(
        c,
        &[
            "op", "pair", "watchers", "role", "anchor", "head", "records",
        ],
    )?;
    let pair = &c["pair"];
    let watchers = &c["watchers"];
    let role = number(&c["role"], 0, 1)? as usize;
    let pubs = identities(pair, watchers)?;
    let signer = &pubs[role];
    let anchor = manifest(&c["anchor"], signer, role, pair, watchers)?;
    let head = manifest(&c["head"], signer, role, pair, watchers)?;

    let Some(records) = c["records"].as_array() else {
        bail!("expected records")
    };
    ensure!(records.len() <= head.len(), "too many records");
    let mut present = BTreeSet::new();
    for record in records {
        let job = super::observe::validate(pair, watchers, record)?;
        ensure!(present.insert(job), "duplicate job");
        let hash = digest(record)?;
        ensure!(
            head.get(job).and_then(Value::as_str) == Some(hash.as_str()),
            "record outside head or hash mismatch"
        );
    }

    let missing: Vec<usize> = (0..head.len())
        .filter(|job| !present.contains(job))
        .collect();
    let state = if anchor.iter().zip(head).any(|(a, b)| a != b) {
        "fork"
    } else if head.len() < anchor.len() {
        "rollback"
    } else if !missing.is_empty() {
        "missing"
    } else if head.len() < JOBS {
        "partial"
    } else {
        "full"
    };
    Ok(json!({"state": state, "missing": missing}))
}

/// Signed views establish consistency relative to independently pinned evidence.
/// They cannot expose unwitnessed events, establish intent, or guarantee freshness
/// on first contact. The caller must retain expected tasks and receipt digests.
pub(super) fn run(c: &Value) -> Result<Value> {
    match c["op"].as_str() {
        Some("seal") => seal(c),
        Some("compare") => compare(c),
        _ => bail!("unknown history operation"),
    }
}
