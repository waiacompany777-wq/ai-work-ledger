use super::{data, inbox, wait};
use anyhow::{Context, Result, bail, ensure};
use awl::wire;
use serde_json::{Value, json};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const HELD_LIMIT: usize = 16;

fn checked_bytes(doc: &Value) -> Result<Vec<u8>> {
    let bytes = wire::canonical(doc);
    ensure!(
        bytes.len() <= data::STATE_LIMIT,
        data::StateLimit("vault exceeds byte limit")
    );
    Ok(bytes)
}

fn detach(mut doc: Value) -> Result<(Value, Vec<Value>)> {
    let fields = doc.as_object_mut().context("invalid vault state")?;
    let Some(Value::Array(archive)) = fields.remove("archive") else {
        bail!("invalid archive list");
    };
    if fields
        .get("held")
        .and_then(Value::as_array)
        .context("invalid held list")?
        .is_empty()
    {
        fields.remove("held");
        doc["v"] = json!(1);
    } else {
        doc["v"] = json!(2);
    }
    Ok((doc, archive))
}

fn split_vault(doc: &Value) -> Result<(Value, Vec<Value>)> {
    data::fields(doc, &["v", "history", "pending", "pins", "held", "archive"])?;
    let version = doc["v"].as_u64().context("invalid vault version")?;
    ensure!(matches!(version, 3 | 4), "invalid vault version");

    let held = doc["held"].as_array().context("invalid held list")?;
    let archive = doc["archive"].as_array().context("invalid archive list")?;
    ensure!(!archive.is_empty(), "empty archive");
    ensure!(held.len() <= HELD_LIMIT, "held capacity exceeded");

    // Legacy eligibility determines the only valid archived format.
    // Signature, identity and terminal checks remain mandatory in partition.
    ensure!(
        wait::legacy(held, archive)? == (version == 3),
        "invalid or nonminimal vault version"
    );

    detach(doc.clone())
}

pub(super) fn partition(mut core: Value, mut archive: Vec<Value>) -> Result<(Value, Vec<Value>)> {
    let mut held = match core["v"].as_u64() {
        Some(1) => Vec::new(),
        Some(2) => core["held"]
            .as_array()
            .context("invalid held list")?
            .clone(),
        _ => bail!("invalid core version"),
    };

    wait::partition(&core, &mut held, &mut archive)?;

    if held.is_empty() {
        core.as_object_mut()
            .context("invalid core state")?
            .remove("held");
        core["v"] = json!(1);
    } else {
        core["v"] = json!(2);
        core["held"] = Value::Array(held);
    }
    Ok((core, archive))
}

fn join(mut core: Value, archive: Vec<Value>) -> Result<Value> {
    if archive.is_empty() {
        return Ok(core);
    }

    ensure!(core.get("archive").is_none(), "unexpected core archive");
    match core["v"].as_u64() {
        Some(1) => {
            ensure!(core.get("held").is_none(), "unexpected core held list");
            core["held"] = Value::Array(Vec::new());
        }
        Some(2) => {
            let held = core["held"].as_array().context("invalid held list")?;
            ensure!(
                (1..=HELD_LIMIT).contains(&held.len()),
                "invalid held record count"
            );
        }
        _ => bail!("invalid core version"),
    }

    let held = core["held"].as_array().context("invalid held list")?;
    core["v"] = if wait::legacy(held, &archive)? {
        json!(3)
    } else {
        json!(4)
    };
    core["archive"] = Value::Array(archive);
    Ok(core)
}

fn checked_join(core: Value, archive: Vec<Value>) -> Result<Value> {
    let doc = join(core, archive)?;
    checked_bytes(&doc)?;
    Ok(doc)
}

// The caller has validated the stored generation. Only legacy v2 needs
// a derived partition before a query or mutation.
pub(super) fn view(doc: &Value) -> Result<(Value, Vec<Value>)> {
    match doc["v"].as_u64() {
        Some(1) => Ok((doc.clone(), Vec::new())),
        Some(2) => partition(doc.clone(), Vec::new()),
        Some(3 | 4) => split_vault(doc),
        _ => bail!("invalid state version"),
    }
}

fn checked_vault(doc: &Value, now: u64) -> Result<(Value, Vec<u8>)> {
    // Bound the entire generation before replay or archive authentication.
    let bytes = checked_bytes(doc)?;
    let (core, archive) = split_vault(doc)?;
    let parsed = wire::parse_peer_state(&bytes).context("invalid canonical vault state")?;
    ensure!(&parsed == doc, "canonical vault round trip failed");

    let status = inbox::validate(&core, now)?;

    // Both settlement and partition must already be fixed points on restore.
    let (core, archive) = partition(core, archive)?;
    ensure!(&join(core, archive)? == doc, "unsettled vault state");
    Ok((status, bytes))
}

pub(crate) fn validate(doc: &Value, now: u64) -> Result<Value> {
    match doc["v"].as_u64() {
        Some(1 | 2) => inbox::validate(doc, now),
        Some(3 | 4) => Ok(checked_vault(doc, now)?.0),
        _ => bail!("invalid state version"),
    }
}

pub(crate) fn save(path: &Path, doc: &Value, now: u64) -> Result<()> {
    match doc["v"].as_u64() {
        Some(1 | 2) => inbox::save(path, doc, now),
        Some(3 | 4) => {
            let (_, bytes) = checked_vault(doc, now)?;
            ensure!(bytes.len() <= data::LIMIT, "single file exceeds byte limit");
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        }
        _ => bail!("invalid state version"),
    }
}

pub(crate) fn query(doc: &Value, now: u64) -> Result<Value> {
    let (core, _) = view(doc)?;
    inbox::query(&core, now)
}

pub(crate) fn quarantine(doc: &Value, _now: u64) -> Result<Value> {
    let (_, archive) = view(doc)?;
    let records: Vec<String> = archive.iter().map(wire::id).collect();
    Ok(json!({
        "count": records.len(),
        "records": records
    }))
}

pub(super) fn admit(
    core: &Value,
    archive: &[Value],
    req: &Value,
    peer: Option<&str>,
    now: u64,
) -> Result<(Option<Value>, Value)> {
    admit_with(core, archive, req, peer, now, inbox::apply)
}

type Apply = fn(&Value, &Value, Option<&str>, u64, Option<bool>) -> Result<(Option<Value>, Value)>;

pub(crate) fn admit_with(
    core: &Value,
    archive: &[Value],
    req: &Value,
    peer: Option<&str>,
    now: u64,
    apply: Apply,
) -> Result<(Option<Value>, Value)> {
    let op = req["op"].as_str().context("invalid operation")?;
    let mut occupied = None;

    if matches!(op, "record" | "submit") {
        data::fields(req, &["op", "record"])?;
        let incoming = &req["record"];
        if !archive.is_empty() {
            match wait::archived(core, archive, incoming)? {
                wait::ArchiveMatch::Free => {}
                wait::ArchiveMatch::Duplicate(outcome) => {
                    return Ok((
                        None,
                        json!({
                            "outcome": outcome,
                            "id": wire::id(incoming)
                        }),
                    ));
                }
                wait::ArchiveMatch::Occupied { same_kind } => {
                    occupied = Some(same_kind);
                }
            }
        }
    }

    let (candidate, result) = apply(core, req, peer, now, occupied).map_err(|error| {
        if (occupied == Some(false) || (occupied.is_some() && op != "submit"))
            && (error.is::<data::QueueLimit>() || error.is::<data::StateLimit>())
        {
            anyhow::anyhow!("invalid archived slot correction")
        } else {
            error
        }
    })?;

    if let Some(same_kind) = occupied {
        let outcome = result["outcome"]
            .as_str()
            .context("missing record outcome")?;
        if candidate.is_some() {
            // Only the ordinary admission result may establish a correction.
            // A previously admitted hold can acquire another reason later.
            ensure!(
                op == "submit"
                    && same_kind
                    && (outcome == "queued"
                        || (outcome == "held" && result["reason"].as_str() == Some("nonce_gap"))),
                "invalid archived slot correction"
            );
        } else {
            // An active correction or a different body that consumed the
            // archived slot remains independently recognizable on retry.
            ensure!(
                matches!(
                    outcome,
                    "held_exact"
                        | "held_equivalent"
                        | "pending_exact"
                        | "pending_equivalent"
                        | "confirmed_exact"
                        | "confirmed_equivalent"
                ),
                "unexpected archived slot duplicate"
            );
        }
    }

    Ok((candidate, result))
}

pub(crate) fn apply(
    doc: &Value,
    req: &Value,
    peer: Option<&str>,
    now: u64,
) -> Result<(Option<Value>, Value)> {
    req["op"].as_str().context("invalid operation")?;
    let (core, archive) = view(doc)?;
    let (candidate, result) = admit(&core, &archive, req, peer, now)?;
    let Some(candidate) = candidate else {
        return Ok((None, result));
    };

    // Reject oversized combined candidates before repeating replay and
    // archive authentication. Detach only the envelope just constructed.
    let (candidate, archive) = if archive.is_empty() {
        (candidate, archive)
    } else {
        detach(checked_join(candidate, archive)?)?
    };

    inbox::validate(&candidate, now)?;
    let (core, archive) = partition(candidate, archive)?;

    // Creating the first archive or emptying the held list can increase
    // canonical size. Always measure the final, minimally versioned document.
    let candidate = checked_join(core, archive)?;
    Ok((Some(candidate), result))
}

#[cfg(test)]
mod tests {
    use super::*;

    // These synthetic documents isolate serialization overhead. They are
    // deliberately unsigned and never enter ledger validation or storage.
    fn record(nonce: u64) -> Value {
        json!({
            "body": {
                "sender": "synthetic",
                "nonce": nonce,
                "type": "ATTEST",
                "fee": 1,
                "payload": {"work_id": "synthetic"}
            }
        })
    }

    fn core(held: Vec<Value>) -> Value {
        let mut doc = json!({
            "v": 1,
            "history": {"padding": ""},
            "pending": [],
            "pins": []
        });
        if !held.is_empty() {
            doc["v"] = json!(2);
            doc["held"] = Value::Array(held);
        }
        doc
    }

    fn pad_to(mut doc: Value, size: usize) -> Value {
        let initial = wire::canonical(&doc).len();
        doc["history"]["padding"] = Value::String("x".repeat(size.checked_sub(initial).unwrap()));
        assert_eq!(wire::canonical(&doc).len(), size);
        doc
    }

    #[test]
    fn physical_boundary_does_not_limit_logical_vault() {
        assert_eq!(data::LIMIT, 2 * 1024 * 1024);
        let archived = record(1);
        let retiring = record(2);
        let before = join(core(vec![retiring.clone()]), vec![archived.clone()]).unwrap();
        let full = pad_to(before, data::LIMIT);
        assert_eq!(checked_bytes(&full).unwrap().len(), data::LIMIT);

        let mut after_core = core(Vec::new());
        after_core["history"] = full["history"].clone();
        let after = checked_join(after_core, vec![archived, retiring]).unwrap();
        let bytes = checked_bytes(&after).unwrap();
        assert_eq!(bytes.len(), data::LIMIT + 1);
        assert_eq!(wire::parse_state(&bytes).unwrap(), after);
        assert_eq!(wire::parse_peer_state(&bytes).unwrap(), after);
    }

    #[test]
    fn v2_first_archive_adds_a_field_and_can_exceed_the_limit() {
        assert_eq!(data::LIMIT, 2 * 1024 * 1024);
        assert_eq!(data::STATE_LIMIT, 32 * 1024 * 1024);
        let retiring = record(1);
        let remaining = record(2);
        let before = core(vec![retiring.clone(), remaining.clone()]);
        assert_eq!(before["v"], 2);
        assert!(before.get("archive").is_none());

        let after_core = core(vec![remaining]);
        let after = join(after_core.clone(), vec![retiring.clone()]).unwrap();
        assert_eq!(after["v"], 3);
        assert_eq!(after["held"].as_array().unwrap().len(), 1);
        assert_eq!(after["archive"].as_array().unwrap().len(), 1);

        // The new archive field adds its key and brackets. Moving one
        // of two held records also removes one held-array comma.
        let growth = b",\"archive\":[]".len() - 1;
        assert_eq!(
            wire::canonical(&after).len(),
            wire::canonical(&before).len() + growth
        );

        let full = pad_to(before.clone(), data::STATE_LIMIT);
        assert_eq!(checked_bytes(&full).unwrap().len(), data::STATE_LIMIT);
        let mut oversized_core = after_core.clone();
        oversized_core["history"] = full["history"].clone();
        let oversized = join(oversized_core.clone(), vec![retiring.clone()]).unwrap();
        assert_eq!(
            wire::canonical(&oversized).len(),
            data::STATE_LIMIT + growth
        );
        assert_eq!(
            checked_join(oversized_core, vec![retiring.clone()])
                .unwrap_err()
                .to_string(),
            "vault exceeds byte limit"
        );

        let fits = pad_to(before, data::STATE_LIMIT - growth);
        let mut exact_core = after_core;
        exact_core["history"] = fits["history"].clone();
        let exact = checked_join(exact_core, vec![retiring]).unwrap();
        assert_eq!(checked_bytes(&exact).unwrap().len(), data::STATE_LIMIT);
    }

    #[test]
    fn v3_last_held_move_adds_one_archive_comma_and_can_exceed_the_limit() {
        assert_eq!(data::LIMIT, 2 * 1024 * 1024);
        assert_eq!(data::STATE_LIMIT, 32 * 1024 * 1024);
        let archived = record(1);
        let retiring = record(2);
        let before = join(core(vec![retiring.clone()]), vec![archived.clone()]).unwrap();
        assert_eq!(before["v"], 3);
        assert_eq!(before["held"].as_array().unwrap().len(), 1);
        assert_eq!(before["archive"].as_array().unwrap().len(), 1);

        let archive = vec![archived, retiring];
        let after_core = core(Vec::new());
        let after = join(after_core.clone(), archive.clone()).unwrap();
        assert_eq!(after["v"], 3);
        assert_eq!(after["held"], json!([]));
        assert_eq!(after["archive"].as_array().unwrap().len(), 2);

        // A singleton held array loses no comma when emptied. The
        // already nonempty archive gains one comma for its new entry.
        assert_eq!(
            wire::canonical(&after).len(),
            wire::canonical(&before).len() + 1
        );

        let full = pad_to(before.clone(), data::STATE_LIMIT);
        assert_eq!(checked_bytes(&full).unwrap().len(), data::STATE_LIMIT);
        let mut oversized_core = after_core.clone();
        oversized_core["history"] = full["history"].clone();
        let oversized = join(oversized_core.clone(), archive.clone()).unwrap();
        assert_eq!(wire::canonical(&oversized).len(), data::STATE_LIMIT + 1);
        assert_eq!(
            checked_join(oversized_core, archive.clone())
                .unwrap_err()
                .to_string(),
            "vault exceeds byte limit"
        );

        let fits = pad_to(before, data::STATE_LIMIT - 1);
        let mut exact_core = after_core;
        exact_core["history"] = fits["history"].clone();
        let exact = checked_join(exact_core, archive).unwrap();
        assert_eq!(checked_bytes(&exact).unwrap().len(), data::STATE_LIMIT);
    }
}
