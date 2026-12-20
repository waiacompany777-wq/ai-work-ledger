use super::*;

const INVALID_RECORD: Failure = Failure(1, "invalid_record");
const AMBIGUOUS: Failure = Failure(1, "ambiguous_record_match");

struct Location<'a> {
    height: u64,
    hash: &'a str,
    index: usize,
}

enum Observation<'a> {
    Exact(Location<'a>),
    EquivalentBody(Location<'a>),
    Absent,
}

impl<'a> Observation<'a> {
    fn outcome(self) -> (i32, &'static str, Option<Location<'a>>) {
        match self {
            Self::Exact(location) => (0, "exact", Some(location)),
            Self::EquivalentBody(location) => (3, "equivalent_body", Some(location)),
            Self::Absent => (4, "absent", None),
        }
    }
}

fn observe<'a>(
    history: &'a History,
    record: &Value,
    record_id: &str,
    pins: &Pins<'_>,
) -> Result<Observation<'a>> {
    let body = record.get("body").ok_or(INVALID_RECORD)?;
    let signatures = record.get("signatures").ok_or(INVALID_RECORD)?;
    let mut found = None;

    // Replay has already validated the entire history, including coinbase
    // placement. Preserve the original transaction indices when scanning.
    for block in &history.blocks {
        let transactions = block
            .get("transactions")
            .and_then(Value::as_array)
            .ok_or(BAD_HISTORY)?;

        for (index, candidate) in transactions.iter().enumerate() {
            if wire::id(candidate) != record_id {
                continue;
            }

            // An ID commits only to the body. Reject collisions and multiple
            // matches even when one of the records is an exact match.
            if found.is_some() || candidate.get("body") != Some(body) {
                return Err(AMBIGUOUS);
            }

            if !wire::record_form(candidate, pins.chain, pins.genesis)
                || !wire::signatures(candidate)
            {
                return Err(BAD_HISTORY);
            }

            let location = Location {
                height: block
                    .get("index")
                    .and_then(Value::as_u64)
                    .ok_or(BAD_HISTORY)?,
                hash: block
                    .get("hash")
                    .and_then(Value::as_str)
                    .filter(|hash| hash_text(hash))
                    .ok_or(BAD_HISTORY)?,
                index,
            };

            found = Some(if candidate == record {
                Observation::Exact(location)
            } else if candidate.get("signatures").ok_or(BAD_HISTORY)? != signatures {
                Observation::EquivalentBody(location)
            } else {
                return Err(AMBIGUOUS);
            });
        }
    }

    Ok(found.unwrap_or(Observation::Absent))
}

pub(super) fn execute(tail: &[OsString]) -> Result<(i32, Value)> {
    let options = Options::parse("observe", tail)?;
    let pins = options
        .pins()?
        .ok_or(Failure(2, "require_all_four_valid_pins"))?;
    let history_path = options.path("--history")?;
    let record_path = options.path("--record")?;

    let history = History::load(history_path)?;
    let state = history.replay(now()?, Some(&pins))?;

    let record = read_json(record_path)?;
    if !wire::record_form(&record, pins.chain, pins.genesis) {
        return Err(INVALID_RECORD);
    }
    if !wire::signatures(&record) {
        return Err(Failure(1, "invalid_record_signatures"));
    }

    let kind = record
        .get("body")
        .and_then(|body| body.get("type"))
        .and_then(Value::as_str)
        .ok_or(INVALID_RECORD)?;
    let record_id = wire::id(&record);
    if !hash_text(&record_id) {
        return Err(INVALID_RECORD);
    }

    let observation = observe(&history, &record, &record_id, &pins)?;
    let (code, status, location) = observation.outcome();

    let mut result = history.summary(&state, "observe", true)?;
    result["observation"] = json!(status);
    result["ok"] = json!(code == 0);
    result["code"] = json!(code);
    result["finality"] = json!("none");
    result["record_id"] = json!(record_id);
    result["type"] = json!(kind);
    result["block_height"] = json!(location.as_ref().map(|item| item.height));
    result["block_hash"] = json!(location.as_ref().map(|item| item.hash));
    result["index"] = json!(location.as_ref().map(|item| item.index));

    Ok((code, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiple_matches_are_ambiguous_even_with_an_exact_match() {
        let doc = wire::parse(include_bytes!(
            "../../fixtures-observe/observe-history.json"
        ))
        .unwrap();
        let alternate = wire::parse(include_bytes!(
            "../../fixtures-observe/observe-resigned.json"
        ))
        .unwrap();
        let blocks = doc["blocks"].as_array().unwrap();
        let pins = Pins {
            chain: doc["ledger"]["chain_id"].as_str().unwrap(),
            genesis: blocks[0]["hash"].as_str().unwrap(),
            height: (blocks.len() - 1) as u64,
            tip: blocks.last().unwrap()["hash"].as_str().unwrap(),
        };
        let mut history = History {
            meta: doc["ledger"].clone(),
            blocks: blocks.clone(),
        };
        let id = wire::id(&alternate);
        let original = blocks
            .iter()
            .flat_map(|b| b["transactions"].as_array().unwrap())
            .find(|r| r["body"] == alternate["body"])
            .unwrap();
        assert!(matches!(
            observe(&history, original, &id, &pins),
            Ok(Observation::Exact(_))
        ));

        // Test-only duplicate isolates observe(). This modified history is never
        // passed to execute(), and we make no claim that it passes replay.
        history.blocks.last_mut().unwrap()["transactions"]
            .as_array_mut()
            .unwrap()
            .push(alternate.clone());

        for record in [original, &alternate] {
            assert!(matches!(
                observe(&history, record, &id, &pins),
                Err(Failure(1, "ambiguous_record_match"))
            ));
        }
    }
}
