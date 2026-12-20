use super::data;
use anyhow::{Context, Result, bail, ensure};
use awl::{ledger, wire};
use serde_json::{Value, json};

fn page<'a>(blocks: &'a [Value], req: &Value, limit: u64) -> Result<(&'a [Value], bool)> {
    data::fields(req, &["op", "from", "count"])?;
    let from = req["from"].as_u64().context("invalid offset")?;
    let count = req["count"].as_u64().context("invalid count")?;
    ensure!((1..=limit).contains(&count), "count out of range");

    // An offset beyond the addressable range is also beyond the chain.
    let remaining = usize::try_from(from)
        .ok()
        .and_then(|start| blocks.get(start..))
        .unwrap_or_default();
    let take = usize::try_from(count)?.min(remaining.len());
    let (items, rest) = remaining.split_at(take);
    Ok((items, !rest.is_empty()))
}

// The caller validates current and obtains status at the same now before
// dispatching each request.
pub(crate) fn query(
    current: &Value,
    status: &Value,
    req: &Value,
    _peer: Option<&str>,
    now: u64,
) -> Result<Value> {
    let op = req["op"].as_str().context("invalid operation")?;
    let history = &current["history"];
    let blocks = history["blocks"].as_array().context("invalid block list")?;

    match op {
        "head" => {
            data::fields(req, &["op"])?;
            Ok(json!({
                "chain_id": status["chain_id"],
                "genesis": status["genesis"],
                "height": status["height"],
                "tip": status["tip"],
                "work": status["work"]
            }))
        }
        "status" => {
            data::fields(req, &["op"])?;
            Ok(status.clone())
        }
        "headers" => {
            let (items, _) = page(blocks, req, 256)?;
            let headers: Vec<Value> = items
                .iter()
                .map(|block| {
                    json!({
                        "index": block["index"],
                        "hash": block["hash"],
                        "prev_hash": block["prev_hash"]
                    })
                })
                .collect();
            Ok(json!({
                "height": status["height"],
                "from": req["from"],
                "headers": headers
            }))
        }
        "chain" => {
            let (items, more) = page(blocks, req, 32)?;
            Ok(json!({
                "height": status["height"],
                "from": req["from"],
                "blocks": items,
                "more": more
            }))
        }
        "account" | "reputation" => {
            let field = if op == "account" { "address" } else { "agent" };
            data::fields(req, &["op", field])?;
            ensure!(wire::is_hex(&req[field], 40), "invalid address");
            let address = req[field].as_str().context("invalid address")?;
            let pending = current["pending"]
                .as_array()
                .context("invalid pending list")?;
            let view = ledger::snapshot_view(&history["ledger"], blocks, pending, address, now)?;
            view.get(op).cloned().context("missing snapshot field")
        }
        "verify" => {
            data::fields(req, &["op"])?;
            Ok(json!({
                "verified": true,
                "tip": status["tip"],
                "height": status["height"]
            }))
        }
        "notice" => {
            data::fields(req, &["op", "height", "index"])?;
            let height = usize::try_from(req["height"].as_u64().context("invalid height")?)?;
            let index = usize::try_from(req["index"].as_u64().context("invalid index")?)?;
            ensure!(height > 0, "genesis has no confirmed revocation");

            let block = blocks.get(height).context("height out of range")?;
            let transactions = block["transactions"]
                .as_array()
                .context("invalid transactions")?;
            // The wire index includes the coinbase at position zero.
            let record = transactions.get(index).context("index out of range")?;
            ensure!(
                record["body"]["type"].as_str() == Some("AI_REVOKE"),
                "expected confirmed AI_REVOKE"
            );

            // Preserve the complete committed record, including its signatures.
            Ok(json!({
                "record": record,
                "floor": current["pins"]
            }))
        }
        "snapshot" => {
            data::fields(req, &["op"])?;
            Ok(current.clone())
        }
        _ => bail!("unknown read operation"),
    }
}
