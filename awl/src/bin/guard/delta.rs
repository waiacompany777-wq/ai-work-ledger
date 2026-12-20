use super::data;
use anyhow::{Context, Result, bail, ensure};
use awl::sync;
use serde_json::{Value, json};

const MAX_HEIGHT: usize = 1024;
const HEADER_COUNT: usize = 256;
const BLOCK_COUNT: usize = 32;

fn blocks(doc: &Value) -> Result<&[Value]> {
    let items = doc["blocks"]
        .as_array()
        .context("expected history blocks")?;
    ensure!(
        !items.is_empty() && items.len() <= MAX_HEIGHT + 1,
        "history depth outside bounds"
    );
    Ok(items)
}

fn lower_hex(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn hash(value: &Value) -> Result<&str> {
    let text = value.as_str().context("expected hash string")?;
    ensure!(text.len() == 64 && lower_hex(text), "invalid hash");
    Ok(text)
}

fn linked_hash<'a>(item: &'a Value, index: usize, previous: &str) -> Result<&'a str> {
    ensure!(
        item["index"].as_u64() == Some(u64::try_from(index)?),
        "unexpected block index"
    );
    ensure!(
        item["prev_hash"].as_str() == Some(previous),
        "broken block linkage"
    );
    hash(&item["hash"])
}

pub(crate) fn pages(doc: &Value, base: usize) -> Result<Value> {
    // The witness has already replayed this history through data::head.
    let history = blocks(doc)?;
    let height = history.len() - 1;
    ensure!(base < height, "expected a nonempty extension");

    let first = base.checked_add(1).context("suffix start overflow")?;
    let suffix = history.get(first..).context("invalid suffix start")?;
    let mut previous = hash(&history[base]["hash"])?;
    let mut headers = Vec::with_capacity(suffix.len().div_ceil(HEADER_COUNT));
    let mut from = first;

    for chunk in suffix.chunks(HEADER_COUNT) {
        let mut items = Vec::with_capacity(chunk.len());
        for (offset, block) in chunk.iter().enumerate() {
            let index = from.checked_add(offset).context("header index overflow")?;
            let current = linked_hash(block, index, previous)?;
            items.push(json!({
                "index": index,
                "hash": current,
                "prev_hash": previous
            }));
            previous = current;
        }
        headers.push(json!({
            "from": from,
            "height": height,
            "headers": items
        }));
        from = from
            .checked_add(chunk.len())
            .context("header page overflow")?;
    }

    // The complete canonical history fits in 2 MiB, so Python's 4 MiB
    // chain soft cap cannot shorten a 32-block page in this lab.
    let mut chain = Vec::with_capacity(suffix.len().div_ceil(BLOCK_COUNT));
    let mut from = first;
    for chunk in suffix.chunks(BLOCK_COUNT) {
        let next = from
            .checked_add(chunk.len())
            .context("chain page overflow")?;
        chain.push(json!({
            "from": from,
            "height": height,
            "blocks": chunk,
            "more": next <= height
        }));
        from = next;
    }

    Ok(json!({"headers": headers, "chain": chain}))
}

fn page_items<'a>(
    bundle: &'a Value,
    kind: &str,
    first: usize,
    height: usize,
) -> Result<Vec<&'a Value>> {
    ensure!(
        first > 0 && first <= height && height <= MAX_HEIGHT,
        "invalid suffix range"
    );

    let (field, count, names): (&str, usize, &[&str]) = match kind {
        "headers" => ("headers", HEADER_COUNT, &["from", "height", "headers"]),
        "chain" => ("blocks", BLOCK_COUNT, &["from", "height", "blocks", "more"]),
        _ => bail!("unknown page kind"),
    };

    let pages = bundle[kind].as_array().context("expected page array")?;
    let end = height.checked_add(1).context("suffix end overflow")?;
    let missing = end.checked_sub(first).context("invalid suffix length")?;
    ensure!(
        pages.len() == missing.div_ceil(count),
        "unexpected page count"
    );

    let mut result = Vec::with_capacity(missing);
    let mut from = first;
    for page in pages {
        data::fields(page, names)?;
        ensure!(
            page["from"].as_u64() == Some(u64::try_from(from)?)
                && page["height"].as_u64() == Some(u64::try_from(height)?),
            "page start or height mismatch"
        );

        let items = page[field].as_array().context("expected page items")?;
        let remaining = end.checked_sub(from).context("page past signed tip")?;
        ensure!(
            remaining > 0 && items.len() == count.min(remaining),
            "unexpected page length"
        );
        let next = from
            .checked_add(items.len())
            .context("page offset overflow")?;
        if kind == "chain" {
            ensure!(
                page["more"].as_bool() == Some(next <= height),
                "invalid chain continuation flag"
            );
        }

        result.extend(items.iter());
        from = next;
    }

    ensure!(from == end && result.len() == missing, "incomplete suffix");
    Ok(result)
}

pub(crate) fn classify(
    local: &Value,
    head: &Value,
    anchor: &Value,
    pages: &Value,
    now: u64,
) -> Result<(&'static str, Option<Value>)> {
    let history = blocks(local)?;
    let local_height = history.len() - 1;
    let local_head = data::head(local, now)?;

    data::fields(head, &["chain_id", "genesis", "height", "tip", "work"])?;
    let height = head["height"].as_u64().context("invalid witness height")?;
    ensure!(
        height <= u64::try_from(MAX_HEIGHT)?,
        "witness height outside bounds"
    );
    let height = usize::try_from(height)?;
    let tip = hash(&head["tip"])?;
    let genesis = hash(&head["genesis"])?;
    let work = head["work"].as_str().context("invalid witness work")?;
    ensure!(
        lower_hex(work) && (work == "0" || !work.starts_with('0')),
        "noncanonical witness work"
    );
    ensure!(
        head["chain_id"] == local_head["chain_id"] && head["genesis"] == local_head["genesis"],
        "witness ledger identity mismatch"
    );
    ensure!(
        height != 0 || tip == genesis,
        "inconsistent witness genesis tip"
    );

    if height < local_height {
        ensure!(
            anchor.is_null() && pages.is_null(),
            "unexpected shorter witness payload"
        );

        // Replay the prefix with the original ledger configuration. Its
        // cumulative work cannot be inferred from the current full head.
        let end = height.checked_add(1).context("prefix length overflow")?;
        let prefix = json!({
            "ledger": &local["ledger"],
            "blocks": history.get(..end).context("invalid local prefix")?
        });
        let prefix_head = data::head(&prefix, now)?;
        return if &prefix_head == head {
            Ok(("local_ahead", None))
        } else {
            Ok(("divergent", None))
        };
    }

    let ancestor = hash(anchor)?;
    let local_tip = hash(&local_head["tip"])?;
    ensure!(
        local_height != 0 || ancestor == genesis,
        "inconsistent witness genesis anchor"
    );

    if height == local_height {
        ensure!(pages.is_null(), "unexpected equal-height pages");
        ensure!(ancestor == tip, "equal-height anchor mismatch");
        if tip != local_tip {
            return Ok(("divergent", None));
        }
        ensure!(&local_head == head, "equal-tip work mismatch");
        return Ok(("snapshot_match", None));
    }

    if ancestor != local_tip {
        ensure!(pages.is_null(), "unexpected divergent pages");
        return Ok(("divergent", None));
    }

    let first = local_height
        .checked_add(1)
        .context("suffix start overflow")?;
    data::fields(pages, &["headers", "chain"])?;
    let headers = page_items(pages, "headers", first, height)?;
    let received = page_items(pages, "chain", first, height)?;
    ensure!(
        headers.len() == received.len(),
        "header and block count mismatch"
    );

    let mut previous = local_tip;
    for (offset, (header, block)) in headers.iter().zip(received.iter()).enumerate() {
        let index = first.checked_add(offset).context("block index overflow")?;
        data::fields(header, &["index", "hash", "prev_hash"])?;
        let header_hash = linked_hash(header, index, previous)?;
        let block_hash = linked_hash(block, index, previous)?;
        ensure!(header_hash == block_hash, "header and block hash mismatch");
        previous = block_hash;
    }
    ensure!(previous == tip, "suffix does not reach signed tip");

    // Header linkage alone cannot authenticate the block contents. Replay
    // the complete candidate and compare its independently computed head.
    let mut candidate = local.clone();
    let candidate_blocks = candidate
        .get_mut("blocks")
        .and_then(Value::as_array_mut)
        .context("missing candidate blocks")?;
    candidate_blocks.extend(received.into_iter().cloned());

    let candidate_head = data::head(&candidate, now)?;
    ensure!(
        &candidate_head == head,
        "replayed candidate differs from signed head"
    );

    let mut recovered = local.clone();
    sync::adopt(&mut recovered, &candidate, now)
        .context("candidate is not a strictly heavier extension")?;
    Ok(("local_behind", Some(recovered)))
}
