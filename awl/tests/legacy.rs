use anyhow::Result;
use awl::{ledger, store, wire};
use serde_json::{Value, json};

// Frozen Python ChainStore C3_02 synthetic fixture.
const LEDGER: &[u8] = include_bytes!("../../fixtures-store/ledger.json");
const BLOCKS: &[u8] = include_bytes!("../../fixtures-store/blocks.jsonl");
const EXPECTED: &[u8] = include_bytes!("../../fixtures-store/expected.json");

fn import(raw: &[u8], e: &Value) -> Result<Value> {
    store::import(
        LEDGER,
        raw,
        e["chain"].as_str().unwrap(),
        e["genesis"].as_str().unwrap(),
        e["height"].as_u64().unwrap(),
        e["tip"].as_str().unwrap(),
        e["now"].as_u64().unwrap(),
    )
}

fn blocks() -> Vec<Value> {
    std::str::from_utf8(BLOCKS)
        .unwrap()
        .lines()
        .map(|line| wire::parse(line.as_bytes()).unwrap())
        .collect()
}

fn encode(chain: &[Value]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for block in chain {
        bytes.extend(wire::canonical(block));
        bytes.push(b'\n');
    }
    bytes
}

#[test]
fn python_store_replays_exactly() -> Result<()> {
    assert_eq!(
        wire::sha(LEDGER),
        "6c3cdbeb91e587bbcfff4c3877c04bfa1612f09037413663b19c0338265544da"
    );
    assert_eq!(
        wire::sha(BLOCKS),
        "de85dd398386b1b74cb39afb50c8bd03abcebb2a425b86cd0b5074700782ddea"
    );
    let e = wire::parse(EXPECTED)?;
    let imported = import(BLOCKS, &e)?;
    let chain = imported["blocks"].as_array().unwrap();
    assert_eq!(chain.len(), 51);
    assert_eq!(chain, &blocks());
    let mut transfers = 0;
    for block in chain.iter().skip(1) {
        for tx in block["transactions"].as_array().unwrap().iter().skip(1) {
            assert_eq!(tx["body"]["type"], "TRANSFER");
            transfers += 1;
        }
    }
    assert_eq!(transfers, 147);
    let state = ledger::replay(&imported["ledger"], chain, e["now"].as_u64().unwrap())?;
    assert_eq!(state["balances"], e["balances"]);
    assert_eq!(state["height"], e["height"]);
    assert_eq!(state["cumulative_work"], e["work"]);
    assert_eq!(state["tip"], e["tip"]);
    Ok(())
}

#[test]
fn rejects_missing_block_duplicate_field_and_missing_lf() -> Result<()> {
    let e = wire::parse(EXPECTED)?;
    let text = std::str::from_utf8(BLOCKS)?;
    let no_lf = text.strip_suffix('\n').unwrap();
    let last = no_lf.rfind('\n').unwrap() + 1;
    assert!(import(&BLOCKS[..last], &e).is_err());
    let duplicate = text.replacen('{', r#"{"index":0,"#, 1);
    assert!(import(duplicate.as_bytes(), &e).is_err());
    assert!(import(no_lf.as_bytes(), &e).is_err());
    Ok(())
}

#[test]
fn rejects_changed_signed_transfer_even_with_rehashed_suffix() -> Result<()> {
    let mut e = wire::parse(EXPECTED)?;
    let mut chain = blocks();
    let amount = &mut chain[25]["transactions"][1]["body"]["payload"]["amount"];
    *amount = json!(amount.as_u64().unwrap() + 1);
    assert!(import(&encode(&chain), &e).is_err());
    for i in 25..chain.len() {
        chain[i]["prev_hash"] = chain[i - 1]["hash"].clone();
        chain[i]["hash"] = json!(wire::block_hash(&chain[i]));
    }
    e["tip"] = chain.last().unwrap()["hash"].clone();
    assert!(import(&encode(&chain), &e).is_err());
    Ok(())
}

#[test]
fn valid_fork_requires_its_own_tip() -> Result<()> {
    let mut e = wire::parse(EXPECTED)?;
    let mut chain = blocks();
    let last = chain.last_mut().unwrap();
    last["nonce"] = json!(last["nonce"].as_u64().unwrap() + 1);
    last["hash"] = json!(wire::block_hash(last));
    let tip = last["hash"].clone();
    assert_ne!(tip, e["tip"]);
    let fork = encode(&chain);
    assert!(import(&fork, &e).is_err());
    e["tip"] = tip;
    assert_eq!(import(&fork, &e)?["blocks"], Value::Array(chain));
    Ok(())
}
