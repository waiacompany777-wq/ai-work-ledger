#![forbid(unsafe_code)]

//! Offline checkpoint comparison against a fixed synthetic Python fixture.
//! No checkpoint is installed, published, or used to authorize recovery.

use anyhow::{Context, Result, ensure};
use awl::wire;
use awl_recovery::{Lab, Pin, Plan};
use serde_json::{Value, json};

const SETTINGS: &[u8] = include_bytes!("../../fixtures-checkpoint/ledger.json");
const BLOCKS: &[u8] = include_bytes!("../../fixtures-checkpoint/blocks.jsonl");
const EXPECTED: &[u8] = include_bytes!("../../fixtures-checkpoint/verified_state.json");

const NOW: u64 = 1_900_000_000;
const HEIGHT: u64 = 32;
const MAX_BYTES: usize = 4 * 1024 * 1024;

// Independent fixture expectations. Never derive these from the checkpoint.
const CHAIN: &str = "awl-session-test";
const GENESIS: &str = "cf2d9c7632f564d6e4482e35e12fea3e653ce31eccbd84eb5d25891783c5d33c";
const TIP: &str = "6d4e6077dd9376422d3115a6d66a72648eb722e96c7b31d0cf29df1324eb15c7";
const CODE_TAG: &str = "70e184c0b23dbd1d5ad3bebe61a928de05c43162c611b0d7378f8075db1a878e";

fn exact_match(actual: &[u8], expected: &[u8]) -> Result<()> {
    ensure!(actual == expected, "checkpoint byte mismatch");
    Ok(())
}

fn main() -> Result<()> {
    ensure!(
        std::env::args_os().nth(1).is_none(),
        "this example accepts no arguments"
    );
    ensure!(
        [SETTINGS, BLOCKS, EXPECTED]
            .iter()
            .all(|bytes| !bytes.is_empty() && bytes.len() <= MAX_BYTES),
        "invalid fixture size"
    );
    ensure!(BLOCKS.ends_with(b"\n"), "missing final block LF");
    ensure!(BLOCKS.len() == 20_629, "unexpected ledger size");

    let row_count = BLOCKS.iter().filter(|&&byte| byte == b'\n').count();
    ensure!(row_count == 33, "expected genesis and 32 blocks");

    // Preserve every original byte, including the LF after height 31.
    let mut rows = BLOCKS.split_inclusive(|&byte| byte == b'\n');
    let last = rows.next_back().context("missing height 32")?;
    let previous = rows.next_back().context("missing height 31")?;
    let after = &BLOCKS[..BLOCKS.len() - last.len()];

    // This row belongs to the immutable embedded ledger. Plan::new validates
    // both images, including the full image against the fixed height-32 pin.
    let block: Value = serde_json::from_slice(previous)?;
    let post_tip = block
        .get("hash")
        .and_then(Value::as_str)
        .context("missing height-31 block hash")?;

    let old = Pin {
        chain: CHAIN.to_owned(),
        genesis: GENESIS.to_owned(),
        height: HEIGHT,
        tip: TIP.to_owned(),
    };
    let new = Pin {
        chain: CHAIN.to_owned(),
        genesis: GENESIS.to_owned(),
        height: HEIGHT - 1,
        tip: post_tip.to_owned(),
    };
    let plan = Plan::new(SETTINGS, BLOCKS, after, &old, &new, NOW)?;
    let lab = Lab::create(&plan)?;

    let before = lab.snapshot()?;
    ensure!(
        before.get("ledger.json") == Some(&json!(wire::sha(SETTINGS)))
            && before.get("blocks.jsonl") == Some(&json!(wire::sha(BLOCKS))),
        "initial lab image differs from embedded fixtures"
    );
    ensure!(
        before.get("verified_state.json").is_none(),
        "unexpected checkpoint on disk"
    );

    let actual = lab.checkpoint_bytes(&plan, HEIGHT, CODE_TAG, NOW)?;
    let unchanged = lab.snapshot()? == before;
    ensure!(unchanged, "checkpoint generation changed the lab");
    ensure!(actual.len() <= MAX_BYTES, "oversized checkpoint");

    let equal = exact_match(&actual, EXPECTED).is_ok();
    ensure!(equal, "regenerated checkpoint differs from Python fixture");

    // Change only the final LF in memory. This also detects comparisons
    // that silently trim trailing whitespace.
    let mut tampered = EXPECTED.to_vec();
    let last_byte = tampered.last_mut().context("empty checkpoint")?;
    ensure!(*last_byte == b'\n', "missing checkpoint LF");
    *last_byte = b' ';
    let tampered_rejected = exact_match(&actual, &tampered).is_err();
    ensure!(tampered_rejected, "accepted modified checkpoint bytes");

    println!(
        "{}",
        json!({
            "checkpoint_sha256": wire::sha(&actual),
            "expected_sha256": wire::sha(EXPECTED),
            "checkpoint_height": HEIGHT,
            "checkpoint_bytes": actual.len(),
            "ledger_rows": row_count,
            "ledger_bytes": BLOCKS.len(),
            "snapshot_unchanged": unchanged,
            "exact_bytes_equal": equal,
            "tampered_copy_rejected": tampered_rejected,
            "checkpoint_published": false
        })
    );

    Ok(())
}
