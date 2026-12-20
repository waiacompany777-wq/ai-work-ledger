// Both cache files were produced by Python ChainStore.save_verified_state.
// Public, synthetic vectors. No code_tag may be inferred from an untrusted file.
use super::*;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
const TAG: &str = "70e184c0b23dbd1d5ad3bebe61a928de05c43162c611b0d7378f8075db1a878e";
fn roundtrip(meta: &[u8], rows: &[u8], cache: &[u8]) -> Result<()> {
    let doc: Value = serde_json::from_slice(meta)?;
    let all: Vec<_> = rows.split_inclusive(|b| *b == b'\n').collect();
    let pin = |i: usize| -> Result<Pin> {
        let b: Value = serde_json::from_slice(all[i])?;
        Ok(Pin {
            chain: doc["chain_id"].as_str().unwrap().into(),
            genesis: doc["genesis"].as_str().unwrap().into(),
            height: i as u64,
            tip: b["hash"].as_str().unwrap().into(),
        })
    };
    let last = all.len() - 1;
    let plan = Plan::new(
        meta,
        rows,
        &all[..last].concat(),
        &pin(last)?,
        &pin(last - 1)?,
        NOW,
    )?;
    let lab = Lab::create(&plan)?;
    let dir = lab.root.path().join(&plan.chain).join("ledger");
    let file = dir.join("verified_state.json");
    let original = lab.snapshot()?;
    assert_eq!(original["node.lock"], serde_json::json!(["size", 0]));
    assert_eq!(original["blocks.jsonl"], awl::wire::sha(rows));
    assert!(lab.check_checkpoint(&plan, 32, TAG, NOW).is_err());
    let result = lab.checkpoint_bytes(&plan, 32, TAG, NOW)?;
    assert_eq!(awl::wire::sha(&result), awl::wire::sha(cache));
    assert_eq!(result, cache);
    assert_eq!(lab.snapshot()?, original);
    let mut output = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&file)?;
    output.write_all(cache)?;
    output.sync_all()?;
    drop(output);
    let valid = lab.snapshot()?;
    lab.check_checkpoint(&plan, 32, TAG, NOW)?;
    assert!(
        lab.check_checkpoint(&plan, 32, &"0".repeat(64), NOW)
            .is_err()
    );
    assert_eq!(lab.snapshot()?, valid);
    // A past tip never authorizes omitting validation of later blocks.
    let mut altered = rows.to_vec();
    altered[rows.len() - 2] ^= 1;
    fs::write(dir.join("blocks.jsonl"), &altered)?;
    let broken = lab.snapshot()?;
    assert!(lab.check_checkpoint(&plan, 32, TAG, NOW).is_err());
    assert_eq!(lab.snapshot()?, broken);
    Ok(())
}

#[test]
fn python_transfer_checkpoint_with_tail() -> Result<()> {
    roundtrip(
        SETTINGS,
        BLOCKS,
        include_bytes!("../../../fixtures-checkpoint/transfers.json"),
    )
}
#[test]
fn python_work_checkpoint_with_revocation() -> Result<()> {
    roundtrip(
        include_bytes!("../../../fixtures-checkpoint/ledger.json"),
        include_bytes!("../../../fixtures-checkpoint/blocks.jsonl"),
        include_bytes!("../../../fixtures-checkpoint/verified_state.json"),
    )
}
