#![forbid(unsafe_code)]

//! Checkpoint reuse on a fixed synthetic transfer ledger.
//! Timings describe this run only. Cold means no in-process checkpoint,
//! with the same installed cache and filesystem checks as the warm load.

use anyhow::{Context, Result, ensure};
use awl::ledger;
use awl_recovery::{Lab, Outcome, Pin, Plan};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const SETTINGS: &[u8] = include_bytes!("../../fixtures-store/ledger.json");
const BLOCKS: &[u8] = include_bytes!("../../fixtures-store/blocks.jsonl");
const EXPECTED: &[u8] = include_bytes!("../../fixtures-checkpoint/transfers.json");
const TAG: &str = "70e184c0b23dbd1d5ad3bebe61a928de05c43162c611b0d7378f8075db1a878e";
const NOW: u64 = 1_900_000_000;
const HEIGHT: u64 = 32;
const PRE: usize = 49;
const POST: usize = 50;
const RUNS: usize = 9;

fn median_us(mut samples: [Duration; RUNS]) -> Result<u64> {
    samples.sort_unstable();
    Ok(u64::try_from(samples[RUNS / 2].as_micros())?)
}

fn main() -> Result<()> {
    let rows: Vec<_> = BLOCKS
        .split_inclusive(|&byte| byte == b'\n')
        .take(POST + 1)
        .collect();
    ensure!(rows.len() == POST + 1, "incomplete transfer fixture");
    ensure!(
        rows.iter().all(|row| row.ends_with(b"\n")),
        "unterminated fixture block"
    );

    let blocks: Vec<Value> = rows
        .iter()
        .map(|row| serde_json::from_slice(row))
        .collect::<serde_json::Result<_>>()?;
    let mut meta: Value = serde_json::from_slice(SETTINGS)?;
    ensure!(
        meta["chain_id"].as_str() == Some("store-test"),
        "unexpected fixture chain"
    );

    // Derive both trusted pins from embedded bytes before creating the Lab.
    let pin = |height: usize| -> Result<Pin> {
        let block = &blocks[height];
        ensure!(
            block["index"].as_u64() == Some(height as u64),
            "fixture height mismatch"
        );
        Ok(Pin {
            chain: "store-test".to_owned(),
            genesis: meta["genesis"]
                .as_str()
                .context("missing fixture genesis")?
                .to_owned(),
            height: height as u64,
            tip: block["hash"]
                .as_str()
                .context("missing fixture tip")?
                .to_owned(),
        })
    };
    let old = pin(PRE)?;
    let new = pin(POST)?;
    let before = rows[..=PRE].concat();
    let after = rows.concat();
    let plan = Plan::new(SETTINGS, &before, &after, &old, &new, NOW)?;

    // Direct replay takes ledger metadata without the store envelope.
    let fields = meta.as_object_mut().context("invalid fixture metadata")?;
    fields.remove("format");
    fields.remove("version");

    let lab = Lab::create(&plan)?;
    let checkpoint = lab.save_checkpoint(&plan, HEIGHT, TAG, NOW)?;
    ensure!(
        lab.checkpoint_bytes(&plan, HEIGHT, TAG, NOW)? == EXPECTED,
        "PRE checkpoint differs from the Python transfer vector"
    );
    lab.check_checkpoint(&plan, HEIGHT, TAG, NOW)?;
    ensure!(
        lab.snapshot()?["verified_state.json"] == awl::wire::sha(EXPECTED),
        "installed PRE checkpoint differs from the transfer vector"
    );

    let pre_cold_start = Instant::now();
    let pre_cold = lab.load_checkpoint(&plan, HEIGHT, TAG, NOW, None)?;
    let pre_cold_elapsed = pre_cold_start.elapsed();

    let pre_warm_start = Instant::now();
    let pre_warm = lab.load_checkpoint(&plan, HEIGHT, TAG, NOW, Some(&checkpoint))?;
    let pre_warm_elapsed = pre_warm_start.elapsed();

    ensure!(
        pre_cold.checked == PRE && pre_cold.reused == 0,
        "unexpected PRE cold verification counts"
    );
    ensure!(
        pre_warm.checked == PRE - HEIGHT as usize
            && pre_warm.reused == HEIGHT
            && pre_warm.cache_matches,
        "PRE did not reuse the verified prefix"
    );
    ensure!(
        pre_cold.summary == pre_warm.summary,
        "PRE cold and warm summaries differ"
    );
    ensure!(
        pre_cold.summary["height"].as_u64() == Some(old.height)
            && pre_cold.summary["tip"].as_str() == Some(old.tip.as_str()),
        "PRE summary differs from the independent fixture pin"
    );

    let outcome = lab.apply(&plan)?;
    ensure!(outcome == Outcome::Committed, "POST append failed");
    ensure!(
        lab.snapshot()?["blocks.jsonl"] == awl::wire::sha(&after),
        "installed POST image differs from the fixture"
    );

    // Keep the original PRE handle across the append and all timed POST loads.
    let post_warm = lab.load_checkpoint(&plan, HEIGHT, TAG, NOW, Some(&checkpoint))?;
    let post_cold = lab.load_checkpoint(&plan, HEIGHT, TAG, NOW, None)?;
    ensure!(
        post_cold.checked == POST && post_cold.reused == 0,
        "unexpected POST cold verification counts"
    );
    ensure!(
        post_warm.checked == POST - HEIGHT as usize
            && post_warm.reused == HEIGHT
            && post_warm.cache_matches,
        "POST did not reuse the PRE verified prefix"
    );
    ensure!(
        post_warm.summary == post_cold.summary,
        "POST cold and warm summaries differ"
    );
    ensure!(
        post_cold.summary["height"].as_u64() == Some(new.height)
            && post_cold.summary["tip"].as_str() == Some(new.tip.as_str()),
        "POST summary differs from the independent fixture pin"
    );

    // A second save must accept exactly the same installed H32 checkpoint.
    let installed = lab.snapshot()?;
    let saved_again = lab.save_checkpoint(&plan, HEIGHT, TAG, NOW)?;
    ensure!(
        lab.snapshot()? == installed,
        "repeat save changed the installed image"
    );
    ensure!(
        lab.checkpoint_bytes(&plan, HEIGHT, TAG, NOW)? == EXPECTED,
        "POST checkpoint differs from the Python transfer vector"
    );
    lab.check_checkpoint(&plan, HEIGHT, TAG, NOW)?;
    let repeated = lab.load_checkpoint(&plan, HEIGHT, TAG, NOW, Some(&saved_again))?;
    ensure!(
        repeated.cache_matches
            && repeated.reused == HEIGHT
            && repeated.checked == post_warm.checked
            && repeated.summary == post_cold.summary,
        "repeat save did not preserve checkpoint reuse"
    );

    let mut cold_times = [Duration::ZERO; RUNS];
    let mut warm_times = [Duration::ZERO; RUNS];
    let mut direct_times = [Duration::ZERO; RUNS];
    let mut cold_matches = 0usize;
    let mut warm_hits = 0usize;
    let mut equal_pairs = 0usize;
    let mut direct_agreements = 0usize;

    for round in 0..RUNS {
        // Alternate which mode runs first. Only load_checkpoint is timed.
        let cold_load = || -> Result<_> {
            let start = Instant::now();
            let result = lab.load_checkpoint(&plan, HEIGHT, TAG, NOW, None)?;
            let elapsed = start.elapsed();
            Ok((result, elapsed))
        };
        let warm_load = || -> Result<_> {
            let start = Instant::now();
            let result = lab.load_checkpoint(&plan, HEIGHT, TAG, NOW, Some(&checkpoint))?;
            let elapsed = start.elapsed();
            Ok((result, elapsed))
        };

        let ((cold, cold_elapsed), (warm, warm_elapsed)) = if round % 2 == 0 {
            (cold_load()?, warm_load()?)
        } else {
            let warm = warm_load()?;
            let cold = cold_load()?;
            (cold, warm)
        };
        cold_times[round] = cold_elapsed;
        warm_times[round] = warm_elapsed;

        ensure!(
            cold.checked == POST
                && cold.reused == 0
                && cold.cache_matches == post_cold.cache_matches,
            "unexpected cold result in round {round}"
        );
        ensure!(
            warm.checked == POST - HEIGHT as usize && warm.reused == HEIGHT && warm.cache_matches,
            "warm verification missed in round {round}"
        );
        ensure!(
            cold.summary == warm.summary && cold.summary == post_cold.summary,
            "summary mismatch in round {round}"
        );
        ensure!(
            warm.summary["tip"].as_str() == Some(new.tip.as_str()),
            "independent tip mismatch in round {round}"
        );

        cold_matches += usize::from(cold.cache_matches);
        warm_hits += usize::from(warm.reused == HEIGHT && warm.cache_matches);
        equal_pairs += usize::from(cold.summary == warm.summary);

        // Separate baseline, with no Lab I/O, locking or JSON parsing.
        let start = Instant::now();
        let direct = ledger::replay(&meta, &blocks, NOW)?;
        direct_times[round] = start.elapsed();
        ensure!(
            direct == cold.summary && direct == warm.summary,
            "direct replay disagrees in round {round}"
        );
        direct_agreements += usize::from(direct == cold.summary);
    }

    ensure!(
        lab.snapshot()? == installed,
        "read-only comparisons changed the installed image"
    );

    let report = json!({
        "fixture": "store-test/transfers",
        "checkpoint_height": HEIGHT,
        "checkpoint_matches_python": true,
        "pre": {
            "height": old.height,
            "tip": pre_warm.summary["tip"],
            "tip_matches_pin": pre_warm.summary["tip"].as_str() == Some(old.tip.as_str()),
            "cold_checked": pre_cold.checked,
            "cold_reused": pre_cold.reused,
            "cold_cache_matches": pre_cold.cache_matches,
            "warm_checked": pre_warm.checked,
            "warm_reused": pre_warm.reused,
            "warm_cache_matches": pre_warm.cache_matches,
            "summary_equal": pre_cold.summary == pre_warm.summary,
            "cold_load_us": u64::try_from(pre_cold_elapsed.as_micros())?,
            "warm_load_us": u64::try_from(pre_warm_elapsed.as_micros())?,
        },
        "post": {
            "height": new.height,
            "tip": post_warm.summary["tip"],
            "tip_matches_pin": post_warm.summary["tip"].as_str() == Some(new.tip.as_str()),
            "cold_checked": post_cold.checked,
            "cold_reused": post_cold.reused,
            "cold_cache_matches": post_cold.cache_matches,
            "warm_checked": post_warm.checked,
            "warm_reused": post_warm.reused,
            "warm_cache_matches": post_warm.cache_matches,
            "summary_equal": post_cold.summary == post_warm.summary,
            "runs_per_mode": RUNS,
            "cold_load_median_us": median_us(cold_times)?,
            "warm_load_median_us": median_us(warm_times)?,
            "direct_parsed_replay_median_us": median_us(direct_times)?,
            "direct_replay_agrees": direct_agreements == RUNS,
        },
        "status": {
            "saves": 2,
            "repeat_save_unchanged": true,
            "committed_appends": usize::from(outcome == Outcome::Committed),
            "post_cold_cache_matches": cold_matches,
            "post_warm_hits": warm_hits,
            "post_warm_misses": RUNS - warm_hits,
            "post_equal_pairs": equal_pairs,
            "post_direct_agreements": direct_agreements,
        },
    });
    println!("{report}");
    Ok(())
}
