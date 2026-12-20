use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn run(args: &[&str], input: &str, exit: i32) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_awl-session"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(exit),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["python_parity"], "not_claimed");
            assert_eq!(row["ok"].as_bool().unwrap(), row.get("result").is_some());
            assert_eq!(row["error"].is_string(), row["ok"] == false);
            row
        })
        .collect()
}

fn metric(value: &Value, name: &str) -> Option<u64> {
    match value {
        Value::Object(m) if m.contains_key(name) => m[name].as_u64(),
        Value::Object(m) => m.values().find_map(|v| metric(v, name)),
        Value::Array(a) => a.iter().find_map(|v| metric(v, name)),
        _ => None,
    }
}

fn workflow(bad: &[(usize, &str, &str)]) {
    let mut plan: Vec<_> = include_str!("../../examples/two-owners.txt")
        .lines()
        .map(|s| (s, None))
        .collect();
    assert_eq!(plan.len(), 49);
    for &(after, command, error) in bad.iter().rev() {
        plan.insert(after, (command, Some(error)));
    }
    assert!(plan.len() <= 64);
    let input = plan.iter().map(|p| p.0).collect::<Vec<_>>().join("\n") + "\n";
    let rows = run(&[], &input, i32::from(!bad.is_empty()));
    assert_eq!(rows.len(), plan.len());
    let mut good = Vec::new();
    for ((cmd, error), row) in plan.into_iter().zip(&rows) {
        assert_eq!(row["ok"], error.is_none(), "{cmd}: {row}");
        if let Some(msg) = error {
            assert_eq!(row["error"], msg, "{cmd}");
        } else {
            good.push(&row["result"]);
        }
    }
    assert_eq!(good.len(), 49);
    for name in [
        "same_owner_attests",
        "external_pass",
        "attests_by_later_revoked_agents",
    ] {
        assert_eq!(metric(good[42], name), Some(1), "{name}");
    }
    assert!(good[43].as_object().is_some_and(|r| !r.is_empty()));
    assert_eq!(good[40]["height"], good[0]["height"].as_u64().unwrap() + 14);
    assert!(good[40]["tip"].is_string());
    for i in [44, 45, 46] {
        assert_eq!(good[i], good[40]);
    }
    assert_eq!(good[47]["peer"], false);
    assert_eq!(good[48]["running"], false);
}

#[test]
fn two_owners() {
    workflow(&[]);
}

#[test]
fn rejected_steps_preserve_workflow() {
    let actor = "actor command rejected";
    workflow(&[
        (4, "sync a b", "inactive peer"),
        (18, "send register-agent bob worker", actor),
        (19, "cosign internal", actor),
        (
            19,
            "send register-agent alice internal",
            "invalid draft transition",
        ),
        (19, "mine alice", "registration draft outstanding"),
        (20, "key settings alice 50", "pending record"),
        (21, "cosign worker", "invalid draft transition"),
        (27, "send transfer bob worker 1", actor),
        (29, "send transfer alice worker 8", actor),
        (33, "send claim internal", actor),
        (35, "send attest worker pass", actor),
        (39, "send revoke alice external", actor),
        (41, "send sweep worker", "refused:no-prompt-source"),
        (45, "sync a b", "sync rejected"),
        (48, "sync a b", "inactive peer"),
    ]);
    workflow(&[
        (12, "key settings alice 0", actor),
        (12, "key settings alice 51", actor),
        (14, "send register-agent alice worker", actor),
        (19, "key settings alice 50", "invalid draft transition"),
        (19, "node stop a", "slot occupied"),
        (20, "cancel", "pending record"),
        (20, "send register-human alice", "pending record"),
        (27, "send transfer alice worker 0", actor),
        (27, "send transfer alice worker 51", actor),
        (27, "send transfer worker internal 1", actor),
        (27, "send transfer alice bob 1", actor),
        (35, "send claim worker", actor),
        (41, "send register-agent bob external", actor),
        (41, "send transfer bob external 1", actor),
        (41, "send attest external pass", actor),
    ]);
}

#[test]
fn synthetic_sweep_refuses_piped_mode() {
    let rows = run(&["--synthetic-sweep"], "", 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["error"], "refused:no-prompt-source");
    let rows = run(&[], "send sweep worker\ncheck a\n", 1);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["error"], "refused:no-prompt-source");
    assert_eq!(rows[1]["ok"], true);
    for args in [
        ["--synthetic-sweep", "--synthetic-sweep"],
        ["--synthetic-sweep", "--help"],
        ["--help", "--synthetic-sweep"],
    ] {
        assert_eq!(run(&args, "", 1)[0]["ok"], false);
    }
}

#[test]
fn framing_and_limits() {
    for (input, error) in [
        ("node start a".to_owned(), "unterminated line"),
        (format!("help{}\nhelp\n", " ".repeat(252)), "line too long"),
        ("é\n".to_owned(), "ASCII required"),
    ] {
        let rows = run(&[], &input, 1);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["error"], error);
    }
    assert_eq!(run(&["--unknown"], "", 1)[0]["ok"], false);
    assert_eq!(
        run(&[], &format!("help{}\n", " ".repeat(251)), 0)[0]["ok"],
        true
    );
    let rows = run(&[], &("check a\n".repeat(64) + "invalid\n"), 0);
    assert_eq!(rows.len(), 64);
    assert!(rows.iter().all(|r| r["ok"] == true));
    let input =
        "node start a\nkey new alice\n".to_owned() + &"mine alice\n".repeat(33) + "check a\n";
    let rows = run(&[], &input, 1);
    assert_eq!(rows.len(), 36);
    assert!(rows[..34].iter().all(|r| r["ok"] == true));
    assert_eq!(rows[34]["error"], "block limit");
    assert_eq!(rows[35]["result"], rows[33]["result"]);
}

#[test]
fn bounded_invalid_commands_do_not_panic() {
    let mut seed = 17u32;
    let mut input = String::new();
    for _ in 0..64 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let verb = ["node", "send", "key", "cosign", "sync", "mine"][seed as usize % 6];
        input.push_str(&format!("{verb} ?{seed:x}\n"));
    }
    let rows = run(&[], &(input + "help\n"), 1);
    assert_eq!(rows.len(), 64);
    assert!(rows.iter().all(|r| r["ok"] == false));
}

#[test]
fn synced_history_recovery_round_trip() -> anyhow::Result<()> {
    use awl_recovery::{Lab, Outcome, Pin, Plan};

    const NOW: u64 = 1_700_000_040;
    const LIMIT: usize = 4 * 1024 * 1024;

    fn line(value: &Value) -> Vec<u8> {
        let mut bytes = awl::wire::canonical(value);
        bytes.push(b'\n');
        bytes
    }

    fn commit_and_retry(lab: &Lab, plan: &Plan) -> anyhow::Result<()> {
        assert_eq!(lab.recover(plan)?, Outcome::Ready);
        assert_eq!(lab.apply(plan)?, Outcome::Committed);
        assert_eq!(lab.apply(plan)?, Outcome::Already);
        assert_eq!(lab.recover(plan)?, Outcome::Already);
        Ok(())
    }

    let mut commands: Vec<_> = include_str!("../../examples/two-owners.txt")
        .lines()
        .collect();
    assert_eq!(commands.len(), 49);
    let sync = commands.iter().position(|&cmd| cmd == "sync a b").unwrap();
    commands.insert(sync + 1, "history b");
    let rows = run(&[], &(commands.join("\n") + "\n"), 0);
    assert_eq!(rows.len(), 50);
    assert!(rows.iter().all(|row| row["ok"] == true));

    let history = &rows[sync + 1]["result"];
    let meta = &history["ledger"];
    let blocks = history["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 15);
    assert_eq!(rows[sync]["result"]["height"], 14);
    assert_eq!(rows[sync]["result"]["tip"], blocks[14]["hash"]);

    let mut document = meta.clone();
    document["format"] = serde_json::json!("ai-work-ledger-chain");
    document["version"] = serde_json::json!(1);
    let settings = line(&document);

    // Derive synthetic pins from the session before staging either lab.
    let pin = |index: usize| Pin {
        chain: meta["chain_id"].as_str().unwrap().to_owned(),
        genesis: meta["genesis"].as_str().unwrap().to_owned(),
        height: blocks[index]["index"].as_u64().unwrap(),
        tip: blocks[index]["hash"].as_str().unwrap().to_owned(),
    };
    let genesis = pin(0);
    let penultimate = pin(13);
    let tip = pin(14);
    assert_eq!(genesis.height, 0);
    assert_eq!(genesis.tip, genesis.genesis);
    assert_eq!(penultimate.height, 13);
    assert_eq!(tip.height, 14);

    let first = line(&blocks[0]);
    let prefix: Vec<u8> = blocks[..14].iter().flat_map(line).collect();
    let full: Vec<u8> = blocks.iter().flat_map(line).collect();

    let forward = Plan::new(&settings, &first, &full, &genesis, &tip, NOW)?;
    let reverse = Plan::new(&settings, &full, &first, &tip, &genesis, NOW)?;
    let append = Plan::new(&settings, &prefix, &full, &penultimate, &tip, NOW)?;

    let lab = Lab::create(&forward)?;
    // A genesis-only image cannot authorize the last-block append.
    assert_eq!(
        lab.apply(&append).unwrap_err().to_string(),
        "unrecognized block image"
    );
    assert_eq!(lab.recover(&forward)?, Outcome::Ready);
    commit_and_retry(&lab, &forward)?;
    commit_and_retry(&lab, &reverse)?;
    assert_eq!(lab.recover(&forward)?, Outcome::Ready);

    let append_lab = Lab::create(&append)?;
    // A shared prefix without an undo marker is not a replacement state.
    assert_eq!(
        append_lab.apply(&forward).unwrap_err().to_string(),
        "intermediate replacement without undo"
    );
    assert_eq!(append_lab.recover(&append)?, Outcome::Ready);
    commit_and_retry(&append_lab, &append)?;

    // The import limit covers settings and block bytes together.
    let mut oversized = full.clone();
    oversized.resize(LIMIT - settings.len(), b' ');
    oversized.push(b'\n');
    assert_eq!(settings.len() + oversized.len(), LIMIT + 1);
    let error = Plan::new(&settings, &first, &oversized, &genesis, &tip, NOW)
        .err()
        .expect("oversized POST image accepted");
    assert_eq!(error.to_string(), "invalid POST image");
    assert_eq!(error.root_cause().to_string(), "input exceeds 4 MiB");

    Ok(())
}
