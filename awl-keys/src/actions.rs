//! Registration reservations depend on one intact agent wallet directory.
//! A conflicting body, including a replacement nonce, has no automatic recovery.
use super::{
    AgentPrompt, OwnerPrompt, Password, Pins, invalid, key_path, role_view::Verified, sign, submit,
    verified_material, wallet_io,
};
use crate::{PublicIdentity, Scalar};
use anyhow::{Result, ensure};
use awl::{ledger, wire};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    path::Path,
};

type Commit<'a> = Option<(&'a str, &'a str)>;

#[derive(Clone, Copy)]
enum Action<'a> {
    Register(&'a Path, &'a str, &'a str),
    Fund(u64, u64),
    Claim(&'a str, &'a str, &'a str, &'a str, Commit<'a>),
    Attest(&'a str, &'a str, Commit<'a>),
    Revoke,
    Sweep,
}

fn positive(text: &str) -> Result<u64> {
    ensure!(!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()));
    let n = text.parse::<u64>()?;
    ensure!((1..=50).contains(&n));
    Ok(n)
}

fn optional_commit<'a>(args: &[&'a str], expected: &str) -> Result<Commit<'a>> {
    match args {
        &[] => Ok(None),
        &[flag, scheme, value] if flag == expected && wire::commitment(scheme, value) => {
            Ok(Some((scheme, value)))
        }
        _ => Err(invalid()),
    }
}

fn parse<'a>(args: &[&'a str]) -> Result<(&'a Path, Action<'a>)> {
    let (key, action) = match args {
        &["register-agent", key, second, name, model] => {
            (key, Action::Register(key_path(second)?, name, model))
        }
        &["fund-agent", key, records, "--cap", cap] => {
            (key, Action::Fund(positive(records)?, positive(cap)?))
        }
        &["claim-work", key, task, kind, scheme, output, ref tail @ ..] => {
            ensure!(wire::commitment(scheme, output));
            let input = optional_commit(tail, "--input-commit")?;
            (key, Action::Claim(task, kind, scheme, output, input))
        }
        &["attest", key, work_id, verdict, ref tail @ ..] => {
            ensure!(wire::is_hex(&json!(work_id), 64));
            ensure!(matches!(verdict, "pass" | "fail"));
            let evidence = optional_commit(tail, "--evidence-commit")?;
            (key, Action::Attest(work_id, verdict, evidence))
        }
        &["revoke-agent", key] => (key, Action::Revoke),
        &["sweep-agent", key] => (key, Action::Sweep),
        _ => return Err(invalid()),
    };
    Ok((key_path(key)?, action))
}

fn number(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .filter(|&n| n < 1_u64 << 63)
        .ok_or_else(invalid)
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .filter(|&n| n < 1_u64 << 63)
        .ok_or_else(invalid)
}

fn balance(account: &Value) -> Result<u64> {
    let n = number(&account["pending_balance"])?;
    ensure!(number(&account["balance"])? == n);
    Ok(n)
}

impl Action<'_> {
    fn agent_sender(self) -> bool {
        matches!(self, Self::Claim(..) | Self::Attest(..) | Self::Sweep)
    }

    fn work_payload(self) -> Result<(&'static str, Value)> {
        let (kind, mut payload, field, commit) = match self {
            Self::Claim(task, kind, scheme, output, input) => (
                "WORK_CLAIM",
                json!({
                    "task_ref": task, "kind": kind, "commitment_scheme": scheme,
                    "output_commit": output
                }),
                "input_commit",
                input,
            ),
            Self::Attest(work_id, verdict, evidence) => (
                "ATTEST",
                json!({"work_id": work_id, "verdict": verdict}),
                "evidence_commit",
                evidence,
            ),
            _ => return Err(invalid()),
        };
        if let Some((scheme, value)) = commit {
            payload[field] = json!({"scheme": scheme, "value": value});
        }
        Ok((kind, payload))
    }

    fn permissions(self, human: &Value, ai: &Value, owner: &str) -> Result<()> {
        ensure!(human["owner"].as_str() == Some(owner));
        ensure!(human["revoked"].as_bool() == Some(false));
        ensure!(ai["revoked"].as_bool() == Some(matches!(self, Self::Sweep)));
        if matches!(self, Self::Register(..)) {
            ensure!(ai.get("owner") == Some(&Value::Null));
        } else {
            ensure!(ai["owner"].as_str() == Some(owner));
        }
        Ok(())
    }

    // Returns (fee, transfer amount). Each funded work record costs exactly one.
    fn amounts(self, settings: &Value, human: u64, ai: u64) -> Result<(u64, u64)> {
        let base = match settings["fee_mode"].as_str() {
            Some("miner") => 0,
            Some("burn") => number(&settings["base_fee"])?,
            _ => return Err(invalid()),
        };
        let (fee, amount) = match self {
            Self::Register(..) => (5, 0),
            Self::Revoke | Self::Claim(..) | Self::Attest(..) => (1, 0),
            Self::Fund(records, cap) => {
                ensure!(records > 0 && cap <= 50 && add(ai, records)? <= cap);
                (base.max(1), records)
            }
            Self::Sweep => {
                let amount = ai
                    .checked_sub(base)
                    .filter(|&n| n > 0)
                    .ok_or_else(invalid)?;
                add(human, amount)?;
                (base, amount)
            }
        };
        let available = if self.agent_sender() { ai } else { human };
        ensure!(add(fee, amount)? <= available);
        Ok((fee, amount))
    }
}

// Only inspect the confirmed blocks already authenticated by Verified::load.
fn registered_keys<'a>(
    blocks: &'a [Value],
    owner: &str,
    agent: &str,
    action: Action<'_>,
) -> Result<(&'a str, Option<&'a str>)> {
    let mut human_key = None;
    let mut ai_key = None;
    let mut work_found = false;
    for block in blocks {
        for record in block["transactions"].as_array().ok_or_else(invalid)? {
            let body = &record["body"];
            let payload = &body["payload"];
            match body["type"].as_str() {
                Some("HUMAN_REGISTER") if body["sender"] == owner => {
                    ensure!(human_key.is_none());
                    human_key = Some(body["sender_pubkey"].as_str().ok_or_else(invalid)?);
                }
                Some("AI_REGISTER") if payload["agent_address"] == agent => {
                    ensure!(ai_key.is_none() && body["sender"] == owner);
                    ensure!(human_key.is_some() && body["sender_pubkey"].as_str() == human_key);
                    ai_key = Some(payload["agent_pubkey"].as_str().ok_or_else(invalid)?);
                }
                Some("WORK_CLAIM") => match action {
                    Action::Claim(_, _, scheme, output, _) if body["sender"] == agent => {
                        ensure!(
                            payload["commitment_scheme"] != scheme
                                || payload["output_commit"] != output
                        );
                    }
                    Action::Attest(work_id, ..) if wire::id(record) == work_id => {
                        ensure!(body["sender"].as_str().ok_or_else(invalid)? != agent);
                        work_found = true;
                    }
                    _ => {}
                },
                Some("ATTEST") if body["sender"] == agent => {
                    if let Action::Attest(work_id, ..) = action {
                        ensure!(payload["work_id"] != work_id);
                    }
                }
                _ => {}
            }
        }
    }
    ensure!(!matches!(action, Action::Attest(..)) || work_found);
    ensure!(ai_key.is_none() == matches!(action, Action::Register(..)));
    Ok((human_key.ok_or_else(invalid)?, ai_key))
}

fn unlock(path: &Path, agent: bool, address: &str) -> Result<(PublicIdentity, Scalar)> {
    let encoded = wallet_io::load(path)?;
    writeln!(
        io::stderr().lock(),
        "{} wallet",
        if agent { "Agent" } else { "Owner" }
    )?;
    let password = Password(wallet_io::password(false)?);
    let material = if agent {
        verified_material(&encoded, &AgentPrompt(&password))?
    } else {
        verified_material(&encoded, &OwnerPrompt(&password))?
    };
    ensure!(material.0.address == address);
    Ok(material)
}

pub(super) fn run(words: &[&str]) -> Result<Value> {
    let [
        args @ ..,
        "--snapshot",
        snapshot,
        "--status",
        status,
        "--chain",
        chain,
        "--genesis",
        genesis,
        "--head",
        head,
        "--tip",
        tip,
        "--nonce",
        nonce,
        "--owner",
        owner,
        "--agent",
        agent,
    ] = words
    else {
        return Err(invalid());
    };
    let (path, action) = parse(args)?;
    let pins = Pins::new(chain, genesis, head, nonce)?;
    let (owner, agent) = (*owner, *agent);
    ensure!(owner != agent && wire::is_hex(&json!(owner), 40) && wire::is_hex(&json!(agent), 40));
    ensure!(wire::is_hex(&json!(tip), 64));
    let view = Verified::load(
        Path::new(snapshot),
        Path::new(status),
        &pins,
        tip,
        owner,
        agent,
    )?;
    action.permissions(&view.owner, &view.agent, owner)?;
    let (owner_key, agent_key) = registered_keys(&view.blocks, owner, agent, action)?;
    let (sender, expected_key, account) = if action.agent_sender() {
        (agent, agent_key.ok_or_else(invalid)?, &view.agent)
    } else {
        (owner, owner_key, &view.owner)
    };
    let next = number(&account["next_nonce"])?;
    if matches!(action, Action::Register(..)) && pins.nonce < next {
        writeln!(
            io::stderr().lock(),
            "HOLD: owner nonce consumed; no automatic registration recovery"
        )?;
        return Err(invalid());
    }
    ensure!(next == pins.nonce);
    let (fee, amount) = action.amounts(
        &view.meta["settings"],
        balance(&view.owner)?,
        balance(&view.agent)?,
    )?;
    let (public, scalar) = unlock(path, action.agent_sender(), sender)?;
    ensure!(public.public_key == expected_key);
    let mut second = None;
    let (kind, payload) = match action {
        Action::Register(key, name, model) => {
            let (identity, secret) = unlock(key, true, agent)?;
            let payload = json!({"agent_address": agent, "agent_pubkey": identity.public_key,
                                 "name": name, "model_label": model});
            second = Some((key, identity, secret));
            ("AI_REGISTER", payload)
        }
        Action::Fund(..) => ("TRANSFER", json!({"recipient": agent, "amount": amount})),
        Action::Claim(..) | Action::Attest(..) => action.work_payload()?,
        Action::Revoke => ("AI_REVOKE", json!({"agent_address": agent})),
        Action::Sweep => ("TRANSFER", json!({"recipient": owner, "amount": amount})),
    };
    let mut record = json!({
        "body": {"version": 2, "chain_id": pins.chain, "genesis": pins.genesis,
                 "type": kind, "sender": sender, "sender_pubkey": public.public_key,
                 "fee": fee, "nonce": pins.nonce, "payload": payload},
        "signatures": {}
    });
    ensure!(wire::record_form(&record, pins.chain, pins.genesis));
    writeln!(
        io::stderr().lock(),
        "{} confirmation",
        if action.agent_sender() {
            "Agent"
        } else {
            "Owner"
        }
    )?;
    wallet_io::confirm(&record["body"], pins.head)?;
    if second.is_some() {
        writeln!(io::stderr().lock(), "Agent confirmation")?;
        wallet_io::confirm(&record["body"], pins.head)?;
    }
    view.recheck()?;
    if let Some((key, identity, secret)) = second {
        if wallet_io::reserve(key, agent, &wire::id(&record)).is_err() {
            writeln!(
                io::stderr().lock(),
                "HOLD: registration reservation conflict or failure; no automatic recovery"
            )?;
            return Err(invalid());
        }
        view.recheck()?;
        sign(&mut record, &identity, secret)?;
    }
    sign(&mut record, &public, scalar)?;
    ledger::check_pending(
        &view.meta,
        &view.blocks,
        std::slice::from_ref(&record),
        view.now,
    )?;
    submit(record, &pins)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn funding_and_sweep_bounds() -> Result<()> {
        let miner = json!({"fee_mode": "miner", "base_fee": 2});
        let burn = json!({"fee_mode": "burn", "base_fee": 2});
        let fund = Action::Fund(5, 50);
        assert_eq!(fund.amounts(&miner, 6, 45)?, (1, 5));
        assert_eq!(fund.amounts(&burn, 7, 0)?, (2, 5));
        assert!(fund.amounts(&miner, 6, 46).is_err());
        assert!(fund.amounts(&burn, 6, 0).is_err());
        assert_eq!(Action::Sweep.amounts(&miner, 0, 4)?, (0, 4));
        assert_eq!(Action::Sweep.amounts(&burn, 0, 4)?, (2, 2));
        assert!(Action::Sweep.amounts(&burn, 0, 2).is_err());
        assert!(Action::Sweep.amounts(&miner, i64::MAX as u64, 1).is_err());
        for n in ["0", "51", "-1", "+1", "18446744073709551616"] {
            assert!(parse(&["fund-agent", "owner.key", n, "--cap", "50"]).is_err());
            assert!(parse(&["fund-agent", "owner.key", "1", "--cap", n]).is_err());
        }
        Ok(())
    }

    #[test]
    fn revoked_agent_can_only_sweep() {
        let human = json!({"owner": "h", "revoked": false});
        let mut ai = human.clone();
        let claim = Action::Claim("task", "code", "scheme", "output", None);
        for action in [Action::Fund(1, 5), claim, Action::Revoke] {
            assert!(action.permissions(&human, &ai, "h").is_ok());
        }
        assert!(Action::Sweep.permissions(&human, &ai, "h").is_err());
        ai["revoked"] = json!(true);
        assert!(Action::Sweep.permissions(&human, &ai, "h").is_ok());
        for action in [Action::Fund(1, 5), claim, Action::Revoke] {
            assert!(action.permissions(&human, &ai, "h").is_err());
        }
        ai["owner"] = json!("other");
        assert!(Action::Sweep.permissions(&human, &ai, "h").is_err());
    }

    #[test]
    fn work_flags_are_optional_exact_and_action_specific() -> Result<()> {
        let digest = "a".repeat(64);
        let id = digest.as_str();
        let scheme = "git-sha1-v1";
        let git = format!("repo@{}", "b".repeat(40));
        let value = git.as_str();
        let claim = ["claim-work", "a.key", "ref", "code", "sha256-salted-v1", id];
        let attest = ["attest", "a.key", id, "fail"];
        for (base, flag, wrong, kind, field, mut expected) in [
            (
                claim.as_slice(),
                "--input-commit",
                "--evidence-commit",
                "WORK_CLAIM",
                "input_commit",
                json!({"task_ref": "ref", "kind": "code",
                       "commitment_scheme": "sha256-salted-v1", "output_commit": id}),
            ),
            (
                attest.as_slice(),
                "--evidence-commit",
                "--input-commit",
                "ATTEST",
                "evidence_commit",
                json!({"work_id": id, "verdict": "fail"}),
            ),
        ] {
            let (_, plain) = parse(base)?;
            assert!(plain.agent_sender());
            assert_eq!(plain.work_payload()?, (kind, expected.clone()));
            let mut words = base.to_vec();
            words.extend([flag, scheme, value]);
            let (_, action) = parse(&words)?;
            expected[field] = json!({"scheme": scheme, "value": value});
            assert_eq!(action.work_payload()?, (kind, expected));
            for tail in [
                vec![flag],
                vec![flag, scheme],
                vec![flag, scheme, ""],
                vec![flag, scheme, id],
                vec![flag, "unknown", value],
                vec![wrong, scheme, value],
                vec!["--unknown", scheme, value],
                vec![flag, scheme, value, "extra"],
                vec![flag, scheme, value, flag, scheme, value],
            ] {
                let mut bad = base.to_vec();
                bad.extend(tail);
                assert!(parse(&bad).is_err());
            }
        }
        assert!(parse(&["attest", "a.key", id]).is_err());
        assert!(parse(&["attest", "a.key", id, "PASS"]).is_err());
        assert!(parse(&["attest", "a.key", id, ""]).is_err());
        for bad in [
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            assert!(parse(&["attest", "a.key", &bad, "pass"]).is_err());
        }
        assert!(parse(&["claim-work", "a.key", "ref", "code", scheme, "bad"]).is_err());
        Ok(())
    }

    #[test]
    fn attest_requires_active_agent_and_agent_funds() -> Result<()> {
        let id = "c".repeat(64);
        let (_, action) = parse(&["attest", "a.key", &id, "pass"])?;
        assert!(action.agent_sender());
        let human = json!({"owner": "h", "revoked": false});
        let mut ai = human.clone();
        action.permissions(&human, &ai, "h")?;
        let settings = json!({"fee_mode": "burn", "base_fee": 2});
        assert_eq!(action.amounts(&settings, 0, 1)?, (1, 0));
        assert!(action.amounts(&settings, 50, 0).is_err());
        ai["revoked"] = json!(true);
        assert!(action.permissions(&human, &ai, "h").is_err());
        ai["revoked"] = json!(false);
        for owner in [json!(null), json!("other")] {
            ai["owner"] = owner;
            assert!(action.permissions(&human, &ai, "h").is_err());
        }
        Ok(())
    }

    #[test]
    fn attest_requires_confirmed_other_work_and_unique_sender() -> Result<()> {
        let work = json!({"body": {"type": "WORK_CLAIM", "sender": "b",
                                  "payload": {"output_commit": "x"}}});
        let id = wire::id(&work);
        let action = Action::Attest(&id, "pass", None);
        let mut blocks = vec![json!({"transactions": [
            {"body": {"type": "HUMAN_REGISTER", "sender": "h", "sender_pubkey": "hp"}},
            {"body": {"type": "AI_REGISTER", "sender": "h", "sender_pubkey": "hp",
                      "payload": {"agent_address": "a", "agent_pubkey": "ap"}}},
            {"body": {"type": "AI_REGISTER", "sender": "h", "sender_pubkey": "hp",
                      "payload": {"agent_address": "b", "agent_pubkey": "bp"}}}
        ]})];
        assert!(registered_keys(&blocks, "h", "a", action).is_err());
        blocks.push(json!({"transactions": [work]}));
        assert_eq!(
            registered_keys(&blocks, "h", "a", action)?,
            ("hp", Some("ap"))
        );
        assert!(registered_keys(&blocks, "h", "b", action).is_err());
        assert!(registered_keys(&blocks, "h", "h", action).is_err());
        let other = wire::id(&blocks[0]["transactions"][0]);
        let absent = Action::Attest(&other, "pass", None);
        assert!(registered_keys(&blocks, "h", "a", absent).is_err());
        blocks.push(json!({"transactions": [
            {"body": {"type": "ATTEST", "sender": "h",
                      "payload": {"work_id": id, "verdict": "pass"}}},
            {"body": {"type": "ATTEST", "sender": "a",
                      "payload": {"work_id": other, "verdict": "pass"}}}
        ]}));
        assert!(registered_keys(&blocks, "h", "a", action).is_ok());
        blocks.push(json!({"transactions": [
            {"body": {"type": "ATTEST", "sender": "a",
                      "payload": {"work_id": id, "verdict": "fail"}}}
        ]}));
        assert!(registered_keys(&blocks, "h", "a", action).is_err());
        Ok(())
    }

    #[test]
    fn claims_are_unique_per_agent_scheme_and_output() -> Result<()> {
        let blocks = [json!({"transactions": [
            {"body": {"type": "HUMAN_REGISTER", "sender": "h", "sender_pubkey": "hp"}},
            {"body": {"type": "AI_REGISTER", "sender": "h", "sender_pubkey": "hp",
                      "payload": {"agent_address": "a", "agent_pubkey": "ap"}}},
            {"body": {"type": "WORK_CLAIM", "sender": "a",
                      "payload": {"commitment_scheme": "s", "output_commit": "x"}}},
            {"body": {"type": "WORK_CLAIM", "sender": "b",
                      "payload": {"commitment_scheme": "s", "output_commit": "y"}}}
        ]})];
        let duplicate = Action::Claim("new", "code", "s", "x", None);
        assert!(registered_keys(&blocks, "h", "a", duplicate).is_err());
        let digest = "a".repeat(64);
        let input = Some(("sha256-salted-v1", digest.as_str()));
        let with_input = Action::Claim("new", "code", "s", "x", input);
        assert!(registered_keys(&blocks, "h", "a", with_input).is_err());
        for action in [
            Action::Claim("t", "code", "s", "y", None),
            Action::Claim("t", "code", "z", "x", None),
        ] {
            assert_eq!(
                registered_keys(&blocks, "h", "a", action)?,
                ("hp", Some("ap"))
            );
        }
        Ok(())
    }
}
