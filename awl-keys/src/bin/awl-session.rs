use anyhow::{Context, Result, bail, ensure};
use awl::{export, ledger, sync, wire};
use serde_json::{Value, json};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::process::ExitCode;

#[path = "session/actors.rs"]
mod actors;

use actors::{Actors, Sweep};

const CHAIN: &str = "awl-session-test";
const NOW: u64 = 1_700_000_040;
const TRIES: u64 = 4096;
const MAX_BLOCKS: usize = 32;
const MAX_STEPS: usize = 64;
const HELP: &str = "\
awl-session [--help | --synthetic-sweep]
Synthetic in-memory session. python_parity: not_claimed. No network or persistent keys.
At most 64 ASCII commands, each at most 256 bytes including LF.
OWNER = alice | bob
AGENT = worker | internal | external
REVIEWER = internal | external
ROLE = OWNER | AGENT
NODE = a | b
node start NODE | node run NODE | node status NODE | node stop NODE
peer add a b | sync a b
key new ROLE | key show ROLE | key settings OWNER CAP
send register-human OWNER | send register-agent OWNER AGENT
cosign AGENT | cancel
send transfer OWNER AGENT AMOUNT | send revoke OWNER AGENT
send claim worker | send attest REVIEWER pass|fail
send sweep AGENT (requires --synthetic-sweep and terminal input and output)
Copy the displayed confirmation exactly on the next line to return funds to the owner.
The confirmation counts toward the 64-command limit. Any other reply cancels.
mine OWNER | check NODE | history NODE
balance ROLE | reputation worker | receipt | help
CAP and AMOUNT are 1..50. Only a submits and mines.
One pending record or registration draft. Maximum 32 non-genesis blocks.";

struct Session {
    actors: Actors,
    meta: Value,
    blocks: [Vec<Value>; 2],
    running: [bool; 2],
    peer: bool,
}

fn node_id(name: &str) -> Result<usize> {
    match name {
        "a" => Ok(0),
        "b" => Ok(1),
        _ => bail!("unknown node"),
    }
}

fn head(meta: &Value, blocks: &[Value]) -> Result<Value> {
    let state = ledger::replay(meta, blocks, NOW).context("replay failed")?;
    Ok(json!({"height":state["height"],"tip":state["tip"]}))
}

impl Session {
    fn new() -> Result<Self> {
        let settings = json!({
            "difficulty":0,"max_tx_per_block":3,"tail_reward":15,
            "base_fee":1,"fee_mode":"miner","adjust_interval":32,
            "target_seconds":60,"max_adjust_factor":4,
            "rules_version":2,"rule_changes":[]
        });
        ensure!(wire::settings(CHAIN, &settings), "invalid settings");
        let (meta, genesis) = ledger::init(CHAIN, &settings, TRIES)?;
        let first = vec![genesis];
        ledger::replay(&meta, &first, NOW)?;
        Ok(Self {
            actors: Actors::new(),
            meta,
            blocks: [first.clone(), first],
            running: [false; 2],
            peer: false,
        })
    }

    fn idle(&self) -> Result<()> {
        ensure!(
            self.actors.pending().is_none() && !self.actors.drafted(),
            "slot occupied"
        );
        Ok(())
    }

    fn room(&self) -> Result<()> {
        // The genesis block occupies index zero.
        ensure!(self.blocks[0].len() <= MAX_BLOCKS, "block limit");
        Ok(())
    }

    fn history(&self, id: usize) -> Value {
        json!({"ledger":self.meta,"blocks":self.blocks[id]})
    }

    fn node(&mut self, action: &str, name: &str) -> Result<Value> {
        let id = node_id(name)?;
        let mut result = head(&self.meta, &self.blocks[id])?;
        match action {
            "start" => {
                self.idle()?;
                ensure!(!self.running[id], "already running");
                self.running[id] = true;
            }
            "stop" => {
                self.idle()?;
                ensure!(self.running[id], "node stopped");
                self.running[id] = false;
                self.peer = false;
            }
            "run" => {
                ensure!(self.running[id], "node stopped");
                result["tick"] = json!(true);
            }
            "status" => {}
            _ => bail!("unknown node command"),
        }
        result["node"] = json!(name);
        result["running"] = json!(self.running[id]);
        result["peer"] = json!(self.peer);
        result["pending"] = json!(id == 0 && self.actors.pending().is_some());
        result["drafted"] = json!(id == 0 && self.actors.drafted());
        Ok(result)
    }

    fn synchronize(&mut self) -> Result<Value> {
        self.idle()?;
        ensure!(self.running == [true, true] && self.peer, "inactive peer");
        let mut follower = self.history(1);
        sync::adopt(&mut follower, &self.history(0), NOW).context("sync rejected")?;
        let next = follower["blocks"].as_array().context("invalid snapshot")?;
        let result = head(&self.meta, next)?;
        self.blocks[1] = next.clone();
        Ok(result)
    }

    fn mine(&mut self, owner: &str) -> Result<Value> {
        ensure!(self.running[0], "node a stopped");
        ensure!(matches!(owner, "alice" | "bob"), "owner required");
        ensure!(!self.actors.drafted(), "registration draft outstanding");
        self.room()?;
        let miner = self
            .actors
            .address(owner)
            .context("owner key unavailable")?;
        let pending = self.actors.pending().map_or(&[][..], std::slice::from_ref);
        let blocks = &self.blocks[0];
        ledger::check_pending(&self.meta, blocks, pending, NOW).context("invalid pending")?;
        let block = ledger::mine(&self.meta, blocks, pending, miner, NOW, TRIES)
            .context("mining rejected")?;
        let mut next = blocks.clone();
        next.push(block);
        let result = head(&self.meta, &next)?;
        self.blocks[0] = next;
        self.actors.mined();
        Ok(result)
    }

    fn sweep_ready(&self) -> Result<()> {
        ensure!(self.running[0], "node a stopped");
        self.idle()?;
        self.room()
    }

    fn dispatch(
        &mut self,
        line: &[u8],
        synthetic_sweep: bool,
        prompt: &mut Option<Sweep>,
        remaining: usize,
    ) -> Result<Value> {
        // Every attempted reply consumes the prompt, including malformed input.
        let previous = prompt.take();
        ensure!(line.len() <= 256, "line too long");
        let line = line.strip_suffix(b"\n").context("unterminated line")?;
        ensure!(line.is_ascii(), "ASCII required");
        let text = std::str::from_utf8(line).context("invalid input")?;
        if let Some(sweep) = previous {
            ensure!(synthetic_sweep, "refused:no-prompt-source");
            self.sweep_ready()?;
            return self
                .actors
                .confirm_sweep(sweep, text, &self.meta, &self.blocks[0], NOW);
        }
        let words: Vec<_> = text.split_ascii_whitespace().collect();
        match words.as_slice() {
            ["send", "sweep", agent] if synthetic_sweep => {
                ensure!(remaining > 0, "no step left for confirmation");
                self.sweep_ready()?;
                let sweep = self
                    .actors
                    .prepare_sweep(agent, &self.meta, &self.blocks[0], NOW)?;
                let reply = sweep.prompt();
                *prompt = Some(sweep);
                Ok(reply)
            }
            _ => self.step(&words),
        }
    }

    fn step(&mut self, words: &[&str]) -> Result<Value> {
        let blocks = &self.blocks[0];
        match words {
            ["help"] => Ok(json!({"help":HELP})),
            ["node", action, name] => self.node(action, name),
            ["peer", "add", "a", "b"] => {
                self.idle()?;
                ensure!(self.running == [true, true], "both nodes must run");
                ensure!(!self.peer, "peer already registered");
                self.peer = true;
                Ok(json!({"peer":true}))
            }
            ["sync", "a", "b"] => self.synchronize(),
            ["mine", owner] => self.mine(owner),
            ["check", name] => head(&self.meta, &self.blocks[node_id(name)?]),
            ["history", name] => {
                let id = node_id(name)?;
                head(&self.meta, &self.blocks[id])?;
                Ok(self.history(id))
            }
            ["balance", role] => {
                let address = self.actors.address(role).context("role key unavailable")?;
                let state = ledger::replay(&self.meta, blocks, NOW).context("replay failed")?;
                let balances = state["balances"].as_object().context("missing balances")?;
                let balance = match balances.get(address) {
                    Some(v) => v.as_u64().context("invalid balance")?,
                    None => 0,
                };
                Ok(json!({"address":address,"balance":balance}))
            }
            ["reputation", "worker"] => {
                let addr = self
                    .actors
                    .address("worker")
                    .context("worker key unavailable")?;
                ledger::reputation(&self.meta, blocks, addr, NOW).context("reputation failed")
            }
            ["receipt"] => {
                let state = ledger::replay(&self.meta, blocks, NOW).context("replay failed")?;
                let works = state["works"].as_object().context("missing works")?;
                ensure!(works.len() == 1, "one confirmed work required");
                let id = works.keys().next().context("missing work")?;
                export::build(&self.meta, blocks, Some(id), None, false).context("receipt failed")
            }
            ["send", "sweep", ..] => bail!("refused:no-prompt-source"),
            ["key", ..] | ["send", ..] | ["cosign", ..] | ["cancel"] => {
                ensure!(self.running[0], "node a stopped");
                if !matches!(words, ["key", "show", _]) {
                    ensure!(self.actors.pending().is_none(), "pending record");
                    let resolving = matches!(words, ["cosign", _] | ["cancel"]);
                    ensure!(
                        self.actors.drafted() == resolving,
                        "invalid draft transition"
                    );
                    if matches!(words, ["send", ..] | ["cosign", ..]) {
                        self.room()?;
                    }
                }
                self.actors
                    .step(words, &self.meta, blocks, NOW)
                    .context("actor command rejected")
            }
            _ => bail!("unknown command"),
        }
    }
}

fn emit(out: &mut impl Write, reply: Result<Value>) -> io::Result<()> {
    let doc = match reply {
        Ok(value) => json!({"ok":true,"python_parity":"not_claimed","result":value}),
        Err(e) => json!({"ok":false,"python_parity":"not_claimed","error":e.to_string()}),
    };
    writeln!(out, "{doc}")?;
    out.flush()
}

fn both_terminals(input_tty: bool, output_tty: bool) -> bool {
    input_tty && output_tty
}

fn main() -> io::Result<ExitCode> {
    let mut out = io::stdout().lock();
    let mut args = std::env::args_os().skip(1);
    let synthetic_sweep = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(arg), None) if arg == "--synthetic-sweep" => true,
        (Some(arg), None) if arg == "--help" => {
            writeln!(out, "{HELP}")?;
            out.flush()?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => {
            emit(
                &mut out,
                Err(anyhow::anyhow!(
                    "usage: awl-session [--help | --synthetic-sweep]"
                )),
            )?;
            return Ok(ExitCode::FAILURE);
        }
    };
    let mut input = io::stdin().lock();
    if synthetic_sweep && !both_terminals(input.is_terminal(), out.is_terminal()) {
        emit(&mut out, Err(anyhow::anyhow!("refused:no-prompt-source")))?;
        return Ok(ExitCode::FAILURE);
    }
    let Ok(mut session) = Session::new() else {
        emit(
            &mut out,
            Err(anyhow::anyhow!("session initialization failed")),
        )?;
        return Ok(ExitCode::FAILURE);
    };
    let mut line = Vec::with_capacity(257);
    let mut status = ExitCode::SUCCESS;
    let mut prompt = None;
    for step in 0..MAX_STEPS {
        line.clear();
        match (&mut input).take(257).read_until(b'\n', &mut line) {
            Ok(0) if prompt.is_some() => {
                emit(&mut out, Err(anyhow::anyhow!("confirmation missing")))?;
                return Ok(ExitCode::FAILURE);
            }
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => {
                emit(&mut out, Err(anyhow::anyhow!("input failed")))?;
                return Ok(ExitCode::FAILURE);
            }
        }
        let fatal = line.len() > 256 || !line.ends_with(b"\n");
        let reply = session.dispatch(
            &line,
            synthetic_sweep && both_terminals(input.is_terminal(), out.is_terminal()),
            &mut prompt,
            MAX_STEPS - step - 1,
        );
        if reply.is_err() {
            status = ExitCode::FAILURE;
        }
        emit(&mut out, reply)?;
        if fatal {
            break;
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registered() -> Result<Session> {
        let mut s = Session::new()?;
        for command in [
            "node start a",
            "key new alice",
            "key new worker",
            "key new internal",
            "mine alice",
            "send register-human alice",
            "mine alice",
            "send register-agent alice worker",
            "cosign worker",
            "mine alice",
        ] {
            s.step(&command.split_ascii_whitespace().collect::<Vec<_>>())?;
        }
        Ok(s)
    }

    fn fund(s: &mut Session, amount: &str) -> Result<()> {
        s.step(&["send", "transfer", "alice", "worker", amount])?;
        s.mine("alice")?;
        Ok(())
    }

    fn request(s: &mut Session, prompt: &mut Option<Sweep>) -> Result<Value> {
        s.dispatch(b"send sweep worker\n", true, prompt, 10)
    }

    fn answer(doc: &Value) -> String {
        format!("{}\n", doc["confirm"].as_str().unwrap())
    }

    #[test]
    fn synthetic_sweep_signs_only_the_shown_owner_return() -> Result<()> {
        let mut s = registered()?;
        fund(&mut s, "7")?;
        let mut prompt = None;
        let doc = request(&mut s, &mut prompt)?;
        let body = &doc["synthetic_sweep"];
        assert_eq!(body["chain_id"], CHAIN);
        assert_eq!(body["genesis"], s.meta["genesis"]);
        assert_eq!(body["type"], "TRANSFER");
        assert_eq!(body["sender"], s.actors.address("worker")?);
        assert_eq!(body["payload"]["recipient"], s.actors.address("alice")?);
        assert_eq!(body["payload"]["amount"], 7);
        assert_eq!(body["fee"], 0);
        assert_eq!(body["nonce"], 0);
        let reply = answer(&doc);
        let digest = wire::sha(&wire::canonical(body));
        assert!(reply.starts_with(&format!("confirm {digest} ")));
        assert!(reply.len() <= 256);
        assert!(s.actors.pending().is_none());
        let result = s.dispatch(reply.as_bytes(), true, &mut prompt, 9)?;
        assert_eq!(result["pending"], true);
        assert!(prompt.is_none());
        let record = s.actors.pending().unwrap();
        assert_eq!(&record["body"], body);
        assert!(wire::signatures(record));
        assert_eq!(record["signatures"].as_object().unwrap().len(), 1);
        assert!(record["signatures"][s.actors.address("worker")?].is_string());
        s.mine("alice")?;
        assert_eq!(s.step(&["balance", "worker"])?["balance"], 0);
        assert!(s.dispatch(reply.as_bytes(), true, &mut prompt, 8).is_err());
        assert!(s.actors.pending().is_none());
        Ok(())
    }

    #[test]
    fn confirmation_is_exact_single_use_and_rechecked() -> Result<()> {
        let mut s = registered()?;
        fund(&mut s, "5")?;
        let mut prompt = None;
        let first = answer(&request(&mut s, &mut prompt)?);
        let before = s.blocks[0].len();
        assert!(s.dispatch(b"mine alice\n", true, &mut prompt, 9).is_err());
        assert_eq!(s.blocks[0].len(), before);
        assert!(prompt.is_none());
        let second = answer(&request(&mut s, &mut prompt)?);
        assert_ne!(first, second);
        assert!(s.dispatch(first.as_bytes(), true, &mut prompt, 9).is_err());
        assert!(prompt.is_none());
        assert!(s.dispatch(second.as_bytes(), true, &mut prompt, 8).is_err());
        for bad in [
            b"confirm wrong\n".to_vec(),
            b"cancel\n".to_vec(),
            b"\xff\n".to_vec(),
            b"unterminated".to_vec(),
            vec![b'x'; 257],
        ] {
            request(&mut s, &mut prompt)?;
            assert!(s.dispatch(&bad, true, &mut prompt, 9).is_err());
            assert!(prompt.is_none());
            assert!(s.actors.pending().is_none());
        }
        let reply = answer(&request(&mut s, &mut prompt)?);
        let changed = format!(" {}", reply);
        assert!(
            s.dispatch(changed.as_bytes(), true, &mut prompt, 9)
                .is_err()
        );
        let reply = answer(&request(&mut s, &mut prompt)?);
        fund(&mut s, "2")?;
        let err = s
            .dispatch(reply.as_bytes(), true, &mut prompt, 9)
            .unwrap_err();
        assert_eq!(err.to_string(), "stale or substituted sweep");
        assert!(s.actors.pending().is_none());
        assert!(prompt.is_none());
        assert_eq!(s.step(&["balance", "worker"])?["balance"], 7);
        Ok(())
    }

    #[test]
    fn sweep_rejects_unavailable_funds_and_occupied_slots() -> Result<()> {
        let mut s = registered()?;
        let mut prompt = None;
        assert_eq!(
            request(&mut s, &mut prompt).unwrap_err().to_string(),
            "insufficient funds"
        );
        assert!(prompt.is_none());
        assert!(s.actors.pending().is_none());
        fund(&mut s, "1")?;
        let doc = request(&mut s, &mut prompt)?;
        assert_eq!(doc["synthetic_sweep"]["payload"]["amount"], 1);
        assert_eq!(doc["synthetic_sweep"]["fee"], 0);
        let result = s.dispatch(answer(&doc).as_bytes(), true, &mut prompt, 9)?;
        assert_eq!(result["pending"], true);
        s.mine("alice")?;
        assert_eq!(s.step(&["balance", "worker"])?["balance"], 0);
        fund(&mut s, "4")?;
        s.step(&["send", "register-agent", "alice", "internal"])?;
        assert!(request(&mut s, &mut prompt).is_err());
        assert!(s.actors.drafted());
        s.step(&["cancel"])?;
        let reply = answer(&request(&mut s, &mut prompt)?);
        s.step(&["send", "revoke", "alice", "worker"])?;
        let pending = s.actors.pending().cloned();
        assert!(s.dispatch(reply.as_bytes(), true, &mut prompt, 9).is_err());
        assert!(request(&mut s, &mut prompt).is_err());
        assert_eq!(s.actors.pending(), pending.as_ref());
        s.mine("alice")?;
        assert!(prompt.is_none());
        assert!(s.actors.pending().is_none());
        let command = b"send sweep worker\n";
        assert!(s.dispatch(command, false, &mut prompt, 10).is_err());
        for (input_tty, output_tty) in [(false, false), (false, true), (true, false)] {
            let enabled = both_terminals(input_tty, output_tty);
            assert!(s.dispatch(command, enabled, &mut prompt, 10).is_err());
            assert!(prompt.is_none());
            let reply = answer(&request(&mut s, &mut prompt)?);
            assert!(
                s.dispatch(reply.as_bytes(), enabled, &mut prompt, 9)
                    .is_err()
            );
            assert!(prompt.is_none());
            assert!(s.actors.pending().is_none());
        }
        let doc = s.dispatch(command, both_terminals(true, true), &mut prompt, 10)?;
        assert_eq!(doc["synthetic_sweep"]["payload"]["amount"], 4);
        assert_eq!(
            doc["synthetic_sweep"]["payload"]["recipient"],
            s.actors.address("alice")?
        );
        let reply = answer(&doc);
        let result = s.dispatch(reply.as_bytes(), true, &mut prompt, 9)?;
        assert_eq!(result["pending"], true);
        assert!(prompt.is_none());
        s.mine("alice")?;
        assert_eq!(s.step(&["balance", "worker"])?["balance"], 0);
        assert!(s.dispatch(reply.as_bytes(), true, &mut prompt, 8).is_err());
        assert!(s.actors.pending().is_none());
        Ok(())
    }

    #[test]
    fn sweep_requires_interaction_running_node_and_room() -> Result<()> {
        let mut s = registered()?;
        fund(&mut s, "3")?;
        let mut prompt = None;
        let command = b"send sweep worker\n";
        assert!(s.dispatch(command, false, &mut prompt, 10).is_err());
        assert!(s.dispatch(command, true, &mut prompt, 0).is_err());
        assert!(
            s.dispatch(b"send sweep alice\n", true, &mut prompt, 9)
                .is_err()
        );
        assert!(
            s.dispatch(b"send sweep internal\n", true, &mut prompt, 9)
                .is_err()
        );
        assert!(
            s.dispatch(b"send sweep worker bob\n", true, &mut prompt, 9)
                .is_err()
        );
        assert!(
            s.step(&["send", "transfer", "worker", "alice", "2"])
                .is_err()
        );
        assert!(prompt.is_none());
        let reply = answer(&request(&mut s, &mut prompt)?);
        assert!(s.dispatch(reply.as_bytes(), false, &mut prompt, 9).is_err());
        assert!(prompt.is_none());
        s.step(&["node", "stop", "a"])?;
        assert!(request(&mut s, &mut prompt).is_err());
        s.step(&["node", "start", "a"])?;
        while s.blocks[0].len() < MAX_BLOCKS {
            s.mine("alice")?;
        }
        let reply = answer(&request(&mut s, &mut prompt)?);
        s.mine("alice")?;
        assert!(s.dispatch(reply.as_bytes(), true, &mut prompt, 9).is_err());
        assert_eq!(
            request(&mut s, &mut prompt).unwrap_err().to_string(),
            "block limit"
        );
        assert!(s.actors.pending().is_none());
        assert!(prompt.is_none());
        Ok(())
    }
}
