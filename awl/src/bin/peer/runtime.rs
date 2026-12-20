use super::{
    Action, Guard, LINE_LIMIT, Store, Tip, data, emit_error, next_line, parse_request, report,
};
use anyhow::{Context, Result, bail, ensure};
use awl::{ledger, wire};
use serde_json::{Value, json};
use std::io::{self, BufRead};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread;

#[path = "net.rs"]
mod net;
use net::Message;

struct Server {
    root: String,
    guard: Guard,
    tip: Tip,
    store: Store,
    feed_port: Option<u16>,
    sync: &'static str,
    pulled: u64,
}

fn read_input(tx: SyncSender<Message>) {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut line = Vec::new();
    loop {
        match next_line(&mut input, &mut line) {
            Ok(true) => {
                if tx.send(Message::Local(std::mem::take(&mut line))).is_err() {
                    return;
                }
            }
            Ok(false) => return,
            Err(error) => {
                if error.is::<io::Error>() || tx.send(Message::Invalid).is_err() {
                    return;
                }
                // Discard the entire oversized line before accepting another command.
                if line.len() < LINE_LIMIT || !matches!(input.skip_until(b'\n'), Ok(n) if n > 0) {
                    return;
                }
            }
        }
    }
}

fn head(core: &Value, at: Option<u64>) -> Option<Value> {
    let pins = &core["pins"];
    let height = pins["height"].as_u64()?;
    let at_hash = match at {
        None => Some(pins["tip"].as_str()?),
        Some(index) if index > height => None,
        Some(index) => {
            let block = core["history"]["blocks"].get(usize::try_from(index).ok()?)?;
            Some(block["hash"].as_str()?)
        }
    };
    Some(json!({
        "chain_id": pins["chain_id"],
        "genesis": pins["genesis"],
        "height": height,
        "tip": pins["tip"],
        "at_hash": at_hash
    }))
}

fn feed_reply(core: &Value, req: &Value) -> Option<Value> {
    match req.get("op")?.as_str()? {
        "head" => {
            data::fields(req, &["op", "at"]).ok()?;
            head(core, Some(req["at"].as_u64()?))
        }
        "block" => {
            data::fields(req, &["op", "height", "prev_hash"]).ok()?;
            let height = req["height"].as_u64()?;
            if height == 0 || !wire::is_hex(&req["prev_hash"], 64) {
                return None;
            }
            let block = core["history"]["blocks"].get(usize::try_from(height).ok()?)?;
            if block["index"].as_u64() != Some(height) || block["prev_hash"] != req["prev_hash"] {
                return None;
            }
            Some(json!({"block": block}))
        }
        _ => None,
    }
}

fn snapshot(core: &Value) -> Result<Value> {
    ensure!(
        core["pending"].as_array().is_some_and(Vec::is_empty),
        "snapshot requires empty pending records"
    );
    Ok(json!({
        "meta": core["history"]["ledger"],
        "blocks": core["history"]["blocks"],
        "tip": core["pins"]["tip"],
        "pending": []
    }))
}

impl Server {
    fn status(&self) -> Value {
        let mut status = self.tip.book.status();
        status["feed_port"] = json!(self.feed_port);
        status["sync"] = json!(self.sync);
        status["pulled"] = json!(self.pulled);
        status
    }

    fn check_head(&self, req: &Value) -> Result<()> {
        ensure!(
            req["expected_head"].as_str() == Some(self.tip.head.as_str()),
            "stale journal head"
        );
        Ok(())
    }

    fn block(&self, block: &Value, sender: &str, now: u64) -> Result<(Action, Value)> {
        data::fields(
            block,
            &[
                "index",
                "timestamp",
                "transactions",
                "prev_hash",
                "nonce",
                "hash",
            ],
        )?;
        let pins = &self.tip.book.core()["pins"];
        let height = pins["height"]
            .as_u64()
            .and_then(|n| n.checked_add(1))
            .context("invalid next height")?;
        ensure!(
            block["index"].as_u64() == Some(height) && block["prev_hash"] == pins["tip"],
            "block does not extend current tip"
        );
        let req = json!({"op": "block", "sender": sender, "block": block});
        let (action, result) = self.tip.dispatch(&req, Some(sender), &self.guard, now)?;
        let Action::Save(next, _) = &action else {
            bail!("block did not advance journal");
        };
        let updated = &next.book.core()["pins"];
        ensure!(
            result["outcome"].as_str() == Some("extended")
                && updated["height"].as_u64() == Some(height)
                && updated["tip"] == block["hash"],
            "unexpected block transition"
        );
        Ok((action, result))
    }

    fn command(&self, req: &Value, op: &str, now: u64) -> Result<(Action, Value)> {
        let super::Engine::V2(book) = &self.tip.book else {
            bail!("server requires a v2 journal");
        };
        let core = &book.core;
        match op {
            "status" => {
                data::fields(req, &["op"])?;
                Ok((Action::None, self.status()))
            }
            "snapshot" => {
                data::fields(req, &["op"])?;
                Ok((Action::None, snapshot(core)?))
            }
            "stop" => self.tip.dispatch(req, None, &self.guard, now),
            "record_status" | "expired" | "retained" => {
                data::fields(req, &["op", "id"])?;
                ensure!(wire::is_hex(&req["id"], 64), "invalid record id");
                if op == "record_status" {
                    let id = req["id"].as_str().context("invalid record id")?;
                    return Ok((Action::None, book.record_status(id)?));
                }
                let (Action::None, result) = self.tip.dispatch(req, None, &self.guard, now)? else {
                    bail!("unexpected lookup action");
                };
                Ok((Action::None, result))
            }
            "account" | "mine" => {
                if op == "mine" {
                    data::fields(req, &["op", "address", "expected_head"])?;
                    self.check_head(req)?;
                } else {
                    data::fields(req, &["op", "address"])?;
                }
                let address = req["address"].as_str().context("invalid address")?;
                let meta = &core["history"]["ledger"];
                let blocks = core["history"]["blocks"]
                    .as_array()
                    .context("missing blocks")?;
                let pending = core["pending"]
                    .as_array()
                    .context("missing pending records")?;
                if op == "mine" {
                    let block = ledger::mine(meta, blocks, pending, address, now, 10_000)?;
                    self.check_head(req)?;
                    return self.block(&block, "local", now);
                }
                let view = ledger::snapshot_view(meta, blocks, pending, address, now)?;
                Ok((
                    Action::None,
                    json!({
                        "address": address,
                        "chain_id": meta["chain_id"],
                        "genesis": meta["genesis"],
                        "account": view["account"]
                    }),
                ))
            }
            "submit" => {
                data::fields(req, &["op", "expected_head", "record"])?;
                self.check_head(req)?;
                let submit = json!({"op": "submit", "record": req["record"]});
                self.tip.dispatch(&submit, None, &self.guard, now)
            }
            "renew" => {
                data::fields(
                    req,
                    &["op", "expected_head", "record", "expired_episode", "proof"],
                )?;
                self.check_head(req)?;
                let renew = json!({
                    "op": "renew",
                    "record": req["record"],
                    "expired_episode": req["expired_episode"],
                    "proof": req["proof"]
                });
                self.tip.dispatch(&renew, None, &self.guard, now)
            }
            _ => bail!("unknown server operation"),
        }
    }

    fn checked_reply(&self, op: &str, action: &Action, result: Value) -> Result<Vec<u8>> {
        let tip = match action {
            Action::Save(next, _) => next.as_ref(),
            _ => &self.tip,
        };
        if op == "mine" {
            // Replay checks the full block result, including any promotions.
            tip.reply(&self.root, "block", result)?;
            let pins = &tip.book.core()["pins"];
            return tip.reply(
                &self.root,
                op,
                json!({
                    "height": pins["height"], "tip": pins["tip"]
                }),
            );
        }
        let reply = tip.reply(&self.root, op, result)?;
        if op == "snapshot" {
            ensure!(reply.len() < 4 * 1024 * 1024, "snapshot too large");
        }
        Ok(reply)
    }

    fn save(&mut self, next: Tip, event: &Value) -> Result<()> {
        self.store.append(next.generation, event)?;
        self.tip = next;
        Ok(())
    }

    fn local(&mut self, line: &[u8]) -> Result<bool> {
        let req = match parse_request(line) {
            Ok(req) => req,
            Err(_) => {
                emit_error(self.tip.generation, "invalid_request")?;
                return Ok(false);
            }
        };
        let op = req["op"].as_str().unwrap_or("");
        let (action, result) = match self.command(&req, op, data::now()?) {
            Ok(response) => response,
            Err(error) => {
                let label = if error.is::<data::StateLimit>() {
                    "state_too_large"
                } else if error.is::<data::QueueLimit>() {
                    "queue_full"
                } else {
                    "invalid_request"
                };
                emit_error(self.tip.generation, label)?;
                return Ok(false);
            }
        };
        let reply = match self.checked_reply(op, &action, result) {
            Ok(bytes) => bytes,
            Err(_) => {
                emit_error(self.tip.generation, "response_too_large")?;
                return Ok(false);
            }
        };
        let stop = matches!(&action, Action::Stop);
        match action {
            Action::Save(next, event) => {
                if let Err(error) = self.save(*next, &event) {
                    emit_error(self.tip.generation, "store_failed")?;
                    return Err(error);
                }
            }
            Action::None | Action::Stop => {}
            Action::Bind(_) => bail!("unexpected server binding"),
        }
        report::emit(&reply)?;
        Ok(stop)
    }

    fn import(&mut self, block: &Value) -> Result<bool> {
        let now = data::now()?;
        let Ok((Action::Save(next, event), result)) = self.block(block, "sync", now) else {
            return Ok(false);
        };
        if next.reply(&self.root, "block", result).is_err() {
            return Ok(false);
        }
        let pulled = self.pulled.checked_add(1).context("pull count overflow")?;
        // Publication errors are terminal even if the network caller has gone away.
        self.save(*next, &event)?;
        self.pulled = pulled;
        Ok(true)
    }
}

pub(super) fn run(
    root: String,
    guard: Guard,
    tip: Tip,
    store: Store,
    feed: Option<u16>,
    pull: Option<u16>,
) -> Result<()> {
    let (tx, rx) = sync_channel(8);
    let feed_port = net::start(feed, pull, tx.clone())?;
    let mut server = Server {
        root,
        guard,
        tip,
        store,
        feed_port,
        sync: if pull.is_some() { "starting" } else { "off" },
        pulled: 0,
    };
    report::emit(&server.tip.reply(&server.root, "status", server.status())?)?;
    let input_tx = tx.clone();
    let _input = thread::Builder::new()
        .name("awl-local-input".into())
        .spawn(move || read_input(input_tx))?;
    // Retain a sender so EOF alone never shuts down a foreground node.
    let _keep_alive = tx;
    loop {
        match rx.recv()? {
            Message::Local(line) => {
                if server.local(&line)? {
                    return Ok(());
                }
            }
            Message::Invalid => emit_error(server.tip.generation, "invalid_request")?,
            Message::Feed(req, reply) => {
                let _ = reply.try_send(feed_reply(server.tip.book.core(), &req));
            }
            Message::Cursor(reply) => {
                if let Some(cursor) = head(server.tip.book.core(), None) {
                    let _ = reply.try_send(cursor);
                }
            }
            Message::Import(block, ack) => {
                let accepted = server.import(&block)?;
                server.sync = if accepted { "advanced" } else { "rejected" };
                let _ = ack.try_send(accepted);
            }
            Message::State(state) => server.sync = state,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_record_operations_are_not_feed_operations() {
        let core = json!({"pending": [], "held": [], "history": {"blocks": []}});
        let id = "0".repeat(64);
        for op in ["record_status", "expired", "retained"] {
            assert!(feed_reply(&core, &json!({"op": op, "id": id})).is_none());
        }
        let renew = json!({
            "op": "renew",
            "expected_head": id,
            "record": {},
            "expired_episode": id,
            "proof": {}
        });
        assert!(feed_reply(&core, &renew).is_none());
    }

    #[test]
    fn snapshot_requires_an_explicit_empty_pending_array() {
        let mut core = json!({});
        assert!(snapshot(&core).is_err());
        for pending in [json!(null), json!(0), json!({}), json!([{}])] {
            core["pending"] = pending;
            assert!(snapshot(&core).is_err());
        }
    }
}
