use super::Pins;
use anyhow::{Context, Result, ensure};
use awl::{ledger, wire};
use rustix::fs::{Mode, OFlags, open};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const LIMIT: u64 = 4 * 1024 * 1024;

#[derive(PartialEq, Eq)]
struct Input {
    path: PathBuf,
    identity: (u64, u64, i64, i64),
    bytes: Vec<u8>,
}

impl Input {
    fn read(path: &Path) -> Result<Self> {
        let flags =
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
        let file = File::from(open(path, flags, Mode::empty())?);
        let metadata = file.metadata()?;
        ensure!(metadata.is_file() && (1..=LIMIT).contains(&metadata.len()));
        let identity = (
            metadata.dev(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        );
        let mut bytes = Vec::new();
        (&file).take(LIMIT + 1).read_to_end(&mut bytes)?;
        let after = file.metadata()?;
        ensure!(bytes.len() as u64 == metadata.len() && after.len() == metadata.len());
        ensure!(identity == (after.dev(), after.ino(), after.ctime(), after.ctime_nsec()));
        Ok(Self {
            path: path.to_owned(),
            identity,
            bytes,
        })
    }
}

pub(super) struct Verified {
    pub(super) meta: Value,
    pub(super) blocks: Vec<Value>,
    pub(super) owner: Value,
    pub(super) agent: Value,
    pub(super) now: u64,
    snapshot: Input,
    status: Input,
}

fn reply(bytes: &[u8], op: &str, pins: &Pins<'_>) -> Result<Value> {
    let value = wire::parse(bytes)?;
    ensure!(value.as_object().is_some_and(|m| m.len() == 9));
    ensure!(wire::is_hex(&value["root"], 64));
    ensure!(value["head"].as_str() == Some(pins.head));
    ensure!(value["generation"].as_u64().is_some());
    ensure!(value["authorization"].as_bool() == Some(false));
    ensure!(value["freshness"].as_str() == Some("unknown"));
    ensure!(value["finality"].as_str() == Some("none"));
    ensure!(value["op"].as_str() == Some(op));
    ensure!(value["ok"].as_bool() == Some(true) && value["result"].is_object());
    Ok(value)
}

fn checked_pair(
    snapshot: &[u8],
    status: &[u8],
    pins: &Pins<'_>,
    tip: &str,
) -> Result<(Value, Vec<Value>)> {
    ensure!(wire::is_hex(&json!(tip), 64));
    let mut snapshot = reply(snapshot, "snapshot", pins)?;
    let status = reply(status, "status", pins)?;
    ensure!(snapshot["root"] == status["root"] && snapshot["generation"] == status["generation"]);
    let result = &mut snapshot["result"];
    ensure!(result.as_object().is_some_and(|m| m.len() == 4));
    ensure!(result["pending"].as_array().is_some_and(Vec::is_empty));
    ensure!(result["tip"].as_str() == Some(tip));
    ensure!(result["meta"]["chain_id"].as_str() == Some(pins.chain));
    ensure!(result["meta"]["genesis"].as_str() == Some(pins.genesis));
    let state = &status["result"];
    ensure!(state["pending"].as_u64() == Some(0));
    ensure!(state["tip"].as_str() == Some(tip));
    ensure!(state["pulled"].as_u64().is_some());
    ensure!(matches!(
        state["sync"].as_str(),
        Some(
            "off"
                | "starting"
                | "caught_up"
                | "advanced"
                | "fork"
                | "behind"
                | "offline"
                | "rejected"
        )
    ));
    let port = state.get("feed_port").context("missing feed port")?;
    ensure!(port.is_null() || port.as_u64().is_some_and(|n| (1..=65535).contains(&n)));
    for key in ["chain_id", "genesis"] {
        if let Some(value) = state.get(key) {
            ensure!(value == &result["meta"][key]);
        }
    }
    let height = state["height"].as_u64().context("invalid status height")?;
    let blocks = std::mem::take(result["blocks"].as_array_mut().context("missing blocks")?);
    ensure!(height.checked_add(1) == Some(u64::try_from(blocks.len())?));
    ensure!(
        blocks
            .last()
            .is_some_and(|block| block["hash"].as_str() == Some(tip))
    );
    Ok((result["meta"].take(), blocks))
}

impl Verified {
    pub(super) fn load(
        snapshot: &Path,
        status: &Path,
        pins: &Pins<'_>,
        tip: &str,
        owner: &str,
        agent: &str,
    ) -> Result<Self> {
        ensure!(
            owner != agent && wire::is_hex(&json!(owner), 40) && wire::is_hex(&json!(agent), 40)
        );
        let snapshot = Input::read(snapshot)?;
        let status = Input::read(status)?;
        let (meta, blocks) = checked_pair(&snapshot.bytes, &status.bytes, pins, tip)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let summary = ledger::replay(&meta, &blocks, now)?;
        ensure!(summary["tip"].as_str() == Some(tip));
        ensure!(summary["height"].as_u64() == u64::try_from(blocks.len())?.checked_sub(1));
        let account = |address: &str| -> Result<Value> {
            let mut view = ledger::snapshot_view(&meta, &blocks, &[], address, now)?;
            ensure!(view["account"].is_object());
            Ok(view["account"].take())
        };
        let owner = account(owner)?;
        let agent = account(agent)?;
        Ok(Self {
            meta,
            blocks,
            owner,
            agent,
            now,
            snapshot,
            status,
        })
    }

    pub(super) fn recheck(&self) -> Result<()> {
        ensure!(Input::read(&self.snapshot.path)? == self.snapshot);
        ensure!(Input::read(&self.status.path)? == self.status);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_mismatched_or_pending_replies_before_replay() -> Result<()> {
        let genesis = "a".repeat(64);
        let head = "b".repeat(64);
        let pins = Pins::new("demo", &genesis, &head, "0")?;
        let envelope = |op: &str, result: Value| {
            json!({
                "op": op, "ok": true, "root": "c".repeat(64), "generation": 3,
                "head": head, "authorization": false, "freshness": "unknown",
                "finality": "none", "result": result
            })
        };
        let snapshot = envelope(
            "snapshot",
            json!({
                "meta": {"chain_id": "demo", "genesis": genesis},
                "blocks": [{"hash": genesis}], "tip": genesis, "pending": []
            }),
        );
        let status = envelope(
            "status",
            json!({
                "height": 0, "tip": genesis, "pending": 0,
                "feed_port": null, "sync": "off", "pulled": 0
            }),
        );
        let check = |a: &Value, b: &Value| {
            checked_pair(&wire::canonical(a), &wire::canonical(b), &pins, &genesis)
        };
        check(&snapshot, &status)?;
        for (path, value) in [
            ("/head", json!("d".repeat(64))),
            ("/root", json!("d".repeat(64))),
            ("/generation", json!(4)),
            ("/ok", json!(false)),
            ("/result/height", json!(1)),
            ("/result/tip", json!("d".repeat(64))),
            ("/result/pending", json!(1)),
            ("/result/pending", json!(false)),
            ("/result/feed_port", json!(0)),
            ("/result/sync", json!("invalid")),
        ] {
            let mut changed = status.clone();
            *changed.pointer_mut(path).context("missing test field")? = value;
            assert!(check(&snapshot, &changed).is_err(), "{path}");
        }
        for (path, value) in [
            ("/result/pending", json!([{}])),
            ("/result/pending", Value::Null),
            ("/result/meta/genesis", json!("d".repeat(64))),
            ("/result/meta/chain_id", json!("other")),
            ("/result/blocks/0/hash", json!("d".repeat(64))),
        ] {
            let mut changed = snapshot.clone();
            *changed.pointer_mut(path).context("missing test field")? = value;
            assert!(check(&changed, &status).is_err(), "{path}");
        }
        Ok(())
    }
}
