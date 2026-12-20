use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use awl::{export, ledger, receipt, wire};
use serde_json::{Value, json};

#[path = "observe.rs"]
mod observe;

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRIES: u64 = 1_000_000;

#[derive(Debug, Clone, Copy)]
struct Failure(i32, &'static str);

type Result<T> = std::result::Result<T, Failure>;

const USAGE: Failure = Failure(2, "invalid_arguments");
const UNAVAILABLE: Failure = Failure(2, "live_and_passphrase_options_unavailable");
const BAD_HISTORY: Failure = Failure(1, "invalid_history");

struct Options<'a> {
    values: BTreeMap<&'a str, &'a OsStr>,
    address: Option<&'a str>,
    records_only: bool,
}

impl<'a> Options<'a> {
    fn parse(command: &str, args: &'a [OsString]) -> Result<Self> {
        let mut options = Self {
            values: BTreeMap::new(),
            address: None,
            records_only: false,
        };
        let mut iter = args.iter().map(OsString::as_os_str);

        while let Some(item) = iter.next() {
            let bytes = item.as_bytes();

            if !bytes.starts_with(b"-") {
                if !matches!(command, "balance" | "reputation") || options.address.is_some() {
                    return Err(USAGE);
                }
                options.address = Some(text(item)?);
                continue;
            }

            let (name, inline) = match bytes.iter().position(|&b| b == b'=') {
                Some(i) => (&bytes[..i], Some(OsStr::from_bytes(&bytes[i + 1..]))),
                None => (bytes, None),
            };
            let name = std::str::from_utf8(name).map_err(|_| USAGE)?;

            match name {
                "--home" | "--passphrase" | "--passphrase-file" | "--passphrase-fd" | "--live"
                | "--online" => {
                    return Err(UNAVAILABLE);
                }
                "--records-only" if command == "receipt export" => {
                    if inline.is_some() || options.records_only {
                        return Err(USAGE);
                    }
                    options.records_only = true;
                    continue;
                }
                "--record" if command == "observe" => {}
                "--chain-id" => {}
                "--history" | "--tip" | "--height" | "--genesis" if command != "init" => {}
                "--output" if matches!(command, "init" | "mine" | "receipt export") => {}
                "--difficulty" if command == "init" => {}
                "--miner" | "--pending" if command == "mine" => {}
                "--work-id" | "--commit" if command == "receipt export" => {}
                _ => return Err(USAGE),
            }

            let value = match inline {
                Some(value) => value,
                None => iter
                    .next()
                    .filter(|v| !v.as_bytes().starts_with(b"-"))
                    .ok_or(USAGE)?,
            };

            if value.is_empty() || options.values.insert(name, value).is_some() {
                return Err(USAGE);
            }

            if !matches!(name, "--history" | "--output" | "--pending" | "--record") {
                text(value)?;
            }
        }

        if matches!(command, "balance" | "reputation") && options.address.is_none() {
            return Err(USAGE);
        }

        if command == "init" {
            options.required("--chain-id")?;
            options.difficulty()?;
        } else {
            options.path("--history")?;
            let pins = options.pins()?;
            if command == "observe" {
                options.path("--record")?;
                pins.ok_or(Failure(2, "require_all_four_valid_pins"))?;
            }
        }

        if matches!(command, "init" | "mine" | "receipt export") {
            options.path("--output")?;
        }

        if command == "mine" {
            options.required("--miner")?;
        }

        if command == "receipt export" {
            match (options.get("--work-id"), options.get("--commit")) {
                (Some(id), None) if hash_text(id) => {}
                (None, Some(_)) => {}
                _ => return Err(USAGE),
            }
        }

        Ok(options)
    }

    fn get(&self, key: &str) -> Option<&'a str> {
        self.values.get(key).copied().and_then(OsStr::to_str)
    }

    fn required(&self, key: &str) -> Result<&'a str> {
        self.get(key).ok_or(USAGE)
    }

    fn path(&self, key: &str) -> Result<&'a Path> {
        self.values.get(key).copied().map(Path::new).ok_or(USAGE)
    }

    fn difficulty(&self) -> Result<Option<u64>> {
        self.get("--difficulty")
            .map(|s| decimal(s).and_then(|n| if n <= 4 { Ok(n) } else { Err(USAGE) }))
            .transpose()
    }

    fn pins(&self) -> Result<Option<Pins<'a>>> {
        match (
            self.get("--chain-id"),
            self.get("--genesis"),
            self.get("--height"),
            self.get("--tip"),
        ) {
            (None, None, None, None) => Ok(None),
            (Some(chain), Some(genesis), Some(height), Some(tip))
                if hash_text(genesis) && hash_text(tip) =>
            {
                Ok(Some(Pins {
                    chain,
                    genesis,
                    height: decimal(height)?,
                    tip,
                }))
            }
            _ => Err(Failure(2, "require_all_four_valid_pins")),
        }
    }
}

struct Pins<'a> {
    chain: &'a str,
    genesis: &'a str,
    height: u64,
    tip: &'a str,
}

fn text(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .ok_or(USAGE)
}

fn decimal(s: &str) -> Result<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(USAGE);
    }
    s.parse().map_err(|_| USAGE)
}

fn hash_text(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Failure(1, "clock_unavailable"))
}

fn read_json(path: &Path) -> Result<Value> {
    let bad = Failure(1, "input_unreadable");
    let info = fs::symlink_metadata(path).map_err(|_| bad)?;
    if !info.is_file() {
        return Err(Failure(1, "regular_input_file_required"));
    }
    if info.len() > MAX_BYTES as u64 {
        return Err(Failure(1, "input_too_large"));
    }

    let file = File::open(path).map_err(|_| bad)?;
    let info = file.metadata().map_err(|_| bad)?;
    if !info.is_file() {
        return Err(Failure(1, "regular_input_file_required"));
    }

    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| bad)?;
    if bytes.len() > MAX_BYTES {
        return Err(Failure(1, "input_too_large"));
    }

    wire::parse(&bytes).map_err(|_| Failure(1, "invalid_strict_json"))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_BYTES {
        return Err(Failure(1, "output_too_large"));
    }
    wire::parse(bytes).map_err(|_| Failure(1, "invalid_output_json"))?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Failure(1, "output_already_exists")
            } else {
                Failure(1, "output_create_failed")
            }
        })?;

    // Never unlink by pathname on failure. Another process could have
    // replaced that pathname after the exclusive create.
    file.set_permissions(Permissions::from_mode(0o600))
        .and_then(|_| file.write_all(bytes))
        .and_then(|_| file.sync_all())
        .map_err(|_| Failure(1, "output_may_be_incomplete"))
}

struct History {
    meta: Value,
    blocks: Vec<Value>,
}

impl History {
    fn load(path: &Path) -> Result<Self> {
        let Value::Object(mut doc) = read_json(path)? else {
            return Err(BAD_HISTORY);
        };

        if let Some(work_id) = doc.remove("work_id") {
            if !work_id.as_str().is_some_and(hash_text) {
                return Err(BAD_HISTORY);
            }
        }

        let meta = doc.remove("ledger").ok_or(BAD_HISTORY)?;
        let Some(Value::Array(blocks)) = doc.remove("blocks") else {
            return Err(BAD_HISTORY);
        };

        if !doc.is_empty() || blocks.is_empty() {
            return Err(BAD_HISTORY);
        }

        Ok(Self { meta, blocks })
    }

    fn replay(&self, time: u64, pins: Option<&Pins<'_>>) -> Result<Value> {
        let meta = self.meta.as_object().ok_or(BAD_HISTORY)?;
        if meta.len() != 3 || !meta.contains_key("genesis") {
            return Err(BAD_HISTORY);
        }

        let chain = meta
            .get("chain_id")
            .and_then(Value::as_str)
            .ok_or(BAD_HISTORY)?;
        let settings = meta.get("settings").ok_or(BAD_HISTORY)?;
        if !wire::settings(chain, settings) {
            return Err(BAD_HISTORY);
        }

        let first = self.blocks.first().ok_or(BAD_HISTORY)?;
        let last = self.blocks.last().ok_or(BAD_HISTORY)?;
        let height = self
            .blocks
            .len()
            .checked_sub(1)
            .and_then(|n| u64::try_from(n).ok())
            .ok_or(BAD_HISTORY)?;

        // replay is authoritative for ancestry, targets, timestamps,
        // signatures, balances, registration and work-state transitions.
        let state = ledger::replay(&self.meta, &self.blocks, time).map_err(|_| BAD_HISTORY)?;

        let genesis = wire::block_hash(first);
        let tip = wire::block_hash(last);

        if state.get("height").and_then(Value::as_u64) != Some(height)
            || state.get("tip").and_then(Value::as_str) != Some(tip.as_str())
        {
            return Err(BAD_HISTORY);
        }

        if let Some(p) = pins {
            if p.chain != chain || p.genesis != genesis || p.height != height || p.tip != tip {
                return Err(Failure(1, "checkpoint_mismatch"));
            }
        }

        Ok(state)
    }

    fn save(&self, path: &Path) -> Result<()> {
        // A work selector belongs to the input request, never to a new tip.
        let doc = json!({
            "ledger": &self.meta,
            "blocks": &self.blocks,
        });
        let bytes = serde_json::to_vec(&doc).map_err(|_| Failure(1, "snapshot_encoding_failed"))?;
        write_new(path, &bytes)
    }

    fn summary(&self, state: &Value, command: &str, pinned: bool) -> Result<Value> {
        let first = self.blocks.first().ok_or(BAD_HISTORY)?;
        let tip = state
            .get("tip")
            .and_then(Value::as_str)
            .ok_or(BAD_HISTORY)?;
        let height = state
            .get("height")
            .and_then(Value::as_u64)
            .ok_or(BAD_HISTORY)?;

        Ok(json!({
            "ok": true,
            "command": command,
            "offline": true,
            "pin_status": if pinned { "pinned" } else { "unpinned" },
            "genesis": wire::block_hash(first),
            "height": height,
            "tip": tip,
        }))
    }
}

fn initial_settings(difficulty: Option<u64>) -> Value {
    json!({"fee_mode": "miner", "base_fee": 1, "max_tx_per_block": 3, "difficulty": difficulty.unwrap_or(2), "tail_reward": 15, "target_seconds": 60, "adjust_interval": 32, "max_adjust_factor": 4, "rules_version": 2, "rule_changes": []})
}

fn initialize(options: &Options<'_>, time: u64) -> Result<Value> {
    let chain = options.required("--chain-id")?;
    let difficulty = options.difficulty()?;
    let settings = initial_settings(difficulty);

    let (meta, genesis) = ledger::init(chain, &settings, MAX_TRIES)
        .map_err(|_| Failure(1, "initialization_failed_or_defaults_unavailable"))?;

    if meta.get("chain_id").and_then(Value::as_str) != Some(chain) {
        return Err(BAD_HISTORY);
    }

    let actual = meta.get("settings").ok_or(BAD_HISTORY)?;
    let actual_difficulty = actual
        .get("difficulty")
        .and_then(Value::as_u64)
        .ok_or(BAD_HISTORY)?;

    if actual_difficulty > 4
        || difficulty.is_some_and(|d| d != actual_difficulty)
        || !wire::settings(chain, actual)
    {
        return Err(Failure(1, "invalid_initial_settings"));
    }

    let history = History {
        meta,
        blocks: vec![genesis],
    };
    let state = history.replay(time, None)?;
    let mut result = history.summary(&state, "init", false)?;
    result["difficulty"] = json!(actual_difficulty);
    history.save(options.path("--output")?)?;
    Ok(result)
}

fn mine(mut history: History, options: &Options<'_>, time: u64, pinned: bool) -> Result<Value> {
    let pending = if options.values.contains_key("--pending") {
        let Value::Array(records) = read_json(options.path("--pending")?)? else {
            return Err(Failure(1, "pending_array_required"));
        };
        records
    } else {
        Vec::new()
    };

    ledger::check_pending(&history.meta, &history.blocks, &pending, time)
        .map_err(|_| Failure(1, "invalid_pending_records"))?;

    let block = ledger::mine(
        &history.meta,
        &history.blocks,
        &pending,
        options.required("--miner")?,
        time,
        MAX_TRIES,
    )
    .map_err(|_| Failure(1, "mining_failed_or_attempt_limit_reached"))?;

    // Compare complete records, including signatures and original ordering.
    // A valid prefix alone must never produce a successful mining result.
    if block
        .get("transactions")
        .and_then(Value::as_array)
        .and_then(|tx| tx.get(1..))
        != Some(pending.as_slice())
    {
        return Err(Failure(1, "mined_records_mismatch"));
    }

    history.blocks.push(block);
    let state = history.replay(time, None)?;
    let mut result = history.summary(&state, "mine", false)?;
    result["input_pin_status"] = json!(if pinned { "pinned" } else { "unpinned" });
    result["included_records"] = json!(pending.len());

    history.save(options.path("--output")?)?;
    Ok(result)
}

fn reputation_metrics(value: Value) -> Value {
    // Keep numeric and boolean statistics without printing arbitrary
    // record contents, addresses, descriptions or other string values.
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .filter(|(key, _)| {
                    !key.is_empty()
                        && key.len() <= 48
                        && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                })
                .filter_map(|(key, value)| {
                    let metric = reputation_metrics(value);
                    (!metric.is_null()).then_some((key, metric))
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(reputation_metrics).collect()),
        Value::Bool(_) | Value::Number(_) => value,
        _ => Value::Null,
    }
}

fn run(command: &str, args: &[OsString]) -> Result<Value> {
    let options = Options::parse(command, args)?;
    let time = now()?;

    if command == "init" {
        return initialize(&options, time);
    }

    let pins = options.pins()?;
    let history = History::load(options.path("--history")?)?;
    let state = history.replay(time, pins.as_ref())?;
    let mut result = history.summary(&state, command, pins.is_some())?;

    match command {
        "check" => {}
        "balance" => {
            let address = options.address.ok_or(USAGE)?;
            let balances = state
                .get("balances")
                .and_then(Value::as_object)
                .ok_or(BAD_HISTORY)?;

            let balance = match balances.get(address) {
                Some(value) => value.as_u64().ok_or(BAD_HISTORY)?,
                None => 0,
            };
            result["balance"] = json!(balance);
        }
        "reputation" => {
            let address = options.address.ok_or(USAGE)?;
            let reputation = ledger::reputation(&history.meta, &history.blocks, address, time)
                .map_err(|_| Failure(1, "reputation_failed"))?;

            result["reputation"] = reputation_metrics(reputation);
            result["text_fields_omitted"] = json!(true);
        }
        "receipt export" => {
            let doc = export::build(
                &history.meta,
                &history.blocks,
                options.get("--work-id"),
                options.get("--commit"),
                options.records_only,
            )
            .map_err(|_| Failure(1, "receipt_export_failed"))?;

            let bytes = receipt::encode(&doc).map_err(|_| Failure(1, "receipt_encoding_failed"))?;
            write_new(options.path("--output")?, &bytes)?;

            result["records_only"] = json!(options.records_only);
            result["receipt_sha256"] = json!(wire::sha(&bytes));
        }
        "mine" => return mine(history, &options, time, pins.is_some()),
        _ => return Err(USAGE),
    }

    Ok(result)
}

fn route(args: &[OsString]) -> Option<(&str, &[OsString])> {
    let (first, rest) = args.split_first()?;

    match first.to_str()? {
        command @ ("observe" | "check" | "balance" | "reputation" | "init" | "mine") => {
            Some((command, rest))
        }
        "receipt" => {
            let (subcommand, tail) = rest.split_first()?;
            if subcommand == "export" {
                Some(("receipt export", tail))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn dispatch(args: &[std::ffi::OsString]) -> Option<i32> {
    let (command, tail) = route(args)?;

    let outcome = if command == "observe" {
        observe::execute(tail)
    } else {
        run(command, tail).map(|value| (0, value))
    };
    let (code, message) = match outcome {
        Ok(pair) => pair,
        Err(Failure(code, reason)) => (
            code,
            json!({
                "ok": false,
                "command": command,
                "error": reason,
                "code": code,
            }),
        ),
    };

    let mut out = io::stdout().lock();
    if writeln!(out, "{message}")
        .and_then(|_| out.flush())
        .is_err()
    {
        return Some(1);
    }

    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn accepts(command: &str, args: &[&str]) -> bool {
        Options::parse(command, &argv(args)).is_ok()
    }

    #[test]
    fn existing_routes_are_untouched() {
        assert!(route(&argv(&["receipt", "verify", "receipt.json"])).is_none());
        assert!(route(&argv(&["receipt", "--help"])).is_none());
        assert!(route(&argv(&["--version"])).is_none());
        assert!(route(&argv(&["unknown"])).is_none());
        assert!(route(&[]).is_none());
    }

    #[test]
    fn explicit_snapshot_commands() {
        assert!(accepts("check", &["--history", "history.json"]));
        assert!(accepts("balance", &["alice", "--history", "history.json"]));
        assert!(accepts("reputation", &["--history=history.json", "alice"]));
        assert!(accepts(
            "init",
            &[
                "--chain-id",
                "test",
                "--difficulty",
                "0",
                "--output",
                "new.json",
            ]
        ));
        assert!(accepts(
            "mine",
            &[
                "--history",
                "old.json",
                "--miner",
                "alice",
                "--pending",
                "signed.json",
                "--output",
                "new.json",
            ]
        ));
        assert!(accepts(
            "receipt export",
            &[
                "--history",
                "history.json",
                "--commit",
                "example@commit",
                "--output",
                "receipt.json",
                "--records-only",
            ]
        ));
    }

    #[test]
    fn rejects_ambiguous_or_live_arguments() {
        assert!(!accepts("check", &[]));
        assert!(!accepts("check", &["--history", "a", "--history=b"]));
        assert!(!accepts("check", &["--history", "a", "--unknown", "b"]));
        assert!(!accepts("check", &["--history", "a", "--home", "b"]));
        assert!(!accepts("check", &["--history", "a", "--passphrase-fd=3"]));
        assert!(!accepts("balance", &["a", "b", "--history", "h"]));
        assert!(!accepts("mine", &["--history", "h", "--miner", "a"]));
        assert!(!accepts(
            "init",
            &["--chain-id", "c", "--difficulty", "5", "--output", "n",]
        ));
        assert!(!accepts(
            "receipt export",
            &["--history", "h", "--output", "r",]
        ));
        assert!(!accepts(
            "receipt export",
            &[
                "--history",
                "h",
                "--output",
                "r",
                "--commit",
                "c",
                "--work-id",
                &"a".repeat(64),
            ]
        ));
        assert!(!accepts(
            "receipt export",
            &[
                "--history",
                "h",
                "--output",
                "r",
                "--commit",
                "c",
                "--records-only",
                "--records-only",
            ]
        ));
    }

    #[test]
    fn checkpoint_is_all_or_nothing() {
        let hash = "a".repeat(64);
        assert!(!accepts("check", &["--history", "h", "--tip", &hash]));
        assert!(!accepts(
            "check",
            &[
                "--history",
                "h",
                "--tip",
                &hash,
                "--height",
                "0",
                "--genesis",
                &hash,
            ]
        ));
        assert!(accepts(
            "check",
            &[
                "--history",
                "h",
                "--tip",
                &hash,
                "--height",
                "0",
                "--genesis",
                &hash,
                "--chain-id",
                "test",
            ]
        ));
        assert!(!accepts(
            "check",
            &[
                "--history",
                "h",
                "--tip",
                &hash,
                "--height",
                "18446744073709551616",
                "--genesis",
                &hash,
                "--chain-id",
                "test",
            ]
        ));
    }

    #[test]
    fn strict_json_rejects_duplicate_fields_and_floats() {
        assert!(wire::parse(br#"{"blocks":[],"blocks":[]}"#).is_err());
        assert!(wire::parse(br#"{"nested":{"a":1,"a":2}}"#).is_err());
        assert!(wire::parse(br#"{"height":1.0}"#).is_err());
    }
}
