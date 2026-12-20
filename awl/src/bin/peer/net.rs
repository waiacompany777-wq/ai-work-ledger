use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use awl::wire;
use serde_json::{Value, json};

const LIMIT: usize = 4 * 1024 * 1024;
const SMALL: usize = 512;
const TIMEOUT: Duration = Duration::from_secs(3);
const POLL: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_millis(2);

pub(super) enum Message {
    Local(Vec<u8>),
    Invalid,
    Feed(Value, SyncSender<Option<Value>>),
    Cursor(SyncSender<Value>),
    Import(Value, SyncSender<bool>),
    State(&'static str),
}

#[derive(Debug)]
enum Failure {
    Offline,
    Rejected,
    Closed,
}

impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        Self::Offline
    }
}

type Net<T> = Result<T, Failure>;

fn remaining(end: Instant) -> Net<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Failure::Offline)
}

fn pause(end: Instant) -> Net<()> {
    thread::sleep(RETRY.min(remaining(end)?));
    Ok(())
}

// Sockets are nonblocking. Partial progress never resets the budget.
fn transfer(end: Instant, mut operation: impl FnMut() -> io::Result<usize>) -> Net<usize> {
    loop {
        remaining(end)?;
        match operation() {
            Ok(n) => {
                remaining(end)?;
                return Ok(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => pause(end)?,
            Err(e) => return Err(e.into()),
        }
    }
}

fn read_line(stream: &mut TcpStream, end: Instant, limit: usize) -> Net<Value> {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 8192];
    loop {
        let n = transfer(end, || stream.read(&mut buf))?;
        if n == 0 {
            return Err(if raw.is_empty() {
                Failure::Offline
            } else {
                Failure::Rejected
            });
        }
        if n >= limit - raw.len() {
            return Err(Failure::Rejected);
        }
        if let Some(i) = buf[..n].iter().position(|&b| b == b'\n') {
            if i + 1 != n {
                return Err(Failure::Rejected);
            }
            raw.extend_from_slice(&buf[..i]);
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    remaining(end)?;
    let value = wire::parse(&raw).map_err(|_| Failure::Rejected)?;
    if wire::canonical(&value) != raw {
        return Err(Failure::Rejected);
    }
    remaining(end)?;
    Ok(value)
}

fn write_line(stream: &mut TcpStream, end: Instant, value: &Value) -> Net<()> {
    remaining(end)?;
    let mut bytes = wire::canonical(value);
    if bytes.len() >= LIMIT - 1 {
        return Err(Failure::Rejected);
    }
    bytes.push(b'\n');
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let n = transfer(end, || stream.write(rest))?;
        if n == 0 {
            return Err(Failure::Offline);
        }
        rest = &rest[n..];
    }
    Ok(())
}

fn post(tx: &SyncSender<Message>, mut message: Message, end: Instant) -> Net<()> {
    loop {
        remaining(end)?;
        match tx.try_send(message) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Disconnected(_)) => return Err(Failure::Closed),
            Err(TrySendError::Full(pending)) => {
                message = pending;
                pause(end)?;
            }
        }
    }
}

fn ask<T>(
    tx: &SyncSender<Message>,
    end: Instant,
    make: impl FnOnce(SyncSender<T>) -> Message,
) -> Net<T> {
    // The writer can reply once without waiting for a network worker.
    let (reply, rx) = sync_channel(1);
    post(tx, make(reply), end)?;
    let value = rx
        .recv_timeout(remaining(end)?)
        .map_err(|_| Failure::Offline)?;
    remaining(end)?;
    Ok(value)
}

fn exact(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key)))
}

fn integer(value: &Value) -> Net<u64> {
    value
        .as_u64()
        .filter(|&n| n < (1_u64 << 63))
        .ok_or(Failure::Rejected)
}

fn serve(mut stream: TcpStream, tx: &SyncSender<Message>, end: Instant) -> Net<()> {
    stream.set_nonblocking(true)?;
    let request = read_line(&mut stream, end, SMALL)?;
    let valid = match request["op"].as_str() {
        Some("head") => exact(&request, &["op", "at"]) && request["at"].is_u64(),
        Some("block") => {
            exact(&request, &["op", "height", "prev_hash"])
                && request["height"].as_u64().is_some_and(|n| n > 0)
                && wire::is_hex(&request["prev_hash"], 64)
        }
        _ => false,
    };
    if !valid {
        return Err(Failure::Rejected);
    }
    let response = ask(tx, end, |reply| Message::Feed(request, reply))?.ok_or(Failure::Rejected)?;
    write_line(&mut stream, end, &response)
}

fn exchange(addr: &SocketAddr, request: Value, end: Instant, limit: usize) -> Net<Value> {
    let mut stream = TcpStream::connect_timeout(addr, remaining(end)?)?;
    stream.set_nonblocking(true)?;
    write_line(&mut stream, end, &request)?;
    stream.shutdown(Shutdown::Write)?;
    let response = read_line(&mut stream, end, limit)?;
    // Require the peer to finish its single response, including split trailing data.
    let mut extra = [0_u8; 1];
    if transfer(end, || stream.read(&mut extra))? != 0 {
        return Err(Failure::Rejected);
    }
    Ok(response)
}

fn head_height(head: &Value, at: u64) -> Net<u64> {
    let height = integer(&head["height"])?;
    if !exact(head, &["chain_id", "genesis", "height", "tip", "at_hash"])
        || !head["chain_id"].as_str().is_some_and(|s| {
            (1..=64).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || !wire::is_hex(&head["genesis"], 64)
        || !wire::is_hex(&head["tip"], 64)
        || (height == 0) != (head["tip"] == head["genesis"])
        || (height < at && !head["at_hash"].is_null())
        || (height >= at && !wire::is_hex(&head["at_hash"], 64))
        || (height == at && head["at_hash"] != head["tip"])
        || (height > at && head["at_hash"] == head["tip"])
        || (at == 0 && head["at_hash"] != head["genesis"])
    {
        return Err(Failure::Rejected);
    }
    Ok(height)
}

fn checked_block(
    mut response: Value,
    height: u64,
    previous: &Value,
    target: u64,
    tip: &Value,
) -> Net<Value> {
    if !exact(&response, &["block"]) {
        return Err(Failure::Rejected);
    }
    let block = response["block"].take();
    if !exact(
        &block,
        &[
            "index",
            "timestamp",
            "transactions",
            "prev_hash",
            "nonce",
            "hash",
        ],
    ) || integer(&block["index"])? != height
        || integer(&block["timestamp"])? == 0
        || integer(&block["nonce"]).is_err()
        || !block["transactions"]
            .as_array()
            .is_some_and(|items| !items.is_empty() && items.iter().all(Value::is_object))
        || &block["prev_hash"] != previous
        || !wire::is_hex(&block["hash"], 64)
        || (height == target) != (&block["hash"] == tip)
        || block["hash"].as_str() != Some(wire::block_hash(&block).as_str())
    {
        return Err(Failure::Rejected);
    }
    Ok(block)
}

fn pull_round(addr: &SocketAddr, tx: &SyncSender<Message>) -> Net<&'static str> {
    let end = Instant::now() + TIMEOUT;
    let local = ask(tx, end, Message::Cursor)?;
    let at = integer(&local["height"])?;
    head_height(&local, at)?;
    let head = exchange(addr, json!({"op":"head", "at":at}), end, SMALL)?;
    let target = head_height(&head, at)?;
    if head["chain_id"] != local["chain_id"] || head["genesis"] != local["genesis"] {
        return Err(Failure::Rejected);
    }
    if target < at {
        return Ok("behind");
    }
    if head["at_hash"] != local["tip"] {
        return Ok("fork");
    }
    if target == at {
        return Ok("caught_up");
    }

    let mut previous = local["tip"].clone();
    for offset in 1..=(target - at).min(8) {
        let end = Instant::now() + TIMEOUT;
        let height = at + offset;
        let request = json!({"op":"block", "height":height, "prev_hash":previous});
        let response = exchange(addr, request, end, LIMIT)?;
        let block = checked_block(response, height, &previous, target, &head["tip"])?;
        let next = block["hash"].clone();
        if !ask(tx, end, |reply| Message::Import(block, reply))? {
            return Err(Failure::Rejected);
        }
        previous = next;
    }
    Ok("advanced")
}

fn pull_loop(addr: SocketAddr, tx: SyncSender<Message>) {
    let mut backoff = POLL;
    loop {
        let state = match pull_round(&addr, &tx) {
            Ok(state) => state,
            Err(Failure::Rejected) => "rejected",
            Err(Failure::Offline) => "offline",
            Err(Failure::Closed) => return,
        };
        if matches!(
            post(&tx, Message::State(state), Instant::now() + TIMEOUT),
            Err(Failure::Closed)
        ) {
            return;
        }
        let delay = if matches!(state, "offline" | "rejected" | "fork") {
            let current = backoff;
            backoff = (backoff * 2).min(Duration::from_secs(60));
            current
        } else {
            backoff = POLL;
            POLL
        };
        thread::sleep(delay);
    }
}

pub(super) fn start(
    feed: Option<u16>,
    pull: Option<u16>,
    tx: SyncSender<Message>,
) -> anyhow::Result<Option<u16>> {
    anyhow::ensure!(pull != Some(0), "invalid pull port");
    let listener = feed
        .map(|port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)))
        .transpose()?;
    let port = listener
        .as_ref()
        .map(TcpListener::local_addr)
        .transpose()?
        .map(|a| a.port());
    // Detached workers own no journal or writer handles. Local stop never joins them.
    if let Some(listener) = listener {
        let sender = tx.clone();
        thread::Builder::new()
            .name("awl-feed".into())
            .spawn(move || {
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let end = Instant::now() + TIMEOUT;
                            if matches!(serve(stream, &sender, end), Err(Failure::Closed)) {
                                return;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => thread::sleep(Duration::from_millis(100)),
                    }
                }
            })?;
    }
    if let Some(port) = pull {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        thread::Builder::new()
            .name("awl-pull".into())
            .spawn(move || pull_loop(addr, tx))?;
    }
    Ok(port)
}

#[test]
fn head_requires_consistent_sample_and_exact_fields() {
    let mut head = json!({
        "chain_id":"demo", "genesis":"a".repeat(64), "height":2,
        "tip":"b".repeat(64), "at_hash":null
    });
    assert_eq!(head_height(&head, 3).unwrap(), 2);
    assert!(head_height(&head, 2).is_err());
    head["at_hash"] = head["tip"].clone();
    assert_eq!(head_height(&head, 2).unwrap(), 2);
    assert!(head_height(&head, 1).is_err());
    head["at_hash"] = json!("c".repeat(64));
    assert_eq!(head_height(&head, 1).unwrap(), 2);
    assert!(head_height(&head, 0).is_err());
    head["extra"] = Value::Null;
    assert!(head_height(&head, 1).is_err());
}

#[test]
fn block_must_extend_cursor_and_match_sampled_tip() {
    let previous = json!("a".repeat(64));
    let mut block = json!({
        "index":1, "timestamp":1, "transactions":[{}], "prev_hash":previous,
        "nonce":0, "hash":""
    });
    block["hash"] = json!(wire::block_hash(&block));
    let tip = block["hash"].clone();
    let response = json!({"block":block});
    assert!(checked_block(response.clone(), 1, &previous, 1, &tip).is_ok());
    assert!(checked_block(response.clone(), 1, &tip, 1, &tip).is_err());
    assert!(checked_block(response.clone(), 2, &previous, 2, &tip).is_err());
    assert!(checked_block(response.clone(), 1, &previous, 2, &tip).is_err());
    assert!(checked_block(response, 1, &previous, 1, &previous).is_err());
}
