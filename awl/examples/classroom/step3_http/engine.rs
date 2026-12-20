use super::*;
use std::sync::MutexGuard;
use std::sync::atomic::Ordering;

fn locked_data(shared: &Shared) -> Result<MutexGuard<'_, Data>> {
    shared.state.lock().map_err(|_| {
        shared.stop.store(true, Ordering::Release);
        anyhow::anyhow!("ledger lock poisoned")
    })
}

fn live_data(shared: &Shared) -> Result<MutexGuard<'_, Data>> {
    let data = locked_data(shared)?;
    ensure!(!shared.stop.load(Ordering::Acquire), "node stopped");
    Ok(data)
}

fn local_endpoint(addr: SocketAddr) -> bool {
    addr.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && addr.port() != 0
}

fn check_sender(sender: &str) -> Result<()> {
    let port = sender
        .strip_prefix("http://127.0.0.1:")
        .context("numeric loopback URL required")?;
    ensure!(
        (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit()),
        "invalid sender port"
    );
    let number = port.parse::<u16>().context("invalid sender port")?;
    ensure!(
        number != 0 && port == number.to_string(),
        "noncanonical sender port"
    );
    Ok(())
}

fn check_http_transfer(tx: &Value) -> Result<()> {
    tx_shape(tx)?;
    let public = text(tx, "sender_pubkey")?;
    let signature = text(tx, "signature")?;
    ensure!(
        lower_hex(public, 130) && public.starts_with("04"),
        "invalid public key encoding"
    );
    ensure!(
        (16..=144).contains(&signature.len())
            && signature.len() % 2 == 0
            && lower_hex(signature, signature.len()),
        "invalid signature encoding"
    );
    transfer_shape(tx)
}

// Check the complete wire shape and proof before consulting the seen set.
// Balance, nonce and signature validation remain the responsibility of replay.
pub(super) fn check_http_block(block: &Value, cfg: &Config) -> Result<usize> {
    fields(block, BLOCK_FIELDS)?;
    let index = number(block, "index")?;
    ensure!(index < MAX_BLOCKS as u64, "block index exceeds limit");
    number(block, "timestamp")?;
    number(block, "nonce")?;

    let prev = text(block, "prev_hash")?;
    let hash = text(block, "hash")?;
    ensure!(lower_hex(prev, 64), "invalid previous hash");
    ensure!(lower_hex(hash, 64), "invalid block hash");

    let txs = block["transactions"]
        .as_array()
        .context("transaction list required")?;
    ensure!(
        txs.len() <= cfg.max_tx_per_block.min(3) + 1,
        "transaction cap exceeded"
    );
    if index == 0 {
        ensure!(txs.is_empty(), "genesis must be empty");
        ensure!(prev.bytes().all(|b| b == b'0'), "invalid genesis parent");
    } else {
        let (coin, ordinary) = txs.split_first().context("missing coinbase")?;
        tx_shape(coin)?;
        for tx in ordinary {
            check_http_transfer(tx)?;
        }
        let expected = cfg.coinbase(index, text(coin, "recipient")?, ordinary)?;
        ensure!(coin == &expected, "invalid coinbase");
    }

    ensure!(cfg.difficulty <= 64, "invalid difficulty");
    ensure!(
        hash.bytes()
            .take(cfg.difficulty as usize)
            .all(|b| b == b'0'),
        "insufficient proof of work"
    );
    ensure!(sha(&encode(&header(block))?) == hash, "block hash mismatch");
    Ok(index as usize)
}

fn gossip(shared: &Shared, path: &str, record: &Value, skip: Option<SocketAddr>) -> Result<()> {
    let peers = live_data(shared)?.peers.clone();
    for peer in peers {
        if Some(peer) == skip || peer == shared.addr || !local_endpoint(peer) {
            continue;
        }
        {
            let data = live_data(shared)?;
            if !data.peers.contains(&peer) {
                continue;
            }
            if path == "/block" {
                let tip = data.node.book.chain.last().context("missing genesis")?;
                if block_hash(tip)? != block_hash(&record["block"])? {
                    // A newer tip has already superseded this announcement.
                    break;
                }
            }
        }
        // Each neighbor is independent. A failed delivery cannot undo a
        // committed local transaction or prevent delivery to the next peer.
        let _ = transport::request(peer, path, Some(record));
    }
    Ok(())
}

fn announce_block(shared: &Shared, block: &Value, source: Option<SocketAddr>) -> Result<()> {
    let record = json!({"block": block, "sender": url(shared.addr)});
    gossip(shared, "/block", &record, source)
}

fn receive_http_tx(shared: &Shared, tx: &Value) -> Result<(u16, Value)> {
    check_http_transfer(tx)?;
    let (accepted, response) = {
        let mut data = live_data(shared)?;
        let accepted = data.node.receive_tx(tx)?;
        let response = evidence::ack(&data.node.book, "tx", tx)?;
        (accepted, response)
    };
    if accepted {
        gossip(shared, "/tx", tx, None)?;
    }
    Ok(response)
}

// Only coordinator-pinned socket addresses reach the transport. Neither
// sender text nor response data can supply an outbound destination.
fn fetch_pinned(shared: &Shared, peer: SocketAddr) -> Result<Option<(usize, Value)>> {
    let cfg = {
        let data = live_data(shared)?;
        ensure!(
            local_endpoint(peer) && peer != shared.addr && data.peers.contains(&peer),
            "peer is not pinned"
        );
        data.node.book.cfg.clone()
    };

    let (status, mut response) = transport::request(peer, "/chain", None)?;
    ensure!(status == 200, "peer returned HTTP {status}");
    ensure!(
        response.get("ok").and_then(Value::as_bool) == Some(true),
        "peer did not return a successful chain response"
    );
    let records = response.get_mut("chain").context("missing chain")?.take();
    let Value::Array(chain) = records else {
        bail!("chain must be an array");
    };
    ensure!(
        (1..=MAX_BLOCKS).contains(&chain.len()),
        "invalid chain length"
    );

    // Bound and authenticate every header before staging a ledger copy.
    for (index, block) in chain.iter().enumerate() {
        ensure!(check_http_block(block, &cfg)? == index, "wrong block index");
    }

    let mut data = live_data(shared)?;
    ensure!(data.peers.contains(&peer), "peer disconnected during fetch");
    ensure!(
        data.node.book.cfg == cfg,
        "local settings changed during fetch"
    );
    if chain.len() <= data.node.book.chain.len() {
        return Ok(None);
    }

    // Start from the current node, including transactions received during
    // the fetch. Node::adopt replays both histories and stages all seen sets
    // and pending restoration before committing the replacement.
    let mut staged = data.node.clone();
    let Some(restored) = staged.adopt(cfg, chain)? else {
        return Ok(None);
    };
    let tip = staged.book.chain.last().context("missing genesis")?.clone();
    ensure!(!shared.stop.load(Ordering::Acquire), "node stopped");
    data.node = staged;
    Ok(Some((restored, tip)))
}

struct Repair {
    latest: Option<(SocketAddr, Value)>,
    restored: usize,
    reason: String,
}

fn resolve_from(shared: &Shared, peers: &[SocketAddr]) -> Result<Repair> {
    let mut reasons = Vec::new();
    let mut restored = 0usize;
    let mut latest = None;

    for &peer in peers {
        match fetch_pinned(shared, peer) {
            Ok(Some((count, tip))) => {
                restored = restored
                    .checked_add(count)
                    .context("restored transaction count overflow")?;
                reasons.push(format!(
                    "더 길고 유효한 사슬로 바꿨습니다. 높이 {}, 복구한 거래 {count}건.",
                    number(&tip, "index")?
                ));
                latest = Some((peer, tip));
            }
            Ok(None) => {
                reasons.push("길이가 같거나 더 짧아 먼저 받은 사슬을 유지합니다.".into());
            }
            Err(error) => {
                // A stopped or poisoned local node is not a peer failure.
                drop(live_data(shared)?);
                reasons.push(format!("이웃의 사슬을 받지 못해 유지합니다. {error}"));
            }
        }
    }

    let reason = if reasons.is_empty() {
        "연결된 이웃이 없어 유지합니다.".to_owned()
    } else {
        reasons.join(" / ")
    };
    {
        let mut data = live_data(shared)?;
        data.last_reason = reason.clone();
    }

    Ok(Repair {
        latest,
        restored,
        reason,
    })
}

fn announce_repair(shared: &Shared, repair: &Repair) -> Result<()> {
    if let Some((source, tip)) = &repair.latest {
        announce_block(shared, tip, Some(*source))?;
    }
    Ok(())
}

pub(super) fn resolve(shared: &Shared) -> Result<usize> {
    let peers = live_data(shared)?.peers.clone();
    let repair = resolve_from(shared, &peers)?;
    announce_repair(shared, &repair)?;
    Ok(repair.restored)
}

fn receive_http_block(shared: &Shared, record: &Value) -> Result<(u16, Value)> {
    fields(record, &["block", "sender"])?;
    let sender = text(record, "sender")?;
    check_sender(sender)?;
    let block = &record["block"];

    let mut data = live_data(shared)?;
    let cfg = data.node.book.cfg.clone();
    let index = check_http_block(block, &cfg)?;
    let hash = block_hash(block)?;
    if data.node.seen_blocks.contains(hash) {
        return evidence::ack(&data.node.book, "block", block);
    }

    let len = data.node.book.chain.len();
    if index < len {
        return evidence::ack(&data.node.book, "block", block);
    }

    let source = data
        .peers
        .iter()
        .copied()
        .find(|&peer| local_endpoint(peer) && url(peer) == sender);
    let tip = data.node.book.chain.last().context("missing genesis")?;
    if index == len && text(block, "prev_hash")? == block_hash(tip)? {
        let mut chain = data.node.book.chain.clone();
        chain.push(block.clone());
        data.node
            .adopt(cfg, chain)?
            .context("extension did not advance the chain")?;
        data.last_reason = format!("{index}번 유효한 블록을 바로 뒤에 붙였습니다.");
        let response = evidence::ack(&data.node.book, "block", block)?;
        drop(data);
        announce_block(shared, block, source)?;
        return Ok(response);
    }

    // A gap and a next-height block with a different parent both require
    // a complete history from the matching pinned peer.
    let peer = source.context("앞선 블록의 전체 사슬은 연결된 이웃에게만 받습니다.")?;
    drop(data);
    let repair = resolve_from(shared, &[peer])?;
    let response = {
        let data = live_data(shared)?;
        // Another handler may have selected this exact block during the fetch.
        // A successful repair may also have selected a different branch.
        let response = evidence::ack(&data.node.book, "block", block)?;
        ensure!(
            repair.latest.is_some() || data.node.book.chain.get(index) == Some(block),
            "{}",
            repair.reason
        );
        response
    };
    announce_repair(shared, &repair)?;
    Ok(response)
}

pub(super) fn mine(shared: &Shared, miner: &str) -> Result<Value> {
    let block = {
        let mut data = live_data(shared)?;
        ensure!(
            (1..=3).contains(&data.node.book.cfg.max_tx_per_block),
            "invalid HTTP transaction cap"
        );
        let mut staged = data.node.clone();
        let block = staged.book.mine(miner)?;
        staged.seen_blocks.insert(block_hash(&block)?.to_owned());
        ensure!(!shared.stop.load(Ordering::Acquire), "node stopped");
        data.node = staged;
        block
    };
    announce_block(shared, &block, None)?;
    Ok(block)
}

fn dispatch_http(shared: &Shared, stream: &mut TcpStream) -> Result<(u16, Value, Option<usize>)> {
    let (method, path, body) = transport::read_request(stream)?;
    {
        let mut data = live_data(shared)?;
        match (method.as_str(), path.as_str()) {
            ("GET", "/chain") => {
                data.chain_gets += 1;
                ensure!(body.is_empty(), "GET body is not allowed");
                let chain = data.node.book.chain.clone();
                drop(data);
                let tip = chain.last().context("missing genesis")?;
                let height = usize::try_from(number(tip, "index")?)?;
                return Ok((
                    200,
                    json!({
                        "ok": true,
                        "reason": "현재 사슬입니다.",
                        "chain": chain
                    }),
                    Some(height),
                ));
            }
            ("POST", "/tx") => data.tx_posts += 1,
            ("POST", "/block") => data.block_posts += 1,
            _ => {
                return Ok((
                    404,
                    json!({"ok": false, "reason": "없는 경로입니다."}),
                    None,
                ));
            }
        }
    }

    ensure!(
        (1..=1_000_000).contains(&body.len()),
        "invalid request body length"
    );
    let record: Value = awl::wire::parse(std::str::from_utf8(&body)?.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid JSON request"))?;
    let (status, response) = match path.as_str() {
        "/tx" => receive_http_tx(shared, &record)?,
        "/block" => receive_http_block(shared, &record)?,
        _ => bail!("unexpected POST path"),
    };
    Ok((status, response, None))
}

pub(super) fn handle(shared: &Shared, mut stream: TcpStream) {
    let result = dispatch_http(shared, &mut stream);
    if shared.state.is_poisoned() {
        shared.stop.store(true, Ordering::Release);
    }
    let (status, body, height) = match result {
        Ok(response) => response,
        Err(_) if shared.stop.load(Ordering::Acquire) => (
            500,
            json!({"ok": false, "reason": "장부 처리를 중단했습니다."}),
            None,
        ),
        Err(error) => (400, json!({"ok": false, "reason": error.to_string()}), None),
    };

    // Count only the height of the snapshot actually written, even if a
    // different handler has advanced the ledger while the socket was busy.
    if transport::reply(&mut stream, status, &body).is_ok() {
        if let Some(height) = height {
            if let Ok(mut data) = locked_data(shared) {
                data.served_height = data.served_height.max(height);
            }
        }
    }
}
