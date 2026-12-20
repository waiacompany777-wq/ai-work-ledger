use super::*;
use std::io::{ErrorKind, Read, Write};

struct Fixture {
    a: HttpNode,
    b: HttpNode,
    c: HttpNode,
    owner: Wallet,
    receiver: Wallet,
    other: Wallet,
}

impl Fixture {
    fn new() -> Result<Self> {
        let f = Self {
            a: HttpNode::start(Config::default())?,
            b: HttpNode::start(Config::default())?,
            c: HttpNode::start(Config::default())?,
            owner: Wallet::new()?,
            receiver: Wallet::new()?,
            other: Wallet::new()?,
        };
        f.a.connect(&f.b)?;
        f.b.connect(&f.c)?;
        f.a.mine(&f.owner.address)?;
        f.same()?;
        Ok(f)
    }

    fn tx(&self, amount: u64, nonce: u64) -> Result<Value> {
        self.owner.pay(&self.receiver.address, amount, 1, nonce)
    }

    fn same(&self) -> Result<()> {
        let chain = self.a.snapshot()?.book.chain;
        assert_eq!(self.b.snapshot()?.book.chain, chain);
        assert_eq!(self.c.snapshot()?.book.chain, chain);
        Ok(())
    }

    fn fork(&self) -> Result<(Value, Value)> {
        self.a.mine(&self.receiver.address)?;
        self.c.disconnect(&self.b)?;
        let left = self.tx(7, 0)?;
        let right = self.receiver.pay(&self.other.address, 3, 1, 0)?;
        assert!(self.a.submit(&left)?);
        assert!(self.c.submit(&right)?);
        self.a.mine(&self.owner.address)?;
        self.c.mine(&self.other.address)?;
        assert_ne!(self.a.snapshot()?.book.chain, self.c.snapshot()?.book.chain);
        Ok((left, right))
    }

    fn rejoin(&self, restored: usize) -> Result<()> {
        self.c.connect(&self.b)?;
        assert_eq!(self.c.resolve()?, restored);
        self.same()
    }
}

fn unchanged(node: &HttpNode, before: &Node) -> Result<()> {
    let after = node.snapshot()?;
    assert_eq!(after.book.cfg, before.book.cfg);
    assert_eq!(after.book.chain, before.book.chain);
    assert_eq!(after.book.pending, before.book.pending);
    assert_eq!(after.seen_tx, before.seen_tx);
    assert_eq!(after.seen_blocks, before.seen_blocks);
    Ok(())
}

fn announcement(a: &HttpNode, block: &Value) -> Value {
    json!({"block": block, "sender": url(a.addr())})
}

fn http(node: &HttpNode, path: &str, body: Option<&Value>, status: u16) -> Result<Value> {
    let (actual, reply) = transport::request(node.addr(), path, body)?;
    assert_eq!(actual, status);
    assert_eq!(reply["ok"], json!(matches!(status, 200 | 202)));
    if status != 200 {
        assert!(
            !reply["reason"]
                .as_str()
                .context("missing reason")?
                .is_empty()
        );
    }
    Ok(reply)
}

fn rejected(node: &HttpNode, path: &str, body: &Value) -> Result<()> {
    let before = node.snapshot()?;
    http(node, path, Some(body), 400)?;
    unchanged(node, &before)
}

#[test]
fn test_transaction_spreads_through_neighbor() -> Result<()> {
    let f = Fixture::new()?;
    let tx = f.tx(5, 0)?;
    let queued = http(&f.a, "/tx", Some(&tx), 202)?;
    assert_eq!(queued["ack"]["item"]["status"], "pending");
    assert_eq!(queued["ack"]["item"]["id"], tx_id(&tx)?);
    for node in [&f.a, &f.b, &f.c] {
        let snapshot = node.snapshot()?;
        assert_eq!(snapshot.book.pending, vec![tx.clone()]);
        assert!(snapshot.seen_tx.contains(&tx_id(&tx)?));
    }
    Ok(())
}

#[test]
fn test_block_spreads_and_clears_pending() -> Result<()> {
    let f = Fixture::new()?;
    let tx = f.tx(5, 0)?;
    assert!(f.a.submit(&tx)?);
    let block = f.b.mine(&f.other.address)?;
    assert_eq!(block["transactions"][1], tx);
    f.same()?;
    let expected = f.b.snapshot()?.book.replay()?;
    for node in [&f.a, &f.b, &f.c] {
        let snapshot = node.snapshot()?;
        assert_eq!(snapshot.book.chain.len(), 3);
        assert_eq!(snapshot.book.chain[2], block);
        assert!(snapshot.book.pending.is_empty());
        assert!(snapshot.seen_blocks.contains(block_hash(&block)?));
        assert_eq!(snapshot.book.replay()?, expected);
    }
    Ok(())
}

#[test]
fn test_equal_length_keeps_first_chain() -> Result<()> {
    let f = Fixture::new()?;
    let (_, right) = f.fork()?;
    let before = [f.a.snapshot()?, f.b.snapshot()?, f.c.snapshot()?];
    f.c.connect(&f.b)?;
    let gets = f.b.counts()?.2;
    for node in [&f.a, &f.b, &f.c] {
        assert_eq!(node.resolve()?, 0);
    }
    assert!(f.b.counts()?.2 > gets);
    let tip = before[2].book.chain.last().context("missing tip")?;
    let rival = http(&f.b, "/block", Some(&announcement(&f.c, tip)), 409)?;
    assert_eq!(rival["ack"]["item"]["status"], "not_selected");
    assert_eq!(rival["ack"]["item"]["id"], block_hash(tip)?);
    assert_eq!(
        rival["ack"]["snapshot"]["tip_hash"],
        before[1].book.chain.last().unwrap()["hash"]
    );
    for (node, old) in [&f.a, &f.b, &f.c].iter().zip(&before) {
        unchanged(node, old)?;
    }
    // The next block has the expected index but a different parent.
    let gets = f.b.counts()?.2;
    f.b.mine(&f.owner.address)?;
    assert!(f.b.counts()?.2 > gets);
    f.same()?;
    assert_eq!(f.c.snapshot()?.book.pending, vec![right]);
    Ok(())
}

#[test]
fn test_longer_valid_chain_restores_orphan_transaction() -> Result<()> {
    let f = Fixture::new()?;
    let (left, right) = f.fork()?;
    f.b.mine(&f.owner.address)?;
    f.rejoin(1)?;
    let adopted = f.c.snapshot()?;
    assert_eq!(adopted.book.pending, vec![right.clone()]);
    assert!(!adopted.book.pending.contains(&left));
    assert!(adopted.seen_tx.contains(&tx_id(&left)?));
    let block = f.c.mine(&f.other.address)?;
    assert_eq!(block["transactions"][1], right);
    f.same()?;
    assert!(f.c.snapshot()?.book.pending.is_empty());
    Ok(())
}

#[test]
fn test_ahead_block_fetches_whole_chain() -> Result<()> {
    let f = Fixture::new()?;
    f.c.disconnect(&f.b)?;
    f.a.mine(&f.owner.address)?;
    f.b.mine(&f.owner.address)?;
    assert_eq!(f.c.snapshot()?.book.chain.len(), 2);
    f.c.connect(&f.b)?;
    let gets = f.b.counts()?.2;
    let tip = f.b.mine(&f.owner.address)?;
    assert!(f.b.counts()?.2 > gets);
    f.same()?;
    let snapshot = f.c.snapshot()?;
    assert_eq!(snapshot.book.chain[4], tip);
    snapshot.book.confirmed()?;
    Ok(())
}

#[test]
fn test_longer_invalid_chain_rejected() -> Result<()> {
    let f = Fixture::new()?;
    f.c.disconnect(&f.b)?;
    assert!(f.c.submit(&f.tx(5, 0)?)?);
    f.c.mine(&f.owner.address)?;
    f.c.mine(&f.other.address)?;
    assert!(f.a.submit(&f.tx(7, 0)?)?);
    // The only synthetic state mutation: preserve proof of work but break a signature.
    {
        let mut data = f.c.shared.state.lock().ok().context("poisoned fixture")?;
        let book = &mut data.node.book;
        book.chain[2]["transactions"][1]["amount"] = json!(6);
        for i in 2..book.chain.len() {
            let prev = book.chain[i - 1]["hash"].clone();
            book.chain[i]["prev_hash"] = prev;
            remine(&mut book.chain[i], book.cfg.difficulty)?;
        }
        assert!(verify_transfer(&book.chain[2]["transactions"][1]).is_err());
        assert!(book.confirmed().is_err());
    }
    let bad = f.c.snapshot()?;
    assert!(bad.book.chain.len() > f.a.snapshot()?.book.chain.len());
    for block in &bad.book.chain {
        assert_eq!(block_hash(block)?, sha(&encode(&header(block))?));
        assert!(block_hash(block)?.starts_with('0'));
    }
    assert_eq!(
        http(&f.c, "/chain", None, 200)?["chain"],
        json!(bad.book.chain)
    );
    f.c.connect(&f.a)?;
    f.c.connect(&f.b)?;
    for node in [&f.a, &f.b] {
        let before = node.snapshot()?;
        let gets = f.c.counts()?.2;
        assert_eq!(node.resolve()?, 0);
        assert!(f.c.counts()?.2 > gets);
        unchanged(node, &before)?;
        let tip = bad.book.chain.last().context("missing tip")?;
        rejected(node, "/block", &announcement(&f.c, tip))?;
    }
    Ok(())
}

#[test]
fn test_invalid_next_block_and_transaction_return_400() -> Result<()> {
    let f = Fixture::new()?;
    let mut tx = f.tx(5, 0)?;
    tx["amount"] = json!(6);
    rejected(&f.a, "/tx", &tx)?;
    f.c.disconnect(&f.b)?;
    let mut block = f.c.mine(&f.other.address)?;
    block["transactions"][0]["amount"] = json!(51);
    remine(&mut block, 1)?;
    rejected(&f.b, "/block", &announcement(&f.c, &block))?;
    let mut forged = f.b.snapshot()?.book.chain[1].clone();
    forged["transactions"][0]["amount"] = json!(51);
    rejected(&f.b, "/block", &announcement(&f.a, &forged))?;
    Ok(())
}

#[test]
fn test_malformed_json_and_shapes_return_400() -> Result<()> {
    let f = Fixture::new()?;
    let before = f.a.snapshot()?;
    let timeout = Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&f.a.addr(), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write!(
        stream,
        "POST /tx HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
        Content-Length: 7\r\nConnection: close\r\n\r\n{{broken",
        f.a.addr()
    )?;
    let mut response = String::new();
    stream.take(16 * 1024).read_to_string(&mut response)?;
    let (headers, body) = response
        .split_once("\r\n\r\n")
        .context("missing HTTP body")?;
    assert_eq!(headers.split_whitespace().nth(1), Some("400"));
    let reply: Value = serde_json::from_str(body)?;
    assert_eq!(reply["ok"], json!(false));
    assert!(
        !reply["reason"]
            .as_str()
            .context("missing reason")?
            .is_empty()
    );
    unchanged(&f.a, &before)?;
    let mut malformed = f.tx(5, 0)?;
    malformed["signature"] = json!([]);
    for bad in [json!([]), json!({}), malformed] {
        rejected(&f.a, "/tx", &bad)?;
    }
    for bad in [Value::Null, json!({}), announcement(&f.b, &json!({}))] {
        rejected(&f.a, "/block", &bad)?;
    }
    http(&f.a, "/chain", None, 200)?;
    unchanged(&f.a, &before)
}

#[test]
fn test_closed_neighbor_does_not_stop_broadcast() -> Result<()> {
    let mut f = Fixture::new()?;
    f.a.connect(&f.c)?;
    f.b.stop()?;
    let tx = f.tx(5, 0)?;
    assert!(f.a.submit(&tx)?);
    assert_eq!(f.c.snapshot()?.book.pending, vec![tx]);
    let block = f.a.mine(&f.owner.address)?;
    assert_eq!(f.c.snapshot()?.book.chain[2], block);
    let before = f.a.snapshot()?;
    let gets = f.c.counts()?.2;
    assert_eq!(f.a.resolve()?, 0);
    assert!(f.c.counts()?.2 > gets);
    unchanged(&f.a, &before)
}

#[test]
fn test_duplicate_transaction_is_one_and_not_rebroadcast() -> Result<()> {
    let f = Fixture::new()?;
    f.a.connect(&f.c)?;
    let tx = f.tx(5, 0)?;
    assert!(f.a.submit(&tx)?);
    let before = f.a.snapshot()?;
    let downstream = (f.b.counts()?.0, f.c.counts()?.0);
    assert!(f.a.submit(&tx)?);
    assert_eq!((f.b.counts()?.0, f.c.counts()?.0), downstream);
    unchanged(&f.a, &before)?;
    for node in [&f.a, &f.b, &f.c] {
        assert_eq!(node.snapshot()?.book.pending, vec![tx.clone()]);
    }
    Ok(())
}

#[test]
fn test_duplicate_block_is_not_rebroadcast() -> Result<()> {
    let f = Fixture::new()?;
    let block = f.a.mine(&f.owner.address)?;
    f.same()?;
    let before = f.b.snapshot()?;
    let downstream = (f.a.counts()?.1, f.c.counts()?.1);
    http(&f.b, "/block", Some(&announcement(&f.a, &block)), 200)?;
    assert_eq!((f.a.counts()?.1, f.c.counts()?.1), downstream);
    assert_eq!(before.book.chain.len(), 3);
    unchanged(&f.b, &before)
}

#[test]
fn test_bind_only_loopback_and_use_distinct_free_ports() -> Result<()> {
    let f = Fixture::new()?;
    let mut ports = std::collections::BTreeSet::new();
    for node in [&f.a, &f.b, &f.c] {
        let addr = node.addr();
        assert_eq!(
            addr.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
        assert_ne!(addr.port(), 0);
        assert!(ports.insert(addr.port()));
        assert_eq!(
            http(node, "/chain", None, 200)?["chain"][0]["timestamp"],
            json!(0)
        );
    }
    Ok(())
}

#[test]
fn test_stop_closes_port_and_thread() -> Result<()> {
    let mut f = Fixture::new()?;
    let addr = f.c.addr();
    let shared = Arc::downgrade(&f.c.shared);
    f.c.stop()?;
    f.c.stop()?;
    assert!(
        matches!(TcpStream::connect_timeout(&addr, Duration::from_secs(2)),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused)
    );
    assert!(transport::request(addr, "/chain", None).is_err());
    drop(f.c);
    assert!(shared.upgrade().is_none());
    Ok(())
}

#[test]
fn test_block_round_trip_preserves_every_field_and_isolates_copies() -> Result<()> {
    let f = Fixture::new()?;
    f.c.disconnect(&f.b)?;
    let original = f.a.snapshot()?.book.chain;
    let mut exported = http(&f.a, "/chain", None, 200)?;
    assert_eq!(exported["chain"], json!(original));
    exported["chain"][1]["transactions"][0]["amount"] = json!(999);
    assert_eq!(f.a.snapshot()?.book.chain, original);
    let mut block = f.c.mine(&f.other.address)?;
    for (key, value) in [
        ("nonce", json!(true)),
        ("index", json!(-1)),
        ("timestamp", json!(-1)),
        ("timestamp", json!(1720000000.125)),
        ("hash", json!("x")),
        ("transactions", json!({})),
    ] {
        let mut invalid = block.clone();
        invalid[key] = value;
        if key == "timestamp" && invalid[key].as_i64() == Some(-1) {
            remine(&mut invalid, 1)?;
        }
        rejected(&f.b, "/block", &announcement(&f.c, &invalid))?;
    }
    block["timestamp"] = json!(u64::MAX);
    remine(&mut block, 1)?;
    http(&f.b, "/block", Some(&announcement(&f.c, &block)), 200)?;
    let mut copy = http(&f.b, "/chain", None, 200)?;
    assert_eq!(copy["chain"][2], block);
    copy["chain"][2]["transactions"] = json!([]);
    assert_eq!(f.b.snapshot()?.book.chain[2], block);
    assert_eq!(f.a.snapshot()?.book.chain[2], block);
    Ok(())
}

#[test]
fn test_reorg_drops_now_invalid_orphan_and_keeps_valid_pending() -> Result<()> {
    let f = Fixture::new()?;
    f.c.disconnect(&f.b)?;
    let orphan = f.tx(4, 0)?;
    assert!(f.c.submit(&orphan)?);
    f.c.mine(&f.owner.address)?;
    let pending = f.tx(2, 1)?;
    assert!(f.c.submit(&pending)?);
    assert!(f.a.submit(&f.tx(7, 0)?)?);
    f.a.mine(&f.owner.address)?;
    f.b.mine(&f.owner.address)?;
    f.rejoin(0)?;
    let book = f.c.snapshot()?.book;
    assert_eq!(book.pending, vec![pending]);
    assert!(!book.pending.contains(&orphan));
    book.reserved(book.confirmed()?)?;
    Ok(())
}

#[test]
fn test_reorg_restores_nonce_before_existing_pending() -> Result<()> {
    let f = Fixture::new()?;
    let (_, right) = f.fork()?;
    let next = f.receiver.pay(&f.other.address, 1, 1, 1)?;
    assert!(f.c.submit(&next)?);
    f.b.mine(&f.owner.address)?;
    f.rejoin(1)?;
    let book = f.c.snapshot()?.book;
    assert_eq!(book.pending, vec![right, next]);
    book.reserved(book.confirmed()?)?;
    Ok(())
}

#[test]
fn test_reorg_does_not_restore_already_confirmed_transaction() -> Result<()> {
    let f = Fixture::new()?;
    let tx = f.tx(5, 0)?;
    assert!(f.a.submit(&tx)?);
    f.c.disconnect(&f.b)?;
    f.a.mine(&f.owner.address)?;
    f.c.mine(&f.other.address)?;
    f.b.mine(&f.owner.address)?;
    f.rejoin(0)?;
    let book = f.c.snapshot()?.book;
    assert!(book.pending.is_empty());
    assert_eq!(payments(&book).filter(|item| *item == &tx).count(), 1);
    Ok(())
}

#[test]
fn test_same_settings_used_for_validation() -> Result<()> {
    let cfg = Config {
        fee_mode: "burn".into(),
        ..Config::default()
    };
    let left = HttpNode::start(cfg.clone())?;
    let right = HttpNode::start(cfg)?;
    let (owner, receiver, miner) = (Wallet::new()?, Wallet::new()?, Wallet::new()?);
    left.connect(&right)?;
    left.mine(&owner.address)?;
    assert!(left.submit(&owner.pay(&receiver.address, 5, 1, 0)?)?);
    left.mine(&miner.address)?;
    let book = right.snapshot()?.book;
    assert_eq!(book.chain, left.snapshot()?.book.chain);
    assert_eq!(book.cfg.fee_mode, "burn");
    assert_eq!(book.confirmed()?.burned, 1);
    assert_eq!(book.replay()?["supply"], json!(99));
    Ok(())
}

#[test]
fn test_outside_address_rejected_before_request() -> Result<()> {
    let f = Fixture::new()?;
    f.c.disconnect(&f.b)?;
    f.a.mine(&f.owner.address)?;
    let tip = f.a.mine(&f.owner.address)?;
    let canary = TcpListener::bind("127.0.0.1:0")?;
    canary.set_nonblocking(true)?;
    let addr = canary.local_addr()?;
    let unspecified = SocketAddr::from(([0, 0, 0, 0], addr.port()));
    assert!(transport::request(unspecified, "/chain", None).is_err());
    for sender in [
        url(addr),
        url(unspecified),
        format!("{}/outside", url(addr)),
    ] {
        rejected(&f.c, "/block", &json!({"block": tip, "sender": sender}))?;
    }
    assert!(matches!(canary.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    let gets = f.a.counts()?.2;
    rejected(&f.c, "/block", &announcement(&f.a, &tip))?;
    assert_eq!(f.a.counts()?.2, gets);
    f.c.connect(&f.a)?;
    http(&f.c, "/block", Some(&announcement(&f.a, &tip)), 200)?;
    assert!(f.a.counts()?.2 > gets);
    f.same()
}

#[test]
fn test_transaction_identity_includes_signature() -> Result<()> {
    let f = Fixture::new()?;
    let tx = f.tx(5, 0)?;
    let mut copy = tx.clone();
    assert_eq!(tx_id(&tx)?, tx_id(&copy)?);
    copy["signature"] = json!(format!("{}00", text(&tx, "signature")?));
    assert_ne!(tx_id(&tx)?, tx_id(&copy)?);
    assert!(f.a.submit(&tx)?);
    let downstream = f.b.counts()?.0;
    rejected(&f.a, "/tx", &copy)?;
    assert_eq!(f.b.counts()?.0, downstream);
    Ok(())
}
