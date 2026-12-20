use super::*;
use evidence::Watch;
use races::{WAIT, accept_request, finish};

#[derive(Clone, Copy, PartialEq)]
enum Reply {
    Lost,
    Legacy,
    Unpinned,
}

fn local_state(local: &HttpNode) -> Result<Value> {
    let data = local.state()?;
    let node = &data.node;
    Ok(json!([
        node.book.cfg.json(),
        node.book.chain,
        node.book.pending,
        node.seen_tx,
        node.seen_blocks,
        data.peers,
        data.tx_posts,
        data.block_posts,
        data.chain_gets,
        data.served_height,
        data.last_reason
    ]))
}

fn expect_post(
    listener: &TcpListener,
    deadline: Instant,
    path: &str,
    expected: &Value,
) -> Result<TcpStream> {
    loop {
        ensure!(Instant::now() < deadline, "missing POST {path}");
        match listener.accept() {
            Ok((mut stream, peer)) => {
                assert!(peer.ip().is_loopback());
                stream.set_nonblocking(false)?;
                let left = deadline.saturating_duration_since(Instant::now());
                ensure!(!left.is_zero(), "POST deadline expired");
                stream.set_read_timeout(Some(left))?;
                stream.set_write_timeout(Some(left))?;
                let (method, target, body) = transport::read_request(&mut stream)?;
                assert_eq!(method, "POST");
                assert_eq!(target, path);
                assert_eq!(serde_json::from_slice::<Value>(&body)?, *expected);
                return Ok(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::yield_now(),
            Err(e) => return Err(e.into()),
        }
    }
}

fn probe(
    local: HttpNode,
    kind: &'static str,
    item: &Value,
    reply: Reply,
    views: &[&Book],
) -> Result<Vec<Value>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let peer = listener.local_addr()?;
    if reply != Reply::Unpinned {
        assert!(local.pin_peer(peer)?);
    }
    let posted = match kind {
        "tx" => item.clone(),
        "block" => json!({"block": item, "sender": url(local.addr())}),
        _ => bail!("unexpected item kind"),
    };
    let value = item.clone();
    let count = views.len();
    let deadline = Instant::now() + WAIT;
    let worker = thread::spawn(move || -> Result<Vec<Value>> {
        let before = local_state(&local)?;
        let mut watch = Watch::new(peer, kind, &value)?;
        if reply == Reply::Unpinned {
            assert!(watch.send(&local).is_err());
            assert_eq!(local_state(&local)?, before);
            let mut reader = Watch::new(peer, kind, &value)?;
            assert!(reader.read(&local).is_err());
            assert_eq!(local_state(&local)?, before);
            return Ok(Vec::new());
        }

        let mut reports = vec![watch.send(&local)?];
        assert_eq!(local_state(&local)?, before);
        assert!(watch.send(&local).is_err());
        assert_eq!(local_state(&local)?, before);
        for _ in 1..count {
            reports.push(watch.read(&local)?);
            assert_eq!(local_state(&local)?, before);
        }
        Ok(reports)
    });

    if reply != Reply::Unpinned {
        let mut post = expect_post(&listener, deadline, &format!("/{kind}"), &posted)?;
        if reply == Reply::Legacy {
            transport::reply(&mut post, 200, &json!({"ok": true, "reason": "received"}))?;
        }
        drop(post);
        for book in views {
            let mut get = accept_request(&listener, deadline, "GET", "/chain")?;
            let body = json!({"ok": true, "reason": "snapshot", "chain": book.chain});
            transport::reply(&mut get, 200, &body)?;
        }
    }

    let reports = finish(worker, deadline)?;
    assert_eq!(reports.len(), count);
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "unexpected extra connection"
    );
    Ok(reports)
}

fn check_view(
    report: &Value,
    kind: &str,
    id: &str,
    event: &str,
    book: Option<&Book>,
    inclusion: Option<usize>,
) -> Result<()> {
    assert_eq!(report["kind"], kind);
    assert_eq!(report["id"], id);
    assert_eq!(report["event"], event);
    assert_eq!(report["finality"], "none");
    let observed = match (book, inclusion) {
        (Some(_), Some(_)) => "included",
        (Some(_), None) => "absent",
        (None, None) => "unknown",
        (None, Some(_)) => bail!("inclusion requires a validated history"),
    };
    assert_eq!(report["observed"], observed);

    let mut expected = json!({
        "tip_hash": null, "height": null, "block_hash": null, "depth": null
    });
    if let Some(book) = book {
        let tip = book.chain.last().context("missing tip")?;
        let tip_hash = sha(&encode(&header(tip))?);
        assert_eq!(block_hash(tip)?, tip_hash);
        expected["tip_hash"] = json!(tip_hash);
        expected["height"] = json!(book.chain.len() - 1);
        if let Some(index) = inclusion {
            let block = &book.chain[index];
            let hash = sha(&encode(&header(block))?);
            assert_eq!(block_hash(block)?, hash);
            expected["block_hash"] = json!(hash);
            expected["depth"] = json!(book.chain.len() - index);
        }
    }
    for (key, value) in expected.as_object().unwrap() {
        assert_eq!(report.get(key), Some(value), "incorrect {key}");
    }
    Ok(())
}

#[test]
fn lost_reply_then_invalid_history_disappearance_and_reinclusion() -> Result<()> {
    let local = HttpNode::start(Config::default())?;
    let owner = Wallet::new()?;
    let receiver = Wallet::new()?;
    local.mine(&owner.address)?;
    let base = local.snapshot()?.book;
    let tx = owner.pay(&receiver.address, 7, 1, 0)?;
    let mut bytes = signing_bytes(&tx)?;
    bytes.extend_from_slice(text(&tx, "signature")?.as_bytes());
    let id = sha(&bytes);
    assert_eq!(tx_id(&tx)?, id);
    assert!(local.state()?.node.receive_tx(&tx)?);

    let mut included = base.clone();
    included.add(tx.clone())?;
    included.mine(&owner.address)?;
    assert_eq!(included.chain[2]["transactions"][1], tx);

    // The original signed payment is valid, but its nonce is already spent.
    // Every header passes independently, including the block after inclusion.
    let mut corrupt = included.clone();
    let coin = corrupt
        .cfg
        .coinbase(3, &owner.address, std::slice::from_ref(&tx))?;
    let duplicate = make_block(
        3,
        block_hash(&corrupt.chain[2])?,
        vec![coin, tx.clone()],
        corrupt.cfg.difficulty,
    )?;
    corrupt.chain.push(duplicate);
    assert_eq!(corrupt.chain[3]["transactions"][1], tx);
    verify_transfer(&corrupt.chain[3]["transactions"][1])?;
    for (index, block) in corrupt.chain.iter().enumerate() {
        assert_eq!(engine::check_http_block(block, &corrupt.cfg)?, index);
    }
    assert_eq!(corrupt.replay().unwrap_err().to_string(), "wrong nonce");

    let mut absent = base;
    absent.mine(&receiver.address)?;
    absent.mine(&receiver.address)?;
    assert!(!payments(&absent).any(|payment| payment == &tx));
    let mut again = absent.clone();
    again.add(tx.clone())?;
    again.mine(&receiver.address)?;
    assert_eq!(again.chain[4]["transactions"][1], tx);
    assert_ne!(included.chain[2]["hash"], again.chain[4]["hash"]);

    let reports = probe(
        local,
        "tx",
        &tx,
        Reply::Lost,
        &[&included, &corrupt, &absent, &again],
    )?;
    assert_eq!(reports[0].get("http"), Some(&Value::Null));
    assert!(reports[0].get("claim") == Some(&Value::Null) || reports[0]["claim"] == "unknown");
    check_view(
        &reports[0],
        "tx",
        &id,
        "first_inclusion",
        Some(&included),
        Some(2),
    )?;
    check_view(&reports[1], "tx", &id, "unknown", None, None)?;
    check_view(&reports[2], "tx", &id, "reorged_out", Some(&absent), None)?;
    check_view(&reports[3], "tx", &id, "reincluded", Some(&again), Some(4))?;
    Ok(())
}

#[test]
fn legacy_ok_does_not_prove_selection_and_historical_block_is_observable() -> Result<()> {
    let local = HttpNode::start(Config::default())?;
    let miner = "a".repeat(40);
    let other = "b".repeat(40);
    local.mine(&miner)?;
    let mut rival = local.snapshot()?.book;
    let submitted = local.mine(&miner)?;
    let id = sha(&encode(&header(&submitted))?);
    assert_eq!(block_hash(&submitted)?, id);
    let competing = rival.mine(&other)?;
    assert_ne!(competing, submitted);
    assert_ne!(block_hash(&competing)?, id);

    let mut historical = local.snapshot()?.book;
    historical.mine(&other)?;
    assert_eq!(historical.chain[2], submitted);
    assert_ne!(block_hash(&historical.chain[3])?, id);

    // Both remote histories are shorter than the local ledger.
    local.mine(&miner)?;
    local.mine(&miner)?;
    let reports = probe(
        local,
        "block",
        &submitted,
        Reply::Legacy,
        &[&rival, &historical],
    )?;
    assert_eq!(reports[0]["http"], 200);
    assert_eq!(reports[0]["claim"], "legacy_ok");
    check_view(&reports[0], "block", &id, "absent", Some(&rival), None)?;
    check_view(
        &reports[1],
        "block",
        &id,
        "first_inclusion",
        Some(&historical),
        Some(2),
    )?;
    assert_eq!(reports[1]["depth"], 2);
    Ok(())
}

#[test]
fn unpinned_watch_refuses_send_and_read_before_connect() -> Result<()> {
    let local = HttpNode::start(Config::default())?;
    let owner = Wallet::new()?;
    let receiver = Wallet::new()?;
    local.mine(&owner.address)?;
    let tx = owner.pay(&receiver.address, 3, 1, 0)?;
    assert!(probe(local, "tx", &tx, Reply::Unpinned, &[])?.is_empty());
    Ok(())
}
