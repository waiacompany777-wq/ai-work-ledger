#![cfg(test)]

use super::*;
use std::sync::mpsc;

fn funded_node() -> Result<(HttpNode, Wallet, Value)> {
    let local = HttpNode::start(Config::default())?;
    let owner = Wallet::new()?;
    local.mine(&owner.address)?;
    let tx = owner.pay(&"b".repeat(40), 3, 1, 0)?;
    Ok((local, owner, tx))
}

fn assert_ack(
    (code, body): (u16, Value),
    book: &Book,
    kind: &str,
    id: &str,
    status: &str,
    at: Option<usize>,
) {
    let expected = match status {
        "included" | "selected" => 200,
        "pending" => 202,
        "absent" | "not_selected" => 409,
        _ => panic!("unexpected status {status}"),
    };
    let height = book.chain.len() - 1;
    assert_eq!(code, expected, "{body}");
    assert_eq!(body["ok"], expected != 409);
    assert!(body["reason"].is_string());
    assert_eq!(
        body["ack"],
        json!({
            "snapshot": {
                "genesis": book.chain[0]["hash"],
                "tip_hash": book.chain[height]["hash"],
                "height": height,
            },
            "item": {
                "kind": kind,
                "id": id,
                "status": status,
                "block_hash": at.map(|i| &book.chain[i]["hash"]),
                "height": at,
                "depth": at.map(|i| height - i + 1),
            },
            "finality": "none",
        })
    );
}

fn post_block(local: &HttpNode, block: &Value) -> Result<(u16, Value)> {
    let record = json!({"block": block, "sender": url(local.addr())});
    transport::request(local.addr(), "/block", Some(&record))
}

#[test]
fn duplicate_pending_then_included_and_historical_depth() -> Result<()> {
    let (local, owner, tx) = funded_node()?;
    let id = tx_id(&tx)?;
    for _ in 0..2 {
        let reply = transport::request(local.addr(), "/tx", Some(&tx))?;
        let book = local.snapshot()?.book;
        assert_eq!(book.pending, vec![tx.clone()]);
        assert_ack(reply, &book, "tx", &id, "pending", None);
    }

    let block = local.mine(&owner.address)?;
    assert_eq!(block["transactions"][1], tx);
    let included = local.snapshot()?.book;
    assert!(included.pending.is_empty());
    assert_ack(
        transport::request(local.addr(), "/tx", Some(&tx))?,
        &included,
        "tx",
        &id,
        "included",
        Some(2),
    );

    local.mine(&owner.address)?;
    let book = local.snapshot()?.book;
    assert_eq!(book.chain.len(), 4);
    assert_eq!(book.chain[2], block);
    assert_ack(
        post_block(&local, &block)?,
        &book,
        "block",
        block_hash(&block)?,
        "selected",
        Some(2),
    );
    assert_ack(
        transport::request(local.addr(), "/tx", Some(&tx))?,
        &book,
        "tx",
        &id,
        "included",
        Some(2),
    );
    assert_eq!(local.snapshot()?.book.chain, book.chain);
    assert!(local.snapshot()?.book.pending.is_empty());
    Ok(())
}

#[test]
fn orphaned_seen_block_and_conflict_dropped_seen_tx_are_absent() -> Result<()> {
    let (local, owner, tx) = funded_node()?;
    let mut fork = local.snapshot()?.book;
    let id = tx_id(&tx)?;
    assert!(local.submit(&tx)?);
    let orphan = local.mine(&owner.address)?;
    assert_eq!(orphan["transactions"][1], tx);

    let conflict = owner.pay(&"c".repeat(40), 7, 1, 0)?;
    fork.add(conflict.clone())?;
    let rival = fork.mine(&owner.address)?;
    assert_ne!(rival, orphan);
    let original = local.snapshot()?.book;
    assert_ack(
        post_block(&local, &rival)?,
        &original,
        "block",
        block_hash(&rival)?,
        "not_selected",
        None,
    );
    assert_eq!(local.snapshot()?.book.chain, original.chain);

    fork.mine(&owner.address)?;
    let restored = local
        .state()?
        .node
        .adopt(fork.cfg.clone(), fork.chain.clone())?;
    assert_eq!(restored, Some(0));
    let selected = local.snapshot()?;
    assert_eq!(selected.book.chain, fork.chain);
    assert!(selected.seen_blocks.contains(block_hash(&orphan)?));
    assert!(selected.seen_tx.contains(&id));
    assert!(selected.book.pending.is_empty());
    assert!(payments(&selected.book).any(|item| item == &conflict));
    assert!(!payments(&selected.book).any(|item| item == &tx));

    assert_ack(
        post_block(&local, &orphan)?,
        &selected.book,
        "block",
        block_hash(&orphan)?,
        "not_selected",
        None,
    );
    assert_ack(
        transport::request(local.addr(), "/tx", Some(&tx))?,
        &selected.book,
        "tx",
        &id,
        "absent",
        None,
    );
    let after = local.snapshot()?;
    assert_eq!(after.book.chain, fork.chain);
    assert!(after.book.pending.is_empty());
    Ok(())
}

#[test]
fn concurrent_mining_and_duplicate_post_report_one_snapshot() -> Result<()> {
    let (local, owner, tx) = funded_node()?;
    let local = Arc::new(local);
    assert!(local.submit(&tx)?);
    let before = local.snapshot()?.book;
    assert_eq!(before.pending, vec![tx.clone()]);
    let id = tx_id(&tx)?;
    let addr = local.addr();
    let miner = Arc::clone(&local);
    let address = owner.address.clone();
    let (post_ready, wait_post) = mpsc::channel();
    let (mine_ready, wait_mine) = mpsc::channel();
    let deadline = Instant::now() + races::WAIT;

    let duplicate = tx.clone();
    let post = thread::spawn(move || -> Result<(u16, Value)> {
        post_ready.send(())?;
        wait_mine.recv_timeout(races::WAIT)?;
        transport::request(addr, "/tx", Some(&duplicate))
    });
    let mine = thread::spawn(move || -> Result<Value> {
        mine_ready.send(())?;
        wait_post.recv_timeout(races::WAIT)?;
        miner.mine(&address)
    });

    let reply = races::finish(post, deadline)?;
    let block = races::finish(mine, deadline)?;
    let after = local.snapshot()?.book;
    assert_eq!(after.chain.len(), before.chain.len() + 1);
    assert_eq!(after.chain[2], block);
    assert_eq!(block["transactions"][1], tx);
    assert!(after.pending.is_empty());
    assert_eq!(payments(&after).filter(|item| *item == &tx).count(), 1);

    match reply.0 {
        202 => assert_ack(reply, &before, "tx", &id, "pending", None),
        200 => assert_ack(reply, &after, "tx", &id, "included", Some(2)),
        _ => panic!("unexpected duplicate response {reply:?}"),
    }
    Ok(())
}

fn held_repair(concurrent_adoption: bool) -> Result<()> {
    let local = HttpNode::start(Config::default())?;
    let initial = local.snapshot()?.book;
    let mut submitted = initial.clone();
    let mut fetched = initial.clone();
    let left = "a".repeat(40);
    let right = "b".repeat(40);
    submitted.mine(&left)?;
    let block = submitted.mine(&left)?;
    fetched.mine(&right)?;
    fetched.mine(&right)?;
    assert_ne!(fetched.chain[2], block);
    if !concurrent_adoption {
        fetched.mine(&right)?;
        assert!(fetched.chain.len() > submitted.chain.len());
    }
    submitted.replay()?;
    fetched.replay()?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let peer = listener.local_addr()?;
    assert!(local.pin_peer(peer)?);
    let record = json!({"block": block, "sender": url(peer)});
    let addr = local.addr();
    let deadline = Instant::now() + races::WAIT;
    let worker = thread::spawn(move || transport::request(addr, "/block", Some(&record)));
    let mut get = races::accept_request(&listener, deadline, "GET", "/chain")?;

    {
        let mut data = local
            .shared
            .state
            .try_lock()
            .map_err(|_| anyhow::anyhow!("ledger locked during repair GET"))?;
        assert_eq!(data.peers, vec![peer]);
        assert_eq!(data.node.book.chain, initial.chain);
        assert!(!data.node.seen_blocks.contains(block_hash(&block)?));
        if concurrent_adoption {
            assert_eq!(
                data.node
                    .adopt(submitted.cfg.clone(), submitted.chain.clone())?,
                Some(0)
            );
            assert_eq!(data.node.book.chain[2], block);
        }
    }

    ensure!(
        !worker.is_finished() && Instant::now() < deadline,
        "repair POST finished before the held GET was released"
    );
    let response = json!({"ok": true, "reason": "held", "chain": fetched.chain});
    transport::reply(&mut get, 200, &response)?;
    drop(get);
    let reply = races::finish(worker, deadline)?;
    let selected = local.snapshot()?.book;
    let id = block_hash(&block)?;

    if concurrent_adoption {
        assert_eq!(selected.chain, submitted.chain);
        assert_ack(reply, &selected, "block", id, "selected", Some(2));
    } else {
        assert_eq!(selected.chain, fetched.chain);
        assert_ne!(selected.chain[2], block);
        assert_ack(reply, &selected, "block", id, "not_selected", None);
    }
    Ok(())
}

#[test]
fn repair_adopting_different_longer_history_returns_conflict() -> Result<()> {
    held_repair(false)
}

#[test]
fn repair_finds_exact_block_adopted_while_get_was_held() -> Result<()> {
    held_repair(true)
}
