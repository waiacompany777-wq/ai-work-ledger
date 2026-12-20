use super::*;
use std::io::Write;

fn wait_for_interop(node: &HttpNode) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        ensure!(Instant::now() < deadline, "HTTP interoperability timeout");
        match node.shared.state.try_lock() {
            Ok(data) => {
                if data.node.book.chain.len() >= 3 && data.served_height >= 2 {
                    return Ok(());
                }
            }
            Err(std::sync::TryLockError::WouldBlock) => {}
            Err(std::sync::TryLockError::Poisoned(_)) => {
                bail!("HTTP node state poisoned")
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn interop_report(mut node: HttpNode) -> Result<Value> {
    {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{}", json!({"url": url(node.addr())}))?;
        out.flush()?;
    }

    let ready = wait_for_interop(&node);
    let stopped = node.stop();
    ready?;
    stopped?;

    let book = node.snapshot()?.book;
    let (tx_posts, block_posts, chain_gets) = node.counts()?;
    ensure!(book.chain.len() >= 3, "missing interoperability blocks");
    ensure!(chain_gets > 0, "missing interoperability chain request");
    let summary = book.replay()?;
    book.reserved(book.confirmed()?)?;

    Ok(json!({
        "chain": book.chain,
        "pending": book.pending,
        "summary": summary,
        "tx_posts": tx_posts,
        "block_posts": block_posts,
        "chain_gets": chain_gets,
        "stopped": true
    }))
}

fn exercise(a: &HttpNode, b: &HttpNode, c: &HttpNode) -> Result<(Vec<Value>, usize)> {
    let owner = Wallet::new()?;
    let receiver = Wallet::new()?;
    let other = Wallet::new()?;

    a.connect(b)?;
    b.connect(c)?;
    a.mine(&owner.address)?;
    a.mine(&receiver.address)?;

    let funded = a.snapshot()?.book;
    ensure!(funded.chain.len() == 3, "unexpected funding height");
    ensure!(b.snapshot()?.book.chain == funded.chain, "B missed funding");
    ensure!(c.snapshot()?.book.chain == funded.chain, "C missed funding");

    b.disconnect(c)?;
    let left = owner.pay(&receiver.address, 7, 1, 0)?;
    let orphan = receiver.pay(&other.address, 3, 1, 0)?;

    ensure!(a.submit(&left)?, "A rejected signed payment");
    let a_posts = a.counts()?.0;
    let b_posts = b.counts()?.0;
    ensure!(a.submit(&left)?, "duplicate payment was not acknowledged");
    ensure!(
        a.counts()?.0 == a_posts + 1,
        "duplicate payment not delivered"
    );
    ensure!(b.counts()?.0 == b_posts, "duplicate payment was forwarded");
    for node in [a, b] {
        let pending = node.snapshot()?.book.pending;
        ensure!(
            pending.as_slice() == std::slice::from_ref(&left),
            "payment gossip or deduplication failed"
        );
    }
    ensure!(
        c.snapshot()?.book.pending.is_empty(),
        "payment reached isolated C"
    );
    ensure!(c.submit(&orphan)?, "C rejected signed payment");

    let left_tip = a.mine(&owner.address)?;
    let right_tip = c.mine(&other.address)?;
    let left_book = a.snapshot()?.book;
    let right_book = c.snapshot()?.book;
    ensure!(left_book.chain.len() == 4 && right_book.chain.len() == 4);
    ensure!(left_book.chain[..3] == funded.chain[..]);
    ensure!(right_book.chain[..3] == funded.chain[..]);
    ensure!(left_book.chain.last() == Some(&left_tip));
    ensure!(right_book.chain.last() == Some(&right_tip));
    ensure!(
        block_hash(&left_tip)? != block_hash(&right_tip)?,
        "fork tips match"
    );
    ensure!(payments(&left_book).eq([&left]), "unexpected left payment");
    ensure!(
        payments(&right_book).eq([&orphan]),
        "unexpected right payment"
    );
    ensure!(left_book.pending.is_empty() && right_book.pending.is_empty());
    ensure!(
        b.snapshot()?.book.chain == left_book.chain,
        "B missed left fork"
    );

    let a_blocks = a.counts()?.1;
    let b_blocks = b.counts()?.1;
    let duplicate = json!({"block": left_tip, "sender": url(a.addr())});
    let (status, ack) = transport::request(b.addr(), "/block", Some(&duplicate))?;
    ensure!(
        status == 200 && ack["ok"] == true,
        "duplicate block not acknowledged"
    );
    ensure!(
        b.counts()?.1 == b_blocks + 1,
        "duplicate block not delivered"
    );
    ensure!(a.counts()?.1 == a_blocks, "duplicate block was forwarded");
    ensure!(
        b.snapshot()?.book.chain == left_book.chain,
        "duplicate changed B"
    );

    // Let both sides inspect the competing history before separating them again.
    b.connect(c)?;
    let b_gets = b.counts()?.2;
    let c_gets = c.counts()?.2;
    for node in [a, b, c] {
        ensure!(
            node.resolve()? == 0,
            "equal-height resolution restored a payment"
        );
    }
    ensure!(
        b.counts()?.2 > b_gets && c.counts()?.2 > c_gets,
        "fork not queried"
    );
    ensure!(
        a.snapshot()?.book.chain == left_book.chain,
        "A switched on a tie"
    );
    ensure!(
        b.snapshot()?.book.chain == left_book.chain,
        "B switched on a tie"
    );
    ensure!(
        c.snapshot()?.book.chain == right_book.chain,
        "C switched on a tie"
    );
    for node in [a, b, c] {
        ensure!(
            node.snapshot()?.book.pending.is_empty(),
            "tie changed pending"
        );
    }

    b.disconnect(c)?;
    b.mine(&owner.address)?;
    let winner = b.snapshot()?.book;
    ensure!(winner.chain.len() == 5, "unexpected winning height");
    ensure!(winner.chain[..4] == left_book.chain[..]);
    ensure!(
        a.snapshot()?.book.chain == winner.chain,
        "A missed extension"
    );
    ensure!(
        c.snapshot()?.book.chain == right_book.chain,
        "isolated C changed"
    );
    ensure!(payments(&winner).eq([&left]), "unexpected winning payments");

    b.connect(c)?;
    let restored = c.resolve()?;
    let adopted = c.snapshot()?.book;
    ensure!(
        adopted.chain == winner.chain,
        "C did not adopt longer chain"
    );
    ensure!(restored == 1, "expected exactly one restored payment");
    ensure!(
        adopted.pending.as_slice() == std::slice::from_ref(&orphan),
        "restored payment differs from the signed orphan"
    );
    adopted.reserved(adopted.confirmed()?)?;

    let final_block = c.mine(&other.address)?;
    let final_book = c.snapshot()?.book;
    ensure!(final_book.chain.len() == 6, "unexpected final height");
    ensure!(final_book.chain[..5] == winner.chain[..]);
    ensure!(final_book.chain.last() == Some(&final_block));
    ensure!(
        final_block["transactions"][1] == orphan,
        "orphan was not mined"
    );
    ensure!(
        payments(&final_book).eq([&left, &orphan]),
        "unexpected final payments"
    );
    ensure!(final_book.pending.is_empty(), "C retained a mined payment");

    // Catch up in link order if a bounded gossip attempt failed.
    for node in [b, a] {
        if node.snapshot()?.book.chain != final_book.chain {
            ensure!(
                node.resolve()? == 0,
                "unexpected restoration during catch-up"
            );
        }
        ensure!(
            node.snapshot()?.book.chain == final_book.chain,
            "catch-up failed"
        );
    }

    Ok((final_book.chain, restored))
}

fn demo_report(mut a: HttpNode, mut b: HttpNode, mut c: HttpNode) -> Result<Value> {
    let result = exercise(&a, &b, &c);
    let stop_a = a.stop();
    let stop_b = b.stop();
    let stop_c = c.stop();
    stop_a?;
    stop_b?;
    stop_c?;
    let (chain, restored) = result?;

    let summary = a.snapshot()?.book.replay()?;
    let mut tips = Vec::with_capacity(3);
    let mut heights = Vec::with_capacity(3);
    let mut pending_counts = Vec::with_capacity(3);
    let mut counters = Vec::with_capacity(3);

    for node in [&a, &b, &c] {
        let book = node.snapshot()?.book;
        ensure!(book.chain == chain, "final chains differ");
        ensure!(book.replay()? == summary, "final ledger summaries differ");
        ensure!(book.pending.is_empty(), "final pending queue is not empty");
        let tip = book.chain.last().context("missing final block")?;
        tips.push(block_hash(tip)?.to_owned());
        heights.push(book.chain.len() - 1);
        pending_counts.push(book.pending.len());
        counters.push(node.counts()?);
    }
    ensure!(tips[0] == tips[1] && tips[1] == tips[2]);
    ensure!(heights == [5, 5, 5]);
    ensure!(pending_counts == [0, 0, 0]);
    ensure!(restored == 1);

    Ok(json!({
        "chain": chain,
        "summary": summary,
        "tips": tips,
        "heights": heights,
        "tie_kept": true,
        "restored": restored,
        "pending_counts": pending_counts,
        "counters": counters,
        "stopped": true
    }))
}

pub(super) fn run(interop: bool) -> Result<()> {
    let cfg = Config {
        difficulty: 1,
        ..Config::default()
    };
    let a = HttpNode::start(cfg.clone())?;
    let report = if interop {
        interop_report(a)?
    } else {
        let b = HttpNode::start(cfg.clone())?;
        let c = HttpNode::start(cfg)?;
        demo_report(a, b, c)?
    };
    let mut out = std::io::stdout().lock();
    writeln!(out, "{report}")?;
    out.flush()?;
    Ok(())
}
