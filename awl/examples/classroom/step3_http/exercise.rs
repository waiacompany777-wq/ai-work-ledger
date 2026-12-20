use super::evidence::Watch;
use super::*;
use std::io::Write;

fn check_report(
    report: &Value,
    kind: &str,
    item: &Value,
    tip: &Value,
    included: Option<&Value>,
    event: &str,
) -> Result<()> {
    let id = match kind {
        "tx" => tx_id(item)?,
        "block" => block_hash(item)?.to_owned(),
        _ => bail!("unexpected observation kind"),
    };
    let height = number(tip, "index")?;
    ensure!(report["kind"] == kind, "wrong observation kind");
    ensure!(report["id"] == id, "wrong observed item");
    ensure!(report["event"] == event, "unexpected event: {report}");
    ensure!(report["finality"] == "none", "unexpected finality claim");
    ensure!(report["tip_hash"] == block_hash(tip)?, "wrong observed tip");
    ensure!(number(report, "height")? == height, "wrong observed height");

    if let Some(block) = included {
        let index = number(block, "index")?;
        ensure!(index <= height, "inclusion above observed tip");
        ensure!(report["observed"] == "included", "missing inclusion");
        ensure!(
            report["block_hash"] == block_hash(block)?,
            "wrong containing block"
        );
        ensure!(
            number(report, "depth")? == height - index + 1,
            "wrong inclusion depth"
        );
    } else {
        ensure!(report["observed"] == "absent", "absence not established");
        ensure!(report.get("block_hash") == Some(&Value::Null));
        ensure!(report.get("depth") == Some(&Value::Null));
    }
    Ok(())
}

fn two_nodes() -> Result<Value> {
    let mut a = HttpNode::start(Config::default())?;
    let mut b = HttpNode::start(Config::default())?;
    let owner = Wallet::new()?;
    let receiver = Wallet::new()?;
    let miner = Wallet::new()?;

    a.connect(&b)?;
    let funding = a.mine(&owner.address)?;
    let funded = a.snapshot()?.book;
    ensure!(funded.chain.len() == 2);
    ensure!(funded.chain.last() == Some(&funding));
    ensure!(b.snapshot()?.book.chain == funded.chain);
    ensure!(funded.confirmed()?.nonce(&owner.address) == 0);

    // A can observe B without receiving B's transaction or block gossip.
    a.disconnect(&b)?;
    ensure!(a.pin_peer(b.addr())?);
    let payment = owner.pay(&receiver.address, 30, 0, 0)?;
    let mut watch = Watch::new(b.addr(), "tx", &payment)?;
    let queued = watch.send(&a)?;
    ensure!(queued["http"] == 202 && queued["claim"] == "pending");
    check_report(&queued, "tx", &payment, &funding, None, "absent")?;
    ensure!(b.snapshot()?.book.pending.as_slice() == std::slice::from_ref(&payment));
    ensure!(a.snapshot()?.book.pending.is_empty());
    ensure!(b.counts()?.0 == 1);

    let original = b.mine(&miner.address)?;
    let original_book = b.snapshot()?.book;
    ensure!(original_book.chain.len() == 3);
    ensure!(original_book.chain[..2] == funded.chain[..]);
    ensure!(original_book.chain.last() == Some(&original));
    ensure!(payments(&original_book).eq([&payment]));
    ensure!(original_book.pending.is_empty());
    ensure!(original_book.confirmed()?.nonce(&owner.address) == 1);
    let included = watch.read(&a)?;
    check_report(
        &included,
        "tx",
        &payment,
        &original,
        Some(&original),
        "first_inclusion",
    )?;
    ensure!(a.snapshot()?.book.chain == funded.chain);

    a.disconnect(&b)?;
    let alternate = a.mine(&owner.address)?;
    let longer = a.mine(&miner.address)?;
    let winner = a.snapshot()?.book;
    ensure!(winner.chain.len() == 4);
    ensure!(winner.chain[..2] == funded.chain[..]);
    ensure!(winner.chain.last() == Some(&longer));
    ensure!(block_hash(&alternate)? != block_hash(&original)?);
    ensure!(payments(&winner).next().is_none());
    ensure!(winner.pending.is_empty());
    ensure!(winner.confirmed()?.nonce(&owner.address) == 0);
    ensure!(b.snapshot()?.book.chain == original_book.chain);

    a.connect(&b)?;
    ensure!(b.resolve()? == 1, "expected one restored payment");
    let adopted = b.snapshot()?.book;
    ensure!(adopted.chain == winner.chain);
    ensure!(adopted.replay()? == winner.replay()?);
    ensure!(payments(&adopted).next().is_none());
    ensure!(
        adopted.pending.as_slice() == std::slice::from_ref(&payment),
        "restored payment differs from the signed orphan"
    );
    let confirmed = adopted.confirmed()?;
    ensure!(confirmed.nonce(&owner.address) == 0);
    ensure!(adopted.reserved(confirmed)?.nonce(&owner.address) == 1);
    let displaced = watch.read(&a)?;
    check_report(&displaced, "tx", &payment, &longer, None, "reorged_out")?;

    let replacement = b.mine(&miner.address)?;
    let final_book = b.snapshot()?.book;
    ensure!(final_book.chain.len() == 5);
    ensure!(final_book.chain[..4] == winner.chain[..]);
    ensure!(final_book.chain.last() == Some(&replacement));
    ensure!(block_hash(&replacement)? != block_hash(&original)?);
    ensure!(replacement["transactions"][1] == payment);
    ensure!(payments(&final_book).eq([&payment]));
    ensure!(final_book.pending.is_empty());
    let state = final_book.confirmed()?;
    ensure!(state.nonce(&owner.address) == 1);
    ensure!(state.balances.get(&receiver.address) == Some(&30));
    let reincluded = watch.read(&a)?;
    check_report(
        &reincluded,
        "tx",
        &payment,
        &replacement,
        Some(&replacement),
        "reincluded",
    )?;
    ensure!(b.counts()?.0 == 1, "observation repeated the POST");
    let peer = a.snapshot()?.book;
    ensure!(peer.chain == final_book.chain);
    ensure!(peer.pending.is_empty());
    ensure!(peer.replay()? == final_book.replay()?);

    let stop_a = a.stop();
    let stop_b = b.stop();
    stop_a?;
    stop_b?;
    Ok(json!([queued, included, displaced, reincluded]))
}

fn three_nodes() -> Result<Value> {
    let mut a = HttpNode::start(Config::default())?;
    let mut b = HttpNode::start(Config::default())?;
    let mut c = HttpNode::start(Config::default())?;
    let owner = Wallet::new()?;
    let receiver = Wallet::new()?;
    let other = Wallet::new()?;
    let miner = Wallet::new()?;

    a.connect(&b)?;
    b.connect(&c)?;
    let funding = a.mine(&owner.address)?;
    let funded = a.snapshot()?.book;
    ensure!(funded.chain.len() == 2);
    ensure!(funded.chain.last() == Some(&funding));
    ensure!(b.snapshot()?.book.chain == funded.chain);
    ensure!(c.snapshot()?.book.chain == funded.chain);
    ensure!(funded.confirmed()?.nonce(&owner.address) == 0);

    b.disconnect(&c)?;
    let left = owner.pay(&receiver.address, 30, 0, 0)?;
    let right = owner.pay(&other.address, 30, 0, 0)?;
    ensure!(left["recipient"] != right["recipient"]);
    ensure!(left["sender"] == right["sender"]);
    ensure!(left["nonce"] == 0 && right["nonce"] == 0);
    ensure!(tx_id(&left)? != tx_id(&right)?);

    let mut payment_watch = Watch::new(b.addr(), "tx", &left)?;
    let queued = payment_watch.send(&a)?;
    ensure!(queued["http"] == 202 && queued["claim"] == "pending");
    check_report(&queued, "tx", &left, &funding, None, "absent")?;
    for node in [&a, &b] {
        ensure!(node.snapshot()?.book.pending.as_slice() == std::slice::from_ref(&left));
    }
    ensure!(c.snapshot()?.book.pending.is_empty());
    ensure!(c.submit(&right)?, "C rejected its valid alternative");
    ensure!(c.snapshot()?.book.pending.as_slice() == std::slice::from_ref(&right));

    let left_tip = a.mine(&miner.address)?;
    let left_book = a.snapshot()?.book;
    ensure!(left_book.chain.len() == 3);
    ensure!(left_book.chain[..2] == funded.chain[..]);
    ensure!(left_book.chain.last() == Some(&left_tip));
    ensure!(payments(&left_book).eq([&left]));
    ensure!(left_book.pending.is_empty());
    ensure!(b.snapshot()?.book.chain == left_book.chain);
    ensure!(b.snapshot()?.book.pending.is_empty());
    let left_state = left_book.confirmed()?;
    ensure!(left_state.nonce(&owner.address) == 1);
    ensure!(left_state.balances.get(&owner.address) == Some(&20));
    ensure!(left_state.balances.get(&receiver.address) == Some(&30));
    ensure!(!left_state.balances.contains_key(&other.address));
    let included = payment_watch.read(&a)?;
    check_report(
        &included,
        "tx",
        &left,
        &left_tip,
        Some(&left_tip),
        "first_inclusion",
    )?;

    // B inspects C's shorter history without changing either view.
    ensure!(c.snapshot()?.book.chain == funded.chain);
    b.connect(&c)?;
    let c_gets = c.counts()?.2;
    ensure!(b.resolve()? == 0);
    ensure!(c.counts()?.2 > c_gets, "shorter history was not queried");
    ensure!(b.snapshot()?.book.chain == left_book.chain);
    ensure!(b.snapshot()?.book.pending.is_empty());
    let shorter = c.snapshot()?.book;
    ensure!(shorter.chain == funded.chain);
    ensure!(shorter.pending.as_slice() == std::slice::from_ref(&right));
    shorter.reserved(shorter.confirmed()?)?;
    b.disconnect(&c)?;

    let right_tip = c.mine(&miner.address)?;
    let right_book = c.snapshot()?.book;
    ensure!(right_book.chain.len() == left_book.chain.len());
    ensure!(right_book.chain[..2] == funded.chain[..]);
    ensure!(right_book.chain.last() == Some(&right_tip));
    ensure!(block_hash(&left_tip)? != block_hash(&right_tip)?);
    ensure!(payments(&right_book).eq([&right]));
    ensure!(right_book.pending.is_empty());
    let right_state = right_book.confirmed()?;
    ensure!(right_state.nonce(&owner.address) == 1);
    ensure!(right_state.balances.get(&owner.address) == Some(&20));
    ensure!(right_state.balances.get(&other.address) == Some(&30));
    ensure!(!right_state.balances.contains_key(&receiver.address));
    ensure!(left_book.replay()? != right_book.replay()?);

    b.connect(&c)?;
    let b_blocks = b.counts()?.1;
    let a_blocks = a.counts()?.1;
    let mut rival_watch = Watch::new(b.addr(), "block", &right_tip)?;
    let rival = rival_watch.send(&c)?;
    ensure!(rival["http"] == 409 && rival["claim"] == "not_selected");
    check_report(&rival, "block", &right_tip, &left_tip, None, "absent")?;
    ensure!(b.counts()?.1 == b_blocks + 1);
    ensure!(a.counts()?.1 == a_blocks, "rival block was forwarded");
    ensure!(b.snapshot()?.book.chain == left_book.chain);

    let b_gets = b.counts()?.2;
    let c_gets = c.counts()?.2;
    for node in [&a, &b, &c] {
        ensure!(node.resolve()? == 0, "tie restored a payment");
        ensure!(node.snapshot()?.book.pending.is_empty());
    }
    ensure!(b.counts()?.2 > b_gets && c.counts()?.2 > c_gets);
    ensure!(a.snapshot()?.book.chain == left_book.chain);
    ensure!(b.snapshot()?.book.chain == left_book.chain);
    ensure!(c.snapshot()?.book.chain == right_book.chain);

    b.disconnect(&c)?;
    let winning_tip = c.mine(&miner.address)?;
    let winner = c.snapshot()?.book;
    ensure!(winner.chain.len() == 4);
    ensure!(winner.chain[..3] == right_book.chain[..]);
    ensure!(winner.chain.last() == Some(&winning_tip));
    ensure!(payments(&winner).eq([&right]));
    ensure!(winner.pending.is_empty());
    ensure!(a.snapshot()?.book.chain == left_book.chain);
    ensure!(b.snapshot()?.book.chain == left_book.chain);

    b.connect(&c)?;
    ensure!(b.resolve()? == 0, "conflicting orphan was restored");
    if a.snapshot()?.book.chain != winner.chain {
        ensure!(a.resolve()? == 0, "A restored a conflicting orphan");
    }
    let summary = winner.replay()?;
    for node in [&a, &b, &c] {
        let book = node.snapshot()?.book;
        ensure!(book.chain == winner.chain, "longer history not adopted");
        ensure!(book.replay()? == summary, "replayed states differ");
        ensure!(payments(&book).eq([&right]));
        ensure!(book.pending.is_empty(), "conflicting payment queued");
        let state = book.confirmed()?;
        ensure!(state.nonce(&owner.address) == 1);
        ensure!(state.balances.get(&owner.address) == Some(&20));
        ensure!(state.balances.get(&other.address) == Some(&30));
        ensure!(!state.balances.contains_key(&receiver.address));
        ensure!(book.reserved(state)?.nonce(&owner.address) == 1);
    }

    let displaced = payment_watch.read(&a)?;
    check_report(&displaced, "tx", &left, &winning_tip, None, "reorged_out")?;

    // One separate diagnostic submission after independently verified absence.
    let b_posts = b.counts()?.0;
    let a_posts = a.counts()?.0;
    let c_posts = c.counts()?.0;
    let mut diagnostic = Watch::new(b.addr(), "tx", &left)?;
    let duplicate = diagnostic.send(&a)?;
    ensure!(duplicate["http"] == 409 && duplicate["claim"] == "absent");
    check_report(&duplicate, "tx", &left, &winning_tip, None, "absent")?;
    ensure!(b.counts()?.0 == b_posts + 1);
    ensure!(a.counts()?.0 == a_posts && c.counts()?.0 == c_posts);
    let after = b.snapshot()?.book;
    ensure!(after.chain == winner.chain);
    ensure!(after.pending.is_empty());
    ensure!(after.replay()? == summary);
    ensure!(after.confirmed()?.nonce(&owner.address) == 1);
    ensure!(payments(&after).eq([&right]));

    let stop_a = a.stop();
    let stop_b = b.stop();
    let stop_c = c.stop();
    stop_a?;
    stop_b?;
    stop_c?;
    Ok(json!([queued, included, rival, displaced, duplicate]))
}

pub(super) fn scenes() -> Result<Value> {
    let two = two_nodes()?;
    let three = three_nodes()?;
    Ok(json!({"two": two, "three": three}))
}

pub(crate) fn run() -> Result<()> {
    let report = scenes()?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{report}")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
#[test]
fn observation_scenes() -> Result<()> {
    scenes().map(|_| ())
}
