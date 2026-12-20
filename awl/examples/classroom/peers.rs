#[path = "step3_http.rs"]
pub(super) mod step3_http;
use super::*;
use std::collections::BTreeSet;
#[path = "scenes.rs"]
mod scenes;
pub(crate) use scenes::partitions;

const A: usize = 0;
const B: usize = 1;
const C: usize = 2;

#[derive(Clone)]
struct Node {
    book: Book,
    seen_tx: BTreeSet<String>,
    seen_blocks: BTreeSet<String>,
}

fn block_hash(block: &Value) -> Result<&str> {
    block["hash"].as_str().context("missing block hash")
}

// Only called on replayed histories. Skip genesis and each block's reward.
fn payments(book: &Book) -> impl Iterator<Item = &Value> {
    book.chain.iter().skip(1).flat_map(|block| {
        block["transactions"]
            .as_array()
            .into_iter()
            .flatten()
            .skip(1)
    })
}

impl Node {
    fn receive_tx(&mut self, tx: &Value) -> Result<bool> {
        let id = tx_id(tx)?;
        if self.seen_tx.contains(&id) {
            return Ok(false);
        }
        self.book.add(tx.clone())?;
        self.seen_tx.insert(id);
        Ok(true)
    }

    fn adopt(&mut self, cfg: Config, chain: Vec<Value>) -> Result<Option<usize>> {
        ensure!(cfg == self.book.cfg, "different ledger settings");
        ensure!(!chain.is_empty(), "missing genesis");
        ensure!(
            chain.first() == self.book.chain.first(),
            "different genesis"
        );
        if chain.len() <= self.book.chain.len() {
            return Ok(None);
        }
        ensure!(chain.len() <= 128, "history exceeds classroom limit");

        // Stage the entire change, including deduplication records, in a copy.
        // The sender supplies no pending transactions or validation state.
        let mut next = self.clone();
        next.book.chain = chain;
        next.book.pending.clear();
        next.book.replay()?;
        self.book.replay()?;

        let mut used = payments(&next.book)
            .map(tx_id)
            .collect::<Result<BTreeSet<_>>>()?;
        let mut queue = Vec::new();
        for (tx, orphan) in payments(&self.book)
            .map(|tx| (tx, true))
            .chain(self.book.pending.iter().map(|tx| (tx, false)))
        {
            let id = tx_id(tx)?;
            if !used.contains(&id) {
                let nonce = tx["nonce"].as_u64().context("invalid local nonce")?;
                queue.push((nonce, id, tx, orphan));
            }
        }

        // Stable ordering preserves arrival order among equal nonces.
        queue.sort_by_key(|entry| entry.0);
        let mut restored = 0;
        for (_, id, tx, orphan) in queue {
            if used.contains(&id) {
                continue;
            }
            ensure!(next.book.pending.len() < 128, "pending limit exceeded");
            // A different confirmed spend can invalidate an old payment.
            if next.book.add(tx.clone()).is_ok() {
                used.insert(id);
                if orphan {
                    restored += 1;
                }
            }
        }

        next.seen_tx.extend(used);
        for block in &next.book.chain {
            next.seen_blocks.insert(block_hash(block)?.to_owned());
        }
        *self = next;
        Ok(Some(restored))
    }
}

struct Classroom {
    nodes: [Node; 3],
    links: [[bool; 3]; 3],
}

impl Classroom {
    fn new() -> Result<Self> {
        let book = Book::new(Config::default())?;
        let genesis = block_hash(book.chain.first().context("missing genesis")?)?;
        let node = Node {
            seen_blocks: BTreeSet::from([genesis.to_owned()]),
            seen_tx: BTreeSet::new(),
            book,
        };
        Ok(Self {
            nodes: [node.clone(), node.clone(), node],
            links: [[false; 3]; 3],
        })
    }

    fn connect(&mut self, a: usize, b: usize) {
        if a != b {
            self.links[a][b] = true;
            self.links[b][a] = true;
        }
    }

    fn disconnect(&mut self, a: usize, b: usize) {
        self.links[a][b] = false;
        self.links[b][a] = false;
    }

    fn submit(&mut self, at: usize, tx: &Value) -> Result<bool> {
        if !self.nodes[at].receive_tx(tx)? {
            return Ok(false);
        }
        for peer in 0..3 {
            if self.links[at][peer] {
                // Each neighbor independently accepts or rejects the gossip.
                let _ = self.submit(peer, tx);
            }
        }
        Ok(true)
    }

    fn mine(&mut self, at: usize, miner: &str) -> Result<Value> {
        let node = &mut self.nodes[at];
        let block = node.book.mine(miner)?;
        node.seen_blocks.insert(block_hash(&block)?.to_owned());
        self.broadcast_tip(at);
        Ok(block)
    }

    fn broadcast_tip(&mut self, from: usize) {
        for to in 0..3 {
            if self.links[from][to] {
                // A stale or rejecting neighbor cannot stop other deliveries.
                let _ = self.deliver(from, to);
            }
        }
    }

    fn deliver(&mut self, from: usize, to: usize) -> Result<Option<usize>> {
        ensure!(self.links[from][to], "disconnected peer");
        let peer = &self.nodes[from].book;
        let tip = peer.chain.last().context("empty peer history")?;
        if self.nodes[to].seen_blocks.contains(block_hash(tip)?) {
            return Ok(None);
        }

        // A tip announcement also lets a lagging peer fetch missing blocks.
        let cfg = peer.cfg.clone();
        let chain = peer.chain.clone();
        let result = self.nodes[to].adopt(cfg, chain)?;
        if result.is_some() {
            self.broadcast_tip(to);
        }
        Ok(result)
    }
}

fn funded() -> Result<(Classroom, Wallet, Wallet, Wallet)> {
    let owner = Wallet::new()?;
    let receiver = Wallet::new()?;
    let other = Wallet::new()?;
    let mut net = Classroom::new()?;
    net.connect(A, B);
    net.connect(B, C);
    net.mine(A, &owner.address)?;
    ensure!(net.nodes[A].book.chain == net.nodes[B].book.chain);
    ensure!(net.nodes[A].book.chain == net.nodes[C].book.chain);
    Ok((net, owner, receiver, other))
}

pub(super) fn demo() -> Result<Value> {
    let (mut net, owner, receiver, other) = funded()?;
    net.mine(A, &receiver.address)?;
    net.disconnect(B, C);

    let left = owner.pay(&receiver.address, 7, 1, 0)?;
    let right = receiver.pay(&other.address, 3, 1, 0)?;
    let next_tx = receiver.pay(&other.address, 1, 1, 1)?;

    ensure!(net.submit(A, &left)?);
    ensure!(!net.submit(A, &left)?);
    ensure!(net.submit(C, &right)?);
    net.mine(A, &owner.address)?;
    net.mine(C, &other.address)?;
    ensure!(net.submit(C, &next_tx)?);
    net.mine(B, &owner.address)?;

    let local = net.nodes[C].book.clone();
    let remote = net.nodes[B].book.clone();
    net.connect(B, C);
    let restored = net.deliver(B, C)?.context("expected longer history")?;
    ensure!(net.deliver(B, C)?.is_none());

    let adopted = &net.nodes[C].book;
    ensure!(adopted.chain == remote.chain);
    ensure!(restored == 1);
    ensure!(adopted.pending == vec![right, next_tx]);

    Ok(json!({
        "settings": local.cfg.json(),
        "local": local.chain,
        "local_pending": local.pending,
        "remote": remote.chain,
        "adopted": adopted.chain,
        "pending": adopted.pending,
        "restored": restored,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unchanged(node: &Node, before: &Node) {
        assert_eq!(node.book.cfg, before.book.cfg);
        assert_eq!(node.book.chain, before.book.chain);
        assert_eq!(node.book.pending, before.book.pending);
        assert_eq!(node.seen_tx, before.seen_tx);
        assert_eq!(node.seen_blocks, before.seen_blocks);
    }

    #[test]
    fn tie_and_stale_peer_keep_local_state() -> Result<()> {
        let (mut net, owner, receiver, other) = funded()?;
        net.disconnect(B, C);
        net.mine(A, &owner.address)?;
        net.mine(C, &other.address)?;
        net.submit(C, &owner.pay(&receiver.address, 2, 1, 0)?)?;
        assert_ne!(net.nodes[B].book.chain, net.nodes[C].book.chain);

        let before = net.nodes[C].clone();
        assert!(net.deliver(B, C).is_err());
        net.connect(B, C);
        assert_eq!(net.deliver(B, C)?, None);
        unchanged(&net.nodes[C], &before);

        net.disconnect(B, C);
        net.mine(A, &owner.address)?;
        net.mine(B, &owner.address)?;
        net.connect(B, C);
        let ahead = net.nodes[B].clone();
        assert_eq!(net.deliver(C, B)?, None);
        unchanged(&net.nodes[B], &ahead);
        assert_eq!(net.deliver(B, C)?, Some(0));
        assert_eq!(net.nodes[C].book.chain, ahead.book.chain);
        Ok(())
    }

    #[test]
    fn invalid_remined_history_is_atomic() -> Result<()> {
        let (mut net, owner, receiver, other) = funded()?;
        net.disconnect(B, C);
        net.submit(C, &owner.pay(&receiver.address, 5, 1, 0)?)?;
        net.mine(C, &other.address)?;
        net.submit(B, &owner.pay(&other.address, 2, 1, 0)?)?;
        let before = net.nodes[B].clone();

        let peer = &mut net.nodes[C].book;
        peer.chain[2]["transactions"][1]["amount"] = json!(6);
        remine(&mut peer.chain[2], peer.cfg.difficulty)?;
        net.connect(B, C);
        assert!(net.deliver(C, B).is_err());
        unchanged(&net.nodes[B], &before);
        Ok(())
    }

    #[test]
    fn settings_genesis_and_malformed_records_are_rejected() -> Result<()> {
        let (mut net, owner, receiver, _) = funded()?;
        net.disconnect(B, C);
        net.mine(C, &owner.address)?;
        let peer = net.nodes[C].book.clone();
        let before = net.nodes[B].clone();
        let node = &mut net.nodes[B];

        let mut foreign = peer.cfg.clone();
        foreign.base_fee += 1;
        assert!(node.adopt(foreign, peer.chain.clone()).is_err());

        let mut foreign = peer.chain.clone();
        foreign[0]["timestamp"] = json!(42);
        assert!(node.adopt(peer.cfg.clone(), foreign).is_err());
        assert!(node.adopt(peer.cfg.clone(), Vec::new()).is_err());

        for bad in [Value::Null, json!({}), json!({"transactions": false})] {
            let mut chain = peer.chain.clone();
            chain[2] = bad;
            assert!(node.adopt(peer.cfg.clone(), chain).is_err());
        }

        let mut tx = owner.pay(&receiver.address, 5, 1, 0)?;
        tx["signature"] = json!([]);
        assert!(node.receive_tx(&tx).is_err());
        assert!(node.receive_tx(&json!({})).is_err());
        unchanged(node, &before);
        Ok(())
    }

    #[test]
    fn gossip_deduplicates_signed_transactions_and_blocks() -> Result<()> {
        let (mut net, owner, receiver, other) = funded()?;
        net.connect(A, C);
        let tx = owner.pay(&receiver.address, 5, 1, 0)?;
        assert!(net.submit(A, &tx)?);
        assert!(!net.submit(A, &tx.clone())?);
        for node in &net.nodes {
            assert_eq!(node.book.pending, vec![tx.clone()]);
            assert_eq!(node.seen_tx.len(), 1);
        }

        let mut changed = tx.clone();
        changed["signature"] = json!(format!("{}00", tx["signature"].as_str().unwrap()));
        assert_ne!(tx_id(&tx)?, tx_id(&changed)?);
        assert!(net.submit(B, &changed).is_err());

        net.mine(B, &other.address)?;
        let before = net.nodes[C].clone();
        assert_eq!(net.deliver(B, C)?, None);
        assert!(!net.submit(C, &tx)?);
        unchanged(&net.nodes[C], &before);
        for node in &net.nodes {
            assert!(node.book.pending.is_empty());
            assert_eq!(node.book.chain, before.book.chain);
        }
        Ok(())
    }

    #[test]
    fn restores_nonce_before_existing_pending() -> Result<()> {
        let report = demo()?;
        assert_eq!(report["restored"], json!(1));
        assert_eq!(report["adopted"], report["remote"]);
        assert_eq!(report["local_pending"].as_array().unwrap().len(), 1);
        assert_eq!(report["pending"].as_array().unwrap().len(), 2);
        assert_eq!(report["pending"][0], report["local"][3]["transactions"][1]);
        assert_eq!(report["pending"][1], report["local_pending"][0]);
        assert_eq!(report["pending"][0]["nonce"], json!(0));
        assert_eq!(report["pending"][1]["nonce"], json!(1));
        Ok(())
    }

    #[test]
    fn confirmed_conflict_drops_orphan_and_keeps_next_nonce() -> Result<()> {
        let (mut net, owner, receiver, other) = funded()?;
        net.disconnect(B, C);
        let orphan = owner.pay(&receiver.address, 4, 1, 0)?;
        let pending = owner.pay(&receiver.address, 2, 1, 1)?;
        net.submit(C, &orphan)?;
        net.mine(C, &owner.address)?;
        net.submit(C, &pending)?;

        net.submit(A, &owner.pay(&receiver.address, 7, 1, 0)?)?;
        net.mine(A, &owner.address)?;
        net.mine(B, &owner.address)?;
        let remote_only = owner.pay(&other.address, 1, 1, 1)?;
        net.submit(B, &remote_only)?;

        net.connect(B, C);
        assert_eq!(net.deliver(B, C)?, Some(0));
        assert_eq!(net.nodes[C].book.pending, vec![pending]);
        assert_eq!(net.nodes[B].book.pending, vec![remote_only]);
        net.nodes[C].book.replay()?;
        Ok(())
    }

    #[test]
    fn already_confirmed_payment_is_not_restored() -> Result<()> {
        let (mut net, owner, receiver, other) = funded()?;
        let tx = owner.pay(&receiver.address, 5, 1, 0)?;
        net.submit(A, &tx)?;
        net.disconnect(B, C);
        net.mine(A, &owner.address)?;
        net.mine(C, &other.address)?;
        net.mine(B, &owner.address)?;
        net.connect(B, C);
        assert_eq!(net.deliver(B, C)?, Some(0));
        let book = &net.nodes[C].book;
        assert!(book.pending.is_empty());
        assert_eq!(payments(book).filter(|item| *item == &tx).count(), 1);
        Ok(())
    }

    #[test]
    fn stable_nonce_order_preserves_equal_nonce_arrivals() -> Result<()> {
        let (mut net, owner, receiver, other) = funded()?;
        net.mine(A, &receiver.address)?;
        net.disconnect(B, C);

        let first = owner.pay(&other.address, 3, 1, 0)?;
        let later = owner.pay(&other.address, 1, 1, 1)?;
        let equal = receiver.pay(&other.address, 2, 1, 0)?;
        net.submit(C, &first)?;
        net.submit(C, &later)?;
        net.mine(C, &other.address)?;
        net.submit(C, &equal)?;

        net.mine(A, &owner.address)?;
        net.mine(B, &owner.address)?;
        net.connect(B, C);
        assert_eq!(net.deliver(B, C)?, Some(2));
        assert_eq!(net.nodes[C].book.pending, vec![first, equal, later]);

        net.mine(C, &other.address)?;
        assert!(net.nodes[C].book.pending.is_empty());
        assert_eq!(net.nodes[A].book.chain, net.nodes[C].book.chain);
        Ok(())
    }
}
