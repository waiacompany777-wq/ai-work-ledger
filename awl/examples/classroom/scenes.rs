use super::*;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const MAX_FRAME: usize = 8192;
const MAX_MESSAGES: usize = 24;
const DEMO_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_millis(250);

struct Wire {
    deadline: Instant,
    remaining: usize,
}

impl Wire {
    fn new() -> Self {
        Self {
            deadline: Instant::now() + DEMO_TIMEOUT,
            remaining: MAX_MESSAGES,
        }
    }

    fn timeout(&self) -> Result<Duration> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .context("classroom deadline exceeded")?;
        ensure!(!remaining.is_zero(), "classroom deadline exceeded");
        Ok(remaining.min(IO_TIMEOUT))
    }

    fn read_frame(&self, socket: &mut UnixStream) -> Result<Vec<u8>> {
        let mut header = [0u8; 4];
        socket.set_read_timeout(Some(self.timeout()?))?;
        socket.read_exact(&mut header)?;
        let len = u32::from_be_bytes(header) as usize;
        ensure!((1..=MAX_FRAME).contains(&len), "invalid frame length");

        let mut body = vec![0u8; len];
        socket.set_read_timeout(Some(self.timeout()?))?;
        socket.read_exact(&mut body)?;

        // One message per pair. The sender must have closed its write half.
        let mut extra = [0u8; 1];
        socket.set_read_timeout(Some(self.timeout()?))?;
        ensure!(socket.read(&mut extra)? == 0, "trailing frame bytes");
        self.timeout()?;
        Ok(body)
    }

    fn exchange(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        self.timeout()?;
        ensure!(
            (1..=MAX_FRAME).contains(&body.len()),
            "outgoing frame exceeds classroom bounds"
        );
        self.remaining = self
            .remaining
            .checked_sub(1)
            .context("classroom message limit exceeded")?;

        let (mut sender, mut receiver) = UnixStream::pair()?;
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(body);

        // A bounded write timeout also covers a socket buffer too small to
        // hold the complete frame before this thread starts reading.
        sender.set_write_timeout(Some(self.timeout()?))?;
        sender.write_all(&frame)?;
        sender.shutdown(Shutdown::Write)?;

        let received = self.read_frame(&mut receiver)?;
        ensure!(received.as_slice() == body, "socket payload mismatch");
        Ok(received)
    }

    fn payment(&mut self, tx: &Value) -> Result<Value> {
        tx_shape(tx)?;
        let bytes = serde_json::to_vec(tx)?;
        let received = self.exchange(&bytes)?;
        let decoded: Value = serde_json::from_slice(&received)?;
        tx_shape(&decoded)?;
        Ok(decoded)
    }

    fn history(&mut self, book: &Book) -> Result<(Value, Vec<Value>)> {
        ensure!(
            (1..=5).contains(&book.chain.len()),
            "history outside fixed classroom scene"
        );
        // No balances, pending queue, wallet or deduplication state travels.
        let bytes = serde_json::to_vec(&(book.cfg.json(), &book.chain))?;
        let received = self.exchange(&bytes)?;
        let (settings, chain): (Value, Vec<Value>) = serde_json::from_slice(&received)?;
        ensure!(
            (1..=5).contains(&chain.len()),
            "invalid classroom history length"
        );
        Ok((settings, chain))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Five,
    Six,
}

// A = studio, B = mini, C = laptop. Only Step Six has a laptop.
struct Scene<'a> {
    wire: &'a mut Wire,
    nodes: Vec<Node>,
    isolated: Option<usize>,
}

impl<'a> Scene<'a> {
    fn new(wire: &'a mut Wire, step: Step) -> Result<Self> {
        let count = match step {
            Step::Five => 2,
            Step::Six => 3,
        };
        let mut nodes = Vec::with_capacity(count);
        for _ in 0..count {
            wire.timeout()?;
            let book = Book::new(Config::default())?;
            let genesis = block_hash(book.chain.first().context("missing genesis")?)?;
            nodes.push(Node {
                seen_blocks: BTreeSet::from([genesis.to_owned()]),
                seen_tx: BTreeSet::new(),
                book,
            });
        }
        Ok(Self {
            wire,
            nodes,
            isolated: None,
        })
    }

    fn connected(&self, from: usize, to: usize) -> Result<()> {
        ensure!(
            from < self.nodes.len() && to < self.nodes.len() && from != to,
            "invalid classroom peers"
        );
        ensure!(
            self.isolated != Some(from) && self.isolated != Some(to),
            "classroom peers disconnected"
        );
        Ok(())
    }

    fn mine(&mut self, at: usize, miner: &str) -> Result<()> {
        self.wire.timeout()?;
        let node = self.nodes.get_mut(at).context("missing classroom miner")?;
        let block = node.book.mine(miner)?;
        ensure!(
            node.seen_blocks.insert(block_hash(&block)?.to_owned()),
            "duplicate mined block"
        );
        self.wire.timeout()?;
        Ok(())
    }

    fn submit(&mut self, to: usize, tx: &Value) -> Result<bool> {
        let node = self.nodes.get_mut(to).context("missing payment peer")?;
        let received = self.wire.payment(tx)?;
        let accepted = node.receive_tx(&received)?;
        self.wire.timeout()?;
        Ok(accepted)
    }

    fn relay(&mut self, from: usize, to: usize) -> Result<bool> {
        self.connected(from, to)?;
        let pending = &self.nodes[from].book.pending;
        ensure!(pending.len() == 1, "expected one payment to relay");
        let received = self.wire.payment(&pending[0])?;
        let accepted = self.nodes[to].receive_tx(&received)?;
        self.wire.timeout()?;
        Ok(accepted)
    }

    fn deliver(&mut self, from: usize, to: usize) -> Result<Option<usize>> {
        self.connected(from, to)?;
        let (settings, chain) = self.wire.history(&self.nodes[from].book)?;
        let target = &mut self.nodes[to];
        ensure!(
            settings == target.book.cfg.json(),
            "different ledger settings"
        );
        let result = target.adopt(target.book.cfg.clone(), chain)?;
        self.wire.timeout()?;
        Ok(result)
    }

    fn advance(&mut self, from: usize, to: usize) -> Result<()> {
        ensure!(
            self.deliver(from, to)? == Some(0),
            "expected a longer history without orphaned payments"
        );
        ensure!(
            self.nodes[from].book.chain == self.nodes[to].book.chain,
            "history delivery did not converge"
        );
        Ok(())
    }

    fn histories(&self) -> Value {
        Value::Array(
            self.nodes
                .iter()
                .map(|node| Value::Array(node.book.chain.clone()))
                .collect(),
        )
    }
}

fn check_group(
    nodes: &[Node],
    roles: &[&str; 3],
    height: usize,
    balances: [u64; 3],
    pending: Option<&Value>,
) -> Result<()> {
    let reference = &nodes.first().context("empty classroom group")?.book;
    let tip = block_hash(reference.chain.last().context("missing tip")?)?;
    let expected_supply = balances.iter().sum::<u64>();

    for node in nodes {
        let book = &node.book;
        ensure!(
            book.cfg == Config::default(),
            "unexpected classroom settings"
        );
        ensure!(
            book.chain.len() == height + 1,
            "unexpected classroom height"
        );
        ensure!(
            book.chain == reference.chain,
            "classroom histories disagree"
        );
        let last = book.chain.last().context("missing classroom tip")?;
        ensure!(number(last, "index")? == height as u64, "wrong tip height");
        ensure!(block_hash(last)? == tip, "classroom tips disagree");
        ensure!(node.seen_blocks.contains(tip), "unrecorded classroom tip");

        let state = book.confirmed()?;
        ensure!(state.minted == expected_supply, "unexpected issuance");
        ensure!(state.burned == 0, "unexpected burned fees");
        ensure!(state.supply()? == expected_supply, "unexpected supply");
        for (address, expected) in roles.iter().zip(balances) {
            ensure!(
                state.balances.get(*address).copied().unwrap_or(0) == expected,
                "unexpected classroom balance"
            );
        }
        ensure!(
            state.nonce(roles[0]) == u64::from(height >= 2)
                && state.nonce(roles[1]) == 0
                && state.nonce(roles[2]) == 0,
            "unexpected confirmed nonce"
        );

        match pending {
            Some(tx) => {
                ensure!(
                    book.pending.as_slice() == std::slice::from_ref(tx),
                    "expected exactly the signed classroom payment"
                );
                ensure!(node.seen_tx.contains(&tx_id(tx)?), "unrecorded payment");
                book.reserved(state)?;
            }
            None => ensure!(book.pending.is_empty(), "unexpected pending payment"),
        }
    }
    Ok(())
}

fn run_scene(wire: &mut Wire, step: Step) -> Result<Value> {
    wire.timeout()?;
    let younghee = Wallet::new()?;
    let cheolsu = Wallet::new()?;
    let eunji = Wallet::new()?;
    let roles = [
        younghee.address.as_str(),
        cheolsu.address.as_str(),
        eunji.address.as_str(),
    ];
    ensure!(
        roles[0] != roles[1] && roles[0] != roles[2] && roles[1] != roles[2],
        "classroom wallet address collision"
    );

    let mut scene = Scene::new(wire, step)?;
    let count = scene.nodes.len();
    let last = count - 1;
    let settings = scene.nodes[A].book.cfg.json();

    // Start with independently constructed, empty genesis histories.
    check_group(&scene.nodes, &roles, 0, [0, 0, 0], None)?;

    scene.mine(A, roles[0])?;
    scene.advance(A, B)?;
    if step == Step::Six {
        scene.advance(A, C)?;
    }
    check_group(&scene.nodes, &roles, 1, [50, 0, 0], None)?;

    // The host signs once. Only the mini (Five) or laptop (Six) receives
    // the initial submission. Every subsequent peer receives socket bytes.
    let tx = younghee.pay(roles[1], 10, 1, 0)?;
    ensure!(scene.submit(last, &tx)?, "initial payment rejected");
    ensure!(scene.relay(last, A)?, "studio rejected payment gossip");
    if step == Step::Six {
        ensure!(scene.relay(A, B)?, "mini rejected payment gossip");
    }
    check_group(&scene.nodes, &roles, 1, [50, 0, 0], Some(&tx))?;
    let queued: Vec<usize> = scene
        .nodes
        .iter()
        .map(|node| node.book.pending.len())
        .collect();

    scene.mine(B, roles[2])?;
    scene.advance(B, A)?;
    if step == Step::Six {
        scene.advance(A, C)?;
    }
    check_group(&scene.nodes, &roles, 2, [39, 10, 51], None)?;
    for node in &scene.nodes {
        ensure!(
            payments(&node.book).eq(std::iter::once(&tx)),
            "confirmed payment differs from the signed submission"
        );
    }

    scene.isolated = Some(last);
    match step {
        Step::Five => {
            scene.mine(A, roles[0])?;
            check_group(&scene.nodes[..1], &roles, 3, [89, 10, 51], None)?;
            scene.mine(A, roles[0])?;
            scene.mine(B, roles[2])?;
        }
        Step::Six => {
            scene.mine(C, roles[2])?;
            scene.mine(A, roles[0])?;
            scene.advance(A, B)?;
            check_group(&scene.nodes[..2], &roles, 3, [89, 10, 51], None)?;
            scene.mine(B, roles[0])?;
            scene.advance(B, A)?;
        }
    }

    // The default reward halves at height four: 50 + 50 + 50 + 25.
    check_group(&scene.nodes[..last], &roles, 4, [114, 10, 51], None)?;
    check_group(&scene.nodes[last..], &roles, 3, [39, 10, 101], None)?;
    let winning = &scene.nodes[A].book.chain;
    let losing = &scene.nodes[last].book.chain;
    ensure!(winning[..3] == losing[..3], "unexpected common prefix");
    ensure!(
        block_hash(&winning[3])? != block_hash(&losing[3])?,
        "partition did not produce distinct branches"
    );
    ensure!(
        block_hash(&winning[4])? != block_hash(&losing[3])?,
        "partition tips unexpectedly agree"
    );
    let fork = scene.histories();

    // Resolve the isolated peer first. Remaining peers retain their own
    // equally long histories when they receive the reconciled history.
    scene.isolated = None;
    scene.advance(A, last)?;
    ensure!(scene.deliver(last, A)?.is_none(), "studio replaced a tie");
    if step == Step::Six {
        ensure!(scene.deliver(last, B)?.is_none(), "mini replaced a tie");
    }
    check_group(&scene.nodes, &roles, 4, [114, 10, 51], None)?;
    for node in &scene.nodes {
        ensure!(
            payments(&node.book).eq(std::iter::once(&tx)),
            "payment lost or duplicated after reconciliation"
        );
    }

    let report = json!({
        "nodes": count,
        "settings": settings,
        "fork": fork,
        "final": scene.histories(),
        "roles": roles,
        "queued": queued,
    });
    scene.wire.timeout()?;
    Ok(report)
}

pub(crate) fn partitions() -> Result<Value> {
    let mut wire = Wire::new();
    let five = run_scene(&mut wire, Step::Five)?;
    let six = run_scene(&mut wire, Step::Six)?;
    wire.timeout()?;
    Ok(Value::Array(vec![five, six]))
}

#[cfg(test)]
mod scene_tests {
    use super::*;
    use std::io::ErrorKind;

    fn unchanged(actual: &Node, before: &Node) {
        assert_eq!(actual.book.cfg, before.book.cfg);
        assert_eq!(actual.book.chain, before.book.chain);
        assert_eq!(actual.book.pending, before.book.pending);
        assert_eq!(actual.seen_tx, before.seen_tx);
        assert_eq!(actual.seen_blocks, before.seen_blocks);
    }

    #[test]
    fn fixed_scenes_replay_and_converge() -> Result<()> {
        let reports = partitions()?;
        let reports = reports.as_array().context("missing scenes")?;
        assert_eq!(reports.len(), 2);

        for (report, count) in reports.iter().zip([2usize, 3]) {
            fields(
                report,
                &["nodes", "settings", "fork", "final", "roles", "queued"],
            )?;
            assert_eq!(report["nodes"], json!(count));
            assert_eq!(report["settings"], Config::default().json());
            assert_eq!(report["queued"], json!(vec![1usize; count]));

            let roles = report["roles"].as_array().context("missing roles")?;
            assert_eq!(roles.len(), 3);
            let fork = report["fork"].as_array().context("missing fork")?;
            let histories = report["final"].as_array().context("missing final")?;
            assert_eq!(fork.len(), count);
            assert_eq!(histories.len(), count);
            assert_eq!(fork[count - 1].as_array().unwrap().len(), 4);
            assert_ne!(fork[0][3]["hash"], fork[count - 1][3]["hash"]);

            for (i, history) in histories.iter().enumerate() {
                assert_eq!(history, &fork[0]);
                if i < count - 1 {
                    assert_eq!(&fork[i], history);
                }
                let book = Book {
                    cfg: Config::default(),
                    chain: history.as_array().context("missing chain")?.clone(),
                    pending: Vec::new(),
                };
                assert_eq!(book.chain.len(), 5);
                let state = book.confirmed()?;
                assert_eq!(state.supply()?, 175);
                for (role, amount) in roles.iter().zip([114u64, 10, 51]) {
                    assert_eq!(
                        state
                            .balances
                            .get(role.as_str().context("missing address")?),
                        Some(&amount)
                    );
                }
                assert_eq!(payments(&book).count(), 1);
                let tx = &book.chain[2]["transactions"][1];
                assert_eq!(tx["sender"], roles[0]);
                assert_eq!(tx["recipient"], roles[1]);
                assert_eq!(tx["amount"], json!(10));
                assert_eq!(tx["fee"], json!(1));
                assert_eq!(tx["nonce"], json!(0));
                verify_transfer(tx)?;
                assert_eq!(book.chain[4]["transactions"][0]["amount"], json!(25));
            }

            let isolated = Book {
                cfg: Config::default(),
                chain: fork[count - 1].as_array().unwrap().clone(),
                pending: Vec::new(),
            };
            let state = isolated.confirmed()?;
            assert_eq!(state.supply()?, 150);
            assert_eq!(state.balances[roles[2].as_str().unwrap()], 101);
        }
        Ok(())
    }

    #[test]
    fn truncated_frame_rejects_partial_body() -> Result<()> {
        let wire = Wire::new();
        let (mut sender, mut receiver) = UnixStream::pair()?;
        sender.set_write_timeout(Some(wire.timeout()?))?;
        sender.write_all(&8u32.to_be_bytes())?;
        sender.write_all(b"abc")?;
        sender.shutdown(Shutdown::Write)?;
        let error = wire.read_frame(&mut receiver).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            ErrorKind::UnexpectedEof
        );
        Ok(())
    }

    #[test]
    fn early_peer_close_rejects_missing_header() -> Result<()> {
        let wire = Wire::new();
        let (sender, mut receiver) = UnixStream::pair()?;
        receiver.set_read_timeout(Some(wire.timeout()?))?;
        drop(sender);

        let error = wire.read_frame(&mut receiver).unwrap_err();
        let actual = error.downcast_ref::<std::io::Error>().unwrap();

        let (probe_sender, probe_receiver) = UnixStream::pair()?;
        probe_receiver.set_read_timeout(Some(wire.timeout()?))?;
        drop(probe_sender);

        match probe_receiver.set_read_timeout(Some(wire.timeout()?)) {
            Ok(()) => assert_eq!(actual.kind(), ErrorKind::UnexpectedEof),
            Err(expected) => {
                assert!(expected.raw_os_error().is_some());
                assert_eq!(actual.kind(), expected.kind());
                assert_eq!(actual.raw_os_error(), expected.raw_os_error());
            }
        }

        // The timeout installed before drop bounds this independent header read.
        let eof = receiver.read_exact(&mut [0u8; 4]).unwrap_err();
        assert_eq!(eof.kind(), ErrorKind::UnexpectedEof);
        Ok(())
    }

    #[test]
    fn framing_rejects_invalid_lengths_and_trailing_bytes() -> Result<()> {
        let wire = Wire::new();
        for length in [0u32, MAX_FRAME as u32 + 1, u32::MAX] {
            let (mut sender, mut receiver) = UnixStream::pair()?;
            sender.set_write_timeout(Some(wire.timeout()?))?;
            sender.write_all(&length.to_be_bytes())?;
            sender.shutdown(Shutdown::Write)?;
            let error = wire.read_frame(&mut receiver).unwrap_err();
            assert!(error.to_string().contains("invalid frame length"));
        }

        let (mut sender, mut receiver) = UnixStream::pair()?;
        sender.set_write_timeout(Some(wire.timeout()?))?;
        sender.write_all(&1u32.to_be_bytes())?;
        sender.write_all(b"xy")?;
        sender.shutdown(Shutdown::Write)?;
        let error = wire.read_frame(&mut receiver).unwrap_err();
        assert!(error.to_string().contains("trailing frame bytes"));
        Ok(())
    }

    #[test]
    fn wire_enforces_size_count_and_global_deadline() -> Result<()> {
        let mut wire = Wire::new();
        assert!(wire.exchange(&[]).is_err());
        assert!(wire.exchange(&vec![0; MAX_FRAME + 1]).is_err());
        assert_eq!(wire.remaining, MAX_MESSAGES);

        wire.remaining = 1;
        assert_eq!(wire.exchange(b"{}")?, b"{}");
        assert!(wire.exchange(b"{}").is_err());

        let mut expired = Wire::new();
        expired.deadline = Instant::now();
        assert!(expired.exchange(b"{}").is_err());
        assert_eq!(expired.remaining, MAX_MESSAGES);
        assert!(run_scene(&mut expired, Step::Five).is_err());
        Ok(())
    }

    #[test]
    fn invalid_longer_history_is_rejected_atomically() -> Result<()> {
        let mut wire = Wire::new();
        let mut scene = Scene::new(&mut wire, Step::Five)?;
        let owner = Wallet::new()?;
        let receiver = Wallet::new()?;
        scene.mine(A, &owner.address)?;
        scene.advance(A, B)?;
        let tx = owner.pay(&receiver.address, 10, 1, 0)?;
        assert!(scene.submit(B, &tx)?);
        let before = scene.nodes[B].clone();

        scene.mine(A, &owner.address)?;
        let book = &mut scene.nodes[A].book;
        book.chain[2]["transactions"][0]["amount"] = json!(51);
        remine(&mut book.chain[2], book.cfg.difficulty)?;
        let error = scene.deliver(A, B).unwrap_err();
        assert!(error.to_string().contains("invalid coinbase"));
        unchanged(&scene.nodes[B], &before);
        Ok(())
    }

    #[test]
    fn duplicate_payment_is_ignored_before_and_after_confirmation() -> Result<()> {
        let mut wire = Wire::new();
        let mut scene = Scene::new(&mut wire, Step::Five)?;
        let owner = Wallet::new()?;
        let receiver = Wallet::new()?;
        let miner = Wallet::new()?;
        scene.mine(A, &owner.address)?;
        scene.advance(A, B)?;
        let tx = owner.pay(&receiver.address, 10, 1, 0)?;

        assert!(scene.submit(B, &tx)?);
        assert!(scene.relay(B, A)?);
        let queued = scene.nodes[A].clone();
        assert!(!scene.relay(B, A)?);
        unchanged(&scene.nodes[A], &queued);

        scene.mine(B, &miner.address)?;
        scene.advance(B, A)?;
        let confirmed = scene.nodes[A].clone();
        assert!(!scene.submit(A, &tx)?);
        unchanged(&scene.nodes[A], &confirmed);
        assert!(scene.nodes[A].book.pending.is_empty());
        assert_eq!(payments(&scene.nodes[A].book).count(), 1);
        Ok(())
    }

    #[test]
    fn partition_blocks_delivery_and_distinct_tie_is_a_no_op() -> Result<()> {
        let mut wire = Wire::new();
        let mut scene = Scene::new(&mut wire, Step::Six)?;
        let owner = Wallet::new()?;
        let receiver = Wallet::new()?;
        let other = Wallet::new()?;
        scene.mine(A, &owner.address)?;
        scene.advance(A, B)?;
        scene.advance(A, C)?;

        scene.isolated = Some(C);
        scene.mine(A, &owner.address)?;
        scene.advance(A, B)?;
        scene.mine(C, &other.address)?;
        let tx = owner.pay(&receiver.address, 10, 1, 0)?;
        assert!(scene.submit(C, &tx)?);
        assert_ne!(scene.nodes[A].book.chain, scene.nodes[C].book.chain);

        let before = scene.nodes[C].clone();
        let remaining = scene.wire.remaining;
        assert!(scene.deliver(A, C).is_err());
        assert!(scene.relay(C, B).is_err());
        assert_eq!(scene.wire.remaining, remaining);
        unchanged(&scene.nodes[C], &before);

        scene.isolated = None;
        assert_eq!(scene.deliver(A, C)?, None);
        unchanged(&scene.nodes[C], &before);

        scene.mine(B, &owner.address)?;
        scene.advance(B, C)?;
        assert_eq!(scene.nodes[C].book.pending, vec![tx]);
        assert_eq!(scene.nodes[C].book.chain, scene.nodes[B].book.chain);
        scene.nodes[C].book.replay()?;
        Ok(())
    }
}
