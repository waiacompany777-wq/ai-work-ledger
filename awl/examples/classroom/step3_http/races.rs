use super::*;
use std::io::{ErrorKind, Read, Write};

pub(super) const WAIT: Duration = Duration::from_secs(4);
const PROMPT: Duration = Duration::from_millis(1200);

pub(super) fn finish<T>(worker: thread::JoinHandle<Result<T>>, deadline: Instant) -> Result<T> {
    while !worker.is_finished() {
        ensure!(Instant::now() < deadline, "worker did not finish in time");
        thread::sleep(Duration::from_millis(2));
    }
    worker
        .join()
        .map_err(|_| anyhow::anyhow!("worker panicked"))?
}

pub(super) fn accept_request(
    listener: &TcpListener,
    deadline: Instant,
    method: &str,
    path: &str,
) -> Result<TcpStream> {
    loop {
        ensure!(Instant::now() < deadline, "missing {method} {path}");
        match listener.accept() {
            Ok((mut stream, peer)) => {
                ensure!(peer.ip().is_loopback());
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(PROMPT))?;
                stream.set_write_timeout(Some(PROMPT))?;
                let (verb, target, body) = transport::read_request(&mut stream)?;
                assert_eq!(verb, method);
                assert_eq!(target, path);
                if method == "GET" {
                    assert!(body.is_empty());
                }
                return Ok(stream);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn assert_unchanged(before: &Node, after: &Node) {
    assert_eq!(before.book.cfg, after.book.cfg);
    assert_eq!(before.book.chain, after.book.chain);
    assert_eq!(before.book.pending, after.book.pending);
    assert_eq!(before.seen_tx, after.seen_tx);
    assert_eq!(before.seen_blocks, after.seen_blocks);
}

fn held_get(detach: bool) -> Result<()> {
    let local = Arc::new(HttpNode::start(Config::default())?);
    let remote = HttpNode::start(Config::default())?;
    let owner = Wallet::new()?;
    let other = Wallet::new()?;
    local.mine(&owner.address)?;
    assert!(local.submit(&owner.pay(&other.address, 3, 1, 0)?)?);
    remote.mine(&other.address)?;
    remote.mine(&other.address)?;
    let candidate = remote.snapshot()?;
    let initial = local.snapshot()?;
    assert_eq!(initial.book.pending.len(), 1);
    let mut control = initial.clone();
    assert!(
        control
            .adopt(candidate.book.cfg.clone(), candidate.book.chain.clone())?
            .is_some()
    );

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    local.shared.state.lock().unwrap().peers.push(addr);
    let resolver = Arc::clone(&local);
    let deadline = Instant::now() + PROMPT;
    let worker = thread::spawn(move || resolver.resolve());
    let mut get = accept_request(&listener, deadline, "GET", "/chain")?;

    if detach {
        let mut data = local
            .shared
            .state
            .try_lock()
            .map_err(|_| anyhow::anyhow!("ledger locked during GET"))?;
        assert_eq!(data.peers, vec![addr]);
        data.peers.retain(|peer| *peer != addr);
    } else {
        // Acknowledge mining gossip while the original GET remains unanswered.
        let responder = thread::spawn(move || -> Result<()> {
            for _ in 0..2 {
                let mut post = accept_request(&listener, deadline, "POST", "/block")?;
                transport::reply(&mut post, 200, &json!({"ok": true, "reason": "received"}))?;
            }
            Ok(())
        });
        local.mine(&owner.address)?;
        local.mine(&owner.address)?;
        finish(responder, deadline)?;
    }

    let before = local.snapshot()?;
    if detach {
        assert_unchanged(&initial, &before);
    } else {
        assert!(before.book.chain.len() > candidate.book.chain.len());
        assert_eq!(local.shared.state.lock().unwrap().peers, vec![addr]);
    }
    ensure!(
        !worker.is_finished() && Instant::now() < deadline,
        "GET expired early"
    );
    let reply = json!({"ok": true, "reason": "held", "chain": candidate.book.chain});
    transport::reply(&mut get, 200, &reply)?;
    drop(get);
    assert_eq!(finish(worker, deadline)?, 0);
    assert_unchanged(&before, &local.snapshot()?);
    Ok(())
}

#[test]
fn disconnect_during_resolve_discards_stale_reply() -> Result<()> {
    held_get(true)
}

#[test]
fn longer_local_commit_during_resolve_prevents_rollback() -> Result<()> {
    held_get(false)
}

fn partial_header(addr: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&addr, PROMPT)?;
    stream.set_write_timeout(Some(PROMPT))?;
    write!(stream, "GET /chain HTTP/1.1\r\nHost: {addr}\r\n")?;
    Ok(stream)
}

fn closed_response(mut stream: TcpStream, deadline: Instant) -> Result<Vec<u8>> {
    // macOS can reject a timeout change once the other end has reset.
    // Read on the actual socket with one absolute deadline instead.
    stream.set_nonblocking(true)?;
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        ensure!(!left.is_zero(), "connection remained open");

        match stream.read(&mut buf) {
            Ok(0) => return Ok(bytes),
            Ok(n) => {
                bytes.extend_from_slice(&buf[..n]);
                ensure!(bytes.len() <= 16 * 1024, "oversized test response");
            }
            Err(e) if e.kind() == ErrorKind::ConnectionReset => return Ok(bytes),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(left.min(Duration::from_millis(1)))
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

#[test]
fn shutdown_with_active_partial_header_is_bounded() -> Result<()> {
    let mut node = HttpNode::start(Config::default())?;
    let addr = node.addr();
    let partial = partial_header(addr)?;
    // The later GET confirms the accept loop has passed the partial connection.
    assert_eq!(transport::request(addr, "/chain", None)?.0, 200);
    let worker = thread::spawn(move || node.stop());
    finish(worker, Instant::now() + WAIT)?;
    let response = closed_response(partial, Instant::now() + PROMPT)?;
    assert!(!response.starts_with(b"HTTP/1.1 200"));
    assert!(TcpStream::connect_timeout(&addr, PROMPT).is_err());
    Ok(())
}

#[test]
fn eight_active_handlers_reject_ninth_promptly() -> Result<()> {
    let node = HttpNode::start(Config::default())?;
    let addr = node.addr();
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(partial_header(addr)?);
    }
    let deadline = Instant::now() + PROMPT;
    let mut ninth = TcpStream::connect_timeout(&addr, PROMPT)?;
    ninth.set_nonblocking(true)?;
    match write!(ninth, "GET /chain HTTP/1.1\r\nHost: {addr}\r\n\r\n") {
        Ok(()) => {
            let response = closed_response(ninth, deadline)?;
            assert!(response.is_empty() || response.starts_with(b"HTTP/1.1 503"));
        }
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => {}
        Err(e) => return Err(e.into()),
    }
    ensure!(Instant::now() < deadline, "overload rejection was too slow");
    for stream in &mut held {
        stream.write_all(b"\r\n")?;
    }
    let deadline = Instant::now() + WAIT;
    for stream in held {
        assert!(closed_response(stream, deadline)?.starts_with(b"HTTP/1.1 200"));
    }
    Ok(())
}
