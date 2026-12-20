use super::*;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

#[path = "step3_http/demo.rs"]
mod demo;
#[path = "step3_http/engine.rs"]
mod engine;
#[cfg(test)]
#[path = "step3_http/tests.rs"]
mod tests;
#[path = "step3_http/transport.rs"]
mod transport;

#[cfg(test)]
#[path = "step3_http/checks.rs"]
mod checks;
#[path = "step3_http/evidence.rs"]
mod evidence;
#[path = "step3_http/exercise.rs"]
mod exercise;
#[cfg(test)]
#[path = "step3_http/receiver.rs"]
mod receiver;
pub(crate) use exercise::run as observe;

const HTTP_MAX_HANDLERS: usize = 8;
const HTTP_MAX_REQUESTS: usize = 512;
const HTTP_MAX_PEERS: usize = 2;
const HTTP_POLL: Duration = Duration::from_millis(2);

struct HttpNode {
    shared: Arc<Shared>,
    accept: Option<thread::JoinHandle<Result<()>>>,
    peer_edits: Mutex<()>,
}

struct Shared {
    addr: SocketAddr,
    state: Mutex<Data>,
    stop: AtomicBool,
}

struct Data {
    node: Node,
    peers: Vec<SocketAddr>,
    tx_posts: usize,
    block_posts: usize,
    chain_gets: usize,
    served_height: usize,
    last_reason: String,
}

fn url(addr: SocketAddr) -> String {
    format!("http://{addr}")
}

fn reject_overload(mut stream: TcpStream) {
    if stream.set_nonblocking(true).is_ok() {
        write_overload_once(&mut stream);
    }
}

fn write_overload_once(writer: &mut impl std::io::Write) {
    const FRAME: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
        Connection: close\r\n\
        Content-Type: application/json\r\n\
        Content-Length: 45\r\n\r\n\
        {\"ok\":false,\"reason\":\"handler limit reached\"}";

    // Never delay the accept thread by retrying a short or failed write.
    let _ = std::io::Write::write(writer, FRAME);
}

fn transient_accept(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset
    )
}

#[cfg(test)]
mod accept_tests {
    use super::{transient_accept, write_overload_once};
    use std::io::{self, ErrorKind, Write};

    struct MockWriter {
        outcome: Result<usize, ErrorKind>,
        calls: usize,
        bytes: Vec<u8>,
    }

    impl MockWriter {
        fn new(outcome: Result<usize, ErrorKind>) -> Self {
            Self {
                outcome,
                calls: 0,
                bytes: Vec::new(),
            }
        }
    }

    impl Write for MockWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            assert_eq!(self.calls, 1, "overload write retried");
            let n = self.outcome.map_err(io::Error::from)?.min(buf.len());
            self.bytes.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            panic!("overload response must not flush");
        }
    }

    #[test]
    fn overload_full_frame_has_valid_status_length_and_json() {
        let mut writer = MockWriter::new(Ok(usize::MAX));
        write_overload_once(&mut writer);
        assert_eq!(writer.calls, 1);

        let frame = std::str::from_utf8(&writer.bytes).unwrap();
        let (head, body) = frame.split_once("\r\n\r\n").unwrap();
        let mut lines = head.split("\r\n");
        assert_eq!(lines.next(), Some("HTTP/1.1 503 Service Unavailable"));
        assert_eq!(lines.next(), Some("Connection: close"));
        assert_eq!(lines.next(), Some("Content-Type: application/json"));
        let length = lines
            .next()
            .unwrap()
            .strip_prefix("Content-Length: ")
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert_eq!(lines.next(), None);
        assert_eq!(length, body.len());
        assert_eq!(
            awl::wire::parse(body.as_bytes()).unwrap(),
            serde_json::json!({"ok": false, "reason": "handler limit reached"})
        );
    }

    #[test]
    fn overload_never_retries_partial_or_zero_progress() {
        for n in [0, 1, 12] {
            let mut writer = MockWriter::new(Ok(n));
            write_overload_once(&mut writer);
            assert_eq!(writer.calls, 1);
            assert_eq!(writer.bytes.as_slice(), &b"HTTP/1.1 503"[..n]);
        }
    }

    #[test]
    fn overload_never_retries_write_errors() {
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
        ] {
            let mut writer = MockWriter::new(Err(kind));
            write_overload_once(&mut writer);
            assert_eq!(writer.calls, 1);
            assert!(writer.bytes.is_empty());
        }
    }

    #[test]
    fn transient_accept_only_matches_aborted_or_reset_connections() {
        for kind in [ErrorKind::ConnectionAborted, ErrorKind::ConnectionReset] {
            assert!(transient_accept(&io::Error::from(kind)), "{kind:?}");
        }
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput,
            ErrorKind::ConnectionRefused,
            ErrorKind::TimedOut,
            ErrorKind::Other,
        ] {
            assert!(!transient_accept(&io::Error::from(kind)), "{kind:?}");
        }
    }
}

fn accept_loop(shared: &Shared, listener: TcpListener) -> Result<()> {
    thread::scope(|scope| {
        let mut handlers: Vec<thread::ScopedJoinHandle<'_, ()>> =
            Vec::with_capacity(HTTP_MAX_HANDLERS);

        let mut result = (|| -> Result<()> {
            let mut accepted = 0;
            while accepted < HTTP_MAX_REQUESTS && !shared.stop.load(Ordering::Acquire) {
                while let Some(index) = handlers.iter().position(|handle| handle.is_finished()) {
                    handlers
                        .swap_remove(index)
                        .join()
                        .map_err(|_| anyhow::anyhow!("HTTP handler panicked"))?;
                }

                ensure!(!shared.state.is_poisoned(), "HTTP node state poisoned");

                let (stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            || transient_accept(&error) =>
                    {
                        thread::sleep(HTTP_POLL);
                        continue;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error).context("accept HTTP connection"),
                };
                accepted += 1;

                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
                if handlers.len() >= HTTP_MAX_HANDLERS {
                    reject_overload(stream);
                    continue;
                }

                // Mode setup is local to the accepted handler in transport::check_stream.
                let handler = thread::Builder::new()
                    .spawn_scoped(scope, move || engine::handle(shared, stream))
                    .context("spawn HTTP handler")?;
                handlers.push(handler);
            }
            Ok(())
        })();

        drop(listener);
        if result.is_err() {
            shared.stop.store(true, Ordering::Release);
        }

        for handler in handlers {
            if handler.join().is_err() {
                shared.stop.store(true, Ordering::Release);
                if result.is_ok() {
                    result = Err(anyhow::anyhow!("HTTP handler panicked"));
                }
            }
        }
        shared.stop.store(true, Ordering::Release);
        result
    })
}

impl HttpNode {
    fn start(cfg: Config) -> Result<Self> {
        let mut book = Book::new(cfg)?;
        let genesis = book.chain.first_mut().context("missing genesis")?;
        genesis["timestamp"] = json!(0);
        remine(genesis, book.cfg.difficulty)?;
        book.confirmed()?;

        let genesis_hash = block_hash(book.chain.first().context("missing genesis")?)?.to_owned();
        let node = Node {
            book,
            seen_tx: BTreeSet::new(),
            seen_blocks: BTreeSet::from([genesis_hash]),
        };

        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let shared = Arc::new(Shared {
            addr: listener.local_addr()?,
            state: Mutex::new(Data {
                node,
                peers: Vec::with_capacity(HTTP_MAX_PEERS),
                tx_posts: 0,
                block_posts: 0,
                chain_gets: 0,
                served_height: 0,
                last_reason: "아직 사슬을 바꾸지 않았습니다.".to_owned(),
            }),
            stop: AtomicBool::new(false),
        });

        let server = Arc::clone(&shared);
        let accept = thread::Builder::new()
            .spawn(move || accept_loop(&server, listener))
            .context("spawn HTTP accept thread")?;

        Ok(Self {
            shared,
            accept: Some(accept),
            peer_edits: Mutex::new(()),
        })
    }

    fn addr(&self) -> SocketAddr {
        self.shared.addr
    }

    fn state(&self) -> Result<MutexGuard<'_, Data>> {
        self.shared.state.lock().map_err(|_| {
            self.shared.stop.store(true, Ordering::Release);
            anyhow::anyhow!("HTTP node state poisoned")
        })
    }

    fn ensure_running(&self) -> Result<()> {
        if self.shared.state.is_poisoned() {
            self.shared.stop.store(true, Ordering::Release);
            bail!("HTTP node state poisoned");
        }
        ensure!(
            !self.shared.stop.load(Ordering::Acquire),
            "HTTP node stopped"
        );
        Ok(())
    }

    // Both directions of a link use the same coordinator. Handlers never
    // acquire this guard, and only one ledger state is locked at a time.
    fn peer_edit_guard<'a>(&'a self, other: &'a Self) -> Result<MutexGuard<'a, ()>> {
        let coordinator = if self.addr() < other.addr() {
            self
        } else {
            other
        };
        coordinator.peer_edits.lock().map_err(|_| {
            coordinator.shared.stop.store(true, Ordering::Release);
            anyhow::anyhow!("HTTP peer coordination poisoned")
        })
    }

    fn pin_peer(&self, addr: SocketAddr) -> Result<bool> {
        let mut data = self.state()?;
        ensure!(
            !self.shared.stop.load(Ordering::Acquire),
            "HTTP node stopped"
        );
        if data.peers.contains(&addr) {
            return Ok(false);
        }
        ensure!(data.peers.len() < HTTP_MAX_PEERS, "peer limit reached");
        data.peers.push(addr);
        Ok(true)
    }

    fn unpin_peer(&self, addr: SocketAddr) -> Result<()> {
        self.state()?.peers.retain(|peer| *peer != addr);
        Ok(())
    }

    fn connect(&self, other: &Self) -> Result<()> {
        if std::ptr::eq(self, other) {
            return Ok(());
        }

        let _edit = self.peer_edit_guard(other)?;
        self.ensure_running()?;
        other.ensure_running()?;

        {
            let data = other.state()?;
            ensure!(
                data.peers.contains(&self.addr()) || data.peers.len() < HTTP_MAX_PEERS,
                "peer limit reached"
            );
        }

        let inserted = self.pin_peer(other.addr())?;
        if let Err(error) = other.pin_peer(self.addr()) {
            if inserted {
                self.unpin_peer(other.addr())
                    .context("roll back incomplete HTTP peer connection")?;
            }
            return Err(error);
        }
        Ok(())
    }

    fn disconnect(&self, other: &Self) -> Result<()> {
        if std::ptr::eq(self, other) {
            return Ok(());
        }

        let _edit = self.peer_edit_guard(other)?;
        let first = self.unpin_peer(other.addr());
        let second = other.unpin_peer(self.addr());
        first.and(second)
    }

    fn snapshot(&self) -> Result<Node> {
        Ok(self.state()?.node.clone())
    }

    fn counts(&self) -> Result<(usize, usize, usize)> {
        let data = self.state()?;
        Ok((data.tx_posts, data.block_posts, data.chain_gets))
    }

    fn stop(&mut self) -> Result<()> {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(accept) = self.accept.take() {
            accept
                .join()
                .map_err(|_| anyhow::anyhow!("HTTP accept thread panicked"))??;
        }
        Ok(())
    }

    fn mine(&self, miner: &str) -> Result<Value> {
        self.ensure_running()?;
        engine::mine(&self.shared, miner)
    }

    fn resolve(&self) -> Result<usize> {
        self.ensure_running()?;
        engine::resolve(&self.shared)
    }

    fn submit(&self, tx: &Value) -> Result<bool> {
        self.ensure_running()?;
        // Queue admission is enough for this helper. Only a verified read can
        // establish inclusion in the remote chain.
        let (code, reply) = transport::request(self.addr(), "/tx", Some(tx))?;
        let item = &reply["ack"]["item"];
        Ok(reply["ok"] == true
            && item["kind"] == "tx"
            && item["id"] == tx_id(tx)?
            && matches!(
                (code, item["status"].as_str()),
                (202, Some("pending")) | (200, Some("included"))
            ))
    }
}

impl Drop for HttpNode {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

pub(crate) fn run(interop: bool) -> Result<()> {
    demo::run(interop)
}

#[cfg(test)]
#[path = "step3_http/races.rs"]
mod races;
