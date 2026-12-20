use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEADER: usize = 8 * 1024;
const MAX_POST: usize = 1_000_000;
const MAX_RESPONSE: usize = 4 * 1024 * 1024;

fn check_addr(addr: SocketAddr) -> Result<()> {
    ensure!(
        matches!(addr, SocketAddr::V4(v4)
            if *v4.ip() == Ipv4Addr::LOCALHOST && v4.port() != 0),
        "expected 127.0.0.1 with a nonzero port"
    );
    Ok(())
}

fn check_stream(stream: &TcpStream) -> Result<()> {
    check_addr(stream.local_addr()?)?;
    check_addr(stream.peer_addr()?)?;
    stream.set_nonblocking(false)?;
    Ok(())
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "HTTP deadline expired"))
}

fn read_some(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP frame",
                ));
            }
            Ok(n) => {
                remaining(deadline)?;
                return Ok(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn write_frame(stream: &mut TcpStream, head: &str, body: &[u8]) -> Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    check_stream(stream)?;
    ensure!(head.len() <= MAX_HEADER, "HTTP header too large");

    for mut bytes in [head.as_bytes(), body] {
        while !bytes.is_empty() {
            stream.set_write_timeout(Some(remaining(deadline)?))?;
            match stream.write(&bytes[..bytes.len().min(16 * 1024)]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
            remaining(deadline)?;
        }
    }
    Ok(())
}

struct JsonBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for JsonBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "JSON body too large",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_bytes(value: &Value, limit: usize) -> Result<Vec<u8>> {
    let mut out = JsonBuffer {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut out, value)?;
    Ok(out.bytes)
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn valid_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    let mut bytes = path.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next().is_some_and(|c| c.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|c| c.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&b) {
            return false;
        }
    }
    true
}

struct Head<'a> {
    start: &'a str,
    length: Option<usize>,
    host: Option<&'a str>,
}

fn parse_head(bytes: &[u8]) -> Result<Head<'_>> {
    ensure!(bytes.is_ascii(), "non-ASCII HTTP header");
    let mut lines = std::str::from_utf8(bytes)?.split("\r\n");
    let start = lines.next().context("missing HTTP start line")?;
    ensure!(
        !start.is_empty() && start.bytes().all(|b| (b' '..=b'~').contains(&b)),
        "invalid HTTP start line"
    );

    let mut length = None;
    let mut host = None;
    let mut connection = false;
    for line in lines {
        let (name, raw) = line.split_once(':').context("malformed HTTP header")?;
        ensure!(
            !name.is_empty() && name.bytes().all(token_byte),
            "invalid or folded HTTP header"
        );
        ensure!(
            raw.bytes()
                .all(|b| b == b'\t' || (b' '..=b'~').contains(&b)),
            "invalid HTTP header value"
        );
        let value = raw.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("Content-Length") {
            ensure!(length.is_none(), "duplicate Content-Length");
            ensure!(
                !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
                "invalid Content-Length"
            );
            length = Some(value.parse::<usize>().context("Content-Length overflow")?);
        } else if name.eq_ignore_ascii_case("Host") {
            ensure!(
                host.is_none() && !value.is_empty(),
                "invalid or duplicate Host"
            );
            host = Some(value);
        } else if name.eq_ignore_ascii_case("Connection") {
            ensure!(!connection, "duplicate Connection");
            ensure!(
                value.eq_ignore_ascii_case("close") || value.eq_ignore_ascii_case("keep-alive"),
                "unsupported connection options"
            );
            connection = true;
        } else if name.eq_ignore_ascii_case("Transfer-Encoding")
            || name.eq_ignore_ascii_case("Trailer")
            || name.eq_ignore_ascii_case("Upgrade")
            || name.eq_ignore_ascii_case("Expect")
            || name.eq_ignore_ascii_case("Content-Encoding")
        {
            bail!("unsupported HTTP framing or encoding");
        }
    }
    Ok(Head {
        start,
        length,
        host,
    })
}

// The header and body share one deadline. A read that finds the delimiter
// may already contain body bytes, which count toward the declared length.
fn read_frame<T>(
    stream: &mut TcpStream,
    decode: impl FnOnce(Head<'_>) -> Result<(T, usize)>,
) -> Result<(T, Vec<u8>)> {
    let deadline = Instant::now() + TIMEOUT;
    check_stream(stream)?;
    let mut buf = [0u8; MAX_HEADER];
    let mut used = 0usize;
    let end = loop {
        ensure!(used < MAX_HEADER, "HTTP header too large");
        let from = used.saturating_sub(3);
        used += read_some(stream, &mut buf[used..], deadline)?;
        if let Some(offset) = buf[from..used].windows(4).position(|w| w == b"\r\n\r\n") {
            break from + offset;
        }
    };

    let (metadata, length) = decode(parse_head(&buf[..end])?)?;
    let initial = &buf[end + 4..used];
    ensure!(initial.len() <= length, "bytes beyond Content-Length");

    let mut body = Vec::with_capacity(length);
    body.extend_from_slice(initial);
    while body.len() < length {
        // One extra byte detects a coalesced second frame or an overlong body.
        let want = (length - body.len() + 1).min(buf.len());
        let n = read_some(stream, &mut buf[..want], deadline)?;
        ensure!(n <= length - body.len(), "bytes beyond Content-Length");
        body.extend_from_slice(&buf[..n]);
    }
    remaining(deadline)?;
    Ok((metadata, body))
}

pub(super) fn read_request(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>)> {
    let local = stream.local_addr()?;
    let ((method, path), body) = read_frame(stream, |head| {
        let mut parts = head.start.split(' ');
        let method = parts.next().context("missing method")?;
        let path = parts.next().context("missing path")?;
        let version = parts.next().context("missing HTTP version")?;
        ensure!(parts.next().is_none(), "malformed request line");
        ensure!(matches!(method, "GET" | "POST"), "unsupported method");
        ensure!(valid_path(path), "invalid request target");
        ensure!(
            matches!(version, "HTTP/1.0" | "HTTP/1.1"),
            "unsupported HTTP version"
        );

        if let Some(host) = head.host {
            ensure!(
                host == local.to_string() || (local.port() == 80 && host == "127.0.0.1"),
                "unexpected Host"
            );
        } else {
            ensure!(version == "HTTP/1.0", "missing Host");
        }

        let length = if method == "POST" {
            let n = head.length.context("POST requires Content-Length")?;
            ensure!((1..=MAX_POST).contains(&n), "invalid POST length");
            n
        } else {
            ensure!(head.length.unwrap_or(0) == 0, "GET body not allowed");
            0
        };
        // Routing belongs to the engine, including unknown paths.
        Ok(((method.to_owned(), path.to_owned()), length))
    })?;
    Ok((method, path, body))
}

fn status_reason(status: u16) -> Result<&'static str> {
    match status {
        200 => Ok("OK"),
        202 => Ok("Accepted"),
        409 => Ok("Conflict"),
        400 => Ok("Bad Request"),
        404 => Ok("Not Found"),
        500 => Ok("Internal Server Error"),
        503 => Ok("Service Unavailable"),
        _ => bail!("unsupported HTTP status"),
    }
}

fn read_response(stream: &mut TcpStream) -> Result<(u16, Value)> {
    let (status, body) = read_frame(stream, |head| {
        let mut parts = head.start.splitn(3, ' ');
        let version = parts.next().context("missing HTTP version")?;
        let code = parts.next().context("missing HTTP status")?;
        parts.next().context("missing status separator")?;
        ensure!(
            matches!(version, "HTTP/1.0" | "HTTP/1.1"),
            "unsupported HTTP version"
        );
        ensure!(
            code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()),
            "malformed HTTP status"
        );
        let status = code.parse::<u16>()?;
        status_reason(status)?;
        let length = head.length.context("response requires Content-Length")?;
        ensure!(
            (1..=MAX_RESPONSE).contains(&length),
            "invalid response length"
        );
        Ok((status, length))
    })?;
    let value =
        awl::wire::parse(&body).map_err(|e| anyhow::anyhow!("invalid JSON response: {e}"))?;
    Ok((status, value))
}

pub(super) fn request(addr: SocketAddr, path: &str, post: Option<&Value>) -> Result<(u16, Value)> {
    check_addr(addr)?;
    let (method, body) = match (path, post) {
        ("/chain", None) => ("GET", Vec::new()),
        ("/tx" | "/block", Some(value)) => ("POST", json_bytes(value, MAX_POST)?),
        _ => bail!("unsupported outgoing method or path"),
    };
    let head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Connection: close\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );

    let deadline = Instant::now() + TIMEOUT;
    let mut stream = TcpStream::connect_timeout(&addr, remaining(deadline)?)?;
    remaining(deadline)?;
    write_frame(&mut stream, &head, &body)?;
    read_response(&mut stream)
}

pub(super) fn reply(stream: &mut TcpStream, status: u16, body: &Value) -> Result<()> {
    let reason = status_reason(status)?;
    let bytes = json_bytes(body, MAX_RESPONSE)?;
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Connection: close\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\r\n",
        bytes.len()
    );
    write_frame(stream, &head, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::{Shutdown, TcpListener};
    use std::sync::mpsc;
    use std::thread;

    fn pair() -> Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect_timeout(&listener.local_addr()?, TIMEOUT)?;
        let (server, _) = listener.accept()?;
        client.set_write_timeout(Some(TIMEOUT))?;
        Ok((client, server))
    }

    fn incoming(bytes: &[u8]) -> Result<TcpStream> {
        let (mut writer, reader) = pair()?;
        writer.write_all(bytes)?;
        writer.shutdown(Shutdown::Write)?;
        Ok(reader)
    }

    #[test]
    fn rejects_malformed_requests() -> Result<()> {
        for frame in [
            "POST /tx HTTP/1.0\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n{}",
            "POST /tx HTTP/1.0\r\nContent-Length: 2, 2\r\n\r\n{}",
            "POST /tx HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
            "POST /tx HTTP/1.0\r\nContent-Length : 2\r\n\r\n{}",
            "POST /tx HTTP/1.0\r\nContent-Length: +2\r\n\r\n{}",
            "POST /tx HTTP/1.0\r\nContent-Length: 1000001\r\n\r\n",
            "POST /tx HTTP/1.0\r\nContent-Length: 0\r\n\r\n",
            "POST /tx HTTP/1.0\r\n\r\n",
            "POST /tx HTTP/1.0\r\nContent-Length: 3\r\n\r\n{}",
            "GET /chain HTTP/1.0\r\nContent-Length: 1\r\n\r\nx",
            "GET /chain HTTP/1.0\r\nX: a\r\n folded\r\n\r\n",
            "GET /chain HTTP/1.0\r\nX: a\nY: b\r\n\r\n",
            "GET /chain HTTP/1.0\r\nX: a\0b\r\n\r\n",
            "GET /chain HTTP/1.0\r\nBad header\r\n\r\n",
            "GET /chain HTTP/1.1\r\n\r\n",
            "GET /chain HTTP/1.1\r\nHost: 127.0.0.1:0\r\n\r\n",
            "GET /chain HTTP/2.0\r\n\r\n",
            "GET  /chain HTTP/1.0\r\n\r\n",
            "get /chain HTTP/1.0\r\n\r\n",
            "GET //chain HTTP/1.0\r\n\r\n",
            "GET /chain%xy HTTP/1.0\r\n\r\n",
            "GET /chain HTTP/1.0\r\n",
        ] {
            assert!(
                read_request(&mut incoming(frame.as_bytes())?).is_err(),
                "accepted {frame:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn header_boundary_and_unknown_route() -> Result<()> {
        let prefix = "GET /unknown HTTP/1.0\r\nX: ";
        let padding = MAX_HEADER - prefix.len() - 4;
        let frame = format!("{prefix}{}\r\n\r\n", "a".repeat(padding));
        assert_eq!(frame.len(), MAX_HEADER);
        assert_eq!(
            read_request(&mut incoming(frame.as_bytes())?)?,
            ("GET".to_owned(), "/unknown".to_owned(), Vec::new())
        );

        let oversized = format!("{prefix}{}\r\n\r\n", "a".repeat(padding + 1));
        assert!(read_request(&mut incoming(oversized.as_bytes())?).is_err());

        let (mut client, mut server) = pair()?;
        let host = server.local_addr()?;
        write!(
            client,
            "POST /unknown HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n{{}}"
        )?;
        assert_eq!(
            read_request(&mut server)?,
            ("POST".to_owned(), "/unknown".to_owned(), b"{}".to_vec())
        );
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_responses_and_redirects() -> Result<()> {
        for frame in [
            "HTTP/1.1 302 Found\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.0 200 OK\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 4194305\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{]",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{}{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"a\":1,\"a\":2}",
            "HTTP/1.1 0200 OK\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/2.0 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            assert!(
                read_response(&mut incoming(frame.as_bytes())?).is_err(),
                "accepted {frame:?}"
            );
        }

        let frame = b"HTTP/1.0 400 Bad Request\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(read_response(&mut incoming(frame)?)?, (400, json!({})));
        Ok(())
    }

    #[test]
    fn replies_preserve_status_and_utf8_byte_length() -> Result<()> {
        for status in [200, 202, 400, 404, 409, 500, 503] {
            let (mut client, mut server) = pair()?;
            let body = json!({"ok": matches!(status, 200 | 202), "reason": "장부"});
            reply(&mut server, status, &body)?;
            assert_eq!(read_response(&mut client)?, (status, body));
        }
        Ok(())
    }

    #[test]
    fn outgoing_address_and_route_are_restricted() -> Result<()> {
        for addr in ["127.0.0.1:0", "127.0.0.2:80", "[::1]:80", "0.0.0.0:80"] {
            assert!(check_addr(addr.parse()?).is_err());
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        assert!(request(addr, "/unknown", None).is_err());
        assert!(request(addr, "/tx", None).is_err());
        assert!(request(addr, "/chain", Some(&json!({}))).is_err());
        assert!(request(addr, "/block\r\nX: a", Some(&json!({}))).is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[test]
    fn trickle_cannot_restart_the_read_deadline() -> Result<()> {
        let (mut client, mut server) = pair()?;
        client.write_all(b"POST /tx HTTP/1.0\r\nContent-Length: 32\r\nX: ")?;
        let (stop, stopped) = mpsc::channel::<()>();
        let writer = thread::spawn(move || -> io::Result<()> {
            // Finish the header around 0.8 s, then trickle body bytes.
            // Every gap is shorter than TIMEOUT, including the final pause.
            for i in 0..15 {
                if stopped.recv_timeout(Duration::from_millis(100)).is_ok() {
                    return Ok(());
                }
                if i == 7 {
                    client.write_all(b"x\r\n\r\n")?;
                } else {
                    client.write_all(b"x")?;
                }
            }
            if stopped.recv_timeout(Duration::from_millis(1600)).is_err() {
                client.write_all(&[b'x'; 25])?;
            }
            Ok(())
        });

        let started = Instant::now();
        let result = read_request(&mut server);
        let elapsed = started.elapsed();
        let _ = stop.send(());
        writer.join().expect("trickle writer panicked")?;

        let error = result.expect_err("trickle completed past the deadline");
        let kind = error
            .downcast_ref::<io::Error>()
            .context("expected I/O timeout")?
            .kind();
        assert!(
            matches!(kind, io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock),
            "{error:#}"
        );
        assert!(
            elapsed >= Duration::from_millis(1700) && elapsed < Duration::from_millis(2650),
            "unexpected total read time: {elapsed:?}"
        );
        Ok(())
    }
}
