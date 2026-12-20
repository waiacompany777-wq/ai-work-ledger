use super::{data, proof};
use anyhow::{Context, Result, anyhow, ensure};
use awl::wire;
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::nid::Nid;
use serde_json::{Value, json};
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const SLOTS: usize = 3;
const SMALL_FRAME: usize = 4 * 1024;
const REPLY_FRAME: usize = 4 * 1024 * 1024;
const SESSION_TIMEOUT: Duration = Duration::from_secs(12);
const WORKER_TIMEOUT: Duration = Duration::from_secs(16);

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .context("witness session deadline exceeded")
}

// The frame limit includes the terminating LF. The final frame must also
// exhaust the pipe, so a second frame or trailing bytes cannot be ignored.
fn read_frame<R: BufRead>(input: &mut R, limit: usize, final_frame: bool) -> Result<Value> {
    let mut bytes = Vec::new();
    let count = Read::by_ref(input)
        .take(limit as u64 + 1)
        .read_until(b'\n', &mut bytes)?;

    ensure!(
        count <= limit && bytes.pop() == Some(b'\n'),
        "missing, oversized or unterminated witness frame"
    );
    ensure!(
        bytes.first() == Some(&b'{') && bytes.last() == Some(&b'}'),
        "invalid witness frame boundary"
    );

    if final_frame {
        ensure!(input.fill_buf()?.is_empty(), "trailing witness input");
    }

    let text = std::str::from_utf8(&bytes).context("invalid witness frame encoding")?;
    wire::parse(text.as_ref()).map_err(|_| anyhow!("invalid witness frame"))
}

fn write_frame<W: Write>(output: &mut W, value: &Value, limit: usize) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() < limit, "oversized witness frame");
    bytes.push(b'\n');
    output.write_all(&bytes)?;
    output.flush()?;
    Ok(())
}

fn bootstrap_key(hello: &Value, slot: usize) -> Result<String> {
    data::fields(hello, &["slot", "public"])?;
    ensure!(
        hello["slot"].as_u64() == Some(slot as u64),
        "unexpected witness slot"
    );

    let public = hello["public"]
        .as_str()
        .context("missing witness public key")?;
    ensure!(
        public.len() == 130
            && public.starts_with("04")
            && public
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid witness public key format"
    );

    let encoded = hex::decode(public).map_err(|_| anyhow!("invalid witness public key"))?;
    let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
    let mut context = BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, &encoded, &mut context)
        .map_err(|_| anyhow!("invalid witness public point"))?;

    ensure!(
        !point.is_infinity(&group) && point.is_on_curve(&group, &mut context)?,
        "invalid witness public point"
    );
    ensure!(
        point.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)? == encoded,
        "noncanonical witness public key"
    );
    EcKey::from_public_key(&group, &point)?
        .check_key()
        .map_err(|_| anyhow!("invalid witness public key"))?;

    Ok(public.to_owned())
}

struct Pipes {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

// Only the coordinator owns Child handles. The I/O thread owns pipe ends
// exclusively and can therefore be unblocked by terminating the children.
struct Children(Vec<Child>);

impl Children {
    fn kill_all(&mut self) {
        for child in &mut self.0 {
            // A child may already have exited. It still needs to be reaped.
            let _ = child.kill();
        }
    }

    fn finish(&mut self, deadline: Instant) -> Result<()> {
        while let Some(child) = self.0.last_mut() {
            let budget = remaining(deadline)?;
            match child.try_wait()? {
                Some(status) => {
                    self.0.pop();
                    ensure!(status.success(), "witness exited unsuccessfully");
                }
                None => {
                    thread::sleep(budget.min(Duration::from_millis(2)));
                }
            }
        }
        remaining(deadline)?;
        Ok(())
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        // Signal every remaining child before waiting for any one of them.
        self.kill_all();
        for child in &mut self.0 {
            loop {
                match child.wait() {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    _ => break,
                }
            }
        }
    }
}

fn communicate(
    mut pipes: Vec<Pipes>,
    pins: &Value,
    deadline: Instant,
) -> Result<(Value, Value, Value)> {
    ensure!(pipes.len() == SLOTS, "incomplete witness roster");

    let mut keys = Vec::with_capacity(SLOTS);
    for (slot, pipe) in pipes.iter_mut().enumerate() {
        remaining(deadline)?;
        let hello = read_frame(&mut pipe.output, SMALL_FRAME, false)?;
        ensure!(
            pipe.output.buffer().is_empty(),
            "unexpected data before witness challenge"
        );
        let public = bootstrap_key(&hello, slot)?;
        ensure!(!keys.contains(&public), "duplicate witness public key");
        keys.push(public);
    }

    // Fix the entire roster before generating the unpredictable challenge.
    remaining(deadline)?;
    let request = proof::challenge(pins)?;
    let mut outputs = Vec::with_capacity(SLOTS);
    for Pipes { mut input, output } in pipes {
        remaining(deadline)?;
        write_frame(&mut input, &request, SMALL_FRAME)?;
        drop(input);
        outputs.push(output);
    }

    let mut replies = Vec::with_capacity(SLOTS);
    for mut output in outputs {
        remaining(deadline)?;
        replies.push(read_frame(&mut output, REPLY_FRAME, true)?);
    }

    remaining(deadline)?;
    let (head, anchor) = proof::verify(&keys, &request, &replies)?;
    let pages = replies
        .first_mut()
        .and_then(|reply| reply.get_mut("pages"))
        .context("missing verified witness pages")?
        .take();
    remaining(deadline)?;
    Ok((head, anchor, pages))
}

pub(crate) fn exchange(paths: &[&Path], pins: &Value) -> Result<(Value, Value, Value)> {
    let deadline = Instant::now() + SESSION_TIMEOUT;
    ensure!(paths.len() == SLOTS, "exactly three witnesses required");
    data::validate_pins(pins)?;
    let executable = std::env::current_exe()?;

    thread::scope(|scope| {
        // Keep this owner inside the scope so unwinding also terminates the
        // children before the scope waits for a blocked I/O thread.
        let mut children = Children(Vec::with_capacity(SLOTS));
        let mut pipes = Vec::with_capacity(SLOTS);

        for (slot, path) in paths.iter().enumerate() {
            remaining(deadline)?;
            let child = Command::new(&executable)
                .arg("__witness")
                .arg(slot.to_string())
                .arg(path)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .context("could not start witness")?;

            children.0.push(child);
            let child = children.0.last_mut().context("missing witness handle")?;
            let input = child.stdin.take().context("missing witness input pipe")?;
            let output = child.stdout.take().context("missing witness output pipe")?;
            pipes.push(Pipes {
                input,
                output: BufReader::new(output),
            });
        }

        remaining(deadline)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        let io_thread = thread::Builder::new()
            .name("awl-witness-io".to_owned())
            .spawn_scoped(scope, move || {
                let result = communicate(pipes, pins, deadline);
                let _ = sender.send(result);
            })
            .context("could not start witness I/O thread")?;

        let received = remaining(deadline).and_then(|budget| {
            receiver
                .recv_timeout(budget)
                .context("witness session timed out or disconnected")
        });

        if !matches!(&received, Ok(Ok(_))) {
            children.kill_all();
        }

        io_thread
            .join()
            .map_err(|_| anyhow!("witness I/O thread failed"))?;

        let verified = received??;
        // EOF and a valid signature alone do not establish successful exit.
        children.finish(deadline)?;
        remaining(deadline)?;
        Ok(verified)
    })
}

fn serve(slot: usize, path: &Path) -> Result<()> {
    ensure!(slot < SLOTS, "invalid witness slot");

    let key = proof::Key::new()?;
    let hello = json!({
        "slot": slot,
        "public": key.public()?,
    });
    let mut output = io::stdout();
    write_frame(&mut output, &hello, SMALL_FRAME)?;

    let mut input = BufReader::new(io::stdin());
    let request = read_frame(&mut input, SMALL_FRAME, true)?;

    // Capture and validate the snapshot only after the challenge arrives.
    let now = data::now()?;
    let doc = data::load(path, now)?;
    let answer = proof::answer(&key, slot, &request, &doc, now)?;
    write_frame(&mut output, &answer, REPLY_FRAME)
}

pub(crate) fn witness(slot: usize, path: &Path) -> Result<()> {
    ensure!(
        std::env::args_os().nth(1).as_deref() == Some(OsStr::new("__witness")),
        "witness watchdog requires the internal worker role"
    );

    let deadline = Instant::now() + WORKER_TIMEOUT;
    thread::scope(|scope| {
        let (stop, receiver) = mpsc::channel::<()>();
        let watchdog = thread::Builder::new()
            .name("awl-witness-watchdog".to_owned())
            .spawn_scoped(scope, move || {
                let budget = deadline.saturating_duration_since(Instant::now());
                if matches!(
                    receiver.recv_timeout(budget),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    // This process is exclusively the one-shot worker.
                    std::process::exit(7);
                }
            })
            .context("could not start witness watchdog")?;

        let result = serve(slot, path);
        drop(stop);
        watchdog
            .join()
            .map_err(|_| anyhow!("witness watchdog failed"))?;
        ensure!(Instant::now() < deadline, "witness lifetime exceeded");
        result
    })
}
