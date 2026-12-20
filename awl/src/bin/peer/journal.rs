use super::{
    LINE_LIMIT, REQUEST_LIMIT, checkpoint::Guard, data, episodes::Book, report, segments, v2,
};
use super::{emit_error, encode_reply, next_line, parse_request, spool::Store, vault};
use anyhow::{Context, Result, bail, ensure};
use awl::wire;
use serde_json::{Value, json};
use std::io;
use std::path::Path;

#[path = "runtime.rs"]
mod runtime;

#[derive(Clone)]
enum Engine {
    V1(Box<Book>),
    V2(Box<v2::Book>),
}

impl Engine {
    fn core(&self) -> &Value {
        match self {
            Self::V1(book) => &book.core,
            Self::V2(book) => &book.core,
        }
    }

    fn status(&self) -> Value {
        match self {
            Self::V1(book) => book.status(),
            Self::V2(book) => book.status(),
        }
    }

    fn expired(&self, id: &str) -> Result<Value> {
        match self {
            Self::V1(book) => book.expired(id),
            Self::V2(book) => book.expired(id),
        }
    }
}

struct Tip {
    generation: u64,
    head: String,
    book: Engine,
    last_event_time: Option<u64>,
}

enum Action {
    None,
    Bind(String),
    Save(Box<Tip>, Value),
    Stop,
}

fn digest(value: &Value) -> String {
    wire::sha(&wire::canonical(value))
}

fn peer_name(value: &Value) -> Result<&str> {
    let name = value.as_str().context("invalid peer name")?;
    ensure!(
        (1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid peer name"
    );
    Ok(name)
}

fn check_mutation(req: &Value, peer: Option<&str>, use_v2: bool) -> Result<()> {
    match req["op"].as_str().context("invalid operation")? {
        "record" | "submit" => data::fields(req, &["op", "record"])?,
        "renew" => data::fields(req, &["op", "record", "expired_episode", "proof"])?,
        "block" => {
            data::fields(req, &["op", "sender", "block"])?;
            let bound = peer.context("peer not registered")?;
            ensure!(
                req["sender"].as_str() == Some(bound),
                "unexpected block sender"
            );
        }
        "resolve" => {
            data::fields(req, &["op", "peer", "blocks"])?;
            let bound = peer.context("peer not registered")?;
            ensure!(
                req["peer"].as_str() == Some(bound),
                "unexpected resolution peer"
            );
            let blocks = req["blocks"].as_array().context("invalid block list")?;
            ensure!(
                (1..=8).contains(&blocks.len()),
                "invalid resolution block count"
            );
        }
        "reorg" if use_v2 => {
            data::fields(
                req,
                &[
                    "op",
                    "peer",
                    "expected_head",
                    "fork_height",
                    "fork_hash",
                    "blocks",
                ],
            )?;
            let bound = peer.context("peer not registered")?;
            ensure!(req["peer"].as_str() == Some(bound), "unexpected reorg peer");
            ensure!(
                wire::is_hex(&req["expected_head"], 64),
                "invalid expected head"
            );
            let blocks = req["blocks"].as_array().context("invalid block list")?;
            ensure!((1..=8).contains(&blocks.len()), "invalid reorg block count");
        }
        _ => bail!("invalid journal mutation"),
    }
    Ok(())
}

impl Tip {
    fn check(&self, guard: &Guard, now: u64) -> Result<()> {
        let core = self.book.core();
        ensure!(core.is_object(), "invalid journal core");
        match &self.book {
            Engine::V1(_) => {
                vault::validate(core, now)?;
            }
            Engine::V2(book) => book.check(now)?,
        }
        ensure!(
            !guard.recheck(core, now).blocked(),
            "checkpoint recheck failed"
        );
        Ok(())
    }

    fn next_generation(&self) -> Result<u64> {
        self.generation
            .checked_add(1)
            .context("generation overflow")
    }

    fn reply(&self, root: &str, op: &str, result: Value) -> Result<Vec<u8>> {
        encode_reply(&json!({
            "ok": true,
            "op": op,
            "result": result,
            "root": root,
            "head": self.head,
            "generation": self.generation,
            "freshness": "unknown",
            "authorization": false,
            "finality": "none"
        }))
    }

    // Both live admission and replay pass through the same transition.
    // A rejected or unchanged candidate never replaces the current book.
    fn step(
        &self,
        event: &Value,
        guard: &Guard,
        clock_limit: u64,
    ) -> Result<(Option<Box<Self>>, Value)> {
        data::fields(
            event,
            &["seq", "prev", "local_now", "bound_peer", "request"],
        )?;
        let generation = self.next_generation()?;
        ensure!(
            event["seq"].as_u64() == Some(generation),
            "journal sequence mismatch"
        );
        ensure!(
            event["prev"].as_str() == Some(self.head.as_str()),
            "journal predecessor mismatch"
        );
        let now = event["local_now"]
            .as_u64()
            .context("invalid journal clock")?;
        ensure!(now <= clock_limit, "future journal event");
        let use_v2 = matches!(&self.book, Engine::V2(_));
        if use_v2 {
            // Startup validates the seed at the current clock. Only committed
            // events establish the lower bound for subsequent event times.
            ensure!(
                self.last_event_time.is_none_or(|last| now >= last),
                "journal clock regression"
            );
        }

        let peer = match &event["bound_peer"] {
            Value::Null => None,
            value => Some(peer_name(value)?),
        };
        let req = &event["request"];
        let bytes = wire::canonical(req);
        ensure!(
            bytes.len() < LINE_LIMIT,
            "journal request exceeds byte limit"
        );
        ensure!(
            &parse_request(&bytes)? == req,
            "journal request round trip failed"
        );
        check_mutation(req, peer, use_v2)?;

        self.check(guard, now)?;
        let head = digest(event);
        let mut book = self.book.clone();
        let (changed, result) = match &mut book {
            Engine::V1(book) => book.step(req, peer, now, &head)?,
            // The v2 book distinguishes an exact historical retry from a
            // stale request before admitting a replacement against this head.
            Engine::V2(book) => book.step(req, peer, now, &head, &self.head)?,
        };
        if !changed {
            return Ok((None, result));
        }

        let next = Box::new(Self {
            generation,
            head,
            book,
            last_event_time: Some(now),
        });
        next.check(guard, now)?;
        Ok((Some(next), result))
    }

    fn dispatch(
        &self,
        req: &Value,
        peer: Option<&str>,
        guard: &Guard,
        now: u64,
    ) -> Result<(Action, Value)> {
        match req["op"].as_str().context("invalid operation")? {
            "status" => {
                data::fields(req, &["op"])?;
                Ok((Action::None, self.book.status()))
            }
            "expired" => {
                data::fields(req, &["op", "id"])?;
                let id = req["id"].as_str().context("invalid record id")?;
                Ok((Action::None, self.book.expired(id)?))
            }
            "retained" => {
                let Engine::V2(book) = &self.book else {
                    bail!("unknown operation");
                };
                data::fields(req, &["op", "id"])?;
                let id = req["id"].as_str().context("invalid record id")?;
                Ok((Action::None, book.retained(id)?))
            }
            "peer" => {
                data::fields(req, &["op", "name"])?;
                let name = peer_name(&req["name"])?;
                let action = match peer {
                    Some(bound) => {
                        ensure!(bound == name, "peer already bound");
                        Action::None
                    }
                    None => Action::Bind(name.to_owned()),
                };
                Ok((action, json!({"name": name})))
            }
            "stop" => {
                data::fields(req, &["op"])?;
                Ok((Action::Stop, json!({"stopped": true})))
            }
            op @ ("record" | "submit" | "renew" | "block" | "resolve" | "reorg") => {
                ensure!(
                    op != "reorg" || matches!(&self.book, Engine::V2(_)),
                    "unknown operation"
                );
                let event = json!({
                    "seq": self.next_generation()?,
                    "prev": self.head,
                    "local_now": now,
                    "bound_peer": peer,
                    "request": req
                });

                // The enclosing event must also survive the storage parser.
                let bytes = wire::canonical(&event);
                ensure!(
                    bytes.len() <= LINE_LIMIT + 1024,
                    "journal event exceeds byte limit"
                );
                ensure!(
                    wire::parse_peer_state(&bytes)? == event,
                    "journal event round trip failed"
                );

                let (candidate, result) = self.step(&event, guard, now)?;
                let action = match candidate {
                    Some(next) => Action::Save(next, event),
                    None => Action::None,
                };
                Ok((action, result))
            }
            _ => bail!("unknown operation"),
        }
    }
}

pub(super) fn run(
    source: &Path,
    dir: &Path,
    mode: &str,
    expected: Option<&str>,
    checkpoint_path: Option<&Path>,
) -> Result<()> {
    let (init, use_v2) = match (mode, expected) {
        ("--journal-init", None) => (true, false),
        ("--journal-inspect", None) | ("--journal-resume", Some(_)) => (false, false),
        ("--journal-v2-init", None) => (true, true),
        ("--journal-v2-inspect", None) | ("--journal-v2-resume", Some(_)) => (false, true),
        _ => bail!("invalid journal mode or head"),
    };

    let session = if matches!(mode, "--journal-inspect" | "--journal-v2-inspect") {
        Session::Inspect
    } else {
        Session::Interactive
    };
    wire::with_verification_cache(use_v2, || {
        run_session(
            source,
            dir,
            session,
            expected,
            checkpoint_path,
            init,
            use_v2,
        )
    })
}

enum Session {
    Interactive,
    Inspect,
    Serve {
        feed: Option<u16>,
        pull: Option<u16>,
    },
}

pub(super) fn serve(
    source: &Path,
    dir: &Path,
    mode: &str,
    expected: Option<&str>,
    checkpoint_path: Option<&Path>,
    feed: Option<u16>,
    pull: Option<u16>,
) -> Result<()> {
    let init = match (mode, expected) {
        ("--journal-v2-serve-init", None) => true,
        ("--journal-v2-serve-resume", Some(head)) if wire::is_hex(&json!(head), 64) => false,
        _ => bail!("invalid server mode or head"),
    };
    ensure!(pull != Some(0), "invalid pull port");
    wire::with_verification_cache(true, || {
        run_session(
            source,
            dir,
            Session::Serve { feed, pull },
            expected,
            checkpoint_path,
            init,
            true,
        )
    })
}

fn run_session(
    source: &Path,
    dir: &Path,
    session: Session,
    expected: Option<&str>,
    checkpoint_path: Option<&Path>,
    init: bool,
    use_v2: bool,
) -> Result<()> {
    let source = segments::read(source)?;
    ensure!(source.is_object(), "invalid initial state");
    let startup = data::now()?;
    vault::validate(&source, startup)?;

    // Hash and validate the same parsed checkpoint, without reopening it.
    let checkpoint = checkpoint_path.map(data::read).transpose()?;
    let guard = match &checkpoint {
        Some(value) => Guard::from_value(value, &source, startup)?,
        None => Guard::default(),
    };
    ensure!(!guard.reference().blocked(), "blocked startup checkpoint");

    let domain = if use_v2 { "awl/j2" } else { "awl/j1" };
    let root = digest(&json!([
        domain,
        digest(&source),
        checkpoint.as_ref().map(digest)
    ]));
    let book = if use_v2 {
        Engine::V2(Box::new(v2::Book::new(&source, &root, startup)?))
    } else {
        Engine::V1(Box::new(Book::new(&source, &root, startup)?))
    };
    let mut tip = Tip {
        generation: 0,
        head: root.clone(),
        book,
        last_event_time: None,
    };
    tip.check(&guard, startup)?;
    drop(source);

    let mut store = Store::open(dir, init)?;
    ensure!(!init || store.len() == 0, "nonempty initial journal");

    // Inspection observes the same fully verified prefix as resume.
    // Persisted no-ops could never have passed live admission.
    for seq in 1..=store.len() {
        let event = store.read(seq)?;
        let (candidate, result) = tip.step(&event, &guard, startup)?;
        let next = candidate.context("journal contains a no-op event")?;
        let op = event["request"]["op"]
            .as_str()
            .context("invalid journal operation")?;
        next.reply(&root, op, result)?;
        tip = *next;
    }
    tip.check(&guard, startup)?;

    if let Some(expected) = expected {
        ensure!(expected == tip.head.as_str(), "journal head mismatch");
    }
    match session {
        Session::Inspect => {
            report::emit(&tip.reply(&root, "status", tip.book.status())?)?;
            return Ok(());
        }
        Session::Serve { feed, pull } => {
            return runtime::run(root, guard, tip, store, feed, pull);
        }
        Session::Interactive => {}
    }

    // Bindings belong to this input session, never to the replayed tip.
    let mut peer: Option<String> = None;
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut line = Vec::new();

    for _ in 0..REQUEST_LIMIT {
        if !next_line(&mut input, &mut line)? {
            return Ok(());
        }

        let req = match parse_request(&line) {
            Ok(req) => req,
            Err(_) => {
                emit_error(tip.generation, "invalid_request")?;
                continue;
            }
        };

        let now = data::now()?;
        let (action, result) = match tip.dispatch(&req, peer.as_deref(), &guard, now) {
            Ok(response) => response,
            Err(error) => {
                let label = if error.is::<data::StateLimit>() {
                    "state_too_large"
                } else if error.is::<data::QueueLimit>() {
                    "queue_full"
                } else {
                    "invalid_request"
                };
                emit_error(tip.generation, label)?;
                continue;
            }
        };

        let op = req["op"].as_str().context("invalid operation")?;
        let response_tip = match &action {
            Action::Save(next, _) => next.as_ref(),
            _ => &tip,
        };
        let reply = match response_tip.reply(&root, op, result) {
            Ok(bytes) => bytes,
            Err(_) => {
                emit_error(tip.generation, "response_too_large")?;
                continue;
            }
        };

        match action {
            Action::None => {}
            Action::Bind(name) => peer = Some(name),
            Action::Save(next, event) => {
                if let Err(error) = store.append(next.generation, &event) {
                    // Publication may already have happened. Never retry,
                    // advance the in-memory tip, or serve another request.
                    emit_error(tip.generation, "store_failed")?;
                    return Err(error);
                }
                tip = *next;
            }
            Action::Stop => {
                report::emit(&reply)?;
                return Ok(());
            }
        }

        // A failed acknowledgement after publication is terminal as well.
        report::emit(&reply)?;
    }

    Ok(())
}
