use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;

use crate::crypto::{self, Keys};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub pair: String,
    pub author: String,
    pub slot: String,
    pub parent: String,
    pub kind: String,
    pub text: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub body: Body,
    pub signature: String,
}

pub type Log = BTreeMap<String, Event>;

const EVENT_LIMIT: usize = 512;

pub fn id(body: &Body) -> Result<String> {
    Ok(awl::wire::sha(&serde_json::to_vec(body)?))
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn visible(c: char) -> bool {
    !c.is_control()
        && (!c.is_whitespace() || c == ' ')
        && !matches!(
            c as u32,
            0x00ad | 0x034f | 0x0600..=0x0605 | 0x061c | 0x06dd | 0x070f
                | 0x0890..=0x0891 | 0x08e2 | 0x115f..=0x1160 | 0x17b4..=0x17b5
                | 0x180b..=0x180f | 0x200b..=0x200f | 0x202a..=0x202e
                | 0x2060..=0x206f | 0x2800 | 0x3164 | 0xfe00..=0xfe0f
                | 0xfeff | 0xffa0 | 0xfff0..=0xfffb | 0x110bd | 0x110cd
                | 0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a
                | 0xe0000..=0xe0fff
        )
}

fn sum(text: &str) -> Option<String> {
    let (left, right) = text.split_once(" + ")?;
    let a = left.parse::<i64>().ok()?;
    let b = right.parse::<i64>().ok()?;
    Some((i128::from(a) + i128::from(b)).to_string())
}

fn label(text: &str) -> bool {
    matches!(text, "ko" | "en" | "fr" | "ja" | "unknown")
}

fn number(text: &str) -> bool {
    text.parse::<i128>().is_ok_and(|n| {
        (2 * i128::from(i64::MIN)..=2 * i128::from(i64::MAX)).contains(&n) && n.to_string() == text
    })
}

fn tally_answer(text: &str) -> Option<i64> {
    let value = text.parse::<i64>().ok()?;
    (value.to_string() == text).then_some(value)
}

pub fn validate(body: &Body) -> Result<()> {
    ensure!(lower_hex(&body.pair, 64), "invalid pair");
    ensure!(lower_hex(&body.author, 128), "invalid author");
    ensure!(lower_hex(&body.slot, 32), "invalid slot");
    let text = body.text.as_str();
    ensure!(
        text.len() <= 1024 && !text.trim().is_empty() && text.chars().all(visible),
        "invalid text"
    );
    match body.kind.as_str() {
        "language" => ensure!(body.parent.is_empty(), "unexpected parent"),
        "sum" => {
            ensure!(body.parent.is_empty(), "unexpected parent");
            ensure!(sum(text).is_some(), "invalid signed integer addition");
        }
        "tally-v1" => {
            ensure!(body.parent.is_empty(), "unexpected parent");
            ensure!(
                crate::tally::parse(text).is_some(),
                "invalid tally snapshot"
            );
        }
        "brief-v1" => {
            ensure!(body.parent.is_empty(), "unexpected parent");
            ensure!(crate::brief::valid(text), "invalid brief");
        }
        "trial-v1" => {
            ensure!(body.parent.is_empty(), "unexpected parent");
            ensure!(crate::bank::valid(text), "invalid trial event");
        }
        "answer" | "correct" => {
            ensure!(lower_hex(&body.parent, 64), "invalid parent");
            let brief_response = if body.kind == "answer" {
                crate::brief::answer(text)
            } else {
                crate::brief::final_text(text)
            };
            ensure!(
                label(text) || number(text) || brief_response,
                "invalid response"
            );
        }
        _ => bail!("invalid event kind"),
    }
    Ok(())
}

fn truth(q: &Body, answer: &str) -> Option<(String, String)> {
    match q.kind.as_str() {
        "sum" => Some(("sum-v1".into(), sum(&q.text)?)),
        "brief-v1" => crate::brief::truth(&q.text, answer),
        "tally-v1" => {
            let (sender, expected) = crate::tally::parse(&q.text)?;
            let receiver = tally_answer(answer)?;
            let sender_match = sender == expected;
            let sender_delta = i128::from(expected) - i128::from(sender);
            let delta = i128::from(expected) - i128::from(receiver);
            let rule = format!(
                "tally-v1 sender={sender} sender_match={sender_match} sender_delta={sender_delta} delta={delta} delta_basis=expected-minus-guess"
            );
            Some((rule, expected.to_string()))
        }
        "language" => {
            let gold = match q.text.as_str() {
                "오늘 아침 기차는 어느 역에서 출발하나요?" => "ko",
                "Could you tell me when the next train leaves?" => "en",
                "Où puis-je acheter un billet pour le train de demain ?" => "fr",
                "明日の朝の電車は何時に出発しますか。" => "ja",
                _ => return None,
            };
            Some(("train-v1".into(), gold.to_owned()))
        }
        _ => None,
    }
}

fn follows(parent: &Body, child: &Body) -> bool {
    parent.pair == child.pair
        && parent.slot == child.slot
        && parent.author != child.author
        && match (parent.kind.as_str(), child.kind.as_str()) {
            ("language", "answer") => label(&child.text),
            ("sum", "answer") => number(&child.text),
            ("tally-v1", "answer") => tally_answer(&child.text).is_some(),
            ("brief-v1", "answer") => crate::brief::answer(&child.text),
            ("answer", "correct") if crate::brief::answer(&parent.text) => {
                crate::brief::final_text(&child.text)
                    && child.text.strip_prefix("final-") == Some(parent.text.as_str())
            }
            ("answer", "correct") => label(&child.text) || number(&child.text),
            _ => false,
        }
}

#[derive(Default, Serialize)]
struct Job<'a> {
    id: &'a str,
    mine: bool,
    kind: &'a str,
    text: &'a str,
    answer: &'a str,
    result: String,
    status: &'static str,
    proof: String,
}

#[derive(Default)]
struct View<'a> {
    jobs: Vec<Job<'a>>,
    pending: usize,
    missing_parent: bool,
    repairs: Vec<Body>,
}

// The caller has authenticated both authors and checked every body and ID.
// Derive the entire view again so late conflicts retract previous results.
fn inspect<'a>(log: &'a Log, me: &str) -> Result<View<'a>> {
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut slots: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (key, event) in log {
        let b = &event.body;
        if b.parent.is_empty() {
            *slots.entry((&b.pair, &b.slot)).or_default() += 1;
        } else {
            children.entry(&b.parent).or_default().push(key);
        }
    }

    let mut view = View::default();
    let mut visited = 0;
    for (key, event) in log {
        let q = &event.body;
        if !q.parent.is_empty() && log.contains_key(&q.parent) {
            continue;
        }

        let request = q.parent.is_empty();
        view.missing_parent |= !request;
        let mut conflict = request && slots[&(q.pair.as_str(), q.slot.as_str())] != 1;
        let mut stack = vec![key.as_str()];
        let mut chain = Vec::new();
        while let Some(current) = stack.pop() {
            visited += 1;
            chain.push(current);
            if let Some(next) = children.get(current) {
                conflict |= next.len() != 1;
                for &child in next {
                    conflict |= !follows(&log[current].body, &log[child].body);
                    stack.push(child);
                }
            }
        }

        // Account for the entire component above, including invalid children,
        // but leave trial interpretation and disputes to the bank.
        if q.kind == "trial-v1" {
            continue;
        }

        let mut job = Job {
            id: key,
            mine: q.author == me,
            kind: &q.kind,
            text: if request { &q.text } else { "" },
            status: "conflict",
            ..Job::default()
        };

        if conflict {
            view.jobs.push(job);
            continue;
        }
        if !request {
            job.status = "pending";
            view.pending += chain.len();
            view.jobs.push(job);
            continue;
        }
        if chain.len() == 1 {
            job.status = "waiting";
            view.jobs.push(job);
            continue;
        }

        let aid = chain[1];
        let answer = &log[aid].body;
        let correction = chain.get(2).copied();
        match truth(q, &answer.text) {
            None if correction.is_none() => {
                job.status = "unverified";
                job.answer = &answer.text;
            }
            Some((rule, expected)) if answer.text == expected && correction.is_none() => {
                job.status = "verified";
                job.answer = &answer.text;
                job.result = expected;
                job.proof = format!("{rule} q={key} a={aid}");
            }
            Some((rule, expected)) if answer.text != expected => {
                if let Some(cid) = correction {
                    let c = &log[cid].body;
                    if c.author == q.author && c.text == expected {
                        job.status = "corrected";
                        job.answer = &answer.text;
                        job.result = expected;
                        job.proof = format!("{rule} q={key} a={aid} c={cid}");
                    }
                } else {
                    job.status = "pending";
                    job.answer = &answer.text;
                    view.pending += 1;
                    if job.mine {
                        view.repairs.push(Body {
                            pair: q.pair.clone(),
                            author: q.author.clone(),
                            slot: q.slot.clone(),
                            parent: aid.to_owned(),
                            kind: "correct".to_owned(),
                            text: expected,
                        });
                    }
                }
            }
            // An unsupported, redundant or dishonest correction has no proof.
            _ => {}
        }
        view.jobs.push(job);
    }
    ensure!(visited == log.len(), "cyclic event references");
    Ok(view)
}

fn field<'a>(req: &'a Value, name: &str) -> Result<&'a str> {
    req.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("missing or invalid request field: {name}"))
}

pub fn fresh_slot() -> Result<String> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

const CORRECTION_RESERVE: usize = 256;
const PAYMENT_RESERVE: usize = 7;

fn within_staged(log: &Log, staged: &Log) -> bool {
    let len = log.len().saturating_add(staged.len());
    if len <= EVENT_LIMIT {
        return true;
    }
    if len > EVENT_LIMIT + CORRECTION_RESERVE + PAYMENT_RESERVE {
        return false;
    }
    let mut correct = 0usize;
    let mut paid = 0usize;
    for event in log.values().chain(staged.values()) {
        match event.body.kind.as_str() {
            "correct" => correct += 1,
            "trial-v1" if crate::bank::payment(&event.body.text) => paid += 1,
            _ => {}
        }
    }
    len - correct.min(CORRECTION_RESERVE) - paid.min(PAYMENT_RESERVE) <= EVENT_LIMIT
}

pub fn within(log: &Log) -> bool {
    within_staged(log, &Log::new())
}

fn request_reservations(view: &View<'_>) -> Result<usize> {
    ensure!(!view.missing_parent, "missing parent blocks new requests");
    let waiting = view.jobs.iter().filter(|j| j.status == "waiting").count();
    let pending = view
        .jobs
        .iter()
        .filter(|j| j.status == "pending" && !j.answer.is_empty())
        .count();
    ensure!(
        pending == view.pending && view.repairs.len() <= pending,
        "uncertain pending repair count"
    );
    // Pending includes both authors' repairs, including those queued here.
    Ok(2 * waiting + pending)
}

// New requests must leave room for both authors' future work. Answers use
// the original, separate check. Sync alone can use within_staged's overflow.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capacity {
    events: usize,
    limit: usize,
    request_reserved: Option<usize>,
    bank_reserved: usize,
    repairs: usize,
    free: usize,
    requests: usize,
    can_answer: bool,
}

impl Capacity {
    fn from_view(used: usize, bank: usize, view: &View<'_>) -> Self {
        let request_reserved = request_reservations(view).ok();
        let free = request_reserved.map_or(0, |reserved| {
            EVENT_LIMIT
                .saturating_sub(used)
                .saturating_sub(bank)
                .saturating_sub(reserved)
        });
        Self {
            events: used,
            limit: EVENT_LIMIT,
            request_reserved,
            bank_reserved: bank,
            repairs: view.repairs.len(),
            free,
            requests: free / 3,
            can_answer: used.saturating_add(view.repairs.len()).saturating_add(2) <= EVENT_LIMIT,
        }
    }

    fn room(&self, extra: usize) -> bool {
        self.request_reserved.is_some_and(|reserved| {
            self.events
                .saturating_add(self.bank_reserved)
                .saturating_add(reserved)
                .saturating_add(extra)
                <= self.limit
        })
    }
}

pub fn capacity(log: &Log, me: &str) -> Result<Capacity> {
    Ok(Capacity::from_view(
        log.len(),
        crate::bank::outstanding(log),
        &inspect(log, me)?,
    ))
}

pub fn room(log: &Log, extra: usize) -> bool {
    capacity(log, "").is_ok_and(|c| c.room(extra))
}

fn check_capacity(c: &Capacity, op: &str) -> Result<()> {
    let fits = match op {
        "send" => c.requests > 0,
        "answer" => c.can_answer,
        // Only measures ordinary space. Sync also has dedicated reserves.
        "sync" => c.events.saturating_add(c.repairs) <= EVENT_LIMIT,
        _ => bail!("invalid operation"),
    };
    ensure!(fits, "insufficient event capacity");
    Ok(())
}

#[cfg(test)]
#[test]
fn event_capacity_boundaries() {
    let check_capacity = |used: usize, op: &str, view: &View<'_>| {
        check_capacity(&Capacity::from_view(used, 0, view), op)
    };
    let mut view = View::default();
    assert!(check_capacity(509, "send", &view).is_ok());
    assert!(check_capacity(510, "send", &view).is_err());
    assert!(check_capacity(510, "answer", &view).is_ok());
    assert!(check_capacity(511, "answer", &view).is_err());
    assert!(check_capacity(512, "sync", &view).is_ok());
    assert!(check_capacity(513, "sync", &view).is_err());

    view.jobs.push(Job {
        status: "waiting",
        ..Job::default()
    });
    for mine in [true, false] {
        view.jobs.push(Job {
            mine,
            status: "pending",
            answer: "DA",
            ..Job::default()
        });
    }
    view.pending = 2;
    view.repairs.push(Body {
        pair: "0".repeat(64),
        author: "1".repeat(128),
        slot: "2".repeat(32),
        parent: "3".repeat(64),
        kind: "correct".into(),
        text: "final-DA".into(),
    });
    // One waiting job, two pending repairs, and the new three-event job.
    assert!(check_capacity(505, "send", &view).is_ok());
    assert!(check_capacity(506, "send", &view).is_err());
    assert!(check_capacity(509, "answer", &view).is_ok());
    assert!(check_capacity(510, "answer", &view).is_err());
    assert!(check_capacity(511, "sync", &view).is_ok());
    assert!(check_capacity(512, "sync", &view).is_err());

    view.pending += 1;
    assert!(check_capacity(10, "send", &view).is_err());
    assert!(check_capacity(10, "sync", &view).is_ok());
    view.pending -= 1;
    view.missing_parent = true;
    assert!(check_capacity(10, "send", &view).is_err());
    assert!(check_capacity(10, "answer", &view).is_ok());
    assert!(check_capacity(511, "sync", &view).is_ok());
}

fn answer_text(q: &Body, raw: &str) -> Result<String> {
    Ok(match q.kind.as_str() {
        "language" => {
            ensure!(label(raw), "invalid language label");
            raw.to_owned()
        }
        "sum" => {
            ensure!(raw.is_empty(), "unexpected model response");
            sum(&q.text).ok_or_else(|| anyhow::anyhow!("invalid addition"))?
        }
        "tally-v1" => {
            ensure!(
                crate::tally::parse(&q.text).is_some(),
                "invalid tally snapshot"
            );
            ensure!(tally_answer(raw).is_some(), "invalid tally answer");
            raw.to_owned()
        }
        "brief-v1" => {
            ensure!(crate::brief::valid(&q.text), "invalid brief");
            ensure!(crate::brief::answer(raw), "invalid brief answer");
            raw.to_owned()
        }
        _ => bail!("invalid request kind"),
    })
}

pub fn apply(keys: &Keys, peer: &str, log: &mut Log, req: &Value) -> Result<Value> {
    let me = keys.contact()?;
    let pair = crypto::pair(&me, peer)?;
    let op = field(req, "op")?;
    ensure!(within(log), "event limit exceeded");
    let before = inspect(log, &me)?;
    if op != "sync" {
        let c = Capacity::from_view(log.len(), crate::bank::outstanding(log), &before);
        check_capacity(&c, op)?;
    }
    let mut changes = before.repairs;

    match op {
        "sync" => {}
        "send" => {
            let kind = field(req, "kind")?;
            ensure!(
                matches!(kind, "language" | "sum" | "tally-v1" | "brief-v1"),
                "invalid request kind"
            );
            let slot = fresh_slot()?;
            ensure!(
                !log.values()
                    .any(|e| e.body.pair == pair && e.body.slot == slot),
                "slot collision"
            );
            changes.push(Body {
                pair,
                author: me.clone(),
                slot,
                parent: String::new(),
                kind: kind.to_owned(),
                text: field(req, "text")?.to_owned(),
            });
        }
        "answer" => {
            let qid = field(req, "id")?;
            ensure!(
                before
                    .jobs
                    .iter()
                    .any(|j| { j.id == qid && !j.mine && j.status == "waiting" }),
                "request is not available for answering"
            );
            let q = &log[qid].body;
            ensure!(q.author == peer && q.pair == pair, "invalid requester");
            let raw = field(req, "answer")?;
            let text = answer_text(q, raw)?;
            changes.push(Body {
                pair,
                author: me.clone(),
                slot: q.slot.clone(),
                parent: qid.to_owned(),
                kind: "answer".to_owned(),
                text,
            });
        }
        _ => bail!("invalid operation"),
    }

    append_changes(keys, peer, log, op, changes)?;
    history(log, &me)
}

fn append_changes(
    keys: &Keys,
    peer: &str,
    log: &mut Log,
    op: &str,
    changes: Vec<Body>,
) -> Result<()> {
    // Ordinary actions cannot consume the sync-only overflow allowance.
    ensure!(
        op == "sync" || log.len().saturating_add(changes.len()) <= EVENT_LIMIT,
        "event limit exceeded"
    );
    // Finish all fallible signing before changing the authenticated event set.
    let mut staged = Log::new();
    for body in changes {
        validate(&body)?;
        let key = id(&body)?;
        ensure!(
            !log.contains_key(&key) && !staged.contains_key(&key),
            "duplicate event"
        );
        staged.insert(key, keys.sign(peer, body)?);
    }
    ensure!(within_staged(log, &staged), "event limit exceeded");
    log.append(&mut staged);
    Ok(())
}

// Only called on a locked, authenticated work-only log. Recompute the exact
// signed body before checking capacity: a retry needs no new reservation.
pub(super) fn chat_write(keys: &Keys, peer: &str, log: &mut Log, req: &Value) -> Result<Value> {
    let me = keys.contact()?;
    let pair = crypto::pair(&me, peer)?;
    let before = inspect(log, &me)?;
    let mut body = Body {
        pair,
        author: me,
        slot: String::new(),
        parent: String::new(),
        kind: String::new(),
        text: String::new(),
    };
    let op = match field(req, "action")? {
        "post" => {
            let kind = field(req, "kind")?;
            ensure!(
                matches!(kind, "sum" | "tally-v1" | "brief-v1"),
                "unsupported job"
            );
            body.slot = field(req, "slot")?.to_owned();
            body.kind = kind.to_owned();
            body.text = field(req, "text")?.to_owned();
            "send"
        }
        "reply" => {
            let qid = field(req, "id")?;
            let q = &log
                .get(qid)
                .ok_or_else(|| anyhow::anyhow!("unknown request"))?
                .body;
            ensure!(q.author == peer && q.parent.is_empty(), "invalid requester");
            body.slot = q.slot.clone();
            body.parent = qid.to_owned();
            body.kind = "answer".into();
            body.text = answer_text(q, field(req, "answer")?)?;
            "answer"
        }
        _ => bail!("invalid chat write"),
    };
    validate(&body)?;
    let event = id(&body)?;
    let qid = if op == "send" { &event } else { &body.parent };
    let job = before.jobs.iter().find(|j| j.id == qid.as_str());
    let replayed = if let Some(saved) = log.get(&event) {
        ensure!(
            serde_json::to_vec(&saved.body)? == serde_json::to_vec(&body)?
                && job.is_some_and(|j| j.status != "conflict"),
            "conflicting receipt"
        );
        true
    } else {
        if op == "send" {
            ensure!(
                !log.values().any(|e| e.body.slot == body.slot),
                "slot collision"
            );
        } else {
            ensure!(
                job.is_some_and(|j| !j.mine && j.status == "waiting"),
                "unavailable request"
            );
        }
        check_capacity(&Capacity::from_view(log.len(), 0, &before), op)?;
        false
    };
    let receipt = json!({"id":qid,"event":event,"replayed":replayed});
    if !replayed {
        let mut changes = before.repairs;
        changes.push(body);
        append_changes(keys, peer, log, op, changes)?;
    }
    Ok(receipt)
}

pub fn history(log: &Log, me: &str) -> Result<Value> {
    let view = inspect(log, me)?;
    let ids: String = log.keys().map(String::as_str).collect();
    Ok(json!({
        "jobs": view.jobs,
        "pending": view.pending,
        "events": log.len(),
        "digest": awl::wire::sha(ids.as_bytes()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const JAPANESE: &str = "明日の朝の電車は何時に出発しますか。";

    fn fixture() -> Result<(Keys, Keys, Body)> {
        let a = crypto::generate()?;
        let b = crypto::generate()?;
        let author = a.contact()?;
        let q = Body {
            pair: crypto::pair(&author, &b.contact()?)?,
            author,
            slot: "1".repeat(32),
            parent: String::new(),
            kind: "language".into(),
            text: JAPANESE.into(),
        };
        Ok((a, b, q))
    }

    fn put(log: &mut Log, keys: &Keys, peer: &str, body: Body) -> Result<String> {
        validate(&body)?;
        let key = id(&body)?;
        let event = keys.sign(peer, body)?;
        crypto::verify(&keys.contact()?, peer, &event)?;
        log.entry(key.clone()).or_insert(event);
        Ok(key)
    }

    fn reply(q: &Body, author: &str, parent: &str, kind: &str, text: &str) -> Body {
        Body {
            author: author.into(),
            parent: parent.into(),
            kind: kind.into(),
            text: text.into(),
            ..q.clone()
        }
    }

    #[test]
    fn semantic_conflict_holds_both_versions() -> Result<()> {
        let (a, b, q) = fixture()?;
        let peer = b.contact()?;
        let mut log = Log::new();
        put(&mut log, &a, &peer, q.clone())?;
        put(
            &mut log,
            &a,
            &peer,
            Body {
                kind: "sum".into(),
                text: "13 + -2".into(),
                ..q
            },
        )?;
        let out = apply(&a, &peer, &mut log, &json!({"op":"sync"}))?;
        let jobs = out["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), 2);
        assert!(
            jobs.iter()
                .all(|j| j["status"] == "conflict" && j["proof"] == "")
        );
        Ok(())
    }

    #[test]
    fn late_answer_retracts_correction_and_preserves_events() -> Result<()> {
        let (a, b, q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        let mut log = Log::new();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        let aid = put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", "ko"))?;
        let sync = json!({"op":"sync"});
        let local = history(&log, &me)?;
        assert_eq!(local["jobs"][0]["status"], "pending");
        assert_eq!(local["jobs"][0]["answer"], "ko");
        assert_eq!(local["events"], 2);
        assert_eq!(log.len(), 2);
        let first = apply(&a, &peer, &mut log, &sync)?;
        let job = &first["jobs"][0];
        assert_eq!(job["status"], "corrected");
        assert_eq!(job["answer"], "ko");
        assert_eq!(job["result"], "ja");
        assert!(job["proof"].as_str().unwrap().contains(&aid));
        assert_eq!(log.len(), 3);
        put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", "ja"))?;
        let out = apply(&a, &peer, &mut log, &sync)?;
        assert_eq!(out["jobs"][0]["status"], "conflict");
        assert_eq!(out["jobs"][0]["result"], "");
        assert_eq!(out["jobs"][0]["proof"], "");
        assert_eq!(log.len(), 4);
        let mut reversed: Log = log
            .iter()
            .rev()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(apply(&a, &peer, &mut reversed, &sync)?, out);
        Ok(())
    }

    #[test]
    fn malformed_roles_and_dishonest_corrections_are_held() -> Result<()> {
        let (a, b, q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        let mut log = Log::new();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        let mut bad = log.clone();
        put(&mut bad, &a, &peer, reply(&q, &me, &qid, "answer", "ja"))?;
        assert_eq!(inspect(&bad, &me)?.jobs[0].status, "conflict");

        let aid = put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", "en"))?;
        let mut wrong_role = log.clone();
        put(
            &mut wrong_role,
            &b,
            &me,
            reply(&q, &peer, &aid, "correct", "ja"),
        )?;
        assert_eq!(inspect(&wrong_role, &me)?.jobs[0].status, "conflict");
        put(&mut log, &a, &peer, reply(&q, &me, &aid, "correct", "fr"))?;
        let out = apply(&a, &peer, &mut log, &json!({"op":"sync"}))?;
        assert_eq!(out["jobs"][0]["status"], "conflict");
        assert_eq!(out["jobs"][0]["result"], "");
        Ok(())
    }

    #[test]
    fn unknown_truth_never_promotes_a_model_label() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        q.text = "A different sentence.".into();
        let mut log = Log::new();
        let qid = put(&mut log, &a, &b.contact()?, q)?;
        let bad = json!({"op":"answer","id":qid,"answer":"en\n"});
        assert!(apply(&b, &a.contact()?, &mut log, &bad).is_err());
        assert_eq!(log.len(), 1);
        let req = json!({"op":"answer","id":qid,"answer":"en"});
        let out = apply(&b, &a.contact()?, &mut log, &req)?;
        assert_eq!(out["jobs"][0]["status"], "unverified");
        assert_eq!(out["jobs"][0]["answer"], "en");
        assert_eq!(out["jobs"][0]["proof"], "");
        assert_eq!(out["jobs"][0]["result"], "");
        assert!(apply(&b, &a.contact()?, &mut log, &req).is_err());
        assert_eq!(log.len(), 2);
        Ok(())
    }

    #[test]
    fn missing_parent_then_deduplicated_sync() -> Result<()> {
        let (a, b, q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        let mut log = Log::new();
        let qid = id(&q)?;
        let answer = reply(&q, &peer, &qid, "answer", "fr");
        put(&mut log, &b, &me, answer.clone())?;
        put(&mut log, &b, &me, answer)?;
        let sync = json!({"op":"sync"});
        let pending = apply(&a, &peer, &mut log, &sync)?;
        assert_eq!(pending["pending"], 1);
        assert_eq!(pending["events"], 1);
        put(&mut log, &a, &peer, q)?;
        let first = apply(&a, &peer, &mut log, &sync)?;
        assert_eq!(first["events"], 3);
        assert_eq!(first["pending"], 0);
        assert_eq!(apply(&a, &peer, &mut log, &sync)?, first);
        Ok(())
    }

    #[test]
    fn strict_text_and_integer_boundaries() -> Result<()> {
        let (_, _, mut q) = fixture()?;
        for hidden in ['\0', '\n', '\u{200b}', '\u{202e}', '\u{2066}', '\u{feff}'] {
            q.text = format!("a{hidden}b");
            assert!(validate(&q).is_err());
        }
        assert_eq!(sum("13 + -2").as_deref(), Some("11"));
        assert_eq!(
            sum("9223372036854775807 + 9223372036854775807").as_deref(),
            Some("18446744073709551614")
        );
        assert_eq!(
            sum("-9223372036854775808 + -9223372036854775808").as_deref(),
            Some("-18446744073709551616")
        );
        assert!(sum("9223372036854775808 + 0").is_none());
        assert!(sum("1 + 2 + 3").is_none());
        Ok(())
    }

    #[test]
    fn tally_same_wrong_guesses_require_one_signed_correction() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        q.kind = "tally-v1".into();
        q.text = "9|bolt 개 2 1:7 2:-2".into();
        let mut log = Log::new();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        let req = json!({"op":"answer","id":qid,"answer":"9"});
        let pending = apply(&b, &me, &mut log, &req)?;
        assert_eq!(pending["jobs"][0]["status"], "pending");
        assert_eq!(pending["jobs"][0]["result"], "");
        assert_eq!(pending["jobs"][0]["proof"], "");
        assert_eq!(pending["pending"], 1);
        assert_eq!(log.len(), 2);
        let aid = id(&reply(&q, &peer, &qid, "answer", "9"))?;
        assert!(log.contains_key(&aid));
        let sync = json!({"op":"sync"});
        assert_eq!(apply(&b, &me, &mut log, &sync)?, pending);
        let out = apply(&a, &peer, &mut log, &sync)?;
        let job = &out["jobs"][0];
        assert_eq!(job["status"], "corrected");
        assert_eq!(job["text"], q.text.as_str());
        assert_eq!(job["answer"], "9");
        assert_eq!(job["result"], "5");
        assert_eq!(out["pending"], 0);
        let cid = id(&reply(&q, &me, &aid, "correct", "5"))?;
        crypto::verify(&me, &peer, &log[&cid])?;
        assert_eq!(log[&qid].body.text, q.text);
        let proof = job["proof"].as_str().unwrap();
        for part in [
            "tally-v1",
            "sender=9",
            "sender_match=false",
            "sender_delta=-4",
            "delta=-4",
        ] {
            assert!(proof.split_whitespace().any(|token| token == part));
        }
        assert!(proof.contains(&format!("q={qid} a={aid} c={cid}")));
        assert_eq!(apply(&a, &peer, &mut log, &sync)?, out);
        assert_eq!(history(&log, &peer)?["jobs"][0]["status"], "corrected");
        assert_eq!(log.len(), 3);
        Ok(())
    }

    #[test]
    fn tally_differing_guesses_and_correct_receiver_need_no_correction() -> Result<()> {
        let (a, b, _) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        let mut log = Log::new();
        let text = "-9223372036854775808|build byte 2 1:12 2:30";
        let send = json!({"op":"send","kind":"tally-v1","text":text});
        let sent = apply(&a, &peer, &mut log, &send)?;
        let qid = sent["jobs"][0]["id"].as_str().unwrap();
        assert_eq!(sent["jobs"][0]["status"], "waiting");
        assert_eq!(log[qid].body.text, text);
        crypto::verify(&me, &peer, &log[qid])?;
        let req = json!({"op":"answer","id":qid,"answer":"42"});
        let out = apply(&b, &me, &mut log, &req)?;
        let job = &out["jobs"][0];
        assert_eq!(job["status"], "verified");
        assert_eq!(job["text"], text);
        assert_eq!(job["answer"], "42");
        assert_eq!(job["result"], "42");
        let proof = job["proof"].as_str().unwrap();
        for part in [
            "tally-v1",
            "sender=-9223372036854775808",
            "sender_match=false",
            "sender_delta=9223372036854775850",
            "delta=0",
        ] {
            assert!(proof.split_whitespace().any(|token| token == part));
        }
        let synced = apply(&a, &peer, &mut log, &json!({"op":"sync"}))?;
        assert_eq!(synced["jobs"][0]["status"], "verified");
        assert_eq!(synced["jobs"][0]["proof"], job["proof"]);
        assert_eq!(log.len(), 2);
        Ok(())
    }

    #[test]
    fn tally_rejects_invalid_requests_and_noncanonical_or_out_of_range_answers() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        let mut log = Log::new();
        for text in [
            "1|bolt 개 2 1:1",
            "1||bolt 개 1 1:1",
            "1|bolt byte 1 1:-1",
            "01|bolt 개 1 1:1",
        ] {
            let send = json!({"op":"send","kind":"tally-v1","text":text});
            assert!(apply(&a, &peer, &mut log, &send).is_err());
            assert!(log.is_empty());
        }
        q.kind = "tally-v1".into();
        q.text = "1|bolt 개 1 1:1".into();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        for raw in [
            "",
            "unknown",
            "ko",
            "+1",
            "01",
            "-0",
            " 1",
            "1 ",
            "1\n",
            "1|1",
            "9223372036854775808",
            "-9223372036854775809",
        ] {
            let req = json!({"op":"answer","id":qid,"answer":raw});
            assert!(apply(&b, &me, &mut log, &req).is_err());
            assert_eq!(log.len(), 1);
            assert_eq!(inspect(&log, &me)?.jobs[0].status, "waiting");
        }
        for raw in ["ko", "9223372036854775808", "-9223372036854775809"] {
            let mut imported = log.clone();
            put(
                &mut imported,
                &b,
                &me,
                reply(&q, &peer, &qid, "answer", raw),
            )?;
            let view = inspect(&imported, &me)?;
            assert_eq!(view.jobs[0].status, "conflict");
            assert!(view.jobs[0].proof.is_empty());
            assert!(view.repairs.is_empty());
        }
        for raw in ["0", "-9223372036854775808", "9223372036854775807"] {
            let mut valid = log.clone();
            let req = json!({"op":"answer","id":qid,"answer":raw});
            let out = apply(&b, &me, &mut valid, &req)?;
            assert_eq!(out["jobs"][0]["answer"], raw);
            assert_eq!(out["jobs"][0]["status"], "pending");
        }
        Ok(())
    }

    #[test]
    fn tally_forged_dishonest_and_redundant_corrections_are_rejected() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        q.kind = "tally-v1".into();
        q.text = "5|bolt g 2 1:7 2:-2".into();
        let mut log = Log::new();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        let mut redundant = log.clone();
        let aid = put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", "8"))?;
        let mut wrong_role = log.clone();
        put(
            &mut wrong_role,
            &b,
            &me,
            reply(&q, &peer, &aid, "correct", "5"),
        )?;
        let mut dishonest = log.clone();
        put(
            &mut dishonest,
            &a,
            &peer,
            reply(&q, &me, &aid, "correct", "8"),
        )?;
        let good_aid = put(
            &mut redundant,
            &b,
            &me,
            reply(&q, &peer, &qid, "answer", "5"),
        )?;
        put(
            &mut redundant,
            &a,
            &peer,
            reply(&q, &me, &good_aid, "correct", "5"),
        )?;
        for mut bad in [wrong_role, dishonest, redundant] {
            let out = apply(&a, &peer, &mut bad, &json!({"op":"sync"}))?;
            assert_eq!(out["jobs"][0]["status"], "conflict");
            assert_eq!(out["jobs"][0]["proof"], "");
            assert_eq!(out["jobs"][0]["result"], "");
            assert_eq!(bad.len(), 3);
        }
        let cid = put(&mut log, &a, &peer, reply(&q, &me, &aid, "correct", "5"))?;
        let mut forged = log[&cid].clone();
        forged.body.text = "8".into();
        assert_ne!(id(&forged.body)?, cid);
        assert!(crypto::verify(&me, &peer, &forged).is_err());
        let view = inspect(&log, &me)?;
        assert_eq!(view.jobs[0].status, "corrected");
        assert!(view.jobs[0].proof.contains("sender_match=true"));
        assert!(
            view.jobs[0]
                .proof
                .split_whitespace()
                .any(|token| token == "delta=-3")
        );
        Ok(())
    }

    #[test]
    fn tally_late_conflicting_request_retracts_correction_for_both_authors() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        q.kind = "tally-v1".into();
        q.text = "9|bolt 개 2 1:7 2:-2".into();
        let mut log = Log::new();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", "9"))?;
        let sync = json!({"op":"sync"});
        let first = apply(&a, &peer, &mut log, &sync)?;
        assert_eq!(first["jobs"][0]["status"], "corrected");
        assert_eq!(log.len(), 3);
        for (keys, other, author) in [
            (&a, peer.as_str(), me.as_str()),
            (&b, me.as_str(), peer.as_str()),
        ] {
            let mut merged = log.clone();
            let late = Body {
                author: author.into(),
                text: "6|bolt 개 2 1:8 2:-2".into(),
                ..q.clone()
            };
            put(&mut merged, keys, other, late)?;
            for (local, remote) in [(&a, peer.as_str()), (&b, me.as_str())] {
                let out = apply(local, remote, &mut merged, &sync)?;
                let jobs = out["jobs"].as_array().unwrap();
                assert_eq!(jobs.len(), 2);
                assert!(
                    jobs.iter().all(|j| j["status"] == "conflict"
                        && j["proof"] == ""
                        && j["result"] == "")
                );
                assert_eq!(merged.len(), 4);
                assert_eq!(apply(local, remote, &mut merged, &sync)?, out);
            }
        }
        Ok(())
    }

    #[test]
    fn language_utf8_boundary_accepts_1024_and_rejects_1025_bytes() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        let peer = b.contact()?;
        let mut log = Log::new();
        q.text = format!("{}x", "가".repeat(341));
        assert_eq!(q.text.len(), 1024);
        validate(&q)?;
        let send = json!({"op":"send","kind":"language","text":q.text});
        let sent = apply(&a, &peer, &mut log, &send)?;
        assert_eq!(sent["jobs"][0]["text"], q.text.as_str());
        assert_eq!(log.len(), 1);
        q.text.push('y');
        assert_eq!(q.text.len(), 1025);
        assert!(validate(&q).is_err());
        let oversized = json!({"op":"send","kind":"language","text":q.text});
        assert!(apply(&a, &peer, &mut log, &oversized).is_err());
        assert_eq!(history(&log, &a.contact()?)?, sent);
        Ok(())
    }

    #[test]
    fn brief_signed_repair_converges_and_late_fork_retracts_it() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        q.kind = "brief-v1".into();
        q.text = "AB|3|인수인계|A:-:기존 절차|B:-:담당자 확인|C:-:참고 자료|D:A:새 절차|E:C:새 참고 자료".into();
        let mut log = Log::new();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        let sync = json!({"op":"sync"});
        let req = json!({"op":"answer","id":qid,"answer":"BD"});
        let pending = apply(&b, &me, &mut log, &req)?;
        assert_eq!(pending["jobs"][0]["status"], "pending");
        assert_eq!(pending["jobs"][0]["result"], "");
        assert_eq!(log.len(), 2);
        let aid = id(&reply(&q, &peer, &qid, "answer", "BD"))?;
        let cid = id(&reply(&q, &me, &aid, "correct", "final-BD"))?;
        let out = apply(&a, &peer, &mut log, &sync)?;
        let job = &out["jobs"][0];
        assert_eq!(job["status"], "corrected");
        assert_eq!(job["text"], q.text.as_str());
        assert_eq!(job["answer"], "BD");
        assert_eq!(job["result"], "final-BD");
        assert!(job["proof"].as_str().unwrap().contains("brief-v1"));
        assert_eq!(log.len(), 3);
        crypto::verify(&me, &peer, &log[&qid])?;
        crypto::verify(&peer, &me, &log[&aid])?;
        crypto::verify(&me, &peer, &log[&cid])?;
        let other = apply(&b, &me, &mut log, &sync)?;
        for field in ["status", "text", "answer", "result", "proof"] {
            assert_eq!(other["jobs"][0][field], job[field]);
        }
        assert_eq!(apply(&a, &peer, &mut log, &sync)?, out);
        assert_eq!(log.len(), 3);
        let fork = put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", "DB"))?;
        for (keys, contact) in [(&a, &peer), (&b, &me)] {
            let held = apply(keys, contact, &mut log, &sync)?;
            assert_eq!(held["jobs"][0]["status"], "conflict");
            assert_eq!(held["jobs"][0]["proof"], "");
            assert_eq!(held["jobs"][0]["result"], "");
        }
        assert_eq!(log.len(), 4);
        assert!([qid, aid, cid, fork].iter().all(|k| log.contains_key(k)));
        Ok(())
    }

    #[test]
    fn brief_rejects_forged_correction_and_preserves_unverified_drafts() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        q.kind = "brief-v1".into();
        q.text = "AB|3|첫 업무|A:-:접속|B:-:확인|C:-:참고|D:A:재접속".into();
        let sync = json!({"op":"sync"});
        for choice in ["HOLD", "AB", "DC", "DH", "DD"] {
            let mut log = Log::new();
            let qid = put(&mut log, &a, &peer, q.clone())?;
            put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", choice))?;
            let out = apply(&a, &peer, &mut log, &sync)?;
            let job = &out["jobs"][0];
            assert_eq!(job["status"], "unverified", "{choice}");
            assert_eq!(job["text"], q.text.as_str());
            assert_eq!(job["answer"], choice);
            assert_eq!(log.len(), 2);
        }
        let mut log = Log::new();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        let aid = put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", "DB"))?;
        let bad = put(
            &mut log,
            &a,
            &peer,
            reply(&q, &me, &aid, "correct", "final-BD"),
        )?;
        let held = apply(&a, &peer, &mut log, &sync)?;
        assert_eq!(held["jobs"][0]["status"], "conflict");
        assert_eq!(held["jobs"][0]["proof"], "");
        assert_eq!(log.len(), 3);
        let mut forged = log.remove(&bad).unwrap();
        forged.body.text = "final-DB".into();
        assert!(crypto::verify(&me, &peer, &forged).is_err());
        q.text = "AB|3|첫 업무|A:-:접속|B:-:확인|C:-:참고|D:C:추가 참고".into();
        let mut log = Log::new();
        let qid = put(&mut log, &a, &peer, q.clone())?;
        put(&mut log, &b, &me, reply(&q, &peer, &qid, "answer", "BA"))?;
        let out = apply(&a, &peer, &mut log, &sync)?;
        assert_eq!(out["jobs"][0]["status"], "verified");
        assert_eq!(out["jobs"][0]["answer"], "BA");
        assert_eq!(log.len(), 2);
        Ok(())
    }

    #[test]
    fn brief_capacity_reserves_waiting_and_remote_repairs_without_mutation() -> Result<()> {
        let (a, b, mut q) = fixture()?;
        let me = a.contact()?;
        let peer = b.contact()?;
        let mut log = Log::new();
        q.kind = "sum".into();
        q.text = "13 + -2".into();
        for n in 1..=252 {
            q.slot = format!("{n:032x}");
            let key = put(&mut log, &a, &peer, q.clone())?;
            put(&mut log, &b, &me, reply(&q, &peer, &key, "answer", "11"))?;
        }
        q.kind = "brief-v1".into();
        q.text = "AB|3|업무|A:-:이전|B:-:확인|C:-:참고|D:A:최신".into();
        let sync = json!({"op":"sync"});
        let send = json!({"op":"send","kind":q.kind,"text":q.text});
        q.slot = format!("{:032x}", 253);
        let key = put(&mut log, &a, &peer, q.clone())?;
        put(&mut log, &b, &me, reply(&q, &peer, &key, "answer", "DB"))?;
        apply(&a, &peer, &mut log, &sync)?;
        assert_eq!(log.len(), 507);
        q.slot = format!("{:032x}", 254);
        let key = put(&mut log, &a, &peer, q.clone())?;
        let before = serde_json::to_value(&log)?;
        assert!(apply(&a, &peer, &mut log, &send).is_err());
        assert_eq!(serde_json::to_value(&log)?, before);
        let req = json!({"op":"answer","id":key,"answer":"DB"});
        apply(&b, &me, &mut log, &req)?;
        assert_eq!(log.len(), 509);
        let before = serde_json::to_value(&log)?;
        assert!(apply(&b, &me, &mut log, &send).is_err());
        assert_eq!(serde_json::to_value(&log)?, before);
        apply(&a, &peer, &mut log, &sync)?;
        assert_eq!(log.len(), 510);
        q.slot = format!("{:032x}", 255);
        let key = put(&mut log, &a, &peer, q.clone())?;
        let before = serde_json::to_value(&log)?;
        let req = json!({"op":"answer","id":key,"answer":"DB"});
        assert!(apply(&b, &me, &mut log, &req).is_err());
        assert_eq!(serde_json::to_value(&log)?, before);
        assert_eq!(log.len(), 511);
        let c = capacity(&log, &peer)?;
        assert_eq!(
            (c.requests, c.can_answer, c.request_reserved),
            (0, false, Some(2))
        );
        let mut overcommitted: Log = serde_json::from_value(before.clone())?;
        put(
            &mut overcommitted,
            &b,
            &me,
            reply(&q, &peer, &key, "answer", "DB"),
        )?;
        assert_eq!(overcommitted.len(), 512);
        let c = capacity(&overcommitted, &me)?;
        assert_eq!((c.free, c.repairs, c.can_answer), (0, 1, false));
        let converged = apply(&a, &peer, &mut overcommitted, &sync)?;
        assert_eq!(overcommitted.len(), 513);
        let c = capacity(&overcommitted, &me)?;
        assert_eq!((c.free, c.repairs, c.can_answer), (0, 0, false));
        assert!(within(&overcommitted));
        assert_eq!(converged["pending"], 0);
        assert!(
            converged["jobs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|job| { job["id"] == key.as_str() && job["status"] == "corrected" })
        );
        let full_after = serde_json::to_value(&overcommitted)?;
        let mut replayed: Log = serde_json::from_value(full_after.clone())?;
        for _ in 0..2 {
            let worker = apply(&b, &me, &mut replayed, &sync)?;
            let payer = apply(&a, &peer, &mut replayed, &sync)?;
            assert_eq!(worker["digest"], converged["digest"]);
            assert_eq!(payer, converged);
            assert_eq!(serde_json::to_value(&replayed)?, full_after);
        }
        assert!(apply(&a, &peer, &mut replayed, &send).is_err());
        assert_eq!(serde_json::to_value(&replayed)?, full_after);
        assert_eq!(serde_json::to_value(&log)?, before);
        put(&mut log, &b, &me, reply(&q, &peer, &key, "answer", "HOLD"))?;
        assert_eq!(log.len(), 512);
        let full = serde_json::to_value(&log)?;
        apply(&a, &peer, &mut log, &sync)?;
        apply(&b, &me, &mut log, &sync)?;
        assert_eq!(serde_json::to_value(&log)?, full);
        Ok(())
    }
}
