use super::state;
use anyhow::{Context, Result, bail, ensure};
use awl::wire;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

const HELD_LIMIT: usize = 16;
const PER_SENDER_LIMIT: usize = 4;
const MAX_GAP: u64 = 64;

pub(crate) enum Admission {
    Ordinary,
    Duplicate(&'static str),
    Wait(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Confirmed,
    Pending,
}

#[derive(Clone, Copy)]
enum Kind<'a> {
    Human,
    Register(&'a str),
    Revoke(&'a str),
    Claim(&'a str, &'a str),
    Attest(&'a str),
    Transfer,
}

#[derive(Clone, Copy)]
enum Status {
    Ready,
    Wait(&'static str),
    Quarantine,
    Capacity,
    Removed,
}

type Slot<'a> = (&'a str, u64);

struct Record<'a> {
    raw: &'a Value,
    id: String,
    slot: Slot<'a>,
    kind: Kind<'a>,
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("invalid string field {key}"))
}

impl<'a> Record<'a> {
    fn decode(raw: &'a Value) -> Result<Self> {
        let body = raw.get("body").context("missing record body")?;
        let payload = body.get("payload").context("missing record payload")?;
        let sender = text(body, "sender")?;
        let nonce = body["nonce"].as_u64().context("invalid sender nonce")?;
        let fee = body["fee"].as_u64().context("invalid record fee")?;

        let kind = match text(body, "type")? {
            "HUMAN_REGISTER" => Kind::Human,
            "AI_REGISTER" => {
                ensure!(fee == 5, "incorrect registration fee");
                let agent = text(payload, "agent_address")?;
                ensure!(agent != sender, "owner cannot register itself as agent");
                Kind::Register(agent)
            }
            "AI_REVOKE" => Kind::Revoke(text(payload, "agent_address")?),
            "WORK_CLAIM" => {
                ensure!(fee == 1, "incorrect claim fee");
                Kind::Claim(
                    text(payload, "commitment_scheme")?,
                    text(payload, "output_commit")?,
                )
            }
            "ATTEST" => {
                ensure!(fee == 1, "incorrect attestation fee");
                Kind::Attest(text(payload, "work_id")?)
            }
            "TRANSFER" => Kind::Transfer,
            _ => bail!("unknown record type"),
        };

        Ok(Self {
            raw,
            id: wire::id(raw),
            slot: (sender, nonce),
            kind,
        })
    }

    fn signed(base: &Value, raw: &'a Value) -> Result<Self> {
        let meta = &base["history"]["ledger"];
        let chain = text(meta, "chain_id")?;
        let genesis = text(meta, "genesis")?;
        ensure!(
            wire::record_form(raw, chain, genesis),
            "invalid record form"
        );
        ensure!(wire::signatures(raw), "invalid record signatures");
        Self::decode(raw)
    }

    fn holdable(&self) -> bool {
        matches!(
            self.kind,
            Kind::Register(_) | Kind::Claim(..) | Kind::Attest(_)
        )
    }
}

#[derive(Default)]
struct Index<'a> {
    next: HashMap<&'a str, u64>,
    slots: HashMap<Slot<'a>, (&'a Value, Stage)>,
    ids: HashMap<String, (&'a str, Kind<'a>, Stage)>,
    // Humans own themselves. Pending registrations reserve an address
    // without satisfying a previous-block prerequisite.
    owners: HashMap<&'a str, (&'a str, Stage)>,
    revoked: HashMap<&'a str, Stage>,
    outputs: HashSet<(&'a str, &'a str, &'a str)>,
    attests: HashSet<(&'a str, &'a str)>,
}

impl<'a> Index<'a> {
    fn build(base: &'a Value) -> Result<Self> {
        let mut index = Self::default();
        let blocks = base["history"]["blocks"]
            .as_array()
            .context("invalid block list")?;

        // The caller has already validated v1 history and pending.
        for block in blocks.iter().skip(1) {
            let transactions = block["transactions"]
                .as_array()
                .context("invalid transactions")?;
            for raw in transactions.iter().skip(1) {
                index.add(&Record::decode(raw)?, Stage::Confirmed)?;
            }
        }

        for raw in base["pending"].as_array().context("invalid pending list")? {
            index.add(&Record::decode(raw)?, Stage::Pending)?;
        }
        Ok(index)
    }

    fn nonce(&self, sender: &str) -> u64 {
        self.next.get(sender).copied().unwrap_or(0)
    }

    fn add(&mut self, record: &Record<'a>, stage: Stage) -> Result<()> {
        let (sender, nonce) = record.slot;
        ensure!(nonce == self.nonce(sender), "inconsistent sender nonce");
        let next = nonce.checked_add(1).context("nonce overflow")?;
        ensure!(
            self.slots
                .insert(record.slot, (record.raw, stage))
                .is_none(),
            "duplicate sender slot"
        );
        ensure!(
            self.ids
                .insert(record.id.clone(), (sender, record.kind, stage))
                .is_none(),
            "duplicate record identifier"
        );
        self.next.insert(sender, next);

        match record.kind {
            Kind::Human => {
                self.owners.insert(sender, (sender, stage));
            }
            Kind::Register(agent) => {
                self.owners.insert(agent, (sender, stage));
            }
            Kind::Revoke(agent) => {
                ensure!(
                    self.owners.get(agent) == Some(&(sender, Stage::Confirmed)),
                    "invalid revocation owner"
                );
                self.revoked.insert(agent, stage);
            }
            Kind::Claim(scheme, output) => {
                self.outputs.insert((sender, scheme, output));
            }
            Kind::Attest(work) => {
                self.attests.insert((sender, work));
            }
            Kind::Transfer => {}
        }
        Ok(())
    }

    fn same_body(&self, record: &Record<'_>) -> Result<bool> {
        let same = self
            .slots
            .get(&record.slot)
            .is_some_and(|(raw, _)| raw["body"] == record.raw["body"]);
        ensure!(
            same == self.ids.contains_key(&record.id),
            "record identifier collision"
        );
        Ok(same)
    }

    fn classify(&self, record: &Record<'_>) -> Status {
        let (sender, nonce) = record.slot;
        let next = self.nonce(sender);
        if nonce < next {
            return Status::Quarantine;
        }

        let owner = self.owners.get(sender).copied();
        let mut missing_work = false;

        match record.kind {
            Kind::Register(agent) => {
                if self.owners.contains_key(agent)
                    || owner.is_some_and(|(address, _)| address != sender)
                {
                    return Status::Quarantine;
                }
            }
            Kind::Claim(scheme, output) => {
                if owner.is_some_and(|(address, _)| address == sender)
                    || self.outputs.contains(&(sender, scheme, output))
                {
                    return Status::Quarantine;
                }
            }
            Kind::Attest(work) => {
                if self.attests.contains(&(sender, work)) {
                    return Status::Quarantine;
                }
                match self.ids.get(work) {
                    Some(&(author, Kind::Claim(..), stage)) if author != sender => {
                        missing_work = stage != Stage::Confirmed;
                    }
                    Some(_) => return Status::Quarantine,
                    None => missing_work = true,
                }
            }
            _ => return Status::Quarantine,
        }

        if matches!(record.kind, Kind::Claim(..) | Kind::Attest(_)) {
            match self.revoked.get(sender) {
                Some(Stage::Confirmed) => return Status::Quarantine,
                Some(Stage::Pending) => return Status::Wait("revocation_pending"),
                None => {}
            }
        }

        if nonce > next {
            return Status::Wait("nonce_gap");
        }
        if !matches!(owner, Some((_, Stage::Confirmed))) {
            return Status::Wait("registration");
        }
        if missing_work {
            return Status::Wait("work");
        }
        Status::Ready
    }
}

pub(crate) fn terminal(base: &Value, raw: &Value) -> Result<bool> {
    let record = Record::signed(base, raw)?;
    let index = Index::build(base)?;
    Ok(matches!(index.classify(&record), Status::Quarantine))
}

fn checked_held<'a>(base: &Value, held: &'a [Value], index: &Index<'_>) -> Result<Vec<Record<'a>>> {
    ensure!(held.len() <= HELD_LIMIT, "held capacity exceeded");

    // Authenticate every retained record before comparing identities.
    let records = held
        .iter()
        .map(|raw| Record::signed(base, raw))
        .collect::<Result<Vec<_>>>()?;

    let mut ids = HashSet::new();
    let mut slots = HashSet::new();
    let mut counts = HashMap::<&str, usize>::new();

    for record in &records {
        ensure!(record.holdable(), "ineligible held record");
        ensure!(ids.insert(record.id.as_str()), "duplicate held identifier");
        ensure!(slots.insert(record.slot), "duplicate held sender slot");

        let (sender, nonce) = record.slot;
        let count = counts.entry(sender).or_default();
        *count += 1;
        ensure!(*count <= PER_SENDER_LIMIT, "held sender capacity exceeded");
        ensure!(
            nonce.saturating_sub(index.nonce(sender)) <= MAX_GAP,
            "held nonce gap exceeded"
        );

        index.same_body(record)?;
        ensure!(
            !matches!(index.slots.get(&record.slot), Some((_, Stage::Pending))),
            "held sender slot already pending"
        );
    }
    Ok(records)
}

pub(crate) fn admission(
    base: &Value,
    held: &[Value],
    incoming: &Value,
    allow_hold: bool,
    occupied: Option<bool>,
) -> Result<Admission> {
    let record = Record::signed(base, incoming)?;
    let index = Index::build(base)?;
    let records = checked_held(base, held, &index)?;
    let ordinary_duplicate = index.same_body(&record)?;
    let mut held_duplicate = None;
    let mut held_occupied = false;
    let mut sender_count = 0;

    for other in &records {
        let same = other.raw["body"] == record.raw["body"];
        ensure!(
            same == (other.id == record.id),
            "record identifier collision"
        );
        if same {
            held_duplicate = Some(if other.raw == incoming {
                "held_exact"
            } else {
                "held_equivalent"
            });
        }
        held_occupied |= other.slot == record.slot;
        if other.slot.0 == record.slot.0 {
            sender_count += 1;
        }
    }

    // A superseded held body and the body that consumed its slot must
    // remain independently recognizable on resubmission.
    if let Some(outcome) = held_duplicate {
        return Ok(Admission::Duplicate(outcome));
    }
    if ordinary_duplicate {
        return Ok(Admission::Ordinary);
    }
    ensure!(
        !held_occupied && !index.slots.contains_key(&record.slot),
        "conflicting sender and nonce"
    );

    if !record.holdable() {
        return Ok(Admission::Ordinary);
    }

    let (sender, nonce) = record.slot;
    ensure!(
        nonce.saturating_sub(index.nonce(sender)) <= MAX_GAP,
        "nonce gap exceeded"
    );

    match index.classify(&record) {
        Status::Ready => Ok(Admission::Ordinary),
        Status::Wait(reason) => {
            ensure!(allow_hold, "record is not ready");
            ensure!(
                occupied.is_none() || (occupied == Some(true) && reason == "nonce_gap"),
                "invalid archived slot correction"
            );
            ensure!(
                records.len() < HELD_LIMIT,
                super::data::QueueLimit("held capacity exceeded")
            );
            ensure!(
                sender_count < PER_SENDER_LIMIT,
                super::data::QueueLimit("held sender capacity exceeded")
            );
            Ok(Admission::Wait(reason))
        }
        _ => bail!("invalid held record"),
    }
}

#[allow(dead_code, reason = "shared with v2, unused by the legacy peer")]
pub(crate) fn holdable(raw: &Value) -> Result<bool> {
    Ok(Record::decode(raw)?.holdable())
}

#[derive(Clone, Copy)]
enum Replay {
    Batch,
    Individual,
    #[allow(dead_code, reason = "shared with v2, unused by the legacy peer")]
    Reorg,
}

struct Plan {
    candidate: Option<Value>,
    promoted: Vec<String>,
    statuses: Vec<Status>,
}

fn plan<'a>(
    base: &'a Value,
    records: &[Record<'a>],
    mut index: Index<'a>,
    now: u64,
    replay: Replay,
) -> Result<Plan> {
    let mut candidate = None;
    let mut promoted = Vec::new();
    let mut statuses = vec![Status::Ready; records.len()];

    for (record, status) in records.iter().zip(&mut statuses) {
        if index.same_body(record)? {
            *status = Status::Removed;
        } else if index.slots.contains_key(&record.slot) {
            *status = Status::Quarantine;
        }
    }

    loop {
        let before = promoted.len();
        for (record, status) in records.iter().zip(&mut statuses) {
            if matches!(
                *status,
                Status::Removed | Status::Quarantine | Status::Capacity
            ) {
                continue;
            }

            *status = index.classify(record);
            if !matches!(*status, Status::Ready) {
                continue;
            }

            let trial = candidate.get_or_insert_with(|| base.clone());
            let pending = trial["pending"]
                .as_array_mut()
                .context("invalid pending list")?;
            pending.try_reserve(1)?;
            pending.push(record.raw.clone());

            if !state::capacity(pending) {
                ensure!(
                    !matches!(replay, Replay::Reorg),
                    super::data::QueueLimit("pending capacity exceeded")
                );
                pending.pop();
                *status = Status::Capacity;
                continue;
            }

            let validation = match replay {
                Replay::Batch => Ok(()),
                Replay::Individual | Replay::Reorg => state::validate(trial, now).map(|_| ()),
            };
            if let Err(error) = validation {
                if matches!(replay, Replay::Reorg)
                    && (error.is::<super::data::QueueLimit>()
                        || error.is::<super::data::StateLimit>()
                        || error.is::<std::collections::TryReserveError>()
                        || error.root_cause().to_string() != "insufficient balance")
                {
                    return Err(error);
                }
                trial["pending"]
                    .as_array_mut()
                    .context("invalid pending list")?
                    .pop();
                *status = Status::Quarantine;
                continue;
            }

            index.add(record, Stage::Pending)?;
            promoted.push(record.id.clone());
            *status = Status::Removed;
        }

        if promoted.len() == before {
            break;
        }
    }

    Ok(Plan {
        candidate,
        promoted,
        statuses,
    })
}

pub(crate) fn settle(
    base: &mut Value,
    held: &mut Vec<Value>,
    now: u64,
) -> Result<(Vec<String>, Vec<Value>)> {
    settle_with(base, held, now, Replay::Batch)
}

// Reorganization must inspect every failed projection before deciding
// whether the signed original can remain in the active inbox.
#[allow(dead_code, reason = "shared with v2, unused by the legacy peer")]
pub(crate) fn settle_reorg(base: &mut Value, held: &mut Vec<Value>, now: u64) -> Result<bool> {
    let (promoted, _) = settle_with(base, held, now, Replay::Reorg)?;
    Ok(!promoted.is_empty())
}

fn settle_with(
    base: &mut Value,
    held: &mut Vec<Value>,
    now: u64,
    replay: Replay,
) -> Result<(Vec<String>, Vec<Value>)> {
    if held.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let index = Index::build(base)?;
    let records = checked_held(base, held, &index)?;

    // Ordinary settlement retains its batch optimization and fallback.
    // Reorganization starts with individually checked appends instead.
    let mut result = plan(base, &records, index, now, replay)?;
    if matches!(replay, Replay::Batch)
        && !result.promoted.is_empty()
        && result
            .candidate
            .as_ref()
            .is_some_and(|trial| state::validate(trial, now).is_err())
    {
        result = plan(base, &records, Index::build(base)?, now, Replay::Individual)?;
    }

    let mut remaining = Vec::with_capacity(records.len());
    let mut metadata = Vec::with_capacity(records.len());

    for (record, status) in records.iter().zip(result.statuses) {
        let reason = match status {
            Status::Removed => continue,
            Status::Wait(reason) => reason,
            Status::Quarantine => "quarantine",
            Status::Capacity => "capacity",
            Status::Ready => bail!("unsettled held record"),
        };
        remaining.push(record.raw.clone());
        metadata.push(json!({"id": record.id, "reason": reason}));
    }

    if !result.promoted.is_empty() {
        *base = result.candidate.context("missing promotion candidate")?;
    }
    *held = remaining;
    Ok((result.promoted, metadata))
}

const RETAINED_LIMIT: usize = 64;
const RETAINED_PER_SENDER_LIMIT: usize = 8;

pub(crate) enum ArchiveMatch {
    Free,
    Duplicate(&'static str),
    Occupied { same_kind: bool },
}

fn retained_slot(raw: &Value) -> Result<Slot<'_>> {
    let body = raw.get("body").context("missing record body")?;
    let sender = text(body, "sender")?;
    let nonce = body["nonce"].as_u64().context("invalid sender nonce")?;
    Ok((sender, nonce))
}

// These combined limits and slot uniqueness select the legacy encoding.
// Partition independently enforces the active limits and record invariants.
pub(crate) fn legacy(held: &[Value], archive: &[Value]) -> Result<bool> {
    if held.len().saturating_add(archive.len()) > RETAINED_LIMIT {
        return Ok(false);
    }

    let mut counts = HashMap::<&str, usize>::new();
    let mut slots = HashSet::new();
    for raw in held.iter().chain(archive) {
        let slot = retained_slot(raw)?;
        let count = counts.entry(slot.0).or_default();
        *count += 1;
        if *count > RETAINED_PER_SENDER_LIMIT || !slots.insert(slot) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn partition(
    base: &Value,
    held: &mut Vec<Value>,
    archive: &mut Vec<Value>,
) -> Result<()> {
    ensure!(held.len() <= HELD_LIMIT, "held capacity exceeded");

    // Only an exact copy of the validated v2 list inherits its signature checks.
    let verified_held = match base["v"].as_u64() {
        Some(1) => false,
        Some(2) => {
            ensure!(
                base["held"].as_array() == Some(&*held),
                "held records differ from validated core"
            );
            true
        }
        _ => bail!("invalid partition core version"),
    };

    if held.is_empty() && archive.is_empty() {
        return Ok(());
    }

    // Check active quotas and slot structure before signature verification.
    // Held comes first, so a repeated slot there always means two active bodies.
    let mut counts = HashMap::<&str, usize>::new();
    let mut kinds = HashMap::<Slot<'_>, &str>::new();
    for (position, raw) in held.iter().chain(archive.iter()).enumerate() {
        let slot = retained_slot(raw)?;
        let kind = text(&raw["body"], "type")?;
        let previous = kinds.insert(slot, kind);
        if position < held.len() {
            ensure!(previous.is_none(), "duplicate held sender slot");
            let count = counts.entry(slot.0).or_default();
            *count += 1;
            ensure!(*count <= PER_SENDER_LIMIT, "held sender capacity exceeded");
        } else if let Some(previous) = previous {
            ensure!(previous == kind, "conflicting retained sender slot types");
        }
    }

    let index = Index::build(base)?;
    let mut ids = HashSet::new();
    let mut retire = Vec::with_capacity(held.len());

    for (position, raw) in held.iter().chain(archive.iter()).enumerate() {
        let is_held = position < held.len();
        let record = if is_held && verified_held {
            Record::decode(raw)?
        } else {
            Record::signed(base, raw)?
        };

        ensure!(record.holdable(), "ineligible retained record");
        let (sender, nonce) = record.slot;
        ensure!(
            nonce.saturating_sub(index.nonce(sender)) <= MAX_GAP,
            "retained nonce gap exceeded"
        );
        ensure!(
            !index.same_body(&record)?,
            "retained record already confirmed or pending"
        );

        // A failed replay alone does not establish terminal invalidity.
        // A confirmed external body may have consumed a legacy held slot.
        let terminal = matches!(index.classify(&record), Status::Quarantine);
        if is_held {
            ensure!(
                !matches!(index.slots.get(&record.slot), Some((_, Stage::Pending))),
                "held sender slot already pending"
            );
            retire.push(terminal);
        } else {
            ensure!(terminal, "nonterminal archived record");
        }

        ensure!(ids.insert(record.id), "duplicate retained identifier");
    }

    // Finish all fallible checks before moving either list's signed originals.
    let retiring = retire.iter().filter(|&&terminal| terminal).count();
    if retiring != 0 {
        archive.try_reserve(retiring)?;
        let mut active = Vec::new();
        active.try_reserve(held.len() - retiring)?;
        for (raw, terminal) in std::mem::take(held).into_iter().zip(retire) {
            if terminal {
                archive.push(raw);
            } else {
                active.push(raw);
            }
        }
        *held = active;
    }

    Ok(())
}

pub(crate) fn archived(base: &Value, archive: &[Value], incoming: &Value) -> Result<ArchiveMatch> {
    // Partition has already authenticated the stored archive. Always authenticate
    // the incoming envelope independently, even for an exact body retry.
    let record = Record::signed(base, incoming)?;
    let mut archived_kind = None;
    let mut duplicate = None;

    for raw in archive {
        let other = Record::decode(raw)?;
        let same = other.raw["body"] == record.raw["body"];
        ensure!(
            same == (other.id == record.id),
            "record identifier collision"
        );

        if other.slot != record.slot {
            continue;
        }

        let kind = text(&raw["body"], "type")?;
        if let Some(previous) = archived_kind {
            ensure!(previous == kind, "conflicting archived sender slot types");
        }
        archived_kind = Some(kind);

        if same {
            ensure!(duplicate.is_none(), "duplicate archived identifier");
            duplicate = Some(if raw == incoming {
                "archived_exact"
            } else {
                "archived_equivalent"
            });
        }
    }

    // A matching body takes precedence over every other body in its slot.
    if let Some(outcome) = duplicate {
        return Ok(ArchiveMatch::Duplicate(outcome));
    }
    if let Some(kind) = archived_kind {
        return Ok(ArchiveMatch::Occupied {
            same_kind: kind == text(&incoming["body"], "type")?,
        });
    }
    Ok(ArchiveMatch::Free)
}
