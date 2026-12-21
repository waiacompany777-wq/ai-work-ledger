use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

use crate::corelogic::{self, Body, Log};
use crate::crypto::{self, Keys};
use crate::{cash, probe};

const KIND: &str = "trial-v1";
const LIMIT: usize = 512;
const MAX_PAYMENTS: u64 = 7;
const AMOUNT: u64 = 1;
const FEE: u64 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Payer,
    Worker,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Judgment {
    Same,
    Different,
}

impl Judgment {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "same" => Ok(Self::Same),
            "different" => Ok(Self::Different),
            _ => bail!("invalid AI judgment"),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    wallets: String,
    draft: String,
    ai: Judgment,
    commitment: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    task: String,
    minimum: String,
    proof: String,
    ai: Judgment,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pay {
    wallets: String,
    id: String,
    finding: String,
    result: String,
    nonce: u64,
    amount: u64,
    fee: u64,
    txid: String,
    sig: String,
}

impl Pay {
    fn manual(&self) -> bool {
        self.id.len() == 32
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CloseReason {
    Cancelled,
    Expired,
}

impl CloseReason {
    fn state(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Entry {
    #[serde(rename = "wallet-v1")]
    Wallet { role: Role, public: String },
    #[serde(rename = "audit-v1")]
    Audit(Audit),
    #[serde(rename = "audit-v2")]
    AuditV2 {
        wallets: String,
        draft: String,
        ai: Judgment,
        commitment: String,
        issued: u64,
        deadline: u64,
    },
    #[serde(rename = "close-v1")]
    Close {
        wallets: String,
        task: String,
        reason: CloseReason,
        at: u64,
    },
    #[serde(rename = "rebind-v1")]
    Rebind { token: String },
    #[serde(rename = "resolve-v1")]
    Resolve {
        wallets: String,
        task: String,
        finding: String,
        token: String,
    },
    #[serde(rename = "finding-v1")]
    Finding(Finding),
    #[serde(rename = "pay-v1")]
    Pay(Pay),
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode(text: &str) -> Result<Entry> {
    ensure!(text.len() <= 1024, "oversized trial event");
    let entry: Entry = serde_json::from_str(text)?;
    ensure!(
        serde_json::to_string(&entry)? == text,
        "noncanonical trial event"
    );

    match &entry {
        Entry::Wallet { public, .. } => {
            ensure!(
                hex(public, 130) && public.starts_with("04"),
                "invalid wallet public key"
            );
            ensure!(hex(&cash::address(public)?, 40), "invalid wallet address");
        }
        Entry::Audit(a) => {
            ensure!(
                hex(&a.wallets, 64) && probe::valid_version(&a.draft) && hex(&a.commitment, 64),
                "invalid audit"
            );
        }
        Entry::AuditV2 {
            wallets,
            draft,
            commitment,
            issued,
            deadline,
            ..
        } => {
            ensure!(
                hex(wallets, 64)
                    && probe::valid_version(draft)
                    && hex(commitment, 64)
                    && issued.checked_add(60) == Some(*deadline),
                "invalid timed audit"
            );
        }
        Entry::Close { wallets, task, .. } => {
            ensure!(hex(wallets, 64) && hex(task, 64), "invalid closure");
        }
        Entry::Rebind { token } => {
            ensure!(hex(token, 64), "invalid role consent");
        }
        Entry::Resolve {
            wallets,
            task,
            finding,
            token,
        } => {
            ensure!(
                hex(wallets, 64) && hex(task, 64) && hex(finding, 64) && hex(token, 64),
                "invalid resolution consent"
            );
        }
        Entry::Finding(f) => {
            ensure!(
                hex(&f.task, 64) && probe::valid_version(&f.minimum) && hex(&f.proof, 64),
                "invalid finding"
            );
        }
        Entry::Pay(p) => {
            ensure!(
                hex(&p.wallets, 64)
                    && p.nonce < MAX_PAYMENTS
                    && p.amount == AMOUNT
                    && p.fee == FEE
                    && hex(&p.txid, 64)
                    && (16..=144).contains(&p.sig.len())
                    && p.sig.len().is_multiple_of(2)
                    && hex(&p.sig, p.sig.len()),
                "invalid payment"
            );
            if p.manual() {
                ensure!(
                    hex(&p.id, 32) && p.finding.is_empty() && p.result.is_empty(),
                    "invalid manual payment"
                );
            } else {
                ensure!(
                    hex(&p.id, 64) && hex(&p.finding, 64) && probe::valid_version(&p.result),
                    "invalid reward"
                );
            }
        }
    }
    Ok(entry)
}

pub fn valid(text: &str) -> bool {
    decode(text).is_ok()
}

pub fn payment(text: &str) -> bool {
    // Only rewards may consume the additional reserved payment space.
    matches!(decode(text), Ok(Entry::Pay(p)) if !p.manual())
}

pub fn outstanding(log: &Log) -> usize {
    let mut audits = BTreeMap::new();
    let mut findings = BTreeMap::new();
    let mut endings = BTreeMap::<String, Vec<_>>::new();
    let mut votes = BTreeMap::<String, Vec<_>>::new();

    for (id, event) in log {
        let body = &event.body;
        if body.kind != KIND || !body.parent.is_empty() {
            continue;
        }
        match decode(&body.text) {
            Ok(entry @ (Entry::Audit(_) | Entry::AuditV2 { .. })) => {
                if let Ok(task) = Task::new(entry, &body.slot) {
                    audits.insert(id.as_str(), (body, task));
                }
            }
            Ok(Entry::Finding(f)) => {
                findings.insert(
                    f.task,
                    (id.as_str(), body, probe::commit(&f.minimum, &f.proof)),
                );
            }
            Ok(Entry::Pay(p)) if !p.manual() => {
                endings
                    .entry(p.id)
                    .or_default()
                    .push((body, p.wallets, None));
            }
            Ok(Entry::Close {
                wallets,
                task,
                reason,
                at,
            }) => {
                endings
                    .entry(task)
                    .or_default()
                    .push((body, wallets, Some((reason, at))));
            }
            Ok(Entry::Resolve {
                wallets,
                task,
                finding,
                token,
            }) => {
                votes
                    .entry(task)
                    .or_default()
                    .push((body, wallets, finding, token));
            }
            _ => {}
        }
    }

    audits.into_iter().fold(0usize, |n, (id, (payer, task))| {
        let finding = findings
            .get(id)
            .filter(|(_, worker, _)| worker.author != payer.author && worker.pair == payer.pair);
        let ended = endings.get(id).is_some_and(|events| {
            events.iter().any(|(body, wallets, decision)| {
                body.author == payer.author
                    && body.pair == payer.pair
                    && *wallets == task.audit.wallets
                    && decision
                        .is_none_or(|(reason, at)| task.close_reason(at).ok() == Some(reason))
            })
        });
        let missing = usize::from(finding.is_none());
        if ended {
            return n.saturating_add(missing);
        }

        let mut signed = BTreeSet::new();
        if let Some((finding_id, worker, observed)) = finding
            && *observed != task.audit.commitment
            && let Some(events) = votes.get(id)
            && let Ok(expected) = mismatch_token(
                &payer.pair,
                &task.audit.wallets,
                id,
                finding_id,
                &task.audit.commitment,
                observed,
            )
        {
            for (body, wallets, reference, token) in events {
                if body.pair == payer.pair
                    && (body.author == payer.author || body.author == worker.author)
                    && *wallets == task.audit.wallets
                    && reference == *finding_id
                    && *token == expected
                {
                    signed.insert(body.author.as_str());
                }
            }
        }
        n.saturating_add(missing)
            .saturating_add(2usize.saturating_sub(signed.len()))
    })
}

struct Wallet {
    id: String,
    author: String,
    public: String,
    address: String,
}

struct Task {
    slot: String,
    audit: Audit,
    issued: u64,
    deadline: u64,
    finding: Option<(String, Finding)>,
    paid: bool,
    disputed: bool,
    closed: Option<&'static str>,
}

impl Task {
    fn new(entry: Entry, slot: &str) -> Result<Self> {
        let (audit, issued, deadline) = match entry {
            Entry::Audit(audit) => (audit, 0, 0),
            Entry::AuditV2 {
                wallets,
                draft,
                ai,
                commitment,
                issued,
                deadline,
            } => (
                Audit {
                    wallets,
                    draft,
                    ai,
                    commitment,
                },
                issued,
                deadline,
            ),
            _ => bail!("expected audit"),
        };
        Ok(Self {
            slot: slot.to_owned(),
            audit,
            issued,
            deadline,
            finding: None,
            paid: false,
            disputed: false,
            closed: None,
        })
    }

    fn active(&self) -> bool {
        !self.paid && self.closed.is_none()
    }

    fn close_reason(&self, at: u64) -> Result<CloseReason> {
        if self.deadline == 0 {
            return Ok(CloseReason::Cancelled);
        }
        ensure!(at >= self.issued, "payer clock precedes audit issuance");
        Ok(if at >= self.deadline {
            CloseReason::Expired
        } else {
            CloseReason::Cancelled
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum RecoveryKind {
    Roles,
    Mismatch,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
struct Recovery {
    kind: RecoveryKind,
    token: String,
    task: String,
    mine: bool,
    theirs: bool,
}

fn mismatch_token(
    pair: &str,
    wallets: &str,
    task: &str,
    finding: &str,
    committed: &str,
    observed: &str,
) -> Result<String> {
    Ok(awl::wire::sha(&serde_json::to_vec(&(
        "trial-v1/resolve-v1/no-payment",
        pair,
        wallets,
        task,
        finding,
        committed,
        observed,
    ))?))
}

#[derive(Default)]
struct Book {
    role: Option<Role>,
    from: String,
    to: String,
    wallets: String,
    chain: Option<cash::Chain>,
    tasks: BTreeMap<String, Task>,
    manual: u64,
    held: bool,
    recovery: Option<Recovery>,
}

impl Book {
    fn frozen(&self) -> bool {
        self.held || self.recovery.is_some()
    }

    fn status(&self) -> &'static str {
        if self.frozen() {
            "held"
        } else if self.chain.is_some() {
            "ready"
        } else if self.from.is_empty() && self.to.is_empty() {
            "off"
        } else {
            "waiting"
        }
    }

    fn pending(&self) -> Option<(&str, &Task)> {
        self.tasks
            .iter()
            .find(|(_, task)| task.active())
            .map(|(id, task)| (id.as_str(), task))
    }

    fn ready(&self, role: Role) -> Result<&cash::Chain> {
        ensure!(!self.frozen(), "trial ledger held");
        ensure!(self.role == Some(role), "unauthorized wallet role");
        self.chain.as_ref().context("wallet pair incomplete")
    }

    fn authorize_payer(&self, to: &str) -> Result<&cash::Chain> {
        let chain = self.ready(Role::Payer)?;
        ensure!(hex(to, 40) && to == self.to, "wrong worker address");
        ensure!(
            chain.count() < MAX_PAYMENTS && chain.balances().0 >= AMOUNT + FEE,
            "insufficient trial balance"
        );
        Ok(chain)
    }

    fn pay(&self, secret: &Option<String>, id: &str, finding: &str, result: &str) -> Result<Entry> {
        let chain = self.authorize_payer(&self.to)?;
        let key = secret.as_deref().context("missing payer wallet")?;
        let sig = chain.sign(key)?;
        let txid = chain.txid(&sig)?;

        Ok(Entry::Pay(Pay {
            wallets: self.wallets.clone(),
            id: id.to_owned(),
            finding: finding.to_owned(),
            result: result.to_owned(),
            nonce: chain.count(),
            amount: AMOUNT,
            fee: FEE,
            txid,
            sig,
        }))
    }
}

fn binding(pair: &str, payer: &Wallet, worker: &Wallet) -> Result<String> {
    let bytes = serde_json::to_vec(&(
        "trial-v1/wallet-binding",
        pair,
        (Role::Payer, &payer.id, &payer.author, &payer.public),
        (Role::Worker, &worker.id, &worker.author, &worker.public),
    ))?;
    Ok(awl::wire::sha(&bytes))
}

fn replay(me: &str, peer: &str, log: &Log, secret: &Option<String>) -> Result<Book> {
    ensure!(me != peer, "identical contacts");
    let pair = crypto::pair(me, peer)?;
    let mut book = Book::default();
    let mut declarations = BTreeMap::new();
    let mut rebinds = Vec::new();
    let mut roots = Vec::new();
    let mut slots: BTreeSet<&str> = log
        .values()
        .filter(|e| e.body.kind != KIND)
        .map(|e| e.body.slot.as_str())
        .collect();

    // The enclosing log has already authenticated the Ed25519 signatures.
    for (id, event) in log {
        let body = &event.body;
        ensure!(
            body.pair == pair && (body.author == me || body.author == peer),
            "foreign log event"
        );
        ensure!(corelogic::id(body)? == *id, "incorrect event ID");

        if body.kind != KIND {
            if corelogic::validate(body).is_err() {
                book.held = true;
            }
            continue;
        }

        corelogic::validate(body)?;
        ensure!(body.parent.is_empty(), "trial event must be a root");
        ensure!(hex(&body.slot, 32), "invalid trial slot");
        if !slots.insert(&body.slot) {
            book.held = true;
        }

        match decode(&body.text)? {
            Entry::Wallet { role, public } => {
                ensure!(
                    !declarations.contains_key(body.author.as_str()),
                    "conflicting wallet declarations"
                );
                let address = cash::address(&public)?;
                if body.author == me {
                    ensure!(book.role.is_none(), "multiple local wallets");
                    let key = secret.as_deref().context("missing local wallet key")?;
                    ensure!(cash::public(key)? == public, "local wallet key mismatch");
                    book.role = Some(role);
                }
                match role {
                    Role::Payer => book.from = address.clone(),
                    Role::Worker => book.to = address.clone(),
                }
                declarations.insert(
                    body.author.as_str(),
                    (
                        role,
                        Wallet {
                            id: id.clone(),
                            author: body.author.clone(),
                            public,
                            address,
                        },
                    ),
                );
            }
            Entry::Rebind { token } => {
                rebinds.push((body.author.as_str(), id.as_str(), token));
            }
            entry => roots.push((id.as_str(), body, entry)),
        }
    }

    ensure!(
        secret.is_some() == book.role.is_some(),
        "unbound local wallet key"
    );

    if declarations.len() != 2 {
        book.held |= !roots.is_empty() || !rebinds.is_empty();
        return Ok(book);
    }
    let mut ordered = declarations.into_values();
    let (first_role, first) = ordered.next().context("missing first wallet")?;
    let (second_role, second) = ordered.next().context("missing second wallet")?;
    let collision = first_role == second_role;
    let (payer, worker) = if collision || first_role == Role::Payer {
        (first, second)
    } else {
        (second, first)
    };
    ensure!(payer.author != worker.author, "wallet role conflict");
    ensure!(
        payer.public != worker.public && payer.address != worker.address,
        "identical trial wallets"
    );

    book.role = Some(if payer.author == me {
        Role::Payer
    } else {
        Role::Worker
    });
    book.from = payer.address.clone();
    book.to = worker.address.clone();
    book.wallets = binding(&pair, &payer, &worker)?;
    let mut chain = cash::Chain::new(&pair, &payer.public, &worker.public)?;

    if collision {
        let token = awl::wire::sha(&serde_json::to_vec(&(
            "trial-v1/rebind-v1/consent",
            &pair,
            &book.wallets,
            (Role::Payer, &payer.author, &payer.id),
            (Role::Worker, &worker.author, &worker.id),
        ))?);
        let mut approvals = BTreeMap::new();
        for (author, id, signed) in rebinds {
            if signed != token || approvals.contains_key(author) {
                book.held = true;
                continue;
            }
            approvals.insert(author, id);
        }
        if approvals.len() != 2 {
            book.held |= !roots.is_empty();
            if !book.held {
                book.recovery = Some(Recovery {
                    kind: RecoveryKind::Roles,
                    token,
                    task: String::new(),
                    mine: approvals.contains_key(me),
                    theirs: approvals.contains_key(peer),
                });
            }
            return Ok(book);
        }
        let payer_vote = approvals
            .get(payer.author.as_str())
            .context("missing payer consent")?;
        let worker_vote = approvals
            .get(worker.author.as_str())
            .context("missing worker consent")?;
        book.wallets = awl::wire::sha(&serde_json::to_vec(&(
            "trial-v1/rebind-v1/binding",
            &pair,
            &book.wallets,
            &token,
            (&payer.author, payer_vote),
            (&worker.author, worker_vote),
        ))?);
    } else if !rebinds.is_empty() {
        book.held = true;
    }

    let mut payments = BTreeMap::new();
    let mut findings = Vec::new();
    let mut closures = Vec::new();
    let mut resolutions = BTreeMap::<String, Vec<_>>::new();

    for (id, body, entry) in roots {
        let expected = match &entry {
            Entry::Finding(_) => &worker.author,
            Entry::Audit(_) | Entry::AuditV2 { .. } | Entry::Pay(_) | Entry::Close { .. } => {
                &payer.author
            }
            Entry::Resolve { .. } => &body.author,
            Entry::Wallet { .. } | Entry::Rebind { .. } => bail!("unexpected wallet event"),
        };

        if &body.author != expected {
            book.held = true;
            continue;
        }

        match entry {
            entry @ (Entry::Audit(_) | Entry::AuditV2 { .. }) => {
                let mut task = Task::new(entry, &body.slot)?;
                task.disputed = task.audit.wallets != book.wallets;
                book.held |= task.disputed;
                book.tasks.insert(id.to_owned(), task);
            }
            Entry::Close {
                wallets,
                task,
                reason,
                at,
            } => {
                closures.push((task, wallets, reason, at));
            }
            Entry::Resolve {
                wallets,
                task,
                finding,
                token,
            } => {
                resolutions.entry(task).or_default().push((
                    body.author.as_str(),
                    wallets,
                    finding,
                    token,
                ));
            }
            Entry::Finding(finding) => findings.push((id, finding)),
            Entry::Pay(pay) => {
                ensure!(pay.wallets == book.wallets, "payment wallet mismatch");
                ensure!(
                    !pay.manual() || pay.id == body.slot,
                    "manual request slot mismatch"
                );
                ensure!(
                    payments.insert(pay.nonce, pay).is_none(),
                    "conflicting payment sequence"
                );
            }
            Entry::Wallet { .. } | Entry::Rebind { .. } => bail!("unexpected wallet event"),
        }
    }

    // Restore the independently signed transfer chain before adjudicating
    // task evidence. A late finding cannot erase an issued transfer.
    let mut ids = BTreeSet::new();
    let mut txids = BTreeSet::new();
    for pay in payments.values() {
        if pay.nonce != chain.count() {
            // A signed predecessor may still be in transit. Keep the log
            // mergeable without exposing a partial transfer chain.
            book.held = true;
            book.chain = None;
            book.manual = 0;
            book.recovery = None;
            return Ok(book);
        }
        ensure!(ids.insert(pay.id.as_str()), "duplicate payment ID");
        ensure!(txids.insert(pay.txid.as_str()), "reused signed transfer");
        ensure!(
            chain.txid(&pay.sig)? == pay.txid,
            "signed transfer hash mismatch"
        );
        chain.apply(pay.nonce, &pay.sig)?;
        if pay.manual() {
            book.manual += 1;
        }
    }

    book.chain = Some(chain);

    // A valid payer closure fixes the outcome before late evidence is examined.
    for (id, wallets, reason, at) in closures {
        let Some(task) = book.tasks.get_mut(&id) else {
            book.held = true;
            continue;
        };
        if wallets != book.wallets
            || task.audit.wallets != wallets
            || task.closed.is_some()
            || task.close_reason(at).ok() != Some(reason)
        {
            task.disputed = true;
            book.held = true;
            continue;
        }
        task.closed = Some(reason.state());
    }

    for (id, finding) in findings {
        let Some(task) = book.tasks.get_mut(&finding.task) else {
            book.held = true;
            continue;
        };

        if task.finding.is_some() {
            task.disputed = true;
            book.held = true;
            continue;
        }

        task.finding = Some((id.to_owned(), finding));
    }

    for (id, task) in &mut book.tasks {
        if task.disputed || task.closed.is_some() {
            continue;
        }
        let Some((finding_id, finding)) = &task.finding else {
            continue;
        };
        let observed = probe::commit(&finding.minimum, &finding.proof);
        if observed == task.audit.commitment {
            continue;
        }
        let token = mismatch_token(
            &pair,
            &book.wallets,
            id,
            finding_id,
            &task.audit.commitment,
            &observed,
        )?;
        let mut proposal = Recovery {
            kind: RecoveryKind::Mismatch,
            token,
            task: id.clone(),
            mine: false,
            theirs: false,
        };
        for (author, wallets, reference, signed) in resolutions.remove(id).unwrap_or_default() {
            if wallets != book.wallets || reference != *finding_id || signed != proposal.token {
                book.held = true;
                continue;
            }
            let vote = if author == me {
                &mut proposal.mine
            } else {
                &mut proposal.theirs
            };
            if *vote {
                book.held = true;
                continue;
            }
            *vote = true;
        }
        if proposal.mine && proposal.theirs {
            task.closed = Some("resolved");
        } else {
            task.disputed = true;
            if book.recovery.replace(proposal).is_some() {
                book.held = true;
            }
        }
    }
    // Any remaining vote targets a missing, matching, invalid or already closed audit.
    book.held |= !resolutions.is_empty();

    for pay in payments.values().filter(|p| !p.manual()) {
        let Some(task) = book.tasks.get_mut(&pay.id) else {
            book.held = true;
            continue;
        };

        let matches = task.finding.as_ref().is_some_and(|(id, finding)| {
            *id == pay.finding
                && finding.minimum == pay.result
                && probe::commit(&finding.minimum, &finding.proof) == task.audit.commitment
        });

        if !matches || task.disputed || task.closed.is_some() {
            task.disputed = true;
            book.held = true;
        } else {
            task.paid = true;
        }
    }

    let pending = book.tasks.values().filter(|task| task.active()).count();
    if pending > 1 {
        book.held = true;
    }
    if pending != 0
        && book
            .chain
            .as_ref()
            .is_none_or(|chain| chain.balances().0 < AMOUNT + FEE)
    {
        book.held = true;
    }

    if book.held {
        book.recovery = None;
    }
    Ok(book)
}

pub(crate) fn receipt_frozen(
    me: &str,
    peer: &str,
    log: &Log,
    secret: &Option<String>,
) -> Result<bool> {
    Ok(replay(me, peer, log, secret)?.frozen())
}

pub(crate) fn finding_task(body: &Body) -> Result<Option<String>> {
    if body.kind == KIND
        && let Entry::Finding(finding) = decode(&body.text)?
    {
        return Ok(Some(finding.task));
    }
    Ok(None)
}

pub(crate) fn admit_finding(
    keys: &Keys,
    peer: &str,
    log: &mut Log,
    secret: &mut Option<String>,
    author: &str,
    id: &str,
    failed: bool,
) -> Result<bool> {
    let me = keys.contact()?;
    let book = replay(&me, peer, log, secret)?;
    if author != peer
        || book.held
        || book.role != Some(Role::Payer)
        || book.chain.is_none()
        || log.get(id).is_none_or(|event| event.body.author != me)
    {
        return Ok(false);
    }
    let Some(task) = book.tasks.get(id) else {
        return Ok(false);
    };
    if task.audit.wallets != book.wallets {
        return Ok(false);
    }
    // A second signed answer is evidence even after payment or a mismatch.
    // A recorded close is authoritative without consulting today's clock.
    if task.finding.is_some() || task.closed.is_some() {
        return Ok(true);
    }
    if failed || book.frozen() || !task.active() || task.disputed {
        return Ok(false);
    }

    let mut floor = if task.deadline == 0 {
        0
    } else {
        unix_seconds()?
    };
    task.close_reason(floor)?;
    // If the deadline passes during expiration, retry once to record the close.
    for _ in 0..2 {
        expire(keys, peer, log, secret)?;
        let checked = replay(&me, peer, log, secret)?;
        ensure!(
            !checked.frozen() && checked.role == Some(Role::Payer) && checked.chain.is_some(),
            "trial ledger unavailable after expiration"
        );
        let current = checked
            .tasks
            .get(id)
            .context("audit missing after expiration")?;
        if current.closed.is_some() {
            return Ok(true);
        }
        ensure!(
            current.active() && !current.disputed && current.finding.is_none(),
            "audit changed during expiration"
        );
        if current.deadline == 0 {
            return Ok(true);
        }
        let now = unix_seconds()?;
        ensure!(now >= floor, "payer clock moved backwards");
        if current.close_reason(now)? != CloseReason::Expired {
            return Ok(true);
        }
        floor = now;
    }
    bail!("expired audit lacks a close decision")
}

pub fn report(me: &str, peer: &str, log: &Log, secret: &Option<String>) -> Value {
    render_report(me, peer, log, secret, false)
}

pub(crate) fn held_report(me: &str, peer: &str, log: &Log, secret: &Option<String>) -> Value {
    render_report(me, peer, log, secret, true)
}

fn render_report(
    me: &str,
    peer: &str,
    log: &Log,
    secret: &Option<String>,
    force_hold: bool,
) -> Value {
    let Ok(book) = replay(me, peer, log, secret).map(|mut book| {
        if force_hold {
            book.held = true;
            book.recovery = None;
        }
        book
    }) else {
        return json!({"status": "held"});
    };

    let rows: Vec<Value> = book
        .tasks
        .iter()
        .map(|(id, task)| {
            let state = if task.disputed {
                "held"
            } else if task.paid {
                "paid"
            } else if let Some(state) = task.closed {
                state
            } else if book.frozen() {
                "held"
            } else if task.finding.is_some() {
                "pending"
            } else {
                "waiting"
            };

            let (worker_ai, result) = match &task.finding {
                Some((_, finding)) => (
                    json!(finding.ai),
                    if state == "paid" {
                        finding.minimum.as_str()
                    } else {
                        ""
                    },
                ),
                None => (json!(""), ""),
            };

            json!({
                "id": id,
                "draft": task.audit.draft,
                "authorAI": task.audit.ai,
                "workerAI": worker_ai,
                "state": state,
                "deadline": task.deadline,
                "result": result,
            })
        })
        .collect();

    let mut value = json!({
        "status": book.status(),
        "role": match book.role {
            Some(Role::Payer) => "payer",
            Some(Role::Worker) => "worker",
            None => "",
        },
        "from": book.from,
        "to": book.to,
        "rows": rows,
    });

    if let Some(recovery) = &book.recovery {
        value["recovery"] = json!(recovery);
    }
    if let Some(chain) = &book.chain {
        let (payer, worker) = chain.balances();
        value["payer"] = json!(payer);
        value["worker"] = json!(worker);
        value["count"] = json!(chain.count());
        value["manual"] = json!(book.manual);
    }

    value
}

fn request_slot(log: &Log, id: &str) -> Result<String> {
    ensure!(hex(id, 32), "invalid request ID");
    ensure!(
        !log.values().any(|event| event.body.slot == id),
        "request ID already used"
    );
    Ok(id.to_owned())
}

fn observation(
    read: &impl Fn(&str) -> Result<(String, String)>,
    nonce: &str,
) -> Result<(String, String)> {
    let (minimum, proof) = read(nonce)?;
    ensure!(
        probe::valid_version(&minimum) && hex(&proof, 64),
        "invalid local observation"
    );
    Ok((minimum, proof))
}

pub fn process(
    keys: &Keys,
    peer: &str,
    log: &mut Log,
    secret: &mut Option<String>,
    command: Option<&str>,
) -> Result<()> {
    process_with(keys, peer, log, secret, command, probe::read)
}

fn unix_seconds() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("payer clock is before the Unix epoch")?
        .as_secs())
}

enum Operation<'a> {
    Process(Option<&'a str>),
    Expire,
}

pub fn expire(keys: &Keys, peer: &str, log: &mut Log, secret: &mut Option<String>) -> Result<()> {
    apply_operation(
        keys,
        peer,
        log,
        secret,
        Operation::Expire,
        probe::read,
        unix_seconds(),
    )
}

fn process_with(
    keys: &Keys,
    peer: &str,
    log: &mut Log,
    secret: &mut Option<String>,
    command: Option<&str>,
    read: impl Fn(&str) -> Result<(String, String)>,
) -> Result<()> {
    match unix_seconds() {
        Ok(now) => process_at(keys, peer, log, secret, command, read, now),
        Err(error) => apply_operation(
            keys,
            peer,
            log,
            secret,
            Operation::Process(command),
            read,
            Err(error),
        ),
    }
}

pub fn process_at(
    keys: &Keys,
    peer: &str,
    log: &mut Log,
    secret: &mut Option<String>,
    command: Option<&str>,
    read: impl Fn(&str) -> Result<(String, String)>,
    now: u64,
) -> Result<()> {
    apply_operation(
        keys,
        peer,
        log,
        secret,
        Operation::Process(command),
        read,
        Ok(now),
    )
}

fn apply_operation(
    keys: &Keys,
    peer: &str,
    log: &mut Log,
    secret: &mut Option<String>,
    operation: Operation<'_>,
    read: impl Fn(&str) -> Result<(String, String)>,
    now: Result<u64>,
) -> Result<()> {
    let (command, expire_only) = match operation {
        Operation::Process(command) => (command, false),
        Operation::Expire => (None, true),
    };
    let mut settling = false;
    let attempt = (|| -> Result<()> {
        let me = keys.contact()?;
        let pair = crypto::pair(&me, peer)?;
        let book = replay(&me, peer, log, secret)?;
        let parts = if let Some(cmd) = command {
            ensure!(cmd.is_ascii() && cmd.len() <= 256, "invalid trial command");
            Some(cmd.split('|').collect::<Vec<_>>())
        } else {
            if book.frozen() || book.role != Some(Role::Payer) || book.chain.is_none() {
                return Ok(());
            }
            let Some((id, task)) = book.pending() else {
                return Ok(());
            };
            if task.finding.is_none() {
                if task.deadline == 0 {
                    return Ok(());
                }
                Some(vec!["cancel", id])
            } else {
                if expire_only {
                    return Ok(());
                }
                settling = true;
                None
            }
        };
        ensure!(!book.held, "trial ledger held");
        ensure!(
            book.recovery.is_none() || matches!(parts.as_deref(), Some(["recover", _])),
            "trial recovery required"
        );
        let mut new_secret = None;
        let mut expected_dispute = false;
        let mut expected_recovery = None;

        let (slot, entry) = match parts.as_deref() {
            Some(["cancel", id]) => {
                book.ready(Role::Payer)?;
                ensure!(hex(id, 64), "invalid task ID");
                let (pending_id, task) = book.pending().context("no outstanding audit")?;
                ensure!(pending_id == *id, "wrong audit");
                ensure!(task.finding.is_none(), "audit already answered");
                let at = now?;
                let reason = task.close_reason(at)?;
                if command.is_none() && reason != CloseReason::Expired {
                    return Ok(());
                }
                (
                    corelogic::fresh_slot()?,
                    Entry::Close {
                        wallets: book.wallets.clone(),
                        task: pending_id.to_owned(),
                        reason,
                        at,
                    },
                )
            }
            Some(["recover", token]) => {
                ensure!(hex(token, 64), "invalid recovery token");
                let proposal = book.recovery.as_ref().context("no eligible recovery")?;
                ensure!(proposal.token == *token, "wrong recovery token");
                ensure!(!proposal.mine, "recovery already signed");
                let entry = match proposal.kind {
                    RecoveryKind::Roles => {
                        ensure!(
                            book.chain.is_none() && book.tasks.is_empty(),
                            "unsafe role recovery"
                        );
                        ensure!(
                            corelogic::room(log, if proposal.theirs { 1 } else { 2 }),
                            "no room for role consent"
                        );
                        Entry::Rebind {
                            token: proposal.token.clone(),
                        }
                    }
                    RecoveryKind::Mismatch => {
                        let task = book
                            .tasks
                            .get(&proposal.task)
                            .context("missing disputed audit")?;
                        ensure!(task.active() && task.disputed, "ineligible disputed audit");
                        let (finding, _) =
                            task.finding.as_ref().context("missing disputed finding")?;
                        Entry::Resolve {
                            wallets: book.wallets.clone(),
                            task: proposal.task.clone(),
                            finding: finding.clone(),
                            token: proposal.token.clone(),
                        }
                    }
                };
                if !proposal.theirs {
                    let mut signed = proposal.clone();
                    signed.mine = true;
                    expected_recovery = Some(signed);
                }
                (corelogic::fresh_slot()?, entry)
            }
            Some(["payer"]) | Some(["worker"]) => {
                ensure!(
                    book.role.is_none() && secret.is_none(),
                    "wallet already opened"
                );
                ensure!(corelogic::room(log, 1), "no room for wallet declaration");

                let role = if command == Some("payer") {
                    ensure!(book.from.is_empty(), "payer already assigned");
                    Role::Payer
                } else {
                    ensure!(book.to.is_empty(), "worker already assigned");
                    Role::Worker
                };

                let key = cash::generate()?;
                let public = cash::public(&key)?;
                new_secret = Some(key);
                (corelogic::fresh_slot()?, Entry::Wallet { role, public })
            }
            Some(["send", request, to]) => {
                book.authorize_payer(to)?;
                ensure!(book.pending().is_none(), "paid task still outstanding");
                let slot = request_slot(log, request)?;
                ensure!(corelogic::room(log, 1), "no room for manual payment");
                let entry = book.pay(secret, request, "", "")?;
                (slot, entry)
            }
            Some(["audit", draft, ai, to, request]) => {
                book.authorize_payer(to)?;
                ensure!(book.pending().is_none(), "paid task still outstanding");
                ensure!(probe::valid_version(draft), "invalid draft version");
                let ai = Judgment::parse(ai)?;
                let slot = request_slot(log, request)?;
                ensure!(
                    corelogic::room(log, 4),
                    "no room for audit, finding and recovery"
                );
                let issued = now?;
                let deadline = issued.checked_add(60).context("audit deadline overflow")?;

                let (minimum, proof) = observation(&read, &slot)?;
                let commitment = probe::commit(&minimum, &proof);
                (
                    slot,
                    Entry::AuditV2 {
                        wallets: book.wallets.clone(),
                        draft: (*draft).to_owned(),
                        ai,
                        commitment,
                        issued,
                        deadline,
                    },
                )
            }
            Some(["find", id, ai]) => {
                book.ready(Role::Worker)?;
                ensure!(hex(id, 64), "invalid task ID");
                let ai = Judgment::parse(ai)?;
                let (pending_id, task) = book.pending().context("no outstanding audit")?;
                ensure!(pending_id == *id, "wrong audit");
                ensure!(task.finding.is_none(), "finding already issued");

                let (minimum, proof) = observation(&read, &task.slot)?;
                expected_dispute = probe::commit(&minimum, &proof) != task.audit.commitment;

                (
                    corelogic::fresh_slot()?,
                    Entry::Finding(Finding {
                        task: (*id).to_owned(),
                        minimum,
                        proof,
                        ai,
                    }),
                )
            }
            None => {
                if book.role != Some(Role::Payer) || book.chain.is_none() {
                    return Ok(());
                }
                let Some((id, task)) = book.pending() else {
                    return Ok(());
                };
                let Some((finding_id, finding)) = &task.finding else {
                    return Ok(());
                };

                book.authorize_payer(&book.to)?;
                ensure!(!task.disputed, "disputed audit");
                ensure!(
                    probe::commit(&finding.minimum, &finding.proof) == task.audit.commitment,
                    "finding does not match initial commitment"
                );

                let slot = corelogic::fresh_slot()?;
                let (minimum, proof) = observation(&read, &task.slot)?;
                ensure!(
                    minimum == finding.minimum
                        && proof == finding.proof
                        && probe::commit(&minimum, &proof) == task.audit.commitment,
                    "local remeasurement differs"
                );

                (slot, book.pay(secret, id, finding_id, &minimum)?)
            }
            _ => bail!("invalid trial command"),
        };

        ensure!(
            log.len() < LIMIT + 256 + MAX_PAYMENTS as usize,
            "trial log at hard capacity"
        );
        ensure!(
            hex(&slot, 32) && !log.values().any(|event| event.body.slot == slot),
            "trial slot collision"
        );

        let body = Body {
            pair,
            author: me.clone(),
            slot,
            parent: String::new(),
            kind: KIND.to_owned(),
            text: serde_json::to_string(&entry)?,
        };

        corelogic::validate(&body)?;
        let id = corelogic::id(&body)?;
        ensure!(!log.contains_key(&id), "duplicate trial event");

        let event = keys.sign(peer, body)?;
        ensure!(corelogic::id(&event.body)? == id, "signed body changed");

        // Commit both in-memory changes only after validating the complete
        // candidate. The caller persists them together under the profile lock.
        let mut candidate = log.clone();
        candidate.insert(id, event);
        ensure!(
            corelogic::within(&candidate),
            "trial event exceeds wire limits"
        );
        let consumes_reservation = matches!(
            &entry,
            Entry::Close { .. } | Entry::Resolve { .. } | Entry::Finding(_)
        ) || matches!(&entry, Entry::Pay(pay) if !pay.manual());
        if !corelogic::room(&candidate, 0) {
            ensure!(
                consumes_reservation && outstanding(&candidate) < outstanding(log),
                "insufficient space for outstanding trial evidence"
            );
        }
        let candidate_secret = if new_secret.is_some() {
            &new_secret
        } else {
            &*secret
        };
        let checked = replay(&me, peer, &candidate, candidate_secret)?;

        ensure!(!checked.held, "candidate introduces a hard trial hold");
        if expected_dispute {
            let Entry::Finding(finding) = &entry else {
                bail!("unexpected dispute source");
            };
            ensure!(
                checked.recovery.as_ref().is_some_and(|proposal| {
                    proposal.kind == RecoveryKind::Mismatch
                        && proposal.task == finding.task
                        && !proposal.mine
                        && !proposal.theirs
                }),
                "unexpected finding replay outcome"
            );
        } else {
            ensure!(
                checked.recovery == expected_recovery,
                "unexpected recovery replay outcome"
            );
        }
        match &entry {
            Entry::Close { task, reason, .. } => {
                ensure!(
                    checked.tasks.get(task).is_some_and(|t| {
                        t.closed == Some(reason.state()) && !t.paid && t.finding.is_none()
                    }),
                    "closure was not applied"
                );
            }
            Entry::Rebind { .. } | Entry::Resolve { .. } => {
                let proposal = book
                    .recovery
                    .as_ref()
                    .context("missing recovery proposal")?;
                if proposal.theirs {
                    ensure!(
                        checked.chain.is_some() && !checked.frozen(),
                        "recovery incomplete"
                    );
                    match proposal.kind {
                        RecoveryKind::Roles => {
                            ensure!(
                                checked.wallets != book.wallets
                                    && checked.role == book.role
                                    && checked.from == book.from
                                    && checked.to == book.to,
                                "unexpected recovered wallet binding"
                            );
                        }
                        RecoveryKind::Mismatch => {
                            ensure!(
                                checked.tasks.get(&proposal.task).is_some_and(|task| {
                                    task.closed == Some("resolved") && !task.paid && !task.disputed
                                }),
                                "disputed audit was not resolved"
                            );
                        }
                    }
                }
                if proposal.kind == RecoveryKind::Mismatch {
                    let before = book
                        .chain
                        .as_ref()
                        .context("missing original transfer chain")?;
                    let after = checked
                        .chain
                        .as_ref()
                        .context("missing recovered transfer chain")?;
                    ensure!(
                        checked.wallets == book.wallets
                            && before.count() == after.count()
                            && before.balances() == after.balances()
                            && checked.manual == book.manual,
                        "resolution changed signed transfers"
                    );
                } else if !proposal.theirs {
                    ensure!(
                        checked.chain.is_none(),
                        "one-sided role consent activated balances"
                    );
                }
            }
            _ => {}
        }

        *log = candidate;
        if let Some(key) = new_secret {
            *secret = Some(key);
        }
        Ok(())
    })();

    if settling {
        // Remeasurement and automatic payment remain best effort after ingestion.
        Ok(())
    } else {
        // Expiration, clock, validation and explicit command errors must propagate.
        attempt
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::corelogic::{self, Log};
    use crate::crypto::{self, Keys};
    use anyhow::Result;
    use serde_json::Value;

    type Measurement = fn(&str) -> Result<(String, String)>;

    const OBSERVED: Measurement = |_: &str| Ok(("26.0".to_owned(), "a".repeat(64)));
    const OTHER_FILES: Measurement = |_: &str| Ok(("26.0".to_owned(), "b".repeat(64)));
    const OTHER_VERSION: Measurement = |_: &str| Ok(("26.1".to_owned(), "a".repeat(64)));

    struct Actor {
        keys: Keys,
        secret: Option<String>,
    }

    impl Actor {
        fn new() -> Result<Self> {
            Ok(Self {
                keys: crypto::generate()?,
                secret: None,
            })
        }

        fn command(&mut self, peer: &Self, log: &mut Log, command: &str) -> Result<()> {
            process(
                &self.keys,
                &peer.keys.contact()?,
                log,
                &mut self.secret,
                Some(command),
            )
        }

        fn run(
            &mut self,
            peer: &Self,
            log: &mut Log,
            command: Option<&str>,
            read: Measurement,
        ) -> Result<()> {
            process_with(
                &self.keys,
                &peer.keys.contact()?,
                log,
                &mut self.secret,
                command,
                read,
            )
        }

        fn view(&self, peer: &Self, log: &Log) -> Result<Value> {
            let me = self.keys.contact()?;
            let other = peer.keys.contact()?;
            for (id, event) in log {
                assert_eq!(id, &corelogic::id(&event.body)?);
                crypto::verify(&me, &other, event)?;
            }
            Ok(report(&me, &other, log, &self.secret))
        }

        fn destination(&self, peer: &Self, log: &Log) -> Result<String> {
            let view = self.view(peer, log)?;
            let address = view["to"].as_str().expect("worker address");
            assert_eq!(address.len(), 40);
            Ok(address.to_owned())
        }
    }

    fn wallets() -> Result<(Actor, Actor, Log)> {
        let mut payer = Actor::new()?;
        let mut worker = Actor::new()?;
        let mut log = Log::new();
        assert_ne!(payer.keys.contact()?, worker.keys.contact()?);

        payer.command(&worker, &mut log, "payer")?;
        assert!(payer.secret.is_some());
        assert!(worker.secret.is_none());
        assert_eq!(log.len(), 1);

        worker.command(&payer, &mut log, "worker")?;
        assert!(worker.secret.is_some());
        assert!(payer.secret != worker.secret);
        assert_eq!(log.len(), 2);

        Ok((payer, worker, log))
    }

    #[test]
    fn missing_payment_predecessor_holds_until_delivered() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        let to = payer.destination(&worker, &log)?;
        let initial = log.clone();
        payer.command(&worker, &mut log, &format!("send|{}|{to}", "1".repeat(32)))?;
        let first = new_id(&initial, &log);
        payer.command(&worker, &mut log, &format!("send|{}|{to}", "2".repeat(32)))?;

        let mut incoming = log.clone();
        let predecessor = incoming.remove(&first).expect("nonce zero");
        let before = incoming.clone();
        let secret = worker.secret.clone();
        expire(
            &worker.keys,
            &payer.keys.contact()?,
            &mut incoming,
            &mut worker.secret,
        )?;
        assert_eq!(
            incoming.keys().collect::<Vec<_>>(),
            before.keys().collect::<Vec<_>>()
        );
        assert_eq!(worker.secret, secret);
        let held = worker.view(&payer, &incoming)?;
        assert_eq!(held["status"], "held");
        for field in ["payer", "worker", "recovery"] {
            assert!(held.get(field).is_none());
        }

        incoming.insert(first, predecessor);
        let restored = worker.view(&payer, &incoming)?;
        assert_eq!(restored["status"], "ready");
        assert_eq!(restored["count"], 2);
        assert_eq!(restored, worker.view(&payer, &log)?);
        Ok(())
    }

    fn new_id(before: &Log, after: &Log) -> String {
        assert_eq!(after.len(), before.len() + 1);
        assert!(before.keys().all(|id| after.contains_key(id)));
        let mut added = after.keys().filter(|id| !before.contains_key(*id));
        let id = added.next().expect("one new event").clone();
        assert!(added.next().is_none());
        assert_eq!(id.len(), 64);
        id
    }

    fn assert_balances(view: &Value, payer: u64, worker: u64, count: u64, manual: u64) {
        assert_eq!(view["payer"], payer);
        assert_eq!(view["worker"], worker);
        assert_eq!(view["count"], count);
        assert_eq!(view["manual"], manual);
    }

    fn task<'a>(view: &'a Value, id: &str) -> &'a Value {
        let rows = view["rows"].as_array().expect("audit rows");
        let mut matches = rows.iter().filter(|row| row["id"] == id);
        let row = matches.next().expect("requested audit");
        assert!(matches.next().is_none());
        row
    }

    fn request(payer: &mut Actor, worker: &Actor, log: &mut Log) -> Result<String> {
        let to = payer.destination(worker, log)?;
        let command = format!("audit|25.0|same|{to}|{}", "1".repeat(32));
        let before = log.clone();
        payer.run(worker, log, Some(&command), OBSERVED)?;
        let id = new_id(&before, log);

        for view in [payer.view(worker, log)?, worker.view(payer, log)?] {
            assert_balances(&view, 15, 0, 0, 0);
            let row = task(&view, &id);
            assert_eq!(row["draft"], "25.0");
            assert_eq!(row["authorAI"], "same");
            assert_eq!(row["result"], "");
        }
        Ok(id)
    }

    #[test]
    fn separate_wallets_bind_roles_and_reject_second_setup() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        let p = payer.view(&worker, &log)?;
        let w = worker.view(&payer, &log)?;

        assert_eq!(p["status"], "ready");
        assert_eq!(w["status"], "ready");
        assert_eq!(p["role"], "payer");
        assert_eq!(w["role"], "worker");
        assert_eq!(p["from"], w["from"]);
        assert_eq!(p["to"], w["to"]);
        assert_ne!(p["from"], p["to"]);
        assert_eq!(p["from"].as_str().expect("payer address").len(), 40);
        assert_eq!(p["to"].as_str().expect("worker address").len(), 40);
        assert_balances(&p, 15, 0, 0, 0);
        assert_balances(&w, 15, 0, 0, 0);

        let payer_secret = payer.secret.clone();
        let worker_secret = worker.secret.clone();
        let before = serde_json::to_vec(&log)?;

        assert!(payer.command(&worker, &mut log, "payer").is_err());
        assert!(payer.command(&worker, &mut log, "worker").is_err());
        assert!(worker.command(&payer, &mut log, "worker").is_err());
        assert!(worker.command(&payer, &mut log, "payer").is_err());

        assert!(payer.secret == payer_secret);
        assert!(worker.secret == worker_secret);
        assert_eq!(serde_json::to_vec(&log)?, before);
        assert_eq!(payer.view(&worker, &log)?, p);
        assert_eq!(worker.view(&payer, &log)?, w);
        Ok(())
    }

    #[test]
    fn manual_transfer_rejects_request_replay_without_another_debit() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        let to = payer.destination(&worker, &log)?;
        let command = format!("send|{}|{to}", "2".repeat(32));
        let before = log.clone();

        assert!(worker.command(&payer, &mut log, &command).is_err());
        assert_eq!(serde_json::to_vec(&log)?, serde_json::to_vec(&before)?);

        payer.command(&worker, &mut log, &command)?;
        let _payment_id = new_id(&before, &log);
        let saved = serde_json::to_vec(&log)?;

        for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
            assert_balances(&view, 13, 1, 1, 1);
        }

        let mut restored: Log = serde_json::from_slice(&saved)?;
        assert!(payer.command(&worker, &mut restored, &command).is_err());
        payer.run(&worker, &mut restored, None, OBSERVED)?;
        payer.run(&worker, &mut restored, None, OBSERVED)?;
        assert_eq!(serde_json::to_vec(&restored)?, saved);

        for view in [
            payer.view(&worker, &restored)?,
            worker.view(&payer, &restored)?,
        ] {
            assert_balances(&view, 13, 1, 1, 1);
        }
        Ok(())
    }

    #[test]
    fn matching_observations_correct_both_wrong_ai_answers_and_pay_once() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        let id = request(&mut payer, &worker, &mut log)?;
        let to = payer.destination(&worker, &log)?;
        let manual = format!("send|{}|{to}", "3".repeat(32));
        let second = format!("audit|26.0|same|{to}|{}", "4".repeat(32));
        let pending = serde_json::to_vec(&log)?;

        assert!(payer.command(&worker, &mut log, &manual).is_err());
        assert!(
            payer
                .run(&worker, &mut log, Some(&second), OBSERVED)
                .is_err()
        );
        payer.run(&worker, &mut log, None, OBSERVED)?;
        assert_eq!(serde_json::to_vec(&log)?, pending);

        let finding = format!("find|{id}|same");
        let before_finding = log.clone();
        worker.run(&payer, &mut log, Some(&finding), OBSERVED)?;
        let _finding_id = new_id(&before_finding, &log);

        for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
            assert_balances(&view, 15, 0, 0, 0);
            let row = task(&view, &id);
            assert_eq!(row["authorAI"], "same");
            assert_eq!(row["workerAI"], "same");
            assert_eq!(row["result"], "");
        }

        let before_payment = log.clone();
        payer.run(&worker, &mut log, None, OBSERVED)?;
        let _payment_id = new_id(&before_payment, &log);
        let paid = serde_json::to_vec(&log)?;

        for _ in 0..3 {
            payer.run(&worker, &mut log, None, OBSERVED)?;
            worker.run(&payer, &mut log, None, OBSERVED)?;
        }
        assert_eq!(serde_json::to_vec(&log)?, paid);

        for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
            assert_balances(&view, 13, 1, 1, 0);
            let row = task(&view, &id);
            assert_eq!(row["draft"], "25.0");
            assert_eq!(row["authorAI"], "same");
            assert_eq!(row["workerAI"], "same");
            assert_eq!(row["state"], "paid");
            assert_eq!(row["result"], "26.0");
        }
        Ok(())
    }

    #[test]
    fn mismatched_finding_or_changed_payer_recheck_never_pays() -> Result<()> {
        for (finding_read, recheck) in [
            (OTHER_FILES, OBSERVED),
            (OTHER_VERSION, OBSERVED),
            (OTHER_FILES, OTHER_FILES),
            (OTHER_VERSION, OTHER_VERSION),
            (OBSERVED, OTHER_FILES),
            (OBSERVED, OTHER_VERSION),
        ] {
            let (mut payer, mut worker, mut log) = wallets()?;
            let id = request(&mut payer, &worker, &mut log)?;
            let finding = format!("find|{id}|different");
            let before_finding = log.clone();

            worker.run(&payer, &mut log, Some(&finding), finding_read)?;
            let _finding_id = new_id(&before_finding, &log);
            let unpaid = serde_json::to_vec(&log)?;

            for _ in 0..3 {
                payer.run(&worker, &mut log, None, recheck)?;
            }
            assert_eq!(serde_json::to_vec(&log)?, unpaid);

            for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
                assert_balances(&view, 15, 0, 0, 0);
                let row = task(&view, &id);
                assert_ne!(row["state"], "paid");
                assert_eq!(row["result"], "");
            }
        }
        Ok(())
    }

    #[test]
    fn conflicting_findings_freeze_issuance_and_preserve_payment_in_either_order() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        let id = request(&mut payer, &worker, &mut log)?;
        let to = payer.destination(&worker, &log)?;
        let base = log.clone();
        let mut alternate = base.clone();
        let same = format!("find|{id}|same");
        let different = format!("find|{id}|different");

        worker.run(&payer, &mut log, Some(&same), OBSERVED)?;
        worker.run(&payer, &mut alternate, Some(&different), OBSERVED)?;
        let first_id = new_id(&base, &log);
        let second_id = new_id(&base, &alternate);
        assert_ne!(first_id, second_id);

        let second_event = alternate
            .get(&second_id)
            .expect("alternative signed finding")
            .clone();
        crypto::verify(
            &payer.keys.contact()?,
            &worker.keys.contact()?,
            &second_event,
        )?;

        let one_finding = log.clone();
        payer.run(&worker, &mut log, None, OBSERVED)?;
        let payment_id = new_id(&one_finding, &log);
        let payment_event = log.get(&payment_id).expect("signed payment").clone();

        for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
            assert_balances(&view, 13, 1, 1, 0);
            assert_eq!(task(&view, &id)["state"], "paid");
            assert_eq!(task(&view, &id)["result"], "26.0");
        }

        let mut early_conflict = one_finding.clone();
        assert!(
            early_conflict
                .insert(second_id.clone(), second_event.clone())
                .is_none()
        );
        let disputed_unpaid = serde_json::to_vec(&early_conflict)?;
        for _ in 0..2 {
            payer.run(&worker, &mut early_conflict, None, OBSERVED)?;
        }
        assert_eq!(serde_json::to_vec(&early_conflict)?, disputed_unpaid);

        for view in [
            payer.view(&worker, &early_conflict)?,
            worker.view(&payer, &early_conflict)?,
        ] {
            assert_eq!(view["status"], "held");
            assert_balances(&view, 15, 0, 0, 0);
            assert_eq!(task(&view, &id)["result"], "");
        }

        assert!(log.insert(second_id, second_event).is_none());
        assert!(
            early_conflict
                .insert(payment_id.clone(), payment_event)
                .is_none()
        );
        assert_eq!(
            serde_json::to_vec(&log)?,
            serde_json::to_vec(&early_conflict)?
        );

        let late_payer = payer.view(&worker, &log)?;
        let late_worker = worker.view(&payer, &log)?;
        assert_eq!(late_payer, payer.view(&worker, &early_conflict)?);
        assert_eq!(late_worker, worker.view(&payer, &early_conflict)?);

        for view in [&late_payer, &late_worker] {
            assert_eq!(view["status"], "held");
            assert_balances(view, 13, 1, 1, 0);
            let row = task(view, &id);
            assert_eq!(row["state"], "held");
            assert_eq!(row["result"], "");
        }

        let manual = format!("send|{}|{to}", "5".repeat(32));
        let audit = format!("audit|25.0|same|{to}|{}", "6".repeat(32));
        for disputed in [&mut log, &mut early_conflict] {
            let frozen = serde_json::to_vec(&*disputed)?;
            assert!(payer.command(&worker, disputed, &manual).is_err());
            assert!(
                payer
                    .run(&worker, disputed, Some(&audit), OBSERVED)
                    .is_err()
            );

            for _ in 0..3 {
                payer.run(&worker, disputed, None, OBSERVED)?;
                worker.run(&payer, disputed, None, OBSERVED)?;
            }

            assert!(disputed.contains_key(&payment_id));
            assert_eq!(serde_json::to_vec(&*disputed)?, frozen);
            assert_eq!(payer.view(&worker, disputed)?, late_payer);
            assert_eq!(worker.view(&payer, disputed)?, late_worker);
        }
        Ok(())
    }
    fn trial_at(
        actor: &mut Actor,
        peer: &Actor,
        log: &mut Log,
        command: Option<&str>,
        read: Measurement,
        now: u64,
    ) -> Result<()> {
        process_at(
            &actor.keys,
            &peer.keys.contact()?,
            log,
            &mut actor.secret,
            command,
            read,
            now,
        )
    }

    #[test]
    fn expiry_boundary_rollback_and_received_finding_protection() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        let issued = 4_102_444_800u64;
        let to = payer.destination(&worker, &log)?;
        let audit = format!("audit|25.0|same|{to}|{}", "1".repeat(32));
        let before = log.clone();
        trial_at(
            &mut payer,
            &worker,
            &mut log,
            Some(&audit),
            OBSERVED,
            issued,
        )?;
        let id = new_id(&before, &log);
        let initial = payer.view(&worker, &log)?;
        assert_eq!(task(&initial, &id)["deadline"], issued + 60);

        let mut rollback = log.clone();
        let _ = trial_at(
            &mut payer,
            &worker,
            &mut rollback,
            None,
            OBSERVED,
            issued - 1,
        );
        assert_eq!(serde_json::to_vec(&rollback)?, serde_json::to_vec(&log)?);
        assert!(
            expire(
                &payer.keys,
                &worker.keys.contact()?,
                &mut rollback,
                &mut payer.secret,
            )
            .is_err()
        );
        assert_eq!(serde_json::to_vec(&rollback)?, serde_json::to_vec(&log)?);

        for seconds in [59u64, 60, 61] {
            let mut branch = log.clone();
            trial_at(
                &mut payer,
                &worker,
                &mut branch,
                None,
                OBSERVED,
                issued + seconds,
            )?;
            let view = payer.view(&worker, &branch)?;
            assert_balances(&view, 15, 0, 0, 0);
            let row = task(&view, &id);
            assert_eq!(row["deadline"], issued + 60);
            assert_eq!(row["result"], "");
            if seconds == 59 {
                assert!(branch.keys().eq(log.keys()));
                assert_eq!(row["state"], task(&initial, &id)["state"]);
            } else {
                new_id(&log, &branch);
                assert_eq!(row["state"], "expired");
                let closed = branch.clone();
                trial_at(
                    &mut payer,
                    &worker,
                    &mut branch,
                    None,
                    OBSERVED,
                    issued + 120,
                )?;
                assert!(branch.keys().eq(closed.keys()));
            }
        }

        let mut answered = log.clone();
        let find = format!("find|{id}|same");
        trial_at(
            &mut worker,
            &payer,
            &mut answered,
            Some(&find),
            OBSERVED,
            issued + 59,
        )?;
        new_id(&log, &answered);
        let pending = answered.clone();
        expire(
            &payer.keys,
            &worker.keys.contact()?,
            &mut answered,
            &mut payer.secret,
        )?;
        assert!(answered.keys().eq(pending.keys()));
        trial_at(
            &mut payer,
            &worker,
            &mut answered,
            None,
            OTHER_FILES,
            issued + 61,
        )?;
        let view = payer.view(&worker, &answered)?;
        assert_eq!(task(&view, &id)["state"], "pending");
        assert_eq!(task(&view, &id)["result"], "");
        assert_balances(&view, 15, 0, 0, 0);
        assert!(answered.keys().eq(pending.keys()));

        let cancel = format!("cancel|{id}");
        assert!(
            trial_at(
                &mut payer,
                &worker,
                &mut answered,
                Some(&cancel),
                OBSERVED,
                issued + 62,
            )
            .is_err()
        );
        assert!(answered.keys().eq(pending.keys()));
        trial_at(
            &mut payer,
            &worker,
            &mut answered,
            None,
            OBSERVED,
            issued + 63,
        )?;
        new_id(&pending, &answered);
        let paid = payer.view(&worker, &answered)?;
        assert_balances(&paid, 13, 1, 1, 0);
        assert_eq!(task(&paid, &id)["state"], "paid");
        assert_eq!(task(&paid, &id)["result"], "26.0");
        assert_eq!(outstanding(&answered), 0);

        let settled = answered.clone();
        assert!(
            trial_at(
                &mut payer,
                &worker,
                &mut answered,
                Some(&cancel),
                OBSERVED,
                issued + 64,
            )
            .is_err()
        );
        assert!(answered.keys().eq(settled.keys()));

        let mut cancelled = log.clone();
        trial_at(
            &mut payer,
            &worker,
            &mut cancelled,
            Some(&cancel),
            OBSERVED,
            issued + 59,
        )?;
        new_id(&log, &cancelled);
        let mut fork = cancelled.clone();
        fork.extend(settled.clone());
        let mut reverse = settled;
        reverse.extend(cancelled);
        for mut branch in [fork, reverse] {
            let held = payer.view(&worker, &branch)?;
            assert_ne!(held["status"], "ready");
            assert_balances(&held, 13, 1, 1, 0);
            assert!(held["recovery"].is_null());
            let next = format!("audit|25.0|same|{to}|{}", "2".repeat(32));
            let snapshot = branch.clone();
            assert!(
                trial_at(
                    &mut payer,
                    &worker,
                    &mut branch,
                    Some(&next),
                    OBSERVED,
                    issued + 65,
                )
                .is_err()
            );
            assert!(branch.keys().eq(snapshot.keys()));
        }
        Ok(())
    }

    #[test]
    fn cancellation_preserves_late_mismatch_without_payment_or_reopening() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        let issued = 1_700_000_000u64;
        let to = payer.destination(&worker, &log)?;
        let audit = format!("audit|25.0|same|{to}|{}", "1".repeat(32));
        let before = log.clone();
        trial_at(
            &mut payer,
            &worker,
            &mut log,
            Some(&audit),
            OBSERVED,
            issued,
        )?;
        let id = new_id(&before, &log);
        let cancel = format!("cancel|{id}");
        let waiting = log.clone();
        assert!(
            trial_at(
                &mut worker,
                &payer,
                &mut log,
                Some(&cancel),
                OBSERVED,
                issued + 1,
            )
            .is_err()
        );
        assert!(log.keys().eq(waiting.keys()));

        let mut offline = waiting.clone();
        let find = format!("find|{id}|same");
        trial_at(
            &mut worker,
            &payer,
            &mut offline,
            Some(&find),
            OTHER_FILES,
            issued + 2,
        )?;
        let finding = new_id(&waiting, &offline);

        trial_at(
            &mut payer,
            &worker,
            &mut log,
            Some(&cancel),
            OBSERVED,
            issued + 3,
        )?;
        new_id(&waiting, &log);
        let cancelled = log.clone();
        assert!(
            trial_at(
                &mut payer,
                &worker,
                &mut log,
                Some(&cancel),
                OBSERVED,
                issued + 4,
            )
            .is_err()
        );
        assert!(log.keys().eq(cancelled.keys()));

        let mut expired = waiting.clone();
        expire(
            &payer.keys,
            &worker.keys.contact()?,
            &mut expired,
            &mut payer.secret,
        )?;
        new_id(&waiting, &expired);
        let snapshot = expired.clone();
        expire(
            &payer.keys,
            &worker.keys.contact()?,
            &mut expired,
            &mut payer.secret,
        )?;
        assert!(expired.keys().eq(snapshot.keys()));

        for (closed, state) in [(cancelled, "cancelled"), (expired, "expired")] {
            let close = new_id(&waiting, &closed);
            assert_eq!(outstanding(&closed), 1);
            let mut forward = closed.clone();
            forward.extend(offline.clone());
            let mut reverse = offline.clone();
            reverse.extend(closed);
            for mut branch in [forward, reverse] {
                let merged = branch.clone();
                branch.extend(merged.clone());
                trial_at(
                    &mut payer,
                    &worker,
                    &mut branch,
                    None,
                    OBSERVED,
                    issued + 120,
                )?;
                assert!(branch.keys().eq(merged.keys()));
                assert!(branch.contains_key(&finding) && branch.contains_key(&close));
                assert_eq!(outstanding(&branch), 0);
                for view in [payer.view(&worker, &branch)?, worker.view(&payer, &branch)?] {
                    assert_eq!(view["status"], "ready");
                    assert_balances(&view, 15, 0, 0, 0);
                    assert_eq!(task(&view, &id)["state"], state);
                    assert_eq!(task(&view, &id)["result"], "");
                    assert!(view["recovery"].is_null());
                }
                let next = format!("audit|25.0|same|{to}|{}", "2".repeat(32));
                trial_at(
                    &mut payer,
                    &worker,
                    &mut branch,
                    Some(&next),
                    OBSERVED,
                    issued + 121,
                )?;
                new_id(&merged, &branch);
            }
        }
        Ok(())
    }

    #[test]
    fn identical_roles_require_two_distinct_confirmations_before_new_business() -> Result<()> {
        let (mut payer, mut worker) = (Actor::new()?, Actor::new()?);
        let (mut log, mut other) = (Log::new(), Log::new());
        payer.command(&worker, &mut log, "payer")?;
        worker.command(&payer, &mut other, "payer")?;
        if log.values().next().unwrap().body.author > other.values().next().unwrap().body.author {
            std::mem::swap(&mut payer, &mut worker);
        }
        log.extend(other);
        let original = log.clone();
        let proposed = payer.view(&worker, &log)?;
        let peer = worker.view(&payer, &log)?;
        assert_eq!(proposed["role"], "payer");
        assert_eq!(peer["role"], "worker");
        assert_eq!(proposed["from"], peer["from"]);
        assert_eq!(proposed["to"], peer["to"]);
        assert_ne!(proposed["from"], proposed["to"]);
        assert_eq!(proposed["from"].as_str().unwrap().len(), 40);
        assert_eq!(proposed["to"].as_str().unwrap().len(), 40);
        let token = proposed["recovery"]["token"].as_str().unwrap();
        assert!(hex(token, 64));
        for view in [&proposed, &peer] {
            assert_ne!(view["status"], "ready");
            assert!(view.get("payer").is_none() && view.get("worker").is_none());
            assert_eq!(view["recovery"]["kind"], "roles");
            assert_eq!(view["recovery"]["task"], "");
            assert_eq!(view["recovery"]["token"], token);
            assert_eq!(view["recovery"]["mine"], false);
            assert_eq!(view["recovery"]["theirs"], false);
        }

        let wrong = format!(
            "recover|{}{}",
            if token.starts_with('0') { "1" } else { "0" },
            &token[1..]
        );
        assert!(payer.command(&worker, &mut log, &wrong).is_err());
        assert!(
            payer
                .command(&worker, &mut log, &format!("recover|{token}|unknown"))
                .is_err()
        );
        assert!(log.keys().eq(original.keys()));

        let recover = format!("recover|{token}");
        payer.command(&worker, &mut log, &recover)?;
        let first = new_id(&original, &log);
        let one = log.clone();
        let mine = payer.view(&worker, &log)?;
        let theirs = worker.view(&payer, &log)?;
        assert_eq!(mine["recovery"]["mine"], true);
        assert_eq!(mine["recovery"]["theirs"], false);
        assert_eq!(theirs["recovery"]["mine"], false);
        assert_eq!(theirs["recovery"]["theirs"], true);
        for view in [&mine, &theirs] {
            assert!(view.get("payer").is_none() && view.get("worker").is_none());
            assert_eq!(view["recovery"]["token"], token);
        }

        let to = proposed["to"].as_str().unwrap();
        let send = format!("send|{}|{to}", "2".repeat(32));
        let audit = format!("audit|25.0|same|{to}|{}", "3".repeat(32));
        assert!(payer.command(&worker, &mut log, &recover).is_err());
        assert!(payer.command(&worker, &mut log, &send).is_err());
        assert!(
            payer
                .run(&worker, &mut log, Some(&audit), OBSERVED)
                .is_err()
        );
        assert!(log.keys().eq(one.keys()));

        worker.command(&payer, &mut log, &recover)?;
        let second = new_id(&one, &log);
        assert_ne!(first, second);
        for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
            assert_eq!(view["status"], "ready");
            assert_balances(&view, 15, 0, 0, 0);
            assert!(view["recovery"].is_null());
            assert_eq!(view["from"], proposed["from"]);
            assert_eq!(view["to"], proposed["to"]);
        }
        let bound = log.clone();
        assert!(worker.command(&payer, &mut log, &recover).is_err());
        assert!(log.keys().eq(bound.keys()));

        payer.command(&worker, &mut log, &send)?;
        new_id(&bound, &log);
        assert_balances(&payer.view(&worker, &log)?, 13, 1, 1, 1);
        let sent = log.clone();
        payer.run(&worker, &mut log, Some(&audit), OBSERVED)?;
        let id = new_id(&sent, &log);
        let find = format!("find|{id}|same");
        worker.run(&payer, &mut log, Some(&find), OBSERVED)?;
        payer.run(&worker, &mut log, None, OBSERVED)?;
        let paid = worker.view(&payer, &log)?;
        assert_balances(&paid, 11, 2, 2, 1);
        assert_eq!(task(&paid, &id)["state"], "paid");
        assert!(log.contains_key(&first) && log.contains_key(&second));
        Ok(())
    }

    #[test]
    fn mismatch_resolution_preserves_prior_payment_and_conflicting_findings_hold() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        let first = request(&mut payer, &worker, &mut log)?;
        let find_first = format!("find|{first}|same");
        worker.run(&payer, &mut log, Some(&find_first), OBSERVED)?;
        payer.run(&worker, &mut log, None, OBSERVED)?;
        assert_balances(&payer.view(&worker, &log)?, 13, 1, 1, 0);

        let to = payer.destination(&worker, &log)?;
        let audit = format!("audit|25.0|same|{to}|{}", "2".repeat(32));
        let prior = log.clone();
        payer.run(&worker, &mut log, Some(&audit), OBSERVED)?;
        let id = new_id(&prior, &log);
        let waiting = log.clone();
        let find = format!("find|{id}|same");
        worker.run(&payer, &mut log, Some(&find), OTHER_FILES)?;
        let finding = new_id(&waiting, &log);
        assert_eq!(outstanding(&log), 2);
        let held = payer.view(&worker, &log)?;
        assert_balances(&held, 13, 1, 1, 0);
        assert_eq!(held["recovery"]["kind"], "mismatch");
        assert_eq!(held["recovery"]["task"], id);
        let token = held["recovery"]["token"].as_str().unwrap();
        assert!(hex(token, 64));
        assert_eq!(worker.view(&payer, &log)?["recovery"]["token"], token);
        let recover = format!("recover|{token}");

        let mut alternate = waiting.clone();
        worker.run(&payer, &mut alternate, Some(&find), OTHER_VERSION)?;
        let second = new_id(&waiting, &alternate);
        assert_ne!(second, finding);
        let alternate_view = payer.view(&worker, &alternate)?;
        assert_eq!(alternate_view["recovery"]["kind"], "mismatch");
        assert_ne!(alternate_view["recovery"]["token"], token);
        assert!(payer.command(&worker, &mut alternate, &recover).is_err());
        let mut forward = alternate.clone();
        forward.extend(log.clone());
        let mut reverse = log.clone();
        reverse.extend(alternate);
        for mut conflicting in [forward, reverse] {
            let hard = payer.view(&worker, &conflicting)?;
            assert_ne!(hard["status"], "ready");
            assert_balances(&hard, 13, 1, 1, 0);
            assert!(hard["recovery"].is_null());
            let damaged = conflicting.clone();
            assert!(payer.command(&worker, &mut conflicting, &recover).is_err());
            assert!(conflicting.keys().eq(damaged.keys()));
        }

        let mismatch = log.clone();
        worker.command(&payer, &mut log, &recover)?;
        new_id(&mismatch, &log);
        assert_eq!(outstanding(&log), 1);
        let one = log.clone();
        let pending = payer.view(&worker, &log)?;
        assert_balances(&pending, 13, 1, 1, 0);
        assert_eq!(pending["recovery"]["mine"], false);
        assert_eq!(pending["recovery"]["theirs"], true);
        assert!(worker.command(&payer, &mut log, &recover).is_err());
        let next = format!("audit|25.0|same|{to}|{}", "3".repeat(32));
        assert!(payer.run(&worker, &mut log, Some(&next), OBSERVED).is_err());
        assert!(log.keys().eq(one.keys()));

        payer.command(&worker, &mut log, &recover)?;
        new_id(&one, &log);
        assert_eq!(outstanding(&log), 0);
        assert!(prior.keys().all(|key| log.contains_key(key)));
        assert!(log.contains_key(&finding));
        for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
            assert_eq!(view["status"], "ready");
            assert_balances(&view, 13, 1, 1, 0);
            assert_eq!(task(&view, &first)["state"], "paid");
            assert_eq!(task(&view, &id)["state"], "resolved");
            assert_eq!(task(&view, &id)["result"], "");
            assert!(view["recovery"].is_null());
        }
        let resolved = log.clone();
        assert!(payer.command(&worker, &mut log, &recover).is_err());
        payer.run(&worker, &mut log, None, OBSERVED)?;
        assert!(log.keys().eq(resolved.keys()));

        payer.run(&worker, &mut log, Some(&next), OBSERVED)?;
        let next_id = new_id(&resolved, &log);
        let next_find = format!("find|{next_id}|same");
        worker.run(&payer, &mut log, Some(&next_find), OBSERVED)?;
        payer.run(&worker, &mut log, None, OBSERVED)?;
        let after = payer.view(&worker, &log)?;
        assert_balances(&after, 11, 2, 2, 0);
        assert_eq!(task(&after, &id)["state"], "resolved");
        assert_eq!(task(&after, &next_id)["state"], "paid");
        Ok(())
    }

    #[test]
    fn cancelled_tasks_reserve_late_finding_capacity_before_next_audit() -> Result<()> {
        let (mut payer, mut worker, mut log) = wallets()?;
        assert_eq!(outstanding(&log), 0);
        let id = request(&mut payer, &worker, &mut log)?;
        let waiting = log.clone();
        assert_eq!(outstanding(&waiting), 3);
        let free = LIMIT - waiting.len() - 3;
        assert!(corelogic::room(&waiting, free));
        assert!(!corelogic::room(&waiting, free + 1));

        let cancel = format!("cancel|{id}");
        payer.run(&worker, &mut log, Some(&cancel), OBSERVED)?;
        new_id(&waiting, &log);
        assert_eq!(outstanding(&log), 1);
        let free = LIMIT - log.len() - 1;
        assert!(corelogic::room(&log, free));
        assert!(!corelogic::room(&log, free + 1));
        assert!(corelogic::room(&log, 4));

        let mut offline = waiting.clone();
        let find = format!("find|{id}|same");
        worker.run(&payer, &mut offline, Some(&find), OTHER_FILES)?;
        let finding = new_id(&waiting, &offline);
        assert_eq!(outstanding(&offline), 2);
        log.extend(offline);
        assert!(log.contains_key(&finding));
        assert_eq!(outstanding(&log), 0);
        assert!(corelogic::room(&log, free));
        assert!(!corelogic::room(&log, free + 1));
        let view = payer.view(&worker, &log)?;
        assert_balances(&view, 15, 0, 0, 0);
        assert_eq!(task(&view, &id)["state"], "cancelled");
        assert!(view["recovery"].is_null());
        Ok(())
    }

    #[test]
    fn signed_legacy_audit_decodes_without_deadline_and_allows_cancellation() -> Result<()> {
        let (mut payer, worker, mut log) = wallets()?;
        let issued = 1_700_000_000u64;
        let to = payer.destination(&worker, &log)?;
        let audit = format!("audit|25.0|same|{to}|{}", "1".repeat(32));
        let before = log.clone();
        trial_at(
            &mut payer,
            &worker,
            &mut log,
            Some(&audit),
            OBSERVED,
            issued,
        )?;
        let v2 = new_id(&before, &log);
        let mut body = log.remove(&v2).unwrap().body;

        let position = body.text.find(r#""issued":"#).expect("v2 issued");
        let start = body.text[..position].rfind('{').expect("audit object");
        let end = position + body.text[position..].find('}').expect("audit end");
        let fields: Value = serde_json::from_str(&body.text[start..=end])?;
        assert_eq!(fields["issued"], issued);
        assert_eq!(fields["deadline"], issued + 60);
        let legacy = format!(
            r#"{{"type":"audit-v1","wallets":{},"draft":{},"ai":{},"commitment":{}}}"#,
            fields["wallets"], fields["draft"], fields["ai"], fields["commitment"],
        );
        body.text.replace_range(start..=end, &legacy);
        assert!(!body.text.contains(r#""issued":"#));
        assert!(!body.text.contains(r#""deadline":"#));
        corelogic::validate(&body)?;
        let id = corelogic::id(&body)?;
        assert_ne!(id, v2);
        let peer = worker.keys.contact()?;
        let event = payer.keys.sign(&peer, body)?;
        assert!(log.insert(id.clone(), event).is_none());

        for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
            assert_balances(&view, 15, 0, 0, 0);
            let row = task(&view, &id);
            assert_eq!(row["deadline"], 0);
            assert_eq!(row["draft"], "25.0");
            assert_eq!(row["authorAI"], "same");
            assert_eq!(row["result"], "");
        }

        let waiting = log.clone();
        expire(&payer.keys, &peer, &mut log, &mut payer.secret)?;
        trial_at(
            &mut payer,
            &worker,
            &mut log,
            None,
            OBSERVED,
            issued + 86_400,
        )?;
        assert!(log.keys().eq(waiting.keys()));
        let cancel = format!("cancel|{id}");
        trial_at(
            &mut payer,
            &worker,
            &mut log,
            Some(&cancel),
            OBSERVED,
            issued + 86_401,
        )?;
        new_id(&waiting, &log);
        for view in [payer.view(&worker, &log)?, worker.view(&payer, &log)?] {
            assert_balances(&view, 15, 0, 0, 0);
            assert_eq!(task(&view, &id)["deadline"], 0);
            assert_eq!(task(&view, &id)["state"], "cancelled");
            assert_eq!(task(&view, &id)["result"], "");
            assert!(view["recovery"].is_null());
        }
        Ok(())
    }
}
