// session/actors.rs
// In-memory synthetic actors.
use anyhow::{Context, Result, bail, ensure};
use awl::{ledger, wire};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::Private;
use openssl::sha::sha256;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const CHAIN: &str = "awl-session-test";
const COMMIT: &str = "demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SCHEME: &str = "git-sha1-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    Alice,
    Bob,
    Worker,
    Internal,
    External,
}
use Role::*;

impl Role {
    fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "alice" => Alice,
            "bob" => Bob,
            "worker" => Worker,
            "internal" => Internal,
            "external" => External,
            _ => bail!("unknown role"),
        })
    }
    fn owner(self) -> Option<Self> {
        match self {
            Worker | Internal => Some(Alice),
            External => Some(Bob),
            _ => None,
        }
    }
}

struct Key {
    role: Role,
    secret: EcKey<Private>,
    public: String,
    addr: String,
    cap: u64,
}
impl Key {
    fn new(role: Role) -> Result<Self> {
        let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
        let secret = EcKey::generate(&group)?;
        let mut ctx = BigNumContext::new()?;
        let raw =
            secret
                .public_key()
                .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
        let addr = hex::encode(&sha256(&raw)[..20]);
        Ok(Self {
            role,
            secret,
            public: hex::encode(raw),
            addr,
            cap: 50,
        })
    }
    fn low_s(&self, body: &Value) -> Result<String> {
        let sig = EcdsaSig::sign(&sha256(&wire::canonical(body)), &self.secret)?;
        let mut order = BigNum::new()?;
        let mut ctx = BigNumContext::new()?;
        self.secret.group().order(&mut order, &mut ctx)?;
        let mut other = BigNum::new()?;
        other.checked_sub(&order, sig.s())?;
        let sig = if sig.s().ucmp(&other).is_gt() {
            EcdsaSig::from_private_components(sig.r().to_owned()?, other)?
        } else {
            sig
        };
        Ok(hex::encode(sig.to_der()?))
    }
}

struct View<'a> {
    meta: &'a Value,
    blocks: &'a [Value],
    state: Value,
}
impl<'a> View<'a> {
    fn load(meta: &'a Value, blocks: &'a [Value], now: u64) -> Result<Self> {
        ensure!(
            meta["chain_id"] == CHAIN && blocks.len() <= super::MAX_BLOCKS,
            "wrong chain or block limit"
        );
        Ok(Self {
            meta,
            blocks,
            state: ledger::replay(meta, blocks, now)?,
        })
    }
    fn bodies(&self) -> impl Iterator<Item = &Value> {
        self.blocks
            .iter()
            .flat_map(|b| b["transactions"].as_array().into_iter().flatten())
            .filter_map(|r| r.get("body"))
    }
    fn count(&self, field: &str, k: &Key) -> Result<u64> {
        match self.state[field]
            .as_object()
            .context("missing counter map")?
            .get(&k.addr)
        {
            None => Ok(0),
            Some(v) => v.as_u64().context("invalid counter"),
        }
    }
    fn unused(&self, k: &Key) -> bool {
        !self.bodies().any(|b| match b["type"].as_str() {
            Some("HUMAN_REGISTER") => b["sender"] == k.addr,
            Some("AI_REGISTER" | "AI_REVOKE") => b["payload"]["agent_address"] == k.addr,
            _ => false,
        })
    }
    fn owner_pair(&self, o: &Key, a: &Key) -> Result<()> {
        ensure!(
            a.role.owner() == Some(o.role) && o.addr != a.addr,
            "wrong owner"
        );
        ensure!(
            self.bodies().any(|b| b["type"] == "HUMAN_REGISTER"
                && b["sender"] == o.addr
                && b["sender_pubkey"] == o.public),
            "owner unregistered"
        );
        Ok(())
    }
    fn registered_pair(&self, o: &Key, a: &Key) -> Result<()> {
        self.owner_pair(o, a)?;
        ensure!(
            self.bodies().any(|b| b["type"] == "AI_REGISTER"
                && b["sender"] == o.addr
                && b["sender_pubkey"] == o.public
                && b["payload"]["agent_address"] == a.addr
                && b["payload"]["agent_pubkey"] == a.public),
            "agent unregistered"
        );
        Ok(())
    }
    fn pair(&self, o: &Key, a: &Key, new: bool) -> Result<()> {
        if new {
            self.owner_pair(o, a)?;
            ensure!(self.unused(a), "agent already registered or revoked");
        } else {
            self.registered_pair(o, a)?;
            ensure!(
                !self
                    .bodies()
                    .any(|b| b["type"] == "AI_REVOKE" && b["payload"]["agent_address"] == a.addr),
                "agent revoked"
            );
        }
        Ok(())
    }
    fn body(&self, k: &Key, kind: &str, payload: Value) -> Result<Value> {
        let fee: u64 = match (k.role, kind) {
            (Alice | Bob, "HUMAN_REGISTER") => 2,
            (Alice | Bob, "AI_REGISTER") => 5,
            (Alice | Bob, "TRANSFER" | "AI_REVOKE") => 1,
            (Worker, "WORK_CLAIM") | (Internal | External, "ATTEST") => 1,
            _ => bail!("operation forbidden for role"),
        };
        let amount = if kind == "TRANSFER" {
            payload["amount"].as_u64().context("amount")?
        } else {
            0
        };
        ensure!(
            self.count("balances", k)? >= fee.checked_add(amount).context("debit overflow")?,
            "insufficient funds"
        );
        let nonce = self.count("nonces", k)?;
        ensure!(nonce <= i64::MAX as u64, "nonce overflow");
        Ok(
            json!({"version":2,"chain_id":CHAIN,"genesis":self.meta["genesis"],"type":kind,
            "sender":k.addr,"sender_pubkey":k.public,"fee":fee,"nonce":nonce,"payload":payload}),
        )
    }
    fn registration(&self, o: &Key, a: &Key) -> Result<Value> {
        self.pair(o, a, true)?;
        let name = match a.role {
            Worker => "Cafe Worker",
            Internal => "Internal Reviewer",
            External => "External Reviewer",
            _ => bail!("agent required"),
        };
        self.body(
            o,
            "AI_REGISTER",
            json!({"agent_address":a.addr,"agent_pubkey":a.public,
            "name":name,"model_label":"synthetic-demo"}),
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Draft {
    owner: Role,
    agent: Role,
    body: Value,
    owner_ok: String,
    agent_ok: String,
}
impl Draft {
    fn verify(&self, signer: Role, expected: &Value) -> Result<()> {
        ensure!(
            self.agent.owner() == Some(self.owner),
            "wrong registration roles"
        );
        let approved = if signer == self.owner {
            &self.owner_ok
        } else if signer == self.agent {
            &self.agent_ok
        } else {
            bail!("wrong signer")
        };
        ensure!(
            &wire::sha(&wire::canonical(&self.body)) == approved,
            "approval mismatch"
        );
        ensure!(&self.body == expected, "stale or substituted registration");
        Ok(())
    }
}

pub(super) struct Sweep {
    agent: Role,
    body: Value,
    challenge: String,
}
impl Sweep {
    fn confirmation(&self) -> String {
        let digest = wire::sha(&wire::canonical(&self.body));
        format!("confirm {digest} {}", self.challenge)
    }
    pub(super) fn prompt(&self) -> Value {
        json!({"synthetic_sweep":self.body,"confirm":self.confirmation()})
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Slot {
    Empty,
    Draft(Draft),
    Pending(Value),
}
pub(super) struct Actors {
    keys: BTreeMap<Role, Key>,
    slot: Slot,
}

fn bounded(s: &str) -> Result<u64> {
    ensure!(
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
        "invalid amount"
    );
    s.parse::<u64>()
        .ok()
        .filter(|n| (1..=50).contains(n))
        .context("amount outside 1..50")
}

impl Actors {
    pub(super) fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
            slot: Slot::Empty,
        }
    }
    fn key(&self, role: Role) -> Result<&Key> {
        self.keys
            .get(&role)
            .filter(|k| k.role == role)
            .context("missing or mismatched key")
    }
    fn named(&self, name: &str) -> Result<&Key> {
        self.key(Role::parse(name)?)
    }
    pub(super) fn address(&self, name: &str) -> Result<&str> {
        Ok(&self.named(name)?.addr)
    }
    pub(super) fn pending(&self) -> Option<&Value> {
        match &self.slot {
            Slot::Pending(r) => Some(r),
            _ => None,
        }
    }
    pub(super) fn drafted(&self) -> bool {
        matches!(self.slot, Slot::Draft(_))
    }
    pub(super) fn mined(&mut self) {
        if self.pending().is_some() {
            self.slot = Slot::Empty;
        }
    }
    fn sweep_body(&self, agent: Role, meta: &Value, blocks: &[Value], now: u64) -> Result<Value> {
        ensure!(matches!(self.slot, Slot::Empty), "slot occupied");
        let a = self.key(agent)?;
        let o = self.key(agent.owner().context("agent required")?)?;
        let v = View::load(meta, blocks, now)?;
        // Revocation preserves the registered owner's right to recover funds.
        v.registered_pair(o, a)?;
        // Agents must pay exactly the transfer minimum, with no miner tip.
        let settings = &meta["settings"];
        let fee = match settings["fee_mode"].as_str() {
            Some("miner") => 0,
            Some("burn") => settings["base_fee"].as_u64().context("invalid base fee")?,
            _ => bail!("unknown fee mode"),
        };
        let amount = v
            .count("balances", a)?
            .checked_sub(fee)
            .filter(|&n| n > 0)
            .context("insufficient funds")?;
        let nonce = v.count("nonces", a)?;
        ensure!(nonce <= i64::MAX as u64, "nonce overflow");
        Ok(json!({
            "version":2,"chain_id":CHAIN,"genesis":meta["genesis"],"type":"TRANSFER",
            "sender":a.addr,"sender_pubkey":a.public,"fee":fee,"nonce":nonce,
            "payload":{"recipient":o.addr,"amount":amount}
        }))
    }
    pub(super) fn prepare_sweep(
        &self,
        name: &str,
        meta: &Value,
        blocks: &[Value],
        now: u64,
    ) -> Result<Sweep> {
        let agent = Role::parse(name)?;
        let body = self.sweep_body(agent, meta, blocks, now)?;
        let mut random = [0_u8; 16];
        openssl::rand::rand_bytes(&mut random)?;
        Ok(Sweep {
            agent,
            body,
            challenge: hex::encode(random),
        })
    }
    pub(super) fn confirm_sweep(
        &mut self,
        sweep: Sweep,
        reply: &str,
        meta: &Value,
        blocks: &[Value],
        now: u64,
    ) -> Result<Value> {
        ensure!(reply == sweep.confirmation(), "confirmation mismatch");
        let body = self.sweep_body(sweep.agent, meta, blocks, now)?;
        ensure!(body == sweep.body, "stale or substituted sweep");
        let a = self.key(sweep.agent)?;
        let signatures = json!({(a.addr.as_str()):a.low_s(&body)?});
        self.queue(
            json!({"body":body,"signatures":signatures}),
            meta,
            blocks,
            now,
        )
    }
    pub(super) fn step(
        &mut self,
        words: &[&str],
        meta: &Value,
        blocks: &[Value],
        now: u64,
    ) -> Result<Value> {
        match words {
            ["send", "sweep", ..] => bail!("refused:no-prompt-source"),
            ["key", "show", name] => {
                let k = self.named(name)?;
                return Ok(json!({"role":name,"address":k.addr,"public_key":k.public}));
            }
            ["cancel"] => {
                ensure!(self.drafted(), "no registration draft");
                self.slot = Slot::Empty;
                return Ok(json!({"cancelled":true}));
            }
            _ => {}
        }
        ensure!(self.pending().is_none(), "pending record requires mining");
        ensure!(
            !self.drafted() || matches!(words, ["cosign", _]),
            "registration draft locked"
        );
        match words {
            ["key", "new", name] => {
                let role = Role::parse(name)?;
                ensure!(!self.keys.contains_key(&role), "key already exists");
                let k = Key::new(role)?;
                ensure!(
                    self.keys.values().all(|other| other.addr != k.addr),
                    "address collision"
                );
                let reply = json!({"role":name,"address":k.addr,"public_key":k.public});
                self.keys.insert(role, k);
                return Ok(reply);
            }
            ["key", "settings", name, raw] => {
                let role = Role::parse(name)?;
                let cap = bounded(raw)?;
                ensure!(role.owner().is_none(), "owner required");
                let k = self
                    .keys
                    .get_mut(&role)
                    .filter(|k| k.role == role)
                    .context("missing owner")?;
                k.cap = cap;
                return Ok(json!({"owner":name,"cap":cap}));
            }
            _ => {}
        }
        let v = View::load(meta, blocks, now)?;
        let (k, body, second) = match words {
            ["send", "register-human", name] => {
                let k = self.named(name)?;
                let label = match k.role {
                    Alice => "Demo Alice",
                    Bob => "Demo Bob",
                    _ => bail!("owner required"),
                };
                ensure!(v.unused(k), "already registered");
                (k, v.body(k, "HUMAN_REGISTER", json!({"name":label}))?, None)
            }
            ["send", "register-agent", owner, agent] => {
                let (o, a) = (self.named(owner)?, self.named(agent)?);
                let body = v.registration(o, a)?;
                let owner_ok = wire::sha(&wire::canonical(&body));
                let agent_ok = wire::sha(&wire::canonical(&v.registration(o, a)?));
                let reply = json!({"drafted":true,"digest":owner_ok,"nonce":body["nonce"]});
                self.slot = Slot::Draft(Draft {
                    owner: o.role,
                    agent: a.role,
                    body,
                    owner_ok,
                    agent_ok,
                });
                return Ok(reply);
            }
            ["cosign", name] => {
                let Slot::Draft(d) = &self.slot else {
                    bail!("no registration draft")
                };
                let (o, a) = (self.key(d.owner)?, self.named(name)?);
                ensure!(a.role == d.agent, "wrong cosigner");
                let expected = v.registration(o, a)?;
                d.verify(o.role, &expected)?;
                d.verify(a.role, &expected)?;
                (o, d.body.clone(), Some(a))
            }
            ["send", "transfer", owner, agent, raw] => {
                let (o, a) = (self.named(owner)?, self.named(agent)?);
                v.pair(o, a, false)?;
                let amount = bounded(raw)?;
                ensure!(
                    v.count("balances", a)?
                        .checked_add(amount)
                        .context("balance overflow")?
                        <= o.cap,
                    "funding cap"
                );
                (
                    o,
                    v.body(o, "TRANSFER", json!({"recipient":a.addr,"amount":amount}))?,
                    None,
                )
            }
            ["send", "revoke", owner, agent] => {
                let (o, a) = (self.named(owner)?, self.named(agent)?);
                v.pair(o, a, false)?;
                (
                    o,
                    v.body(o, "AI_REVOKE", json!({"agent_address":a.addr}))?,
                    None,
                )
            }
            ["send", "claim", "worker"] => {
                let a = self.key(Worker)?;
                v.pair(self.key(Alice)?, a, false)?;
                ensure!(
                    v.state["works"]
                        .as_object()
                        .context("missing works")?
                        .is_empty(),
                    "commit already claimed"
                );
                ensure!(
                    wire::commitment(SCHEME, COMMIT),
                    "invalid synthetic commitment"
                );
                (
                    a,
                    v.body(
                        a,
                        "WORK_CLAIM",
                        json!({"task_ref":"cafe0000000000000000000000000001",
                    "kind":"code","commitment_scheme":SCHEME,"output_commit":COMMIT}),
                    )?,
                    None,
                )
            }
            ["send", "attest", name, "pass" | "fail"] => {
                let a = self.named(name)?;
                ensure!(matches!(a.role, Internal | External), "reviewer required");
                v.pair(self.key(a.role.owner().context("owner")?)?, a, false)?;
                let works = v.state["works"].as_object().context("missing works")?;
                ensure!(works.len() == 1, "one confirmed work required");
                let (id, work) = works.iter().next().context("missing claim")?;
                ensure!(
                    work["body"]["sender"] == self.key(Worker)?.addr
                        && work["body"]["payload"]["output_commit"] == COMMIT,
                    "unexpected work"
                );
                (
                    a,
                    v.body(a, "ATTEST", json!({"work_id":id,"verdict":words[3]}))?,
                    None,
                )
            }
            _ => bail!("invalid actor command"),
        };
        let mut signatures = json!({(k.addr.as_str()):k.low_s(&body)?});
        if let Some(a) = second {
            signatures[a.addr.as_str()] = json!(a.low_s(&body)?);
        }
        let record = json!({"body":body,"signatures":signatures});
        self.queue(record, meta, blocks, now)
    }
    fn queue(&mut self, record: Value, meta: &Value, blocks: &[Value], now: u64) -> Result<Value> {
        ensure!(
            wire::record_form(&record, CHAIN, meta["genesis"].as_str().context("genesis")?)
                && wire::signatures(&record),
            "invalid signed record"
        );
        ledger::check_pending(meta, blocks, std::slice::from_ref(&record), now)?;
        let reply = json!({"pending":true,"id":wire::id(&record)});
        self.slot = Slot::Pending(record);
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 1700000040;
    struct Test(Actors, Value, Vec<Value>);
    impl Test {
        fn run(&mut self, s: &str) -> Result<Value> {
            self.0.step(
                &s.split_whitespace().collect::<Vec<_>>(),
                &self.1,
                &self.2,
                NOW,
            )
        }
        fn reject(&mut self, s: &str) -> String {
            let before = self.0.slot.clone();
            let keys = |a: &Actors| {
                a.keys
                    .values()
                    .map(|k| (k.role, k.addr.clone(), k.cap))
                    .collect::<Vec<_>>()
            };
            let old = keys(&self.0);
            let error = self.run(s).expect_err(s);
            assert_eq!(self.0.slot, before);
            assert_eq!(keys(&self.0), old);
            error.to_string()
        }
        fn prepare(&self) -> Result<Sweep> {
            self.0.prepare_sweep("worker", &self.1, &self.2, NOW)
        }
        fn confirm(&mut self, sweep: Sweep) -> Result<Value> {
            let reply = sweep.confirmation();
            self.0.confirm_sweep(sweep, &reply, &self.1, &self.2, NOW)
        }
        fn mine(&mut self, name: &str) -> Result<()> {
            let p: Vec<_> = self.0.pending().cloned().into_iter().collect();
            let b = ledger::mine(&self.1, &self.2, &p, self.0.address(name)?, NOW, 4096)?;
            self.2.push(b);
            ledger::replay(&self.1, &self.2, NOW)?;
            self.0.mined();
            Ok(())
        }
    }
    fn setup() -> Result<Test> {
        setup_with_fees("miner", 1)
    }
    fn setup_with_fees(mode: &str, base_fee: u64) -> Result<Test> {
        let (m, g) = ledger::init(
            CHAIN,
            &json!({"difficulty":0,"max_tx_per_block":3,"tail_reward":15,
            "base_fee":base_fee,"fee_mode":mode,"adjust_interval":32,"target_seconds":60,
            "max_adjust_factor":4,"rules_version":2,"rule_changes":[]}),
            4096,
        )?;
        let mut t = Test(Actors::new(), m, vec![g]);
        for n in ["alice", "bob", "worker", "internal", "external"] {
            t.run(&format!("key new {n}"))?;
        }
        t.reject("send register-agent alice worker");
        for n in ["alice", "bob"] {
            t.mine(n)?;
            t.run(&format!("send register-human {n}"))?;
            t.mine(n)?;
        }
        Ok(t)
    }
    fn funded_worker(burn: bool, amount: u64) -> Result<Test> {
        let mut t = if burn {
            setup_with_fees("burn", 2)?
        } else {
            setup()?
        };
        t.run("send register-agent alice worker")?;
        t.run("cosign worker")?;
        t.mine("alice")?;
        if burn {
            // The normal demo transfer fee is 1. Sign the burn fixture at its actual minimum.
            let v = View::load(&t.1, &t.2, NOW)?;
            let (o, a) = (t.0.key(Alice)?, t.0.key(Worker)?);
            v.pair(o, a, false)?;
            let mut body = v.body(o, "TRANSFER", json!({"recipient":a.addr,"amount":amount}))?;
            body["fee"] = json!(2);
            let signatures = json!({(o.addr.as_str()):o.low_s(&body)?});
            let record = json!({"body":body,"signatures":signatures});
            t.0.queue(record, &t.1, &t.2, NOW)?;
        } else {
            t.run(&format!("send transfer alice worker {amount}"))?;
        }
        t.mine("alice")?;
        Ok(t)
    }
    #[test]
    fn sweep_returns_only_to_owner_at_minimum_fee_even_after_revocation() -> Result<()> {
        for (burn, amount, fee) in [(false, 10_u64, 0_u64), (true, 8, 2)] {
            for revoked in [false, true] {
                let mut t = funded_worker(burn, 10)?;
                if revoked {
                    t.run("send revoke alice worker")?;
                    t.mine("alice")?;
                }
                let before = ledger::replay(&t.1, &t.2, NOW)?;
                assert_eq!(before["balances"][t.0.address("worker")?], 10);
                assert_eq!(t.reject("send sweep worker"), "refused:no-prompt-source");

                // Even a matching confirmation for a substituted body must fail.
                let mut wrong = t.prepare()?;
                wrong.body["payload"]["recipient"] = json!(t.0.address("bob")?);
                assert_eq!(
                    t.confirm(wrong).unwrap_err().to_string(),
                    "stale or substituted sweep"
                );
                assert_eq!(t.0.slot, Slot::Empty);
                let mut tipped = t.prepare()?;
                tipped.body["fee"] = json!(fee + 1);
                tipped.body["payload"]["amount"] = json!(amount - 1);
                assert_eq!(
                    t.confirm(tipped).unwrap_err().to_string(),
                    "stale or substituted sweep"
                );
                assert_eq!(t.0.slot, Slot::Empty);

                let sweep = t.prepare()?;
                let body = sweep.body.clone();
                assert_eq!(body["sender"], t.0.address("worker")?);
                assert_eq!(body["payload"]["recipient"], t.0.address("alice")?);
                assert_eq!(body["payload"]["amount"], amount);
                assert_eq!(body["fee"], fee);
                assert_eq!(t.confirm(sweep)?["pending"], true);
                let record = t.0.pending().unwrap();
                assert_eq!(record["body"], body);
                assert!(wire::signatures(record));
                // A different miner isolates the owner's credit from the block reward.
                t.mine("bob")?;
                let after = ledger::replay(&t.1, &t.2, NOW)?;
                let alice = t.0.address("alice")?;
                let bob = t.0.address("bob")?;
                assert_eq!(after["balances"][t.0.address("worker")?], 0);
                assert_eq!(
                    after["balances"][alice],
                    before["balances"][alice].as_u64().unwrap() + amount
                );
                assert_eq!(
                    after["balances"][bob],
                    before["balances"][bob].as_u64().unwrap() + 15
                );
                assert_eq!(after["burned"], before["burned"].as_u64().unwrap() + fee);
                assert_eq!(t.0.slot, Slot::Empty);
            }
        }
        Ok(())
    }
    #[test]
    fn burn_sweep_requires_positive_amount_after_fee() -> Result<()> {
        for balance in [1, 2] {
            let mut t = funded_worker(true, balance)?;
            for revoked in [false, true] {
                if revoked {
                    t.run("send revoke alice worker")?;
                    t.mine("alice")?;
                }
                let before = ledger::replay(&t.1, &t.2, NOW)?;
                assert_eq!(before["balances"][t.0.address("worker")?], balance);
                assert_eq!(t.prepare().err().unwrap().to_string(), "insufficient funds");
                assert_eq!(t.0.slot, Slot::Empty);
                assert_eq!(ledger::replay(&t.1, &t.2, NOW)?, before);
            }
        }
        Ok(())
    }
    #[test]
    fn revoked_agents_cannot_resume_ordinary_operations() -> Result<()> {
        let mut t = funded_worker(false, 10)?;
        t.run("send revoke alice worker")?;
        t.mine("alice")?;
        let before = ledger::replay(&t.1, &t.2, NOW)?;
        assert_eq!(before["balances"][t.0.address("worker")?], 10);
        assert!(before["works"].as_object().unwrap().is_empty());
        for command in [
            "send claim worker",
            "send transfer alice worker 1",
            "send revoke alice worker",
        ] {
            assert_eq!(t.reject(command), "agent revoked");
        }
        assert_eq!(
            t.reject("send register-agent alice worker"),
            "agent already registered or revoked"
        );
        assert_eq!(ledger::replay(&t.1, &t.2, NOW)?, before);

        let mut t = funded_worker(false, 10)?;
        t.run("send register-agent alice internal")?;
        t.run("cosign internal")?;
        t.mine("alice")?;
        t.run("send transfer alice internal 5")?;
        t.mine("alice")?;
        t.run("send claim worker")?;
        t.mine("alice")?;
        t.run("send revoke alice internal")?;
        t.mine("alice")?;
        let before = ledger::replay(&t.1, &t.2, NOW)?;
        assert_eq!(before["balances"][t.0.address("internal")?], 5);
        assert_eq!(before["works"].as_object().unwrap().len(), 1);
        assert_eq!(t.reject("send attest internal pass"), "agent revoked");
        assert_eq!(t.reject("send attest internal fail"), "agent revoked");
        assert_eq!(ledger::replay(&t.1, &t.2, NOW)?, before);
        Ok(())
    }
    #[test]
    fn approvals_and_stale_nonce() -> Result<()> {
        let mut t = setup()?;
        t.run("send register-agent alice worker")?;
        let Slot::Draft(d) = t.0.slot.clone() else {
            panic!()
        };
        for role in [Alice, Worker] {
            d.verify(role, &d.body)?;
            let mut bad = d.clone();
            bad.body["payload"]["name"] = json!("Changed");
            assert!(bad.verify(role, &d.body).is_err());
            t.0.slot = Slot::Draft(bad);
            t.reject("cosign worker");
            let mut bad = d.clone();
            if role == Alice {
                bad.owner_ok.clear();
            } else {
                bad.agent_ok.clear();
            }
            assert!(bad.verify(role, &d.body).is_err());
            t.0.slot = Slot::Draft(bad);
            t.reject("cosign worker");
        }
        t.0.slot = Slot::Draft(d.clone());
        for s in [
            "cosign internal",
            "key settings alice 1",
            "send register-agent alice internal",
        ] {
            t.reject(s);
        }
        t.run("cancel")?;
        t.run("send register-agent alice internal")?;
        t.run("cosign internal")?;
        t.mine("alice")?;
        t.0.slot = Slot::Draft(d);
        t.reject("cosign worker");
        Ok(())
    }
    #[test]
    fn permissions_caps_and_atomic_rejection() -> Result<()> {
        let mut t = setup()?;
        for s in [
            "send register-agent bob worker",
            "send register-agent alice bob",
            "send claim internal",
            "send attest worker pass",
            "key settings worker 5",
            "send transfer alice worker 1",
        ] {
            t.reject(s);
        }
        t.run("send register-agent alice worker")?;
        t.run("cosign worker")?;
        for s in [
            "cancel",
            "key settings alice 1",
            "send register-human bob",
            "cosign worker",
        ] {
            t.reject(s);
        }
        t.mine("alice")?;
        t.run("key settings alice 5")?;
        t.run("send transfer alice worker 4")?;
        t.mine("alice")?;
        for s in [
            "send transfer alice worker 2",
            "send transfer bob worker 1",
            "send revoke bob worker",
            "send transfer worker alice 1",
            "send transfer alice bob 1",
            "send register-agent alice worker",
        ] {
            t.reject(s);
        }
        assert_eq!(
            t.run("send sweep worker").unwrap_err().to_string(),
            "refused:no-prompt-source"
        );
        t.run("send claim worker")?;
        t.mine("alice")?;
        t.reject("send claim worker");
        t.run("send revoke alice worker")?;
        t.mine("alice")?;
        t.reject("send transfer alice worker 1");
        t.reject("send register-agent alice worker");
        Ok(())
    }
}
