use anyhow::{Context, Result, ensure};
use awl::{export, ledger, wire};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

mod demo {
    use super::*;
    use openssl::bn::{BigNum, BigNumContext};
    use openssl::ec::{EcGroup, EcKey, PointConversionForm};
    use openssl::ecdsa::EcdsaSig;
    use openssl::nid::Nid;
    use openssl::pkey::Private;
    use openssl::sha::sha256;
    use std::time::{SystemTime, UNIX_EPOCH};

    const CHAIN: &str = "awl-synthetic-demo";
    const COMMIT: &str = "demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SCHEME: &str = "git-sha1-v1";
    const TRIES: u64 = 4096;

    struct Chain {
        meta: Value,
        blocks: Vec<Value>,
        state: Value,
        genesis: String,
        now: u64,
    }

    impl Chain {
        fn new() -> Result<Self> {
            let settings = json!({
                "difficulty":0,"max_tx_per_block":3,"tail_reward":15,
                "base_fee":1,"fee_mode":"miner","adjust_interval":32,
                "target_seconds":60,"max_adjust_factor":4,
                "rules_version":2,"rule_changes":[]
            });
            ensure!(wire::settings(CHAIN, &settings), "invalid demo settings");
            let (meta, first) = ledger::init(CHAIN, &settings, TRIES)?;
            let genesis = first["hash"]
                .as_str()
                .context("missing genesis hash")?
                .to_owned();
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let blocks = vec![first];
            let state = ledger::replay(&meta, &blocks, now)?;
            Ok(Self {
                meta,
                blocks,
                state,
                genesis,
                now,
            })
        }

        fn count(&self, field: &str, address: &str) -> Result<u64> {
            match self.state[field]
                .as_object()
                .context("missing state map")?
                .get(address)
            {
                None => Ok(0),
                Some(v) => v.as_u64().context("invalid state counter"),
            }
        }

        fn mine(&mut self, miner: &str, pending: &[Value]) -> Result<()> {
            ensure!(self.blocks.len() < 32 && pending.len() <= 3, "demo limit");
            let now = self.now.checked_add(1).context("clock overflow")?;
            for r in pending {
                ensure!(
                    wire::record_form(r, CHAIN, &self.genesis) && wire::signatures(r),
                    "invalid signed demo record"
                );
            }
            ledger::check_pending(&self.meta, &self.blocks, pending, now)?;
            let block = ledger::mine(&self.meta, &self.blocks, pending, miner, now, TRIES)?;
            let mut blocks = self.blocks.clone();
            blocks.push(block);
            let state = ledger::replay(&self.meta, &blocks, now)?;
            self.blocks = blocks;
            self.state = state;
            self.now = now;
            Ok(())
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Role {
        Owner,
        Worker,
        Internal,
        External,
    }
    struct Key {
        secret: EcKey<Private>,
        public: String,
        addr: String,
        role: Role,
    }
    struct Owner(Key);
    struct Agent {
        key: Key,
        owner: String,
        approved: String,
    }
    struct Draft {
        agent: Agent,
        body: Value,
        owner_approved: String,
    }
    struct Active(Agent);
    struct Work(String);

    impl Key {
        fn new(role: Role) -> Result<Self> {
            let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
            let secret = EcKey::generate(&group)?;
            let mut ctx = BigNumContext::new()?;
            let raw = secret.public_key().to_bytes(
                &group,
                PointConversionForm::UNCOMPRESSED,
                &mut ctx,
            )?;
            let addr = hex::encode(&sha256(&raw)[..20]);
            Ok(Self {
                secret,
                public: hex::encode(raw),
                addr,
                role,
            })
        }

        fn body(&self, c: &Chain, kind: &str, payload: Value, fee: u64) -> Result<Value> {
            let nonce = c.count("nonces", &self.addr)?;
            ensure!(nonce <= i64::MAX as u64, "nonce overflow");
            Ok(
                json!({"version":2,"chain_id":CHAIN,"genesis":c.genesis,"type":kind,
                "sender":self.addr,"sender_pubkey":self.public,"fee":fee,
                "nonce":nonce,"payload":payload}),
            )
        }

        // Private cryptographic primitive. Private scalars never leave OpenSSL.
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

        fn single(&self, c: &Chain, kind: &str, payload: Value) -> Result<Value> {
            let fee = match (self.role, kind) {
                (Role::Owner, "HUMAN_REGISTER") => 2,
                (Role::Owner, "AI_REVOKE" | "TRANSFER") => 1,
                (Role::Worker, "WORK_CLAIM") => 1,
                (Role::Internal | Role::External, "ATTEST") => 1,
                _ => anyhow::bail!("operation forbidden for role"),
            };
            let body = self.body(c, kind, payload, fee)?;
            let sig = self.low_s(&body)?;
            Ok(json!({"body":body,"signatures":{(self.addr.as_str()):sig}}))
        }
    }

    impl Owner {
        fn human(&self, c: &Chain, name: &str) -> Result<Value> {
            self.0.single(c, "HUMAN_REGISTER", json!({"name":name}))
        }

        fn prepare(&self, c: &Chain, role: Role) -> Result<Draft> {
            let name = match role {
                Role::Worker => "Cafe Worker",
                Role::Internal => "Internal Reviewer",
                Role::External => "External Reviewer",
                Role::Owner => anyhow::bail!("owner cannot be an agent"),
            };
            let key = Key::new(role)?;
            let body = self.0.body(
                c,
                "AI_REGISTER",
                json!({
                    "agent_address":key.addr,"agent_pubkey":key.public,
                    "name":name,"model_label":"synthetic-demo"
                }),
                5,
            )?;
            // Freeze both approvals before the submission stage receives its body.
            let owner_approved = wire::sha(&wire::canonical(&body));
            let agent = Agent {
                key,
                owner: self.0.addr.clone(),
                approved: owner_approved.clone(),
            };
            Ok(Draft {
                agent,
                body,
                owner_approved,
            })
        }

        fn validate(&self, c: &Chain, d: &Draft, b: &Value) -> Result<()> {
            ensure!(
                wire::sha(&wire::canonical(b)) == d.owner_approved,
                "owner approval mismatch"
            );
            ensure!(
                self.0.role == Role::Owner
                    && b["type"] == "AI_REGISTER"
                    && b["sender"] == self.0.addr
                    && b["sender_pubkey"] == self.0.public
                    && b["chain_id"] == CHAIN
                    && b["genesis"] == c.genesis
                    && b["fee"] == 5
                    && b["nonce"] == c.count("nonces", &self.0.addr)?
                    && b["payload"]["agent_address"] == d.agent.key.addr
                    && b["payload"]["agent_pubkey"] == d.agent.key.public,
                "invalid registration"
            );
            Ok(())
        }

        fn register(&self, c: &mut Chain, d: Draft) -> Result<Active> {
            let b = &d.body;
            self.validate(c, &d, b)?;
            let agent_sig = d.agent.cosign(c, self, b)?;
            let owner_sig = self.0.low_s(b)?;
            let r = json!({"body":b,"signatures":{
                (self.0.addr.as_str()):owner_sig,(d.agent.key.addr.as_str()):agent_sig
            }});
            ensure!(wire::signatures(&r), "registration signatures disagree");
            c.mine(&self.0.addr, &[r])?;
            Ok(Active(d.agent))
        }

        fn fund(&self, c: &mut Chain, a: &Active) -> Result<()> {
            ensure!(a.0.owner == self.0.addr, "wrong funding owner");
            let balance = c.count("balances", &a.0.key.addr)?;
            ensure!(
                balance.checked_add(5).context("balance overflow")? <= 50,
                "funding cap"
            );
            let r = self
                .0
                .single(c, "TRANSFER", json!({"recipient":a.0.key.addr,"amount":5}))?;
            c.mine(&self.0.addr, &[r])
        }

        fn revoke(&self, c: &mut Chain, a: Active) -> Result<()> {
            ensure!(a.0.owner == self.0.addr, "wrong revocation owner");
            let r = self
                .0
                .single(c, "AI_REVOKE", json!({"agent_address":a.0.key.addr}))?;
            c.mine(&self.0.addr, &[r])
        }
    }

    impl Agent {
        fn cosign(&self, c: &Chain, owner: &Owner, b: &Value) -> Result<String> {
            ensure!(
                wire::sha(&wire::canonical(b)) == self.approved,
                "agent approval mismatch"
            );
            ensure!(
                self.key.role != Role::Owner
                    && b["type"] == "AI_REGISTER"
                    && b["chain_id"] == CHAIN
                    && b["genesis"] == c.genesis
                    && b["fee"] == 5
                    && self.owner == owner.0.addr
                    && b["sender"] == self.owner
                    && b["sender_pubkey"] == owner.0.public
                    && b["payload"]["agent_address"] == self.key.addr
                    && b["payload"]["agent_pubkey"] == self.key.public,
                "agent identity mismatch"
            );
            self.key.low_s(b)
        }
    }

    impl Active {
        fn claim(&self, c: &mut Chain) -> Result<Work> {
            ensure!(wire::commitment(SCHEME, COMMIT), "invalid fixed commitment");
            let r = self.0.key.single(
                c,
                "WORK_CLAIM",
                json!({
                    "task_ref":"cafe0000000000000000000000000001","kind":"code",
                    "commitment_scheme":SCHEME,"output_commit":COMMIT
                }),
            )?;
            let id = wire::id(&r);
            c.mine(&self.0.owner, &[r])?;
            ensure!(
                c.state["works"].get(&id).is_some(),
                "claim missing from history"
            );
            Ok(Work(id))
        }

        fn attest(&self, c: &Chain, work: &Work) -> Result<Value> {
            self.0
                .key
                .single(c, "ATTEST", json!({"work_id":work.0,"verdict":"pass"}))
        }
    }

    pub(super) fn run() -> Result<(Value, Value, Value, Value)> {
        let mut c = Chain::new()?;
        let alice = Owner(Key::new(Role::Owner)?);
        let bob = Owner(Key::new(Role::Owner)?);
        for _ in 0..2 {
            c.mine(&alice.0.addr, &[])?;
            c.mine(&bob.0.addr, &[])?;
        }
        let humans = [alice.human(&c, "Demo Alice")?, bob.human(&c, "Demo Bob")?];
        c.mine(&alice.0.addr, &humans)?;
        let draft = alice.prepare(&c, Role::Worker)?;
        let worker = alice.register(&mut c, draft)?;
        let draft = alice.prepare(&c, Role::Internal)?;
        let internal = alice.register(&mut c, draft)?;
        let draft = bob.prepare(&c, Role::External)?;
        let external = bob.register(&mut c, draft)?;
        alice.fund(&mut c, &worker)?;
        alice.fund(&mut c, &internal)?;
        bob.fund(&mut c, &external)?;
        let work = worker.claim(&mut c)?;
        let reviews = [internal.attest(&c, &work)?, external.attest(&c, &work)?];
        c.mine(&bob.0.addr, &reviews)?;
        bob.revoke(&mut c, external)?;
        let reputation = ledger::reputation(&c.meta, &c.blocks, &worker.0.key.addr, c.now)?;
        ensure!(
            reputation["works"] == 1
                && reputation["same_owner_attests"] == 1
                && reputation["external_pass"] == 1
                && reputation["distinct_external_owner_addresses"] == 1
                && reputation["attests_by_later_revoked_agents"] == 1,
            "unexpected reputation"
        );
        let receipt = export::build(&c.meta, &c.blocks, Some(&work.0), None, false)?;
        let history = json!({"ledger":c.meta,"blocks":c.blocks,"work_id":work.0});
        let pins = json!({"chain_id":CHAIN,"height":c.state["height"],"tip":c.state["tip"],
            "genesis":c.genesis,"work_id":work.0});
        let summary = json!({"synthetic_only":true,"task":"Synthetic cafe menu coding exercise",
            "worker":worker.0.key.addr,"tip":c.state["tip"],"genesis":c.genesis,
            "work_id":work.0,"reputation":reputation});
        Ok((history, receipt, pins, summary))
    }

    #[test]
    fn substitution_rejected_by_both_signers() -> Result<()> {
        let c = Chain::new()?;
        let owner = Owner(Key::new(Role::Owner)?);
        let d = owner.prepare(&c, Role::Worker)?;
        owner.validate(&c, &d, &d.body)?;
        d.agent.cosign(&c, &owner, &d.body)?;
        for (path, value) in [
            ("/payload/name", json!("Changed")),
            ("/nonce", json!(1)),
            ("/fee", json!(6)),
            ("/payload/agent_pubkey", json!(owner.0.public)),
            ("/genesis", json!("f".repeat(64))),
        ] {
            let mut b = d.body.clone();
            *b.pointer_mut(path).context("missing test field")? = value;
            assert!(owner.validate(&c, &d, &b).is_err());
            assert!(d.agent.cosign(&c, &owner, &b).is_err());
        }
        assert!(d.agent.key.single(&c, "TRANSFER", json!({})).is_err());
        assert!(owner.0.single(&c, "ATTEST", json!({})).is_err());
        Ok(())
    }
}

fn destination(mut args: impl Iterator<Item = OsString>) -> Result<PathBuf> {
    let arg = args.next().context("usage: awl-demo OUTPUT_DIR")?;
    let raw = arg.as_encoded_bytes();
    ensure!(
        args.next().is_none()
            && !raw.is_empty()
            && !raw.starts_with(b"-")
            && !matches!(raw, b"sweep" | b"sweep-to-owner" | b"sweep_to_owner"),
        "usage: awl-demo OUTPUT_DIR"
    );
    Ok(PathBuf::from(arg))
}

fn main() -> Result<()> {
    let dir = destination(std::env::args_os().skip(1))?;
    DirBuilder::new().mode(0o700).create(&dir)?;
    let (history, receipt, pins, summary) = demo::run()?;
    for (name, doc) in [
        ("history.json", history),
        ("receipt.json", receipt),
        ("pins.json", pins),
    ] {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(name))?;
        if name == "receipt.json" {
            file.write_all(&awl::receipt::encode(&doc)?)?;
        } else {
            serde_json::to_writer(&mut file, &doc)?;
            file.write_all(b"\n")?;
        }
        file.sync_all()?;
    }
    writeln!(io::stdout().lock(), "{summary}")?;
    Ok(())
}

#[test]
fn refuses_sweep_and_extra_arguments() {
    for args in [
        vec!["sweep"],
        vec!["--sweep"],
        vec!["out", "sweep"],
        vec!["--sweep", "out"],
    ] {
        assert!(destination(args.into_iter().map(OsString::from)).is_err());
    }
}

#[test]
fn synthetic_history() -> Result<()> {
    let (history, receipt, pins, summary) = demo::run()?;
    assert_eq!(history["blocks"][0]["hash"], pins["genesis"]);
    let expected: Vec<_> = [6usize, 7, 8, 12, 13]
        .iter()
        .map(|i| history["blocks"][*i].clone())
        .collect();
    assert_eq!(receipt["blocks"], Value::Array(expected));
    assert_eq!(receipt["work_id"], pins["work_id"]);
    assert_eq!(history["blocks"].as_array().unwrap().len(), 15);
    assert_eq!(summary["synthetic_only"], true);
    Ok(())
}
