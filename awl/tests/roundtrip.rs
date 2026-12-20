use anyhow::{Context, Result, ensure};
use awl::{export, ledger, receipt, wire};
use openssl::{
    bn::{BigNum, BigNumContext, BigNumRef},
    ec::{EcGroup, EcKey, PointConversionForm},
    ecdsa::EcdsaSig,
    nid::Nid,
    pkey::Private,
    sha::sha256,
};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

const CHAIN: &str = "synthetic-roundtrip-v2";
const NOW: u64 = 1_700_000_040;
const TRIES: u64 = 8192;

fn settings() -> Value {
    json!({
        "difficulty": 0, "fee_mode": "burn", "base_fee": 1,
        "max_tx_per_block": 5, "tail_reward": 100,
        "target_seconds": 60, "adjust_interval": 2,
        "max_adjust_factor": 4, "rules_version": 2, "rule_changes": []
    })
}

struct Wallet {
    key: EcKey<Private>,
    public: String,
    address: String,
}

impl Wallet {
    fn new() -> Result<Self> {
        let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
        let key = EcKey::generate(&group)?;
        let mut ctx = BigNumContext::new()?;
        let raw = key
            .public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
        Ok(Self {
            key,
            public: hex::encode(&raw),
            address: hex::encode(&sha256(&raw)[..20]),
        })
    }

    fn complement(&self, s: &BigNumRef) -> Result<BigNum> {
        let mut ctx = BigNumContext::new()?;
        let mut order = BigNum::new()?;
        self.key.group().order(&mut order, &mut ctx)?;
        let mut other = BigNum::new()?;
        other.checked_sub(&order, s)?;
        Ok(other)
    }

    fn sign(&self, record: &mut Value) -> Result<()> {
        let digest = sha256(&wire::canonical(&record["body"]));
        let sig = EcdsaSig::sign(&digest, &self.key)?;
        let other = self.complement(sig.s())?;
        let low = if other.ucmp(sig.s()).is_lt() {
            other
        } else {
            sig.s().to_owned()?
        };
        let der = EcdsaSig::from_private_components(sig.r().to_owned()?, low)?.to_der()?;
        record["signatures"][self.address.as_str()] = json!(hex::encode(der));
        Ok(())
    }

    fn record(
        &self,
        genesis: &str,
        kind: &str,
        nonce: u64,
        fee: u64,
        payload: Value,
    ) -> Result<Value> {
        let mut record = json!({
            "body": {
                "version": 2, "chain_id": CHAIN, "genesis": genesis,
                "type": kind, "sender": self.address, "sender_pubkey": self.public,
                "nonce": nonce, "fee": fee, "payload": payload
            },
            "signatures": {}
        });
        self.sign(&mut record)?;
        Ok(record)
    }
}

fn append(meta: &Value, blocks: &mut Vec<Value>, miner: &str, pending: &[Value]) -> Result<()> {
    ledger::check_pending(meta, blocks, pending, NOW)?;
    let block = ledger::mine(meta, blocks, pending, miner, NOW, TRIES)?;
    assert_eq!(block["index"], json!(blocks.len()));
    assert_eq!(
        block["prev_hash"],
        blocks.last().context("missing tip")?["hash"]
    );
    let txs = block["transactions"]
        .as_array()
        .context("missing transactions")?;
    assert_eq!(
        txs.first().context("missing reward")?["nonce"],
        block["index"]
    );
    assert_eq!(&txs[1..], pending);
    blocks.push(block);
    Ok(())
}

fn rehash(block: &mut Value) {
    block["hash"] = json!(wire::block_hash(block));
}

fn write_fixtures(cross: &Value, meta: &Value, blocks: &[Value], rep: &Value) -> Result<()> {
    let Some(path) = env::var_os("AWL_TEST_OUT") else {
        return Ok(());
    };
    ensure!(!path.is_empty(), "AWL_TEST_OUT is empty");
    let dir = PathBuf::from(path);
    let md = fs::symlink_metadata(&dir)?;
    unsafe extern "C" {
        safe fn geteuid() -> u32;
    }
    ensure!(
        md.is_dir() && md.uid() == geteuid() && md.mode() & 0o077 == 0,
        "AWL_TEST_OUT must be an existing private caller-owned directory"
    );

    let history = json!({"ledger": meta, "blocks": blocks});
    let files = [
        ("history.json", serde_json::to_vec(&history)?),
        ("reputation.json", serde_json::to_vec(rep)?),
        ("cross.json", receipt::encode(cross)?),
    ];
    for (name, bytes) in &files {
        ensure!(bytes.len() <= 4 * 1024 * 1024, "oversized fixture");
        ensure!(!dir.join(name).try_exists()?, "fixture already exists");
    }
    for (name, bytes) in files {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(name))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    Ok(())
}

#[test]
fn signed_history_and_receipt() -> Result<()> {
    let config = settings();
    let (meta, first) = ledger::init(CHAIN, &config, TRIES)?;
    let genesis = first["hash"]
        .as_str()
        .context("missing genesis hash")?
        .to_owned();
    let g = genesis.as_str();
    assert!(wire::genesis(CHAIN, &config, &first));
    assert_eq!(first["timestamp"], 0);
    assert_eq!(first["transactions"], json!([]));

    let alice = Wallet::new()?;
    let bob = Wallet::new()?;
    let a = Wallet::new()?;
    let b = Wallet::new()?;
    let miner = alice.address.as_str();
    let mut blocks = vec![first];

    let transfer = |from: &Wallet, to: &Wallet, nonce, amount, fee| {
        from.record(
            g,
            "TRANSFER",
            nonce,
            fee,
            json!({
                "recipient": to.address, "amount": amount
            }),
        )
    };
    let register = |owner: &Wallet, agent: &Wallet, nonce, name: &str| -> Result<Value> {
        let mut record = owner.record(
            g,
            "AI_REGISTER",
            nonce,
            5,
            json!({
                "agent_address": agent.address, "agent_pubkey": agent.public,
                "name": name, "model_label": "synthetic-v2"
            }),
        )?;
        agent.sign(&mut record)?;
        Ok(record)
    };
    let claim = |agent: &Wallet, nonce, task: &str, digest: &str| {
        agent.record(
            g,
            "WORK_CLAIM",
            nonce,
            1,
            json!({
                "task_ref": task, "kind": "code",
                "commitment_scheme": "git-sha256-v1", "output_commit": format!("test@{digest}")
            }),
        )
    };
    let attest = |who: &Wallet, nonce, id: &str, verdict: &str| {
        who.record(
            g,
            "ATTEST",
            nonce,
            1,
            json!({
                "work_id": id, "verdict": verdict
            }),
        )
    };
    let reject = |history: &[Value], pending: &[Value]| {
        assert!(ledger::check_pending(&meta, history, pending, NOW).is_err());
        assert!(ledger::mine(&meta, history, pending, miner, NOW, TRIES).is_err());
    };

    let ha = alice.record(g, "HUMAN_REGISTER", 1, 2, json!({"name": "Alice"}))?;
    let hb = bob.record(g, "HUMAN_REGISTER", 0, 2, json!({"name": "Bob"}))?;
    let fund = transfer(&alice, &bob, 0, 40, 3)?;
    let ra = register(&alice, &a, 2, "Agent A")?;
    let rb = register(&bob, &b, 1, "Agent B")?;

    // Pending records cannot spend an unmined reward.
    reject(&blocks, std::slice::from_ref(&fund));
    append(&meta, &mut blocks, miner, &[])?;
    assert_eq!(blocks[1]["transactions"][0]["amount"], 100);

    // Replay credits the coinbase before applying ordinary records.
    let mut prepaid = blocks.clone();
    let human = alice.record(g, "HUMAN_REGISTER", 0, 2, json!({"name": "Alice"}))?;
    prepaid[1]["transactions"]
        .as_array_mut()
        .context("transactions")?
        .push(human);
    rehash(&mut prepaid[1]);
    assert_eq!(ledger::replay(&meta, &prepaid, NOW)?["balances"][miner], 98);

    reject(&blocks, &[transfer(&alice, &bob, 1, 40, 3)?]);
    reject(&blocks, &[transfer(&alice, &bob, 0, 100, 1)?]);
    reject(&blocks, &[transfer(&alice, &bob, 0, 1, 0)?]);
    reject(&blocks, &[fund.clone(), ha.clone(), ra.clone()]);

    // Incoming funds and nonces are visible within this block.
    append(&meta, &mut blocks, miner, &[fund, ha, hb])?;
    assert_eq!(blocks[2]["transactions"][0]["amount"], 102);
    let state = ledger::replay(&meta, &blocks, NOW)?;
    assert_eq!(state["balances"][miner], 157);
    assert_eq!(state["balances"][bob.address.as_str()], 38);
    assert_eq!(state["burned"], 5);

    assert!(wire::record_form(&ra, CHAIN, g));
    assert!(wire::signatures(&ra));
    let mut missing = ra.clone();
    missing["signatures"]
        .as_object_mut()
        .context("signatures")?
        .remove(&a.address);
    assert!(!wire::signatures(&missing));
    reject(&blocks, &[missing]);

    let mut high = ra.clone();
    let encoded = high["signatures"][miner]
        .as_str()
        .context("owner signature")?;
    let sig = EcdsaSig::from_der(&hex::decode(encoded)?)?;
    let twin = EcdsaSig::from_private_components(sig.r().to_owned()?, alice.complement(sig.s())?)?;
    high["signatures"][miner] = json!(hex::encode(twin.to_der()?));
    assert!(!wire::signatures(&high));
    reject(&blocks, &[high]);

    // Public synthetic test bytes only. No wallet material enters the fixtures.
    let commit = wire::sha(b"0123456789abcdefsynthetic output");
    let wa = claim(&a, 0, "work-a", &commit)?;
    let wb = claim(&b, 0, "work-b", &commit)?;
    let id_a = wire::id(&wa);
    let id_b = wire::id(&wb);
    assert_ne!(id_a, id_b);

    let registrations = [
        ra,
        rb,
        transfer(&alice, &a, 3, 10, 1)?,
        transfer(&bob, &b, 2, 10, 1)?,
    ];
    let mut premature = registrations.to_vec();
    premature.push(wa.clone());
    reject(&blocks, &premature);
    append(&meta, &mut blocks, miner, &registrations)?;

    let pass = attest(&bob, 3, &id_a, "pass")?;
    reject(&blocks, &[wa.clone(), pass.clone()]);
    reject(&blocks, &[wa.clone(), claim(&a, 1, "other-task", &commit)?]);
    append(&meta, &mut blocks, miner, std::slice::from_ref(&wa))?;
    export::build(&meta, &blocks, None, Some(&commit), false)?;

    reject(&blocks, &[claim(&a, 1, "other-task", &commit)?]);
    reject(&blocks, &[attest(&a, 1, &id_a, "pass")?]);
    reject(&blocks, &[transfer(&a, &bob, 1, 1, 1)?]);
    reject(&blocks, &[transfer(&a, &alice, 1, 1, 2)?]);

    append(
        &meta,
        &mut blocks,
        miner,
        &[
            wb,
            pass,
            attest(&alice, 4, &id_a, "pass")?,
            attest(&b, 1, &id_a, "pass")?,
        ],
    )?;
    reject(&blocks, &[attest(&bob, 4, &id_a, "fail")?]);
    assert!(export::build(&meta, &blocks, None, Some(&commit), false).is_err());
    export::build(&meta, &blocks, Some(&id_b), None, false)?;

    let revoke = bob.record(g, "AI_REVOKE", 4, 1, json!({"agent_address": b.address}))?;
    let next = claim(&b, 2, "another-work", &wire::sha(b"another output"))?;
    ledger::check_pending(&meta, &blocks, &[next.clone(), revoke.clone()], NOW)?;
    reject(&blocks, &[revoke.clone(), next.clone()]);

    let last = [
        attest(&a, 1, &id_b, "fail")?,
        transfer(&a, &alice, 2, 2, 1)?,
        revoke,
    ];
    assert!(ledger::mine(&meta, &blocks, &last, miner, NOW, 0).is_err());
    append(&meta, &mut blocks, miner, &last)?;
    reject(&blocks, &[next]);
    ledger::check_pending(&meta, &blocks, &[transfer(&b, &bob, 2, 1, 1)?], NOW)?;

    let state = ledger::replay(&meta, &blocks, NOW)?;
    assert_eq!(state["height"], 6);
    assert_eq!(state["tip"], blocks[6]["hash"]);
    assert_eq!(state["cumulative_work"], "7");
    assert_eq!(state["minted"], 600);
    assert_eq!(state["burned"], 25);
    for (wallet, balance, nonce) in [(&alice, 542, 5), (&bob, 20, 5), (&a, 5, 3), (&b, 8, 2)] {
        assert_eq!(state["balances"][wallet.address.as_str()], balance);
        assert_eq!(state["nonces"][wallet.address.as_str()], nonce);
    }
    let works = state["works"].as_object().context("missing works")?;
    assert_eq!(works.len(), 2);
    assert!(works.contains_key(&id_a) && works.contains_key(&id_b));

    let rep = ledger::reputation(&meta, &blocks, &a.address, NOW)?;
    assert_eq!(
        rep,
        json!({
            "head_hash": blocks[6]["hash"], "height": 6,
            "works": 1, "externally_verified_works": 1,
            "external_pass": 2, "external_fail": 0,
            "distinct_external_owner_addresses": 1,
            "same_owner_attests": 1, "unverified_works": 0,
            "attests_by_later_revoked_agents": 1, "contested_works": 1
        })
    );
    let other = ledger::reputation(&meta, &blocks, &b.address, NOW)?;
    assert_eq!(other["external_fail"], 1);
    assert_eq!(other["external_pass"], 0);
    assert_eq!(other["contested_works"], 1);

    let mut broken = blocks.clone();
    broken.remove(3);
    assert!(ledger::replay(&meta, &broken, NOW).is_err());

    for (field, value) in [
        ("prev_hash", json!("0".repeat(64))),
        ("timestamp", blocks[5]["timestamp"].clone()),
        ("timestamp", json!(NOW + 7201)),
    ] {
        let mut bad = blocks.clone();
        bad[6][field] = value;
        rehash(&mut bad[6]);
        assert!(ledger::replay(&meta, &bad, NOW).is_err());
    }
    let mut boundary = blocks.clone();
    boundary[6]["timestamp"] = json!(NOW + 7200);
    rehash(&mut boundary[6]);
    ledger::replay(&meta, &boundary, NOW)?;

    let mut bad_reward = blocks.clone();
    bad_reward[6]["transactions"][0]["amount"] = json!(101);
    rehash(&mut bad_reward[6]);
    assert!(ledger::replay(&meta, &bad_reward, NOW).is_err());

    let mut forged = blocks.clone();
    forged[6]["transactions"][1]["body"]["payload"]["verdict"] = json!("pass");
    rehash(&mut forged[6]);
    assert!(!wire::signatures(&forged[6]["transactions"][1]));
    assert!(ledger::replay(&meta, &forged, NOW).is_err());
    assert!(ledger::reputation(&meta, &forged, &a.address, NOW).is_err());
    assert_eq!(ledger::replay(&meta, &blocks, NOW)?, state);

    // Valid prefixes and forks must still be distinguished by an external tip.
    let prefix = &blocks[..6];
    let shorter = ledger::replay(&meta, prefix, NOW)?;
    assert_ne!(shorter["height"], state["height"]);
    let mut fork = prefix.to_vec();
    append(&meta, &mut fork, miner, &[])?;
    let alternate = ledger::replay(&meta, &fork, NOW)?;
    assert_eq!(alternate["height"], state["height"]);
    assert_ne!(alternate["tip"], state["tip"]);

    let cross = export::build(&meta, &blocks, Some(&id_a), None, false)?;
    let encoded = receipt::encode(&cross)?;
    assert_eq!(wire::parse(&encoded)?, cross);
    let (code, _) = receipt::verify(&cross, Some(&commit), Some(g), None);
    assert_eq!(code, 0);
    let wrong = wire::sha(b"wrong output");
    assert_ne!(receipt::verify(&cross, Some(&wrong), Some(g), None).0, 0);
    assert_ne!(
        receipt::verify(&cross, Some(&commit), Some(&wrong), None).0,
        0
    );
    assert_ne!(
        receipt::verify(&cross, Some(&commit), Some(g), Some(&wrong)).0,
        0
    );

    write_fixtures(&cross, &meta, &blocks, &rep)
}

#[test]
fn retarget_boundaries_and_bounded_mining() -> Result<()> {
    let mut config = settings();
    config["difficulty"] = json!(1);
    config["target_seconds"] = json!(120);
    assert!(ledger::init(CHAIN, &config, 0).is_err());
    let (meta, first) = ledger::init(CHAIN, &config, TRIES)?;
    let mut blocks = vec![first];
    let miner = "1".repeat(40);
    assert_eq!(
        ledger::replay(&meta, &blocks, NOW)?["cumulative_work"],
        "16"
    );

    // Interval 2: height 4 halves the target, height 6 doubles it.
    let initial = wire::initial_target(1);
    let harder = &initial >> 1usize;
    let relaxed = &harder << 1usize;
    for (offset, expected_work) in [
        (0, "32"),
        (60, "48"),
        (120, "64"),
        (360, "96"),
        (600, "128"),
        (720, "144"),
    ] {
        let now = NOW + offset;
        let block = ledger::mine(&meta, &blocks, &[], &miner, now, TRIES)?;
        assert_eq!(block["timestamp"], now);
        let target = match blocks.len() {
            1..=3 => &initial,
            4..=5 => &harder,
            _ => &relaxed,
        };
        assert!(wire::valid_block(&block, &config, target));
        blocks.push(block);
        assert_eq!(
            ledger::replay(&meta, &blocks, now)?["cumulative_work"],
            expected_work
        );
    }

    // A hash meeting only the old target is invalid at the first adjustment.
    let mut wrong = blocks[..=4].to_vec();
    let mut found = false;
    for nonce in 0..TRIES {
        wrong[4]["nonce"] = json!(nonce);
        rehash(&mut wrong[4]);
        if wire::valid_block(&wrong[4], &config, &initial)
            && !wire::valid_block(&wrong[4], &config, &harder)
        {
            found = true;
            break;
        }
    }
    ensure!(found, "bounded search found no old-target-only block");
    assert!(ledger::replay(&meta, &wrong, NOW + 720).is_err());
    Ok(())
}
