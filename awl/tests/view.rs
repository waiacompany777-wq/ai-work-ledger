use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, symlink};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn history(height: usize) -> Value {
    let mut doc: Value =
        serde_json::from_slice(include_bytes!("../../fixtures-join/history.json")).unwrap();
    doc["blocks"].as_array_mut().unwrap().truncate(height + 1);
    assert_eq!(doc["blocks"][height]["index"], height);
    doc
}

fn pins(height: usize) -> Value {
    let doc = history(height);
    json!({
        "chain_id": doc["ledger"]["chain_id"], "genesis": doc["ledger"]["genesis"],
        "height": height, "tip": doc["blocks"][height]["hash"]
    })
}

fn queue(height: usize) -> Vec<Value> {
    history(height)["blocks"][height]["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|tx| tx.get("body").is_some())
        .cloned()
        .collect()
}

struct Lab(PathBuf, usize);

impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

impl Lab {
    fn new(height: usize) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("awl-view-{}-{id}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let lab = Self(dir, height);
        lab.put("history", &history(height));
        lab.put("pins", &pins(height));
        lab.put("pending", &json!([]));
        lab
    }

    fn put(&self, name: &str, v: &Value) {
        fs::write(self.0.join(name), serde_json::to_vec(v).unwrap()).unwrap();
    }

    fn run(&self, args: &[&str], code: i32) -> Value {
        let snapshot = || {
            fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let m = fs::symlink_metadata(entry.path()).unwrap();
                    (
                        entry.file_name(),
                        (
                            m.dev(),
                            m.ino(),
                            m.modified().unwrap(),
                            fs::read(entry.path()).unwrap(),
                        ),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let before = snapshot();
        let out = Command::new(env!("CARGO_BIN_EXE_awl-view"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(before, snapshot(), "inputs changed");
        assert_eq!(
            out.status.code(),
            Some(code),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if code != 0 {
            assert!(out.stdout.is_empty(), "partial result: {:?}", out.stdout);
            return Value::Null;
        }
        assert_eq!(std::str::from_utf8(&out.stdout).unwrap().lines().count(), 1);
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn query(&self, address: &str, pending: &[Value], code: i32) -> Value {
        self.put("pending", &json!(pending));
        self.run(&["history", "pins", "pending", address], code)
    }

    fn expect(&self, address: &str, pending: &[Value], account: Value, works: u64, passes: u64) {
        let p = pins(self.1);
        assert_eq!(
            self.query(address, pending, 0),
            json!({
                "ok": true, "snapshot": p, "address": address, "pending_count": pending.len(),
                "account": account, "freshness": "unknown", "authorization": false, "finality": "none",
                "reputation": {
                    "head_hash": p["tip"], "height": self.1, "works": works,
                    "externally_verified_works": passes, "external_pass": passes, "external_fail": 0,
                    "distinct_external_owner_addresses": u64::from(passes > 0),
                    "same_owner_attests": 0, "unverified_works": works - passes,
                    "attests_by_later_revoked_agents": 0, "contested_works": 0
                }
            })
        );
    }
}

fn account(balance: u64, projected: u64, nonce: u64, owner: Option<&str>) -> Value {
    json!({"balance": balance, "pending_balance": projected, "next_nonce": nonce,
           "owner": owner, "revoked": false})
}

#[test]
fn ordered_transfers_project_balances_and_nonces() {
    let q = queue(6);
    assert_eq!(q.len(), 2);
    let sender = q[0]["body"]["sender"].as_str().unwrap();
    let recipient = q[0]["body"]["payload"]["recipient"].as_str().unwrap();
    assert_eq!(q[1]["body"]["sender"], sender);
    assert_eq!(q[0]["body"]["nonce"], 2);
    assert_eq!(q[1]["body"]["nonce"], 3);
    let lab = Lab::new(5);
    lab.expect(sender, &[], account(2553, 2553, 2, Some(sender)), 0, 0);
    lab.expect(sender, &q, account(2553, 2351, 4, Some(sender)), 0, 0);
    lab.expect(recipient, &q, account(0, 100, 0, Some(sender)), 0, 0);
    lab.query(sender, &[q[0].clone(), q[0].clone()], 1);
    lab.query(sender, &[q[1].clone(), q[0].clone()], 1);
    let mut damaged = q.clone();
    damaged[1]["signatures"][sender] = json!("00");
    lab.query(sender, &damaged, 1);
    lab.query(recipient, &queue(7)[..1], 1);
    lab.query(sender, &vec![q[0].clone(); 129], 1);
}

#[test]
fn registration_requires_previous_confirmed_state() {
    let humans = queue(3);
    let register = queue(4);
    let owner = register[0]["body"]["sender"].as_str().unwrap();
    let agent = register[0]["body"]["payload"]["agent_address"]
        .as_str()
        .unwrap();
    let lab = Lab::new(2);
    lab.expect(owner, &humans, account(640, 638, 1, None), 0, 0);
    lab.query(owner, &[humans[0].clone(), register[0].clone()], 1);
    let lab = Lab::new(3);
    let mut q = register.clone();
    q.push(queue(6)[0].clone());
    lab.expect(agent, &q, account(0, 100, 0, None), 0, 0);
    q.push(queue(7)[0].clone());
    lab.query(agent, &q, 1);
    Lab::new(4).expect(agent, &[], account(0, 0, 0, Some(owner)), 0, 0);
}

#[test]
fn pending_claims_and_attests_do_not_change_reputation() {
    let claim = queue(7);
    let registration = queue(4);
    let agent = claim[0]["body"]["sender"].as_str().unwrap();
    let owner = registration[0]["body"]["sender"].as_str();
    Lab::new(6).expect(agent, &claim, account(100, 99, 1, owner), 0, 0);
    Lab::new(7).expect(agent, &queue(8), account(99, 99, 1, owner), 1, 0);
    Lab::new(8).expect(agent, &queue(9), account(99, 98, 2, owner), 1, 1);
    Lab::new(9).expect(agent, &queue(10), account(98, 98, 2, owner), 2, 1);
    Lab::new(10).expect(agent, &[], account(98, 98, 2, owner), 2, 2);
}

#[test]
fn rejects_mismatched_pins_invalid_inputs_and_aliases() {
    let lab = Lab::new(5);
    let address = "a".repeat(40);
    let args = ["history", "pins", "pending", address.as_str()];
    lab.expect(&address, &[], account(0, 0, 0, None), 0, 0);
    lab.run(&args[..3], 2);
    lab.run(&[], 2);
    for bad in [
        "A".repeat(40),
        "a".repeat(39),
        "g".repeat(40),
        "a".repeat(41),
    ] {
        lab.query(&bad, &[], 1);
    }
    let mut fork = pins(5);
    fork["tip"] = pins(4)["tip"].clone();
    for p in [pins(4), pins(6), fork] {
        lab.put("pins", &p);
        lab.run(&args, 1);
    }
    lab.put("pins", &pins(5));
    for bad in [
        json!({}),
        json!([null]),
        json!({"pending": []}),
        json!(null),
    ] {
        lab.put("pending", &bad);
        lab.run(&args, 1);
    }
    let mut oversized = b"[]".to_vec();
    oversized.resize(2 * 1024 * 1024 + 1, b' ');
    fs::write(lab.0.join("pending"), oversized).unwrap();
    lab.run(&args, 1);
    lab.put("pending", &json!([]));
    fs::hard_link(lab.0.join("pins"), lab.0.join("alias")).unwrap();
    lab.run(&["history", "pins", "alias", &address], 1);
    symlink("pending", lab.0.join("link")).unwrap();
    lab.run(&["history", "pins", "link", &address], 1);
    let mut invalid = history(5);
    invalid["unexpected"] = json!(true);
    lab.put("history", &invalid);
    lab.run(&args, 1);
}
