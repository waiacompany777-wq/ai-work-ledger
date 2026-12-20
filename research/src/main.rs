mod attestation;
mod correct;
mod custody;
mod duty;
mod enroll;
mod history;
mod journal;
mod journal7;
mod observe;
mod recall;
mod route6;
mod route7;
mod scan;
mod sensor;
mod vault;
mod worlds;

use anyhow::{Result, bail, ensure};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private, Public};
use openssl::sha::sha256;
use openssl::sign::{Signer, Verifier};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::process::ExitCode;

const LIMIT: usize = 262_144;
type Keys = [PKey<Public>; 2];

fn canonical(v: &Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(v)?)
}

fn decode(raw: &[u8]) -> Result<Value> {
    ensure!(raw.len() <= LIMIT && raw.is_ascii(), "invalid input");
    let v: Value = serde_json::from_slice(raw)?;
    // Canonical reserialization also rejects duplicate object keys.
    ensure!(canonical(&v)? == raw, "noncanonical input");
    Ok(v)
}

fn fields(v: &Value, names: &[&str]) -> Result<()> {
    ensure!(
        v.as_object().is_some_and(|m| {
            m.len() == names.len() && names.iter().all(|k| m.contains_key(*k))
        }),
        "invalid fields"
    );
    Ok(())
}

fn number(v: &Value, lo: u64, hi: u64) -> Result<u64> {
    match v.as_u64() {
        Some(n) if (lo..=hi).contains(&n) => Ok(n),
        _ => bail!("invalid integer"),
    }
}

fn numbers<const N: usize>(v: &Value, lo: u64, hi: u64) -> Result<[u64; N]> {
    let Some(a) = v.as_array() else {
        bail!("expected array")
    };
    ensure!(a.len() == N, "invalid array length");
    let mut out = [0; N];
    for (dst, src) in out.iter_mut().zip(a) {
        *dst = number(src, lo, hi)?;
    }
    Ok(out)
}

fn hex_text(v: &Value, min: usize, max: usize) -> Result<&str> {
    let Some(s) = v.as_str() else {
        bail!("expected hex")
    };
    ensure!(
        (min..=max).contains(&s.len()) && s.len() % 2 == 0,
        "hex size"
    );
    ensure!(
        s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "noncanonical hex"
    );
    Ok(s)
}

fn keys(pair: &Value) -> Result<Keys> {
    ensure!(
        pair.as_array().is_some_and(|a| a.len() == 2),
        "invalid pair"
    );
    ensure!(pair[0] != pair[1], "identical peers");
    Ok([
        vault::parse_pub(hex_text(&pair[0], 66, 66)?)?,
        vault::parse_pub(hex_text(&pair[1], 66, 66)?)?,
    ])
}

fn digest(body: &Value) -> Result<String> {
    Ok(hex::encode(sha256(&canonical(body)?)))
}

fn sign(key: &PKey<Private>, body: Value) -> Result<Value> {
    let mut signer = Signer::new(MessageDigest::sha256(), key)?;
    signer.update(&canonical(&body)?)?;
    let sig = hex::encode(signer.sign_to_vec()?);
    Ok(json!({"body":body,"sig":sig}))
}

fn verify<'a>(packet: &'a Value, key: &PKey<Public>) -> Result<&'a Value> {
    fields(packet, &["body", "sig"])?;
    let der = hex::decode(hex_text(&packet["sig"], 16, 144)?)?;
    ensure!(
        EcdsaSig::from_der(&der)?.to_der()? == der,
        "noncanonical DER"
    );
    let mut verifier = Verifier::new(MessageDigest::sha256(), key)?;
    verifier.update(&canonical(&packet["body"])?)?;
    ensure!(verifier.verify(&der)?, "invalid signature");
    Ok(&packet["body"])
}

fn owner(body: &Value, pair: &Value) -> Result<usize> {
    fields(body, &["scope", "pair", "job", "items"])?;
    ensure!(
        body["scope"] == "cups.v2" && &body["pair"] == pair,
        "wrong context"
    );
    numbers::<6>(&body["items"], 2, 19)?;
    Ok((number(&body["job"], 0, 11)? / 6) as usize)
}

fn request(q: &Value, pair: &Value, pubs: &Keys) -> Result<usize> {
    let role = owner(&q["body"], pair)?;
    verify(q, &pubs[role])?;
    Ok(role)
}

fn answer(x: &Value) -> Result<()> {
    if !x.is_null() {
        numbers::<4>(x, 0, 9999)?;
    }
    Ok(())
}

fn recompute(items: &Value) -> Result<Value> {
    let [a, b, c, d, e, f] = numbers::<6>(items, 2, 19)?;
    let (p, q, r) = (a * b, c * d, e * f);
    Ok(json!([p, q, r, p + q + r]))
}

fn judge(c: &Value, pair: &Value, pubs: &Keys, local: Option<usize>) -> Result<Value> {
    let q = &c["request"];
    let role = request(q, pair, pubs)?;
    ensure!(local.is_none_or(|r| r == role), "wrong requester");
    let Some(proofs) = c["proofs"].as_array() else {
        bail!("expected proofs")
    };
    ensure!(proofs.len() <= 128, "too many proofs");
    let reference = digest(&q["body"])?;
    let mut evidence = BTreeSet::new();
    let mut variants = BTreeSet::new();
    let mut candidate = Value::Null;
    for p in proofs {
        fields(p, &["request", "reply"])?;
        let body = verify(&p["request"], &pubs[role])?;
        ensure!(body == &q["body"], "different request");
        let reply = verify(&p["reply"], &pubs[1 - role])?;
        fields(reply, &["scope", "ref", "answer"])?;
        ensure!(
            reply["scope"] == "answer.v2" && reply["ref"] == reference,
            "wrong reply context"
        );
        answer(&reply["answer"])?;
        evidence.insert(canonical(p)?);
        variants.insert(canonical(reply)?);
        candidate = reply["answer"].clone();
    }
    let state = match variants.len() {
        0 => "pending",
        1 if candidate == recompute(&q["body"]["items"])? => "complete",
        1 => "invalid",
        _ => "conflict",
    };
    if state != "complete" {
        candidate = Value::Null;
    }
    Ok(json!({"state":state,"variants":variants.len(),
        "evidence":evidence.len(),"answer":candidate}))
}

fn local(c: &Value, key: &PKey<Private>, role: usize, pair: &Value) -> Result<Value> {
    let pubs = keys(pair)?;
    ensure!(
        role < 2 && pair[role] == vault::public(key)?,
        "wrong local key"
    );
    match c["op"].as_str() {
        Some("issue") => {
            fields(c, &["op", "job", "items"])?;
            let body = json!({"scope":"cups.v2","pair":pair,
                "job":c["job"],"items":c["items"]});
            ensure!(owner(&body, pair)? == role, "wrong issuer");
            sign(key, body)
        }
        Some("read" | "reply") => {
            let read = c["op"] == "read";
            if read {
                fields(c, &["op", "request"])?;
            } else {
                fields(c, &["op", "request", "answer"])?;
            }
            let q = &c["request"];
            ensure!(request(q, pair, &pubs)? != role, "wrong responder");
            if read {
                return Ok(q["body"].clone());
            }
            answer(&c["answer"])?;
            let body = json!({"scope":"answer.v2","ref":digest(&q["body"])?,
                "answer":c["answer"]});
            Ok(json!({"request":q,"reply":sign(key, body)?}))
        }
        Some("judge") => {
            fields(c, &["op", "request", "proofs"])?;
            judge(c, pair, &pubs, Some(role))
        }
        _ => bail!("unknown operation"),
    }
}

fn execute(c: &Value) -> Result<Value> {
    match c["op"].as_str() {
        Some("init") => {
            fields(c, &["op"])?;
            vault::init()
        }
        Some("bind") => {
            fields(c, &["op", "role", "pair"])?;
            let role = number(&c["role"], 0, 1)? as usize;
            keys(&c["pair"])?;
            vault::bind(role, &c["pair"])
        }
        Some("audit") => {
            fields(c, &["op", "pair", "request", "proofs"])?;
            judge(c, &c["pair"], &keys(&c["pair"])?, None)
        }
        Some("issue" | "read" | "reply" | "judge") => {
            let (key, role, pair) = vault::ready()?;
            local(c, &key, role, &pair)
        }
        Some("inspect" | "observe") => observe::run(c),
        Some("seal" | "compare") => history::run(c),
        Some("v7_offer" | "v7_register" | "v7_solve" | "v7_check") => route7::run(c),
        Some("v7_attest" | "v7_history" | "v7_views") => attestation::run(c),
        Some("v6_offer" | "v6_register" | "v6_solve" | "v6_check") => route6::run(c),
        Some("v6_rule") => correct::run(c),
        Some("v6_ask" | "v6_scan" | "v6_compare") => scan::run(c),
        Some("v5_offer" | "v5_register" | "v5_solve" | "v5_check") => duty::run(c),
        Some("v5_grade" | "v5_ask" | "v5_report" | "v5_verify") => custody::run(c),
        Some("pledge" | "coverage") => enroll::run(c),
        Some("challenge" | "respond" | "confirm") => recall::run(c),
        Some("possibilities") => worlds::run(c),
        Some("sense" | "shipment") => sensor::run(c),
        _ => bail!("unknown operation"),
    }
}

fn run() -> Result<()> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut raw)?;
    let out = canonical(&execute(&decode(&raw)?)?)?;
    ensure!(out.len() <= LIMIT && out.is_ascii(), "invalid output");
    let mut stdout = io::stdout().lock();
    stdout.write_all(&out)?;
    stdout.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;

    struct Lab {
        k: [PKey<Private>; 2],
        pair: Value,
    }

    impl Lab {
        fn new() -> Result<Self> {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            let make = || PKey::from_ec_key(EcKey::generate(&group)?);
            let k = [make()?, make()?];
            let pair = json!([vault::public(&k[0])?, vault::public(&k[1])?]);
            Ok(Self { k, pair })
        }
        fn call(&self, role: usize, c: Value) -> Result<Value> {
            local(&c, &self.k[role], role, &self.pair)
        }
        fn issue(&self, j: usize) -> Result<Value> {
            self.call(j / 6, json!({"op":"issue","job":j,"items":[2,3,4,5,6,7]}))
        }
        fn reply(&self, q: &Value, x: Value) -> Result<Value> {
            self.call(1, json!({"op":"reply","request":q,"answer":x}))
        }
        fn audit(&self, q: &Value, proofs: Value) -> Result<Value> {
            let c = json!({"op":"audit","pair":self.pair,"request":q,"proofs":proofs});
            execute(&decode(&canonical(&c)?)?)
        }
    }

    #[test]
    fn randomized_signatures_merge_by_body() -> Result<()> {
        let l = Lab::new()?;
        let (q, q2) = (l.issue(0)?, l.issue(0)?);
        assert_eq!(q["body"], q2["body"]);
        assert_ne!(q["sig"], q2["sig"]);
        let x = json!([6, 20, 42, 68]);
        let (p, p2) = (l.reply(&q, x.clone())?, l.reply(&q2, x.clone())?);
        assert_eq!(p["reply"]["body"], p2["reply"]["body"]);
        assert_ne!(p["reply"]["sig"], p2["reply"]["sig"]);
        let result = l.audit(&q, json!([p, p2, p]))?;
        assert_eq!(
            result,
            json!({"state":"complete","variants":1,"evidence":2,"answer":x})
        );
        Ok(())
    }

    #[test]
    fn signed_wrong_products_and_total_fail() -> Result<()> {
        let l = Lab::new()?;
        let q = l.issue(1)?;
        for x in [json!([7, 19, 42, 68]), json!([6, 20, 42, 69])] {
            let p = l.reply(&q, x)?;
            assert_eq!(
                l.audit(&q, json!([p]))?,
                json!({"state":"invalid","variants":1,"evidence":1,"answer":null})
            );
        }
        Ok(())
    }

    #[test]
    fn empty_ack_is_not_completion() -> Result<()> {
        let l = Lab::new()?;
        let q = l.issue(2)?;
        assert_eq!(
            l.audit(&q, json!([]))?,
            json!({"state":"pending","variants":0,"evidence":0,"answer":null})
        );
        let p = l.reply(&q, Value::Null)?;
        assert_eq!(
            l.audit(&q, json!([p, p]))?,
            json!({"state":"invalid","variants":1,"evidence":1,"answer":null})
        );
        Ok(())
    }

    #[test]
    fn conflict_survives_reordering_and_repetition() -> Result<()> {
        let l = Lab::new()?;
        let q = l.issue(3)?;
        let p = l.reply(&q, json!([6, 20, 42, 68]))?;
        let bad = l.reply(&q, json!([6, 20, 42, 67]))?;
        let ack = l.reply(&q, Value::Null)?;
        assert_eq!(l.audit(&q, json!([p, p]))?["state"], "complete");
        for proofs in [json!([p, bad, p]), json!([bad, p]), json!([ack, p])] {
            assert_eq!(
                l.audit(&q, proofs)?,
                json!({"state":"conflict","variants":2,"evidence":2,"answer":null})
            );
        }
        assert_eq!(l.audit(&q, json!([bad, ack]))?["state"], "conflict");
        Ok(())
    }

    #[test]
    fn rebind_misrole_and_replay_rejected() -> Result<()> {
        let l = Lab::new()?;
        let other = Lab::new()?;
        let q = l.issue(4)?;
        let p = l.reply(&q, json!([6, 20, 42, 68]))?;
        let read = json!({"op":"read","request":q});
        assert_eq!(l.call(1, read.clone())?, q["body"]);
        assert!(l.call(0, read.clone()).is_err());
        assert!(other.call(1, read.clone()).is_err());
        assert!(local(&read, &other.k[1], 1, &l.pair).is_err());
        assert!(other.audit(&q, json!([p])).is_err());
        assert!(l.audit(&l.issue(5)?, json!([p])).is_err());
        let alt = l.call(0, json!({"op":"issue","job":4,"items":[3,2,4,5,6,7]}))?;
        assert!(l.audit(&alt, json!([p])).is_err());
        let mut wrong = p.clone();
        wrong["reply"] = sign(&l.k[0], p["reply"]["body"].clone())?;
        assert!(l.audit(&q, json!([wrong])).is_err());
        assert!(
            l.call(1, json!({"op":"judge","request":q,"proofs":[p]}))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn tamper_and_mixed_invalid_poison_whole_call() -> Result<()> {
        let l = Lab::new()?;
        let q = l.issue(0)?;
        let p = l.reply(&q, json!([6, 20, 42, 68]))?;
        let mut bad = p.clone();
        bad["reply"]["body"]["answer"][0] = json!(7);
        assert!(l.audit(&q, json!([p, bad])).is_err());
        let mut bad = p.clone();
        bad["request"]["sig"] = json!("00");
        assert!(l.audit(&q, json!([bad, p])).is_err());
        let mut bad = p.clone();
        bad["reply"]["sig"] = json!(format!("{}00", p["reply"]["sig"].as_str().unwrap()));
        assert!(l.audit(&q, json!([p, bad])).is_err());
        let mut bad = p.clone();
        let mut body = bad["reply"]["body"].clone();
        body["ref"] = json!(digest(&l.issue(1)?["body"])?);
        bad["reply"] = sign(&l.k[1], body)?;
        assert!(l.audit(&q, json!([p, bad])).is_err());
        Ok(())
    }

    #[test]
    fn strict_encoding_fields_and_bounds() -> Result<()> {
        for raw in [
            r#"{"op":"init","op":"init"}"#,
            r#"{ "op":"init"}"#,
            r#"{"z":1,"a":2}"#,
            r#"{"op":"\u0069nit"}"#,
            "{\"op\":\"init\"}\n",
        ] {
            assert!(decode(raw.as_bytes()).is_err());
        }
        assert!(decode(&vec![b' '; LIMIT + 1]).is_err());
        let l = Lab::new()?;
        let q = l.issue(0)?;
        for x in [
            json!([]),
            json!([1, 2, 3, 10000]),
            json!([1, 2, 3, -1]),
            json!([1, 2, 3, 4.0]),
        ] {
            assert!(l.reply(&q, x).is_err());
        }
        let mut p = l.reply(&q, Value::Null)?;
        assert!(l.audit(&q, Value::Array(vec![p.clone(); 129])).is_err());
        let mut body = p["reply"]["body"].clone();
        body["extra"] = json!(0);
        p["reply"] = sign(&l.k[1], body)?;
        assert!(l.audit(&q, json!([p])).is_err());
        assert!(keys(&json!([l.pair[0], l.pair[0]])).is_err());
        Ok(())
    }

    #[test]
    fn reverse_direction_local_judge_matches_audit() -> Result<()> {
        let l = Lab::new()?;
        let q = l.issue(11)?;
        let p = l.call(0, json!({"op":"reply","request":q,"answer":[6,20,42,68]}))?;
        let result = l.call(1, json!({"op":"judge","request":q,"proofs":[p]}))?;
        assert_eq!(result, l.audit(&q, json!([p]))?);
        assert_eq!(result["state"], "complete");
        assert!(l.reply(&q, Value::Null).is_err());
        assert!(
            l.call(0, json!({"op":"issue","job":6,"items":[2,3,4,5,6,7]}))
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn dishonest_observer_can_sign_without_storage_but_cannot_replay_old_nonce() -> Result<()> {
        let peers = Lab::new()?;
        let watchers = Lab::new()?;
        let q = peers.issue(0)?;
        let proof = peers.reply(&q, recompute(&q["body"]["items"])?)?;

        let mut challenge = [0u8; 32];
        openssl::rand::rand_bytes(&mut challenge)?;
        let nonce = hex::encode(challenge);

        // The authorized observer signs from memory without storing or reading a file.
        // A fresh signature authenticates the statement, not the claimed disk read.
        let observation = sign(
            &watchers.k[0],
            json!({
                "scope": "read.v3",
                "pair": peers.pair,
                "watchers": watchers.pair,
                "job": q["body"]["job"],
                "nonce": nonce,
                "request": digest(&q["body"])?,
                "artifact": digest(&proof)?,
                "bytes": canonical(&proof)?.len()
            }),
        )?;
        let record = json!({
            "proof": proof,
            "nonce": nonce,
            "observation": observation
        });
        let mut inspect = json!({
            "op": "inspect",
            "pair": peers.pair,
            "watchers": watchers.pair,
            "request": q,
            "nonce": nonce,
            "record": record
        });
        assert_eq!(observe::run(&inspect)?, json!({"ok": true}));

        // Change only the independently pinned challenge, preserving the signed record.
        openssl::rand::rand_bytes(&mut challenge)?;
        let fresh_nonce = hex::encode(challenge);
        assert_ne!(fresh_nonce, nonce);
        inspect["nonce"] = json!(fresh_nonce);
        assert!(observe::run(&inspect).is_err());
        Ok(())
    }
}
