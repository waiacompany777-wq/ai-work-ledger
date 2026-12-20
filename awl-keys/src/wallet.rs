use super::{AgentPrompt, Password, Prompt, authenticate, create, invalid, verified_material};
use anyhow::{Result, anyhow, ensure};
use awl::wire;
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, EcPoint},
    ecdsa::EcdsaSig,
    nid::Nid,
    sha::sha256,
};
use rustix::fs::{Mode, OFlags, open};
use serde_json::{Value, json};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

#[path = "actions.rs"]
mod actions;
#[path = "role_view.rs"]
mod role_view;
#[path = "wallet_io.rs"]
mod wallet_io;

const MAX_VIEW: u64 = 64 * 1024;
const FEE: u64 = 2;

struct OwnerPrompt<'a>(&'a Password);

impl Prompt for OwnerPrompt<'_> {
    const ROLE: &'static str = "owner";

    fn password(&self) -> &Password {
        self.0
    }
}

struct Pins<'a> {
    chain: &'a str,
    genesis: &'a str,
    head: &'a str,
    nonce: u64,
}

impl<'a> Pins<'a> {
    fn new(chain: &'a str, genesis: &'a str, head: &'a str, nonce: &str) -> Result<Self> {
        ensure!((1..=64).contains(&chain.len()));
        ensure!(
            chain
                .bytes()
                .all(|c| { c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' })
        );
        ensure!(wire::is_hex(&json!(genesis), 64));
        ensure!(wire::is_hex(&json!(head), 64));
        ensure!(!nonce.is_empty() && nonce.bytes().all(|c| c.is_ascii_digit()));
        let nonce = nonce.parse::<u64>()?;
        ensure!(nonce < 1_u64 << 63);
        Ok(Self {
            chain,
            genesis,
            head,
            nonce,
        })
    }
}

fn read_view(path: &Path) -> Result<Vec<u8>> {
    let flags =
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = File::from(open(path, flags, Mode::empty())?);
    let metadata = file.metadata()?;
    ensure!(metadata.is_file() && metadata.len() <= MAX_VIEW);
    let mut bytes = Vec::new();
    file.take(MAX_VIEW + 1).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty() && bytes.len() as u64 <= MAX_VIEW);
    Ok(bytes)
}

fn checked_view(bytes: &[u8], pins: &Pins<'_>) -> Result<String> {
    ensure!(!bytes.is_empty() && bytes.len() as u64 <= MAX_VIEW);
    let reply = wire::parse(bytes)?;
    ensure!(reply.as_object().is_some_and(|m| m.len() == 9));
    ensure!(wire::is_hex(&reply["root"], 64));
    ensure!(reply["head"].as_str() == Some(pins.head));
    ensure!(reply["generation"].as_u64().is_some());
    ensure!(reply["authorization"].as_bool() == Some(false));
    ensure!(reply["freshness"].as_str() == Some("unknown"));
    ensure!(reply["finality"].as_str() == Some("none"));
    ensure!(reply["op"].as_str() == Some("account"));
    ensure!(reply["ok"].as_bool() == Some(true));

    let result = &reply["result"];
    ensure!(result.as_object().is_some_and(|m| m.len() == 4));
    ensure!(result["chain_id"].as_str() == Some(pins.chain));
    ensure!(result["genesis"].as_str() == Some(pins.genesis));
    ensure!(wire::is_hex(&result["address"], 40));
    let account = &result["account"];
    ensure!(account.as_object().is_some_and(|m| m.len() == 5));
    ensure!(account["balance"].as_u64().is_some());
    ensure!(
        account["pending_balance"]
            .as_u64()
            .is_some_and(|n| n >= FEE)
    );
    ensure!(account["next_nonce"].as_u64() == Some(pins.nonce));
    ensure!(account.get("owner") == Some(&Value::Null));
    ensure!(account["revoked"].as_bool() == Some(false));
    Ok(result["address"].as_str().ok_or_else(invalid)?.to_owned())
}

fn manage<T: Prompt>(path: &Path, prompt: &T, creating: bool) -> Result<Value> {
    let encoded = if creating {
        create(prompt)?
    } else {
        wallet_io::load(path)?
    };
    let public = authenticate(&encoded, prompt)?;
    if creating {
        wallet_io::store(path, &encoded)?;
    }
    Ok(json!({
        "role": T::ROLE,
        "address": public.address,
        "public_key": public.public_key
    }))
}

fn register_human(path: &Path, name: &str, view: &Path, pins: &Pins<'_>) -> Result<Value> {
    let bytes = read_view(view)?;
    let address = checked_view(&bytes, pins)?;
    let encoded = wallet_io::load(path)?;
    let (public, scalar) = {
        let password = Password(wallet_io::password(false)?);
        verified_material(&encoded, &OwnerPrompt(&password))?
    };
    ensure!(public.address == address);

    let mut record = json!({
        "body": {
            "version": 2,
            "chain_id": pins.chain,
            "genesis": pins.genesis,
            "type": "HUMAN_REGISTER",
            "sender": public.address,
            "sender_pubkey": public.public_key,
            "fee": FEE,
            "nonce": pins.nonce,
            "payload": {"name": name}
        },
        "signatures": {}
    });
    ensure!(wire::record_form(&record, pins.chain, pins.genesis));
    wallet_io::confirm(&record["body"], pins.head)?;
    ensure!(read_view(view)? == bytes);

    sign(&mut record, &public, scalar)?;
    submit(record, pins)
}

fn sign(record: &mut Value, public: &super::PublicIdentity, scalar: super::Scalar) -> Result<()> {
    let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
    let mut context = BigNumContext::new_secure()?;
    let point = EcPoint::from_bytes(&group, &hex::decode(&public.public_key)?, &mut context)?;
    let secret = EcKey::from_private_components(&group, &scalar.0, &point)?;
    drop(scalar);
    secret.check_key()?;
    let digest = sha256(&wire::canonical(&record["body"]));
    let sig = EcdsaSig::sign(&digest, &secret)?;
    drop(secret);

    let mut order = BigNum::new()?;
    group.order(&mut order, &mut context)?;
    let mut other = BigNum::new()?;
    other.checked_sub(&order, sig.s())?;
    let sig = if sig.s().ucmp(&other).is_gt() {
        EcdsaSig::from_private_components(sig.r().to_owned()?, other)?
    } else {
        sig
    };
    record["signatures"][public.address.as_str()] = Value::String(hex::encode(sig.to_der()?));
    Ok(())
}

fn submit(record: Value, pins: &Pins<'_>) -> Result<Value> {
    ensure!(wire::record_form(&record, pins.chain, pins.genesis));
    ensure!(wire::signatures(&record));
    writeln!(io::stderr().lock(), "record_id {}", wire::id(&record))?;
    Ok(json!({"op": "submit", "expected_head": pins.head, "record": record}))
}

fn key_path(text: &str) -> Result<&Path> {
    let path = Path::new(text);
    ensure!(path.extension().is_some_and(|ext| ext == "key"));
    Ok(path)
}

fn execute() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let words = args
        .iter()
        .map(|arg| arg.to_str().ok_or_else(invalid))
        .collect::<Result<Vec<_>>>()?;
    let reply = match words.as_slice() {
        &[
            action @ ("create" | "show"),
            role @ ("owner" | "agent"),
            key,
        ] => {
            let path = key_path(key)?;
            let creating = action == "create";
            let password = Password(wallet_io::password(creating)?);
            if role == "owner" {
                manage(path, &OwnerPrompt(&password), creating)?
            } else {
                manage(path, &AgentPrompt(&password), creating)?
            }
        }
        &[
            "register-human",
            key,
            name,
            "--view",
            view,
            "--chain",
            chain,
            "--genesis",
            genesis,
            "--head",
            head,
            "--nonce",
            nonce,
        ] => {
            let pins = Pins::new(chain, genesis, head, nonce)?;
            register_human(key_path(key)?, name, Path::new(view), &pins)?
        }
        other => actions::run(other)?,
    };
    let mut line = wire::canonical(&reply);
    line.push(b'\n');
    let mut stdout = io::stdout().lock();
    stdout.write_all(&line)?;
    stdout.flush()?;
    Ok(())
}

pub fn run_wallet() -> Result<()> {
    execute().map_err(|_| anyhow!("wallet operation failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account_reply() -> Value {
        json!({
            "root": "a".repeat(64), "head": "b".repeat(64), "generation": 1,
            "authorization": false, "freshness": "unknown", "finality": "none",
            "op": "account", "ok": true,
            "result": {
                "address": "c".repeat(40), "chain_id": "demo", "genesis": "d".repeat(64),
                "account": {"balance": 10, "pending_balance": 2, "next_nonce": 3,
                            "owner": null, "revoked": false}
            }
        })
    }

    #[test]
    fn independent_pins_must_all_match() -> Result<()> {
        let genesis = "d".repeat(64);
        let head = "b".repeat(64);
        let other = "e".repeat(64);
        let bytes = wire::canonical(&account_reply());
        let pins = Pins::new("demo", &genesis, &head, "3")?;
        assert_eq!(checked_view(&bytes, &pins)?, "c".repeat(40));
        for wrong in [
            Pins::new("other", &genesis, &head, "3")?,
            Pins::new("demo", &other, &head, "3")?,
            Pins::new("demo", &genesis, &other, "3")?,
            Pins::new("demo", &genesis, &head, "4")?,
        ] {
            assert!(checked_view(&bytes, &wrong).is_err());
        }
        for nonce in ["", "-1", "+3", "3.0", "9223372036854775808"] {
            assert!(Pins::new("demo", &genesis, &head, nonce).is_err());
        }
        assert!(Pins::new("DEMO", &genesis, &head, "3").is_err());
        assert!(Pins::new("demo", &genesis.to_uppercase(), &head, "3").is_err());
        assert!(Pins::new("demo", &genesis, "bad", "3").is_err());
        Ok(())
    }

    #[test]
    fn reject_invalid_account_views() -> Result<()> {
        let genesis = "d".repeat(64);
        let head = "b".repeat(64);
        let pins = Pins::new("demo", &genesis, &head, "3")?;
        for (path, value) in [
            ("/ok", json!(false)),
            ("/op", json!("status")),
            ("/authorization", json!(true)),
            ("/generation", json!(-1)),
            ("/root", json!("invalid")),
            ("/result/address", json!("a".repeat(39))),
            ("/result/account/owner", json!("a".repeat(40))),
            ("/result/account/revoked", json!(true)),
            ("/result/account/pending_balance", json!(1)),
            ("/result/account/balance", json!(-1)),
            ("/result/account/next_nonce", json!(true)),
        ] {
            let mut reply = account_reply();
            *reply.pointer_mut(path).ok_or_else(invalid)? = value;
            assert!(
                checked_view(&wire::canonical(&reply), &pins).is_err(),
                "{path}"
            );
        }
        let mut reply = account_reply();
        let account = reply["result"]["account"]
            .as_object_mut()
            .ok_or_else(invalid)?;
        account.remove("owner");
        account.insert("extra".into(), Value::Null);
        assert!(checked_view(&wire::canonical(&reply), &pins).is_err());
        let bytes = wire::canonical(&account_reply());
        let mut duplicate = br#"{"ok":true,"#.to_vec();
        duplicate.extend_from_slice(bytes.strip_prefix(b"{").ok_or_else(invalid)?);
        assert!(checked_view(&duplicate, &pins).is_err());
        assert!(checked_view(&[bytes.as_slice(), b"{}"].concat(), &pins).is_err());
        assert!(checked_view(&vec![b' '; MAX_VIEW as usize + 1], &pins).is_err());
        Ok(())
    }
}
