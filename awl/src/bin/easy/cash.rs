use anyhow::{Context, Result, ensure};
use awl::{ledger, wire};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcKeyRef, EcPoint, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Private, Public};
use openssl::sha::sha256;
use serde_json::{Value, json};

const SINK: &str = "0000000000000000000000000000000000000000";
const INITIAL: u64 = 15;
const AMOUNT: u64 = 1;
const FEE: u64 = 1;
const MAX_PAYMENTS: u64 = INITIAL / (AMOUNT + FEE);
const FIRST_TIME: u64 = 1_700_000_000;
const BLOCK_INTERVAL: u64 = 60;
const TRIES: u64 = 10_000;
const DOMAIN: &[u8] = b"awl-easy/trial-chain/v1";

fn lower_hex(text: &str) -> bool {
    !text.is_empty()
        && text.len() % 2 == 0
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn public_bytes<T: HasPublic>(key: &EcKeyRef<T>) -> Result<Vec<u8>> {
    ensure!(
        key.group().curve_name() == Some(Nid::SECP256K1),
        "unexpected wallet curve"
    );
    let mut ctx = BigNumContext::new()?;
    let bytes =
        key.public_key()
            .to_bytes(key.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)?;
    ensure!(
        bytes.len() == 65 && bytes[0] == 4,
        "invalid wallet public key"
    );
    Ok(bytes)
}

fn private_key(secret: &str) -> Result<EcKey<Private>> {
    ensure!(
        secret.len() <= 1024 && lower_hex(secret),
        "invalid wallet secret encoding"
    );
    let der = hex::decode(secret).context("invalid wallet secret encoding")?;
    let key =
        EcKey::private_key_from_der(&der).map_err(|_| anyhow::anyhow!("invalid wallet secret"))?;
    ensure!(
        key.group().curve_name() == Some(Nid::SECP256K1),
        "unexpected wallet curve"
    );
    key.check_key()
        .map_err(|_| anyhow::anyhow!("invalid wallet key pair"))?;
    ensure!(
        key.private_key_to_der()? == der,
        "noncanonical wallet secret"
    );
    let mut order = BigNum::new()?;
    let mut ctx = BigNumContext::new()?;
    key.group().order(&mut order, &mut ctx)?;
    let scalar = key.private_key();
    ensure!(
        !scalar.is_negative() && scalar.num_bits() > 0 && scalar.ucmp(&order).is_lt(),
        "invalid wallet private scalar"
    );
    Ok(key)
}

fn public_key(pk: &str) -> Result<EcKey<Public>> {
    ensure!(
        pk.len() == 130 && pk.starts_with("04") && lower_hex(pk),
        "invalid wallet public key encoding"
    );
    let raw = hex::decode(pk)?;
    let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
    let mut ctx = BigNumContext::new()?;
    let point =
        EcPoint::from_bytes(&group, &raw, &mut ctx).context("invalid wallet public point")?;
    ensure!(
        !point.is_infinity(&group) && point.is_on_curve(&group, &mut ctx)?,
        "invalid wallet public point"
    );
    let key = EcKey::from_public_key(&group, &point)?;
    key.check_key().context("invalid wallet public key")?;
    ensure!(public_bytes(&key)? == raw, "noncanonical wallet public key");
    Ok(key)
}

pub fn generate() -> Result<String> {
    let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
    let key = EcKey::generate(&group)?;
    key.check_key()?;
    Ok(hex::encode(key.private_key_to_der()?))
}

pub fn public(secret: &str) -> Result<String> {
    let key = private_key(secret)?;
    Ok(hex::encode(public_bytes(&key)?))
}

pub fn address(pk: &str) -> Result<String> {
    let key = public_key(pk)?;
    let raw = public_bytes(&key)?;
    let addr = hex::encode(&sha256(&raw)[..20]);
    ensure!(addr != SINK, "reserved wallet address");
    Ok(addr)
}

fn chain_id(pair: &str, payer: &str, worker: &str) -> Result<String> {
    ensure!(
        !pair.is_empty() && !pair.as_bytes().contains(&0),
        "invalid trial pair"
    );
    let mut bytes = Vec::new();
    bytes.extend_from_slice(DOMAIN);
    for field in [pair, payer, worker] {
        bytes.push(0);
        bytes.extend_from_slice(field.as_bytes());
    }
    Ok(hex::encode(sha256(&bytes)))
}

fn settings() -> Value {
    json!({
        "difficulty": 0,
        "max_tx_per_block": 3,
        "tail_reward": INITIAL,
        "base_fee": FEE,
        "fee_mode": "miner",
        "adjust_interval": 32,
        "target_seconds": BLOCK_INTERVAL,
        "max_adjust_factor": 4,
        "rules_version": 2,
        "rule_changes": []
    })
}

fn signature_complement<T: HasPublic>(key: &EcKeyRef<T>, sig: &EcdsaSig) -> Result<BigNum> {
    let mut order = BigNum::new()?;
    let mut ctx = BigNumContext::new()?;
    key.group().order(&mut order, &mut ctx)?;
    for component in [sig.r(), sig.s()] {
        ensure!(
            !component.is_negative() && component.num_bits() > 0 && component.ucmp(&order).is_lt(),
            "invalid transfer signature component"
        );
    }
    let mut other = BigNum::new()?;
    other.checked_sub(&order, sig.s())?;
    Ok(other)
}

fn sign_body(key: &EcKeyRef<Private>, body: &Value) -> Result<String> {
    let digest = sha256(&wire::canonical(body));
    let sig = EcdsaSig::sign(&digest, key)?;
    let other = signature_complement(key, &sig)?;
    let sig = if sig.s().ucmp(&other).is_gt() {
        EcdsaSig::from_private_components(sig.r().to_owned()?, other)?
    } else {
        sig
    };
    Ok(hex::encode(sig.to_der()?))
}

fn verify_body(key: &EcKeyRef<Public>, body: &Value, text: &str) -> Result<()> {
    ensure!(
        (16..=144).contains(&text.len()) && lower_hex(text),
        "invalid transfer signature encoding"
    );
    let raw = hex::decode(text)?;
    let sig = EcdsaSig::from_der(&raw).context("invalid transfer signature")?;
    ensure!(sig.to_der()? == raw, "noncanonical transfer signature");
    let other = signature_complement(key, &sig)?;
    ensure!(!sig.s().ucmp(&other).is_gt(), "high-S transfer signature");
    let digest = sha256(&wire::canonical(body));
    ensure!(
        sig.verify(&digest, key)?,
        "transfer signature verification failed"
    );
    Ok(())
}

fn account_value(state: &Value, field: &str, addr: &str) -> Result<u64> {
    let accounts = state
        .get(field)
        .and_then(Value::as_object)
        .context("missing replay account table")?;
    match accounts.get(addr) {
        Some(value) => value.as_u64().context("invalid replay account value"),
        None => Ok(0),
    }
}

fn checked_replay(
    meta: &Value,
    blocks: &[Value],
    now: u64,
    payer: &str,
    worker: &str,
    count: u64,
) -> Result<(u64, u64)> {
    ensure!(count <= MAX_PAYMENTS, "trial payment limit exceeded");
    ensure!(
        blocks.len() == count as usize + 2,
        "unexpected trial block count"
    );

    let replay = ledger::replay(meta, blocks, now)?;
    let state = replay.get("state").unwrap_or(&replay);
    let payer_balance = account_value(state, "balances", payer)?;
    let worker_balance = account_value(state, "balances", worker)?;
    let payer_nonce = account_value(state, "nonces", payer)?;
    let worker_nonce = account_value(state, "nonces", worker)?;

    let spent = count
        .checked_mul(AMOUNT + FEE)
        .context("trial debit overflow")?;
    let expected_payer = INITIAL
        .checked_sub(spent)
        .context("insufficient trial funds")?;
    let expected_worker = count.checked_mul(AMOUNT).context("trial credit overflow")?;

    ensure!(
        payer_balance == expected_payer && worker_balance == expected_worker,
        "trial replay balance mismatch"
    );
    ensure!(
        payer_nonce == count && worker_nonce == 0,
        "trial replay nonce mismatch"
    );

    Ok((payer_balance, worker_balance))
}

pub struct Chain {
    meta: Value,
    blocks: Vec<Value>,
    payer_key: EcKey<Public>,
    payer_public: String,
    payer_addr: String,
    worker_addr: String,
    count: u64,
    balances: (u64, u64),
}

impl Chain {
    pub fn new(pair: &str, payer: &str, worker: &str) -> Result<Self> {
        let payer_key = public_key(payer)?;
        let payer_addr = address(payer)?;
        let worker_addr = address(worker)?;
        ensure!(
            payer != worker && payer_addr != worker_addr,
            "trial wallets must be distinct"
        );
        ensure!(
            payer_addr != SINK && worker_addr != SINK,
            "reserved trial wallet"
        );

        let chain = chain_id(pair, payer, worker)?;
        let config = settings();
        ensure!(
            wire::settings(&chain, &config),
            "invalid trial chain settings"
        );

        let (meta, genesis) = ledger::init(&chain, &config, TRIES)?;
        let mut blocks = vec![genesis];
        ledger::replay(&meta, &blocks, FIRST_TIME)?;

        // Only the initial empty block funds the payer.
        let funding = ledger::mine(&meta, &blocks, &[], &payer_addr, FIRST_TIME, TRIES)?;
        blocks.push(funding);
        let balances = checked_replay(&meta, &blocks, FIRST_TIME, &payer_addr, &worker_addr, 0)?;

        Ok(Self {
            meta,
            blocks,
            payer_key,
            payer_public: payer.to_owned(),
            payer_addr,
            worker_addr,
            count: 0,
            balances,
        })
    }

    fn next_body(&self) -> Result<Value> {
        ensure!(
            self.count < MAX_PAYMENTS && self.balances.0 >= AMOUNT + FEE,
            "insufficient trial funds"
        );
        let chain = self.meta["chain_id"]
            .as_str()
            .context("missing trial chain ID")?;
        let genesis = self.meta["genesis"]
            .as_str()
            .context("missing trial genesis")?;

        Ok(json!({
            "version": 2,
            "chain_id": chain,
            "genesis": genesis,
            "type": "TRANSFER",
            "sender": self.payer_addr,
            "sender_pubkey": self.payer_public,
            "fee": FEE,
            "nonce": self.count,
            "payload": {
                "recipient": self.worker_addr,
                "amount": AMOUNT
            }
        }))
    }

    fn signed_record(&self, sig: &str) -> Result<Value> {
        let body = self.next_body()?;
        verify_body(&self.payer_key, &body, sig)?;
        let record = json!({
            "body": body,
            "signatures": {(self.payer_addr.as_str()): sig}
        });
        ensure!(
            wire::record_form(
                &record,
                self.meta["chain_id"]
                    .as_str()
                    .context("missing trial chain ID")?,
                self.meta["genesis"]
                    .as_str()
                    .context("missing trial genesis")?,
            ) && wire::signatures(&record),
            "invalid signed trial transfer"
        );
        Ok(record)
    }

    pub fn sign(&self, secret: &str) -> Result<String> {
        let body = self.next_body()?;
        let key = private_key(secret)?;
        ensure!(
            hex::encode(public_bytes(&key)?) == self.payer_public,
            "wallet is not the trial payer"
        );
        let sig = sign_body(&key, &body)?;
        verify_body(&self.payer_key, &body, &sig)?;
        Ok(sig)
    }

    pub fn txid(&self, sig: &str) -> Result<String> {
        let record = self.signed_record(sig)?;
        Ok(hex::encode(sha256(&wire::canonical(&record))))
    }

    pub fn apply(&mut self, nonce: u64, sig: &str) -> Result<()> {
        ensure!(nonce == self.count, "unexpected trial payment nonce");
        let record = self.signed_record(sig)?;
        let next_count = self.count.checked_add(1).context("nonce overflow")?;
        ensure!(next_count <= MAX_PAYMENTS, "insufficient trial funds");

        let now = FIRST_TIME
            .checked_add(
                next_count
                    .checked_mul(BLOCK_INTERVAL)
                    .context("trial clock overflow")?,
            )
            .context("trial clock overflow")?;

        // Subsequent mining rewards and fees go to the fixed sink.
        // Publish the candidate state only after the complete replay succeeds.
        let block = ledger::mine(
            &self.meta,
            &self.blocks,
            std::slice::from_ref(&record),
            SINK,
            now,
            TRIES,
        )?;
        let mut candidate = self.blocks.clone();
        candidate.push(block);

        let balances = checked_replay(
            &self.meta,
            &candidate,
            now,
            &self.payer_addr,
            &self.worker_addr,
            next_count,
        )?;

        self.blocks = candidate;
        self.count = next_count;
        self.balances = balances;
        Ok(())
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn balances(&self) -> (u64, u64) {
        self.balances
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Result<(Chain, String, String)> {
        let payer = generate()?;
        let worker = generate()?;
        let chain = Chain::new("test-pair", &public(&payer)?, &public(&worker)?)?;
        Ok((chain, payer, worker))
    }

    #[test]
    fn accepted_transfer_and_deterministic_reconstruction() -> Result<()> {
        let (mut chain, payer, worker) = fixture()?;
        let mut reconstructed = Chain::new("test-pair", &public(&payer)?, &public(&worker)?)?;

        assert_eq!(chain.count(), 0);
        assert_eq!(chain.balances(), (15, 0));

        for nonce in 0..3 {
            let sig = chain.sign(&payer)?;
            let txid = chain.txid(&sig)?;
            assert_eq!(txid.len(), 64);
            assert!(lower_hex(&txid));
            assert_eq!(txid, reconstructed.txid(&sig)?);

            let record = chain.signed_record(&sig)?;
            let body = &record["body"];
            let sender = address(&public(&payer)?)?;
            assert_eq!(body["payload"]["recipient"], address(&public(&worker)?)?);
            assert_eq!(body["payload"]["amount"], AMOUNT);
            assert_eq!(body["fee"], FEE);
            assert_eq!(body["nonce"], nonce);
            assert_eq!(body["sender"], sender);
            assert_eq!(record["signatures"], json!({(sender.as_str()): sig}));
            assert!(wire::signatures(&record));
            assert_eq!(txid, hex::encode(sha256(&wire::canonical(&record))));

            chain.apply(nonce, &sig)?;
            reconstructed.apply(nonce, &sig)?;
            let n = nonce + 1;
            assert_eq!(chain.count(), n);
            assert_eq!(chain.balances(), (15 - 2 * n, n));
            assert_eq!(chain.balances(), reconstructed.balances());
            assert_eq!(chain.blocks, reconstructed.blocks);
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_signer_without_mutation() -> Result<()> {
        let (mut chain, payer, worker) = fixture()?;
        let unrelated = generate()?;

        assert!(chain.sign(&worker).is_err());
        assert!(chain.sign(&unrelated).is_err());

        for secret in [&worker, &unrelated] {
            let key = private_key(secret)?;
            let sig = sign_body(&key, &chain.next_body()?)?;
            assert!(chain.txid(&sig).is_err());
            assert!(chain.apply(0, &sig).is_err());
            assert_eq!(chain.count(), 0);
            assert_eq!(chain.balances(), (15, 0));
        }

        let sig = chain.sign(&payer)?;
        chain.apply(0, &sig)?;
        assert_eq!(chain.balances(), (13, 1));
        Ok(())
    }

    #[test]
    fn rejects_wrong_pair_worker_and_replay() -> Result<()> {
        let (mut chain, payer, worker) = fixture()?;
        let payer_public = public(&payer)?;
        let worker_public = public(&worker)?;
        let another_worker = public(&generate()?)?;
        let mut wrong_pair = Chain::new("another-pair", &payer_public, &worker_public)?;
        let mut wrong_worker = Chain::new("test-pair", &payer_public, &another_worker)?;

        let sig = chain.sign(&payer)?;
        assert!(wrong_pair.txid(&sig).is_err());
        assert!(wrong_pair.apply(0, &sig).is_err());
        assert!(wrong_worker.txid(&sig).is_err());
        assert!(wrong_worker.apply(0, &sig).is_err());
        assert_eq!(wrong_pair.balances(), (15, 0));
        assert_eq!(wrong_worker.balances(), (15, 0));

        assert!(chain.apply(1, &sig).is_err());
        assert_eq!(chain.count(), 0);
        chain.apply(0, &sig)?;

        let committed = chain.blocks.clone();
        assert!(chain.apply(0, &sig).is_err());
        assert!(chain.apply(1, &sig).is_err());
        assert!(chain.txid(&sig).is_err());
        assert_eq!(chain.count(), 1);
        assert_eq!(chain.balances(), (13, 1));
        assert_eq!(chain.blocks, committed);
        Ok(())
    }

    #[test]
    fn rejects_changed_recipient_amount_and_fee() -> Result<()> {
        let (mut chain, payer, _) = fixture()?;
        let key = private_key(&payer)?;

        let mut redirected = chain.next_body()?;
        redirected["payload"]["recipient"] = json!(SINK);

        let mut increased = chain.next_body()?;
        increased["payload"]["amount"] = json!(2);

        let mut changed_fee = chain.next_body()?;
        changed_fee["fee"] = json!(0);

        for body in [redirected, increased, changed_fee] {
            let sig = sign_body(&key, &body)?;
            assert!(chain.txid(&sig).is_err());
            assert!(chain.apply(0, &sig).is_err());
        }
        assert_eq!(chain.count(), 0);
        assert_eq!(chain.balances(), (15, 0));
        Ok(())
    }

    #[test]
    fn rejects_high_s_and_noncanonical_signatures() -> Result<()> {
        let (mut chain, payer, _) = fixture()?;
        let sig = chain.sign(&payer)?;
        let decoded = EcdsaSig::from_der(&hex::decode(&sig)?)?;
        let high_s = signature_complement(&chain.payer_key, &decoded)?;
        let high = EcdsaSig::from_private_components(decoded.r().to_owned()?, high_s)?;
        let high_hex = hex::encode(high.to_der()?);

        assert!(chain.txid(&high_hex).is_err());
        assert!(chain.apply(0, &high_hex).is_err());

        let trailing = format!("{sig}00");
        assert!(chain.apply(0, &trailing).is_err());
        assert!(chain.apply(0, "").is_err());
        assert!(chain.apply(0, "00").is_err());
        assert!(chain.apply(0, "zz").is_err());

        let mut damaged = hex::decode(&sig)?;
        damaged[0] ^= 1;
        assert!(chain.apply(0, &hex::encode(damaged)).is_err());

        assert_eq!(chain.count(), 0);
        assert_eq!(chain.balances(), (15, 0));
        chain.apply(0, &sig)?;
        assert_eq!(chain.balances(), (13, 1));
        Ok(())
    }

    #[test]
    fn rejects_insufficient_funds_without_partial_update() -> Result<()> {
        let (mut chain, payer, _) = fixture()?;
        let mut last = String::new();

        for nonce in 0..MAX_PAYMENTS {
            last = chain.sign(&payer)?;
            chain.apply(nonce, &last)?;
        }

        assert_eq!(chain.count(), 7);
        assert_eq!(chain.balances(), (1, 7));
        let committed = chain.blocks.clone();

        assert!(chain.sign(&payer).is_err());
        assert!(chain.txid(&last).is_err());
        assert!(chain.apply(7, &last).is_err());
        assert!(chain.apply(u64::MAX, &last).is_err());
        assert_eq!(chain.count(), 7);
        assert_eq!(chain.balances(), (1, 7));
        assert_eq!(chain.blocks, committed);
        Ok(())
    }

    #[test]
    fn validates_wallet_encodings_and_distinct_parties() -> Result<()> {
        let secret = generate()?;
        let pk = public(&secret)?;
        let addr = address(&pk)?;

        assert_eq!(pk.len(), 130);
        assert!(pk.starts_with("04"));
        assert!(lower_hex(&pk));
        assert_eq!(addr.len(), 40);
        assert!(lower_hex(&addr));
        assert_ne!(addr, SINK);
        assert_eq!(addr, hex::encode(&sha256(&hex::decode(&pk)?)[..20]));

        assert!(Chain::new("test-pair", &pk, &pk).is_err());
        assert!(Chain::new("", &pk, &public(&generate()?)?).is_err());
        assert!(address("").is_err());
        assert!(address("04").is_err());
        assert!(address(&format!("04{}", "00".repeat(64))).is_err());
        assert!(address(&format!("02{}", &pk[2..66])).is_err());
        assert!(address(&format!("{pk}00")).is_err());
        assert!(address(&format!("04A{}", &pk[3..])).is_err());
        assert!(public("").is_err());
        assert!(public("00").is_err());
        assert!(public(&format!("{secret}00")).is_err());
        assert!(public(&format!("A{}", &secret[1..])).is_err());
        Ok(())
    }
}
