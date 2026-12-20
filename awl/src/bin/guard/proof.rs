use super::{data, delta};
use anyhow::{Context, Result, ensure};
use awl::wire;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::{Private, Public};
use openssl::rand::rand_bytes;
use openssl::sha::sha256;
use serde_json::{Value, json};

const DOMAIN: &str = "awl-witness-head-v1";
const WITNESSES: usize = 3;
const MAX_HEIGHT: u64 = 1024;
// At most 1025 blocks, each contributing at most 2^256 units of work.
const MAX_WORK_HEX: usize = 67;

pub(crate) struct Key {
    secret: EcKey<Private>,
}

impl Key {
    pub(crate) fn new() -> Result<Self> {
        let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
        let secret = EcKey::generate(&group)?;
        secret.check_key()?;
        Ok(Self { secret })
    }

    pub(crate) fn public(&self) -> Result<String> {
        let mut ctx = BigNumContext::new()?;
        let raw = self.secret.public_key().to_bytes(
            self.secret.group(),
            PointConversionForm::UNCOMPRESSED,
            &mut ctx,
        )?;
        ensure!(
            raw.len() == 65 && raw.first() == Some(&4),
            "invalid generated public key"
        );
        Ok(hex::encode(raw))
    }

    fn sign(&self, statement: &Value) -> Result<String> {
        let digest = sha256(&wire::canonical(statement));
        let sig = EcdsaSig::sign(&digest, &self.secret)?;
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

fn lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hash(v: &Value) -> Result<&str> {
    let s = v.as_str().context("expected hash string")?;
    ensure!(s.len() == 64 && lower_hex(s), "invalid hash");
    Ok(s)
}

fn height(v: &Value) -> Result<usize> {
    let n = v
        .as_u64()
        .filter(|&n| n <= MAX_HEIGHT)
        .context("invalid height")?;
    Ok(usize::try_from(n)?)
}

fn public_key(encoded: &str) -> Result<EcKey<Public>> {
    ensure!(
        encoded.len() == 130 && encoded.starts_with("04") && lower_hex(encoded),
        "invalid public key encoding"
    );
    let raw = hex::decode(encoded)?;
    let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
    let mut ctx = BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, &raw, &mut ctx)?;
    ensure!(
        !point.is_infinity(&group) && point.is_on_curve(&group, &mut ctx)?,
        "invalid public key point"
    );
    let canonical = point.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
    ensure!(canonical == raw, "noncanonical public key");
    let key = EcKey::from_public_key(&group, &point)?;
    key.check_key()?;
    Ok(key)
}

fn verify_signature(key: &EcKey<Public>, statement: &Value, encoded: &Value) -> Result<()> {
    let s = encoded.as_str().context("missing signature")?;
    ensure!(
        (16..=144).contains(&s.len()) && s.len() % 2 == 0 && lower_hex(s),
        "invalid signature encoding"
    );
    let raw = hex::decode(s)?;
    let sig = EcdsaSig::from_der(&raw)?;
    ensure!(sig.to_der()? == raw, "noncanonical DER signature");

    let mut order = BigNum::new()?;
    let mut ctx = BigNumContext::new()?;
    key.group().order(&mut order, &mut ctx)?;
    let mut half_order = BigNum::new()?;
    half_order.rshift1(&order)?;
    ensure!(
        !sig.r().is_negative()
            && sig.r().num_bits() > 0
            && sig.r().ucmp(&order).is_lt()
            && !sig.s().is_negative()
            && sig.s().num_bits() > 0
            && !sig.s().ucmp(&half_order).is_gt(),
        "invalid signature components"
    );

    let digest = sha256(&wire::canonical(statement));
    ensure!(sig.verify(&digest, key)?, "invalid witness signature");
    Ok(())
}

fn validate_local(local: &Value) -> Result<usize> {
    data::validate_pins(local)?;
    let base = height(&local["height"])?;
    ensure!(
        base != 0 || local["tip"] == local["genesis"],
        "inconsistent genesis pins"
    );
    Ok(base)
}

fn validate_request(request: &Value) -> Result<usize> {
    data::fields(request, &["v", "op", "nonce", "local"])?;
    ensure!(
        request["v"].as_u64() == Some(1) && request["op"].as_str() == Some("head"),
        "invalid witness request"
    );
    hash(&request["nonce"])?;
    let base = validate_local(&request["local"])?;
    ensure!(
        wire::canonical(request).len() <= 4096,
        "witness request too large"
    );
    Ok(base)
}

pub(crate) fn challenge(pins: &Value) -> Result<Value> {
    validate_local(pins)?;
    let mut nonce = [0u8; 32];
    rand_bytes(&mut nonce)?;
    let request = json!({
        "v": 1,
        "op": "head",
        "nonce": hex::encode(nonce),
        "local": pins
    });
    validate_request(&request)?;
    Ok(request)
}

fn validate_head(head: &Value, local: &Value) -> Result<usize> {
    data::fields(head, &["chain_id", "genesis", "height", "tip", "work"])?;
    ensure!(
        head["chain_id"] == local["chain_id"] && head["genesis"] == local["genesis"],
        "witness chain identity mismatch"
    );
    let top = height(&head["height"])?;
    hash(&head["tip"])?;
    ensure!(
        top != 0 || head["tip"] == head["genesis"],
        "inconsistent genesis head"
    );
    let work = head["work"].as_str().context("missing witness work")?;
    ensure!(
        (1..=MAX_WORK_HEX).contains(&work.len())
            && lower_hex(work)
            && (work.len() == 1 || !work.starts_with('0')),
        "invalid witness work"
    );
    Ok(top)
}

fn validate_anchor(head: &Value, anchor: &Value, base: usize, top: usize) -> Result<()> {
    if top < base {
        ensure!(anchor.is_null(), "unexpected witness anchor");
    } else {
        hash(anchor)?;
        ensure!(
            top != base || anchor == &head["tip"],
            "anchor disagrees with witness tip"
        );
        ensure!(
            base != 0 || anchor == &head["genesis"],
            "anchor disagrees with genesis"
        );
    }
    Ok(())
}

pub(crate) fn answer(
    key: &Key,
    slot: usize,
    request: &Value,
    doc: &Value,
    now: u64,
) -> Result<Value> {
    ensure!(slot < WITNESSES, "invalid witness slot");
    let base = validate_request(request)?;
    let local = &request["local"];
    let head = data::head(doc, now)?;
    let top = validate_head(&head, local)?;

    let anchor = if top < base {
        Value::Null
    } else if top == base {
        head["tip"].clone()
    } else {
        // Replay has verified that the successor links to the challenged block.
        let next = base.checked_add(1).context("anchor index overflow")?;
        let prev = doc["blocks"]
            .as_array()
            .and_then(|blocks| blocks.get(next))
            .and_then(|block| block.get("prev_hash"))
            .context("missing anchor linkage")?;
        Value::String(hash(prev)?.to_owned())
    };
    validate_anchor(&head, &anchor, base, top)?;

    let send_pages = slot == 0 && top > base && anchor == local["tip"];
    let statement = json!({
        "domain": DOMAIN,
        "slot": slot,
        "request": request,
        "head": head,
        "anchor": anchor
    });
    let sig = key.sign(&statement)?;
    let mut reply = json!({
        "statement": statement,
        "sig": sig,
        "pages": null
    });
    if send_pages {
        reply["pages"] = delta::pages(doc, base)?;
    }
    Ok(reply)
}

fn validate_pages(
    pages: &Value,
    slot: usize,
    base: usize,
    top: usize,
    compatible: bool,
) -> Result<()> {
    if slot != 0 || top <= base || !compatible {
        ensure!(pages.is_null(), "unexpected witness pages");
        return Ok(());
    }

    // Only the transfer envelope is checked here. The unsigned contents
    // remain untrusted until delta::classify verifies linkage and replay.
    data::fields(pages, &["headers", "chain"])?;
    let missing = top.checked_sub(base).context("invalid suffix length")?;
    let headers = pages["headers"]
        .as_array()
        .context("missing header pages")?;
    let chain = pages["chain"].as_array().context("missing block pages")?;
    ensure!(
        headers.len() == missing.div_ceil(256) && chain.len() == missing.div_ceil(32),
        "incorrect witness page count"
    );
    Ok(())
}

pub(crate) fn verify(
    keys: &[String],
    request: &Value,
    replies: &[Value],
) -> Result<(Value, Value)> {
    ensure!(
        keys.len() == WITNESSES && replies.len() == WITNESSES,
        "three witnesses required"
    );
    let base = validate_request(request)?;
    let local = &request["local"];

    let mut roster = Vec::with_capacity(WITNESSES);
    for (slot, encoded) in keys.iter().enumerate() {
        let key = public_key(encoded)?;
        ensure!(
            !keys[..slot].contains(encoded),
            "duplicate witness public key"
        );
        roster.push(key);
    }

    let mut agreed: Option<(&Value, &Value)> = None;
    for (slot, (key, reply)) in roster.iter().zip(replies).enumerate() {
        data::fields(reply, &["statement", "sig", "pages"])?;
        let statement = &reply["statement"];
        data::fields(statement, &["domain", "slot", "request", "head", "anchor"])?;
        ensure!(
            statement["domain"].as_str() == Some(DOMAIN)
                && statement["slot"].as_u64() == Some(u64::try_from(slot)?),
            "witness domain or slot mismatch"
        );
        ensure!(
            &statement["request"] == request,
            "witness challenge mismatch"
        );

        let head = &statement["head"];
        let anchor = &statement["anchor"];
        let top = validate_head(head, local)?;
        validate_anchor(head, anchor, base, top)?;
        verify_signature(key, statement, &reply["sig"])?;

        match agreed {
            Some((first_head, first_anchor)) => {
                ensure!(
                    head == first_head && anchor == first_anchor,
                    "witness disagreement"
                );
            }
            None => agreed = Some((head, anchor)),
        }

        validate_pages(&reply["pages"], slot, base, top, anchor == &local["tip"])?;
    }

    let (head, anchor) = agreed.context("missing witness agreement")?;
    Ok((head.clone(), anchor.clone()))
}
