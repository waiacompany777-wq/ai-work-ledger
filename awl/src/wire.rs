use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{self, Write};

use anyhow::{Result, ensure};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::ser::Formatter;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::is_nfc;

const DOCUMENT_LIMIT: usize = 4 * 1024 * 1024;
pub const STATE_LIMIT: usize = 16 * 1024 * 1024;
pub const PEER_STATE_LIMIT: usize = 32 * 1024 * 1024;
const RECORD_LIMIT: usize = 4096;
const INTEGER_LIMIT: u64 = 1_u64 << 63;
const MAX_DEPTH: usize = 127;

const BODY_FIELDS: &[&str] = &[
    "version",
    "chain_id",
    "genesis",
    "type",
    "sender",
    "sender_pubkey",
    "fee",
    "nonce",
    "payload",
];

const SETTING_FIELDS: &[&str] = &[
    "fee_mode",
    "base_fee",
    "max_tx_per_block",
    "difficulty",
    "tail_reward",
    "target_seconds",
    "adjust_interval",
    "max_adjust_factor",
    "rules_version",
    "rule_changes",
];

const BLOCK_FIELDS: &[&str] = &[
    "index",
    "timestamp",
    "transactions",
    "prev_hash",
    "nonce",
    "hash",
];

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON with unique object keys and integer numbers")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Strict, E> {
        Ok(Strict(Value::Bool(value)))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Strict, E> {
        Ok(Strict(Value::from(value)))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Strict, E> {
        Ok(Strict(Value::from(value)))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Strict, E> {
        Err(E::custom("floating-point or out-of-range integer"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Strict, E> {
        Ok(Strict(Value::String(value.to_owned())))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Strict, E> {
        Ok(Strict(Value::String(value)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut values = Vec::new();
        while let Some(Strict(value)) = seq.next_element::<Strict>()? {
            values.push(value);
        }
        Ok(Strict(Value::Array(values)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let Strict(value) = map.next_value::<Strict>()?;
            values.insert(key, value);
        }
        Ok(Strict(Value::Object(values)))
    }
}

// Python parses the integer token -0 as zero. serde_json otherwise routes
// that token through visit_f64. Preserve string contents and byte offsets.
fn integer_zeroes(raw: &[u8]) -> Cow<'_, [u8]> {
    let mut result = Cow::Borrowed(raw);
    let mut quoted = false;
    let mut escaped = false;

    for (i, &byte) in raw.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'-' if !quoted
                && raw.get(i + 1) == Some(&b'0')
                && matches!(
                    raw.get(i + 2),
                    None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}')
                ) =>
            {
                result.to_mut()[i] = b' ';
            }
            _ => {}
        }
    }
    result
}

pub fn parse(raw: &[u8]) -> Result<Value> {
    ensure!(raw.len() <= DOCUMENT_LIMIT, "JSON exceeds 4 MiB");
    parse_strict(raw)
}

pub fn parse_state(raw: &[u8]) -> Result<Value> {
    ensure!(raw.len() <= STATE_LIMIT, "JSON exceeds 16 MiB");
    parse_strict(raw)
}

pub fn parse_peer_state(raw: &[u8]) -> Result<Value> {
    ensure!(raw.len() <= PEER_STATE_LIMIT, "JSON exceeds 32 MiB");
    parse_strict(raw)
}

fn parse_strict(raw: &[u8]) -> Result<Value> {
    let input = integer_zeroes(raw);
    // Keep serde_json's default recursion guard and trailing-input check.
    let Strict(value) = serde_json::from_slice(input.as_ref())?;
    Ok(value)
}

// Public callers may also construct Values without going through parse().
fn wire_tree(value: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::Array(items) => items.iter().all(|v| wire_tree(v, depth + 1)),
        Value::Object(items) => items.values().all(|v| wire_tree(v, depth + 1)),
        _ => true,
    }
}

pub fn canonical(v: &Value) -> Vec<u8> {
    // serde_json's default Object is a BTreeMap. UTF-8 key ordering agrees
    // with Python's Unicode code-point ordering for valid scalar strings.
    serde_json::to_vec(v).expect("serializing a JSON Value to Vec is infallible")
}

pub fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}

pub fn id(record: &Value) -> String {
    match record.get("body") {
        Some(body) => sha(&canonical(body)),
        None => String::new(),
    }
}

fn lower_hex(text: &str, n: usize) -> bool {
    text.len() == n
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn is_hex(v: &Value, n: usize) -> bool {
    v.as_str().is_some_and(|text| lower_hex(text, n))
}

fn uint(v: &Value) -> Option<u64> {
    v.as_u64().filter(|&n| n < INTEGER_LIMIT)
}

fn exact(v: &Value, fields: &[&str]) -> bool {
    v.as_object().is_some_and(|object| {
        object.len() == fields.len() && fields.iter().all(|key| object.contains_key(*key))
    })
}

fn printable_nfc(text: &str, limit: usize) -> bool {
    use GeneralCategory::{
        Control, Format, LineSeparator, ParagraphSeparator, PrivateUse, SpaceSeparator, Surrogate,
        Unassigned,
    };

    !text.is_empty()
        && text.chars().count() <= limit
        && text.chars().all(|c| {
            c == ' '
                || !matches!(
                    get_general_category(c),
                    Control
                        | Format
                        | Surrogate
                        | PrivateUse
                        | Unassigned
                        | SpaceSeparator
                        | LineSeparator
                        | ParagraphSeparator
                )
        })
        && is_nfc(text)
}

fn label(v: &Value, limit: usize) -> bool {
    v.as_str().is_some_and(|text| printable_nfc(text, limit))
}

pub fn commitment(scheme: &str, value: &str) -> bool {
    let length = match scheme {
        "sha256-salted-v1" => return lower_hex(value, 64),
        "git-sha1-v1" => 40,
        "git-sha256-v1" => 64,
        _ => return false,
    };
    let Some((repo, commit)) = value.split_once('@') else {
        return false;
    };
    printable_nfc(repo, 64) && lower_hex(commit, length)
}

fn commitment_pair(scheme: &Value, value: &Value) -> bool {
    match (scheme.as_str(), value.as_str()) {
        (Some(scheme), Some(value)) => commitment(scheme, value),
        _ => false,
    }
}

fn payload_with_commit(p: &Value, required: &[&str], optional: &str) -> bool {
    let Some(object) = p.as_object() else {
        return false;
    };
    if !required.iter().all(|key| object.contains_key(*key)) {
        return false;
    }
    match object.get(optional) {
        None => object.len() == required.len(),
        Some(item) => {
            object.len() == required.len() + 1
                && exact(item, &["scheme", "value"])
                && commitment_pair(&item["scheme"], &item["value"])
        }
    }
}

fn payload_form(kind: &str, p: &Value) -> bool {
    match kind {
        "TRANSFER" => {
            exact(p, &["recipient", "amount"])
                && is_hex(&p["recipient"], 40)
                && uint(&p["amount"]).is_some_and(|n| n > 0)
        }
        "HUMAN_REGISTER" => exact(p, &["name"]) && label(&p["name"], 64),
        "AI_REGISTER" => {
            payload_with_commit(
                p,
                &["agent_address", "agent_pubkey", "name", "model_label"],
                "card_commit",
            ) && is_hex(&p["agent_address"], 40)
                && is_hex(&p["agent_pubkey"], 130)
                && label(&p["name"], 64)
                && label(&p["model_label"], 64)
        }
        "AI_REVOKE" => exact(p, &["agent_address"]) && is_hex(&p["agent_address"], 40),
        "WORK_CLAIM" => {
            payload_with_commit(
                p,
                &["task_ref", "kind", "commitment_scheme", "output_commit"],
                "input_commit",
            ) && label(&p["task_ref"], 128)
                && matches!(
                    p["kind"].as_str(),
                    Some("code" | "text" | "image" | "data" | "other")
                )
                && commitment_pair(&p["commitment_scheme"], &p["output_commit"])
        }
        "ATTEST" => {
            payload_with_commit(p, &["work_id", "verdict"], "evidence_commit")
                && is_hex(&p["work_id"], 64)
                && matches!(p["verdict"].as_str(), Some("pass" | "fail"))
        }
        _ => false,
    }
}

fn signature_text(text: &str) -> bool {
    !text.is_empty() && text.len() <= 150 && text.len() % 2 == 0 && lower_hex(text, text.len())
}

fn signature_shape(v: &Value) -> bool {
    v.as_object().is_some_and(|signatures| {
        signatures.len() <= 2
            && signatures.iter().all(|(address, signature)| {
                lower_hex(address, 40) && signature.as_str().is_some_and(signature_text)
            })
    })
}

pub fn record_form(r: &Value, chain: &str, genesis: &str) -> bool {
    if !exact(r, &["body", "signatures"]) {
        return false;
    }
    let body = &r["body"];
    exact(body, BODY_FIELDS)
        && uint(&body["version"]) == Some(2)
        && body["chain_id"].as_str() == Some(chain)
        && body["genesis"].as_str() == Some(genesis)
        && is_hex(&body["sender"], 40)
        && is_hex(&body["sender_pubkey"], 130)
        && uint(&body["fee"]).is_some()
        && uint(&body["nonce"]).is_some()
        && signature_shape(&r["signatures"])
        && body["type"]
            .as_str()
            .is_some_and(|kind| payload_form(kind, &body["payload"]))
        && canonical(r).len() <= RECORD_LIMIT
}

const VERIFICATION_CACHE_LIMIT: usize = 65_536;

struct VerificationCache {
    successes: HashSet<Vec<u8>>,
    limit: usize,
}

impl VerificationCache {
    fn new(limit: usize) -> Self {
        Self {
            successes: HashSet::new(),
            limit,
        }
    }

    fn verify(&mut self, key: Vec<u8>, check: impl FnOnce() -> Result<bool>) -> Result<bool> {
        if self.successes.contains(&key) {
            return Ok(true);
        }
        let valid = check()?;
        if valid && self.successes.len() < self.limit && self.successes.try_reserve(1).is_ok() {
            self.successes.insert(key);
        }
        Ok(valid)
    }
}

std::thread_local! {
    static VERIFICATION_CACHE: Cell<Option<VerificationCache>> = const { Cell::new(None) };
}

// Temporarily move the previous cache out of TLS. Reentrant verification
// sees the replacement, and unwinding restores the previous scope.
fn with_replaced_cache<T>(
    replacement: Option<VerificationCache>,
    run: impl FnOnce(Option<&mut VerificationCache>) -> T,
) -> T {
    struct Restore(Option<VerificationCache>);

    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = VERIFICATION_CACHE.try_with(|slot| slot.set(self.0.take()));
        }
    }

    let Ok(previous) = VERIFICATION_CACHE.try_with(|slot| slot.replace(replacement)) else {
        return run(None);
    };
    let mut restore = Restore(previous);
    run(restore.0.as_mut())
}

/// Scope successful public signature checks to one synchronous journal invocation.
/// A disabled scope also isolates legacy calls nested inside a v2 invocation.
pub fn with_verification_cache<T>(enabled: bool, run: impl FnOnce() -> T) -> T {
    let cache = enabled.then(|| VerificationCache::new(VERIFICATION_CACHE_LIMIT));
    with_replaced_cache(cache, |_| run())
}

fn verify_one(address: &str, encoded: &str, signature: &str, digest: &[u8]) -> Result<bool> {
    if !lower_hex(address, 40)
        || !lower_hex(encoded, 130)
        || !encoded.starts_with("04")
        || !signature_text(signature)
        || digest.len() != 32
    {
        return Ok(false);
    }

    with_replaced_cache(None, |cache| {
        let check = || verify_uncached(address, encoded, signature, digest);
        let Some(cache) = cache else {
            return check();
        };
        // Shape checks above fix the first three lengths at 32, 40 and 130
        // bytes. The remaining signature is bounded at 150 bytes.
        let key = [
            digest,
            address.as_bytes(),
            encoded.as_bytes(),
            signature.as_bytes(),
        ]
        .concat();
        cache.verify(key, check)
    })
}

fn verify_uncached(address: &str, encoded: &str, signature: &str, digest: &[u8]) -> Result<bool> {
    let raw = hex::decode(encoded)?;
    if sha(&raw).get(..40) != Some(address) {
        return Ok(false);
    }

    let der = hex::decode(signature)?;
    let sig = EcdsaSig::from_der(&der)?;
    // Reject trailing bytes and non-minimal DER encodings.
    if sig.to_der()? != der
        || sig.r().is_negative()
        || sig.s().is_negative()
        || sig.r().num_bits() == 0
        || sig.s().num_bits() == 0
    {
        return Ok(false);
    }

    let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
    let mut ctx = BigNumContext::new()?;
    let mut order = BigNum::new()?;
    group.order(&mut order, &mut ctx)?;
    let mut half_order = BigNum::new()?;
    half_order.rshift1(&order)?;

    if !sig.r().ucmp(&order).is_lt() || sig.s().ucmp(&half_order).is_gt() {
        return Ok(false);
    }

    let point = EcPoint::from_bytes(&group, &raw, &mut ctx)?;
    let public = EcKey::from_public_key(&group, &point)?;
    public.check_key()?;
    Ok(sig.verify(digest, &public)?)
}

#[cfg(test)]
std::thread_local! {
    static SIGNATURE_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn signature_count() -> usize {
    SIGNATURE_COUNT.with(std::cell::Cell::get)
}

pub fn signatures(r: &Value) -> bool {
    #[cfg(test)]
    SIGNATURE_COUNT.with(|count| count.set(count.get() + 1));

    if !exact(r, &["body", "signatures"]) {
        return false;
    }
    verify_signatures(&r["body"], &r["signatures"], &r["body"])
}

pub fn renewal_signatures(
    r: &Value,
    root: &str,
    chain: &str,
    genesis: &str,
    episode: &str,
    proof: &Value,
) -> bool {
    if !lower_hex(root, 64)
        || !lower_hex(episode, 64)
        || !record_form(r, chain, genesis)
        || !signatures(r)
    {
        return false;
    }
    let message = json!(["awl/renew/v1", root, chain, genesis, id(r), episode]);
    verify_signatures(&r["body"], proof, &message)
}

fn verify_signatures(body: &Value, signatures: &Value, message: &Value) -> bool {
    if !signature_shape(signatures) {
        return false;
    }
    let Some(sigs) = signatures.as_object() else {
        return false;
    };
    let (Some(sender), Some(public), Some(kind)) = (
        body["sender"].as_str(),
        body["sender_pubkey"].as_str(),
        body["type"].as_str(),
    ) else {
        return false;
    };

    let dual = kind == "AI_REGISTER";
    if sigs.len() != if dual { 2 } else { 1 } || !wire_tree(body, 0) {
        return false;
    }

    let digest = Sha256::digest(canonical(message));
    let verify = |address: &str, key: &str| {
        sigs.get(address)
            .and_then(Value::as_str)
            .is_some_and(|sig| matches!(verify_one(address, key, sig, &digest), Ok(true)))
    };

    if dual {
        let payload = &body["payload"];
        let (Some(agent), Some(agent_key)) = (
            payload["agent_address"].as_str(),
            payload["agent_pubkey"].as_str(),
        ) else {
            return false;
        };
        if agent == sender || !verify(agent, agent_key) {
            return false;
        }
    }
    verify(sender, public)
}

pub fn settings(chain: &str, s: &Value) -> bool {
    if !(1..=64).contains(&chain.len())
        || !chain
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        || !exact(s, SETTING_FIELDS)
        || !matches!(s["fee_mode"].as_str(), Some("miner" | "burn"))
        || !uint(&s["difficulty"]).is_some_and(|n| n <= 64)
        || !uint(&s["target_seconds"]).is_some_and(|n| n >= 1)
        || !uint(&s["adjust_interval"]).is_some_and(|n| n >= 1)
        || !uint(&s["max_adjust_factor"]).is_some_and(|n| n >= 2)
        || uint(&s["rules_version"]) != Some(2)
        || !s["rule_changes"].as_array().is_some_and(Vec::is_empty)
    {
        return false;
    }

    let (Some(base), Some(max_tx), Some(tail)) = (
        uint(&s["base_fee"]),
        uint(&s["max_tx_per_block"]),
        uint(&s["tail_reward"]),
    ) else {
        return false;
    };

    let burned = if s["fee_mode"].as_str() == Some("burn") {
        base.max(5)
    } else {
        5
    };
    max_tx >= 1 && u128::from(max_tx) * u128::from(burned) <= u128::from(tail)
}

pub fn initial_target(difficulty: u64) -> BigUint {
    // Callers validate difficulty before deriving a consensus target.
    let Some(bits) = 64_u64.checked_sub(difficulty) else {
        return BigUint::zero();
    };
    (BigUint::one() << (bits as usize * 4)) - BigUint::one()
}

pub(crate) fn loosest_target(height: u64, s: &Value) -> Option<BigUint> {
    let difficulty = uint(&s["difficulty"]).filter(|&d| d <= 64)?;
    let interval = uint(&s["adjust_interval"]).filter(|&n| n >= 1)?;
    let factor = uint(&s["max_adjust_factor"]).filter(|&n| n >= 2)?;
    let maximum = initial_target(0);

    if difficulty == 0 {
        return Some(maximum);
    }

    let points = height.saturating_sub(2) / interval;
    let mut target = initial_target(difficulty);

    // Even an initial zero reaches one at the first adjustment, then
    // doubles at minimum. Never exponentiate by an untrusted height.
    if points >= 257 {
        return Some(maximum);
    }
    for _ in 0..points {
        target = (target * factor).max(BigUint::one());
        if target >= maximum {
            return Some(maximum);
        }
    }
    Some(target)
}

// Python json.dumps(..., sort_keys=True, ensure_ascii=False) uses ": "
// and ", " at every nesting level. String escaping is left to serde_json.
struct PythonFormatter;

impl Formatter for PythonFormatter {
    fn begin_array_value<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b", ")
        }
    }

    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b", ")
        }
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b": ")
    }
}

fn block_bytes(b: &Value) -> Option<Vec<u8>> {
    let mut header = BTreeMap::new();
    for key in ["index", "timestamp", "transactions", "prev_hash", "nonce"] {
        header.insert(key, b.get(key)?);
    }
    let mut serializer = serde_json::Serializer::with_formatter(Vec::new(), PythonFormatter);
    header.serialize(&mut serializer).ok()?;
    Some(serializer.into_inner())
}

pub fn block_hash(b: &Value) -> String {
    match block_bytes(b) {
        Some(bytes) => sha(&bytes),
        None => String::new(),
    }
}

pub fn valid_block(b: &Value, s: &Value, target: &BigUint) -> bool {
    if target.bits() > 256
        || !exact(b, BLOCK_FIELDS)
        || ["index", "nonce", "timestamp"]
            .iter()
            .any(|key| uint(&b[*key]).is_none())
        || !is_hex(&b["hash"], 64)
        || !is_hex(&b["prev_hash"], 64)
    {
        return false;
    }

    let (Some(max_tx), Some(items), Some(hash)) = (
        uint(&s["max_tx_per_block"]).filter(|&n| n >= 1),
        b["transactions"].as_array(),
        b["hash"].as_str(),
    ) else {
        return false;
    };

    if items.len() as u128 > u128::from(max_tx) + 1 || !items.iter().all(Value::is_object) {
        return false;
    }

    let Some(proof) = BigUint::parse_bytes(hash.as_bytes(), 16) else {
        return false;
    };
    if &proof > target || !wire_tree(b, 0) {
        return false;
    }

    let limit = u128::from(max_tx) * RECORD_LIMIT as u128 + 1024;
    canonical(b).len() as u128 <= limit && block_hash(b) == hash
}

pub fn loose_block(b: &Value, s: &Value) -> bool {
    let Some(height) = uint(&b["index"]) else {
        return false;
    };
    loosest_target(height, s).is_some_and(|target| valid_block(b, s, &target))
}

pub fn genesis(chain: &str, s: &Value, g: &Value) -> bool {
    if !settings(chain, s)
        || uint(&g["index"]) != Some(0)
        || uint(&g["timestamp"]) != Some(0)
        || !g["transactions"].as_array().is_some_and(Vec::is_empty)
    {
        return false;
    }

    let Some(difficulty) = uint(&s["difficulty"]) else {
        return false;
    };
    let mut bound = s.clone();
    bound["chain_id"] = json!(chain);
    let expected = sha(&canonical(&bound));

    g["prev_hash"].as_str() == Some(expected.as_str())
        && valid_block(g, s, &initial_target(difficulty))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: &str = "demo-ai-work-v1";

    fn config() -> Value {
        json!({
            "fee_mode": "miner",
            "base_fee": 1,
            "max_tx_per_block": 3,
            "difficulty": 0,
            "tail_reward": 15,
            "target_seconds": 60,
            "adjust_interval": 32,
            "max_adjust_factor": 4,
            "rules_version": 2,
            "rule_changes": []
        })
    }

    fn record(kind: &str, payload: Value) -> Value {
        json!({
            "body": {
                "version": 2,
                "chain_id": CHAIN,
                "genesis": "0".repeat(64),
                "type": kind,
                "sender": "a".repeat(40),
                "sender_pubkey": "b".repeat(130),
                "fee": 1,
                "nonce": 0,
                "payload": payload
            },
            "signatures": {}
        })
    }

    fn form(r: &Value) -> bool {
        record_form(r, CHAIN, &"0".repeat(64))
    }

    fn block(index: u64, transactions: Value) -> Value {
        let mut b = json!({
            "index": index,
            "timestamp": 0,
            "transactions": transactions,
            "prev_hash": "0".repeat(64),
            "nonce": 0,
            "hash": ""
        });
        b["hash"] = json!(block_hash(&b));
        b
    }

    #[test]
    fn strict_json_rejects_duplicates_at_every_depth() {
        for raw in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"a":[{"x":{"k":1,"k":2}}]}"#,
            r#"[{"x":null,"x":false}]"#,
            r#"{"a":1} {"b":2}"#,
            r#"{"a":1,}"#,
            r#""\ud800""#,
        ] {
            assert!(parse(raw.as_bytes()).is_err(), "{raw}");
            assert!(parse_state(raw.as_bytes()).is_err(), "{raw}");
            assert!(parse_peer_state(raw.as_bytes()).is_err(), "{raw}");
        }
        assert!(parse_peer_state(&[0xff]).is_err());
        assert!(parse(&[0xff]).is_err());
        assert!(parse_state(&[0xff]).is_err());
        assert!(parse(br#"[{"a":1},{"a":2}]"#).is_ok());
    }

    #[test]
    fn strict_json_integer_domain() -> Result<()> {
        assert_eq!(
            parse(b"[-9223372036854775808,18446744073709551615,-0]")?,
            json!([i64::MIN, u64::MAX, 0])
        );
        assert_eq!(
            parse(br#"{"-0":"-0","s":"\"-0","n":-0}"#)?,
            json!({"-0":"-0", "s":"\"-0", "n":0})
        );

        for raw in [
            "2.0",
            "-0.0",
            "0e0",
            "2E+1",
            "-1e-9999",
            "1e9999",
            "-9223372036854775809",
            "18446744073709551616",
            "-01",
            "01",
            r#"{"body":{"version":2.0}}"#,
        ] {
            assert!(parse(raw.as_bytes()).is_err(), "{raw}");
            assert!(parse_state(raw.as_bytes()).is_err(), "{raw}");
            assert!(parse_peer_state(raw.as_bytes()).is_err(), "{raw}");
        }
        assert_eq!(parse_peer_state(b"[-0]")?, json!([0]));
        Ok(())
    }

    #[test]
    fn strict_json_size_and_depth_limits() {
        let mut bytes = vec![b' '; DOCUMENT_LIMIT];
        bytes[0] = b'0';
        assert!(parse(&bytes).is_ok());
        bytes.push(b' ');
        assert!(parse(&bytes).is_err());
        assert_eq!(DOCUMENT_LIMIT, 4 * 1024 * 1024);
        assert_eq!(STATE_LIMIT, 16 * 1024 * 1024);
        assert_eq!(parse_state(&bytes).unwrap(), json!(0));
        bytes.resize(STATE_LIMIT, b' ');
        assert_eq!(parse_state(&bytes).unwrap(), json!(0));
        bytes.push(b' ');
        assert!(parse_state(&bytes).is_err());
        assert_eq!(PEER_STATE_LIMIT, 32 * 1024 * 1024);
        assert_eq!(parse_peer_state(&bytes).unwrap(), json!(0));
        bytes.reserve_exact(PEER_STATE_LIMIT + 1 - bytes.len());
        bytes.resize(PEER_STATE_LIMIT, b' ');
        assert_eq!(parse_peer_state(&bytes).unwrap(), json!(0));
        assert!(parse_state(&bytes).is_err());
        bytes.push(b' ');
        assert_eq!(
            parse_peer_state(&bytes).unwrap_err().to_string(),
            "JSON exceeds 32 MiB"
        );

        let nested = format!("{}0{}", "[".repeat(128), "]".repeat(128));
        assert!(parse(nested.as_bytes()).is_err());
        assert!(parse_state(nested.as_bytes()).is_err());
        assert!(parse_peer_state(nested.as_bytes()).is_err());
    }

    #[test]
    fn exact_signing_bytes_and_hashes() {
        assert_eq!(
            sha(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha(&canonical(&json!({}))),
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );

        let mut r = json!({"body":{"b":2,"a":1},"signatures":{}});
        assert_eq!(canonical(&r["body"]), br#"{"a":1,"b":2}"#);
        assert_eq!(
            id(&r),
            "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
        );

        let before = id(&r);
        r["signatures"] = json!({"ignored":"00"});
        assert_eq!(id(&r), before);

        let text = json!({"한":"a,: b\n\"\\", "a":[true,null,7]});
        assert_eq!(
            canonical(&text),
            r#"{"a":[true,null,7],"한":"a,: b\n\"\\"}"#.as_bytes()
        );
    }

    #[test]
    fn exact_python_block_encoding_and_hash() {
        let mut b = json!({
            "nonce": 9,
            "prev_hash": "p",
            "timestamp": 60,
            "index": 1,
            "transactions": [{"z":"한,: 글", "a":[1,2,{"s":"x:y,z"}]}],
            "hash": "ignored"
        });
        let expected = r#"{"index": 1, "nonce": 9, "prev_hash": "p", "timestamp": 60, "transactions": [{"a": [1, 2, {"s": "x:y,z"}], "z": "한,: 글"}]}"#;
        assert_eq!(block_bytes(&b).as_deref(), Some(expected.as_bytes()));
        assert_eq!(block_hash(&b), sha(expected.as_bytes()));

        let hash = block_hash(&b);
        b["hash"] = json!("different");
        b["extra"] = json!(1);
        assert_eq!(block_hash(&b), hash);
        assert_ne!(block_hash(&b), sha(&canonical(&b)));
    }

    #[test]
    fn all_record_shapes_and_optional_commitments() {
        let address = "c".repeat(40);
        let hash = "d".repeat(64);
        let optional = json!({"scheme":"sha256-salted-v1","value":hash});

        let cases = [
            record("TRANSFER", json!({"recipient":address,"amount":1})),
            record("HUMAN_REGISTER", json!({"name":"예시"})),
            record(
                "AI_REGISTER",
                json!({
                    "agent_address":address,
                    "agent_pubkey":"e".repeat(130),
                    "name":"agent",
                    "model_label":"model",
                    "card_commit":optional
                }),
            ),
            record("AI_REVOKE", json!({"agent_address":address})),
            record(
                "WORK_CLAIM",
                json!({
                    "task_ref":"작업 1",
                    "kind":"code",
                    "commitment_scheme":"git-sha1-v1",
                    "output_commit":format!("repo@{}", "a".repeat(40)),
                    "input_commit":optional
                }),
            ),
            record(
                "ATTEST",
                json!({"work_id":hash,"verdict":"pass","evidence_commit":optional}),
            ),
        ];

        for mut r in cases {
            assert!(form(&r), "{r}");
            r["body"]["payload"]["unknown"] = json!(null);
            assert!(!form(&r));
        }

        let mut r = record("ATTEST", json!({"work_id":hash,"verdict":"fail"}));
        assert!(form(&r));
        r["body"]["payload"]["evidence_commit"] = Value::Null;
        assert!(!form(&r));
        r["body"]["payload"]["evidence_commit"] = json!({
            "scheme":"sha256-salted-v1","value":hash,"extra":0
        });
        assert!(!form(&r));
    }

    #[test]
    fn record_shape_is_distinct_from_signature_and_fee_policy() {
        let mut r = record("HUMAN_REGISTER", json!({"name":"A"}));
        r["body"]["fee"] = json!(0);
        assert!(form(&r));
        assert!(!signatures(&r));

        let address = "a".repeat(40);
        r["signatures"] = json!({(address.clone()): "00"});
        assert!(form(&r));
        assert!(!signatures(&r));

        for bad in ["", "0", "AA", "gg", &"a".repeat(152)] {
            r["signatures"] = json!({(address.clone()):bad});
            assert!(!form(&r));
        }
        r["signatures"] = json!({
            ("a".repeat(40)):"00",
            ("b".repeat(40)):"00",
            ("c".repeat(40)):"00"
        });
        assert!(!form(&r));

        let baseline = record("HUMAN_REGISTER", json!({"name":"A"}));
        for key in BODY_FIELDS {
            let mut invalid = baseline.clone();
            if let Some(body) = invalid["body"].as_object_mut() {
                body.remove(*key);
            }
            assert!(!form(&invalid), "{key}");
        }
        let mut extra = baseline.clone();
        extra["unexpected"] = json!(0);
        assert!(!form(&extra));
        assert!(!record_form(&baseline, "another", &"0".repeat(64)));
        assert!(!record_form(&baseline, CHAIN, &"1".repeat(64)));
    }

    #[test]
    fn record_integer_types_and_boundaries() {
        let base = record("TRANSFER", json!({"recipient":"1".repeat(40),"amount":1}));
        let mut r = base.clone();
        r["body"]["version"] = json!(2.0);
        assert!(!form(&r));

        for field in ["fee", "nonce"] {
            for bad in [
                json!(true),
                json!(-1),
                json!(2.0),
                json!(INTEGER_LIMIT),
                json!(u64::MAX),
            ] {
                let mut invalid = base.clone();
                invalid["body"][field] = bad;
                assert!(!form(&invalid));
            }
            let mut valid = base.clone();
            valid["body"][field] = json!(INTEGER_LIMIT - 1);
            assert!(form(&valid));
        }

        for bad in [
            json!(0),
            json!(-1),
            json!(false),
            json!(1.0),
            json!(INTEGER_LIMIT),
        ] {
            let mut invalid = base.clone();
            invalid["body"]["payload"]["amount"] = bad;
            assert!(!form(&invalid));
        }
    }

    #[test]
    fn printable_nfc_and_commitment_rules() {
        let digest = "a".repeat(64);
        assert!(commitment("sha256-salted-v1", &digest));
        assert!(!commitment("sha256-salted-v1", &digest.to_uppercase()));
        assert!(commitment("git-sha256-v1", &format!("한 글@{digest}")));
        assert!(commitment("git-sha256-v1", &format!(" @{digest}")));
        assert!(commitment(
            "git-sha256-v1",
            &format!("{}@{digest}", "한".repeat(64))
        ));

        for repo in [
            "",
            "a@b",
            "e\u{301}",
            "a\n",
            "a\u{a0}",
            "a\u{200d}",
            "a\u{2028}",
            "a\u{2029}",
            "a\u{e000}",
            "a\u{0378}",
            &"한".repeat(65),
        ] {
            assert!(!commitment("git-sha256-v1", &format!("{repo}@{digest}")));
        }
        assert!(!commitment("git-sha1-v1", &format!("repo@{digest}")));
        assert!(!commitment("unknown", &digest));

        assert!(form(&record("HUMAN_REGISTER", json!({"name":"é"}))));
        assert!(!form(&record("HUMAN_REGISTER", json!({"name":"e\u{301}"}))));
    }

    #[test]
    fn settings_shape_and_checked_fee_floor() {
        let mut s = config();
        assert!(settings(CHAIN, &s));

        for chain in ["", "UPPER", "a_b", "한", &"a".repeat(65)] {
            assert!(!settings(chain, &s));
        }

        for field in SETTING_FIELDS {
            let mut invalid = s.clone();
            if let Some(object) = invalid.as_object_mut() {
                object.remove(*field);
            }
            assert!(!settings(CHAIN, &invalid), "{field}");
        }

        s["difficulty"] = json!(64);
        assert!(settings(CHAIN, &s));
        s["difficulty"] = json!(65);
        assert!(!settings(CHAIN, &s));

        for (field, bad) in [
            ("rules_version", json!(2.0)),
            ("base_fee", json!(true)),
            ("tail_reward", Value::Null),
            ("max_tx_per_block", json!(0)),
            ("target_seconds", json!(0)),
            ("adjust_interval", json!(0)),
            ("max_adjust_factor", json!(1)),
            ("rule_changes", json!([{}])),
            ("fee_mode", json!("other")),
        ] {
            let mut invalid = config();
            invalid[field] = bad;
            assert!(!settings(CHAIN, &invalid), "{field}");
        }

        let mut burn = config();
        burn["base_fee"] = json!(6);
        assert!(settings(CHAIN, &burn));
        burn["fee_mode"] = json!("burn");
        assert!(!settings(CHAIN, &burn));
        burn["tail_reward"] = json!(18);
        assert!(settings(CHAIN, &burn));

        burn["max_tx_per_block"] = json!(INTEGER_LIMIT - 1);
        burn["base_fee"] = json!(INTEGER_LIMIT - 1);
        burn["tail_reward"] = json!(INTEGER_LIMIT - 1);
        assert!(!settings(CHAIN, &burn));
    }

    #[test]
    fn targets_bound_exponents_and_preserve_zero_transition() {
        let maximum = (BigUint::one() << 256_usize) - BigUint::one();
        assert_eq!(initial_target(0), maximum);
        assert_eq!(initial_target(64), BigUint::zero());
        assert_eq!(initial_target(63), BigUint::from(15_u8));

        let mut s = config();
        s["difficulty"] = json!(64);
        s["adjust_interval"] = json!(1);
        s["max_adjust_factor"] = json!(2);

        assert_eq!(loosest_target(0, &s), Some(BigUint::zero()));
        assert_eq!(loosest_target(2, &s), Some(BigUint::zero()));
        assert_eq!(loosest_target(3, &s), Some(BigUint::one()));
        assert_eq!(loosest_target(4, &s), Some(BigUint::from(2_u8)));
        assert_eq!(loosest_target(258, &s), Some(BigUint::one() << 255_usize));
        assert_eq!(loosest_target(259, &s), Some(maximum.clone()));
        assert_eq!(loosest_target(INTEGER_LIMIT - 1, &s), Some(maximum.clone()));

        s["max_adjust_factor"] = json!(INTEGER_LIMIT - 1);
        assert_eq!(loosest_target(INTEGER_LIMIT - 1, &s), Some(maximum));
        s["adjust_interval"] = json!(0);
        assert!(loosest_target(3, &s).is_none());
    }

    #[test]
    fn block_shape_proof_size_and_explicit_target() {
        let s = config();
        let b = block(3, json!([{"not_a_record":true}]));
        assert!(loose_block(&b, &s));
        assert!(valid_block(&b, &s, &initial_target(0)));
        assert!(!valid_block(&b, &s, &BigUint::zero()));
        assert!(!valid_block(&b, &s, &(BigUint::one() << 256_usize)));

        for key in ["index", "timestamp", "nonce"] {
            for bad in [json!(-1), json!(2.0), json!(true), json!(INTEGER_LIMIT)] {
                let mut invalid = b.clone();
                invalid[key] = bad;
                invalid["hash"] = json!(block_hash(&invalid));
                assert!(!loose_block(&invalid, &s));
            }
        }

        let mut extra = b.clone();
        extra["extra"] = json!(1);
        assert!(!loose_block(&extra, &s));

        let mut changed = b.clone();
        changed["nonce"] = json!(1);
        assert!(!loose_block(&changed, &s));

        assert!(loose_block(&block(1, json!([{}, {}, {}, {}])), &s));
        assert!(!loose_block(&block(1, json!([{}, {}, {}, {}, {}])), &s));
        assert!(!loose_block(&block(1, json!([null])), &s));
        assert!(!loose_block(&block(1, json!([{"n":2.0}])), &s));
        assert!(!loose_block(
            &block(1, json!([{"text":"x".repeat(3 * RECORD_LIMIT + 1024)}])),
            &s
        ));

        let mut huge = s.clone();
        huge["max_tx_per_block"] = json!(INTEGER_LIMIT - 1);
        assert!(valid_block(&b, &huge, &initial_target(0)));
    }

    #[test]
    fn genesis_binds_all_settings_and_chain() {
        let s = config();
        let mut bound = s.clone();
        bound["chain_id"] = json!(CHAIN);
        let mut g = block(0, json!([]));
        g["prev_hash"] = json!(sha(&canonical(&bound)));
        g["hash"] = json!(block_hash(&g));

        assert!(genesis(CHAIN, &s, &g));
        assert!(!genesis("another", &s, &g));

        let mut changed = s.clone();
        changed["target_seconds"] = json!(61);
        assert!(!genesis(CHAIN, &changed, &g));

        for (field, bad) in [
            ("index", json!(1)),
            ("timestamp", json!(1)),
            ("transactions", json!([{}])),
            ("nonce", json!(INTEGER_LIMIT)),
            ("prev_hash", json!("0".repeat(64))),
        ] {
            let mut invalid = g.clone();
            invalid[field] = bad;
            invalid["hash"] = json!(block_hash(&invalid));
            assert!(!genesis(CHAIN, &s, &invalid), "{field}");
        }
    }

    // Fixed public verification fixture for SHA-256("{}"). No signing
    // operation or private key is used by the verifier or its tests.
    const PUBLIC: &str = concat!(
        "04",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    );
    const LOW_DER: &str = concat!(
        "30440220",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "0220",
        "422e29ddb06fdcc99918f05339909059231790496192f8df551f7c3b9c932a1f"
    );
    const HIGH_DER: &str = concat!(
        "30450220",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "022100",
        "bdd1d6224f90233666e70facc66f6fa597974c9d4db5a75c6ab2e25133a31722"
    );

    fn cache_size() -> Option<usize> {
        with_replaced_cache(None, |cache| cache.map(|cache| cache.successes.len()))
    }

    #[test]
    fn verification_cache_binds_all_four_inputs() -> Result<()> {
        let address_hash = sha(&hex::decode(PUBLIC)?);
        let address = &address_hash[..40];
        let digest = Sha256::digest(b"{}");
        let changed_public = format!("{}9", &PUBLIC[..PUBLIC.len() - 1]);
        let changed_signature = format!("{}e", &LOW_DER[..LOW_DER.len() - 1]);
        let changed_address = if address.starts_with('0') {
            format!("1{}", &address[1..])
        } else {
            format!("0{}", &address[1..])
        };

        with_verification_cache(true, || -> Result<()> {
            assert!(verify_one(address, PUBLIC, LOW_DER, &digest)?);
            assert_eq!(cache_size(), Some(1));
            assert!(verify_one(address, PUBLIC, LOW_DER, &digest)?);
            assert!(!verify_one(
                address,
                PUBLIC,
                LOW_DER,
                &Sha256::digest(b"[]")
            )?);
            assert!(!verify_one(&changed_address, PUBLIC, LOW_DER, &digest)?);
            assert!(!verify_one(address, &changed_public, LOW_DER, &digest)?);
            assert!(!verify_one(address, PUBLIC, &changed_signature, &digest)?);
            assert_eq!(cache_size(), Some(1));
            assert!(verify_one(address, PUBLIC, LOW_DER, &digest)?);
            Ok(())
        })
    }

    #[test]
    fn verification_cache_excludes_failures_errors_and_oversized_inputs() -> Result<()> {
        let address_hash = sha(&hex::decode(PUBLIC)?);
        let address = &address_hash[..40];
        let digest = Sha256::digest(b"{}");
        with_verification_cache(true, || -> Result<()> {
            for _ in 0..2 {
                assert!(!verify_one(address, PUBLIC, HIGH_DER, &digest)?);
                assert!(verify_one(address, PUBLIC, "00", &digest).is_err());
                assert!(!verify_one(address, PUBLIC, LOW_DER, &[0; 33])?);
                assert!(!verify_one(
                    &format!("{address}00"),
                    PUBLIC,
                    LOW_DER,
                    &digest
                )?);
                assert!(!verify_one(
                    address,
                    &format!("{PUBLIC}00"),
                    LOW_DER,
                    &digest
                )?);
                assert!(!verify_one(address, PUBLIC, &"a".repeat(152), &digest)?);
                assert_eq!(cache_size(), Some(0));
            }
            assert!(verify_one(address, PUBLIC, LOW_DER, &digest)?);
            assert_eq!(cache_size(), Some(1));
            Ok(())
        })
    }

    #[test]
    fn verification_cache_saturation_keeps_hits_and_checks_misses() -> Result<()> {
        let mut cache = VerificationCache::new(1);
        let first = vec![1; 352];
        let second = vec![2; 352];
        assert!(!cache.verify(first.clone(), || Ok(false))?);
        assert!(
            cache
                .verify(first.clone(), || anyhow::bail!("test error"))
                .is_err()
        );
        assert!(cache.successes.is_empty());
        assert!(cache.verify(first.clone(), || Ok(true))?);
        assert!(cache.verify(second.clone(), || Ok(true))?);
        assert_eq!(cache.successes.len(), 1);
        assert!(!cache.verify(second.clone(), || Ok(false))?);
        assert!(
            cache
                .verify(second, || anyhow::bail!("test error"))
                .is_err()
        );
        assert!(cache.verify(first, || panic!("cached success was rechecked"))?);
        Ok(())
    }

    #[test]
    fn verification_cache_restores_nested_and_unwound_scopes() -> Result<()> {
        let address_hash = sha(&hex::decode(PUBLIC)?);
        let address = &address_hash[..40];
        let digest = Sha256::digest(b"{}");
        assert_eq!(cache_size(), None);
        with_verification_cache(true, || -> Result<()> {
            assert_eq!(cache_size(), Some(0));
            assert!(verify_one(address, PUBLIC, LOW_DER, &digest)?);
            with_verification_cache(false, || -> Result<()> {
                assert_eq!(cache_size(), None);
                assert!(verify_one(address, PUBLIC, LOW_DER, &digest)?);
                assert_eq!(cache_size(), None);
                Ok(())
            })?;
            assert_eq!(cache_size(), Some(1));
            with_verification_cache(true, || assert_eq!(cache_size(), Some(0)));
            assert_eq!(cache_size(), Some(1));
            let unwind = std::panic::catch_unwind(|| {
                with_verification_cache(true, || panic!("test unwind"));
            });
            assert!(unwind.is_err());
            assert_eq!(cache_size(), Some(1));
            with_replaced_cache(None, |outer| -> Result<()> {
                assert_eq!(outer.unwrap().successes.len(), 1);
                assert!(verify_one(address, PUBLIC, LOW_DER, &digest)?);
                assert_eq!(cache_size(), None);
                Ok(())
            })?;
            assert_eq!(cache_size(), Some(1));
            Ok(())
        })?;
        assert_eq!(cache_size(), None);
        let unwind = std::panic::catch_unwind(|| {
            with_verification_cache(true, || panic!("test outer unwind"));
        });
        assert!(unwind.is_err());
        assert_eq!(cache_size(), None);
        with_verification_cache(true, || assert_eq!(cache_size(), Some(0)));
        assert_eq!(cache_size(), None);
        Ok(())
    }

    #[test]
    fn public_signature_fixture_low_s_and_strict_der() -> Result<()> {
        let address_hash = sha(&hex::decode(PUBLIC)?);
        let address = &address_hash[..40];
        let digest = Sha256::digest(b"{}");

        assert!(verify_one(address, PUBLIC, LOW_DER, &digest)?);
        assert!(!verify_one(address, PUBLIC, HIGH_DER, &digest)?);
        assert!(!verify_one(
            address,
            PUBLIC,
            LOW_DER,
            &Sha256::digest(b"[]")
        )?);
        assert!(!verify_one(&"0".repeat(40), PUBLIC, LOW_DER, &digest)?);
        assert!(!verify_one(
            address,
            &PUBLIC.to_uppercase(),
            LOW_DER,
            &digest
        )?);

        for invalid in [
            "00".to_owned(),
            "3006020100020101".to_owned(),
            "3006020101020100".to_owned(),
            format!("{LOW_DER}00"),
            LOW_DER.to_uppercase(),
        ] {
            assert!(!matches!(
                verify_one(address, PUBLIC, &invalid, &digest),
                Ok(true)
            ));
        }
        Ok(())
    }

    #[test]
    fn signature_sets_and_body_binding() -> Result<()> {
        let address = sha(&hex::decode(PUBLIC)?)[..40].to_owned();
        let mut r = record("HUMAN_REGISTER", json!({"name":"A"}));
        r["body"]["sender"] = json!(address);
        r["body"]["sender_pubkey"] = json!(PUBLIC);
        r["signatures"] = json!({(address.clone()):LOW_DER});

        // The fixture signs {}, not this record body.
        assert!(form(&r));
        assert!(!signatures(&r));
        r["signatures"] = json!({});
        assert!(!signatures(&r));
        r["signatures"] = json!({
            (address.clone()):LOW_DER,
            ("f".repeat(40)):LOW_DER
        });
        assert!(!signatures(&r));

        r["body"]["type"] = json!("AI_REGISTER");
        r["body"]["payload"] = json!({
            "agent_address":address,
            "agent_pubkey":PUBLIC,
            "name":"agent",
            "model_label":"model"
        });
        assert!(form(&r));
        assert!(!signatures(&r));

        r["body"]["payload"]["agent_address"] = json!("f".repeat(40));
        r["signatures"] = json!({(address):LOW_DER});
        assert!(!signatures(&r));

        for malformed in [Value::Null, json!({}), json!({"body":null,"signatures":{}})] {
            assert!(!signatures(&malformed));
            assert!(!form(&malformed));
        }
        Ok(())
    }
}
