#![forbid(unsafe_code)]

//! Synthetic identities and an opt-in encrypted wallet CLI.
//! The verifier accepts only the default v1 work factor and rejects duplicate
//! JSON keys. These are deliberately stricter limits than Python's reader.

use anyhow::{Result, anyhow, ensure};
use awl::wire;
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcPoint, PointConversionForm},
    nid::Nid,
    pkcs5::scrypt,
    rand::{rand_bytes, rand_priv_bytes},
    sha::sha256,
    symm::{Cipher, Crypter, Mode, encrypt_aead},
};
use serde_json::{Value, json};
use std::cmp::Ordering;
use zeroize::Zeroizing;

mod wallet;
pub use wallet::run_wallet;

const FORMAT: &str = "ai-work-ledger-key";
const N: u64 = 1 << 15;
const R: u64 = 8;
const P: u64 = 1;
const MAX_MEMORY: u64 = 64 * 1024 * 1024;
const MAX_ENVELOPE: usize = 8192;
const SCALAR_LEN: usize = 32;
const TAG_LEN: usize = 16;

pub struct AgentEnvelope {
    encoded: Vec<u8>,
    password: Password,
}

pub struct PublicIdentity {
    pub address: String,
    pub public_key: String,
}

struct Password(Zeroizing<Vec<u8>>);

impl Password {
    fn fresh() -> Result<Self> {
        let mut entropy = Zeroizing::new(vec![0u8; 32]);
        rand_priv_bytes(entropy.as_mut_slice())?;

        // Exactly 64 ASCII hexadecimal characters are already NFC and satisfy
        // Python's character and UTF-8 byte limits without normalization copies.
        let mut password = Zeroizing::new(vec![0u8; 64]);
        hex::encode_to_slice(entropy.as_slice(), password.as_mut_slice())?;
        Ok(Self(password))
    }

    fn derive(&self, salt: &[u8; 16]) -> Result<Zeroizing<Vec<u8>>> {
        let mut key = Zeroizing::new(vec![0u8; 32]);
        scrypt(
            self.0.as_slice(),
            salt,
            N,
            R,
            P,
            MAX_MEMORY,
            key.as_mut_slice(),
        )?;
        Ok(key)
    }
}

trait Prompt {
    const ROLE: &'static str;
    fn password(&self) -> &Password;
}

struct AgentPrompt<'a>(&'a Password);

impl Prompt for AgentPrompt<'_> {
    const ROLE: &'static str = "agent";

    fn password(&self) -> &Password {
        self.0
    }
}

#[cfg(test)]
struct MockOwnerPrompt<'a>(&'a Password);

#[cfg(test)]
impl Prompt for MockOwnerPrompt<'_> {
    const ROLE: &'static str = "owner";

    fn password(&self) -> &Password {
        self.0
    }
}

struct Scalar(BigNum);

impl Drop for Scalar {
    fn drop(&mut self) {
        self.0.clear();
    }
}

fn invalid() -> anyhow::Error {
    anyhow!("synthetic envelope verification failed")
}

fn identity(raw: &[u8]) -> Result<PublicIdentity> {
    Ok(identity_and_scalar(raw)?.0)
}

fn identity_and_scalar(raw: &[u8]) -> Result<(PublicIdentity, Scalar)> {
    ensure!(raw.len() == SCALAR_LEN);

    let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
    let mut context = BigNumContext::new_secure()?;
    let mut order = BigNum::new()?;
    group.order(&mut order, &mut context)?;

    let mut scalar = Scalar(BigNum::new_secure()?);
    scalar.0.copy_from_slice(raw)?;
    scalar.0.set_const_time();
    ensure!(scalar.0.num_bits() != 0);
    ensure!(scalar.0.ucmp(&order) == Ordering::Less);

    let mut point = EcPoint::new(&group)?;
    #[allow(deprecated)]
    point.mul_generator(&group, &scalar.0, &mut context)?;
    let public = point.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)?;
    ensure!(public.len() == 65 && public.first() == Some(&4));

    Ok((
        PublicIdentity {
            address: hex::encode(&sha256(&public)[..20]),
            public_key: hex::encode(public),
        },
        scalar,
    ))
}

fn seal<T: Prompt>(prompt: &T, raw: &[u8], address: &str) -> Result<Vec<u8>> {
    ensure!(raw.len() == SCALAR_LEN);
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand_bytes(&mut salt)?;
    rand_bytes(&mut nonce)?;

    let mut header = json!({
        "format": FORMAT,
        "version": 1,
        "role": T::ROLE,
        "address": address,
        "kdf": {
            "name": "scrypt",
            "n": N,
            "r": R,
            "p": P,
            "salt": hex::encode(salt)
        },
        "cipher": {
            "name": "aes-256-gcm",
            "nonce": hex::encode(nonce)
        }
    });

    let key = prompt.password().derive(&salt)?;
    let mut tag = [0u8; TAG_LEN];
    let mut ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        key.as_slice(),
        Some(&nonce),
        &wire::canonical(&header),
        raw,
        &mut tag,
    )?;
    drop(key);
    ensure!(ciphertext.len() == SCALAR_LEN);
    ciphertext.extend_from_slice(&tag);
    header["ciphertext"] = Value::String(hex::encode(ciphertext));

    let mut encoded = wire::canonical(&header);
    encoded.push(b'\n');
    ensure!(encoded.len() <= MAX_ENVELOPE);
    Ok(encoded)
}

fn create<T: Prompt>(prompt: &T) -> Result<Vec<u8>> {
    let mut raw = Zeroizing::new(vec![0u8; SCALAR_LEN]);
    rand_priv_bytes(raw.as_mut_slice())?;
    // Fail closed on an out-of-range draw. Never reduce a scalar modulo n.
    let public = identity(raw.as_slice())?;
    seal(prompt, raw.as_slice(), &public.address)
}

struct Parsed {
    aad: Vec<u8>,
    address: [u8; 20],
    salt: [u8; 16],
    nonce: [u8; 12],
    ciphertext: [u8; SCALAR_LEN + TAG_LEN],
}

fn hex_field<const SIZE: usize>(value: &Value) -> Result<[u8; SIZE]> {
    let text = value.as_str().ok_or_else(invalid)?;
    ensure!(text.len() == SIZE * 2);
    ensure!(text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let mut bytes = [0u8; SIZE];
    hex::decode_to_slice(text, &mut bytes)?;
    Ok(bytes)
}

fn parse<T: Prompt>(encoded: &[u8]) -> Result<Parsed> {
    ensure!(!encoded.is_empty() && encoded.len() <= MAX_ENVELOPE);
    let mut header = wire::parse(encoded)?;
    ensure!(header.as_object().is_some_and(|m| m.len() == 7));
    ensure!(header["format"].as_str() == Some(FORMAT));
    ensure!(header["version"].as_u64() == Some(1));
    ensure!(header["role"].as_str() == Some(T::ROLE));

    let kdf = &header["kdf"];
    ensure!(kdf.as_object().is_some_and(|m| m.len() == 5));
    ensure!(kdf["name"].as_str() == Some("scrypt"));
    ensure!(kdf["n"].as_u64() == Some(N));
    ensure!(kdf["r"].as_u64() == Some(R));
    ensure!(kdf["p"].as_u64() == Some(P));

    let cipher = &header["cipher"];
    ensure!(cipher.as_object().is_some_and(|m| m.len() == 2));
    ensure!(cipher["name"].as_str() == Some("aes-256-gcm"));

    let address = hex_field(&header["address"])?;
    let salt = hex_field(&kdf["salt"])?;
    let nonce = hex_field(&cipher["nonce"])?;
    let ciphertext = hex_field(
        &header
            .as_object_mut()
            .and_then(|m| m.remove("ciphertext"))
            .ok_or_else(invalid)?,
    )?;

    Ok(Parsed {
        aad: wire::canonical(&header),
        address,
        salt,
        nonce,
        ciphertext,
    })
}

fn authenticate<T: Prompt>(encoded: &[u8], prompt: &T) -> Result<PublicIdentity> {
    Ok(verified_material(encoded, prompt)?.0)
}

fn verified_material<T: Prompt>(encoded: &[u8], prompt: &T) -> Result<(PublicIdentity, Scalar)> {
    let parsed = parse::<T>(encoded)?;
    let key = prompt.password().derive(&parsed.salt)?;
    let mut cipher = Crypter::new(
        Cipher::aes_256_gcm(),
        Mode::Decrypt,
        key.as_slice(),
        Some(&parsed.nonce),
    )?;
    drop(key);
    cipher.pad(false);
    cipher.aad_update(&parsed.aad)?;
    cipher.set_tag(&parsed.ciphertext[SCALAR_LEN..])?;

    // GCM update can emit unauthenticated bytes. Keep them in a wiping
    // allocation and never interpret them until finalize authenticates the tag.
    let mut raw = Zeroizing::new(vec![0u8; SCALAR_LEN + 16]);
    let written = cipher.update(&parsed.ciphertext[..SCALAR_LEN], raw.as_mut_slice())?;
    ensure!(written <= SCALAR_LEN);
    let tail = cipher.finalize(&mut raw[written..])?;
    ensure!(written.checked_add(tail) == Some(SCALAR_LEN));
    drop(cipher);

    let (public, scalar) = identity_and_scalar(&raw[..SCALAR_LEN])?;
    drop(raw);
    ensure!(public.address == hex::encode(parsed.address));
    Ok((public, scalar))
}

impl AgentEnvelope {
    pub fn generate() -> Result<Self> {
        let password = Password::fresh().map_err(|_| invalid())?;
        let encoded = create(&AgentPrompt(&password)).map_err(|_| invalid())?;
        Ok(Self { encoded, password })
    }

    /// Canonical encrypted v1 document with a trailing LF.
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    /// Only this instance's internally generated document can be checked.
    pub fn verify(&self) -> Result<PublicIdentity> {
        authenticate(&self.encoded, &AgentPrompt(&self.password)).map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env,
        io::{Read, Write},
        path::Path,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn fresh_agent_round_trip() -> Result<()> {
        let agent = AgentEnvelope::generate()?;
        let public = agent.verify()?;
        let doc = wire::parse(agent.as_bytes())?;
        let point = hex_field::<65>(&Value::String(public.public_key))?;

        assert!(point.first() == Some(&4));
        assert!(public.address == hex::encode(&sha256(&point)[..20]));
        assert!(doc["address"].as_str() == Some(public.address.as_str()));
        assert!(doc["role"].as_str() == Some("agent"));
        assert!(doc["kdf"]["n"].as_u64() == Some(N));
        assert!(agent.as_bytes().last() == Some(&b'\n'));
        assert!(agent.password.0.len() == 64);

        let other = AgentEnvelope::generate()?;
        assert!(other.verify()?.address != public.address);
        assert!(authenticate(agent.as_bytes(), &AgentPrompt(&other.password)).is_err());
        Ok(())
    }

    #[test]
    fn malformed_headers_and_bounds() -> Result<()> {
        let agent = AgentEnvelope::generate()?;
        let original = wire::parse(agent.as_bytes())?;

        for (path, replacement) in [
            ("/format", json!("invalid")),
            ("/version", json!(true)),
            ("/version", json!(2)),
            ("/role", json!("owner")),
            ("/role", json!("unknown")),
            ("/address", json!("")),
            ("/address", json!("A".repeat(40))),
            ("/kdf/name", json!("other")),
            ("/kdf/n", json!(0)),
            ("/kdf/n", json!(1u64 << 14)),
            ("/kdf/n", json!(N + 1)),
            ("/kdf/n", json!(1u64 << 20)),
            ("/kdf/n", json!(u64::MAX)),
            ("/kdf/n", json!("32768")),
            ("/kdf/r", json!(9)),
            ("/kdf/p", json!(true)),
            ("/kdf/salt", json!("a".repeat(31))),
            ("/cipher/name", json!("aes-128-gcm")),
            ("/cipher/nonce", json!("a".repeat(26))),
            ("/ciphertext", json!("a".repeat(94))),
            ("/ciphertext", json!("a".repeat(98))),
        ] {
            let mut doc = original.clone();
            *doc.pointer_mut(path).ok_or_else(invalid)? = replacement;
            assert!(parse::<AgentPrompt<'_>>(&wire::canonical(&doc)).is_err());
        }

        for path in ["", "/kdf", "/cipher"] {
            let mut doc = original.clone();
            let object = doc
                .pointer_mut(path)
                .and_then(Value::as_object_mut)
                .ok_or_else(invalid)?;
            object.insert("extra".into(), Value::Null);
            assert!(parse::<AgentPrompt<'_>>(&wire::canonical(&doc)).is_err());
        }

        let mut missing = original.clone();
        missing
            .as_object_mut()
            .ok_or_else(invalid)?
            .remove("address");
        assert!(parse::<AgentPrompt<'_>>(&wire::canonical(&missing)).is_err());

        let mut duplicate = br#"{"version":1,"#.to_vec();
        duplicate.extend_from_slice(agent.as_bytes().strip_prefix(b"{").ok_or_else(invalid)?);
        assert!(parse::<AgentPrompt<'_>>(&duplicate).is_err());
        assert!(parse::<AgentPrompt<'_>>(&[]).is_err());
        assert!(parse::<AgentPrompt<'_>>(&vec![b' '; MAX_ENVELOPE + 1]).is_err());
        Ok(())
    }

    #[test]
    fn authenticated_header_ciphertext_and_tag() -> Result<()> {
        let agent = AgentEnvelope::generate()?;
        let original = wire::parse(agent.as_bytes())?;
        let prompt = AgentPrompt(&agent.password);

        for index in [0, SCALAR_LEN, SCALAR_LEN + TAG_LEN - 1] {
            let mut doc = original.clone();
            let mut bytes = hex_field::<48>(&doc["ciphertext"])?;
            bytes[index] ^= 1;
            doc["ciphertext"] = Value::String(hex::encode(bytes));
            let encoded = wire::canonical(&doc);
            assert!(parse::<AgentPrompt<'_>>(&encoded).is_ok());
            assert!(authenticate(&encoded, &prompt).is_err());
        }

        let mut doc = original;
        let mut address = hex_field::<20>(&doc["address"])?;
        address[0] ^= 1;
        doc["address"] = Value::String(hex::encode(address));
        let encoded = wire::canonical(&doc);
        assert!(parse::<AgentPrompt<'_>>(&encoded).is_ok());
        assert!(authenticate(&encoded, &prompt).is_err());
        Ok(())
    }

    #[test]
    fn authenticated_invalid_scalar_and_address() -> Result<()> {
        let password = Password::fresh()?;
        let prompt = AgentPrompt(&password);
        let mut raw = Zeroizing::new(vec![0u8; SCALAR_LEN]);
        rand_priv_bytes(raw.as_mut_slice())?;
        let public = identity(raw.as_slice())?;

        let mut wrong = [0u8; 20];
        rand_bytes(&mut wrong)?;
        let encoded = seal(&prompt, raw.as_slice(), &hex::encode(wrong))?;
        assert!(authenticate(&encoded, &prompt).is_err());

        raw.fill(0);
        let encoded = seal(&prompt, raw.as_slice(), &public.address)?;
        assert!(authenticate(&encoded, &prompt).is_err());

        let group = EcGroup::from_curve_name(Nid::SECP256K1)?;
        let mut context = BigNumContext::new()?;
        let mut order = BigNum::new()?;
        group.order(&mut order, &mut context)?;
        let boundary = order.to_vec();
        assert!(boundary.len() == SCALAR_LEN);
        raw.copy_from_slice(&boundary);
        let encoded = seal(&prompt, raw.as_slice(), &public.address)?;
        assert!(authenticate(&encoded, &prompt).is_err());
        Ok(())
    }

    #[test]
    fn role_separation_and_mock_owner_prompt() -> Result<()> {
        let password = Password::fresh()?;
        let agent = AgentPrompt(&password);
        let owner = MockOwnerPrompt(&password);
        let agent_doc = create(&agent)?;
        let owner_doc = create(&owner)?;

        assert!(authenticate(&agent_doc, &agent).is_ok());
        assert!(authenticate(&owner_doc, &owner).is_ok());
        assert!(authenticate(&owner_doc, &agent).is_err());
        assert!(authenticate(&agent_doc, &owner).is_err());

        let mut relabeled = wire::parse(&owner_doc)?;
        relabeled["role"] = json!("agent");
        let encoded = wire::canonical(&relabeled);
        assert!(parse::<AgentPrompt<'_>>(&encoded).is_ok());
        assert!(authenticate(&encoded, &agent).is_err());
        Ok(())
    }

    fn oracle_exchange(agent: &AgentEnvelope, script: &Path) -> Result<()> {
        const MAX_REPLY: usize = MAX_ENVELOPE + 1024;
        let python = env::var_os("AWL_PY").ok_or_else(invalid)?;
        ensure!(script.is_absolute() && Path::new(&python).is_absolute());

        let local = agent.verify()?;
        let document = agent.as_bytes().strip_suffix(b"\n").ok_or_else(invalid)?;
        ensure!(document.len() < 1024);
        let mut child = Command::new(python)
            .arg("-B")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;

        let result = (|| -> Result<()> {
            let mut input = child.stdin.take().ok_or_else(invalid)?;
            // The generated password is hexadecimal, so direct JSON string
            // framing needs no escaping or extra plaintext allocation.
            input.write_all(b"{\"password\":\"")?;
            input.write_all(agent.password.0.as_slice())?;
            input.write_all(b"\",\"envelope\":")?;
            input.write_all(document)?;
            input.write_all(b"}\n")?;
            drop(input);

            let stdout = child.stdout.take().ok_or_else(invalid)?;
            let reader = thread::Builder::new().spawn(move || {
                let mut reply = Zeroizing::new(Vec::with_capacity(MAX_REPLY + 1));
                stdout
                    .take((MAX_REPLY + 1) as u64)
                    .read_to_end(&mut reply)?;
                Ok::<_, std::io::Error>(reply)
            })?;

            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = child.try_wait()? {
                    ensure!(status.success());
                    if reader.is_finished() {
                        break;
                    }
                }
                ensure!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(10));
            }

            let reply = reader.join().map_err(|_| invalid())??;
            ensure!(!reply.is_empty() && reply.len() <= MAX_REPLY);
            let response = wire::parse(reply.as_slice())?;
            ensure!(response.as_object().is_some_and(|m| m.len() == 3));
            ensure!(response["address"].as_str() == Some(local.address.as_str()));

            let peer_doc = response.get("envelope").ok_or_else(invalid)?;
            let peer = authenticate(&wire::canonical(peer_doc), &AgentPrompt(&agent.password))?;
            ensure!(response["peer_address"].as_str() == Some(peer.address.as_str()));
            ensure!(peer.address != local.address);
            Ok(())
        })();

        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }

    #[test]
    #[ignore = "requires external Python test oracle and an explicit interpreter"]
    fn python_synthetic_round_trip() -> Result<()> {
        let Some(script) = env::var_os("AWL_KEY_ORACLE") else {
            return Err(invalid());
        };
        let agent = AgentEnvelope::generate()?;
        oracle_exchange(&agent, Path::new(&script))
            .map_err(|_| anyhow!("synthetic Python interoperability check failed"))
    }
}
