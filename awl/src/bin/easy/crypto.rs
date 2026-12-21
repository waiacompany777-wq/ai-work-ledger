use anyhow::{Result, ensure};
use openssl::{
    bn::{BigNum, BigNumContext},
    derive::Deriver,
    hash::MessageDigest,
    pkey::{Id, PKey, Private, Public},
    rand::rand_bytes,
    sign::{Signer, Verifier},
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use serde::{Deserialize, Serialize};

use crate::corelogic::{Body, Event, validate};

const MAGIC: &[u8; 4] = b"AWL1";
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 5 + IV_LEN;
const PAYLOAD_LEN: usize = 8 * 1024;
const PACKET_LEN: usize = HEADER_LEN + PAYLOAD_LEN + TAG_LEN;
const _: () = assert!(PACKET_LEN <= 16 * 1024);
const PAIR_DOMAIN: &[u8] = b"awl-easy/v1/pair\0";
const KEY_DOMAIN: &[u8] = b"awl-easy/v1/x25519/hkdf-sha256/aes-256-gcm\0";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keys {
    signing: [u8; 32],
    exchange: [u8; 32],
    public: String,
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

fn decode<const N: usize>(s: &str) -> Result<[u8; N]> {
    fn digit(c: u8) -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => anyhow::bail!("invalid lowercase hex"),
        }
    }

    ensure!(s.len() == 2 * N, "invalid hex length");
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(out)
}

fn fixed32(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("unexpected key length"))
}

fn public_contact(signing: &PKey<Private>, exchange: &PKey<Private>) -> Result<String> {
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&fixed32(signing.raw_public_key()?)?);
    raw[32..].copy_from_slice(&fixed32(exchange.raw_public_key()?)?);
    Ok(hex(&raw))
}

pub fn generate() -> Result<Keys> {
    let signing = PKey::generate_ed25519()?;
    let exchange = PKey::generate_x25519()?;
    Ok(Keys {
        signing: fixed32(signing.raw_private_key()?)?,
        exchange: fixed32(exchange.raw_private_key()?)?,
        public: public_contact(&signing, &exchange)?,
    })
}

fn derive(private: &PKey<Private>, public: &PKey<Public>) -> Result<[u8; 32]> {
    let mut deriver = Deriver::new(private)?;
    deriver.set_peer(public)?;
    let shared = fixed32(deriver.derive_to_vec()?)?;
    ensure!(shared != [0; 32], "invalid exchange result");
    Ok(shared)
}

// OpenSSL's raw key constructors alone do not validate compressed points.
// Check canonical coordinates, curve membership and the prime-order subgroup
// using public data only. Ed25519 maps to Montgomery u = (1+y)/(1-y).
fn validate_point(raw: &[u8], edwards: bool) -> Result<PKey<Public>> {
    ensure!(raw.len() == 32, "invalid public key length");
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(raw);
    if edwards {
        bytes[31] &= 0x7f;
    }
    bytes.reverse();

    let mut ctx = BigNumContext::new()?;
    let mut p = BigNum::new()?;
    p.set_bit(255)?;
    p.sub_word(19)?;
    let one = BigNum::from_u32(1)?;
    let coordinate = BigNum::from_slice(&bytes)?;
    ensure!(coordinate < p, "noncanonical public key");

    let u = if edwards {
        ensure!(coordinate != one, "invalid signing key");
        let mut numerator = BigNum::new()?;
        let mut denominator = BigNum::new()?;
        let mut inverse = BigNum::new()?;
        let mut mapped = BigNum::new()?;
        numerator.mod_add(&one, &coordinate, &p, &mut ctx)?;
        denominator.mod_sub(&one, &coordinate, &p, &mut ctx)?;
        inverse.mod_inverse(&denominator, &p, &mut ctx)?;
        mapped.mod_mul(&numerator, &inverse, &p, &mut ctx)?;
        mapped
    } else {
        coordinate
    };

    // Require a nonzero square v² = u³ + 486662u² + u over F_p.
    let mut square = BigNum::new()?;
    square.mod_sqr(&u, &p, &mut ctx)?;
    let mut linear = u.to_owned()?;
    linear.mul_word(486662)?;
    linear.add_word(1)?;
    let mut polynomial = BigNum::new()?;
    polynomial.mod_add(&square, &linear, &p, &mut ctx)?;
    let mut rhs = BigNum::new()?;
    rhs.mod_mul(&polynomial, &u, &p, &mut ctx)?;
    let mut exponent = p.to_owned()?;
    exponent.sub_word(1)?;
    exponent.div_word(2)?;
    let mut residue = BigNum::new()?;
    residue.mod_exp(&rhs, &exponent, &p, &mut ctx)?;
    ensure!(residue == one, "invalid public point");

    let mut encoded = u.to_vec_padded(32)?;
    encoded.reverse();
    let public = PKey::public_key_from_raw_bytes(&encoded, Id::X25519)?;

    // For subgroup order L, 5L-1 is already an X25519-clamped scalar.
    // It annihilates the cofactor component and negates the L component.
    // Equal u coordinates therefore require a prime-order point. A real
    // X25519 derive also rejects low-order inputs. This probe is public.
    let mut probe =
        BigNum::from_hex_str("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED")?;
    probe.mul_word(5)?;
    probe.sub_word(1)?;
    let mut scalar = probe.to_vec_padded(32)?;
    scalar.reverse();
    let private = PKey::private_key_from_raw_bytes(&scalar, Id::X25519)?;
    let result = derive(&private, &public)?;
    ensure!(
        result.as_slice() == encoded.as_slice(),
        "invalid public subgroup"
    );

    if edwards {
        Ok(PKey::public_key_from_raw_bytes(raw, Id::ED25519)?)
    } else {
        Ok(public)
    }
}

struct Pair<'a> {
    contacts: [&'a str; 2],
    signing: [PKey<Public>; 2],
    exchange: PKey<Public>,
    fingerprint: String,
    mine: u8,
}

impl<'a> Pair<'a> {
    fn new(me: &'a str, peer: &'a str) -> Result<Self> {
        let a = decode::<64>(me)?;
        let b = decode::<64>(peer)?;
        ensure!(a[..32] != b[..32], "duplicate signing key");
        ensure!(a[32..] != b[32..], "duplicate exchange key");

        let my_signing = validate_point(&a[..32], true)?;
        let peer_signing = validate_point(&b[..32], true)?;
        validate_point(&a[32..], false)?;
        let exchange = validate_point(&b[32..], false)?;

        let (contacts, signing, mine) = if me < peer {
            ([me, peer], [my_signing, peer_signing], 0)
        } else {
            ([peer, me], [peer_signing, my_signing], 1)
        };

        let mut material = Vec::with_capacity(PAIR_DOMAIN.len() + 256);
        material.extend_from_slice(PAIR_DOMAIN);
        for contact in contacts {
            material.extend_from_slice(contact.as_bytes());
        }

        Ok(Self {
            contacts,
            signing,
            exchange,
            fingerprint: awl::wire::sha(&material),
            mine,
        })
    }

    fn verify(&self, role: u8, event: &Event) -> Result<()> {
        ensure!(role <= 1, "invalid author role");
        ensure!(
            event.body.author == self.contacts[role as usize],
            "author role mismatch"
        );
        ensure!(event.body.pair == self.fingerprint, "pair mismatch");
        validate(&event.body)?;

        let signature = decode::<64>(&event.signature)?;
        let body = serde_json::to_vec(&event.body)?;
        let mut verifier = Verifier::new_without_digest(&self.signing[role as usize])?;
        ensure!(
            verifier.verify_oneshot(&signature, &body)?,
            "invalid signature"
        );
        Ok(())
    }

    fn packet_key(&self, private: &PKey<Private>, role: u8) -> Result<[u8; 32]> {
        ensure!(role <= 1, "invalid packet role");
        let shared = derive(private, &self.exchange)?;
        let salt = decode::<32>(&self.fingerprint)?;
        let mut info = KEY_DOMAIN.to_vec();
        info.push(role);
        hkdf32(&salt, &shared, &info)
    }
}

pub fn pair(me: &str, peer: &str) -> Result<String> {
    Ok(Pair::new(me, peer)?.fingerprint)
}

pub fn verify(me: &str, peer: &str, event: &Event) -> Result<()> {
    let binding = Pair::new(me, peer)?;
    let role = if event.body.author == me {
        binding.mine
    } else {
        1 - binding.mine
    };
    binding.verify(role, event)
}

fn hmac256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32]> {
    let key = PKey::hmac(key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
    for part in parts {
        signer.update(part)?;
    }
    fixed32(signer.sign_to_vec()?)
}

// RFC 5869 Extract and Expand for exactly one SHA-256 output block.
fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let prk = hmac256(salt, &[ikm])?;
    hmac256(&prk, &[info, &[1]])
}

fn encrypt_packet(key: &[u8; 32], role: u8, event: &Event) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(event)?;
    ensure!(json.len() <= PAYLOAD_LEN - 4, "event too large");

    let mut payload = vec![0u8; PAYLOAD_LEN];
    payload[..4].copy_from_slice(&(json.len() as u32).to_be_bytes());
    payload[4..4 + json.len()].copy_from_slice(&json);

    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(MAGIC);
    header[4] = role;
    rand_bytes(&mut header[5..])?;

    let mut tag = [0u8; TAG_LEN];
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&header[5..]),
        &header,
        &payload,
        &mut tag,
    )?;
    ensure!(ciphertext.len() == PAYLOAD_LEN, "invalid ciphertext length");

    let mut packet = Vec::with_capacity(PACKET_LEN);
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&ciphertext);
    packet.extend_from_slice(&tag);
    Ok(packet)
}

impl Keys {
    fn checked(&self) -> Result<(PKey<Private>, PKey<Private>)> {
        let signing = PKey::private_key_from_raw_bytes(&self.signing, Id::ED25519)?;
        let exchange = PKey::private_key_from_raw_bytes(&self.exchange, Id::X25519)?;
        ensure!(
            public_contact(&signing, &exchange)? == self.public,
            "cached public key mismatch"
        );
        Ok((signing, exchange))
    }

    pub fn contact(&self) -> Result<String> {
        self.checked()?;
        Ok(self.public.clone())
    }

    pub fn sign(&self, peer: &str, body: Body) -> Result<Event> {
        let (signing, _) = self.checked()?;
        let binding = Pair::new(&self.public, peer)?;
        ensure!(body.author == self.public, "cannot sign for another author");
        ensure!(body.pair == binding.fingerprint, "pair mismatch");
        validate(&body)?;

        let bytes = serde_json::to_vec(&body)?;
        let mut signer = Signer::new_without_digest(&signing)?;
        let signature = signer.sign_oneshot_to_vec(&bytes)?;
        ensure!(signature.len() == 64, "unexpected signature length");
        Ok(Event {
            body,
            signature: hex(&signature),
        })
    }

    pub fn seal(&self, peer: &str, event: &Event) -> Result<Vec<u8>> {
        let (_, exchange) = self.checked()?;
        let binding = Pair::new(&self.public, peer)?;
        binding.verify(binding.mine, event)?;
        let key = binding.packet_key(&exchange, binding.mine)?;
        encrypt_packet(&key, binding.mine, event)
    }

    pub fn open(&self, peer: &str, packet: &[u8]) -> Result<Event> {
        ensure!(packet.len() == PACKET_LEN, "invalid packet length");
        let header = &packet[..HEADER_LEN];
        ensure!(&header[..4] == MAGIC, "invalid packet version");
        let role = header[4];
        ensure!(role <= 1, "invalid packet role");

        let (_, exchange) = self.checked()?;
        let binding = Pair::new(&self.public, peer)?;
        let key = binding.packet_key(&exchange, role)?;
        let tag_start = HEADER_LEN + PAYLOAD_LEN;
        let payload = decrypt_aead(
            Cipher::aes_256_gcm(),
            &key,
            Some(&header[5..]),
            header,
            &packet[HEADER_LEN..tag_start],
            &packet[tag_start..],
        )
        .map_err(|_| anyhow::anyhow!("packet authentication failed"))?;

        ensure!(payload.len() == PAYLOAD_LEN, "invalid payload length");
        let len = u32::from_be_bytes(payload[..4].try_into()?) as usize;
        ensure!(len > 0 && len <= PAYLOAD_LEN - 4, "invalid event length");
        ensure!(
            payload[4 + len..].iter().all(|&byte| byte == 0),
            "invalid packet padding"
        );

        let json = &payload[4..4 + len];
        let event: Event = serde_json::from_slice(json)?;
        ensure!(serde_json::to_vec(&event)? == json, "noncanonical event");
        binding.verify(role, &event)?;
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(a: &Keys, peer: &str) -> Result<Event> {
        let author = a.contact()?;
        a.sign(
            peer,
            Body {
                pair: pair(&author, peer)?,
                author,
                slot: "0123456789abcdef0123456789abcdef".into(),
                parent: String::new(),
                kind: "sum".into(),
                text: "13 + -2".into(),
            },
        )
    }

    #[test]
    fn hkdf_rfc5869_case_one() -> Result<()> {
        let salt = decode::<13>("000102030405060708090a0b0c")?;
        let info = decode::<10>("f0f1f2f3f4f5f6f7f8f9")?;
        let key = hkdf32(&salt, &[0x0b; 22], &info)?;
        assert_eq!(
            hex(&key),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
        Ok(())
    }

    #[test]
    fn both_authors_and_both_readers() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        assert_eq!(pair(&ac, &bc)?, pair(&bc, &ac)?);
        assert_eq!(pair(&ac, &bc)?.len(), 64);

        for (sender, reader, from, to) in [(&a, &b, &ac, &bc), (&b, &a, &bc, &ac)] {
            let event = request(sender, to)?;
            verify(from, to, &event)?;
            verify(to, from, &event)?;
            let packet = sender.seal(to, &event)?;
            assert_eq!(packet.len(), PACKET_LEN);
            assert_ne!(packet, sender.seal(to, &event)?);
            for opened in [sender.open(to, &packet)?, reader.open(from, &packet)?] {
                assert_eq!(serde_json::to_vec(&opened)?, serde_json::to_vec(&event)?);
            }
            assert!(reader.seal(from, &event).is_err());
            assert!(reader.sign(from, event.body.clone()).is_err());
        }
        Ok(())
    }

    #[test]
    fn reject_invalid_contacts_and_cache() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        assert!(pair(&ac, &ac).is_err());
        assert!(pair(&ac, &bc[..127]).is_err());
        assert!(pair(&ac, &format!("A{}", &bc[1..])).is_err());
        assert!(pair(&ac, &format!("{}{}", &ac[..64], &bc[64..])).is_err());
        assert!(pair(&ac, &format!("{}{}", &bc[..64], &ac[64..])).is_err());

        let mut one = [0u8; 32];
        one[0] = 1;
        let mut modulus = [0xff; 32];
        modulus[0] = 0xed;
        modulus[31] = 0x7f;
        for bad in [[0; 32], one, modulus, [0xff; 32]] {
            assert!(pair(&ac, &format!("{}{}", &bc[..64], hex(&bad))).is_err());
            assert!(pair(&ac, &format!("{}{}", hex(&bad), &bc[64..])).is_err());
        }

        let mut damaged = a.clone();
        damaged.signing[0] ^= 1;
        assert!(damaged.contact().is_err());
        damaged = a.clone();
        damaged.exchange[10] ^= 1;
        assert!(damaged.contact().is_err());
        damaged = a.clone();
        damaged.public = bc.clone();
        assert!(damaged.contact().is_err());
        Ok(())
    }

    #[test]
    fn reject_tampering_wrong_pair_and_wrong_role() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let c = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let cc = c.contact()?;
        let event = request(&a, &bc)?;
        let packet = a.seal(&bc, &event)?;

        for index in [0, 4, 5, HEADER_LEN, PACKET_LEN - 1] {
            let mut altered = packet.clone();
            altered[index] ^= 1;
            assert!(b.open(&ac, &altered).is_err());
        }
        assert!(b.open(&ac, &packet[..PACKET_LEN - 1]).is_err());
        let mut extra = packet.clone();
        extra.push(0);
        assert!(b.open(&ac, &extra).is_err());
        assert!(c.open(&ac, &packet).is_err());
        assert!(verify(&ac, &cc, &event).is_err());

        let mut changed = event.clone();
        changed.body.text = "13 + -3".into();
        assert!(verify(&ac, &bc, &changed).is_err());
        assert!(a.seal(&bc, &changed).is_err());
        changed = event.clone();
        changed.signature = "00".repeat(64);
        assert!(verify(&ac, &bc, &changed).is_err());

        // A valid GCM tag cannot substitute for the signed author's role.
        let binding = Pair::new(&ac, &bc)?;
        let other = 1 - binding.mine;
        let (_, exchange) = a.checked()?;
        let key = binding.packet_key(&exchange, other)?;
        let mislabeled = encrypt_packet(&key, other, &event)?;
        assert!(a.open(&bc, &mislabeled).is_err());
        assert!(b.open(&ac, &mislabeled).is_err());
        Ok(())
    }
}

const LAN_PROOF_DOMAIN: &[u8] = b"awl-easy/v1/lan/proof\0";
const LAN_READY_DOMAIN: &[u8] = b"awl-easy/v1/lan/ready\0";

struct LanHandshake<'a> {
    binding: Pair<'a>,
    signing: PKey<Private>,
    nonces: [[u8; 32]; 2],
}

impl<'a> LanHandshake<'a> {
    fn new(keys: &'a Keys, peer: &'a str, local: &str, remote: &str) -> Result<Self> {
        let local = decode::<32>(local)?;
        let remote = decode::<32>(remote)?;
        ensure!(local != [0; 32], "zero local LAN nonce");
        ensure!(remote != [0; 32], "zero remote LAN nonce");
        ensure!(local != remote, "duplicate LAN nonce");

        let (signing, _) = keys.checked()?;
        let binding = Pair::new(&keys.public, peer)?;
        let mut nonces = [local, remote];
        if binding.mine == 1 {
            nonces.swap(0, 1);
        }

        Ok(Self {
            binding,
            signing,
            nonces,
        })
    }

    // All fields after the domain have fixed widths. Contacts and the
    // fingerprint use canonical lowercase hex. Nonces and signatures use
    // their decoded bytes. Direction is always signer followed by verifier.
    fn transcript(&self, role: u8, proofs: Option<&[[u8; 64]; 2]>) -> Result<Vec<u8>> {
        ensure!(role <= 1, "invalid LAN signer role");
        let sender = role as usize;
        let receiver = 1 - sender;
        let domain = if proofs.is_some() {
            LAN_READY_DOMAIN
        } else {
            LAN_PROOF_DOMAIN
        };

        decode::<32>(&self.binding.fingerprint)?;
        let mut message = Vec::with_capacity(
            domain.len() + 64 + 128 + 32 + 32 + if proofs.is_some() { 128 } else { 0 },
        );
        message.extend_from_slice(domain);
        message.extend_from_slice(self.binding.fingerprint.as_bytes());
        message.extend_from_slice(self.binding.contacts[sender].as_bytes());
        message.extend_from_slice(&self.nonces[sender]);
        message.extend_from_slice(&self.nonces[receiver]);

        if let Some(proofs) = proofs {
            message.extend_from_slice(&proofs[sender]);
            message.extend_from_slice(&proofs[receiver]);
        }

        Ok(message)
    }

    fn sign_local(&self, proofs: Option<&[[u8; 64]; 2]>) -> Result<[u8; 64]> {
        let message = self.transcript(self.binding.mine, proofs)?;
        let mut signer = Signer::new_without_digest(&self.signing)?;
        signer
            .sign_oneshot_to_vec(&message)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("unexpected LAN signature length"))
    }

    fn verify_peer(&self, signature: &[u8; 64], proofs: Option<&[[u8; 64]; 2]>) -> Result<()> {
        let role = 1 - self.binding.mine;
        let message = self.transcript(role, proofs)?;
        let mut verifier = Verifier::new_without_digest(&self.binding.signing[role as usize])?;
        ensure!(
            verifier.verify_oneshot(signature, &message)?,
            "invalid peer LAN signature"
        );
        Ok(())
    }

    fn verified_proofs(&self, proof: &str) -> Result<[[u8; 64]; 2]> {
        let remote = decode::<64>(proof)?;
        self.verify_peer(&remote, None)?;

        // Ed25519 deterministically reproduces our first proof.
        let local = self.sign_local(None)?;
        let mut proofs = [local, remote];
        if self.binding.mine == 1 {
            proofs.swap(0, 1);
        }
        Ok(proofs)
    }
}

impl Keys {
    // The profile owner must enforce the persisted peer/pair binding and
    // generate a fresh local nonce for every connection before calling.
    // This stateless layer checks the supplied pair and both nonce values.
    pub fn lan_proof(&self, peer: &str, local: &str, remote: &str) -> Result<String> {
        let handshake = LanHandshake::new(self, peer, local, remote)?;
        Ok(hex(&handshake.sign_local(None)?))
    }

    pub fn lan_verify(&self, peer: &str, local: &str, remote: &str, proof: &str) -> Result<()> {
        let handshake = LanHandshake::new(self, peer, local, remote)?;
        handshake.verify_peer(&decode::<64>(proof)?, None)
    }

    pub fn lan_ready(&self, peer: &str, local: &str, remote: &str, proof: &str) -> Result<String> {
        let handshake = LanHandshake::new(self, peer, local, remote)?;
        let proofs = handshake.verified_proofs(proof)?;
        Ok(hex(&handshake.sign_local(Some(&proofs))?))
    }

    pub fn lan_verify_ready(
        &self,
        peer: &str,
        local: &str,
        remote: &str,
        proof: &str,
        ready: &str,
    ) -> Result<()> {
        let handshake = LanHandshake::new(self, peer, local, remote)?;
        let ready = decode::<64>(ready)?;
        let proofs = handshake.verified_proofs(proof)?;
        handshake.verify_peer(&ready, Some(&proofs))
    }
}

#[cfg(test)]
mod lan_tests {
    use super::*;

    fn nonce(byte: u8) -> String {
        hex(&[byte; 32])
    }

    fn altered_signature(signature: &str) -> Result<String> {
        let mut bytes = decode::<64>(signature)?;
        bytes[0] ^= 1;
        Ok(hex(&bytes))
    }

    #[test]
    fn lan_bilateral_proof_and_authenticated_ready() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let na = nonce(0x11);
        let nb = nonce(0x22);

        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        decode::<64>(&pa)?;
        decode::<64>(&pb)?;
        assert_ne!(pa, pb);

        a.lan_verify(&bc, &na, &nb, &pb)?;
        b.lan_verify(&ac, &nb, &na, &pa)?;

        let ra = a.lan_ready(&bc, &na, &nb, &pb)?;
        let rb = b.lan_ready(&ac, &nb, &na, &pa)?;
        decode::<64>(&ra)?;
        decode::<64>(&rb)?;
        assert_ne!(ra, rb);
        assert_ne!(ra, pa);
        assert_ne!(rb, pb);

        a.lan_verify_ready(&bc, &na, &nb, &pb, &rb)?;
        b.lan_verify_ready(&ac, &nb, &na, &pa, &ra)?;

        assert_eq!(pa, a.lan_proof(&bc, &na, &nb)?);
        assert_eq!(pb, b.lan_proof(&ac, &nb, &na)?);
        assert_eq!(ra, a.lan_ready(&bc, &na, &nb, &pb)?);
        assert_eq!(rb, b.lan_ready(&ac, &nb, &na, &pa)?);
        Ok(())
    }

    #[test]
    fn lan_reject_replay_after_either_nonce_changes() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let na = nonce(1);
        let nb = nonce(2);
        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        let ra = a.lan_ready(&bc, &na, &nb, &pb)?;
        let rb = b.lan_ready(&ac, &nb, &na, &pa)?;

        for (new_a, new_b) in [
            (nonce(3), nb.clone()),
            (na.clone(), nonce(4)),
            (nonce(5), nonce(6)),
            (nb.clone(), na.clone()),
        ] {
            assert!(a.lan_verify(&bc, &new_a, &new_b, &pb).is_err());
            assert!(b.lan_verify(&ac, &new_b, &new_a, &pa).is_err());
            assert!(a.lan_ready(&bc, &new_a, &new_b, &pb).is_err());
            assert!(b.lan_ready(&ac, &new_b, &new_a, &pa).is_err());

            let fresh_pa = a.lan_proof(&bc, &new_a, &new_b)?;
            let fresh_pb = b.lan_proof(&ac, &new_b, &new_a)?;
            a.lan_verify(&bc, &new_a, &new_b, &fresh_pb)?;
            b.lan_verify(&ac, &new_b, &new_a, &fresh_pa)?;

            assert!(
                a.lan_verify_ready(&bc, &new_a, &new_b, &fresh_pb, &rb)
                    .is_err()
            );
            assert!(
                b.lan_verify_ready(&ac, &new_b, &new_a, &fresh_pa, &ra)
                    .is_err()
            );

            let fresh_ra = a.lan_ready(&bc, &new_a, &new_b, &fresh_pb)?;
            let fresh_rb = b.lan_ready(&ac, &new_b, &new_a, &fresh_pa)?;
            a.lan_verify_ready(&bc, &new_a, &new_b, &fresh_pb, &fresh_rb)?;
            b.lan_verify_ready(&ac, &new_b, &new_a, &fresh_pa, &fresh_ra)?;

            assert!(
                a.lan_verify_ready(&bc, &new_a, &new_b, &pb, &fresh_rb)
                    .is_err()
            );
            assert!(
                b.lan_verify_ready(&ac, &new_b, &new_a, &pa, &fresh_ra)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn lan_reject_wrong_pair_with_same_signer() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let c = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let cc = c.contact()?;
        let na = nonce(7);
        let nb = nonce(8);

        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        let ra = a.lan_ready(&bc, &na, &nb, &pb)?;

        // Keep A's signing key, signer nonce and verifier nonce identical.
        // Changing the verifier contact must invalidate the transcript.
        let pac = a.lan_proof(&cc, &na, &nb)?;
        let pc = c.lan_proof(&ac, &nb, &na)?;
        assert_ne!(pair(&ac, &bc)?, pair(&ac, &cc)?);
        assert_ne!(pa, pac);
        c.lan_verify(&ac, &nb, &na, &pac)?;
        assert!(c.lan_verify(&ac, &nb, &na, &pa).is_err());
        assert!(c.lan_ready(&ac, &nb, &na, &pa).is_err());
        assert!(c.lan_verify_ready(&ac, &nb, &na, &pac, &ra).is_err());
        assert!(a.lan_verify(&cc, &na, &nb, &pb).is_err());

        let rac = a.lan_ready(&cc, &na, &nb, &pc)?;
        c.lan_verify_ready(&ac, &nb, &na, &pac, &rac)?;

        // Changing only the peer's exchange key also changes the pair,
        // even though the Ed25519 verification key remains identical.
        let mixed = format!("{}{}", &ac[..64], &cc[64..]);
        assert_ne!(pair(&bc, &mixed)?, pair(&bc, &ac)?);
        assert!(b.lan_verify(&mixed, &nb, &na, &pa).is_err());
        assert!(b.lan_ready(&mixed, &nb, &na, &pa).is_err());
        assert!(b.lan_verify_ready(&mixed, &nb, &na, &pa, &ra).is_err());
        Ok(())
    }

    #[test]
    fn lan_reject_reflection_and_cross_phase_signatures() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let na = nonce(9);
        let nb = nonce(10);
        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        let ra = a.lan_ready(&bc, &na, &nb, &pb)?;
        let rb = b.lan_ready(&ac, &nb, &na, &pa)?;

        assert!(a.lan_verify(&bc, &na, &nb, &pa).is_err());
        assert!(a.lan_verify(&bc, &nb, &na, &pa).is_err());
        assert!(b.lan_verify(&ac, &nb, &na, &pb).is_err());
        assert!(a.lan_ready(&bc, &na, &nb, &pa).is_err());
        assert!(b.lan_ready(&ac, &nb, &na, &pb).is_err());

        assert!(a.lan_verify_ready(&bc, &na, &nb, &pb, &ra).is_err());
        assert!(b.lan_verify_ready(&ac, &nb, &na, &pa, &rb).is_err());
        assert!(a.lan_verify_ready(&bc, &na, &nb, &pa, &rb).is_err());
        assert!(b.lan_verify_ready(&ac, &nb, &na, &pb, &ra).is_err());

        assert!(a.lan_verify(&bc, &na, &nb, &rb).is_err());
        assert!(a.lan_ready(&bc, &na, &nb, &rb).is_err());
        assert!(a.lan_verify_ready(&bc, &na, &nb, &pb, &pb).is_err());
        assert!(b.lan_verify_ready(&ac, &nb, &na, &pa, &pa).is_err());

        assert!(a.lan_proof(&ac, &na, &nb).is_err());
        assert!(a.lan_verify(&ac, &na, &nb, &pa).is_err());
        Ok(())
    }

    #[test]
    fn lan_reject_invalid_nonces_in_every_phase() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let na = nonce(11);
        let nb = nonce(12);
        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        let rb = b.lan_ready(&ac, &nb, &na, &pa)?;

        let invalid = [
            String::new(),
            nonce(0),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            format!("{} ", "a".repeat(63)),
            format!("{}é", "a".repeat(62)),
            format!("{}00", na),
        ];

        for bad in &invalid {
            for (local, remote) in [(bad, &nb), (&na, bad)] {
                assert!(a.lan_proof(&bc, local, remote).is_err());
                assert!(a.lan_verify(&bc, local, remote, &pb).is_err());
                assert!(a.lan_ready(&bc, local, remote, &pb).is_err());
                assert!(a.lan_verify_ready(&bc, local, remote, &pb, &rb).is_err());
            }
        }

        for same in [&na, &nb] {
            assert!(a.lan_proof(&bc, same, same).is_err());
            assert!(a.lan_verify(&bc, same, same, &pb).is_err());
            assert!(a.lan_ready(&bc, same, same, &pb).is_err());
            assert!(a.lan_verify_ready(&bc, same, same, &pb, &rb).is_err());
        }
        Ok(())
    }

    #[test]
    fn lan_reject_malformed_and_tampered_signatures() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let na = nonce(13);
        let nb = nonce(14);
        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        let rb = b.lan_ready(&ac, &nb, &na, &pa)?;

        for bad in [
            String::new(),
            "0".repeat(128),
            "a".repeat(127),
            "a".repeat(129),
            "A".repeat(128),
            "g".repeat(128),
            format!("{} ", "a".repeat(127)),
            format!("{}é", "a".repeat(126)),
            altered_signature(&pb)?,
            altered_signature(&rb)?,
        ] {
            assert!(a.lan_verify(&bc, &na, &nb, &bad).is_err());
            assert!(a.lan_ready(&bc, &na, &nb, &bad).is_err());
            assert!(a.lan_verify_ready(&bc, &na, &nb, &bad, &rb).is_err());
            assert!(a.lan_verify_ready(&bc, &na, &nb, &pb, &bad).is_err());
        }

        a.lan_verify_ready(&bc, &na, &nb, &pb, &rb)?;
        Ok(())
    }

    #[test]
    fn lan_ready_requires_both_proofs_in_signer_order() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let na = nonce(15);
        let nb = nonce(16);
        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        let handshake = LanHandshake::new(&b, &ac, &nb, &na)?;
        let proofs = handshake.verified_proofs(&pa)?;
        let sender = handshake.binding.mine as usize;
        let receiver = 1 - sender;

        assert_eq!(proofs[sender], decode::<64>(&pb)?);
        assert_eq!(proofs[receiver], decode::<64>(&pa)?);

        let mut reversed = proofs;
        reversed.swap(0, 1);
        let mut changed_sender = proofs;
        changed_sender[sender][0] ^= 1;
        let mut changed_receiver = proofs;
        changed_receiver[receiver][0] ^= 1;

        for incorrect in [reversed, changed_sender, changed_receiver] {
            let signature = hex(&handshake.sign_local(Some(&incorrect))?);
            assert!(a.lan_verify_ready(&bc, &na, &nb, &pb, &signature).is_err());
        }

        let correct = b.lan_ready(&ac, &nb, &na, &pa)?;
        a.lan_verify_ready(&bc, &na, &nb, &pb, &correct)?;
        Ok(())
    }

    #[test]
    fn lan_signatures_and_event_signatures_are_separate() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let na = nonce(17);
        let nb = nonce(18);
        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        let ra = a.lan_ready(&bc, &na, &nb, &pb)?;

        let event = a.sign(
            &bc,
            Body {
                pair: pair(&ac, &bc)?,
                author: ac.clone(),
                slot: "0123456789abcdef0123456789abcdef".into(),
                parent: String::new(),
                kind: "sum".into(),
                text: "13 + -2".into(),
            },
        )?;

        verify(&ac, &bc, &event)?;
        assert!(b.lan_verify(&ac, &nb, &na, &event.signature).is_err());
        assert!(b.lan_ready(&ac, &nb, &na, &event.signature).is_err());
        assert!(
            b.lan_verify_ready(&ac, &nb, &na, &pa, &event.signature)
                .is_err()
        );

        for signature in [pa, ra] {
            let mut changed = event.clone();
            changed.signature = signature;
            assert!(verify(&ac, &bc, &changed).is_err());
            assert!(a.seal(&bc, &changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn lan_reject_invalid_contacts_and_corrupted_local_keys() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        let ac = a.contact()?;
        let bc = b.contact()?;
        let na = nonce(19);
        let nb = nonce(20);
        let pa = a.lan_proof(&bc, &na, &nb)?;
        let pb = b.lan_proof(&ac, &nb, &na)?;
        let rb = b.lan_ready(&ac, &nb, &na, &pa)?;

        for bad in [
            ac.clone(),
            "0".repeat(128),
            bc[..127].to_owned(),
            format!("A{}", &bc[1..]),
            format!("{}{}", &ac[..64], &bc[64..]),
            format!("{}{}", &bc[..64], &ac[64..]),
        ] {
            assert!(a.lan_proof(&bad, &na, &nb).is_err());
            assert!(a.lan_verify(&bad, &na, &nb, &pb).is_err());
            assert!(a.lan_ready(&bad, &na, &nb, &pb).is_err());
            assert!(a.lan_verify_ready(&bad, &na, &nb, &pb, &rb).is_err());
        }

        let mut damaged_signing = a.clone();
        damaged_signing.signing[0] ^= 1;
        let mut damaged_exchange = a.clone();
        // Change a byte that affects the derived public key.
        damaged_exchange.exchange[8] ^= 1;
        let mut damaged_contact = a.clone();
        damaged_contact.public = bc.clone();

        for damaged in [damaged_signing, damaged_exchange, damaged_contact] {
            assert!(damaged.lan_proof(&bc, &na, &nb).is_err());
            assert!(damaged.lan_verify(&bc, &na, &nb, &pb).is_err());
            assert!(damaged.lan_ready(&bc, &na, &nb, &pb).is_err());
            assert!(damaged.lan_verify_ready(&bc, &na, &nb, &pb, &rb).is_err());
        }
        Ok(())
    }
}
