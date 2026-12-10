//! The statement's public values: email commitment, nullifier, Subject command and the
//! `uint32[]` public-input vector. Mirrors `contracts/src/lib/DkimPublicInputs.sol`.

use monad_pq_prover::F;
use monad_pq_prover::rescue24::{self, D, Digest, DomainTag, P_U32};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use sha2::{Digest as _, Sha256};

use crate::dns::MODULUS_BYTES;
use crate::{Error, Result, rsa};

pub const MAX_NAME_BYTES: usize = 63;
pub const NAME_ELEMS: usize = 21;
/// Longest From address the commitment absorbs (5 blocks of 24 bytes).
pub const MAX_ADDRESS_BYTES: usize = 120;
const BLOCK_BYTES: usize = 24;
const ADDRESS_BLOCKS: usize = MAX_ADDRESS_BYTES / BLOCK_BYTES;
const SIGNATURE_BLOCKS: usize = MODULUS_BYTES.div_ceil(BLOCK_BYTES);

pub const OFF_MODULUS: usize = 0;
pub const OFF_DOMAIN_LEN: usize = 187;
pub const OFF_SELECTOR_LEN: usize = 209;
pub const OFF_COMMITMENT: usize = 231;
pub const OFF_COMMAND_HASH: usize = 239;
pub const OFF_NULLIFIER: usize = 255;
pub const COUNT: usize = 263;

/// Rescue-24 capacity domain tags ("EMC" commitment, "EMN" nullifier).
pub const TAG_COMMIT_LEN: DomainTag = DomainTag::from_const(0x454d_4301);
pub const TAG_COMMIT_ABSORB: DomainTag = DomainTag::from_const(0x454d_4302);
pub const TAG_NULLIFIER_INIT: DomainTag = DomainTag::from_const(0x454d_4e01);
pub const TAG_NULLIFIER_ABSORB: DomainTag = DomainTag::from_const(0x454d_4e02);

/// Packs up to 24 bytes as 8 big-endian 3-byte field elements, zero padded.
fn block(bytes: &[u8]) -> Digest {
    debug_assert!(bytes.len() <= BLOCK_BYTES);
    core::array::from_fn(|k| {
        let v = (0..3).fold(0u32, |acc, j| {
            (acc << 8) | *bytes.get(3 * k + j).unwrap_or(&0) as u32
        });
        F::from_u32(v)
    })
}

/// A salt from 32 random bytes: each big-endian 4-byte lane reduced mod p (about 248 bits).
pub fn salt_from_bytes(seed: [u8; 32]) -> Digest {
    core::array::from_fn(|i| {
        F::from_u32(u32::from_be_bytes(seed[4 * i..4 * i + 4].try_into().unwrap()) % P_U32)
    })
}

/// `EmailCommit(salt, address)`: the address (lowercased) is absorbed as 5 fixed blocks of 24 bytes.
///
/// ```text
/// h = C(salt, [len, 0, ..., 0], TAG_COMMIT_LEN)
/// h = C(h, block_i, TAG_COMMIT_ABSORB)   for i in 0..5
/// ```
pub fn email_commitment(salt: &Digest, address: &str) -> Result<Digest> {
    let addr = address.to_ascii_lowercase();
    let bytes = addr.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ADDRESS_BYTES {
        return Err(Error::Statement("address length"));
    }
    let mut len_block = [F::ZERO; D];
    len_block[0] = F::from_u32(bytes.len() as u32);
    let mut h = rescue24::compress(salt, &len_block, TAG_COMMIT_LEN);
    let mut padded = [0u8; MAX_ADDRESS_BYTES];
    padded[..bytes.len()].copy_from_slice(bytes);
    for i in 0..ADDRESS_BLOCKS {
        h = rescue24::compress(
            &h,
            &block(&padded[i * BLOCK_BYTES..(i + 1) * BLOCK_BYTES]),
            TAG_COMMIT_ABSORB,
        );
    }
    Ok(h)
}

/// `EmailNullifier(salt, signature)`: the 256-byte RSA signature, zero padded to 11 blocks of 24 bytes.
///
/// ```text
/// h = C(salt, 0, TAG_NULLIFIER_INIT)
/// h = C(h, block_i, TAG_NULLIFIER_ABSORB)   for i in 0..11
/// ```
pub fn nullifier(salt: &Digest, signature: &[u8; MODULUS_BYTES]) -> Digest {
    let mut h = rescue24::compress(salt, &[F::ZERO; D], TAG_NULLIFIER_INIT);
    let mut padded = [0u8; SIGNATURE_BLOCKS * BLOCK_BYTES];
    padded[..MODULUS_BYTES].copy_from_slice(signature);
    for i in 0..SIGNATURE_BLOCKS {
        h = rescue24::compress(
            &h,
            &block(&padded[i * BLOCK_BYTES..(i + 1) * BLOCK_BYTES]),
            TAG_NULLIFIER_ABSORB,
        );
    }
    h
}

/// Fields bound by the Subject command.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Command {
    #[serde(with = "hex_bytes")]
    pub new_key: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub account: [u8; 20],
    pub chain_id: u64,
    pub nonce: u64,
    pub expiry: u64,
    #[serde(with = "hex_bytes")]
    pub module: [u8; 20],
}

impl Command {
    /// The exact Subject text (after relaxed canonicalization).
    pub fn text(&self) -> String {
        format!(
            "monad-zk-email: set key 0x{} for account 0x{} on chain {} nonce {} expires {} via 0x{}",
            hex::encode(self.new_key),
            hex::encode(self.account),
            self.chain_id,
            self.nonce,
            self.expiry,
            hex::encode(self.module)
        )
    }

    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.text().as_bytes()).into()
    }

    /// Parses a relaxed Subject value. Succeeds only if re-rendering gives the same bytes.
    pub fn parse(subject: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(subject).ok()?;
        let w: Vec<&str> = s.split(' ').collect();
        let fixed = [
            (0, "monad-zk-email:"),
            (1, "set"),
            (2, "key"),
            (4, "for"),
            (5, "account"),
            (7, "on"),
            (8, "chain"),
            (10, "nonce"),
            (12, "expires"),
            (14, "via"),
        ];
        if w.len() != 16 || fixed.iter().any(|&(i, t)| w[i] != t) {
            return None;
        }
        let hex_n = |x: &str| -> Option<Vec<u8>> { hex::decode(x.strip_prefix("0x")?).ok() };
        let cmd = Self {
            new_key: hex_n(w[3])?.try_into().ok()?,
            account: hex_n(w[6])?.try_into().ok()?,
            chain_id: w[9].parse().ok()?,
            nonce: w[11].parse().ok()?,
            expiry: w[13].parse().ok()?,
            module: hex_n(w[15])?.try_into().ok()?,
        };
        (cmd.text().as_bytes() == subject).then_some(cmd)
    }
}

/// Public values of one statement instance.
#[derive(Clone, Debug)]
pub struct Statement {
    pub modulus: [u8; MODULUS_BYTES],
    pub domain: String,
    pub selector: String,
    pub commitment: Digest,
    pub command_hash: [u8; 32],
    pub nullifier: Digest,
}

fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' || b == b'_'
        });
    if ok {
        Ok(())
    } else {
        Err(Error::Statement("DKIM name is not canonical"))
    }
}

impl Statement {
    /// The 263-element public-input vector (layout v1).
    pub fn public_inputs(&self) -> Result<Vec<u32>> {
        check_name(&self.domain)?;
        check_name(&self.selector)?;
        let mut out = Vec::with_capacity(COUNT);
        out.extend(rsa::limbs(&num_bigint::BigUint::from_bytes_be(
            &self.modulus,
        )));
        for name in [&self.domain, &self.selector] {
            let b = name.as_bytes();
            out.push(b.len() as u32);
            for k in 0..NAME_ELEMS {
                out.push((0..3).fold(0u32, |acc, j| {
                    (acc << 8) | *b.get(3 * k + j).unwrap_or(&0) as u32
                }));
            }
        }
        out.extend(self.commitment.iter().map(|x| x.as_canonical_u32()));
        out.extend(
            self.command_hash
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32),
        );
        out.extend(self.nullifier.iter().map(|x| x.as_canonical_u32()));
        debug_assert_eq!(out.len(), COUNT);
        Ok(out)
    }
}

/// `bytes32` form of a digest, as the contracts store it.
pub fn digest_hex(d: &Digest) -> String {
    format!("0x{}", hex::encode(rescue24::encode_digest(d)))
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(v)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom)?;
        v.try_into().map_err(|_| serde::de::Error::custom("length"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_roundtrip() {
        let c = Command {
            new_key: [0xab; 32],
            account: [0x11; 20],
            chain_id: 143,
            nonce: 7,
            expiry: 1_900_000_000,
            module: [0x22; 20],
        };
        assert_eq!(Command::parse(c.text().as_bytes()), Some(c.clone()));
        assert_eq!(
            Command::parse(c.text().replace("nonce 7", "nonce 07").as_bytes()),
            None
        );
        assert_eq!(Command::parse(format!("Re: {}", c.text()).as_bytes()), None);
    }

    #[test]
    fn commitment_depends_on_salt_and_lowercases() {
        let s1 = salt_from_bytes([1; 32]);
        let s2 = salt_from_bytes([2; 32]);
        let a = email_commitment(&s1, "Alice@Example.com").unwrap();
        assert_eq!(a, email_commitment(&s1, "alice@example.com").unwrap());
        assert_ne!(a, email_commitment(&s2, "alice@example.com").unwrap());
        assert_ne!(a, email_commitment(&s1, "alice@example.co").unwrap());
        assert!(email_commitment(&s1, &"a".repeat(121)).is_err());
    }
}
