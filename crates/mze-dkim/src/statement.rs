//! The statement's public values: email commitment, nullifier, Subject command and the
//! `uint32[]` public-input vector. Mirrors `contracts/src/lib/DkimPublicInputs.sol`.

use sha2::{Digest as _, Sha256};

use crate::dns::MODULUS_BYTES;
use crate::{Error, Result, rsa};

pub const MAX_NAME_BYTES: usize = 63;
pub const NAME_ELEMS: usize = 21;
/// Longest From address the commitment absorbs.
pub const MAX_ADDRESS_BYTES: usize = crate::mail::MAX_ADDRESS_BYTES;
/// SHA-256 blocks the circuit has for the Subject value `S` and the signed headers `H` together.
pub const SUBJECT_AND_HEADER_BLOCKS: usize = 40;
/// Longest Subject value that fits in 4 SHA-256 blocks. Every command with chain id, nonce and
/// expiry of 29 decimal digits in total or fewer is this short (the fixed text is 218 bytes).
pub const MAX_SUBJECT_BYTES_4_BLOCKS: usize = 4 * 64 - 9;
/// Largest `H` for a Subject of at most 4 blocks: 36 blocks.
pub const MAX_HEADER_BYTES: usize = max_header_bytes(MAX_SUBJECT_BYTES_4_BLOCKS);

/// SHA-256 compression blocks for a message of `len` bytes (padding needs at least 9 bytes).
pub const fn sha256_blocks(len: usize) -> usize {
    (len + 9).div_ceil(64)
}

/// Largest `H` the circuit accepts next to a Subject value of `subject_len` bytes.
pub const fn max_header_bytes(subject_len: usize) -> usize {
    let s = sha256_blocks(subject_len);
    if s >= SUBJECT_AND_HEADER_BLOCKS {
        0
    } else {
        (SUBJECT_AND_HEADER_BLOCKS - s) * 64 - 9
    }
}

pub const OFF_MODULUS: usize = 0;
pub const OFF_DOMAIN_LEN: usize = 187;
pub const OFF_SELECTOR_LEN: usize = 209;
pub const OFF_COMMITMENT: usize = 231;
pub const OFF_COMMAND_HASH: usize = 247;
pub const OFF_NULLIFIER: usize = 263;
pub const COUNT: usize = 279;

/// Version, written as a 4-byte big-endian word after each prefix so that the salt and header
/// digest start on 32-bit word boundaries of the SHA-256 message schedule.
pub const VERSION: u32 = 2;
/// Commitment prefix, ASCII "MZEC".
pub const PREFIX_COMMIT: [u8; 4] = *b"MZEC";
/// Nullifier prefix, ASCII "MZEN".
pub const PREFIX_NULLIFIER: [u8; 4] = *b"MZEN";

pub type Salt = [u8; 32];

/// `EmailCommit(salt, address)` over a fixed 161-byte preimage (3 SHA-256 blocks):
///
/// ```text
/// SHA-256("MZEC" || 00000002 || salt[32] || len[1] || lowercase(address) zero padded to 120)
/// ```
pub fn email_commitment(salt: &Salt, address: &str) -> Result<[u8; 32]> {
    let addr = address.to_ascii_lowercase();
    let bytes = addr.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ADDRESS_BYTES {
        return Err(Error::Statement("address length"));
    }
    let mut padded = [0u8; MAX_ADDRESS_BYTES];
    padded[..bytes.len()].copy_from_slice(bytes);
    Ok(Sha256::new()
        .chain_update(PREFIX_COMMIT)
        .chain_update(VERSION.to_be_bytes())
        .chain_update(salt)
        .chain_update([bytes.len() as u8])
        .chain_update(padded)
        .finalize()
        .into())
}

/// `EmailNullifier(salt, SHA-256(H))` over a fixed 72-byte preimage (2 SHA-256 blocks):
///
/// ```text
/// SHA-256("MZEN" || 00000002 || salt[32] || SHA-256(H))
/// ```
///
/// `SHA-256(H)` is the digest the RSA signature signs. PKCS#1 v1.5 is deterministic and `H`
/// contains `d=`, `s=` and `bh=`, so one signed header set gives one nullifier per salt.
pub fn nullifier(salt: &Salt, header_digest: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(PREFIX_NULLIFIER)
        .chain_update(VERSION.to_be_bytes())
        .chain_update(salt)
        .chain_update(header_digest)
        .finalize()
        .into()
}

/// A digest as 16 limbs of 16 bits: limb `i` is big-endian `bytes[2i..2i+2]`.
pub fn hash_limbs(h: &[u8; 32]) -> impl Iterator<Item = u32> + '_ {
    h.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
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
    pub commitment: [u8; 32],
    pub command_hash: [u8; 32],
    pub nullifier: [u8; 32],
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
    /// The 279-element public-input vector (layout v2).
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
        out.extend(hash_limbs(&self.commitment));
        out.extend(hash_limbs(&self.command_hash));
        out.extend(hash_limbs(&self.nullifier));
        debug_assert_eq!(out.len(), COUNT);
        Ok(out)
    }
}

/// `bytes32` form of a digest, as the contracts store it.
pub fn digest_hex(d: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(d))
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
        let (s1, s2) = ([1; 32], [2; 32]);
        let a = email_commitment(&s1, "Alice@Example.com").unwrap();
        assert_eq!(a, email_commitment(&s1, "alice@example.com").unwrap());
        assert_ne!(a, email_commitment(&s2, "alice@example.com").unwrap());
        assert_ne!(a, email_commitment(&s1, "alice@example.co").unwrap());
        assert!(email_commitment(&s1, &"a".repeat(121)).is_err());
        assert!(email_commitment(&s1, "").is_err());
    }

    #[test]
    fn preimages_fill_the_documented_blocks() {
        assert_eq!(sha256_blocks(4 + 4 + 32 + 1 + MAX_ADDRESS_BYTES), 3);
        assert_eq!(sha256_blocks(4 + 4 + 32 + 32), 2);
        assert_eq!(sha256_blocks(55), 1);
        assert_eq!(sha256_blocks(56), 2);
        assert_eq!(MAX_HEADER_BYTES, 2295);
        assert_eq!(max_header_bytes(55), 2487);
        assert_eq!(max_header_bytes(64 * 40), 0);
        // Fixed command text is 218 bytes; typical chain id, nonce and expiry keep it in 4 blocks.
        let c = Command {
            new_key: [0; 32],
            account: [0; 20],
            chain_id: 143,
            nonce: 1,
            expiry: 1_900_000_000,
            module: [0; 20],
        };
        assert_eq!(c.text().len(), 218 + 3 + 1 + 10);
        assert!(c.text().len() <= MAX_SUBJECT_BYTES_4_BLOCKS);
    }

    #[test]
    fn commitment_and_nullifier_are_domain_separated() {
        let salt = [9; 32];
        let c = email_commitment(&salt, "a@b").unwrap();
        let n = nullifier(&salt, &[0; 32]);
        assert_ne!(c, n);
        let mut expected = Sha256::new();
        expected.update(b"MZEN\x00\x00\x00\x02");
        expected.update(salt);
        expected.update([0u8; 32]);
        assert_eq!(n, <[u8; 32]>::from(expected.finalize()));
    }

    #[test]
    fn limbs_are_msb_first() {
        let mut h = [0u8; 32];
        h[0] = 0x12;
        h[1] = 0x34;
        h[31] = 0xff;
        let l: Vec<u32> = hash_limbs(&h).collect();
        assert_eq!(l.len(), 16);
        assert_eq!(l[0], 0x1234);
        assert_eq!(l[15], 0x00ff);
    }
}
