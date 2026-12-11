//! Public inputs, layout v2 of `monad-zk-email` (`docs/public-inputs.md`): 279 canonical elements.
//!
//! | offset | count | field |
//! |---:|---:|---|
//! | 0 | 187 | RSA modulus, 11-bit limbs, least significant first |
//! | 187 | 1 | domain length (1..63) |
//! | 188 | 21 | domain bytes, 3 per element, big-endian, zero padded |
//! | 209 | 1 | selector length |
//! | 210 | 21 | selector bytes |
//! | 231 | 16 | email commitment, SHA-256, 16-bit limbs, most significant first |
//! | 247 | 16 | SHA-256 of the Subject value, 16-bit limbs |
//! | 263 | 16 | nullifier, SHA-256, 16-bit limbs |

use monad_pq_prover::aux_stark::NonCanonicalPublicInput;
use monad_pq_prover::sha256::chip;
use monad_pq_prover::{EF, F};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use super::air::{CV_DOMAIN, CV_N, CV_SELECTOR};
use super::rsa::{LIMB_BITS, LIMBS, MODULUS_BYTES};

pub const OFF_MODULUS: usize = 0;
pub const OFF_DOMAIN: usize = 187;
pub const OFF_SELECTOR: usize = 209;
pub const OFF_COMMITMENT: usize = 231;
pub const OFF_COMMAND: usize = 247;
pub const OFF_NULLIFIER: usize = 263;
pub const NUM_PUBLIC: usize = 279;
pub const MAX_NAME: usize = 63;
pub const NAME_ELEMS: usize = 21;

/// FIFO column of digest word `k` (`HP = [H3, H2, H1, H0]`, `HQ = [H7..H4]`, `(lo, hi)` each).
pub fn digest_fifo_col(k: usize) -> usize {
    if k < 4 {
        chip::HP + 2 * (3 - k)
    } else {
        chip::HQ + 2 * (7 - k)
    }
}

/// Bytes of a name field (`len`, then 21 elements), or `None` if not canonical: length 1..=63,
/// elements below `2^24`, zero beyond the length, and every name byte one of `a-z 0-9 - . _` (the
/// canonical DKIM name form of `mze-dkim` and `DkimNames`).
pub fn name_bytes(fields: &[u32]) -> Option<Vec<u8>> {
    let len = fields[0] as usize;
    if !(1..=MAX_NAME).contains(&len) {
        return None;
    }
    let mut out = Vec::with_capacity(3 * NAME_ELEMS);
    for &e in &fields[1..=NAME_ELEMS] {
        if e >= 1 << 24 {
            return None;
        }
        out.extend_from_slice(&e.to_be_bytes()[1..]);
    }
    if out[len..].iter().any(|&b| b != 0) {
        return None;
    }
    out.truncate(len);
    let canonical = |b: &u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_');
    out.iter().all(canonical).then_some(out)
}

fn pack_name(name: &[u8]) -> Vec<u32> {
    assert!((1..=MAX_NAME).contains(&name.len()));
    let mut out = vec![name.len() as u32];
    for k in 0..NAME_ELEMS {
        out.push((0..3).fold(0u32, |acc, j| {
            (acc << 8) | u32::from(*name.get(3 * k + j).unwrap_or(&0))
        }));
    }
    out
}

fn limbs16(h: &[u8; 32]) -> impl Iterator<Item = u32> + '_ {
    h.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(c[1]))
}

/// The 279 public inputs.
pub fn public_inputs(
    modulus: &[u8; MODULUS_BYTES],
    domain: &[u8],
    selector: &[u8],
    commitment: &[u8; 32],
    command_hash: &[u8; 32],
    nullifier: &[u8; 32],
) -> Vec<u32> {
    let mut out = super::rsa::limbs_of_be(modulus);
    out.extend(pack_name(domain));
    out.extend(pack_name(selector));
    out.extend(limbs16(commitment));
    out.extend(limbs16(command_hash));
    out.extend(limbs16(nullifier));
    assert_eq!(out.len(), NUM_PUBLIC);
    out
}

/// The `gamma`-degree of challenge value `i`: `N(gamma)` has `LIMBS` coefficients, and a name's
/// Horner sum, seeded with 1, one step per byte.
pub fn challenge_value_degree(i: usize) -> u64 {
    match i {
        CV_N => LIMBS as u64 - 1,
        CV_DOMAIN | CV_SELECTOR => MAX_NAME as u64,
        _ => panic!("no challenge value {i}"),
    }
}

/// `[N(gamma), RLC(domain), RLC(selector)]` with `RLC(b) = gamma^len + sum b_i gamma^(len-1-i)`,
/// rejecting exactly what `DkimChallengeValues.sol` rejects: a length other than 279, modulus limbs
/// of `2^11` or more (the RSA chip's no-wraparound bound assumes them below), a top limb other than
/// 2 or 3, an even modulus, digest limbs of `2^16` or more (the AIR pins digest words only modulo
/// `2^32`), and names that are not canonical ([`name_bytes`]).
pub fn challenge_values(pv: &[F], gamma: EF) -> Result<Vec<EF>, NonCanonicalPublicInput> {
    let v = |i: usize| pv[i].as_canonical_u32();
    if pv.len() != NUM_PUBLIC
        || (0..LIMBS).any(|j| v(OFF_MODULUS + j) >= 1 << LIMB_BITS)
        || !(2..=3).contains(&v(OFF_MODULUS + LIMBS - 1))
        || v(OFF_MODULUS) & 1 == 0
        || (OFF_COMMITMENT..NUM_PUBLIC).any(|i| v(i) >= 1 << 16)
    {
        return Err(NonCanonicalPublicInput);
    }
    let n = pv[OFF_MODULUS..OFF_MODULUS + LIMBS]
        .iter()
        .rev()
        .fold(EF::ZERO, |acc, &l| acc * gamma + l);
    let name = |off: usize| -> Result<EF, NonCanonicalPublicInput> {
        let fields: Vec<u32> = (off..=off + NAME_ELEMS).map(v).collect();
        let bytes = name_bytes(&fields).ok_or(NonCanonicalPublicInput)?;
        Ok(bytes
            .iter()
            .fold(EF::ONE, |acc, &x| acc * gamma + F::from_u32(u32::from(x))))
    };
    Ok(vec![n, name(OFF_DOMAIN)?, name(OFF_SELECTOR)?])
}
