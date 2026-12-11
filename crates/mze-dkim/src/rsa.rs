//! RSASSA-PKCS1-v1_5 with SHA-256 (e = 65537), and the witness an AIR needs to check it.

use num_bigint::BigUint;
use num_traits::Zero;
use serde::Serialize;

use crate::dns::{EXPONENT, MODULUS_BYTES};

/// Limbs per 2048-bit integer in the statement's encoding.
pub const LIMBS: usize = 187;
pub const LIMB_BITS: u32 = 11;

/// DER prefix of a SHA-256 DigestInfo (RFC 8017 §9.2, note 1).
pub const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// The PKCS#1 v1.5 encoded message `0x00 01 FF..FF 00 || DigestInfo || digest` for a 256-byte modulus.
pub fn encoded_message(digest: &[u8; 32]) -> [u8; MODULUS_BYTES] {
    let mut em = [0xffu8; MODULUS_BYTES];
    em[0] = 0x00;
    em[1] = 0x01;
    let t = MODULUS_BYTES - 32 - SHA256_DIGEST_INFO.len();
    em[t - 1] = 0x00;
    em[t..t + SHA256_DIGEST_INFO.len()].copy_from_slice(&SHA256_DIGEST_INFO);
    em[MODULUS_BYTES - 32..].copy_from_slice(digest);
    em
}

/// Checks `signature^65537 mod n == EM(digest)`, with `signature < n` and exactly 256 bytes.
///
/// `signature < n` is RFC 8017's RSAVP1 range check, kept here as input hygiene. The circuit does
/// not need it: it proves only the congruence, and the nullifier does not depend on the signature.
pub fn verify(n: &BigUint, signature: &[u8], digest: &[u8; 32]) -> bool {
    if signature.len() != MODULUS_BYTES {
        return false;
    }
    let s = BigUint::from_bytes_be(signature);
    if &s >= n {
        return false;
    }
    s.modpow(&BigUint::from(EXPONENT), n) == BigUint::from_bytes_be(&encoded_message(digest))
}

/// 187 limbs of 11 bits, least significant first. Requires `x < 2^2057`.
pub fn limbs(x: &BigUint) -> Vec<u32> {
    assert!(x.bits() <= (LIMBS as u64) * LIMB_BITS as u64);
    (0..LIMBS)
        .map(|i| {
            let mut v = 0u32;
            for j in 0..LIMB_BITS {
                if x.bit(i as u64 * LIMB_BITS as u64 + j as u64) {
                    v |= 1 << j;
                }
            }
            v
        })
        .collect()
}

pub fn from_limbs(l: &[u32]) -> BigUint {
    l.iter().rev().fold(BigUint::zero(), |acc, &v| {
        (acc << LIMB_BITS) + BigUint::from(v)
    })
}

/// One modular multiplication `a * b = q * n + r` with `r < n`.
#[derive(Clone, Debug, Serialize)]
pub struct MulModStep {
    pub a: Vec<u32>,
    pub b: Vec<u32>,
    pub q: Vec<u32>,
    pub r: Vec<u32>,
}

/// `signature^65537 mod n` as 16 squarings and one multiplication by the signature.
/// The last step's `r` is the encoded message.
pub fn modexp_witness(n: &BigUint, signature: &BigUint) -> Vec<MulModStep> {
    let mut steps = Vec::with_capacity(17);
    let mut acc = signature.clone();
    let mut step = |a: &BigUint, b: &BigUint| {
        let p = a * b;
        let (q, r) = (&p / n, &p % n);
        steps.push(MulModStep {
            a: limbs(a),
            b: limbs(b),
            q: limbs(&q),
            r: limbs(&r),
        });
        r
    };
    for _ in 0..16 {
        let a = acc.clone();
        acc = step(&a, &a);
    }
    step(&acc, signature);
    steps
}
