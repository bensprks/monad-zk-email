//! The AIR's input from `mze-dkim`'s verified witness, and the test statements both crates share.

use mze_dkim::witness::{self, DkimWitness};
use num_bigint::BigUint;

use super::rsa::{LIMB_BITS, LIMBS, MODULUS_BYTES};
use super::{DkimInput, SALT_BYTES};

/// The AIR's input for `w`, built with `salt`.
pub fn input(w: &DkimWitness, salt: &[u8; SALT_BYTES]) -> Result<DkimInput, String> {
    Ok(DkimInput {
        header: w.header_input.clone(),
        signature: limbs_to_bytes(&w.signature_limbs)?,
        modulus: limbs_to_bytes(&w.modulus_limbs)?,
        salt: *salt,
    })
}

/// 187 limbs of 11 bits, least significant first, as 256 big-endian bytes.
fn limbs_to_bytes(limbs: &[u32]) -> Result<[u8; MODULUS_BYTES], String> {
    if limbs.len() != LIMBS || limbs.iter().any(|&l| l >> LIMB_BITS != 0) {
        return Err("expected 187 limbs below 2^11".into());
    }
    let n = limbs
        .iter()
        .rev()
        .fold(BigUint::ZERO, |acc, &l| (acc << LIMB_BITS) + l);
    let b = n.to_bytes_be();
    if b.len() > MODULUS_BYTES {
        return Err("value exceeds 2048 bits".into());
    }
    let mut out = [0u8; MODULUS_BYTES];
    out[MODULUS_BYTES - b.len()..].copy_from_slice(&b);
    Ok(out)
}

/// The test key's DNS record, published at `s2026._domainkey.example.com` (test only).
pub const TEST_KEY_RECORD: &str = include_str!("../../mze-dkim/tests/fixtures/test-key.dns.txt");
/// The salt of the test statements.
pub const TEST_SALT: [u8; SALT_BYTES] = [7; SALT_BYTES];
/// `mze-dkim`'s test emails, in the order of `contracts/test/fixtures/dkim-statement*.json`.
pub const TEST_EMAILS: [(&str, &[u8]); 2] = [
    (
        "dkim-statement",
        include_bytes!("../../mze-dkim/tests/fixtures/dkim-statement.eml"),
    ),
    (
        "dkim-statement-quoted",
        include_bytes!("../../mze-dkim/tests/fixtures/dkim-statement-quoted.eml"),
    ),
];

/// `mze-dkim`'s witness for test email `i` under the test key and salt.
pub fn test_witness(i: usize) -> DkimWitness {
    let (name, eml) = TEST_EMAILS[i];
    test_key_witness(eml).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// `mze-dkim`'s witness for `eml`, signed by the test key of `s2026._domainkey.example.com`, with
/// the test salt.
pub fn test_key_witness(eml: &[u8]) -> Result<DkimWitness, mze_dkim::Error> {
    witness::build(
        eml,
        TEST_KEY_RECORD.trim(),
        "example.com",
        "s2026",
        &TEST_SALT,
    )
}
