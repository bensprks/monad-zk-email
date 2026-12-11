//! Test emails signed by `monad-zk-email`'s `mze-dkim` with its seeded test-only key, and the
//! public inputs `mze-dkim` computed for them (`examples/dkim-email/fixtures/README.md`).

use super::rsa::MODULUS_BYTES;
use super::{DkimInput, public};

/// One fixture: `u32 len || H || signature || modulus || salt (32 B) || 279 public inputs`,
/// written from `mze-dkim`'s witness (`examples/dkim-email/fixtures/README.md`).
pub struct Fixture {
    pub input: DkimInput,
    pub public_inputs: Vec<u32>,
}

pub fn fixture(bytes: &[u8]) -> Fixture {
    let u32_at = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
    let len = u32_at(0) as usize;
    let mut o = 4;
    let header = bytes[o..o + len].to_vec();
    o += len;
    let signature: [u8; MODULUS_BYTES] = bytes[o..o + 256].try_into().unwrap();
    o += 256;
    let modulus: [u8; MODULUS_BYTES] = bytes[o..o + 256].try_into().unwrap();
    o += 256;
    let salt = bytes[o..o + 32].try_into().unwrap();
    o += 32;
    let public_inputs = (0..public::NUM_PUBLIC).map(|i| u32_at(o + 4 * i)).collect();
    assert_eq!(o + 4 * public::NUM_PUBLIC, bytes.len());
    Fixture {
        input: DkimInput {
            header,
            signature,
            modulus,
            salt,
        },
        public_inputs,
    }
}

pub const FIXTURES: [(&str, &[u8]); 3] = [
    (
        "angle_relaxed",
        include_bytes!("../fixtures/angle_relaxed.bin"),
    ),
    (
        "bare_relaxed_simple",
        include_bytes!("../fixtures/bare_relaxed_simple.bin"),
    ),
    ("long_header", include_bytes!("../fixtures/long_header.bin")),
];
