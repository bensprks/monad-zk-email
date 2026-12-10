//! The DKIM email statement as a STARK AIR on `monad-pq-zk`'s prover: a strict DKIM header parser,
//! SHA-256 of the header and of the Subject value, an RSA-2048 PKCS#1 v1.5 signature check against
//! a public modulus (`monad_pq_prover::rsa2048`), and a SHA-256 email commitment and nullifier, in
//! one AIR. Public inputs follow layout v2 (`docs/public-inputs.md`, [`public`]); the witness comes
//! from `mze-dkim` ([`witness`]).

pub mod air;
mod aux;
pub mod fixtures;
pub mod layout;
pub mod parser;
pub mod public;
pub mod soundness;
pub use monad_pq_prover::rsa2048::arith as rsa;
#[cfg(test)]
mod tests;
pub mod trace;
pub mod witness;

pub use air::DkimAir;
pub use trace::{DkimInput, derive, main_trace};

/// Domain-separation prefixes of the commitment and nullifier preimages: ASCII tag, then the layout
/// version as a big-endian `u32`, so that the salt and digests start on SHA-256 word boundaries.
pub const PREFIX_COMMIT: [u8; 8] = *b"MZEC\0\0\0\x02";
pub const PREFIX_NULLIFIER: [u8; 8] = *b"MZEN\0\0\0\x02";
pub const SALT_BYTES: usize = 32;
pub const MAX_ADDRESS: usize = 120;
/// `PREFIX_COMMIT || salt || len || address zero-padded to 120`.
pub const COMMIT_LEN: usize = 8 + SALT_BYTES + 1 + MAX_ADDRESS;
/// `PREFIX_NULLIFIER || salt || SHA-256(H)`.
pub const NULLIFIER_LEN: usize = 8 + SALT_BYTES + 32;

/// The commitment preimage.
pub fn commitment_preimage(salt: &[u8; SALT_BYTES], address: &[u8]) -> Vec<u8> {
    preimage_c(&PREFIX_COMMIT, salt, address)
}

fn preimage_c(prefix: &[u8; 8], salt: &[u8; SALT_BYTES], address: &[u8]) -> Vec<u8> {
    assert!((1..=MAX_ADDRESS).contains(&address.len()));
    let mut m = prefix.to_vec();
    m.extend_from_slice(salt);
    m.push(address.len() as u8);
    m.extend_from_slice(address);
    m.resize(COMMIT_LEN, 0);
    m
}

/// The nullifier preimage.
pub fn nullifier_preimage(salt: &[u8; SALT_BYTES], header_digest: &[u8; 32]) -> Vec<u8> {
    preimage_n(&PREFIX_NULLIFIER, salt, header_digest)
}

fn preimage_n(prefix: &[u8; 8], salt: &[u8; SALT_BYTES], header_digest: &[u8; 32]) -> Vec<u8> {
    let mut m = prefix.to_vec();
    m.extend_from_slice(salt);
    m.extend_from_slice(header_digest);
    m
}

/// Preimage overrides for mutation tests; the default is the statement's.
#[derive(Clone, Debug)]
pub(crate) struct Preimages {
    pub prefix_commit: [u8; 8],
    pub prefix_nullifier: [u8; 8],
    pub nullifier_salt: Option<[u8; SALT_BYTES]>,
    pub commitment_address: Option<Vec<u8>>,
    pub nullifier_digest: Option<[u8; 32]>,
}

impl Default for Preimages {
    fn default() -> Self {
        Self {
            prefix_commit: PREFIX_COMMIT,
            prefix_nullifier: PREFIX_NULLIFIER,
            nullifier_salt: None,
            commitment_address: None,
            nullifier_digest: None,
        }
    }
}

impl Preimages {
    fn commitment(&self, salt: &[u8; SALT_BYTES], address: &[u8]) -> Vec<u8> {
        let address = self.commitment_address.as_deref().unwrap_or(address);
        preimage_c(&self.prefix_commit, salt, address)
    }

    fn nullifier(&self, salt: &[u8; SALT_BYTES], header_digest: &[u8; 32]) -> Vec<u8> {
        preimage_n(
            &self.prefix_nullifier,
            self.nullifier_salt.as_ref().unwrap_or(salt),
            self.nullifier_digest.as_ref().unwrap_or(header_digest),
        )
    }
}
