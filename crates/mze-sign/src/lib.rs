//! leanSPHINCS signing for `HashSigAccount` (`contracts/src/HashSigAccount.sol`).
//!
//! Signing is `leansphincs` (symbolicsoft/leansphincs-rs, pinned in the workspace), a Rust
//! implementation of `ethereum/lean-sphincs`; this crate only frames its inputs and outputs:
//!
//! ```text
//! public key         P[18] || root[18]                          36 bytes
//! message            m0[32] || tag[4]                           36 bytes
//! account signature  P || root || leanSPHINCS signature[5646]   5,682 bytes
//! ```
//!
//! The tag says what is signed ([`Tag`]): a user operation, a hash for ERC-1271, or a relayed batch
//! of calls. The account stores `keccak256(P || root)`; the SDK's `signerKey` computes it.
//!
//! A seed can come from a passkey: [`seed_from_prf`] turns the passkey's WebAuthn PRF output for
//! [`prf_salt`] into the seed of key number `index`.

use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

pub use leansphincs::{
    Error, MESSAGE_LEN, PUBLIC_KEY_LEN, Profile, SEED_LEN, SIGNATURE_LEN, SigningKey,
};

/// Bytes of an account signature (`userOp.signature`, `isValidSignature`, `executeWithSig`).
pub const ACCOUNT_SIGNATURE_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN;

const _: () = assert!(SEED_LEN == 32 && MESSAGE_LEN == 36);

/// What a signature authorizes: the last 4 bytes of the message (`HashSigAccount.TAG_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Tag {
    /// `m0` is the ERC-4337 user operation hash.
    UserOp = 0,
    /// `m0` is [`signed_hash_m0`], for `isValidSignature`.
    SignedHash = 1,
    /// `m0` is [`execute_m0`], for `executeWithSig`.
    Execute = 2,
}

/// The 36-byte message `m0 || tag`.
#[must_use]
pub fn message(m0: &[u8; 32], tag: Tag) -> [u8; MESSAGE_LEN] {
    let mut m = [0; MESSAGE_LEN];
    m[..32].copy_from_slice(m0);
    m[32..].copy_from_slice(&(tag as u32).to_be_bytes());
    m
}

/// The 36-byte message an account key signs for the user operation hashing to `user_op_hash`.
#[must_use]
pub fn user_op_message(user_op_hash: &[u8; 32]) -> [u8; MESSAGE_LEN] {
    message(user_op_hash, Tag::UserOp)
}

/// The account signature of `m0 || tag`.
///
/// # Errors
///
/// Fails only if the signer's internal search is exhausted (probability negligible).
pub fn sign(key: &SigningKey, m0: &[u8; 32], tag: Tag) -> Result<Vec<u8>, Error> {
    let sig = key.sign(&message(m0, tag))?;
    let mut out = Vec::with_capacity(ACCOUNT_SIGNATURE_LEN);
    out.extend_from_slice(&key.verifying_key().to_bytes());
    out.extend_from_slice(&sig);
    Ok(out)
}

/// `userOp.signature` for the user operation hashing to `user_op_hash`.
///
/// # Errors
///
/// As [`sign`].
pub fn sign_user_op(key: &SigningKey, user_op_hash: &[u8; 32]) -> Result<Vec<u8>, Error> {
    sign(key, user_op_hash, Tag::UserOp)
}

// ------------------------------------------------------------------ ERC-1271 and relayed calls

/// One call of `executeWithSig`: `HashSigAccount.Call`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub target: [u8; 20],
    /// Big-endian `uint256`.
    pub value: [u8; 32],
    pub data: Vec<u8>,
}

#[must_use]
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0; 32];
    k.finalize(&mut out);
    out
}

fn word_u64(x: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

/// `abi.encode(calls)` for a `Call[]`.
#[must_use]
pub fn encode_calls(calls: &[Call]) -> Vec<u8> {
    let tuples: Vec<Vec<u8>> = calls
        .iter()
        .map(|c| {
            let mut t = Vec::new();
            t.extend(word_addr(&c.target));
            t.extend(c.value);
            t.extend(word_u64(0x60));
            t.extend(word_u64(c.data.len() as u64));
            t.extend(&c.data);
            t.resize(t.len() + (32 - c.data.len() % 32) % 32, 0);
            t
        })
        .collect();
    let mut out = Vec::new();
    out.extend(word_u64(0x20));
    out.extend(word_u64(calls.len() as u64));
    let mut offset = 32 * calls.len() as u64;
    for t in &tuples {
        out.extend(word_u64(offset));
        offset += t.len() as u64;
    }
    for t in tuples {
        out.extend(t);
    }
    out
}

/// `keccak256("HashSigAccount.SignedHash(uint256 chainId,address account,bytes32 hash)")`.
#[must_use]
pub fn signed_hash_typehash() -> [u8; 32] {
    keccak256(b"HashSigAccount.SignedHash(uint256 chainId,address account,bytes32 hash)")
}

/// `keccak256("HashSigAccount.Execute(uint256 chainId,address account,bytes32 callsHash,uint256 nonce,uint256 deadline)")`.
#[must_use]
pub fn execute_typehash() -> [u8; 32] {
    keccak256(
        b"HashSigAccount.Execute(uint256 chainId,address account,bytes32 callsHash,uint256 nonce,uint256 deadline)",
    )
}

/// `HashSigAccount.signedHashMessage(hash)` on `account` at `chain_id`.
#[must_use]
pub fn signed_hash_m0(chain_id: u64, account: &[u8; 20], hash: &[u8; 32]) -> [u8; 32] {
    keccak256(
        &[
            signed_hash_typehash(),
            word_u64(chain_id),
            word_addr(account),
            *hash,
        ]
        .concat(),
    )
}

/// `HashSigAccount.executeMessage(calls, nonce, deadline)` on `account` at `chain_id`.
#[must_use]
pub fn execute_m0(
    chain_id: u64,
    account: &[u8; 20],
    calls: &[Call],
    nonce: &[u8; 32],
    deadline: u64,
) -> [u8; 32] {
    keccak256(
        &[
            execute_typehash(),
            word_u64(chain_id),
            word_addr(account),
            keccak256(&encode_calls(calls)),
            *nonce,
            word_u64(deadline),
        ]
        .concat(),
    )
}

// ------------------------------------------------------------------ keys from a passkey

/// The label whose SHA-256 is the WebAuthn PRF salt for leanSPHINCS seeds. It differs from Mera's
/// default salt, so the passkey's leanSPHINCS keys are unrelated to its Mera EVM and Solana keys.
pub const PRF_SALT_LABEL: &str = "monad-zk-email.leansphincs.prf.v1";

/// `SHA-256(PRF_SALT_LABEL)`: the 32-byte PRF salt to request from the passkey.
#[must_use]
pub fn prf_salt() -> [u8; 32] {
    Sha256::digest(PRF_SALT_LABEL.as_bytes()).into()
}

/// The seed of key `index` from a passkey's PRF output for [`prf_salt`]:
/// `SHA-256("MZES" || 00000001 || prf[32] || index[4, big-endian])`. A new index gives an unrelated
/// key, for rotation, from the same passkey.
#[must_use]
pub fn seed_from_prf(prf: &[u8; 32], index: u32) -> [u8; SEED_LEN] {
    let mut h = Sha256::new();
    h.update(b"MZES");
    h.update(1u32.to_be_bytes());
    h.update(prf);
    h.update(index.to_be_bytes());
    h.finalize().into()
}
