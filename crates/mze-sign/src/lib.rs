//! leanSPHINCS signing for `HashSigAccount` (`contracts/src/HashSigAccount.sol`).
//!
//! Signing is `leansphincs` (symbolicsoft/leansphincs-rs, pinned in the workspace), a Rust
//! implementation of `ethereum/lean-sphincs`; this crate only frames its inputs and outputs:
//!
//! ```text
//! public key         P[18] || root[18]                          36 bytes
//! message            userOpHash[32] || 00000000                 36 bytes
//! account signature  P || root || leanSPHINCS signature[5646]   5,682 bytes (`userOp.signature`)
//! ```
//!
//! The account stores `keccak256(P || root)`; the SDK's `signerKey` computes it.

pub use leansphincs::{
    Error, MESSAGE_LEN, PUBLIC_KEY_LEN, Profile, SEED_LEN, SIGNATURE_LEN, SigningKey,
};

/// Bytes of `userOp.signature`.
pub const ACCOUNT_SIGNATURE_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN;

/// The 36-byte message an account key signs for the user operation hashing to `user_op_hash`.
#[must_use]
pub fn user_op_message(user_op_hash: &[u8; 32]) -> [u8; MESSAGE_LEN] {
    let mut m = [0; MESSAGE_LEN];
    m[..32].copy_from_slice(user_op_hash);
    m
}

/// `userOp.signature` for the user operation hashing to `user_op_hash`.
///
/// # Errors
///
/// Fails only if the signer's internal search is exhausted (probability negligible).
pub fn sign_user_op(key: &SigningKey, user_op_hash: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let sig = key.sign(&user_op_message(user_op_hash))?;
    let mut out = Vec::with_capacity(ACCOUNT_SIGNATURE_LEN);
    out.extend_from_slice(&key.verifying_key().to_bytes());
    out.extend_from_slice(&sig);
    Ok(out)
}
