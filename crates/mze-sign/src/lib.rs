//! leanSPHINCS signing for `HashSigAccount` (`contracts/src/HashSigAccount.sol`).
//!
//! Signing is `leansphincs` (symbolicsoft/leansphincs-rs, pinned in the workspace), a Rust
//! implementation of `ethereum/lean-sphincs`; this crate only frames its inputs and outputs:
//!
//! ```text
//! public key         P[18] || root[18]                                  36 bytes
//! message            hash[32] || 00000000                               36 bytes
//! signerKey          keccak256(P || root)                               32 bytes
//! account signature  verifier[20] = 0 || uint16(36) || P || root || sig[5646]   5,704 bytes
//! ```
//!
//! The account stores `signerKey`, a commitment to a signature scheme and a public key: verifier
//! zero is the built-in leanSPHINCS check, and any other verifier is an ERC-7913 contract, with
//! `signerKey = keccak256(abi.encode(verifier, keccak256(publicKey)))` ([`external_signer_key`]).
//! The signature carries both ([`frame`]). The signed hash is the ERC-4337 user operation hash, or
//! for ERC-1271 an ERC-7739 digest ([`personal_sign_digest`], [`typed_data_sign_digest`]) that binds
//! the account, so one signature cannot be replayed on another account or as a user operation.
//! Calls go through ERC-7821 `execute` ([`encode_execute`]).
//!
//! A seed can come from a passkey: [`seed_from_prf`] turns the passkey's WebAuthn PRF output for
//! [`prf_salt`] into the seed of key number `index`.

use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

pub use leansphincs::{
    Error, MESSAGE_LEN, PUBLIC_KEY_LEN, Profile, SEED_LEN, SIGNATURE_LEN, SigningKey,
};

/// Bytes of an account signature with the built-in scheme (`userOp.signature`, or the signature
/// inside an ERC-7739 one).
pub const ACCOUNT_SIGNATURE_LEN: usize = 22 + PUBLIC_KEY_LEN + SIGNATURE_LEN;

const _: () = assert!(SEED_LEN == 32 && MESSAGE_LEN == 36);

/// The 36-byte message for a 32-byte hash: `hash || 00000000`.
#[must_use]
pub fn message(hash: &[u8; 32]) -> [u8; MESSAGE_LEN] {
    let mut m = [0; MESSAGE_LEN];
    m[..32].copy_from_slice(hash);
    m
}

/// An account signature: `verifier[20] || uint16 keyLength || public_key || sig`. Verifier zero is
/// the account's built-in leanSPHINCS check.
///
/// # Panics
///
/// If `public_key` is longer than 65,535 bytes.
#[must_use]
pub fn frame(verifier: &[u8; 20], public_key: &[u8], sig: &[u8]) -> Vec<u8> {
    let len = u16::try_from(public_key.len()).expect("public key under 64 KiB");
    [verifier.as_slice(), &len.to_be_bytes(), public_key, sig].concat()
}

/// `signerKey` of a leanSPHINCS public key under the built-in scheme: `keccak256(P || root)`.
#[must_use]
pub fn signer_key(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; 32] {
    keccak256(public_key)
}

/// `signerKey` of a public key under an ERC-7913 verifier:
/// `keccak256(abi.encode(verifier, keccak256(public_key)))`.
#[must_use]
pub fn external_signer_key(verifier: &[u8; 20], public_key: &[u8]) -> [u8; 32] {
    keccak256(&[word_addr(verifier), keccak256(public_key)].concat())
}

/// The account signature of `hash` under the built-in scheme.
///
/// # Errors
///
/// Fails only if the signer's internal search is exhausted (probability negligible).
pub fn sign(key: &SigningKey, hash: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let sig = key.sign(&message(hash))?;
    Ok(frame(&[0; 20], &key.verifying_key().to_bytes(), &sig))
}

/// `userOp.signature` for the user operation hashing to `user_op_hash`.
///
/// # Errors
///
/// As [`sign`].
pub fn sign_user_op(key: &SigningKey, user_op_hash: &[u8; 32]) -> Result<Vec<u8>, Error> {
    sign(key, user_op_hash)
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

fn pad32(v: &mut Vec<u8>) {
    v.resize(v.len().div_ceil(32) * 32, 0);
}

// ------------------------------------------------------------------ calls (ERC-7821)

/// One call: ERC-7579 `Execution`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub target: [u8; 20],
    /// Big-endian `uint256`.
    pub value: [u8; 32],
    pub data: Vec<u8>,
}

/// `abi.encode(calls)` for an `Execution[]`.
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
            pad32(&mut t);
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

/// ERC-7821 batch mode: call type `0x01`, no opData.
pub const BATCH_MODE: [u8; 32] = {
    let mut m = [0; 32];
    m[0] = 1;
    m
};

/// The account's calldata to run `calls` in order: `execute(BATCH_MODE, abi.encode(calls))`, the
/// `callData` of a user operation.
#[must_use]
pub fn encode_execute(calls: &[Call]) -> Vec<u8> {
    let mut data = encode_calls(calls);
    let len = data.len() as u64;
    pad32(&mut data);
    let mut out = keccak256(b"execute(bytes32,bytes)")[..4].to_vec();
    out.extend(BATCH_MODE);
    out.extend(word_u64(0x40));
    out.extend(word_u64(len));
    out.extend(data);
    out
}

#[cfg(test)]
#[test]
fn encode_execute_is_whole_words_after_the_selector() {
    for n in [0, 1, 31, 32, 33] {
        let calls = [Call {
            target: [0; 20],
            value: [0; 32],
            data: vec![1; n],
        }];
        assert_eq!((encode_execute(&calls).len() - 4) % 32, 0);
    }
}

// ------------------------------------------------------------------ ERC-1271 (ERC-7739)

/// An EIP-712 domain with name, version, chain id and verifying contract (no salt).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub name: String,
    pub version: String,
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
}

impl Domain {
    /// The account's own domain: `EIP712("HashSigAccount", "1")` at `account` on `chain_id`.
    #[must_use]
    pub fn account(chain_id: u64, account: &[u8; 20]) -> Self {
        Self {
            name: "HashSigAccount".into(),
            version: "1".into(),
            chain_id,
            verifying_contract: *account,
        }
    }

    /// `abi.encode(keccak(name), keccak(version), chainId, verifyingContract)`.
    fn fields(&self) -> Vec<u8> {
        [
            keccak256(self.name.as_bytes()),
            keccak256(self.version.as_bytes()),
            word_u64(self.chain_id),
            word_addr(&self.verifying_contract),
        ]
        .concat()
    }

    /// The EIP-712 domain separator.
    #[must_use]
    pub fn separator(&self) -> [u8; 32] {
        let typehash = keccak256(
            b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        );
        keccak256(&[typehash.as_slice(), &self.fields()].concat())
    }
}

/// `keccak256("\x19\x01" || separator || struct_hash)`.
#[must_use]
pub fn typed_data_hash(separator: &[u8; 32], struct_hash: &[u8; 32]) -> [u8; 32] {
    keccak256(&[b"\x19\x01".as_slice(), separator, struct_hash].concat())
}

/// What the key signs so that `isValidSignature(hash, sig)` holds for a personal-sign `hash`
/// (an EIP-191 message hash): `PersonalSign(bytes prefixed)` under the account's domain.
#[must_use]
pub fn personal_sign_digest(account: &Domain, hash: &[u8; 32]) -> [u8; 32] {
    let typehash = keccak256(b"PersonalSign(bytes prefixed)");
    typed_data_hash(
        &account.separator(),
        &keccak256(&[typehash, *hash].concat()),
    )
}

/// A malformed ERC-7739 contents type or name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidContentsType;

/// The ERC-7739 contents descriptor for the struct `contents_name` whose EIP-712 types, sorted by
/// name as `TypedDataSign` encodes them, are `contents_type`: `contents_type` itself (implicit mode)
/// when it starts with `contents_name(`, otherwise `contents_type || contents_name` (explicit mode),
/// as OpenZeppelin's `ERC7739Utils.decodeContentsDescr` reads them.
///
/// # Errors
///
/// If the name is empty or holds `(`, `)`, `,`, a space or a zero byte; if the type does not end
/// with `)` or does not define `contents_name`; or if the descriptor exceeds 65,535 bytes.
pub fn contents_descr(
    contents_type: &str,
    contents_name: &str,
) -> Result<String, InvalidContentsType> {
    let bad_name = contents_name.is_empty()
        || contents_name
            .bytes()
            .any(|b| matches!(b, 0 | b' ' | b',' | b'(' | b')'));
    let defines = contents_type.starts_with(&format!("{contents_name}("))
        || contents_type.contains(&format!("){contents_name}("));
    if bad_name || !contents_type.ends_with(')') || !defines {
        return Err(InvalidContentsType);
    }
    let descr = if contents_type.starts_with(&format!("{contents_name}(")) {
        contents_type.to_owned()
    } else {
        format!("{contents_type}{contents_name}")
    };
    if descr.len() > usize::from(u16::MAX) {
        return Err(InvalidContentsType);
    }
    Ok(descr)
}

/// What the key signs so that `isValidSignature(hash, sig)` holds for the EIP-712 `hash =
/// typed_data_hash(app_separator, contents_hash)`: `TypedDataSign` nesting the app's struct and
/// the account's domain. `contents_name` is the app's struct, e.g. `Grant`, and `contents_type`
/// every type it uses, sorted by name, e.g. `Action(address target)Grant(Action action,uint64 expiry)`
/// (for a struct with no nested structs, its own type).
///
/// # Errors
///
/// As [`contents_descr`].
pub fn typed_data_sign_digest(
    account: &Domain,
    app_separator: &[u8; 32],
    contents_hash: &[u8; 32],
    contents_type: &str,
    contents_name: &str,
) -> Result<[u8; 32], InvalidContentsType> {
    contents_descr(contents_type, contents_name)?;
    let typehash = keccak256(
        format!(
            "TypedDataSign({contents_name} contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt){contents_type}"
        )
        .as_bytes(),
    );
    let struct_hash = keccak256(
        &[
            typehash.as_slice(),
            contents_hash,
            &account.fields(),
            &[0; 32],
        ]
        .concat(),
    );
    Ok(typed_data_hash(app_separator, &struct_hash))
}

/// The ERC-1271 signature for a personal-sign `hash`.
///
/// # Errors
///
/// As [`sign`].
pub fn sign_personal(
    key: &SigningKey,
    account: &Domain,
    hash: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    sign(key, &personal_sign_digest(account, hash))
}

/// Why [`sign_typed_data`] failed.
#[derive(Debug)]
pub enum TypedDataError {
    ContentsType(InvalidContentsType),
    Sign(Error),
}

/// The ERC-1271 signature for the EIP-712 hash of `contents_hash` under `app_separator`:
/// `sig || app_separator || contents_hash || contents_descr || uint16(len(contents_descr))`.
///
/// # Errors
///
/// As [`contents_descr`] and [`sign`].
pub fn sign_typed_data(
    key: &SigningKey,
    account: &Domain,
    app_separator: &[u8; 32],
    contents_hash: &[u8; 32],
    contents_type: &str,
    contents_name: &str,
) -> Result<Vec<u8>, TypedDataError> {
    let descr =
        contents_descr(contents_type, contents_name).map_err(TypedDataError::ContentsType)?;
    let digest = typed_data_sign_digest(
        account,
        app_separator,
        contents_hash,
        contents_type,
        contents_name,
    )
    .map_err(TypedDataError::ContentsType)?;
    let len = u16::try_from(descr.len()).expect("checked by contents_descr");
    let mut out = sign(key, &digest).map_err(TypedDataError::Sign)?;
    out.extend_from_slice(app_separator);
    out.extend_from_slice(contents_hash);
    out.extend_from_slice(descr.as_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    Ok(out)
}

#[cfg(test)]
#[test]
fn contents_descr_modes_and_rejections() {
    assert_eq!(
        contents_descr("Grant(uint64 expiry)", "Grant").as_deref(),
        Ok("Grant(uint64 expiry)")
    );
    assert_eq!(
        contents_descr("Action(address target)Grant(Action action)", "Grant").as_deref(),
        Ok("Action(address target)Grant(Action action)Grant")
    );
    for (t, n) in [
        ("Grant)", "Grant"),
        ("Grant(uint64 expiry)", ""),
        ("Grant(uint64 expiry)", "Gr ant"),
        ("Grant(uint64 expiry)", "Grant)"),
        ("Grant(uint64 expiry", "Grant"),
        ("Grant(uint64 expiry)", "Action"),
        ("XGrant(uint64 expiry)", "Grant"),
    ] {
        assert_eq!(contents_descr(t, n), Err(InvalidContentsType), "{t} / {n}");
    }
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
