//! Real leanSPHINCS signatures for the account's ERC-1271 and relayed-call paths, from keys derived
//! from a passkey PRF output, for `contracts/test/OwnerSignatures.t.sol` and the SDK's tests.
//!
//! `UPDATE_FIXTURES=1 cargo test -p mze-sign` rewrites `contracts/test/fixtures/owner-signatures.json`.

use std::path::PathBuf;

use mze_sign::{
    Call, Profile, SigningKey, Tag, encode_calls, execute_m0, keccak256, prf_salt, seed_from_prf,
    sign, signed_hash_m0,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Where `OwnerSignatures.t.sol` places the account, and the chain it runs on.
const ACCOUNT: [u8; 20] = hex_literal("a11ce000000000000000000000000000000000c1");
const RECIPIENT: [u8; 20] = hex_literal("0000000000000000000000000000000000000b0b");
const CHAIN_ID: u64 = 143;
const DEADLINE: u64 = 1_900_000_000;

const fn hex_literal(s: &str) -> [u8; 20] {
    let b = s.as_bytes();
    let mut out = [0; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn nonce(n: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn key_info(prf: &[u8; 32], index: u32) -> (SigningKey, Value) {
    let seed = seed_from_prf(prf, index);
    let key = SigningKey::from_seed(&seed, Profile::Standard);
    let pk = key.verifying_key().to_bytes();
    let info = json!({
        "index": index,
        "seed": hx(&seed),
        "publicKey": hx(&pk),
        "signerKey": hx(&keccak256(&pk)),
    });
    (key, info)
}

fn calls_json(calls: &[Call]) -> Value {
    calls
        .iter()
        .map(|c| json!({ "target": hx(&c.target), "value": hx(&c.value), "data": hx(&c.data) }))
        .collect()
}

fn batch(key: &SigningKey, name: &str, calls: &[Call], n: u64) -> Value {
    let m0 = execute_m0(CHAIN_ID, &ACCOUNT, calls, &nonce(n), DEADLINE);
    json!({
        "name": name,
        "calls": calls_json(calls),
        "callsHash": hx(&keccak256(&encode_calls(calls))),
        "nonce": n,
        "deadline": DEADLINE,
        "m0": hx(&m0),
        "signature": hx(&sign(key, &m0, Tag::Execute).expect("sign")),
    })
}

#[test]
fn seed_from_prf_is_domain_separated() {
    let prf = [7; 32];
    assert_ne!(seed_from_prf(&prf, 0), seed_from_prf(&prf, 1));
    assert_ne!(seed_from_prf(&prf, 0), prf);
    assert_ne!(
        prf_salt(),
        <[u8; 32]>::from(Sha256::digest("mera.prf.salt.v1"))
    );
}

#[test]
fn owner_signatures() {
    // Stands in for `getPasskeyPrfOutput({ prfSalt: prf_salt() })`; test-only.
    let prf: [u8; 32] = Sha256::digest("monad-zk-email test passkey PRF output").into();
    let (key0, info0) = key_info(&prf, 0);
    let (key1, info1) = key_info(&prf, 1);
    let signer_key1 = keccak256(&key1.verifying_key().to_bytes());

    // Any hash a contract asks the account about, for example an EIP-712 grant digest.
    let hash = keccak256(b"an EIP-712 digest, for example a grant");
    let hash_m0 = signed_hash_m0(CHAIN_ID, &ACCOUNT, &hash);

    let mut one_wei = [0; 32];
    one_wei[31] = 1;
    let transfer = Call {
        target: RECIPIENT,
        value: one_wei,
        data: Vec::new(),
    };
    let mut set_signer = keccak256(b"setSigner(bytes32)")[..4].to_vec();
    set_signer.extend(signer_key1);
    let rotate = Call {
        target: ACCOUNT,
        value: [0; 32],
        data: set_signer,
    };

    let fixture = json!({
        "signer": "symbolicsoft/leansphincs-rs (crates/mze-sign), standard profile; test-only PRF output",
        "account": hx(&ACCOUNT),
        "recipient": hx(&RECIPIENT),
        "chainId": CHAIN_ID,
        "prfSalt": hx(&prf_salt()),
        "prfOutput": hx(&prf),
        "key0": info0,
        "key1": info1,
        "signedHash": {
            "hash": hx(&hash),
            "m0": hx(&hash_m0),
            "signature": hx(&sign(&key0, &hash_m0, Tag::SignedHash).expect("sign")),
            "userOpSignature": hx(&sign(&key0, &hash_m0, Tag::UserOp).expect("sign")),
        },
        "batches": [
            batch(&key0, "transferAndRotateByKey0", &[transfer.clone(), rotate], 7),
            batch(&key1, "transferByKey1", std::slice::from_ref(&transfer), 3),
            batch(&key0, "transferByRetiredKey0", &[transfer], 4),
        ],
    });
    let text = serde_json::to_string_pretty(&fixture).expect("json") + "\n";
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/test/fixtures/owner-signatures.json");
    if std::env::var_os("UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, &text).expect("write fixture");
    } else {
        let existing =
            std::fs::read_to_string(&path).expect("fixture missing: run with UPDATE_FIXTURES=1");
        assert_eq!(
            existing, text,
            "fixture out of date: run with UPDATE_FIXTURES=1"
        );
    }
}
