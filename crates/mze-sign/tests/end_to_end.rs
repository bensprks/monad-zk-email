//! Real leanSPHINCS signatures of the user operations in `contracts/test/EndToEndDkim.t.sol`, which
//! runs the account, the recovery module and the real DKIM verifier at fixed addresses.
//!
//! `UPDATE_FIXTURES=1 cargo test -p mze-sign` rewrites `contracts/test/fixtures/dkim-e2e-userops.json`.

use std::path::PathBuf;

use mze_sign::{Call, Profile, SigningKey, encode_execute, sign_user_op};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

/// The addresses and chain the end-to-end test uses; the DKIM test emails' commands name them too
/// (`crates/mze-dkim/tests/end_to_end.rs`).
const ACCOUNT: &str = "a11ce00000000000000000000000000000000e2e";
const MODULE: &str = "3333333333333333333333333333333333333e2e";
const ENTRY_POINT: &str = "4337000000000000000000000000000000000e2e";
const RECIPIENT: &str = "0000000000000000000000000000000000000b0b";
const CHAIN_ID: u64 = 143;

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0; 32];
    k.finalize(&mut out);
    out
}

fn word_addr(hex_addr: &str) -> [u8; 32] {
    let mut w = [0; 32];
    w[12..].copy_from_slice(&hex::decode(hex_addr).expect("address"));
    w
}

fn word_u64(x: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

/// One call through ERC-7821 `execute`.
fn execute_call(target: &str, value: u64, data: &[u8]) -> Vec<u8> {
    let mut v = [0; 32];
    v[24..].copy_from_slice(&value.to_be_bytes());
    encode_execute(&[Call {
        target: hex::decode(target)
            .expect("address")
            .try_into()
            .expect("20 bytes"),
        value: v,
        data: data.to_vec(),
    }])
}

/// `MockEntryPoint.getUserOpHash` for an operation with only `sender`, `nonce` and `callData` set.
fn user_op_hash(nonce: u64, call_data: &[u8]) -> [u8; 32] {
    let empty = keccak(&[]);
    let words = [
        word_addr(ACCOUNT),
        word_u64(nonce),
        empty,
        keccak(call_data),
        [0; 32],
        [0; 32],
        [0; 32],
        empty,
        word_addr(ENTRY_POINT),
        word_u64(CHAIN_ID),
    ];
    keccak(&words.concat())
}

fn device(label: &str) -> (SigningKey, Value) {
    let seed: [u8; 32] = Sha256::digest(format!("monad-zk-email end-to-end {label}")).into();
    let key = SigningKey::from_seed(&seed, Profile::Standard);
    let pk = key.verifying_key().to_bytes();
    let info = json!({
        "seed": format!("0x{}", hex::encode(seed)),
        "publicKey": format!("0x{}", hex::encode(pk)),
        "signerKey": format!("0x{}", hex::encode(keccak(&pk))),
    });
    (key, info)
}

#[test]
fn end_to_end_user_ops() {
    let (a, a_info) = device("device A");
    let (b, b_info) = device("device B");
    let veto = execute_call(MODULE, 0, &keccak(b"veto()")[..4]);
    let transfer = execute_call(RECIPIENT, 1, &[]);
    let ops: Vec<Value> = [
        ("vetoByDeviceA", &a, 0, &veto),
        ("transferByDeviceB", &b, 1, &transfer),
        ("transferByRetiredDeviceA", &a, 1, &transfer),
    ]
    .into_iter()
    .map(|(name, key, nonce, call_data)| {
        let h = user_op_hash(nonce, call_data);
        json!({
            "name": name,
            "nonce": nonce,
            "callData": format!("0x{}", hex::encode(call_data)),
            "userOpHash": format!("0x{}", hex::encode(h)),
            "signature": format!("0x{}", hex::encode(sign_user_op(key, &h).expect("sign"))),
        })
    })
    .collect();
    let fixture = json!({
        "signer": "symbolicsoft/leansphincs-rs (crates/mze-sign), standard profile; test-only seeds",
        "account": format!("0x{ACCOUNT}"),
        "module": format!("0x{MODULE}"),
        "entryPoint": format!("0x{ENTRY_POINT}"),
        "recipient": format!("0x{RECIPIENT}"),
        "chainId": CHAIN_ID,
        "deviceA": a_info,
        "deviceB": b_info,
        "ops": ops,
    });
    let text = serde_json::to_string_pretty(&fixture).expect("json") + "\n";
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/test/fixtures/dkim-e2e-userops.json");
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
