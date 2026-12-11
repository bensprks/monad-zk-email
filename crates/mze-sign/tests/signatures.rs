//! The Rust signer against `ethereum/lean-sphincs`'s Python reference signer, and the fixture of
//! real user-operation signatures that the Solidity tests verify.
//!
//! `UPDATE_FIXTURES=1 cargo test -p mze-sign` rewrites `contracts/test/fixtures/lean-sphincs-userops.json`.

use std::path::PathBuf;

use mze_sign::{ACCOUNT_SIGNATURE_LEN, Profile, SigningKey, message, sign_user_op};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/test/fixtures")
}

fn hex_bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string").trim_start_matches("0x")).expect("hex")
}

/// Upstream's vectors (`evm/gen.py`) sign with the keys of seeds 9^32 and 7^32 in the standard
/// profile. Signing is deterministic, so the Rust signer must reproduce them byte for byte.
#[test]
fn reproduces_upstream_python_vectors() {
    let text =
        std::fs::read_to_string(fixtures().join("lean-sphincs-vectors.json")).expect("vectors");
    let vectors: Value = serde_json::from_str(&text).expect("json");
    let keys = [
        SigningKey::from_seed(&[9; 32], Profile::Standard),
        SigningKey::from_seed(&[7; 32], Profile::Standard),
    ];
    let vectors = vectors["vectors"].as_array().expect("array");
    assert_eq!(vectors.len(), 4);
    for v in vectors {
        let name = v["name"].as_str().expect("name");
        let key = if name.starts_with("python_key0") {
            &keys[0]
        } else {
            &keys[1]
        };
        let (p, root) = (hex_bytes(&v["P"]), hex_bytes(&v["root"]));
        let pk = key.verifying_key().to_bytes();
        assert_eq!(pk[..18], p[..18], "{name}: P");
        assert_eq!(pk[18..], root[..18], "{name}: root");
        let mut m = [0u8; 36];
        m[..32].copy_from_slice(&hex_bytes(&v["m0"]));
        m[32..].copy_from_slice(&hex_bytes(&v["m1"])[..4]);
        let sig = key.sign(&m).expect("sign");
        assert_eq!(sig.to_vec(), hex_bytes(&v["sig"]), "{name}: signature");
    }
}

#[test]
fn user_op_framing() {
    let h = [0xab; 32];
    let m = message(&h);
    assert_eq!(m[..32], h);
    assert_eq!(m[32..], [0; 4]);
    let key = SigningKey::from_seed(&[9; 32], Profile::Standard);
    let sig = sign_user_op(&key, &h).expect("sign");
    assert_eq!(sig.len(), ACCOUNT_SIGNATURE_LEN);
    assert_eq!(sig[..22], [&[0u8; 20][..], &[0, 36]].concat()[..]);
    assert_eq!(sig[22..58], key.verifying_key().to_bytes());
    let lean: [u8; 5646] = sig[58..].try_into().expect("length");
    assert!(key.verifying_key().verify(&m, &lean).is_ok());
}

/// Real signatures of user operation hashes, for `HashSigAccount.t.sol`. The seed is a public test
/// value.
#[test]
fn user_op_fixture() {
    let seed: [u8; 32] = Sha256::digest(b"monad-zk-email leanSPHINCS test key").into();
    let key = SigningKey::from_seed(&seed, Profile::Standard);
    let signatures: Vec<Value> = (0u8..3)
        .map(|i| {
            let h: [u8; 32] = Sha256::digest([b"monad-zk-email user operation ".as_slice(), &[i]].concat()).into();
            let sig = sign_user_op(&key, &h).expect("sign");
            json!({ "userOpHash": format!("0x{}", hex::encode(h)), "signature": format!("0x{}", hex::encode(sig)) })
        })
        .collect();
    let fixture = json!({
        "signer": "symbolicsoft/leansphincs-rs (crates/mze-sign), standard profile",
        "seed": format!("0x{}", hex::encode(seed)),
        "publicKey": format!("0x{}", hex::encode(key.verifying_key().to_bytes())),
        "signatures": signatures,
    });
    let text = serde_json::to_string_pretty(&fixture).expect("json") + "\n";
    let path = fixtures().join("lean-sphincs-userops.json");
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
