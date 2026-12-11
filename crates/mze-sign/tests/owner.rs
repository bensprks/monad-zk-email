//! Real leanSPHINCS signatures from keys derived from a passkey PRF output: ERC-1271 (ERC-7739)
//! signatures for another contract and ERC-7821 user operations that rotate the key, for
//! `contracts/test/OwnerSignatures.t.sol` and the SDK's tests.
//!
//! `UPDATE_FIXTURES=1 cargo test -p mze-sign` rewrites `contracts/test/fixtures/owner-signatures.json`.

use std::path::PathBuf;

use mze_sign::{
    Call, Domain, Profile, SigningKey, encode_execute, keccak256, personal_sign_digest, prf_salt,
    seed_from_prf, sign_personal, sign_typed_data, sign_user_op, typed_data_hash,
    typed_data_sign_digest,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Where `OwnerSignatures.t.sol` places the account, its EntryPoint and the app that asks the
/// account to sign, and the chain it runs on.
const ACCOUNT: [u8; 20] = hex_literal("a11ce000000000000000000000000000000000c1");
const ENTRY_POINT: [u8; 20] = hex_literal("43370000000000000000000000000000000000c1");
const APP: [u8; 20] = hex_literal("ca55000000000000000000000000000000000ca5");
const GRANTEE: [u8; 20] = hex_literal("00000000000000000000000000000000000000ee");
const RECIPIENT: [u8; 20] = hex_literal("0000000000000000000000000000000000000b0b");
const CHAIN_ID: u64 = 143;

/// A grant-like struct an app might ask the account to sign.
const GRANT_TYPE: &str = "Grant(address grantee,bytes32 scope,uint64 expiry)";
const EXPIRY: u64 = 1_900_000_000;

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

fn word(n: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

/// `MockEntryPoint.getUserOpHash` for an operation with only `sender`, `nonce` and `callData` set.
fn user_op_hash(nonce: u64, call_data: &[u8]) -> [u8; 32] {
    let empty = keccak256(&[]);
    keccak256(
        &[
            word_addr(&ACCOUNT),
            word(nonce),
            empty,
            keccak256(call_data),
            [0; 32],
            [0; 32],
            [0; 32],
            empty,
            word_addr(&ENTRY_POINT),
            word(CHAIN_ID),
        ]
        .concat(),
    )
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

fn user_op(key: &SigningKey, name: &str, nonce: u64, calls: &[Call]) -> Value {
    let call_data = encode_execute(calls);
    let h = user_op_hash(nonce, &call_data);
    json!({
        "name": name,
        "nonce": nonce,
        "callData": hx(&call_data),
        "userOpHash": hx(&h),
        "signature": hx(&sign_user_op(key, &h).expect("sign")),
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
    let account = Domain::account(CHAIN_ID, &ACCOUNT);

    // ERC-7739 typed data: the app's EIP-712 digest of a Grant, signed by the account.
    let app = Domain {
        name: "CommunityPassport".into(),
        version: "1".into(),
        chain_id: CHAIN_ID,
        verifying_contract: APP,
    };
    let scope = keccak256(b"example scope");
    let contents_hash = keccak256(
        &[
            keccak256(GRANT_TYPE.as_bytes()),
            word_addr(&GRANTEE),
            scope,
            word(EXPIRY),
        ]
        .concat(),
    );
    let grant_hash = typed_data_hash(&app.separator(), &contents_hash);

    // ERC-7739 personal sign: an EIP-191 message hash.
    let text = b"Sign in to Community Passport";
    let personal_hash = keccak256(
        &[
            format!("\x19Ethereum Signed Message:\n{}", text.len()).as_bytes(),
            text,
        ]
        .concat(),
    );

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
        "entryPoint": hx(&ENTRY_POINT),
        "recipient": hx(&RECIPIENT),
        "chainId": CHAIN_ID,
        "accountSeparator": hx(&account.separator()),
        "prfSalt": hx(&prf_salt()),
        "prfOutput": hx(&prf),
        "key0": info0,
        "key1": info1,
        "typedData": {
            "app": hx(&APP),
            "appSeparator": hx(&app.separator()),
            "contentsType": GRANT_TYPE,
            "grantee": hx(&GRANTEE),
            "scope": hx(&scope),
            "expiry": EXPIRY,
            "contentsHash": hx(&contents_hash),
            "hash": hx(&grant_hash),
            "digest": hx(&typed_data_sign_digest(&account, &app.separator(), &contents_hash, GRANT_TYPE)),
            "signature": hx(&sign_typed_data(&key0, &account, &app.separator(), &contents_hash, GRANT_TYPE).expect("sign")),
        },
        "personalSign": {
            "message": String::from_utf8(text.to_vec()).expect("utf-8"),
            "hash": hx(&personal_hash),
            "digest": hx(&personal_sign_digest(&account, &personal_hash)),
            "signature": hx(&sign_personal(&key0, &account, &personal_hash).expect("sign")),
        },
        "ops": [
            user_op(&key0, "transferAndRotateByKey0", 0, &[transfer.clone(), rotate]),
            user_op(&key1, "transferByKey1", 1, std::slice::from_ref(&transfer)),
            user_op(&key0, "transferByRetiredKey0", 1, &[transfer]),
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
