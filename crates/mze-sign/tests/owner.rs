//! Real leanSPHINCS signatures from keys derived from a passkey PRF output: ERC-1271 (ERC-7739)
//! signatures for another contract, and ERC-7821 user operations that rotate the key, then move it
//! to another signature scheme (an ERC-7913 verifier), for `contracts/test/OwnerSignatures.t.sol`
//! and the SDK's tests.
//!
//! `UPDATE_FIXTURES=1 cargo test -p mze-sign` rewrites `contracts/test/fixtures/owner-signatures.json`.

use std::path::PathBuf;

use mze_sign::{
    Call, Domain, Profile, SigningKey, contents_descr, encode_execute, external_signer_key, frame,
    keccak256, message, personal_sign_digest, prf_salt, seed_from_prf, sign_personal,
    sign_typed_data, sign_user_op, typed_data_hash, typed_data_sign_digest,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Where `OwnerSignatures.t.sol` places the account, its EntryPoint and the app that asks the
/// account to sign, and the chain it runs on.
const ACCOUNT: [u8; 20] = hex_literal("a11ce000000000000000000000000000000000c1");
const ENTRY_POINT: [u8; 20] = hex_literal("43370000000000000000000000000000000000c1");
const APP: [u8; 20] = hex_literal("ca55000000000000000000000000000000000ca5");
/// Where `OwnerSignatures.t.sol` deploys a `LeanSphincsVerifier`, the ERC-7913 verifier of key 2.
const VERIFIER: [u8; 20] = hex_literal("7913000000000000000000000000000000007913");
const GRANTEE: [u8; 20] = hex_literal("00000000000000000000000000000000000000ee");
const RECIPIENT: [u8; 20] = hex_literal("0000000000000000000000000000000000000b0b");
const CHAIN_ID: u64 = 143;

/// A grant-like struct an app might ask the account to sign.
const GRANT_TYPE: &str = "Grant(address grantee,bytes32 scope,uint64 expiry)";
/// A struct with a nested struct: the app's EIP-712 type of `Permit`, and every type it uses sorted
/// by name, as ERC-7739 needs them (`Action` sorts first, so the descriptor is explicit).
const PERMIT_TYPE: &str = "Permit(Action action,uint64 expiry)Action(address target,bytes32 scope)";
const PERMIT_TYPES_SORTED: &str =
    "Action(address target,bytes32 scope)Permit(Action action,uint64 expiry)";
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

/// How a user operation is signed: the built-in scheme, or through an ERC-7913 verifier.
#[derive(Clone, Copy)]
enum Scheme {
    BuiltIn,
    Verifier([u8; 20]),
}

fn user_op(key: &SigningKey, scheme: Scheme, name: &str, nonce: u64, calls: &[Call]) -> Value {
    let call_data = encode_execute(calls);
    let h = user_op_hash(nonce, &call_data);
    let signature = match scheme {
        Scheme::BuiltIn => sign_user_op(key, &h).expect("sign"),
        Scheme::Verifier(v) => frame(
            &v,
            &key.verifying_key().to_bytes(),
            &key.sign(&message(&h)).expect("sign"),
        ),
    };
    json!({
        "name": name,
        "nonce": nonce,
        "callData": hx(&call_data),
        "userOpHash": hx(&h),
        "signature": hx(&signature),
    })
}

fn set_signer(key: &[u8; 32]) -> Call {
    let mut data = keccak256(b"setSigner(bytes32)")[..4].to_vec();
    data.extend(key);
    Call {
        target: ACCOUNT,
        value: [0; 32],
        data,
    }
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
    let (key2, mut info2) = key_info(&prf, 2);
    let signer_key1 = keccak256(&key1.verifying_key().to_bytes());
    // Key 2 is a leanSPHINCS key too, but named through an ERC-7913 verifier, standing in for
    // another signature scheme.
    let signer_key2 = external_signer_key(&VERIFIER, &key2.verifying_key().to_bytes());
    info2["verifier"] = json!(hx(&VERIFIER));
    info2["signerKey"] = json!(hx(&signer_key2));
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

    // A struct with a nested struct (explicit-mode descriptor).
    let target = RECIPIENT;
    let action_hash = keccak256(
        &[
            keccak256(b"Action(address target,bytes32 scope)"),
            word_addr(&target),
            scope,
        ]
        .concat(),
    );
    let permit_hash =
        keccak256(&[keccak256(PERMIT_TYPE.as_bytes()), action_hash, word(EXPIRY)].concat());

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
    let rotate = set_signer(&signer_key1);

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
        "key2": info2,
        "typedData": {
            "app": hx(&APP),
            "appSeparator": hx(&app.separator()),
            "contentsType": GRANT_TYPE,
            "grantee": hx(&GRANTEE),
            "scope": hx(&scope),
            "expiry": EXPIRY,
            "contentsHash": hx(&contents_hash),
            "hash": hx(&grant_hash),
            "digest": hx(&typed_data_sign_digest(&account, &app.separator(), &contents_hash, GRANT_TYPE, "Grant").expect("type")),
            "signature": hx(&sign_typed_data(&key0, &account, &app.separator(), &contents_hash, GRANT_TYPE, "Grant").expect("sign")),
        },
        "nestedTypedData": {
            "contentsType": PERMIT_TYPES_SORTED,
            "contentsName": "Permit",
            "appType": PERMIT_TYPE,
            "target": hx(&target),
            "descriptor": contents_descr(PERMIT_TYPES_SORTED, "Permit").expect("type"),
            "contentsHash": hx(&permit_hash),
            "hash": hx(&typed_data_hash(&app.separator(), &permit_hash)),
            "digest": hx(&typed_data_sign_digest(&account, &app.separator(), &permit_hash, PERMIT_TYPES_SORTED, "Permit").expect("type")),
            "signature": hx(&sign_typed_data(&key0, &account, &app.separator(), &permit_hash, PERMIT_TYPES_SORTED, "Permit").expect("sign")),
        },
        "personalSign": {
            "message": String::from_utf8(text.to_vec()).expect("utf-8"),
            "hash": hx(&personal_hash),
            "digest": hx(&personal_sign_digest(&account, &personal_hash)),
            "signature": hx(&sign_personal(&key0, &account, &personal_hash).expect("sign")),
        },
        "ops": [
            user_op(&key0, Scheme::BuiltIn, "transferAndRotateByKey0", 0, &[transfer.clone(), rotate]),
            user_op(&key1, Scheme::BuiltIn, "transferByKey1", 1, std::slice::from_ref(&transfer)),
            user_op(&key0, Scheme::BuiltIn, "transferByRetiredKey0", 1, std::slice::from_ref(&transfer)),
            user_op(&key1, Scheme::BuiltIn, "moveToVerifierByKey1", 2, &[set_signer(&signer_key2)]),
            user_op(&key2, Scheme::Verifier(VERIFIER), "transferByKey2ThroughVerifier", 3, std::slice::from_ref(&transfer)),
            user_op(&key2, Scheme::BuiltIn, "transferByKey2AsBuiltIn", 3, &[transfer]),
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
