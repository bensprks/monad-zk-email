//! Signs synthetic emails with an RSA-2048 key derived from a fixed seed (test only) and checks
//! verification, policy and the
//! witness. The canonical header bytes the test signs are written out by hand, independently of
//! the crate's canonicalization code.
//!
//! `UPDATE_FIXTURES=1 cargo test` rewrites `contracts/test/fixtures/dkim-statement.json`, which
//! the Solidity tests compare against `DkimPublicInputs`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mze_dkim::statement::{self, Command};
use mze_dkim::{Error, dns, mail, rsa as zrsa, verify, witness};
use rsa::pkcs8::EncodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};

const DOMAIN: &str = "example.com";
const SELECTOR: &str = "s2026";

/// A deterministic RSA-2048 key, generated once per test binary.
fn key() -> RsaPrivateKey {
    static KEY: std::sync::OnceLock<RsaPrivateKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let mut rng =
            <rand_chacha::ChaCha20Rng as rand_chacha::rand_core::SeedableRng>::seed_from_u64(2026);
        RsaPrivateKey::new(&mut rng, 2048).unwrap()
    })
    .clone()
}

fn dns_record(k: &RsaPrivateKey) -> String {
    let der = k.to_public_key().to_public_key_der().unwrap();
    format!("v=DKIM1; k=rsa; p={}", STANDARD.encode(der.as_bytes()))
}

fn command() -> Command {
    Command {
        new_key: hex32("5f0c1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1"),
        account: hex::decode("a11ce00000000000000000000000000000000001")
            .unwrap()
            .try_into()
            .unwrap(),
        chain_id: 143,
        nonce: 1,
        expiry: 1_900_000_000,
        module: hex::decode("3333333333333333333333333333333333333333")
            .unwrap()
            .try_into()
            .unwrap(),
    }
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn sign(k: &RsaPrivateKey, header_input: &[u8]) -> String {
    let digest = Sha256::digest(header_input);
    STANDARD.encode(k.sign(Pkcs1v15Sign::new::<Sha256>(), &digest).unwrap())
}

/// A relaxed/relaxed email whose Subject is folded across two lines, with From and Subject oversigned.
fn relaxed_email(k: &RsaPrivateKey, body: &str, extra_tags: &str) -> Vec<u8> {
    relaxed_email_with(
        k,
        body,
        extra_tags,
        (
            "Alice Example  <Alice@Example.com>",
            "Alice Example <Alice@Example.com>",
        ),
        &format!("d={DOMAIN}; s={SELECTOR};"),
    )
}

/// `from` is (raw value, relaxed value); `ds` is how the `d=` and `s=` tags are written.
fn relaxed_email_with(
    k: &RsaPrivateKey,
    body: &str,
    extra_tags: &str,
    from: (&str, &str),
    ds: &str,
) -> Vec<u8> {
    relaxed_email_for(k, &command(), body, extra_tags, from, ds, "<1@example.com>")
}

fn relaxed_email_for(
    k: &RsaPrivateKey,
    command: &Command,
    body: &str,
    extra_tags: &str,
    from: (&str, &str),
    ds: &str,
    message_id: &str,
) -> Vec<u8> {
    let cmd = command.text();
    let split = cmd.find(" on chain").unwrap();
    let (subj1, subj2) = cmd.split_at(split);
    let body_hash = STANDARD.encode(Sha256::digest(body.as_bytes()));
    let h = "from:subject:date:to:message-id:from:subject";
    let tags = format!("v=1; a=rsa-sha256; c=relaxed/relaxed; {ds}{extra_tags}");

    // Canonical (relaxed) signed headers, written out by hand.
    let mut input = String::new();
    input += &format!("from:{}\r\n", from.1);
    input += &format!("subject:{cmd}\r\n");
    input += "date:Thu, 10 Dec 2026 12:00:00 +0000\r\n";
    input += "to:recovery@relay.test\r\n";
    input += &format!("message-id:{message_id}\r\n");
    input += &format!("dkim-signature:{tags} h={h}; bh={body_hash}; b=");
    let b = sign(k, input.as_bytes());
    let (b1, b2) = b.split_at(100);

    let mut eml = String::new();
    eml +=
        &format!("DKIM-Signature: {tags}\r\n\th={h}; bh={body_hash};\r\n\tb={b1}\r\n\t {b2}\r\n");
    eml += &format!("From: {}\r\n", from.0);
    eml += "To: recovery@relay.test\r\n";
    eml += &format!("Subject: {subj1}\r\n{subj2}\r\n");
    eml += "Date: Thu, 10 Dec 2026 12:00:00 +0000\r\n";
    eml += &format!("Message-ID: {message_id}\r\n");
    eml += "\r\n";
    eml += body;
    eml.into_bytes()
}

fn salt() -> statement::Salt {
    [7; 32]
}

#[test]
fn relaxed_email_verifies_and_builds_witness() {
    let k = key();
    let eml = relaxed_email(&k, "Please set my new key.\r\n", "");
    let w = witness::build(&eml, &dns_record(&k), DOMAIN, SELECTOR, &salt()).unwrap();
    assert_eq!(w.from_address, "alice@example.com");
    assert_eq!(w.command, command());
    assert!(w.body_hash_ok);
    assert_eq!(w.public_inputs.len(), statement::COUNT);
    assert!(w.public_inputs.iter().all(|&x| x < 0x7f00_0001));

    // Spans point at the right bytes of the hash input.
    let at = |s: verify::Span| &w.header_input[s.start..s.start + s.len];
    assert_eq!(
        at(w.from_field),
        b"from:Alice Example <Alice@Example.com>\r\n"
    );
    assert!(at(w.subject_field).starts_with(b"subject:monad-zk-email: set key 0x5f0c"));
    assert_eq!(at(w.d_value), DOMAIN.as_bytes());
    assert_eq!(at(w.s_value), SELECTOR.as_bytes());

    // The modexp witness ends in the PKCS#1 encoding of the header digest, and every step is exact.
    let n = zrsa::from_limbs(&w.modulus_limbs);
    for step in &w.modexp {
        let (a, b, q, r) = (
            zrsa::from_limbs(&step.a),
            zrsa::from_limbs(&step.b),
            zrsa::from_limbs(&step.q),
            zrsa::from_limbs(&step.r),
        );
        assert_eq!(&a * &b, &q * &n + &r);
        assert!(r < n);
    }
    assert_eq!(
        zrsa::from_limbs(&w.modexp[16].r),
        num_bigint::BigUint::from_bytes_be(&w.encoded_message)
    );
    assert_eq!(w.modexp.len(), 17);
    // Modulus limbs reproduce the key.
    assert_eq!(n.to_bytes_be(), k.n().to_bytes_be());

    // Commitment and nullifier, recomputed from their documented preimages.
    let mut commit_pre = b"MZEC\x00\x00\x00\x02".to_vec();
    commit_pre.extend_from_slice(&salt());
    commit_pre.push(17);
    commit_pre.extend_from_slice(b"alice@example.com");
    commit_pre.resize(4 + 4 + 32 + 1 + 120, 0);
    assert_eq!(
        w.commitment,
        format!("0x{}", hex::encode(Sha256::digest(&commit_pre)))
    );
    let mut null_pre = b"MZEN\x00\x00\x00\x02".to_vec();
    null_pre.extend_from_slice(&salt());
    null_pre.extend_from_slice(&Sha256::digest(&w.header_input));
    assert_eq!(
        w.nullifier,
        format!("0x{}", hex::encode(Sha256::digest(&null_pre)))
    );

    write_or_check_fixture(&k, &w, "dkim-statement", &eml);
}

/// A quoted display name holding a comma, and FWS around `=` in `d=` and `s=`. Also written out as
/// a fixture so the DKIM circuit is tested on the same email.
#[test]
fn quoted_display_name_and_spaced_tags() {
    let k = key();
    let eml = relaxed_email_with(
        &k,
        "Please set my new key.\r\n",
        "",
        (
            "\"Doe,  John\" <John@Example.com>",
            "\"Doe, John\" <John@Example.com>",
        ),
        &format!("d = {DOMAIN} ; s = {SELECTOR} ;"),
    );
    let w = witness::build(&eml, &dns_record(&k), DOMAIN, SELECTOR, &salt()).unwrap();
    assert_eq!(w.from_address, "john@example.com");
    let at = |s: verify::Span| &w.header_input[s.start..s.start + s.len];
    assert_eq!(at(w.d_value), DOMAIN.as_bytes());
    assert_eq!(at(w.s_value), SELECTOR.as_bytes());
    assert!(w.header_input.windows(14).any(|x| x == b"d = example.co"));
    write_or_check_fixture(&k, &w, "dkim-statement-quoted", &eml);
}

/// The emails of `contracts/test/EndToEndDkim.t.sol`, which runs the real DKIM verifier on
/// `mze-prove`'s production-profile proofs of them (`contracts/test/fixtures/dkim-e2e/`). Their
/// commands name the test's fixed addresses; the recovery key is device B's leanSPHINCS key from
/// `contracts/test/fixtures/dkim-e2e-userops.json` (`crates/mze-sign/tests/end_to_end.rs`).
#[test]
fn end_to_end_emails() {
    let k = key();
    let addr = |s: &str| -> [u8; 20] { hex::decode(s).unwrap().try_into().unwrap() };
    let cmd = |new_key: &str, nonce: u64| Command {
        new_key: hex32(new_key),
        account: addr("a11ce00000000000000000000000000000000e2e"),
        chain_id: 143,
        nonce,
        expiry: 1_900_000_000,
        module: addr("3333333333333333333333333333333333333e2e"),
    };
    let emails = [
        // Sent by someone with access to the mailbox; device A vetoes it. Nonce 1, after `configure`.
        (
            "dkim-e2e-veto",
            cmd(
                "a77ac4e5a77ac4e5a77ac4e5a77ac4e5a77ac4e5a77ac4e5a77ac4e5a77ac4e5",
                1,
            ),
            "<veto@example.com>",
        ),
        // Recovery to device B. Nonce 2: the vetoed request advanced the nonce.
        (
            "dkim-e2e-recover",
            cmd(
                "48dabc7d195ed52965d27278ebcb891bc0698acbcf942b11798c1847d58eccc4",
                2,
            ),
            "<recover@example.com>",
        ),
    ];
    for (name, c, message_id) in emails {
        let eml = relaxed_email_for(
            &k,
            &c,
            "Please set my new key.\r\n",
            "",
            ("Alice <alice@example.com>", "Alice <alice@example.com>"),
            &format!("d={DOMAIN}; s={SELECTOR};"),
            message_id,
        );
        let w = witness::build(&eml, &dns_record(&k), DOMAIN, SELECTOR, &salt()).unwrap();
        assert_eq!(w.command, c);
        assert!(w.body_hash_ok);
        write_or_check_fixture(&k, &w, name, &eml);
    }
}

#[test]
fn lf_line_endings_verify() {
    let k = key();
    let eml = relaxed_email(&k, "Hi.\r\n", "");
    let lf: Vec<u8> = String::from_utf8(eml)
        .unwrap()
        .replace("\r\n", "\n")
        .into_bytes();
    assert!(witness::build(&lf, &dns_record(&k), DOMAIN, SELECTOR, &salt()).is_ok());
}

/// `c=simple` headers verify natively, but the statement covers relaxed header canonicalization
/// only (docs/public-inputs.md, rule 2), so no witness is built.
#[test]
fn simple_header_canonicalization_verifies_but_is_out_of_scope() {
    let k = key();
    let cmd = command().text();
    let body = "Body line  \r\n\r\n\r\n";
    let canonical_body = "Body line  \r\n";
    let bh = STANDARD.encode(Sha256::digest(canonical_body.as_bytes()));
    let dkim_prefix = format!(
        "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d={DOMAIN}; s={SELECTOR}; h=from:subject; bh={bh}; b="
    );
    let from = "From: alice@example.com\r\n";
    let subject = format!("Subject: {cmd}\r\n");
    let input = format!("{from}{subject}{dkim_prefix}");
    let b = sign(&k, input.as_bytes());
    let eml = format!("{dkim_prefix}{b}\r\n{from}{subject}\r\n{body}");
    let key = dns::parse_key_record(&dns_record(&k)).unwrap();
    let v = verify::verify(
        &mail::parse(eml.as_bytes()).unwrap(),
        &key,
        DOMAIN,
        SELECTOR,
    )
    .unwrap();
    assert!(v.body_hash_ok);
    assert_eq!(v.from_address, "alice@example.com");
    assert_eq!(
        witness::build(eml.as_bytes(), &dns_record(&k), DOMAIN, SELECTOR, &salt()).unwrap_err(),
        Error::Policy("header canonicalization must be relaxed")
    );
}

/// The circuit reads `H` as CRLF-separated fields and restricts bytes only in From: other signed
/// fields may hold controls and non-ASCII, but not a CR or LF outside CRLF.
#[test]
fn signed_fields_other_than_from_allow_any_byte_but_a_bare_cr() {
    let k = key();
    let cmd = command().text();
    let bh = STANDARD.encode(Sha256::digest(b""));
    let tags = format!(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d={DOMAIN}; s={SELECTOR}; h=from:subject:x-note; bh={bh}; b="
    );
    let build = |note: &str| {
        let input = format!(
            "from:alice@example.com\r\nsubject:{cmd}\r\nx-note:{note}\r\ndkim-signature:{tags}"
        );
        let b = sign(&k, input.as_bytes());
        let eml = format!(
            "DKIM-Signature: {tags}{b}\r\nFrom: alice@example.com\r\nSubject: {cmd}\r\nX-Note: {note}\r\n\r\n"
        );
        witness::build(eml.as_bytes(), &dns_record(&k), DOMAIN, SELECTOR, &salt())
    };
    assert!(build("a\u{1}b\u{7f}c\u{e9}\\").is_ok());
    for note in ["a\rb", "a\r"] {
        assert_eq!(
            build(note).unwrap_err(),
            Error::Policy("a signed field holds a CR or LF outside CRLF"),
            "{note:?}"
        );
    }
}

#[test]
fn rejects_headers_over_the_circuit_cap() {
    let k = key();
    let cmd = command().text();
    let bh = STANDARD.encode(Sha256::digest(b"\r\n"));
    let dkim_prefix = format!(
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={DOMAIN}; s={SELECTOR}; h=from:subject:x-pad; bh={bh}; b="
    );
    let from = "From: alice@example.com\r\n";
    let subject = format!("Subject: {cmd}\r\n");
    let build = |pad_len: usize| {
        let pad = format!("X-Pad: {}\r\n", "a".repeat(pad_len));
        let input = format!(
            "from:alice@example.com\r\nsubject:{cmd}\r\nx-pad:{}\r\ndkim-signature:{}",
            "a".repeat(pad_len),
            &dkim_prefix["DKIM-Signature: ".len()..]
        );
        let b = sign(&k, input.as_bytes());
        let eml = format!("{dkim_prefix}{b}\r\n{from}{subject}{pad}\r\n");
        (
            input.len(),
            witness::build(eml.as_bytes(), &dns_record(&k), DOMAIN, SELECTOR, &salt()),
        )
    };
    let base = build(0).0;
    let (len, ok) = build(statement::MAX_HEADER_BYTES - base);
    assert_eq!(len, statement::MAX_HEADER_BYTES);
    assert!(ok.is_ok());
    let (len, err) = build(statement::MAX_HEADER_BYTES - base + 1);
    assert_eq!(
        err.unwrap_err(),
        Error::HeaderTooLong {
            len,
            max: statement::MAX_HEADER_BYTES
        }
    );
}

// ---------------------------------------------------------------- policy

fn verify_err(eml: &[u8], k: &RsaPrivateKey) -> Error {
    let key = dns::parse_key_record(&dns_record(k)).unwrap();
    verify::verify(&mail::parse(eml).unwrap(), &key, DOMAIN, SELECTOR).unwrap_err()
}

#[test]
fn rejects_body_length_tag() {
    let k = key();
    let eml = relaxed_email(&k, "Hi.\r\n", " l=5;");
    assert_eq!(
        verify_err(&eml, &k),
        Error::Policy("l= (body length) is not accepted")
    );
}

#[test]
fn rejects_duplicate_from_and_subject() {
    let k = key();
    let eml = String::from_utf8(relaxed_email(&k, "Hi.\r\n", "")).unwrap();
    let dup_from = eml.replacen("To: ", "From: mallory@evil.test\r\nTo: ", 1);
    assert_eq!(
        verify_err(dup_from.as_bytes(), &k),
        Error::Policy("more than one From field")
    );
    let dup_subject = eml.replacen("To: ", "Subject: something else\r\nTo: ", 1);
    assert_eq!(
        verify_err(dup_subject.as_bytes(), &k),
        Error::Policy("more than one Subject field")
    );
}

#[test]
fn tampered_subject_fails() {
    let k = key();
    let eml = String::from_utf8(relaxed_email(&k, "Hi.\r\n", "")).unwrap();
    let tampered = eml.replace("nonce 1 ", "nonce 2 ");
    assert_eq!(verify_err(tampered.as_bytes(), &k), Error::BadSignature);
}

#[test]
fn changed_body_keeps_header_signature_but_fails_bh() {
    let k = key();
    let eml = String::from_utf8(relaxed_email(&k, "Hi.\r\n", "")).unwrap();
    let changed = eml.replace("Hi.\r\n", "Bye.\r\n");
    let key = dns::parse_key_record(&dns_record(&k)).unwrap();
    let v = verify::verify(
        &mail::parse(changed.as_bytes()).unwrap(),
        &key,
        DOMAIN,
        SELECTOR,
    )
    .unwrap();
    assert!(!v.body_hash_ok);
}

#[test]
fn rejects_misaligned_from_domain() {
    let k = key();
    let eml = String::from_utf8(relaxed_email(&k, "Hi.\r\n", "")).unwrap();
    let other = eml.replace("<Alice@Example.com>\r\nTo", "<alice@other.test>\r\nTo");
    assert_eq!(
        verify_err(other.as_bytes(), &k),
        Error::Policy("d= must equal the From domain")
    );
}

#[test]
fn rejects_weak_revoked_and_odd_keys() {
    // A 1024-bit modulus in a PKCS#1 RSAPublicKey.
    let mut n = vec![0xc5u8; 128];
    n[127] |= 1;
    let mut der = vec![0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00];
    der.extend_from_slice(&n);
    der.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
    let rec = format!("v=DKIM1; k=rsa; p={}", STANDARD.encode(&der));
    assert_eq!(
        dns::parse_key_record(&rec).unwrap_err(),
        Error::Key("key shorter than 2048 bits")
    );
    assert_eq!(
        dns::parse_key_record("v=DKIM1; k=rsa; p=").unwrap_err(),
        Error::Key("key revoked (empty p=)")
    );
    assert_eq!(
        dns::parse_key_record("v=DKIM1; k=ed25519; p=AAAA").unwrap_err(),
        Error::Key("only k=rsa is supported")
    );
    assert_eq!(
        dns::parse_key_record("v=DKIM1; h=sha1; p=AAAA").unwrap_err(),
        Error::Key("key record does not allow sha256")
    );
}

// ---------------------------------------------------------------- fixture

fn write_or_check(path: &str, text: &[u8]) {
    if std::env::var_os("UPDATE_FIXTURES").is_some() {
        std::fs::write(path, text).unwrap();
    } else {
        let existing = std::fs::read(path).expect("fixture missing: run with UPDATE_FIXTURES=1");
        assert!(
            existing == text,
            "{path} out of date: run with UPDATE_FIXTURES=1"
        );
    }
}

/// Writes (or checks) `contracts/test/fixtures/<name>.json` with the public statement, and the raw
/// email and key record under `crates/mze-dkim/tests/fixtures/`.
fn write_or_check_fixture(k: &RsaPrivateKey, w: &witness::DkimWitness, name: &str, eml: &[u8]) {
    let cmd = &w.command;
    let modulus = dns::parse_key_record(&dns_record(k))
        .unwrap()
        .modulus_bytes();
    let fixture = serde_json::json!({
        "comment": "Generated by crates/mze-dkim/tests/end_to_end.rs (UPDATE_FIXTURES=1). Test-only key.",
        "modulus": format!("0x{}", hex::encode(modulus)),
        "domain": DOMAIN,
        "selector": SELECTOR,
        "salt": format!("0x{}", hex::encode(salt())),
        "fromAddress": w.from_address,
        "headerDigest": format!("0x{}", hex::encode(&w.header_digest)),
        "commitment": w.commitment,
        "nullifier": w.nullifier,
        "newKey": format!("0x{}", hex::encode(cmd.new_key)),
        "account": format!("0x{}", hex::encode(cmd.account)),
        "chainId": cmd.chain_id,
        "nonce": cmd.nonce,
        "expiry": cmd.expiry,
        "module": format!("0x{}", hex::encode(cmd.module)),
        "command": cmd.text(),
        "commandHash": format!("0x{}", hex::encode(&w.command_hash)),
        "publicInputs": w.public_inputs,
    });
    let dir = env!("CARGO_MANIFEST_DIR");
    let text = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
    write_or_check(
        &format!("{dir}/../../contracts/test/fixtures/{name}.json"),
        text.as_bytes(),
    );
    write_or_check(&format!("{dir}/tests/fixtures/{name}.eml"), eml);
    write_or_check(
        &format!("{dir}/tests/fixtures/test-key.dns.txt"),
        (dns_record(k) + "\n").as_bytes(),
    );
}
