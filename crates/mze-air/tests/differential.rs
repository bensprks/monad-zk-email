//! Differential test of the two implementations of the DKIM email statement:
//!
//! - `mze_dkim::witness::build` (native) sees the raw email, the DNS key record and the domain and
//!   selector it was asked for;
//! - `mze_air::derive` (the circuit's witness side) sees only the signed header string `H`, the
//!   signature and the modulus.
//!
//! Every case is a raw email built from generated parts and signed correctly with the test key:
//! `bh=` is the hash of the (already canonical) body and `b=` signs `H`, which a signer written
//! here computes without either crate's canonicalization code. `derive` gets `mze-dkim`'s `H` when
//! `mze-dkim` accepts, and otherwise the signer's `H` for the signature `mze-dkim` would select.
//! Two checks the circuit makes outside `derive` are applied to its result (see [`air`]): the
//! AIR's `c=` check and `main_trace`'s SHA-256 block budget.
//!
//! The invariant: when `mze-dkim` accepts the email (`verify::verify`, native DKIM verification
//! and the policy on the whole message, then `witness::build`), the circuit accepts it with
//! identical public inputs. When `mze-dkim` refuses, the circuit may accept or refuse: `mze-dkim`
//! is deliberately stricter on what the circuit cannot see or does not bind, which only narrows
//! the emails the prover tool takes. That covers unsigned fields; tag-list syntax and `v=`, `a=`,
//! `bh=`, `h=`, `t=`; signed field names other than From, Subject and DKIM-Signature; a Subject
//! that is not a command (the contracts compare its hash). The circuit side includes the verifier's
//! check of the public inputs (`public::challenge_values`, which `DkimChallengeValues` mirrors on
//! chain), so a `d=` or `s=` outside `mze-dkim`'s name character set must be refused by both: a
//! refusal for one of [`MUST_AGREE`]'s reasons is not allowed to be one-way.
//! The test fails when the circuit refuses an email `mze-dkim` accepts, or when both accept with
//! different public inputs; the failure report groups them, each with its shortest reproducer.
//! Emails `mze-dkim` refuses but the circuit accepts are counted by `mze-dkim`'s error and
//! printed in the summary.
//!
//! The corpus is a seeded ChaCha20 stream of [`RANDOM_CASES`] cases plus the hand-written cases of
//! [`structured`], including a sweep of control and non-ASCII bytes over every header position.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use monad_pq_prover::{EF, F};
use mze_air::parser::{CANON_VALUES, State, Token};
use mze_air::public::challenge_values;
use mze_air::trace::MAX_SHA_BLOCKS;
use mze_air::witness::{TEST_KEY_RECORD, TEST_SALT};
use mze_air::{DkimInput, derive, main_trace};
use mze_dkim::statement::{self, Command};
use mze_dkim::{dns, mail, verify, witness};
use p3_field::PrimeCharacteristicRing;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};

const DOMAIN: &str = "example.com";
const SELECTOR: &str = "s2026";
const RANDOM_CASES: usize = 400;
const SEED: u64 = 0x6d7a_6564_6966_6631;

// ---------------------------------------------------------------- outcomes

/// Replaces each run of decimal digits with `#`: byte offsets and lengths vary between cases.
fn digits_to_hash(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_digits = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push('#');
            }
            in_digits = true;
        } else {
            out.push(c);
            in_digits = false;
        }
    }
    out
}

type Outcome = Result<Vec<u32>, String>;

/// A case's outcome under the invariant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// Both accept, with identical public inputs.
    BothAccept,
    BothReject,
    /// `mze-dkim` refuses and the circuit accepts: allowed (see the module notes).
    OneWay,
    /// `mze-dkim` accepts and the circuit refuses: fails.
    CircuitRefuses,
    /// Both accept with different public inputs: fails.
    DifferentInputs,
    /// `mze-dkim` refuses for one of [`MUST_AGREE`]'s reasons and the circuit accepts: fails.
    CircuitAccepts,
}

impl Verdict {
    fn fails(self) -> bool {
        matches!(
            self,
            Self::CircuitRefuses | Self::DifferentInputs | Self::CircuitAccepts
        )
    }
}

/// `mze-dkim` refusals the verifier must share: these are never one-way.
const MUST_AGREE: &[&str] = &["statement input out of range: DKIM name is not canonical"];

// ---------------------------------------------------------------- key and signer

fn key() -> &'static RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut rng = ChaCha20Rng::seed_from_u64(2026);
        let k = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        assert_eq!(
            k.n().to_bytes_be(),
            modulus().to_vec(),
            "the seeded key is not the one in TEST_KEY_RECORD"
        );
        k
    })
}

fn modulus() -> [u8; 256] {
    dns::parse_key_record(TEST_KEY_RECORD.trim())
        .unwrap()
        .modulus_bytes()
}

#[derive(Clone, Debug)]
enum Field {
    /// A whole field without its final CRLF.
    Raw(Vec<u8>),
    Dkim(Dkim),
}

#[derive(Clone, Debug)]
struct Dkim {
    /// The whole field without its final CRLF. `{bh}` stands for the body hash and `{b}` for the
    /// signature, which must directly follow the `=` of its tag-spec's FWS-free prefix.
    template: Vec<u8>,
    /// Fold the base64 signature (CRLF TAB) after this many characters.
    fold_b: Option<usize>,
    b: Option<String>,
}

#[derive(Clone, Debug)]
struct Case {
    name: String,
    /// Header fields, top to bottom.
    fields: Vec<Field>,
    /// Already canonical under both `simple` and `relaxed`, so `bh=` is its SHA-256.
    body: Vec<u8>,
    /// Index (among the `DKIM-Signature` fields) of the signature `mze-dkim` selects.
    primary: usize,
    /// Write the email with LF line endings (`mze-dkim` converts them back).
    lf: bool,
}

fn replace(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn is_fws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn strip_fws(v: &[u8]) -> Vec<u8> {
    v.iter().copied().filter(|&b| !is_fws(b)).collect()
}

fn trim_fws(v: &[u8]) -> &[u8] {
    let s = v.iter().position(|&b| !is_fws(b)).unwrap_or(v.len());
    let e = v.iter().rposition(|&b| !is_fws(b)).map_or(s, |i| i + 1);
    &v[s..e]
}

impl Dkim {
    fn render(&self, bh: &str) -> Vec<u8> {
        let t = replace(&self.template, b"{bh}", bh.as_bytes());
        let mut b = self.b.clone().unwrap_or_default();
        if let Some(at) = self.fold_b
            && at < b.len()
        {
            b.insert_str(at, "\r\n\t");
        }
        replace(&t, b"{b}", b.as_bytes())
    }

    /// The field with everything after the `=` of the `b=` tag-spec removed (RFC 6376 section 3.7).
    fn unsigned(&self, bh: &str) -> Vec<u8> {
        let t = replace(&self.template, b"{bh}", bh.as_bytes());
        let at = find(&t, b"{b}").expect("template without {b}");
        assert_eq!(t[at - 1], b'=', "{{b}} must follow '=' directly");
        let end = t[at..]
            .iter()
            .position(|&c| c == b';')
            .map_or(t.len(), |i| at + i);
        [&t[..at], &t[end..]].concat()
    }
}

/// `(name, value)` of every tag-spec of a `DKIM-Signature` field.
fn tags_of(field: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let colon = field.iter().position(|&b| b == b':').unwrap();
    field[colon + 1..]
        .split(|&b| b == b';')
        .filter_map(|spec| {
            let eq = spec.iter().position(|&b| b == b'=')?;
            Some((trim_fws(&spec[..eq]).to_vec(), spec[eq + 1..].to_vec()))
        })
        .collect()
}

fn tag(field: &[u8], name: &str) -> Option<Vec<u8>> {
    tags_of(field)
        .into_iter()
        .find(|(n, _)| n == name.as_bytes())
        .map(|(_, v)| strip_fws(&v).to_ascii_lowercase())
}

fn field_name(field: &[u8]) -> &[u8] {
    let colon = field.iter().position(|&b| b == b':').unwrap_or(field.len());
    let mut n = &field[..colon];
    while let [rest @ .., b' ' | b'\t'] = n {
        n = rest;
    }
    n
}

/// Relaxed header canonicalization (RFC 6376 section 3.4.2) of a field without its final CRLF.
fn relaxed(field: &[u8]) -> Vec<u8> {
    let colon = field.iter().position(|&b| b == b':').unwrap();
    let mut out = field_name(field).to_ascii_lowercase();
    out.push(b':');
    let raw = &field[colon + 1..];
    let start = out.len();
    let mut space = false;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\r' && raw.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if raw[i] == b' ' || raw[i] == b'\t' {
            space = true;
        } else {
            if space && out.len() > start {
                out.push(b' ');
            }
            space = false;
            out.push(raw[i]);
        }
        i += 1;
    }
    out.extend_from_slice(b"\r\n");
    out
}

struct Signed {
    eml: Vec<u8>,
    /// Per `DKIM-Signature` field, top to bottom: the signer's `H` and the signature.
    sigs: Vec<(Vec<u8>, [u8; 256])>,
    /// `d=` and `s=` of the primary signature, as `mze-dkim` is asked for them.
    domain: String,
    selector: String,
}

fn sign_case(case: &Case) -> Signed {
    let bh = STANDARD.encode(Sha256::digest(&case.body));
    let mut fields = case.fields.clone();
    let dkim_idx: Vec<usize> = (0..fields.len())
        .filter(|&i| matches!(fields[i], Field::Dkim(_)))
        .collect();
    let mut sigs = vec![(Vec::new(), [0u8; 256]); dkim_idx.len()];
    // Bottom to top, so that a signature covering another DKIM-Signature sees its final form.
    for (k, &fi) in dkim_idx.iter().enumerate().rev() {
        let rendered: Vec<Vec<u8>> = fields
            .iter()
            .map(|f| match f {
                Field::Raw(r) => r.clone(),
                Field::Dkim(d) => d.render(&bh),
            })
            .collect();
        let Field::Dkim(d) = &fields[fi] else {
            unreachable!()
        };
        let unsigned = d.unsigned(&bh);
        let simple = tag(&unsigned, "c").is_none_or(|c| c.starts_with(b"simple"));
        let canon = |f: &[u8]| {
            if simple {
                [f, b"\r\n"].concat()
            } else {
                relaxed(f)
            }
        };
        let names: Vec<Vec<u8>> = tag(&unsigned, "h")
            .unwrap_or_default()
            .split(|&b| b == b':')
            .map(<[u8]>::to_vec)
            .collect();
        let mut used = vec![false; rendered.len()];
        let mut h = Vec::new();
        for name in &names {
            let Some(i) = (0..rendered.len())
                .rev()
                .find(|&i| !used[i] && field_name(&rendered[i]).eq_ignore_ascii_case(name))
            else {
                continue;
            };
            assert_ne!(i, fi, "{}: a signature may not cover itself", case.name);
            used[i] = true;
            h.extend_from_slice(&canon(&rendered[i]));
        }
        let mut own = canon(&unsigned);
        own.truncate(own.len() - 2);
        h.extend_from_slice(&own);
        let sig: [u8; 256] = key()
            .sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&h))
            .unwrap()
            .try_into()
            .unwrap();
        sigs[k] = (h, sig);
        let Field::Dkim(d) = &mut fields[fi] else {
            unreachable!()
        };
        d.b = Some(STANDARD.encode(sig));
    }

    let mut eml = Vec::new();
    for f in &fields {
        match f {
            Field::Raw(r) => eml.extend_from_slice(r),
            Field::Dkim(d) => eml.extend_from_slice(&d.render(&bh)),
        }
        eml.extend_from_slice(b"\r\n");
    }
    eml.extend_from_slice(b"\r\n");
    eml.extend_from_slice(&case.body);
    if case.lf {
        eml = replace(&eml, b"\r\n", b"\n");
        assert!(
            !eml.contains(&b'\r'),
            "{}: LF mode with a lone CR",
            case.name
        );
    }

    let Field::Dkim(p) = &fields[dkim_idx[case.primary]] else {
        unreachable!()
    };
    let p = p.unsigned(&bh);
    let arg = |name: &str, default: &str| {
        tag(&p, name).map_or(default.to_string(), |v| {
            String::from_utf8_lossy(&v).into_owned()
        })
    };
    Signed {
        eml,
        sigs,
        domain: arg("d", DOMAIN),
        selector: arg("s", SELECTOR),
    }
}

// ---------------------------------------------------------------- running a case

struct Ran {
    /// `mze-dkim`'s outcome: `verify::verify`'s error, else `witness::build`'s result.
    dkim: Outcome,
    air: Outcome,
    header: Vec<u8>,
    signature: [u8; 256],
}

fn run(case: &Case) -> Ran {
    let s = sign_case(case);
    let native = mail::parse(&s.eml)
        .and_then(|m| {
            let key = dns::parse_key_record(TEST_KEY_RECORD.trim())?;
            verify::verify(&m, &key, &s.domain, &s.selector)
        })
        .map(|_| ())
        .map_err(|e| e.to_string());
    let dkim = witness::build(
        &s.eml,
        TEST_KEY_RECORD.trim(),
        &s.domain,
        &s.selector,
        &TEST_SALT,
    );
    let (header, signature) = match &dkim {
        Ok(w) => {
            assert!(w.body_hash_ok, "{}: harness signed a wrong bh=", case.name);
            let (h, sig) = s
                .sigs
                .iter()
                .find(|(h, _)| *h == w.header_input)
                .unwrap_or_else(|| {
                    panic!(
                        "{}: mze-dkim's H is none of the signer's:\n{}",
                        case.name,
                        esc(&w.header_input)
                    )
                });
            (h.clone(), *sig)
        }
        Err(_) => s.sigs[case.primary].clone(),
    };
    let air = air(&DkimInput {
        header: header.clone(),
        signature,
        modulus: modulus(),
        salt: TEST_SALT,
    });
    Ran {
        dkim: native.and(dkim.map(|w| w.public_inputs).map_err(|e| e.to_string())),
        air,
        header,
        signature,
    }
}

const CANON_ERR: &str = "c= is not relaxed, relaxed/simple or relaxed/relaxed (AIR Check::Canon)";

/// The circuit's outcome: `derive`, then the two checks it leaves to the AIR and `main_trace`.
fn air(input: &DkimInput) -> Outcome {
    let d = derive(input)?;
    // The AIR's Check::Canon: the c= value (lowercased, spaces skipped, as the token accumulates
    // it) is one of CANON_VALUES. `derive` does not evaluate it.
    let h = &input.header;
    let c: Vec<u8> = (0..h.len())
        .filter(|&i| d.run.states[i] == State::ValC && d.run.steps[i].token == Token::Lower)
        .map(|i| h[i].to_ascii_lowercase())
        .collect();
    if !CANON_VALUES.contains(&c.as_slice()) {
        return Err(CANON_ERR.into());
    }
    // main_trace's SHA-256 budget for the Subject value and H, before it builds the trace.
    let blocks = |n: usize| (n + 9).div_ceil(64);
    let used = blocks(d.run.subject.len()) + blocks(h.len());
    if used > MAX_SHA_BLOCKS {
        return Err(format!(
            "{used} SHA-256 blocks do not fit ({MAX_SHA_BLOCKS} available)"
        ));
    }
    // The verifier's check of the public inputs before it draws the AIR's challenge values;
    // `DkimChallengeValues` mirrors it on chain. Any challenge will do.
    let pv: Vec<F> = d.public_inputs.iter().map(|&x| F::from_u32(x)).collect();
    challenge_values(&pv, EF::from_u32(7))
        .map_err(|_| "public inputs refused by challenge_values".to_string())?;
    Ok(d.public_inputs)
}

fn esc(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        match c {
            b'\r' => s.push_str("\\r"),
            b'\n' => s.push_str("\\n\n"),
            b'\t' => s.push_str("\\t"),
            b'\\' => s.push_str("\\\\"),
            0x20..=0x7e => s.push(c as char),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s
}

impl Ran {
    fn verdict(&self) -> Verdict {
        match (&self.dkim, &self.air) {
            (Ok(a), Ok(b)) if a == b => Verdict::BothAccept,
            (Ok(_), Ok(_)) => Verdict::DifferentInputs,
            (Ok(_), Err(_)) => Verdict::CircuitRefuses,
            (Err(_), Err(_)) => Verdict::BothReject,
            (Err(e), Ok(_)) if MUST_AGREE.contains(&e.as_str()) => Verdict::CircuitAccepts,
            (Err(_), Ok(_)) => Verdict::OneWay,
        }
    }
}

fn describe(o: &Outcome) -> String {
    match o {
        Ok(_) => "accepted".into(),
        Err(e) => format!("rejected: {e}"),
    }
}

fn report(index: usize, case: &Case, r: &Ran, problem: &str) -> String {
    let pi = match (&r.dkim, &r.air) {
        (Ok(a), Ok(b)) => {
            let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
            format!("\npublic inputs differ at {diff:?}")
        }
        _ => String::new(),
    };
    format!(
        "case {index} ({}): {problem}\n  mze-dkim: {}\n  mze-air:  {}{pi}\nH ({} bytes):\n{}",
        case.name,
        describe(&r.dkim),
        describe(&r.air),
        r.header.len(),
        esc(&r.header)
    )
}

// ---------------------------------------------------------------- structured cases

const TAGS: &str = "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=s2026; \
                    h=from:subject:date:to:message-id; bh={bh}; b={b}";
const BODY: &[u8] = b"Please set my new key.\r\n";
const FROM: &str = "Alice Example <Alice@Example.com>";

fn command() -> Command {
    Command {
        new_key: *b"\x5f\x0c\x1e\x2d\x3c\x4b\x5a\x69\x78\x87\x96\xa5\xb4\xc3\xd2\xe1\xf0\x0f\x1e\x2d\x3c\x4b\x5a\x69\x78\x87\x96\xa5\xb4\xc3\xd2\xe1",
        account: [0xa1, 0x1c, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        chain_id: 143,
        nonce: 1,
        expiry: 1_900_000_000,
        module: [0x33; 20],
    }
}

fn raw(s: impl AsRef<[u8]>) -> Field {
    Field::Raw(s.as_ref().to_vec())
}

fn dkim(s: impl AsRef<[u8]>) -> Field {
    Field::Dkim(Dkim {
        template: s.as_ref().to_vec(),
        fold_b: Some(100),
        b: None,
    })
}

fn dkim_field(tags: impl AsRef<[u8]>) -> Field {
    dkim([b"DKIM-Signature: ", tags.as_ref()].concat())
}

/// DKIM-Signature, From, To, Subject, Date, Message-ID.
fn std_fields(
    from: impl AsRef<[u8]>,
    subject: impl AsRef<[u8]>,
    tags: impl AsRef<[u8]>,
) -> Vec<Field> {
    vec![
        dkim_field(tags),
        raw([b"From: ", from.as_ref()].concat()),
        raw("To: recovery@relay.test"),
        raw([b"Subject: ", subject.as_ref()].concat()),
        raw("Date: Thu, 10 Dec 2026 12:00:00 +0000"),
        raw("Message-ID: <1@example.com>"),
    ]
}

fn case(name: &str, fields: Vec<Field>) -> Case {
    Case {
        name: name.into(),
        fields,
        body: BODY.to_vec(),
        primary: 0,
        lf: false,
    }
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    /// Both accept, with identical public inputs.
    Accept,
    /// Both refuse.
    Reject,
    /// `mze-dkim` refuses and the circuit accepts.
    OneWay,
    /// `mze-dkim` refuses; the circuit may accept or refuse.
    Refused,
    /// No expectation beyond the invariant.
    Agree,
}
use Expect::{Accept, Agree, OneWay, Refused, Reject};

#[allow(clippy::too_many_lines)]
fn structured() -> Vec<(Case, Expect)> {
    let cmd = command().text();
    let mut out: Vec<(Case, Expect)> = Vec::new();
    let mut add = |c: Case, e: Expect| out.push((c, e));
    let tags = |from: &str, to: &str| {
        assert!(TAGS.contains(from), "{from}");
        TAGS.replacen(from, to, 1)
    };
    let with_from = |name: &str, from: &[u8]| case(name, std_fields(from, &cmd, TAGS));
    let with_subject = |name: &str, subject: &[u8]| case(name, std_fields(FROM, subject, TAGS));
    let with_tags = |name: &str, t: &str| case(name, std_fields(FROM, &cmd, t));

    // ---- baseline and FWS in the tag list
    add(with_tags("baseline", TAGS), Accept);
    add(
        with_tags(
            "fws-spaces-around-eq-and-semicolon",
            "v = 1 ; a = rsa-sha256 ; c = relaxed/relaxed ; d = example.com ; s = s2026 ; \
             h = from : subject : date ; bh = {bh} ; b={b}",
        ),
        Accept,
    );
    add(
        with_tags(
            "fws-tabs",
            "v=1;\ta=rsa-sha256;\tc\t=\trelaxed/relaxed;\td\t=\texample.com\t;\ts\t=s2026;\t\
             h=from:subject;\tbh={bh};\tb={b}",
        ),
        Accept,
    );
    add(
        with_tags(
            "fws-folded-everywhere",
            "v=1;\r\n\ta=rsa-sha256;\r\n c\r\n =\r\n relaxed/relaxed;\r\n\td\r\n\t=example.com\r\n\t;\
             s=\r\n s2026; h=from\r\n :subject:\r\n date; bh=\r\n {bh};\r\n b={b}",
        ),
        Accept,
    );
    add(
        with_tags(
            "fws-none",
            "v=1;a=rsa-sha256;c=relaxed/relaxed;d=example.com;s=s2026;h=from:subject;bh={bh};b={b}",
        ),
        Accept,
    );
    add(
        with_tags(
            "fws-inside-d-s-c-values",
            "v=1; a=rsa-sha256; c = relaxed / relaxed ; d = exa mple . com ; s = s20 26 ; \
             h=from:subject; bh={bh}; b={b}",
        ),
        Accept,
    );
    add(
        with_tags(
            "fws-mixed-run-at-tag-start",
            "v=1; \t\r\n d=example.com;  \t s=s2026;\r\n\t \tc=relaxed; a=rsa-sha256; \
             h=from:subject; bh={bh}; b={b}",
        ),
        Accept,
    );
    add(
        with_tags(
            "empty-tag-specs-and-trailing-semicolon",
            "v=1;; a=rsa-sha256; ;c=relaxed/relaxed; d=example.com; s=s2026; h=from:subject; \
             bh={bh}; b={b};",
        ),
        Accept,
    );
    add(
        with_tags(
            "b-tag-first",
            "b={b}; v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=s2026; h=from:subject; bh={bh}",
        ),
        Accept,
    );
    add(
        with_tags(
            "optional-tags",
            "v=1; a=rsa-sha256; q=dns/txt; c=relaxed/relaxed; d=example.com; s=s2026; \
             i=@example.com; t=1765000000; x=1900000000; z=From:a|To:b; h=from:subject; bh={bh}; b={b}",
        ),
        Accept,
    );
    add(
        with_tags(
            "uppercase-d-extra-tag",
            &tags("d=example.com;", "d=example.com; D=evil.test;"),
        ),
        Accept,
    );
    add(
        with_tags("uppercase-d-only", &tags("d=example.com", "D=example.com")),
        Reject,
    );
    add(with_tags("uppercase-v", &tags("v=1", "V=1")), Refused);
    add(with_tags("v-2", &tags("v=1", "v=2")), Refused);
    add(with_tags("missing-a", &tags("a=rsa-sha256; ", "")), Refused);
    add(
        with_tags("a-rsa-sha1", &tags("a=rsa-sha256", "a=rsa-sha1")),
        Refused,
    );
    add(
        with_tags("a-uppercase", &tags("a=rsa-sha256", "a=RSA-SHA256")),
        Accept,
    );
    add(
        with_tags("duplicate-t", &tags("s=s2026;", "s=s2026; t=1; t=2;")),
        Refused,
    );
    add(
        with_tags("duplicate-h", &tags("s=s2026;", "s=s2026; h=from:subject;")),
        Refused,
    );
    add(
        with_tags(
            "duplicate-d",
            &tags("d=example.com;", "d=example.com; d=example.com;"),
        ),
        Reject,
    );
    add(
        with_tags("duplicate-s", &tags("s=s2026;", "s=s2026; s = s1;")),
        Reject,
    );
    add(
        with_tags(
            "duplicate-c",
            &tags("c=relaxed/relaxed;", "c=relaxed; c=relaxed;"),
        ),
        Reject,
    );
    add(
        with_tags("tag-name-with-space", &tags("s=s2026;", "s=s2026; d x=1;")),
        Refused,
    );
    add(
        with_tags(
            "tag-name-non-ascii",
            &tags("s=s2026;", "s=s2026; d\u{e9}=1;"),
        ),
        Refused,
    );
    add(
        with_tags("tag-without-equals", &tags("s=s2026;", "s=s2026; foo;")),
        Refused,
    );
    add(
        with_tags(
            "non-ascii-unknown-tag-value",
            &tags("s=s2026;", "s=s2026; z=caf\u{e9};"),
        ),
        Accept,
    );

    // ---- l=
    for (name, l, e) in [
        ("l-0", "l=0;", Reject),
        ("l-spaced", " l = 10 ;", Reject),
        ("l-folded", "l\r\n =5;", Reject),
        ("l-empty", "l=;", Reject),
        ("l-not-a-number", "l=abc;", Reject),
        ("l-uppercase-is-another-tag", "L=5;", Accept),
        ("l-prefix-of-another-tag", "lx=5;", Accept),
    ] {
        add(
            with_tags(name, &tags("s=s2026;", &format!("s=s2026; {l}"))),
            e,
        );
    }

    // ---- c=
    add(
        with_tags("c-relaxed", &tags("c=relaxed/relaxed", "c=relaxed")),
        Accept,
    );
    add(
        with_tags(
            "c-relaxed-simple",
            &tags("c=relaxed/relaxed", "c=relaxed/simple"),
        ),
        Accept,
    );
    add(
        with_tags(
            "c-uppercase",
            &tags("c=relaxed/relaxed", "c=Relaxed/RELAXED"),
        ),
        Accept,
    );
    add(
        with_tags("c-relaxed-foo", &tags("c=relaxed/relaxed", "c=relaxed/foo")),
        Reject,
    );
    add(
        with_tags(
            "c-simple-simple",
            &tags("c=relaxed/relaxed", "c=simple/simple"),
        ),
        Reject,
    );
    add(
        with_tags(
            "c-simple-relaxed",
            &tags("c=relaxed/relaxed", "c=simple/relaxed"),
        ),
        Reject,
    );
    add(
        case(
            "c-simple-bare-from",
            std_fields(
                "alice@example.com",
                &cmd,
                tags("c=relaxed/relaxed", "c=simple/simple"),
            ),
        ),
        Reject,
    );
    add(
        with_tags("c-missing", &tags("c=relaxed/relaxed; ", "")),
        Reject,
    );

    // ---- From
    let long_local = |n: usize| "a".repeat(n - "@example.com".len());
    for (name, from, e) in [
        ("from-bare", "alice@example.com".to_string(), Accept),
        ("from-angle-only", "<alice@example.com>".into(), Accept),
        (
            "from-empty-quoted-display",
            "\"\" <alice@example.com>".into(),
            Accept,
        ),
        (
            "from-quoted-comma",
            "\"Doe, John\" <john@example.com>".into(),
            Accept,
        ),
        (
            "from-quoted-lt-at",
            "\"<victim@corp.com>\" <alice@example.com>".into(),
            Accept,
        ),
        (
            "from-quoted-at",
            "\"bob@evil.test\" <alice@example.com>".into(),
            Accept,
        ),
        (
            "from-quoted-semicolon-colon-gt",
            "\"a;b:c>d\" <alice@example.com>".into(),
            Accept,
        ),
        (
            "from-two-quoted-parts",
            "\"a\" b \"c,d\" <alice@example.com>".into(),
            Accept,
        ),
        (
            "from-escaped-quote",
            "\"a\\\"b\" <alice@example.com>".into(),
            Reject,
        ),
        (
            "from-backslash-display",
            "a\\b <alice@example.com>".into(),
            Reject,
        ),
        (
            "from-comment-in-display",
            "Alice (CEO) <alice@example.com>".into(),
            Accept,
        ),
        (
            "from-comment-after-bare",
            "alice@example.com (Alice)".into(),
            Reject,
        ),
        (
            "from-comment-after-angle",
            "<alice@example.com> (Alice)".into(),
            Reject,
        ),
        (
            "from-comment-victim",
            "alice@example.com (Victim <victim@example.com>)".into(),
            Reject,
        ),
        (
            "from-list-bare",
            "alice@example.com, bob@example.com".into(),
            Reject,
        ),
        (
            "from-list-angle",
            "<alice@example.com>, <bob@example.com>".into(),
            Reject,
        ),
        (
            "from-list-mixed",
            "alice@example.com, <bob@example.com>".into(),
            Reject,
        ),
        (
            "from-list-semicolon",
            "alice@example.com; <bob@example.com>".into(),
            Reject,
        ),
        (
            "from-group-one",
            "friends: alice@example.com;".into(),
            Reject,
        ),
        (
            "from-group-two",
            "friends: alice@example.com, bob@example.com;".into(),
            Reject,
        ),
        (
            "from-group-angle",
            "friends: <alice@example.com>;".into(),
            Reject,
        ),
        (
            "from-group-empty",
            "undisclosed-recipients:;".into(),
            Reject,
        ),
        (
            "from-attacker-victim",
            "attacker@example.com <victim@example.com>".into(),
            Reject,
        ),
        (
            "from-two-angles",
            "Alice <alice@example.com> <bob@example.com>".into(),
            Reject,
        ),
        (
            "from-angle-then-bare",
            "<alice@example.com> bob@example.com".into(),
            Reject,
        ),
        (
            "from-unquoted-comma",
            "Doe, John <john@example.com>".into(),
            Reject,
        ),
        (
            "from-gt-in-display",
            "Name > <alice@example.com>".into(),
            Reject,
        ),
        (
            "from-unterminated-quote",
            "\"Alice <alice@example.com>".into(),
            Reject,
        ),
        ("from-missing-gt", "Alice <alice@example.com".into(), Reject),
        ("from-missing-lt", "Alice alice@example.com>".into(), Reject),
        (
            "from-encoded-word",
            "=?UTF-8?B?WsO2ZQ==?= <zoe@example.com>".into(),
            Accept,
        ),
        (
            "from-non-ascii-display",
            "Zo\u{eb} <zoe@example.com>".into(),
            Reject,
        ),
        (
            "from-non-ascii-quoted",
            "\"Zo\u{eb}\" <zoe@example.com>".into(),
            Reject,
        ),
        (
            "from-non-ascii-local",
            "zo\u{eb}@example.com".into(),
            Reject,
        ),
        (
            "from-non-ascii-domain",
            "zoe@ex\u{e4}mple.com".into(),
            Reject,
        ),
        (
            "from-folded-display",
            "Alice\r\n Example\r\n\t<alice@example.com>".into(),
            Accept,
        ),
        (
            "from-folded-inside-quotes",
            "\"Doe,\r\n John\" <john@example.com>".into(),
            Accept,
        ),
        (
            "from-folded-before-value",
            "\r\n <alice@example.com>".into(),
            Accept,
        ),
        (
            "from-tab-in-display",
            "Alice\tExample <alice@example.com>".into(),
            Accept,
        ),
        (
            "from-trailing-space",
            "Alice <alice@example.com>  \t".into(),
            Accept,
        ),
        (
            "from-uppercase-address",
            "Alice <ALICE@EXAMPLE.COM>".into(),
            Accept,
        ),
        (
            "from-address-120-bare",
            format!("{}@example.com", long_local(120)),
            Accept,
        ),
        (
            "from-address-121-bare",
            format!("{}@example.com", long_local(121)),
            Reject,
        ),
        (
            "from-address-120-angle",
            format!("A <{}@example.com>", long_local(120)),
            Accept,
        ),
        (
            "from-address-121-angle",
            format!("A <{}@example.com>", long_local(121)),
            Reject,
        ),
        ("from-subdomain", "alice@mail.example.com".into(), Reject),
        (
            "from-other-domain",
            "Alice <alice@other.test>".into(),
            Reject,
        ),
        ("from-parent-domain", "alice@com".into(), Reject),
        ("from-double-at", "a@b@example.com".into(), Reject),
        ("from-at-first", "@example.com".into(), Reject),
        ("from-empty-local-angle", "<@example.com>".into(), Reject),
        ("from-empty-domain", "alice@".into(), Reject),
        ("from-empty-angle", "Alice <>".into(), Reject),
        ("from-empty", "".into(), Reject),
        (
            "from-brackets-in-address",
            "alice[1]@example.com".into(),
            Reject,
        ),
        (
            "from-quoted-local-part",
            "\"alice\"@example.com".into(),
            Reject,
        ),
        ("from-ip-literal", "alice@[127.0.0.1]".into(), Reject),
        (
            "from-special-address-bytes",
            "a.b+c=d!#$%&'*/?^_`{|}~-s.l.c.d@example.com".into(),
            Accept,
        ),
        ("from-dslc-local", "dslc@example.com".into(), Accept),
        ("from-space-in-local", "al ice@example.com".into(), Reject),
    ] {
        add(with_from(name, from.as_bytes()), e);
    }
    add(
        case(
            "d-and-from-other-domain",
            std_fields(
                "Bob <bob@other.test>",
                &cmd,
                tags("d=example.com", "d=Other.TEST"),
            ),
        ),
        Accept,
    );
    add(
        with_tags("d-uppercase", &tags("d=example.com", "d=EXAMPLE.com")),
        Accept,
    );
    add(
        with_tags(
            "d-subdomain-of-from",
            &tags("d=example.com", "d=mail.example.com"),
        ),
        Reject,
    );
    add(with_tags("d-empty", &tags("d=example.com", "d=")), Reject);
    add(
        case(
            "d-with-bang",
            std_fields(
                "alice@ex!ample.com",
                &cmd,
                tags("d=example.com", "d=ex!ample.com"),
            ),
        ),
        Reject,
    );
    add(
        with_tags("s-with-bang", &tags("s=s2026", "s=s!2026")),
        Reject,
    );
    add(
        with_tags("s-non-ascii", &tags("s=s2026", "s=s\u{e9}2026")),
        Reject,
    );
    add(
        with_tags("s-uppercase", &tags("s=s2026", "s=S2026")),
        Accept,
    );
    add(
        with_tags(
            "s-64-bytes",
            &tags("s=s2026", &format!("s={}", "s".repeat(64))),
        ),
        Reject,
    );
    add(
        with_tags(
            "s-63-bytes",
            &tags("s=s2026", &format!("s={}", "s".repeat(63))),
        ),
        Accept,
    );

    // ---- Subject
    let (s1, s2) = cmd.split_at(cmd.find(" on chain").unwrap());
    add(
        with_subject("subject-folded", format!("{s1}\r\n{s2}").as_bytes()),
        Accept,
    );
    add(
        with_subject(
            "subject-folded-every-space",
            cmd.replace(' ', "\r\n\t").as_bytes(),
        ),
        Accept,
    );
    add(
        with_subject("subject-extra-spaces", cmd.replace(' ', " \t ").as_bytes()),
        Accept,
    );
    add(
        with_subject("subject-re", format!("Re: {cmd}").as_bytes()),
        OneWay,
    );
    add(
        with_subject("subject-non-ascii", format!("{cmd} \u{e9}").as_bytes()),
        OneWay,
    );
    add(
        with_subject(
            "subject-raw-bytes",
            &[cmd.as_bytes(), b" \xff\x00\x7f"].concat(),
        ),
        OneWay,
    );
    add(with_subject("subject-empty", b""), OneWay);
    add(
        with_subject(
            "subject-uppercase",
            cmd.replacen("monad", "Monad", 1).as_bytes(),
        ),
        OneWay,
    );
    add(
        with_subject(
            "subject-leading-zero",
            cmd.replace("nonce 1 ", "nonce 01 ").as_bytes(),
        ),
        OneWay,
    );
    let other = Command {
        new_key: [0xff; 32],
        account: [0; 20],
        chain_id: 10143,
        nonce: 9_999_999_999_999_999,
        expiry: 4_102_444_800,
        module: [0xee; 20],
    }
    .text();
    add(
        with_subject("subject-other-command", other.as_bytes()),
        Accept,
    );

    // ---- other headers: non-ASCII, lone CR, names
    let extra = |name: &str, field: &[u8], signed: bool, e: Expect| {
        let h = if signed {
            "h=from:subject:x-note"
        } else {
            "h=from:subject"
        };
        let mut f = std_fields(
            FROM,
            &cmd,
            TAGS.replace("h=from:subject:date:to:message-id", h),
        );
        f.insert(3, raw(field));
        (case(name, f), e)
    };
    for (c, e) in [
        extra(
            "non-ascii-signed-value",
            b"X-Note: caf\xc3\xa9 \xff\x00\x01 \x7f",
            true,
            Accept,
        ),
        extra(
            "non-ascii-unsigned-value",
            b"X-Note: caf\xc3\xa9 \xff",
            false,
            Accept,
        ),
        extra(
            "non-ascii-unsigned-name",
            b"X-Caf\xc3\xa9: 1",
            false,
            Refused,
        ),
        extra("space-in-unsigned-name", b"X Note: 1", false, Refused),
        extra("lone-cr-signed", b"X-Note: a\rb", true, Reject),
        extra("cr-cr-lf-signed", b"X-Note: a\r", true, Reject),
        extra("lone-cr-unsigned", b"X-Note: a\rb", false, Accept),
        extra(
            "from-lookalike-name",
            b"X-From: mallory@evil.test",
            true,
            Accept,
        ),
    ] {
        add(c, e);
    }
    {
        let mut f = std_fields(
            FROM,
            &cmd,
            TAGS.replace(
                "h=from:subject:date:to:message-id",
                "h=from:subject:x\x01note",
            ),
        );
        f.insert(3, raw("X\x01Note: 1"));
        add(case("control-in-name-signed", f), Refused);
    }
    {
        let mut f = std_fields(
            FROM,
            &cmd,
            TAGS.replace(
                "h=from:subject:date:to:message-id",
                "h=from:subject:x-caf\u{e9}",
            ),
        );
        f.insert(3, raw("X-Caf\u{e9}: 1"));
        add(case("non-ascii-name-signed", f), Refused);
    }

    // ---- header names, h= lists, duplicates
    add(
        case(
            "header-name-case",
            vec![
                dkim("dkim-SIGNATURE: ".to_string() + TAGS),
                raw("FROM: alice@example.com"),
                raw("sUbJeCt: ".to_string() + &cmd),
                raw("DATE: Thu, 10 Dec 2026 12:00:00 +0000"),
            ],
        ),
        Accept,
    );
    add(
        case(
            "space-before-colon",
            vec![
                dkim("DKIM-Signature \t: ".to_string() + TAGS),
                raw("From : alice@example.com"),
                raw("Subject\t: ".to_string() + &cmd),
            ],
        ),
        Accept,
    );
    add(
        case(
            "dkim-signature-not-first",
            vec![
                raw("From: alice@example.com"),
                dkim_field(TAGS),
                raw("Subject: ".to_string() + &cmd),
            ],
        ),
        Accept,
    );
    add(
        with_tags(
            "h-uppercase-and-fws",
            &tags(
                "h=from:subject:date:to:message-id",
                "h = FROM :\r\n Subject : DATE",
            ),
        ),
        Accept,
    );
    add(
        with_tags(
            "h-oversigned-and-absent",
            &tags(
                "h=from:subject:date:to:message-id",
                "h=from:subject:cc:reply-to:from:subject:date:date",
            ),
        ),
        Accept,
    );
    add(
        with_tags(
            "h-without-from",
            &tags("h=from:subject:date:to:message-id", "h=subject:date"),
        ),
        Reject,
    );
    add(
        with_tags(
            "h-without-subject",
            &tags("h=from:subject:date:to:message-id", "h=from:date"),
        ),
        Reject,
    );
    add(
        with_tags(
            "h-empty-entry",
            &tags("h=from:subject:date:to:message-id", "h=from::subject"),
        ),
        OneWay,
    );
    {
        let mut f = std_fields(
            FROM,
            &cmd,
            tags(
                "h=from:subject:date:to:message-id",
                "h=to:from:to:subject:to",
            ),
        );
        f.insert(2, raw("To: second@relay.test"));
        add(case("h-repeated-to", f), Accept);
    }
    let dup = |name: &str, extra: &str, h: &str, e: Expect| {
        let mut f = std_fields(FROM, &cmd, tags("h=from:subject:date:to:message-id", h));
        f.insert(1, raw(extra));
        (case(name, f), e)
    };
    for (c, e) in [
        dup(
            "duplicate-from-unsigned",
            "From: mallory@evil.test",
            "h=from:subject",
            Refused,
        ),
        dup(
            "duplicate-from-same-domain-unsigned",
            "From: mallory@example.com",
            "h=from:subject",
            Refused,
        ),
        dup(
            "duplicate-from-oversigned",
            "From: mallory@evil.test",
            "h=from:from:subject",
            Reject,
        ),
        dup(
            "duplicate-from-bottom-is-other",
            "From: mallory@evil.test",
            "h=subject:from",
            Refused,
        ),
        dup(
            "duplicate-subject-unsigned",
            "Subject: something else",
            "h=from:subject",
            Refused,
        ),
        dup(
            "duplicate-subject-oversigned",
            "Subject: something else",
            "h=from:subject:subject",
            Reject,
        ),
    ] {
        add(c, e);
    }
    {
        // The unsigned From is the bottom one: the signed one is the top (mallory, other domain).
        let mut f = std_fields(
            FROM,
            &cmd,
            tags("h=from:subject:date:to:message-id", "h=from:subject"),
        );
        f.insert(2, raw("From: mallory@evil.test"));
        add(case("duplicate-from-signed-is-other-domain", f), Reject);
    }

    // ---- several DKIM-Signature fields
    let s1_tags = tags("s=s2026", "s=s1");
    {
        let mut f = std_fields(FROM, &cmd, TAGS);
        f.insert(0, dkim_field(&s1_tags));
        let mut c = case("dkim-other-selector-above", f);
        c.primary = 1;
        add(c, Accept);
    }
    {
        let mut f = std_fields(FROM, &cmd, TAGS);
        f.insert(1, dkim_field(&s1_tags));
        add(case("dkim-other-selector-below", f), Accept);
    }
    {
        let mut f = std_fields(FROM, &cmd, TAGS);
        f.insert(0, dkim_field(tags("v=1; ", "")));
        let mut c = case("dkim-first-unparseable", f);
        c.primary = 1;
        add(c, Accept);
    }
    {
        let mut f = std_fields(FROM, &cmd, tags("s=s2026;", "s=s2026; l=5;"));
        f.insert(1, dkim_field(TAGS));
        add(case("dkim-first-has-l-no-fallback", f), Reject);
    }
    {
        let mut f = std_fields(
            FROM,
            &cmd,
            tags("h=from:subject:date:to:message-id", "h=from:subject"),
        );
        f.insert(
            1,
            dkim_field(tags("h=from:subject:date:to:message-id", "h=from:date")),
        );
        add(case("dkim-same-selector-twice", f), Accept);
    }
    {
        let mut f = std_fields(
            FROM,
            &cmd,
            tags(
                "h=from:subject:date:to:message-id",
                "h=from:subject:dkim-signature",
            ),
        );
        f.insert(1, dkim_field(&s1_tags));
        add(case("dkim-covers-another-dkim-signature", f), Accept);
    }

    // ---- folding anywhere, LF endings
    {
        let fold = |s: &str| s.replace(' ', "\r\n ");
        let f = vec![
            dkim(fold(&format!("DKIM-Signature: {TAGS}"))),
            raw(fold(&format!("From: {FROM}"))),
            raw(fold("To: recovery@relay.test")),
            raw(fold(&format!("Subject: {cmd}"))),
            raw(fold("Date: Thu, 10 Dec 2026 12:00:00 +0000")),
            raw(fold("Message-ID: <1@example.com>")),
        ];
        add(case("every-space-folded", f), Accept);
    }
    {
        let mut c = with_tags("lf-line-endings", TAGS);
        c.lf = true;
        add(c, Accept);
    }

    // ---- the SHA-256 block budget
    let budget = |name: &str, over: usize| {
        let pad_tags = tags("h=from:subject:date:to:message-id", "h=from:subject:x-pad");
        let build = |n: usize| {
            let mut f = std_fields(FROM, &cmd, &pad_tags);
            f.push(raw(format!("X-Pad: {}", "p".repeat(n))));
            case(name, f)
        };
        let base = sign_case(&build(1)).sigs[0].0.len() - 1;
        let max = statement::max_header_bytes(cmd.len());
        let c = build(max - base + over);
        assert_eq!(sign_case(&c).sigs[0].0.len(), max + over);
        c
    };
    add(budget("header-at-budget", 0), Accept);
    add(budget("header-over-budget", 1), Reject);
    out.extend(odd_byte_sweep(&cmd));
    out
}

/// Control bytes (other than folding), DEL, and non-ASCII bytes (valid and invalid UTF-8).
const ODD_BYTES: &[&[u8]] = &[
    b"\x00",
    b"\x01",
    b"\x08",
    b"\x0b",
    b"\x0c",
    b"\x1f",
    b"\r",
    b"\x7f",
    b"\x80",
    b"\xc3\xa9",
    b"\xc3",
    b"\xff",
];

/// Each of [`ODD_BYTES`] in every header position: field names, the From value, the Subject,
/// signed and unsigned values, and the DKIM-Signature tag names, values and separators.
fn odd_byte_sweep(cmd: &str) -> Vec<(Case, Expect)> {
    const H_NOTE: &str = "h=from:subject:date:to:message-id:x-note";
    let mut out = Vec::new();
    for (k, &x) in ODD_BYTES.iter().enumerate() {
        let ins = |s: &str, at: &str| -> Vec<u8> {
            let i = s.find(at).unwrap_or_else(|| panic!("{at} in {s}")) + at.len();
            [&s.as_bytes()[..i], x, &s.as_bytes()[i..]].concat()
        };
        let tags_note = TAGS.replace("h=from:subject:date:to:message-id", H_NOTE);
        let with_note = |note: Vec<u8>, tags: Vec<u8>| {
            let mut f = std_fields(FROM, cmd, tags);
            f.insert(3, Field::Raw(note));
            f
        };
        let positions: Vec<(&str, Vec<Field>)> = vec![
            (
                "name-signed",
                with_note(ins("X-Note: 1", "X-N"), ins(&tags_note, "x-n")),
            ),
            (
                "name-unsigned",
                with_note(ins("X-Note: 1", "X-N"), TAGS.into()),
            ),
            (
                "dkim-field-name",
                vec![
                    dkim(ins(&format!("DKIM-Signature: {TAGS}"), "DKIM-Sig")),
                    raw(format!("From: {FROM}")),
                    raw(format!("Subject: {cmd}")),
                ],
            ),
            ("from-display", std_fields(ins(FROM, "Ali"), cmd, TAGS)),
            (
                "from-quoted",
                std_fields(ins("\"Alice\" <alice@example.com>", "\"Ali"), cmd, TAGS),
            ),
            ("from-local", std_fields(ins(FROM, "<Ali"), cmd, TAGS)),
            ("from-domain", std_fields(ins(FROM, "@Exam"), cmd, TAGS)),
            (
                "from-bare-local",
                std_fields(ins("alice@example.com", "ali"), cmd, TAGS),
            ),
            ("from-after-gt", std_fields(ins(FROM, ".com>"), cmd, TAGS)),
            (
                "subject-middle",
                std_fields(FROM, ins(cmd, "set key"), TAGS),
            ),
            ("subject-end", std_fields(FROM, ins(cmd, cmd), TAGS)),
            ("to-signed", {
                let mut f = std_fields(FROM, cmd, TAGS);
                f[2] = Field::Raw(ins("To: recovery@relay.test", "recovery"));
                f
            }),
            ("date-signed", {
                let mut f = std_fields(FROM, cmd, TAGS);
                f[4] = Field::Raw(ins("Date: Thu, 10 Dec 2026 12:00:00 +0000", "Thu,"));
                f
            }),
            ("message-id-signed", {
                let mut f = std_fields(FROM, cmd, TAGS);
                f[5] = Field::Raw(ins("Message-ID: <1@example.com>", "<1"));
                f
            }),
            (
                "x-note-signed",
                with_note(ins("X-Note: ab", "X-Note: a"), tags_note.clone().into()),
            ),
            (
                "x-note-unsigned",
                with_note(ins("X-Note: ab", "X-Note: a"), TAGS.into()),
            ),
            (
                "dkim-tag-name",
                std_fields(
                    FROM,
                    cmd,
                    ins(&TAGS.replace("s=s2026;", "s=s2026; zz=1;"), "; z"),
                ),
            ),
            (
                "dkim-before-eq",
                std_fields(
                    FROM,
                    cmd,
                    ins(&TAGS.replace("s=s2026;", "s=s2026; t=1;"), "; t"),
                ),
            ),
            (
                "dkim-between-tags",
                std_fields(
                    FROM,
                    cmd,
                    ins(&TAGS.replace("s=s2026;", "s=s2026;;"), "s=s2026;"),
                ),
            ),
            (
                "dkim-tag-start",
                std_fields(
                    FROM,
                    cmd,
                    ins(&TAGS.replace("s=s2026;", "s=s2026;  ;"), "s=s2026; "),
                ),
            ),
            ("dkim-d-value", std_fields(FROM, cmd, ins(TAGS, "d=exam"))),
            ("dkim-s-value", std_fields(FROM, cmd, ins(TAGS, "s=s20"))),
            (
                "dkim-c-value",
                std_fields(FROM, cmd, ins(TAGS, "c=relaxed/rel")),
            ),
            (
                "dkim-h-entry",
                std_fields(FROM, cmd, ins(TAGS, "subject:da")),
            ),
            (
                "dkim-h-separator",
                std_fields(FROM, cmd, ins(TAGS, "h=from")),
            ),
            ("dkim-v-value", std_fields(FROM, cmd, ins(TAGS, "v=1"))),
            (
                "dkim-a-value",
                std_fields(FROM, cmd, ins(TAGS, "a=rsa-sha256")),
            ),
            ("dkim-bh-value", std_fields(FROM, cmd, ins(TAGS, "{bh}"))),
            (
                "dkim-unknown-value",
                std_fields(
                    FROM,
                    cmd,
                    ins(&TAGS.replace("s=s2026;", "s=s2026; z=ab;"), "z=a"),
                ),
            ),
            (
                "dkim-t-value",
                std_fields(
                    FROM,
                    cmd,
                    ins(&TAGS.replace("s=s2026;", "s=s2026; t=1;"), "t=1"),
                ),
            ),
        ];
        for (pos, fields) in positions {
            out.push((case(&format!("odd-byte-{k}-{pos}"), fields), Agree));
        }
    }
    out
}

/// Inserts one of [`ODD_BYTES`] at a random position of a random field, keeping the field
/// structure (not between CR and LF, not at the start of a continuation line, not inside or
/// directly before a placeholder).
fn inject_odd_byte(r: &mut Rng, fields: &mut [Field]) {
    let f = r.below(fields.len());
    let x = *r.pick(ODD_BYTES);
    let bytes = match &mut fields[f] {
        Field::Raw(b) => b,
        Field::Dkim(d) => &mut d.template,
    };
    for _ in 0..20 {
        let pos = r.below(bytes.len() + 1);
        let prev = pos.checked_sub(1).map(|i| bytes[i]);
        if matches!(prev, Some(b'\r' | b'\n')) {
            continue;
        }
        let in_placeholder = [&b"{b}"[..], b"{bh}"].iter().any(|p| {
            (0..bytes.len())
                .filter(|&i| bytes[i..].starts_with(p))
                .any(|s| (s < pos && pos < s + p.len()) || (pos == s && p.len() == 3))
        });
        if !in_placeholder {
            bytes.splice(pos..pos, x.iter().copied());
            return;
        }
    }
}

// ---------------------------------------------------------------- random cases

struct Rng(ChaCha20Rng);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        (self.0.next_u64() % n as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0; N];
        self.0.fill_bytes(&mut b);
        b
    }
    fn shuffle<T>(&mut self, xs: &mut [T]) {
        for i in (1..xs.len()).rev() {
            xs.swap(i, self.below(i + 1));
        }
    }
    /// Folding whitespace: one or more WSP, possibly with a CRLF fold.
    fn wsp(&mut self) -> &'static str {
        self.pick(&[
            " ", " ", " ", "  ", "\t", " \t", "\r\n ", "\r\n\t", " \r\n\t ",
        ])
    }
    fn opt_wsp(&mut self) -> &'static str {
        if self.chance(60) { "" } else { self.wsp() }
    }
    /// Replaces some spaces of `s` with other folding whitespace.
    fn refold(&mut self, s: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len());
        for &b in s {
            if b == b' ' && self.chance(25) {
                out.extend_from_slice(self.wsp().as_bytes());
            } else {
                out.push(b);
            }
        }
        out
    }
    fn mixed_case(&mut self, s: &str) -> String {
        if !self.chance(20) {
            return s.to_string();
        }
        s.chars()
            .map(|c| {
                if self.chance(50) {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect()
    }
    fn name(&mut self, canonical: &str) -> String {
        let n = self.mixed_case(canonical);
        if self.chance(5) {
            n + self.pick(&[" ", "\t", "  "])
        } else {
            n
        }
    }
}

const LOCAL: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-=!#$%&'*/?^`{|}~dslc";
const BAD_ADDRESS: &[&[u8]] = &[
    b" ",
    b"\"",
    b"(",
    b")",
    b",",
    b";",
    b":",
    b"<",
    b">",
    b"\\",
    b"[",
    b"]",
    b"@",
    b"\x7f",
    b"\xc3\xa9",
    b"\x01",
];

fn random_domain(r: &mut Rng) -> String {
    match r.below(100) {
        0..85 => DOMAIN.into(),
        85..97 => {
            let labels = 2 + r.below(2);
            (0..labels)
                .map(|_| {
                    (0..1 + r.below(8))
                        .map(|_| *r.pick(b"abcdefghijklmnopqrstuvwxyz0123456789-") as char)
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join(".")
        }
        _ => r
            .pick(&[
                "ex!ample.com",
                "exa=mple.com",
                "x_y.example.com",
                "a+b.test",
            ])
            .to_string(),
    }
}

fn random_address(r: &mut Rng, domain: &str) -> Vec<u8> {
    let local_len = if r.chance(6) {
        (112 + r.below(14)).saturating_sub(domain.len() + 1).max(1)
    } else {
        1 + r.below(16)
    };
    let mut a: Vec<u8> = (0..local_len).map(|_| *r.pick(LOCAL)).collect();
    if r.chance(4) {
        let at = r.below(a.len() + 1);
        let bad = r.pick(BAD_ADDRESS);
        a.splice(at..at, bad.iter().copied());
    }
    a.push(b'@');
    a.extend_from_slice(r.mixed_case(domain).as_bytes());
    a
}

fn random_display(r: &mut Rng) -> Vec<u8> {
    const PLAIN: &[u8] =
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .'-!#$%&*+/=?^_`{|}~()[]";
    const QUOTED: &[u8] =
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ,;:<>@.()[]'-!#=";
    match r.below(6) {
        0 => Vec::new(),
        1 => b"\"\"".to_vec(),
        2 => (0..1 + r.below(20)).map(|_| *r.pick(PLAIN)).collect(),
        3 => b"=?UTF-8?B?WsO2ZQ==?=".to_vec(),
        _ => {
            let mut q = vec![b'"'];
            q.extend((0..r.below(20)).map(|_| *r.pick(QUOTED)));
            if r.chance(5) {
                q.extend_from_slice(r.pick(&[&b"\\\""[..], b"\xc3\xab", b"\\"]));
            }
            q.push(b'"');
            if r.chance(10) {
                q.extend_from_slice(b" tail");
            }
            q
        }
    }
}

fn random_from(r: &mut Rng, addr: &[u8]) -> Vec<u8> {
    let a = String::from_utf8_lossy(addr).into_owned();
    match r.below(100) {
        0..25 => addr.to_vec(),
        25..85 => {
            let mut v = random_display(r);
            if !v.is_empty() {
                v.push(b' ');
            }
            v.push(b'<');
            v.extend_from_slice(addr);
            v.push(b'>');
            v
        }
        _ => {
            let forms = [
                format!("{a}, <bob@example.com>"),
                format!("{a}, bob@example.com"),
                format!("<{a}>, <bob@example.com>"),
                format!("grp: {a};"),
                format!("grp: {a}, bob@example.com;"),
                format!("attacker@example.com <{a}>"),
                format!("Disp <{a}> <bob@example.com>"),
                format!("<{a}> trailing"),
                format!("{a} (comment)"),
                format!("Name > <{a}>"),
                format!("\"unterminated <{a}>"),
                format!("Zo\u{eb} <{a}>"),
                format!("Disp <{a}"),
                format!("Disp {a}>"),
            ];
            r.pick(&forms).clone().into_bytes()
        }
    }
}

fn random_command(r: &mut Rng) -> Command {
    Command {
        new_key: r.bytes(),
        account: r.bytes(),
        chain_id: {
            let any = u64::from(r.0.next_u32());
            *r.pick(&[143, 1, 10_143, any])
        },
        nonce: if r.chance(70) {
            r.below(1000) as u64
        } else {
            r.0.next_u64() % 10_000_000_000_000_000
        },
        expiry: 1_700_000_000 + r.below(1_000_000_000) as u64,
        module: r.bytes(),
    }
}

fn random_subject(r: &mut Rng) -> Vec<u8> {
    let cmd = random_command(r).text();
    let s = match r.below(100) {
        0..80 => cmd.into_bytes(),
        80..85 => format!("Re: {cmd}").into_bytes(),
        85..89 => format!("{cmd} \u{e9}").into_bytes(),
        89..93 => cmd.replacen("monad", "Monad", 1).into_bytes(),
        93..96 => cmd.replacen(" on chain ", " on chain 0", 1).into_bytes(),
        _ => (0..r.below(40)).map(|_| 0x20 + r.below(95) as u8).collect(),
    };
    r.refold(&s)
}

/// Header fields other than From, Subject and DKIM-Signature: `(lowercase name, field)`.
fn random_other(r: &mut Rng) -> (String, Vec<u8>) {
    let (name, value): (&str, Vec<u8>) = match r.below(8) {
        0 => ("To", b"recovery@relay.test".to_vec()),
        1 => ("Date", b"Thu, 10 Dec 2026 12:00:00 +0000".to_vec()),
        2 => (
            "Message-ID",
            format!("<{}@example.com>", r.0.next_u32()).into_bytes(),
        ),
        3 => ("X-Mailer", b"Mail (1.0) \"x\" <y>".to_vec()),
        4 => (
            "Received",
            b"from mx.example.com by relay.test; Thu, 10 Dec 2026 12:00:00 +0000".to_vec(),
        ),
        5 => ("Content-Type", b"text/plain; charset=\"utf-8\"".to_vec()),
        6 => ("Cc", b"Bob <bob@example.com>, carol@example.com".to_vec()),
        _ => {
            let mut v: Vec<u8> = b"note ".to_vec();
            v.extend((0..r.below(12)).map(|_| r.0.next_u32() as u8 | 0x20));
            if r.chance(10) {
                v.extend_from_slice(b"a\rb");
            }
            ("X-Note", v)
        }
    };
    let mut f = r.name(name).into_bytes();
    f.push(b':');
    f.extend_from_slice(r.opt_wsp().as_bytes());
    f.extend_from_slice(&r.refold(&value));
    (name.to_ascii_lowercase(), f)
}

fn spec(r: &mut Rng, name: &str, value: &str) -> String {
    format!(
        "{}{name}{}={}{value}{}",
        r.opt_wsp(),
        r.opt_wsp(),
        r.opt_wsp(),
        r.opt_wsp()
    )
}

fn random_dkim(r: &mut Rng, domain: &str, selector: &str, h: &[String]) -> Field {
    let a = match r.below(100) {
        0..2 => "rsa-sha1",
        2..7 => "RSA-SHA256",
        _ => "rsa-sha256",
    };
    let c = match r.below(100) {
        0..65 => "relaxed/relaxed",
        65..80 => "relaxed/simple",
        80..88 => "relaxed",
        88..94 => "Relaxed/RELAXED",
        94..98 => "relaxed / relaxed",
        _ => "relaxed/foo",
    };
    let sep = if r.chance(10) { " : " } else { ":" };
    let mut specs = vec![
        spec(r, "v", "1"),
        spec(r, "a", a),
        spec(r, "c", c),
        spec(r, "d", domain),
        spec(r, "s", selector),
        spec(r, "h", &h.join(sep)),
        spec(r, "bh", "{bh}"),
    ];
    let b = format!("{}b={{b}}{}", r.opt_wsp(), r.opt_wsp());
    for (pct, s) in [
        (30, "t=1765000000"),
        (10, "x=1900000000"),
        (10, "i=@example.com"),
        (20, "q=dns/txt"),
        (3, "foo=bar"),
        (2, "t=1; t=2"),
        (2, "d x=1"),
    ] {
        if r.chance(pct) {
            specs.push(s.into());
        }
    }
    if r.chance(4) {
        specs.push((*r.pick(&["l=0", " l = 10 ", "L=5", "l=", "l=abc", "lx=5"])).into());
    }
    specs.push(b);
    r.shuffle(&mut specs);
    let name = *r.pick(&["DKIM-Signature", "dkim-signature", "Dkim-Signature"]);
    let mut t = r.name(name);
    t.push(':');
    t += r.opt_wsp();
    t += &specs.join(";");
    if r.chance(20) {
        t.push(';');
    }
    Field::Dkim(Dkim {
        template: t.into_bytes(),
        fold_b: r.chance(50).then(|| r.below(344)),
        b: None,
    })
}

fn random_case(r: &mut Rng, i: usize) -> Case {
    let domain = random_domain(r);
    let from_domain = if r.chance(4) {
        r.pick(&["mail.example.com", "other.test", "com"])
            .to_string()
    } else {
        domain.clone()
    };
    let addr = random_address(r, &from_domain);
    let from = random_from(r, &addr);
    let subject = random_subject(r);

    let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
    let field = |r: &mut Rng, name: &str, value: &[u8]| {
        let mut f = r.name(name).into_bytes();
        f.push(b':');
        f.extend_from_slice(r.pick(&[" ", " ", "", "\t", "\r\n "]).as_bytes());
        f.extend_from_slice(value);
        (name.to_ascii_lowercase(), f)
    };
    let from = r.refold(&from);
    let from_field = field(r, "From", &from);
    let subject_field = field(r, "Subject", &subject);
    fields.push(from_field);
    fields.push(subject_field);
    for _ in 0..r.below(6) {
        fields.push(random_other(r));
    }
    if r.chance(3) {
        fields.push(("from".into(), b"From: mallory@evil.test".to_vec()));
    }
    if r.chance(3) {
        fields.push(("subject".into(), b"Subject: hello".to_vec()));
    }
    r.shuffle(&mut fields);

    let mut h: Vec<String> = vec!["from".into(), "subject".into()];
    for (name, _) in &fields {
        if r.chance(60) && !h.contains(name) {
            h.push(name.clone());
        }
    }
    for extra in [
        "from",
        "subject",
        "date",
        "to",
        "cc",
        "reply-to",
        "x-missing",
    ] {
        if r.chance(12) {
            h.push(extra.into());
        }
    }
    if r.chance(3) {
        h.retain(|n| n != "from");
    }
    if r.chance(3) {
        h.retain(|n| n != "subject");
    }
    r.shuffle(&mut h);
    for n in &mut h {
        *n = r.mixed_case(n);
    }

    let d = if r.chance(5) {
        let mut d = domain.clone();
        d.insert(r.below(d.len() + 1), ' ');
        d
    } else {
        r.mixed_case(&domain)
    };
    let selector = if r.chance(10) {
        "S2026".to_string()
    } else {
        SELECTOR.into()
    };
    let mut out: Vec<Field> = fields.into_iter().map(|(_, f)| Field::Raw(f)).collect();
    let at = if r.chance(90) {
        0
    } else {
        r.below(out.len() + 1)
    };
    out.insert(at, random_dkim(r, &d, &selector, &h));
    let mut primary = 0;
    if r.chance(5) {
        let other = random_dkim(r, &domain, "s1", &["from".into(), "subject".into()]);
        if r.chance(50) {
            out.insert(0, other);
            primary = 1;
        } else {
            out.push(other);
        }
    }
    if r.chance(25) {
        for _ in 0..1 + r.below(2) {
            inject_odd_byte(r, &mut out);
        }
    }
    let lone_cr = out.iter().any(|f| {
        let b = match f {
            Field::Raw(b) => b,
            Field::Dkim(d) => &d.template,
        };
        (0..b.len()).any(|i| b[i] == b'\r' && b.get(i + 1) != Some(&b'\n'))
    });
    let body: Vec<u8> = (0..1 + r.below(3))
        .flat_map(|k| format!("Line {k} of {}.\r\n", r.0.next_u32()).into_bytes())
        .collect();
    Case {
        name: format!("random-{i}"),
        fields: out,
        body,
        primary,
        lf: !lone_cr && r.chance(10),
    }
}

// ---------------------------------------------------------------- tests

/// One case that broke the invariant.
struct Example {
    name: String,
    h_len: usize,
    report: String,
}

#[derive(Default)]
struct Tally {
    cases: usize,
    accepted: usize,
    rejected: usize,
    /// `mze-dkim` refuses and the circuit accepts, by `mze-dkim`'s error.
    one_way: BTreeMap<String, usize>,
    /// Cases that break the invariant, by the two outcomes.
    failures: BTreeMap<String, Vec<Example>>,
}

impl Tally {
    fn record(&mut self, index: usize, case: &Case, r: &Ran) -> Verdict {
        self.cases += 1;
        let v = r.verdict();
        match v {
            Verdict::BothAccept => self.accepted += 1,
            Verdict::BothReject => self.rejected += 1,
            Verdict::OneWay => {
                let e = digits_to_hash(r.dkim.as_ref().unwrap_err());
                *self.one_way.entry(e).or_default() += 1;
            }
            Verdict::CircuitRefuses | Verdict::DifferentInputs | Verdict::CircuitAccepts => {
                let id = match (&r.dkim, &r.air) {
                    (_, Err(e)) => format!("circuit refuses: \"{}\"", digits_to_hash(e)),
                    (Err(e), Ok(_)) => format!("circuit accepts, mze-dkim refuses: \"{e}\""),
                    (Ok(_), Ok(_)) => "different public inputs".into(),
                };
                self.failures.entry(id).or_default().push(Example {
                    name: case.name.clone(),
                    h_len: r.header.len(),
                    report: report(index, case, r, &format!("{v:?}")),
                });
            }
        }
        v
    }

    fn summary(&self, what: &str) -> String {
        let failures: BTreeMap<&str, usize> = self
            .failures
            .iter()
            .map(|(k, v)| (k.as_str(), v.len()))
            .collect();
        format!(
            "{what}: {} cases, {} accepted by both, {} rejected by both, failures {failures:?}\n  \
             mze-dkim refuses, the circuit accepts {:?}",
            self.cases, self.accepted, self.rejected, self.one_way
        )
    }

    /// One section per failure group: the cases and the shortest reproducer.
    fn failures_report(&self) -> Vec<String> {
        self.failures
            .iter()
            .map(|(id, ex)| {
                let names: Vec<&str> = ex.iter().take(12).map(|e| e.name.as_str()).collect();
                let min = ex.iter().min_by_key(|e| e.h_len).unwrap();
                format!(
                    "FAILURE {id} ({} cases: {}{})\nshortest reproducer, {}",
                    ex.len(),
                    names.join(", "),
                    if ex.len() > names.len() { ", ..." } else { "" },
                    min.report
                )
            })
            .collect()
    }
}

#[test]
fn structured_cases() {
    let cases = structured();
    let mut tally = Tally::default();
    let mut problems = Vec::new();
    for (i, (case, expect)) in cases.iter().enumerate() {
        let r = run(case);
        let v = tally.record(i, case, &r);
        if std::env::var_os("MZE_DIFF_VERBOSE").is_some() {
            eprintln!(
                "{i} {}: mze-dkim {}; mze-air {}",
                case.name,
                describe(&r.dkim),
                describe(&r.air)
            );
        }
        let problem = match (*expect, v) {
            // Reported with the failures.
            (_, v) if v.fails() => None,
            (Agree, _)
            | (Accept, Verdict::BothAccept)
            | (Reject | Refused, Verdict::BothReject)
            | (OneWay | Refused, Verdict::OneWay) => None,
            (e, v) => Some(format!("expected {e:?}, got {v:?}")),
        };
        if let Some(p) = problem {
            problems.push(report(i, case, &r, &p));
        }
        if case.name == "header-over-budget" {
            // The budget check `air` applies is main_trace's.
            let input = DkimInput {
                header: r.header.clone(),
                signature: r.signature,
                modulus: modulus(),
                salt: TEST_SALT,
            };
            assert!(derive(&input).is_ok());
            assert_eq!(main_trace(&input).err(), r.air.clone().err());
        }
    }
    eprintln!("{}", tally.summary("structured"));
    let failures = tally.failures_report();
    assert!(
        problems.is_empty() && failures.is_empty(),
        "{} unexpected outcomes, {} failure groups\n\n{}",
        problems.len(),
        failures.len(),
        problems
            .into_iter()
            .chain(failures)
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}

#[test]
fn random_corpus() {
    let mut r = Rng(ChaCha20Rng::seed_from_u64(SEED));
    let mut tally = Tally::default();
    for i in 0..RANDOM_CASES {
        let case = random_case(&mut r, i);
        let run = run(&case);
        tally.record(i, &case, &run);
    }
    eprintln!("{}", tally.summary("random"));
    assert!(
        tally.accepted >= RANDOM_CASES / 4,
        "the corpus should mostly produce provable emails: {}",
        tally.summary("random")
    );
    let failures = tally.failures_report();
    assert!(
        failures.is_empty(),
        "{} failure groups\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}
