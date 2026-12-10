use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::fixtures::{FIXTURES, Fixture, fixture};
use super::layout::*;
use super::parser::State;
use super::trace::main_trace_with;
use super::*;
use monad_pq_prover::air_check;
use monad_pq_prover::aux_stark::AuxAir;
use monad_pq_prover::sha256::chip;
use monad_pq_prover::{EF, F};

fn test_challenges() -> [EF; 2] {
    [
        EF::from_basis_coefficients_fn(|i| F::from_u32(1_234_567 + 7 * i as u32)),
        EF::from_basis_coefficients_fn(|i| F::from_u32(89_101_112 + 13 * i as u32)),
    ]
}

/// Every failing constraint as `(row, "#index file:line")`, at most `max`; public inputs the
/// verifier rejects count as one failure.
pub fn failures(main: &RowMajorMatrix<F>, pv: &[F], max: usize) -> Vec<(usize, String)> {
    air_check::all_failures(&DkimAir::new(), main, pv, &test_challenges(), max)
}

/// Like [`failures`], against a given aux trace and only on `rows`.
fn failures_in(
    main: &RowMajorMatrix<F>,
    aux: &RowMajorMatrix<EF>,
    pv: &[F],
    rows: impl IntoIterator<Item = usize>,
    max: usize,
) -> Vec<(usize, String)> {
    air_check::failures(
        &DkimAir::new(),
        main,
        aux,
        pv,
        &test_challenges(),
        rows,
        max,
    )
}

#[test]
fn fixtures_match_mze_dkim_public_inputs() {
    for (name, bytes) in FIXTURES {
        let f = fixture(bytes);
        let d = derive(&f.input).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(d.public_inputs, f.public_inputs, "{name}");
    }
}

#[test]
fn honest_traces_satisfy_every_constraint() {
    for (name, bytes) in FIXTURES {
        let f = fixture(bytes);
        let (main, pv) = main_trace(&f.input).unwrap();
        let fails = failures(&main, &pv, 20);
        assert!(fails.is_empty(), "{name}: {fails:#?}");
    }
}

fn honest(k: usize) -> (Fixture, RowMajorMatrix<F>, Vec<F>) {
    let f = fixture(FIXTURES[k].1);
    let (main, pv) = main_trace(&f.input).unwrap();
    (f, main, pv)
}

fn assert_rejects(main: &RowMajorMatrix<F>, pv: &[F], what: &str) {
    assert!(!failures(main, pv, 1).is_empty(), "{what} was accepted");
}

/// The Rust verifier rejects exactly the public inputs `DkimChallengeValues.sol` rejects, one case
/// per class. The first case adds `2^32` to a digest word through its high limb: the AIR pins digest
/// words only modulo `2^32`, so every constraint still holds and only the check rejects it.
#[test]
fn rejects_non_canonical_public_inputs() {
    use public::*;
    let (_, main, pv) = honest(0);
    let gamma = test_challenges()[air::CH_GAMMA];
    assert!(public::challenge_values(&pv, gamma).is_ok());
    let v = |i: usize| pv[i].as_canonical_u32();
    let set = |i: usize, x: u32| {
        let mut bad = pv.clone();
        bad[i] = F::from_u32(x);
        bad
    };
    let aliased = set(OFF_COMMITMENT, v(OFF_COMMITMENT) + (1 << 16));
    let top = OFF_MODULUS + rsa::LIMBS - 1;
    let mut long = pv.clone();
    long.push(F::ZERO);
    let name_cases = |off: usize, what: &'static str| {
        let len = v(off) as usize;
        let last = off + NAME_ELEMS;
        [
            (format!("{what} length 0"), set(off, 0)),
            (format!("{what} length 64"), set(off, MAX_NAME as u32 + 1)),
            (format!("{what} element 2^24"), set(off + 1, 1 << 24)),
            (
                format!("{what} byte past its length"),
                set(
                    off + 1 + len / 3,
                    v(off + 1 + len / 3) | (1 << (8 * (2 - len % 3))),
                ),
            ),
            (format!("{what} last element nonzero"), set(last, 1)),
        ]
    };
    let mut cases = vec![
        ("digest word + 2^32".to_string(), aliased),
        (
            "commitment limb 2^16".into(),
            set(OFF_COMMITMENT + 1, 1 << 16),
        ),
        (
            "command hash limb 2^16".into(),
            set(OFF_COMMAND + 7, 1 << 16),
        ),
        (
            "nullifier limb 2^16".into(),
            set(OFF_NULLIFIER + 15, 1 << 16),
        ),
        (
            "modulus limb 2^11".into(),
            set(OFF_MODULUS + 100, 1 << rsa::LIMB_BITS),
        ),
        ("top modulus limb 1".into(), set(top, 1)),
        ("top modulus limb 4".into(), set(top, 4)),
        ("even modulus".into(), set(OFF_MODULUS, v(OFF_MODULUS) ^ 1)),
        ("short".into(), pv[..NUM_PUBLIC - 1].to_vec()),
        ("long".into(), long),
    ];
    cases.extend(name_cases(OFF_DOMAIN, "domain"));
    cases.extend(name_cases(OFF_SELECTOR, "selector"));
    for (what, bad) in cases {
        assert!(
            public::challenge_values(&bad, gamma).is_err(),
            "{what} was accepted"
        );
        assert_rejects(&main, &bad, &what);
    }
}

fn rows_where(main: &RowMajorMatrix<F>, pred: impl Fn(&[F]) -> bool) -> Vec<usize> {
    (0..main.height())
        .filter(|&i| pred(&main.values[i * WIDTH..(i + 1) * WIDTH]))
        .collect()
}

#[test]
fn rejects_public_input_mutations() {
    let (_, main, pv) = honest(0);
    for (what, idx) in [
        ("modulus limb", public::OFF_MODULUS + 100),
        ("domain byte", public::OFF_DOMAIN + 1),
        ("domain length", public::OFF_DOMAIN),
        ("selector byte", public::OFF_SELECTOR + 2),
        ("commitment", public::OFF_COMMITMENT + 3),
        ("command hash", public::OFF_COMMAND + 5),
        ("nullifier", public::OFF_NULLIFIER + 7),
    ] {
        let mut bad = pv.clone();
        bad[idx] += F::ONE;
        assert_rejects(&main, &bad, what);
    }
}

#[test]
fn rejects_witness_mutations() {
    let (f, main, pv) = honest(0);
    let set = |cells: &[(usize, usize, F)]| {
        let mut m = main.clone();
        for &(row, col, v) in cells {
            m.values[row * WIDTH + col] = v;
        }
        m
    };
    let ph = rows_where(&main, |r| r[PH] == F::ONE);
    // A header byte flip (class bits kept consistent with the new byte).
    let r = ph[200];
    let b = main.values[r * WIDTH + BYTE].as_canonical_u32() as u8 ^ 1;
    let mut cells = vec![(r, BYTE, F::from_u8(b))];
    for k in 0..parser::NUM_CLASS_BITS {
        cells.push((r, IND + k, F::from_u32((parser::class_bits(b) >> k) & 1)));
    }
    assert_rejects(&set(&cells), &pv, "header byte flip");
    // The From colon treated as an unread field: no From address is bound.
    let from_colon = rows_where(&main, |r| r[AI] == F::ONE)[0];
    let mut m = set(&[(from_colon, AI, F::ZERO)]);
    for row in from_colon + 1..ph[ph.iter().position(|&x| x == from_colon).unwrap() + 1] + 1 {
        m.values[row * WIDTH + STATE + State::AngleDisplay as usize] = F::ZERO;
        m.values[row * WIDTH + STATE + State::OtherValue as usize] = F::ONE;
    }
    assert_rejects(&m, &pv, "From skipped");
    // Bad padding: the 0x80 byte replaced.
    let endr = rows_where(&main, |r| r[ENDR] == F::ONE && r[FH] == F::ONE)[0];
    assert_rejects(&set(&[(endr, BYTE, F::from_u8(0x81))]), &pv, "padding byte");
    // A wrong signature limb in the RSA check.
    let ks = rows_where(&main, |r| r[KS] == F::ONE)[10];
    assert_rejects(
        &set(&[(ks, X + 11, -main.values[ks * WIDTH + X + 11])]),
        &pv,
        "signature bit",
    );
    // A non-boolean carry bit in a squaring.
    let kq = rows_where(&main, |r| r[KQ] == F::ONE)[5];
    assert_rejects(&set(&[(kq, X + 30, F::ZERO)]), &pv, "carry sign");
    let _ = f;
}

/// Rewrites the 32-bit word `(lo, hi)` at `col` as `(lo + 2^16, hi - 1)` on `rows`: the same integer,
/// with a limb out of range.
fn shift_limb(m: &mut RowMajorMatrix<F>, rows: std::ops::RangeInclusive<usize>, col: usize) {
    let two16 = F::from_u32(1 << 16);
    for r in rows {
        m.values[r * WIDTH + col] += two16;
        m.values[r * WIDTH + col + 1] -= F::ONE;
    }
}

fn add_carry(m: &mut RowMajorMatrix<F>, row: usize, k: usize, d: i32) {
    let c = &mut m.values[row * WIDTH + chip::CARRY + k];
    let v = c.as_canonical_u32() as i32 + d;
    assert!((0..=3).contains(&v), "carry {k} at row {row} leaves [0, 3]");
    *c = F::from_u32(v as u32);
}

/// The chip leaves `W_0`'s limbs unchecked: `(lo + 2^16, hi - 1)` with the two carries that add
/// `W_0` raised satisfies every chip constraint. Only the byte-lane binding of round 0 (the high limb
/// on `R0`, the low limb on `R2`) rejects it.
#[test]
fn rejects_non_canonical_w0() {
    let (_, main, pv) = honest(0);
    let r0 = rows_where(&main, |r| r[FH] == F::ONE)[0];
    assert_eq!(r0 % BLOCK, 0);
    let mut m = main.clone();
    shift_limb(&mut m, r0..=r0 + 3, chip::W);
    add_carry(&mut m, r0, 2, 1); // R0: TB = h + K_0 + W_0
    add_carry(&mut m, r0 + 3, 0, 1); // R3: W_16 = σ1(W_14) + W_9 + σ0(W_1) + W_0
    let rows: Vec<usize> = failures(&m, &pv, 20).into_iter().map(|f| f.0).collect();
    assert_eq!(rows, [r0, r0 + 2], "W_0 shifted by 2^16");
}

/// The chip leaves the final digest limbs unchecked. Digest word `H_0` (or `H_4`) as
/// `(lo + 2^16, hi - 1)`, with the feed-forward carry of round 63 lowered, carried through the FIFO
/// into `KS`, held in `REG` and rotated through the digest rows of `KM`, satisfies every constraint
/// except the re-decomposition of its limbs into sign bits.
#[test]
fn rejects_non_canonical_header_digest_limb() {
    let mut tried = 0;
    for k in 0..FIXTURES.len() {
        let (_, main, pv) = honest(k);
        let ks0 = rows_where(&main, |r| r[KS] == F::ONE)[0];
        let km0 = rows_where(&main, |r| r[KM] == F::ONE)[0];
        let dr = km0 + DIGEST_ROW;
        // (digest word, its FIFO column, the low-limb carry of its feed-forward addition)
        for (word, fifo, carry) in [(0, chip::HP + 6, 0), (4, chip::HQ + 6, 2)] {
            if main.values[(ks0 - 2) * WIDTH + chip::CARRY + carry] == F::ZERO {
                continue;
            }
            tried += 1;
            let mut m = main.clone();
            add_carry(&mut m, ks0 - 2, carry, -1); // round 63 R2: H' = H + state
            shift_limb(&mut m, ks0 - 1..=ks0, fifo);
            shift_limb(&mut m, ks0..=dr, REG + 2 * word);
            for j in 1..=word {
                shift_limb(&mut m, dr + j..=dr + j, REG + 2 * (word - j));
            }
            let rows: Vec<usize> = failures(&m, &pv, 20).into_iter().map(|f| f.0).collect();
            assert_eq!(rows, [dr + word; 2], "H_{word} shifted by 2^16");
        }
    }
    assert!(tried > 0, "no fixture has a feed-forward carry to lower");
}

fn edit(h: &[u8], from: &str, to: &str) -> Vec<u8> {
    let s = String::from_utf8(h.to_vec()).unwrap();
    assert!(s.contains(from));
    s.replacen(from, to, 1).into_bytes()
}

#[test]
fn parser_rejects_policy_violations() {
    let f = fixture(FIXTURES[0].1);
    let h = &f.input.header;
    for (what, bad) in [
        (
            "duplicate From",
            edit(h, "date:", "from:mallory@evil.test\r\ndate:"),
        ),
        (
            "duplicate Subject",
            edit(h, "date:", "subject:other\r\ndate:"),
        ),
        ("l= tag", edit(h, " h=", " l=5; h=")),
        ("second d= tag", edit(h, " h=", " d=evil.test; h=")),
        (
            "c=simple/simple",
            edit(h, "c=relaxed/relaxed", "c=simple/simple"),
        ),
        ("no Subject", edit(h, "subject:", "x-subject:")),
        ("From not first-class", edit(h, "from:", "x-from:")),
        (
            "two addresses",
            edit(h, "<Alice@Example.com>", "<a@example.com>, <b@example.com>"),
        ),
        ("trailing field", [h.as_slice(), b"\r\nx:y"].concat()),
    ] {
        let mut input = f.input.clone();
        input.header = bad;
        assert!(derive(&input).is_err(), "{what} accepted");
    }
    // d= that differs from the From domain (also fails the signature, but is rejected first).
    let mut input = f.input.clone();
    input.header = edit(h, "d=example.com", "d=other.test");
    assert_eq!(derive(&input).unwrap_err(), "From domain differs from d=");
}

/// The From grammar (angle form): a display name of unquoted bytes other than `, ; @ : > \` and
/// non-ASCII, and quoted strings without `\` or non-ASCII; then `<address>` and the end of the
/// field. A second mailbox therefore cannot precede the bound one.
#[test]
fn parser_from_display_name() {
    let f = fixture(FIXTURES[0].1);
    let h = &f.input.header;
    let from = "from:Alice Example <Alice@Example.com>";
    let address = |display: &str| -> Result<Vec<u8>, String> {
        let hdr = edit(h, from, &format!("from:{display}<Alice@Example.com>"));
        parser::run(&hdr).map(|r| r.address)
    };
    for display in [
        "mallory@example.com, ",
        "mallory@example.com ",
        "<mallory@example.com>, ",
        "a; ",
        "group: ",
        "\"a\\\" ",
        "a\\ ",
        "\"unterminated ",
        "Al\u{e9}ce ",
        "\"Al\u{e9}ce\" ",
        "> ",
    ] {
        assert!(address(display).is_err(), "{display:?} accepted");
    }
    for display in [
        "",
        "Alice Example ",
        "\"Example, Alice\" ",
        "\"alice@example.com\" ",
        "\"a <b@c>; d\" ",
        "=?utf-8?q?Al=C3=A9ce?= ",
        "Alice (work) [x] ",
    ] {
        assert_eq!(
            address(display).unwrap(),
            b"alice@example.com",
            "{display:?}"
        );
    }
}

/// The address is 1..120 bytes of `0x21..0x7e` without `" ( ) , ; : < > \\ [ ]` and with one `@`
/// that is neither first nor last, in both the bare and the angle form (the grammar shared with the
/// application's witness generator).
#[test]
fn parser_from_address_charset() {
    let f = fixture(FIXTURES[0].1);
    let h = &f.input.header;
    let from = "from:Alice Example <Alice@Example.com>";
    let run =
        |value: &str| parser::run(&edit(h, from, &format!("from:{value}"))).map(|r| r.address);
    for c in [
        ":", "(", ")", "[", "]", "\"", ",", ";", "\\", " ", "<", ">", "@", "\u{e9}",
    ] {
        for value in [
            format!("Al{c}ice@Example.com"),
            format!("A <Al{c}ice@Example.com>"),
        ] {
            assert!(run(&value).is_err(), "{value:?} accepted");
        }
    }
    for value in ["@Example.com", "<@Example.com>"] {
        assert!(run(value).is_err(), "{value:?} accepted");
    }
    // An empty domain parses, but the domain must equal the public `d=` domain (1..63 bytes).
    for value in ["alice@", "<alice@>"] {
        assert_eq!(run(value).unwrap(), b"alice@", "{value:?}");
    }
    for value in [
        "Al!#$%&'*+-/=?^_`{|}~ice@Example.com",
        "<Al.i-ce+x@Example.com>",
    ] {
        let a = run(value).unwrap();
        assert!(
            a.ends_with(b"@example.com") && a.iter().all(|b| !b.is_ascii_uppercase()),
            "{value:?}"
        );
    }
}

/// The AIR side of [`parser_from_address_charset`]: one address byte, in the bare and the angle form,
/// replaced by a byte of each class the address rejects (class bits consistent with the byte). The
/// trace must fail a constraint that the same replacement by an allowed letter does not fail: the
/// parser's transition, beyond the byte lane's SHA-256 and commitment bindings both break.
#[test]
fn rejects_from_address_class_mutations() {
    let rejected: [(&str, u8); 14] = [
        ("colon", b':'),
        ("open paren", b'('),
        ("close paren", b')'),
        ("open bracket", b'['),
        ("close bracket", b']'),
        ("quote", b'"'),
        ("comma", b','),
        ("semicolon", b';'),
        ("backslash", b'\\'),
        ("space", b' '),
        ("less than", b'<'),
        ("greater than", b'>'),
        ("non-ASCII", 0xe9),
        ("control", 0x01),
    ];
    for (k, state) in [(0, State::AngleLocal), (1, State::BareLocal)] {
        let (_, main, pv) = honest(k);
        let in_local = |r: &[F]| r[STATE + state as usize] == F::ONE;
        let rows = rows_where(&main, in_local);
        let r = rows[1];
        assert!(rows.contains(&(r + 1)), "{state:?}: mid-address row");
        let with_byte = |b: u8| {
            let mut m = main.clone();
            m.values[r * WIDTH + BYTE] = F::from_u8(b);
            for c in 0..parser::NUM_CLASS_BITS {
                m.values[r * WIDTH + IND + c] = F::from_u32((parser::class_bits(b) >> c) & 1);
            }
            failures(&m, &pv, usize::MAX)
                .into_iter()
                .map(|(_, label)| label)
                .collect::<std::collections::BTreeSet<_>>()
        };
        let control = with_byte(b'x');
        assert!(!control.is_empty(), "{state:?}: control accepted");
        for (name, b) in rejected {
            let bad = with_byte(b);
            assert!(
                bad.difference(&control).next().is_some(),
                "{state:?}: {name} fails only what an allowed byte fails"
            );
        }
    }
}

/// RFC 6376 section 3.2 FWS around `=` (single spaces after relaxed canonicalization): `d =`, `s =`,
/// `c =` are read as their tags, `l =` is rejected like `l=`, and spaces in a read value are skipped.
#[test]
fn parser_tag_fws() {
    let f = fixture(FIXTURES[0].1);
    let h = &f.input.header;
    let base = parser::run(h).unwrap();
    for (from, to) in [
        ("d=example.com", "d =example.com"),
        ("d=example.com", "d= example.com"),
        ("d=example.com", "d = example.com "),
        ("s=s2026", "s = s2026"),
        ("c=relaxed/relaxed", "c = relaxed/relaxed"),
    ] {
        let run = parser::run(&edit(h, from, to)).unwrap_or_else(|e| panic!("{to}: {e}"));
        assert_eq!(run.address, base.address, "{to}");
        let dkim = |r: &parser::Run, s: parser::State| -> usize {
            r.states.iter().filter(|&&x| x == s).count()
        };
        assert!(dkim(&run, parser::State::ValD) > 0 && dkim(&run, parser::State::ValS) > 0);
    }
    for bad in ["l = 5; h=", "l =5; h=", "l= 5; h=", "d = evil.test; h="] {
        let hdr = edit(h, " h=", &format!(" {bad}"));
        assert!(derive_header(&f, hdr).is_err(), "{bad} accepted");
    }
}

fn derive_header(f: &Fixture, header: Vec<u8>) -> Result<(), String> {
    let mut input = f.input.clone();
    input.header = header;
    derive(&input).map(|_| ())
}

fn flip(prefix: [u8; 8], byte: usize) -> [u8; 8] {
    let mut p = prefix;
    p[byte] ^= 1;
    p
}

/// Preimage mutations with every other value (chip rows, byte lane, digests, public inputs)
/// recomputed honestly fail exactly where the AIR binds them: the commitment prefix at the first
/// `C` row, and the nullifier prefix and salt at the last `N` row.
#[test]
fn rejects_preimage_mutations() {
    let f = fixture(FIXTURES[0].1);
    let (main, _) = main_trace(&f.input).unwrap();
    let c0 = rows_where(&main, |r| r[FC] == F::ONE && r[CB0] == F::ONE)[0];
    let n_end = rows_where(&main, |r| r[FN] == F::ONE && r[BRK] == F::ONE)[0];
    let c_end = rows_where(&main, |r| r[FC] == F::ONE && r[BRK] == F::ONE)[0];
    let address = derive(&f.input).unwrap().run.address;
    let mut other_byte = address.clone();
    other_byte[2] ^= 1;
    let mut longer = address.clone();
    longer.push(b'x');
    let mut digest = monad_pq_prover::sha256::sha256(&f.input.header);
    digest[31] ^= 1;
    let cases = [
        (
            "commitment address byte",
            Preimages {
                commitment_address: Some(other_byte),
                ..Preimages::default()
            },
            vec![c_end],
        ),
        (
            "commitment address length",
            Preimages {
                commitment_address: Some(longer),
                ..Preimages::default()
            },
            vec![c0 + LEN_ROW, c_end],
        ),
        (
            "nullifier header digest",
            Preimages {
                nullifier_digest: Some(digest),
                ..Preimages::default()
            },
            vec![n_end],
        ),
        (
            "commitment prefix",
            Preimages {
                prefix_commit: flip(PREFIX_COMMIT, 1),
                ..Preimages::default()
            },
            vec![c0, n_end],
        ),
        (
            "commitment version",
            Preimages {
                prefix_commit: flip(PREFIX_COMMIT, 7),
                ..Preimages::default()
            },
            vec![c0, n_end],
        ),
        (
            "nullifier prefix",
            Preimages {
                prefix_nullifier: flip(PREFIX_NULLIFIER, 3),
                ..Preimages::default()
            },
            vec![n_end],
        ),
        (
            "nullifier salt",
            Preimages {
                nullifier_salt: Some(flip_salt(f.input.salt)),
                ..Preimages::default()
            },
            vec![n_end],
        ),
    ];
    for (what, pre, rows) in cases {
        let (m, pv) = main_trace_with(&f.input, &pre).unwrap();
        let mut got: Vec<usize> = failures(&m, &pv, 50).into_iter().map(|f| f.0).collect();
        got.dedup();
        assert_eq!(got, rows, "{what}");
    }
}

fn flip_salt(salt: [u8; SALT_BYTES]) -> [u8; SALT_BYTES] {
    let mut s = salt;
    s[17] ^= 0x40;
    s
}

/// A public digest word as `(lo + 2^16, hi - 1)` is rejected against an honest trace.
#[test]
fn rejects_non_canonical_digest_public_inputs() {
    let (_, main, pv) = honest(0);
    for off in [
        public::OFF_COMMITMENT,
        public::OFF_COMMAND,
        public::OFF_NULLIFIER,
    ] {
        for k in 0..8 {
            let (hi, lo) = (off + 2 * k, off + 2 * k + 1);
            if pv[hi] == F::ZERO {
                continue;
            }
            let mut bad = pv.clone();
            bad[lo] += F::from_u32(1 << 16);
            bad[hi] -= F::ONE;
            assert_rejects(&main, &bad, "non-canonical digest limb");
        }
    }
}

/// The chip pins digest limbs only modulo `2^32`: a nullifier word `(lo + 2^16, hi - 1)` carried
/// through the last feed-forward addition satisfies every constraint with matching public inputs.
/// Only the range check on public limbs (`challenge_values` here, `DkimChallengeValues` on chain)
/// rejects it.
#[test]
fn public_digest_limbs_rely_on_the_range_check() {
    let mut tried = 0;
    for k in 0..FIXTURES.len() {
        let (_, main, pv) = honest(k);
        let n_end = rows_where(&main, |r| r[FN] == F::ONE && r[BRK] == F::ONE)[0];
        for (word, fifo, carry) in [(0, chip::HP + 6, 0), (4, chip::HQ + 6, 2)] {
            let (hi, lo) = (
                public::OFF_NULLIFIER + 2 * word,
                public::OFF_NULLIFIER + 2 * word + 1,
            );
            if main.values[(n_end - 1) * WIDTH + chip::CARRY + carry] == F::ZERO
                || pv[hi] == F::ZERO
            {
                continue;
            }
            tried += 1;
            let mut m = main.clone();
            add_carry(&mut m, n_end - 1, carry, -1);
            shift_limb(&mut m, n_end..=n_end, fifo);
            let mut bad = pv.clone();
            bad[lo] += F::from_u32(1 << 16);
            bad[hi] -= F::ONE;
            assert!(bad[lo].as_canonical_u32() >= 1 << 16);
            assert_eq!(
                failures(&m, &bad, usize::MAX),
                [(0, "public inputs: non-canonical".to_string())],
                "H_{word}"
            );
        }
    }
    assert!(tried > 0, "no fixture has a feed-forward carry to lower");
}

/// Every main column has a class, and every boolean or derived column is actually pinned: set to 2
/// on a row where it is meaningful, the row fails (a boolean column at its own pin, constraint
/// `#i` for `bool_pins()[i]`).
#[test]
fn every_column_is_pinned() {
    let (_, main, pv) = honest(0);
    let aux = DkimAir::new().generate_aux_trace(&main, &pv, &test_challenges());
    let h = main.height();
    let pins = bool_pins();
    let row_where = |gate: Gate| -> usize {
        let col = match gate {
            Gate::All => return 300,
            Gate::Chain | Gate::Msg => CM,
            Gate::Header => PH,
        };
        rows_where(&main, |r| r[col] == F::ONE)[3]
    };
    let mut seen = [0usize; 6];
    for col in 0..WIDTH {
        let class = column_class(col);
        seen[match class {
            Class::Chip => 0,
            Class::Bool(_) => 1,
            Class::Derived => 2,
            Class::Range => 3,
            Class::Counter => 4,
            Class::Lookup => 5,
        }] += 1;
        let row = match class {
            Class::Bool(g) => row_where(g),
            Class::Derived | Class::Range => row_where(Gate::Msg),
            _ => continue,
        };
        let mut m = main.clone();
        m.values[row * WIDTH + col] = F::TWO;
        let fails = failures_in(&m, &aux, &pv, [(row + h - 1) % h, row], 10_000);
        let at_row: Vec<&String> = fails.iter().filter(|f| f.0 == row).map(|f| &f.1).collect();
        assert!(!at_row.is_empty(), "column {col} ({class:?}) is not pinned");
        if let Class::Bool(_) = class {
            let i = pins.iter().position(|p| p.0 == col).unwrap();
            let tag = format!("#{i} ");
            assert!(
                at_row.iter().any(|f| f.starts_with(&tag)),
                "column {col}: its booleanity pin #{i} did not fire"
            );
        }
    }
    assert_eq!(seen[1], pins.len());
}

/// The coupled INM attack: on the first padding row of the commitment chain set INM = v outside
/// {0, 1} and recompute every byte-lane cell the constraints derive from it (PB, ENDR, ZR, and the
/// P80, CLEN and NPAD counters that follow). Without the pin the byte-lane constraints around INM
/// hold; what fails is downstream: the next padding byte must become 0x80 (so the SHA-256 message
/// words change) and the commitment's address Horner sees a non-boolean byte flag. With the pin,
/// INM's own booleanity pin fires on that row.
#[test]
fn rejects_non_boolean_inm() {
    let (_, main, pv) = honest(0);
    let aux = DkimAir::new().generate_aux_trace(&main, &pv, &test_challenges());
    let pins = bool_pins();
    let inm_pin = pins.iter().position(|p| p.0 == INM).unwrap();
    let last = rows_where(&main, |row| row[FC] == F::ONE && row[PB] == F::ONE)
        .into_iter()
        .last()
        .unwrap();
    let end = rows_where(&main, |row| row[FC] == F::ONE && row[BRK] == F::ONE)[0];
    let r = last + 1;
    assert_eq!(main.values[r * WIDTH + ENDR], F::ONE);
    let v = F::from_u32(5);
    let mut m = main.clone();
    let at = |row: usize, col: usize| row * WIDTH + col;
    m.values[at(r, INM)] = v;
    m.values[at(r, PB)] = v;
    m.values[at(r, ENDR)] = F::ONE - v;
    for row in r + 1..=end {
        m.values[at(row, CLEN)] += v;
        m.values[at(row, NPAD)] -= v;
    }
    m.values[at(r + 1, P80)] = F::ONE - v;
    m.values[at(r + 1, ENDR)] = v;
    m.values[at(r + 1, ZR)] = F::ONE - v;
    let fails = failures_in(&m, &aux, &pv, r - 1..=end, 10_000);
    let tag = format!("#{inm_pin} ");
    assert!(
        fails.iter().any(|f| f.0 == r && f.1.starts_with(&tag)),
        "INM pin did not fire: {fails:?}"
    );
    // Without the booleanity pins, row r's only other failure is the address Horner's byte flag
    // (AB = fc * PB), whose aux update and hold then contradict; the rest are downstream.
    let unpinned: Vec<&(usize, String)> = fails
        .iter()
        .filter(|f| !(0..pins.len()).any(|i| f.1.starts_with(&format!("#{i} "))))
        .collect();
    assert_eq!(
        unpinned.iter().filter(|f| f.0 == r).count(),
        1,
        "{unpinned:?}"
    );
    assert!(unpinned.iter().any(|f| f.0 == r + 1), "next padding byte");
    assert!(unpinned.iter().any(|f| f.0 == end), "fixed length");
}

/// Writes `value` into the sign columns `X + start .. X + start + len` (bit 1 is sign -1).
fn set_bits(m: &mut RowMajorMatrix<F>, row: usize, start: usize, len: usize, value: u64) {
    for b in 0..len {
        m.values[row * WIDTH + X + start + b] = if value >> b & 1 == 1 {
            F::NEG_ONE
        } else {
            F::ONE
        };
    }
}

fn get_bits(m: &RowMajorMatrix<F>, row: usize, start: usize, len: usize) -> u64 {
    (0..len).fold(0, |acc, b| {
        acc | u64::from(m.values[row * WIDTH + X + start + b] == F::NEG_ONE) << b
    })
}

/// RSA carries at and next to the `[-2^19, 2^19)` boundary. The extreme encodings, and the coupled
/// shift `c_k + 1`, `c_{k-1} + 2^11` (which keeps coefficient `k` of `a b - q N - r` while moving
/// coefficient `k - 1` by `2^22`, more than any carry can absorb), all fail the polynomial identity.
#[test]
fn rejects_rsa_carry_boundary_mutations() {
    use super::rsa::{CARRY_BITS, CARRY_OFFSET, LIMB_BITS, LIMBS};
    // The no-wraparound bound of `rsa.rs`, recomputed.
    let limb = (1i64 << LIMB_BITS) - 1;
    let e_max = LIMBS as i64 * limb * limb + limb;
    let total = e_max + CARRY_OFFSET + (1 << LIMB_BITS) * CARRY_OFFSET;
    assert!(total < i64::from(F::ORDER_U32), "{total}");
    assert!(e_max / limb < CARRY_OFFSET);
    // A 2^22 shift cannot hide in a carry.
    const { assert!(1i64 << (2 * LIMB_BITS) > 2 * CARRY_OFFSET) };

    let (_, main, pv) = honest(0);
    let kq0 = rows_where(&main, |r| r[KQ] == F::ONE)[0];
    let half = |m: &RowMajorMatrix<F>, row: usize| get_bits(m, row, 22, CARRY_BITS) as i64;
    for (what, value) in [
        ("carry -2^19", 0),
        ("carry 2^19 - 1", (1 << CARRY_BITS) - 1),
    ] {
        let mut m = main.clone();
        set_bits(&mut m, kq0 + 40, 22, CARRY_BITS, value);
        assert_rejects(&m, &pv, what);
    }
    for (k, d) in [(40, 39), (40, 41)] {
        let mut m = main.clone();
        let (ck, cd) = (half(&m, kq0 + k) + 1, half(&m, kq0 + d) + (1 << LIMB_BITS));
        assert!(cd < 1 << CARRY_BITS);
        set_bits(&mut m, kq0 + k, 22, CARRY_BITS, ck as u64);
        set_bits(&mut m, kq0 + d, 22, CARRY_BITS, cd as u64);
        assert_rejects(&m, &pv, "coupled carry shift");
    }
}

/// Differential check against `mze-dkim`: for its test emails, the AIR's own derivation (parser and
/// native checks) reproduces `mze-dkim`'s 279 public inputs, and the honest trace satisfies every
/// constraint.
#[test]
fn mze_dkim_witnesses_match() {
    for (i, (name, _)) in crate::witness::TEST_EMAILS.iter().enumerate() {
        let w = crate::witness::test_witness(i);
        let input = crate::witness::input(&w, &crate::witness::TEST_SALT).unwrap();
        let d = derive(&input).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(d.public_inputs, w.public_inputs, "{name}");
        let (main, pv) = main_trace(&input).unwrap();
        let fails = failures(&main, &pv, 20);
        assert!(fails.is_empty(), "{name}: {fails:#?}");
    }
}
