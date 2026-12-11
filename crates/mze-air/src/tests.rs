use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::fixtures::{FIXTURES, Fixture, fixture};
use super::layout::*;
use super::parser::State;
use super::soundness::Degrees;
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
    let first_byte = |off: usize, b: u8| set(off + 1, v(off + 1) & 0xffff | u32::from(b) << 16);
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
            (format!("{what} byte A"), first_byte(off, b'A')),
            (format!("{what} byte !"), first_byte(off, b'!')),
            (format!("{what} byte 0xc3"), first_byte(off, 0xc3)),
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

/// SplitMix64: reproducible samples without a dev-dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn field(&mut self) -> F {
        F::from_u64(self.next() % u64::from(F::ORDER_U32))
    }

    /// One class bit, with the upper-case bit at random.
    fn one_hot(&mut self) -> u32 {
        1 << self.below(parser::NUM_CLASSES) | (self.next() as u32 & 1) << parser::UP
    }

    /// Any 19-bit class pattern.
    fn pattern(&mut self) -> u32 {
        self.next() as u32 & ((1 << parser::NUM_CLASS_BITS) - 1)
    }
}

fn int(v: i64) -> F {
    let f = F::from_u64(v.unsigned_abs());
    if v < 0 { -f } else { f }
}

fn one_hot(bits: u32) -> bool {
    (bits & ((1 << parser::NUM_CLASSES) - 1)).count_ones() == 1
}

/// The term an honest prover adds to the LogUp running sum `A_LOG` for a row's byte, as
/// `aux::aux_trace` computes it.
fn lookup_term(row: &[F]) -> EF {
    let ch = test_challenges();
    let classes = (0..parser::NUM_CLASS_BITS)
        .fold(F::ZERO, |acc, k| acc + F::from_u32(1 << k) * row[IND + k]);
    let q = ch[air::CH_GAMMA] * row[BYTE] + classes;
    (ch[air::CH_BETA] - q).inverse() * row[CM]
}

/// A forged row: its new class bits and the shift added to its `BYTE`.
type Edit = (usize, u32, F);

/// Forgeries against one honest trace, each checked with the aux trace an honest prover would build
/// for the forged main trace.
struct Forger {
    main: RowMajorMatrix<F>,
    aux: RowMajorMatrix<EF>,
    pv: Vec<F>,
    /// Per family and field part: forgeries tried and accepted, each also counted when every
    /// edited byte stays one-hot.
    stats: std::collections::BTreeMap<(&'static str, &'static str), [usize; 4]>,
    accepted: Vec<(&'static str, Vec<Edit>)>,
}

impl Forger {
    fn new(k: usize) -> Self {
        let (_, main, pv) = honest(k);
        let aux = DkimAir::new().generate_aux_trace(&main, &pv, &test_challenges());
        let stats = Default::default();
        Self {
            main,
            aux,
            pv,
            stats,
            accepted: Vec::new(),
        }
    }

    fn row(&self, r: usize) -> &[F] {
        &self.main.values[r * WIDTH..(r + 1) * WIDTH]
    }

    fn bits(&self, r: usize) -> u32 {
        (0..parser::NUM_CLASS_BITS)
            .map(|k| self.row(r)[IND + k].as_canonical_u32() << k)
            .sum()
    }

    /// Starts `r` of the limb pairs: header bytes `r`, `r + 1` that form one 16-bit message limb,
    /// both read in `state`.
    fn pairs(&self, state: State) -> Vec<usize> {
        let col = STATE + state as usize;
        let starts: Vec<usize> = (0..self.main.height() - 1)
            .step_by(2)
            .filter(|&r| {
                [r, r + 1]
                    .iter()
                    .all(|&i| self.row(i)[PH] == F::ONE && self.row(i)[col] == F::ONE)
            })
            .collect();
        for &r in &starts {
            let limb = F::from_u32(256) * self.row(r)[BYTE] + self.row(r + 1)[BYTE];
            let w = &self.row(r)[chip::W..chip::W + 2];
            assert!(w.contains(&limb), "row {r} does not start a limb");
        }
        starts
    }

    /// Writes each edit's class bits and adds its shift to `BYTE`; returns the edits that undo it.
    fn apply(&mut self, edits: &[Edit]) -> Vec<Edit> {
        let mut undo = Vec::with_capacity(edits.len());
        for &(r, bits, shift) in edits {
            undo.push((r, self.bits(r), -shift));
            for k in 0..parser::NUM_CLASS_BITS {
                self.main.values[r * WIDTH + IND + k] = F::from_bool(bits >> k & 1 == 1);
            }
            self.main.values[r * WIDTH + BYTE] += shift;
        }
        undo.reverse();
        undo
    }

    fn shift_log(&mut self, deltas: &[(usize, EF)], sign: EF) {
        let h = self.main.height();
        for &(r, d) in deltas {
            for i in r + 1..h {
                self.aux.values[i * AUX_WIDTH + A_LOG] += sign * d;
            }
        }
    }

    /// Records `edits` as accepted if every constraint holds on the forged main trace. Where only
    /// the lookup reads the edited rows (values of fields the statement does not read), the forger
    /// keeps the honest aux trace and moves the LogUp running sum after each edited row by the
    /// change in its term, so only the closing row can object. Elsewhere (field names) a one-hot
    /// forgery gets the whole aux trace rebuilt; a forgery that is not one-hot keeps the honest
    /// aux trace with the same LogUp patch.
    fn attempt(&mut self, family: &'static str, edits: &[Edit]) {
        let h = self.main.height();
        let other = STATE + State::OtherValue as usize;
        let all_one_hot = edits.iter().all(|e| one_hot(e.1));
        let rebuild = all_one_hot && edits.iter().any(|&(r, ..)| self.row(r)[other] != F::ONE);
        let before: Vec<EF> = edits
            .iter()
            .map(|&(r, ..)| lookup_term(self.row(r)))
            .collect();
        let undo = self.apply(edits);
        let ok = if rebuild {
            let aux = DkimAir::new().generate_aux_trace(&self.main, &self.pv, &test_challenges());
            failures_in(&self.main, &aux, &self.pv, 0..h, 1).is_empty()
        } else {
            let deltas: Vec<(usize, EF)> = edits
                .iter()
                .zip(&before)
                .map(|(&(r, ..), &b)| (r, lookup_term(self.row(r)) - b))
                .collect();
            self.shift_log(&deltas, EF::ONE);
            let mut near: Vec<usize> = edits
                .iter()
                .flat_map(|&(r, ..)| r - 1..r + 2)
                .chain([h - 1])
                .collect();
            near.sort_unstable();
            near.dedup();
            // Other rows read unchanged main values and `A_LOG` differences, which the patch
            // keeps; only the closing row sees the moved sum against row 0.
            let ok = failures_in(&self.main, &self.aux, &self.pv, near, 1).is_empty();
            self.shift_log(&deltas, EF::NEG_ONE);
            ok
        };
        self.apply(&undo);
        let part = if rebuild || edits.iter().any(|&(r, ..)| self.row(r)[other] != F::ONE) {
            "names"
        } else {
            "values"
        };
        let s = self.stats.entry((family, part)).or_default();
        s[0] += 1;
        s[1] += usize::from(all_one_hot);
        if ok {
            s[2] += 1;
            s[3] += usize::from(all_one_hot);
            self.accepted.push((family, edits.to_vec()));
        }
    }

    /// The limb pair edit that holds the former single-element keys `class bits + 2^19 BYTE` and
    /// the limb: class bits `c_r - d` and `c_{r+1} + 256 d`, bytes shifted by `d / 2^19` and
    /// `-256 d / 2^19`. `None` unless both are 19-bit patterns.
    fn key_preserving(&self, r: usize, d: i64) -> Option<[Edit; 2]> {
        let (hi, lo) = (
            i64::from(self.bits(r)) - d,
            i64::from(self.bits(r + 1)) + 256 * d,
        );
        let range = 0..1i64 << parser::NUM_CLASS_BITS;
        if d == 0 || !range.contains(&hi) || !range.contains(&lo) {
            return None;
        }
        let inv = F::from_u32(1 << parser::NUM_CLASS_BITS).inverse();
        Some([
            (r, hi as u32, int(d) * inv),
            (r + 1, lo as u32, int(-256 * d) * inv),
        ])
    }

    /// Every `d` that [`Self::key_preserving`] accepts for the pair at `r`.
    fn key_preserving_shifts(&self, r: usize) -> std::ops::RangeInclusive<i64> {
        let (c0, c1) = (i64::from(self.bits(r)), i64::from(self.bits(r + 1)));
        let top = (1i64 << parser::NUM_CLASS_BITS) - 1;
        (c0 - top).max((-c1).div_euclid(256) + i64::from((-c1).rem_euclid(256) != 0))
            ..=c0.min((top - c1).div_euclid(256))
    }

    /// A limb pair edit with any class bits and a shift of `delta` on the high byte, `-256 delta`
    /// on the low byte, which holds the limb.
    fn limb_preserving(r: usize, delta: F, hi: u32, lo: u32) -> [Edit; 2] {
        [(r, hi, delta), (r + 1, lo, -F::from_u32(256) * delta)]
    }

    /// A key-preserving edit of the pair at `r`: towards a random one-hot high byte where that is
    /// one, else by a random shift in its range; a limb-preserving edit by a random field shift if
    /// the pair has no key-preserving edit.
    fn random_pair(&self, r: usize, rng: &mut Rng) -> [Edit; 2] {
        let toward = i64::from(self.bits(r)) - i64::from(rng.one_hot());
        let range = self.key_preserving_shifts(r);
        let (lo, n) = (
            *range.start(),
            (range.end() - range.start() + 1).max(1) as usize,
        );
        let any = lo + rng.below(n) as i64;
        self.key_preserving(r, toward)
            .or_else(|| self.key_preserving(r, any))
            .unwrap_or_else(|| Self::limb_preserving(r, rng.field(), rng.one_hot(), rng.one_hot()))
    }
}

/// The byte-class lookup binds each header byte's parser classes to the hashed byte, so no forger
/// can relabel the bytes of a hashed limb. Every forgery below holds each 16-bit message limb, so
/// only the lookup (and the parser, for the new classes) can object:
///
/// - `exhaustive`: on sampled limb pairs in fields the statement does not read, every shift that
///   holds the former single-element keys `class bits + 2^19 BYTE`. Holding a key fixes
///   `BYTE` up to an integer multiple of `2^-19`, so these are all of that encoding's forgeries on
///   those pairs, over the whole field.
/// - `structured`: shifts `d = 2^a - 2^b`, which keep both bytes one-hot, and a few others, on every
///   limb pair in those values and in field names (whose bytes the field-name RLC reads).
/// - `random`: a uniformly random field shift with random class bits, one-hot or not.
/// - `chain`: two to four adjacent limb pairs at once, across limb and word boundaries. A limb's
///   two bytes are the only edits that hold it, so a multi-byte edit that holds every limb is a
///   set of pair edits.
#[test]
fn rejects_byte_class_aliasing() {
    let mut f = Forger::new(0);
    let mut rng = Rng(0x5eed);
    let other = f.pairs(State::OtherValue);
    let names = f.pairs(State::Name);
    assert!(
        other.len() > 8 && names.len() > 8,
        "{} {}",
        other.len(),
        names.len()
    );

    for i in 0..4 {
        let r = other[i * (other.len() - 1) / 3];
        for d in f.key_preserving_shifts(r) {
            if let Some(e) = f.key_preserving(r, d) {
                f.attempt("exhaustive", &e);
            }
        }
    }

    let mut shifts = vec![-256i64, -64, -16, -2, 1, 2, 16, 256];
    for a in 0..10 {
        for b in 0..10 {
            if a != b {
                shifts.push((1 << a) - (1 << b));
            }
        }
    }
    for &r in other.iter().chain(&names) {
        for &d in &shifts {
            if let Some(e) = f.key_preserving(r, d) {
                f.attempt("structured", &e);
            }
        }
    }

    for &r in other.iter().chain(&names) {
        for j in 0..4 {
            let (hi, lo) = if j % 2 == 0 {
                (rng.one_hot(), rng.one_hot())
            } else {
                (rng.pattern(), rng.pattern())
            };
            let e = Forger::limb_preserving(r, rng.field(), hi, lo);
            f.attempt("random", &e);
        }
    }

    for (pairs, n) in [(&other, 256), (&names, 16)] {
        for _ in 0..n {
            let k = 2 + rng.below(3);
            let start = rng.below(pairs.len());
            let run: Vec<usize> = (0..k).map(|j| pairs[start] + 2 * j).collect();
            if !run.iter().all(|r| pairs.contains(r)) {
                continue;
            }
            let e: Vec<Edit> = run
                .iter()
                .flat_map(|&r| f.random_pair(r, &mut rng))
                .collect();
            f.attempt("chain", &e);
        }
    }

    for ((family, part), [tried, one_hot, accepted, accepted_one_hot]) in &f.stats {
        eprintln!(
            "{family} ({part}): {accepted} of {tried} accepted; one-hot {accepted_one_hot} of {one_hot}"
        );
    }
    let one_hot: usize = f.stats.values().map(|s| s[1]).sum();
    assert!(one_hot > 0, "no one-hot forgery");
    assert!(
        f.accepted.is_empty(),
        "accepted {} forgeries: {:?}",
        f.accepted.len(),
        &f.accepted[..f.accepted.len().min(3)]
    );
}

/// One-cell edits of the byte lane that a byte-class lookup must reject on its own, from an
/// independent review: a relabelled padding byte and `0x80` end byte, the upper-case bit flipped on
/// a lower-case letter in each parser state that reads letters, a second class bit, and an
/// unbalanced multiplicity. Each is checked with the aux trace rebuilt for the edited trace.
#[test]
fn rejects_single_cell_relabels() {
    let (_, main, pv) = honest(0);
    let set_bits = |m: &mut RowMajorMatrix<F>, r: usize, bits: u32| {
        for k in 0..parser::NUM_CLASS_BITS {
            m.values[r * WIDTH + IND + k] = F::from_bool(bits >> k & 1 == 1);
        }
    };
    let in_h = |col: usize| rows_where(&main, |x| x[col] == F::ONE && x[FH] == F::ONE)[0];
    let mut cases: Vec<(String, RowMajorMatrix<F>)> = Vec::new();
    let mut m = main.clone();
    set_bits(&mut m, in_h(ZR), 1 << parser::OK);
    cases.push(("padding byte relabelled OK".into(), m));
    let mut m = main.clone();
    set_bits(&mut m, in_h(ENDR), 1 << parser::CR);
    cases.push(("0x80 end byte relabelled CR".into(), m));
    for state in [
        State::OtherValue,
        State::Name,
        State::Subject,
        State::AngleDomain,
        State::ValD,
    ] {
        let col = STATE + state as usize;
        let r = rows_where(&main, |x| {
            x[PH] == F::ONE
                && x[col] == F::ONE
                && (u32::from(b'a')..=u32::from(b'z')).contains(&x[BYTE].as_canonical_u32())
        })
        .first()
        .copied()
        .unwrap_or_else(|| panic!("no lower-case letter read in {state:?}"));
        for (what, k) in [
            ("upper-case bit", parser::UP),
            ("BAD as a second class", parser::BAD),
        ] {
            let mut m = main.clone();
            m.values[r * WIDTH + IND + k] = F::ONE - m.values[r * WIDTH + IND + k];
            cases.push((format!("{what} flipped in {state:?}"), m));
        }
    }
    let mut m = main.clone();
    m.values[7 * WIDTH + MULT] += F::ONE;
    cases.push(("multiplicity + 1".into(), m));
    for (what, m) in cases {
        assert_rejects(&m, &pv, &what);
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

/// Outside From, a field value may hold any byte but a CR or LF outside CRLF, as `mze-dkim`'s
/// witness builder requires (`signed_fields_other_than_from_allow_any_byte_but_a_bare_cr`).
#[test]
fn parser_other_fields_allow_any_byte_but_a_bare_cr() {
    let f = fixture(FIXTURES[0].1);
    let h = &f.input.header;
    let to = "to:recovery@relay.test";
    let run = |value: &str| parser::run(&edit(h, to, &format!("to:{value}")));
    assert!(run("a\u{1}b\u{7f}c\u{e9}\\").is_ok());
    for value in ["a\rb", "a\r", "a\nb"] {
        assert!(run(value).is_err(), "{value:?} accepted");
    }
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
    for bad in [
        "l = 5; h=",
        "l =5; h=",
        "l= 5; h=",
        " l=10; h=",
        "d = evil.test; h=",
    ] {
        let hdr = edit(h, " h=", &format!(" {bad}"));
        assert!(parser::run(&hdr).is_err(), "{bad} accepted by parser::run");
        assert!(derive_header(&f, hdr).is_err(), "{bad} accepted");
    }
}

/// Regression: two spaces before `l=` (`;  l=10;`) must be rejected by both `parser::run` and the
/// AIR itself (no choice of states in `TagStart` on `SP, SP, l, =` passes the parser transitions).
#[test]
fn rejects_double_space_before_l_tag() {
    let (f, main, pv) = honest(0);
    let bad = edit(&f.input.header, " h=", "  l=10; h=");
    assert!(parser::run(&bad).is_err(), "`;  l=10;` accepted by parser");
    let aux = DkimAir::new().generate_aux_trace(&main, &pv, &test_challenges());
    // Find a `TagStart` row reading `SP` followed by at least 3 more `PH` rows in the same block.
    let ts_col = STATE + State::TagStart as usize;
    let r = rows_where(&main, |row| {
        row[PH] == F::ONE && row[ts_col] == F::ONE && row[BYTE] == F::from_u8(b' ')
    })
    .into_iter()
    .find(|&r| (0..4).all(|k| main.values[(r + k) * WIDTH + PH] == F::ONE))
    .expect("TagStart SP row with 4 PH rows");
    let set_seq = |bytes: [u8; 4], states: [State; 5]| {
        let mut m = main.clone();
        for (k, &b) in bytes.iter().enumerate() {
            m.values[(r + k) * WIDTH + BYTE] = F::from_u8(b);
            let bits = parser::class_bits(b);
            for c in 0..parser::NUM_CLASS_BITS {
                m.values[(r + k) * WIDTH + IND + c] = F::from_u32((bits >> c) & 1);
            }
        }
        for (k, &s) in states.iter().enumerate() {
            for j in 0..parser::NUM_STATES {
                m.values[(r + k) * WIDTH + STATE + j] = F::from_bool(j == s as usize);
            }
        }
        m
    };
    let parser_fails = |m: &RowMajorMatrix<F>| -> std::collections::BTreeSet<String> {
        failures_in(m, &aux, &pv, r..r + 4, usize::MAX)
            .into_iter()
            .map(|(_, label)| label)
            .collect()
    };
    // Valid control: `;  x=` stays in TagStart on both spaces, then enters Tag on `x` and `=`.
    let control = parser_fails(&set_seq(
        [b' ', b' ', b'x', b'='],
        [
            State::TagStart,
            State::TagStart,
            State::TagStart,
            State::Tag,
            State::Tag,
        ],
    ));
    // Every attempted state path on `;  l=` must fail at least one parser constraint not failed by
    // the control (including the old `TagStart -> TagStartSp -> Tag` escape).
    for s1 in [State::TagStart, State::Tag] {
        for s2 in [State::TagStart, State::Tag] {
            for s3 in [State::PendL, State::Tag, State::TagStart] {
                for s4 in [State::Tag, State::PendL, State::TagStart] {
                    let m = set_seq([b' ', b' ', b'l', b'='], [State::TagStart, s1, s2, s3, s4]);
                    let got = parser_fails(&m);
                    assert!(
                        got.difference(&control).next().is_some(),
                        "`;  l=` path [{s1:?}, {s2:?}, {s3:?}, {s4:?}] escaped parser constraints"
                    );
                }
            }
        }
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

/// The challenge phase's degrees, read off the emitted constraints: recurrences multiply an aux cell
/// by at most `gamma^32` (the RSA and digest word packing), the canonicalization check multiplies
/// three copies of the token (`(t - rlc(v))` over the three `c=` values), the largest aux-free
/// term is `gamma^261` (the digest's place in EM), and the lookup has two fractions per row.
#[test]
fn aux_soundness_follows_the_constraints() {
    let d = Degrees::of(&DkimAir::new(), &public::challenge_value_degree);
    assert_eq!(
        (d.step, d.constant, d.lookup_fractions),
        (32, 261, 2),
        "{d:?}"
    );
    assert_eq!(
        d.coefficients.iter().rposition(Option::is_some),
        Some(3),
        "{d:?}"
    );
    let (checks, lookup) = d.identities(LOG_HEIGHT);
    assert_eq!(
        (checks, lookup),
        (3 * (261 + (32 << LOG_HEIGHT)), 4 << LOG_HEIGHT)
    );
    let bits = d.bits(LOG_HEIGHT);
    assert!((133.0..134.0).contains(&bits), "{bits}");
    assert_eq!(DkimAir::new().aux_soundness_bits(LOG_HEIGHT), Some(bits));
}

/// [`public::challenge_value_degree`] bounds the degree of each challenge value in `gamma`: the
/// forward difference of one order more vanishes over base-field points.
#[test]
fn challenge_value_degrees_hold() {
    for (_, bytes) in FIXTURES {
        let f = fixture(bytes);
        let pv: Vec<F> = f.public_inputs.iter().map(|&x| F::from_u32(x)).collect();
        for i in 0..3 {
            let deg = public::challenge_value_degree(i) as usize;
            let mut v: Vec<EF> = (0..=deg + 1)
                .map(|x| public::challenge_values(&pv, EF::from_u32(x as u32)).unwrap()[i])
                .collect();
            for _ in 0..=deg {
                v = v.windows(2).map(|w| w[1] - w[0]).collect();
            }
            assert_eq!(v, [EF::ZERO], "challenge value {i}");
        }
    }
}
