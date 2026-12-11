//! Constraints of the DKIM AIR. Every constraint has degree at most 4 counting committed and
//! periodic columns as degree 1; the comments name the rows each one binds.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, ExtensionBuilder, PermutationAirBuilder, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use super::layout::*;
use super::parser::{
    self, ALL_STATES, COLON_TARGETS, Check, DKIM_STATES, NUM_CLASSES, State, Token,
};
use super::public::{self, NUM_PUBLIC};
use super::soundness::Degrees;
use super::{COMMIT_LEN, NULLIFIER_LEN, PREFIX_COMMIT, PREFIX_NULLIFIER};
use monad_pq_prover::aux_stark::NonCanonicalPublicInput;
use monad_pq_prover::rsa2048::chip as rsa_chip;
use monad_pq_prover::sha256::chip::{self, Selectors};
use monad_pq_prover::{EF, F};

/// Challenge indices: `gamma` for every random linear combination and polynomial identity, `beta`
/// for the byte-class lookup.
pub const CH_GAMMA: usize = 0;
pub const CH_BETA: usize = 1;
/// Challenge-dependent values: `N(gamma)`, and the Horner RLCs (seeded with 1) of the public domain
/// and selector bytes.
pub const CV_N: usize = 0;
pub const CV_DOMAIN: usize = 1;
pub const CV_SELECTOR: usize = 2;

pub struct DkimAir {
    periodic: Vec<Vec<F>>,
}

impl DkimAir {
    pub fn new() -> Self {
        Self {
            periodic: periodic_columns(),
        }
    }
}

impl Default for DkimAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<F> for DkimAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }

    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl monad_pq_prover::aux_stark::AuxAir<F, EF> for DkimAir {
    fn num_aux_challenges(&self) -> usize {
        2
    }

    fn aux_width(&self) -> usize {
        AUX_WIDTH
    }

    fn num_challenge_values(&self) -> usize {
        3
    }

    fn generate_aux_trace(
        &self,
        main: &RowMajorMatrix<F>,
        public_values: &[F],
        challenges: &[EF],
    ) -> RowMajorMatrix<EF> {
        let values = public::challenge_values(public_values, challenges[CH_GAMMA])
            .expect("public inputs rejected by challenge_values");
        super::aux::aux_trace(main, &values, challenges)
    }

    fn challenge_values(
        &self,
        public_values: &[F],
        challenges: &[EF],
    ) -> Result<Vec<EF>, NonCanonicalPublicInput> {
        public::challenge_values(public_values, challenges[CH_GAMMA])
    }

    /// Derived from the emitted constraints by [`crate::soundness::Degrees`].
    fn aux_soundness_bits(&self, log_n: usize) -> Option<f64> {
        Some(Degrees::of(self, &public::challenge_value_degree).bits(log_n))
    }
}

/// Sum of `coeff_b * bit_b` over sign columns `s_b = 1 - 2 bit_b`.
fn bits_value<E: PrimeCharacteristicRing + Clone>(signs: &[E], weight: impl Fn(usize) -> E) -> E {
    // 2^-1 mod p.
    let half = E::from_u32(0x3f80_0001);
    signs.iter().enumerate().fold(E::ZERO, |acc, (b, s)| {
        acc + weight(b) * (E::ONE - s.clone()) * half.clone()
    })
}

/// The `(state, class)` pairs whose step satisfies `f`.
fn with<'a>(f: &'a dyn Fn(parser::Step) -> bool) -> impl Fn(State, usize) -> bool + 'a {
    move |s, k| parser::step(s, k).is_some_and(f)
}

fn horner<E: PrimeCharacteristicRing + Clone>(seed: E, gamma: &E, bytes: &[u8]) -> E {
    bytes.iter().fold(seed, |acc, &b| {
        acc * gamma.clone() + E::from_u32(u32::from(b))
    })
}

fn horner1<E: PrimeCharacteristicRing + Clone>(gamma: &E, bytes: &[u8]) -> E {
    horner(E::ONE, gamma, bytes)
}

impl<AB: PermutationAirBuilder<F = F, EF = EF>> Air<AB> for DkimAir {
    #[allow(clippy::too_many_lines)]
    fn eval(&self, builder: &mut AB) {
        type E<AB> = <AB as AirBuilder>::Expr;
        type X<AB> = <AB as ExtensionBuilder>::ExprEF;
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let l = |i: usize| -> E<AB> { local[i].into() };
        let n = |i: usize| -> E<AB> { next[i].into() };
        let pv_digests: [E<AB>; NUM_PUBLIC - public::OFF_COMMITMENT] = {
            let p = builder.public_values();
            core::array::from_fn(|i| p[public::OFF_COMMITMENT + i].into())
        };
        let pv = |i: usize| -> E<AB> { pv_digests[i - public::OFF_COMMITMENT].clone() };
        let per: [E<AB>; NUM_PERIODIC] = {
            let p = builder.periodic_values();
            core::array::from_fn(|i| p[i].into())
        };
        let p = |i: usize| per[i].clone();
        let e = |row: usize| p(one_hot(row));
        let (a, an): ([X<AB>; AUX_WIDTH], [X<AB>; AUX_WIDTH]) = {
            let perm = builder.permutation();
            let (cur, nxt) = (perm.current_slice(), perm.next_slice());
            (
                core::array::from_fn(|i| cur[i].into()),
                core::array::from_fn(|i| nxt[i].into()),
            )
        };
        let (gamma, beta): (X<AB>, X<AB>) = {
            let ch = builder.permutation_randomness();
            (ch[CH_GAMMA].into(), ch[CH_BETA].into())
        };
        let cv: [X<AB>; 3] = {
            let v = builder.permutation_values();
            core::array::from_fn(|i| v[i].clone().into())
        };
        let x = |v: E<AB>| -> X<AB> { X::<AB>::from(v) };
        let c = |v: u32| -> E<AB> { E::<AB>::from_u32(v) };
        let one = E::<AB>::ONE;

        let mut g_pow = X::<AB>::ONE;
        let gp: [X<AB>; 33] = core::array::from_fn(|k| {
            if k == 0 {
                X::<AB>::ONE
            } else {
                g_pow = g_pow.clone() * gamma.clone();
                g_pow.clone()
            }
        });
        let g64 = gp[32].clone() * gp[32].clone();
        let g128 = g64.clone() * g64.clone();
        let g187 = g128.clone() * gp[32].clone() * gp[24].clone() * gp[3].clone();
        let g261 = g128.clone() * g128.clone() * gp[5].clone();

        let (fs, fh, fc, fnn) = (l(FS), l(FH), l(FC), l(FN));
        let (ks, kq, km) = (l(KS), l(KQ), l(KM));
        let fk = ks.clone() + kq.clone() + km.clone();
        let chain = fs.clone() + fh.clone() + fc.clone() + fnn.clone();
        let all = chain.clone() + fk.clone();
        let bnd = e(BLOCK - 1);
        let tr = builder.is_transition();
        let all_signs: [E<AB>; rsa_chip::SIGNS] = core::array::from_fn(|i| l(X + i));
        let bits =
            |start: usize, len: usize| bits_value(&all_signs[start..start + len], |b| c(1 << b));
        let bits_g = |start: usize, len: usize| -> X<AB> {
            let half = X::<AB>::from_u32(0x3f80_0001);
            all_signs[start..start + len]
                .iter()
                .enumerate()
                .fold(X::<AB>::ZERO, |acc, (b, s)| {
                    acc + gp[b].clone() * (X::<AB>::ONE - x(s.clone())) * half.clone()
                })
        };

        // ---- booleanity pins (first, in `bool_pins` order) ---------------------------------------
        let cm_pin = l(CM);
        for &(col, gate) in bool_pins() {
            let g = match gate {
                Gate::All => one.clone(),
                Gate::Chain => chain.clone(),
                Gate::Msg => cm_pin.clone(),
                Gate::Header => fh.clone(),
            };
            builder.assert_zero(g * l(col) * (one.clone() - l(col)));
        }

        // ---- block types ---------------------------------------------------------------------
        builder.assert_bool(all.clone());
        for f in [FS, FH, FC, FN, KS, KQ, KM, QC, CB0] {
            builder.assert_zero((one.clone() - bnd.clone()) * (n(f) - l(f)));
        }
        builder.when_first_row().assert_one(l(FS));
        builder.when_first_row().assert_zero(l(CB0));
        builder.when_last_row().assert_zero(all.clone());
        {
            let mut b = builder.when(bnd.clone() * tr.clone());
            let nall = n(FS) + n(FH) + n(FC) + n(FN) + n(KS) + n(KQ) + n(KM);
            b.assert_zero(n(FS) * (one.clone() - fs.clone()));
            b.assert_zero(fs.clone() * (one.clone() - n(FS) - n(FH)));
            b.assert_zero(n(FH) * (one.clone() - fs.clone() - fh.clone()));
            b.assert_zero(fh.clone() * (one.clone() - n(FH) - n(KS)));
            b.assert_zero(n(KS) * (one.clone() - fh.clone()));
            b.assert_zero(ks.clone() * (one.clone() - n(KQ)));
            b.assert_zero(n(KQ) * (one.clone() - ks.clone() - kq.clone()));
            b.assert_zero(kq.clone() * (one.clone() - n(KQ) - n(KM)));
            b.assert_zero(n(KM) * (one.clone() - kq.clone()));
            b.assert_zero(km.clone() * (one.clone() - n(FC)));
            b.assert_zero(n(FC) * (one.clone() - km.clone() - fc.clone()));
            b.assert_zero(fc.clone() * (one.clone() - n(FC) - n(FN)));
            b.assert_zero(n(FN) * (one.clone() - fc.clone() - fnn.clone()));
            b.assert_zero(fnn.clone() * (nall.clone() - n(FN)));
            b.assert_zero((one.clone() - all.clone()) * nall);
            // The first block of the C and N chains.
            b.assert_zero(n(CB0) - km.clone() - fc.clone() * l(BRK));
            b.assert_zero(ks.clone() * (n(QC) - one.clone()));
            b.assert_zero(kq.clone() * n(KQ) * (n(QC) - l(QC) - one.clone()));
            b.assert_zero(kq.clone() * n(KM) * (l(QC) - c(16)));
        }
        builder.assert_zero(
            l(BRK)
                - bnd.clone()
                    * (fs.clone() * n(FH)
                        + fc.clone() * n(FN)
                        + fnn.clone() * (one.clone() - n(FN))),
        );
        let brk = l(BRK);
        // A chain starts on the next row: S -> H, KM -> C, C -> N.
        let start = brk.clone() - brk.clone() * fnn.clone() + bnd.clone() * km.clone();

        // ---- row ranges ----------------------------------------------------------------------
        for &(col, lo, hi) in &RANGES {
            let before = (lo + BLOCK - 1) % BLOCK;
            builder.assert_zero((n(col) - l(col)) * (one.clone() - e(before) - e(hi)));
            builder.assert_zero(e(lo) * (l(col) - one.clone()));
            builder.assert_zero(e((hi + 1) % BLOCK) * l(col));
        }

        // ---- SHA-256 chains --------------------------------------------------------------------
        let on = chain.clone() - brk.clone();
        let ps = |j: usize| p(PER_SHA + j);
        let per_sel = [
            ps(chip::PER_SEL0),
            ps(chip::PER_SEL1),
            ps(chip::PER_SEL2),
            one.clone() - ps(chip::PER_SEL0) - ps(chip::PER_SEL1) - ps(chip::PER_SEL2),
        ];
        for (j, s) in per_sel.iter().enumerate() {
            builder.assert_zero(l(SEL + j) - on.clone() * s.clone());
        }
        let sels = Selectors {
            sel: core::array::from_fn(|j| l(SEL + j)),
            k_lo: ps(chip::PER_K_LO),
            k_hi: ps(chip::PER_K_HI),
            fin: ps(chip::PER_FIN),
            last: ps(chip::PER_LAST),
            on: Some(on),
        };
        chip::eval(builder, local, next, &sels);
        builder.assert_zero(chain.clone() * (one.clone() - l(chip::ACT)));
        let iv = monad_pq_prover::sha256::IV;
        let iv_fifo = chip::iv_fifo();
        for k in 0..8 {
            for (h, v) in [(0, iv[k] & 0xffff), (1, iv[k] >> 16)] {
                builder.when_first_row().assert_eq(l(REG + 2 * k + h), c(v));
                builder.assert_zero(start.clone() * (n(REG + 2 * k + h) - c(v)));
            }
            for (h, v) in [(0, iv_fifo[k] & 0xffff), (1, iv_fifo[k] >> 16)] {
                builder
                    .when_first_row()
                    .assert_eq(l(chip::HP + 2 * k + h), c(v));
                builder.assert_zero(start.clone() * (n(chip::HP + 2 * k + h) - c(v)));
            }
        }
        // The digests at the chain ends (the FIFO) are the public command hash, commitment and
        // nullifier.
        for k in 0..8 {
            let col = public::digest_fifo_col(k);
            for (h, limb) in [(1, 2 * k), (0, 2 * k + 1)] {
                let want = fs.clone() * pv(public::OFF_COMMAND + limb)
                    + fc.clone() * pv(public::OFF_COMMITMENT + limb)
                    + fnn.clone() * pv(public::OFF_NULLIFIER + limb);
                builder.assert_zero(brk.clone() * (l(col + h) - want));
            }
        }

        // ---- byte lane and padding ---------------------------------------------------------------
        let (cm, inm, p80) = (l(CM), l(INM), l(P80));
        builder.assert_zero(cm.clone() - l(MSG) * chain.clone());
        builder.assert_zero(l(PB) - cm.clone() * inm.clone());
        builder.assert_zero(
            l(ENDR) - cm.clone() * (one.clone() - inm.clone()) * (one.clone() - p80.clone()),
        );
        builder.assert_zero(l(ZR) - cm.clone() * (one.clone() - inm.clone()) * p80.clone());
        let byte = l(BYTE);
        builder.assert_zero(
            cm.clone() * ps(chip::PER_SEL0) * (c(256) * byte.clone() + n(BYTE) - l(chip::W + 1)),
        );
        builder.assert_zero(
            cm.clone() * ps(chip::PER_SEL2) * (c(256) * byte.clone() + n(BYTE) - l(chip::W)),
        );
        builder.assert_zero(l(ENDR) * (byte.clone() - c(0x80)));
        let tail = e(62) + e(63);
        builder.assert_zero(l(ZR) * byte.clone() - l(ZR) * l(LASTB) * tail * byte.clone());
        builder.assert_zero(
            l(LASTB) * cm.clone() * e(62) * (c(256) * byte.clone() + n(BYTE) - c(8) * l(CLEN)),
        );
        builder.assert_zero(cm.clone() * n(INM) * (one.clone() - inm.clone()));
        builder.assert_zero(cm.clone() * (n(P80) - p80.clone() - l(ENDR)));
        builder.assert_zero(cm.clone() * (n(CLEN) - l(CLEN) - inm.clone()));
        builder.assert_zero(cm.clone() * (n(NPAD) - l(NPAD) - one.clone() + inm.clone()));
        let same_chain =
            fs.clone() * n(FS) + fh.clone() * n(FH) + fc.clone() * n(FC) + fnn.clone() * n(FN);
        for col in [INM, P80, CLEN, NPAD] {
            builder.assert_zero(
                (chain.clone() - cm.clone()) * (one.clone() - bnd.clone()) * (n(col) - l(col)),
            );
            builder
                .when_transition()
                .assert_zero(bnd.clone() * same_chain.clone() * (n(col) - l(col)));
        }
        builder.assert_zero(chain.clone() * (one.clone() - bnd.clone()) * (n(LASTB) - l(LASTB)));
        builder
            .when_transition()
            .assert_zero(bnd.clone() * same_chain.clone() * l(LASTB));
        builder.when_transition().assert_zero(
            (brk.clone() + bnd.clone() * fh.clone() * n(KS)) * (one.clone() - l(LASTB)),
        );
        // Chain end: 9..=72 padding bytes (the minimal SHA-256 padding), via 6 class bits.
        let end = bnd.clone() * l(LASTB);
        let npad_bits = (0..6).fold(E::<AB>::ZERO, |acc, k| acc + c(1 << k) * l(IND + k));
        builder.assert_zero(end.clone() * (l(NPAD) - c(9) - npad_bits));
        // The commitment and nullifier preimages have fixed lengths.
        builder.assert_zero(
            end.clone()
                * (fc.clone() * (l(CLEN) - c(COMMIT_LEN as u32))
                    + fnn.clone() * (l(CLEN) - c(NULLIFIER_LEN as u32))),
        );
        for k in 0..6 {
            builder.assert_zero(end.clone() * l(IND + k) * (one.clone() - l(IND + k)));
        }
        let start_pins = |b: &mut AB, sel: E<AB>, row: &dyn Fn(usize) -> E<AB>| {
            b.assert_zero(sel.clone() * (row(INM) - E::<AB>::ONE));
            b.assert_zero(sel.clone() * row(P80));
            b.assert_zero(sel.clone() * row(CLEN));
            b.assert_zero(sel * row(NPAD));
        };
        let first = builder.is_first_row();
        start_pins(builder, first, &l);
        start_pins(builder, start.clone(), &n);

        // Byte-class lookup of the pair (byte, class bits) against the period-256 table of
        // (i, class_bits(i)), combined as `class bits + gamma * byte`. Distinct pairs are distinct
        // linear forms in `gamma`, so the LogUp identity holds for a pair off the table only at a
        // root of its cleared numerator in (beta, gamma), which `soundness.rs` charges: BYTE is a
        // byte and its class bits are exactly `class_bits(BYTE)`.
        let classes =
            (0..parser::NUM_CLASS_BITS).fold(E::<AB>::ZERO, |acc, k| acc + c(1 << k) * l(IND + k));
        let q = x(classes) + gamma.clone() * x(byte.clone());
        let table = x(p(PER_TABLE)) + gamma.clone() * x(p(PER_BYTE));
        builder.assert_zero_ext(
            (an[A_LOG].clone() - a[A_LOG].clone())
                * (beta.clone() - q.clone())
                * (beta.clone() - table.clone())
                - x(cm.clone()) * (beta.clone() - table)
                + x(l(MULT)) * (beta.clone() - q),
        );
        // One class per byte: implied by the lookup, and assumed by the parser's class sums.
        builder.assert_zero(
            cm.clone()
                * ((0..NUM_CLASSES).fold(E::<AB>::ZERO, |acc, k| acc + l(IND + k)) - one.clone()),
        );

        // Subject RLC over the S chain's message bytes (seeded with 1).
        builder.assert_zero_ext(x(builder.is_first_row()) * (a[A_SR].clone() - X::<AB>::ONE));
        builder.assert_zero_ext(
            x(fs.clone() * l(PB))
                * (an[A_SR].clone() - a[A_SR].clone() * gamma.clone() - x(byte.clone())),
        );
        builder.assert_zero_ext(
            x(fs.clone() * (one.clone() - l(PB)) + fh.clone())
                * (an[A_SR].clone() - a[A_SR].clone()),
        );

        // ---- header parser -----------------------------------------------------------------------
        builder.assert_zero(l(PH) - l(PB) * fh.clone());
        let ph = l(PH);
        let st = |s: State| l(STATE + s as usize);
        let nst = |s: State| n(STATE + s as usize);
        let ind = |k: usize| l(IND + k);
        // Σ over classes in `mask`, or 1 - Σ over the rest when that is shorter (classes are
        // one-hot on byte rows).
        let class_sum = |mask: u32| -> E<AB> {
            if (mask.count_ones() as usize) * 2 <= NUM_CLASSES {
                (0..NUM_CLASSES)
                    .filter(|&k| (mask >> k) & 1 != 0)
                    .fold(E::<AB>::ZERO, |acc, k| acc + ind(k))
            } else {
                (0..NUM_CLASSES)
                    .filter(|&k| (mask >> k) & 1 == 0)
                    .fold(one.clone(), |acc, k| acc - ind(k))
            }
        };
        // Σ_s state_s * [class of the byte satisfies pred(s, class)].
        let over = |pred: &dyn Fn(State, usize) -> bool| -> E<AB> {
            ALL_STATES.iter().fold(E::<AB>::ZERO, |acc, &s| {
                let mask = (0..NUM_CLASSES)
                    .filter(|&k| pred(s, k))
                    .fold(0u32, |m, k| m | (1u32 << k));
                if mask == 0 {
                    acc
                } else {
                    acc + st(s) * class_sum(mask)
                }
            })
        };
        let colon_name = st(State::Name) * ind(parser::COLON);
        builder.assert_zero(l(CK) - ph.clone() * colon_name.clone());
        builder.assert_zero(l(AA) - ph.clone() * over(&with(&|s| s.address)));
        let from_t = nst(State::AngleDisplay) + nst(State::BareLocal0);
        builder.assert_zero(l(AI) - l(CK) * from_t.clone());
        // This row and the next are both in H (H blocks chain across their boundaries).
        let hnext = fh.clone() - bnd.clone() * fh.clone() * (one.clone() - n(FH));
        let fh_hold = hnext.clone() - ph.clone();
        let mut onehot = E::<AB>::ZERO;
        for &t in &ALL_STATES {
            let inc = over(&with(&|s| s.next == t));
            let gate = if COLON_TARGETS.contains(&t) {
                ph.clone() * (one.clone() - l(CK))
            } else {
                ph.clone()
            };
            builder.assert_zero(gate * (nst(t) - inc) + fh_hold.clone() * (nst(t) - st(t)));
            onehot += st(t);
        }
        builder.assert_zero(fh.clone() * (onehot - one.clone()));
        let brk_s = brk.clone() * fs.clone();
        builder.assert_zero(brk_s.clone() * (nst(State::Name) - one.clone()));

        // Token accumulator.
        let t = a[A_T].clone();
        let tn = an[A_T].clone();
        let lower = over(&with(&|s| s.token == Token::Lower));
        let raw = over(&with(&|s| s.token == Token::Raw));
        let reset = over(&with(&|s| s.token == Token::Reset)) + colon_name;
        let lb = byte.clone() + c(32) * ind(parser::UP);
        builder.assert_zero_ext(
            x(ph.clone())
                * (tn.clone()
                    - x(lower.clone()) * (t.clone() * gamma.clone() + x(lb.clone()))
                    - x(raw.clone()) * (t.clone() * gamma.clone() + x(byte.clone()))
                    - x(reset.clone())
                    - x(one.clone() - lower - raw - reset) * t.clone()),
        );
        builder.assert_zero_ext(x(fh_hold.clone()) * (tn.clone() - t.clone()));
        builder.assert_zero_ext(x(brk_s.clone()) * (tn.clone() - X::<AB>::ONE));

        // Field names at the colon.
        let rlc = |s: &[u8]| horner1(&gamma, s);
        let (r_from, r_subj, r_dkim) = (rlc(b"from"), rlc(b"subject"), rlc(b"dkim-signature"));
        let ck = l(CK);
        builder.assert_zero_ext(x(ck.clone() * nst(State::Subject)) * (t.clone() - r_subj.clone()));
        builder.assert_zero_ext(x(ck.clone() * from_t.clone()) * (t.clone() - r_from.clone()));
        builder.assert_zero_ext(x(ck.clone() * nst(State::TagStart)) * (t.clone() - r_dkim));
        builder.assert_zero_ext(
            x(fh.clone())
                * ((t.clone() - r_from) * (t.clone() - r_subj) * a[A_NI].clone()
                    - x(ck.clone() * nst(State::OtherValue))),
        );

        // From and Subject occur once; d=, s=, c= occur once.
        let seen_inc = [
            ck.clone() * from_t.clone(),
            ck.clone() * nst(State::Subject),
            ph.clone() * st(State::PendD) * ind(parser::EQ),
            ph.clone() * st(State::PendS) * ind(parser::EQ),
            ph.clone() * st(State::PendC) * ind(parser::EQ),
        ];
        for (k, inc) in seen_inc.into_iter().enumerate() {
            builder.assert_zero(fh.clone() * (n(SEEN + k) - l(SEEN + k) - inc.clone()));
            builder.assert_zero(inc * l(SEEN + k));
            builder.assert_zero(brk_s.clone() * n(SEEN + k));
        }

        // From address: RLC with powers of gamma, its length, reset at the From colon.
        let (ar, arn) = (a[A_AR].clone(), an[A_AR].clone());
        let (pw, pwn) = (a[A_PW].clone(), an[A_PW].clone());
        let (aa, ai) = (l(AA), l(AI));
        builder.assert_zero_ext(
            x(fh.clone())
                * (arn.clone() - ar.clone() - x(aa.clone()) * pw.clone() * x(lb.clone())
                    + x(ai.clone()) * ar.clone()),
        );
        let carry_on = fk.clone() + fc.clone();
        builder.assert_zero_ext(x(carry_on.clone()) * (arn.clone() - ar.clone()));
        builder.assert_zero(fh.clone() * (n(ALEN) - l(ALEN) - aa.clone() + ai.clone() * l(ALEN)));
        builder.assert_zero(carry_on.clone() * (n(ALEN) - l(ALEN)));
        builder.assert_zero_ext(
            x(hnext) * (pwn.clone() - pw.clone())
                - x(fh.clone() * aa) * (pw.clone() * gamma.clone() - pw.clone())
                - x(fh.clone() * ai) * (X::<AB>::ONE - pw.clone()),
        );

        // Token checks.
        let endh = l(ENDR) * fh.clone();
        let chk = |c: Check| -> E<AB> {
            let steps = over(&with(&|s| s.check == c));
            let ends = ALL_STATES
                .iter()
                .filter(|&&s| parser::end_check(s) == c)
                .fold(E::<AB>::ZERO, |acc, &s| acc + st(s));
            ph.clone() * steps + endh.clone() * ends
        };
        builder.assert_zero_ext(x(chk(Check::Subject)) * (t.clone() - a[A_SR].clone()));
        builder.assert_zero_ext(x(chk(Check::Domain)) * (t.clone() - cv[CV_DOMAIN].clone()));
        builder.assert_zero_ext(x(chk(Check::Selector)) * (t.clone() - cv[CV_SELECTOR].clone()));
        builder.assert_zero(l(CC) - chk(Check::Canon));
        builder.assert_zero_ext(
            parser::CANON_VALUES
                .iter()
                .fold(x(l(CC)), |acc, v| acc * (t.clone() - rlc(v))),
        );
        // End of H: inside the DKIM-Signature field, every required field and tag seen.
        let in_dkim = DKIM_STATES
            .iter()
            .fold(E::<AB>::ZERO, |acc, &s| acc + st(s));
        builder.assert_zero(endh.clone() * (one.clone() - in_dkim));
        for k in 0..5 {
            builder.assert_zero(endh.clone() * (one.clone() - l(SEEN + k)));
        }

        // ---- RSA ---------------------------------------------------------------------------------
        let lr = l(LR);
        let limbs = rsa_chip::limbs(&all_signs);
        let r = limbs.r.clone();
        let r_g = bits_g(11, 11);
        let (ev, evn) = (a[A_T].clone(), an[A_T].clone());
        let (rv, rvn) = (a[A_PW].clone(), an[A_PW].clone());
        let (ap, apn) = (a[A_SR].clone(), an[A_SR].clone());
        let (sc, scn) = (a[A_NI].clone(), an[A_NI].clone());
        let ng = cv[CV_N].clone();
        let ksq = ks.clone() + kq.clone();
        builder.assert_zero_ext(
            x(ksq.clone() * lr.clone())
                * (rvn.clone() - rsa_chip::r_next(rv.clone(), &gamma, r.clone())),
        );
        builder.assert_zero_ext(
            x(ksq.clone() * (one.clone() - lr.clone()) * (one.clone() - bnd.clone()))
                * (rvn.clone() - rv.clone()),
        );
        builder.assert_zero_ext(x(e(0) * ksq.clone()) * rv.clone());
        builder.assert_zero_ext(
            x(lr.clone() * (kq.clone() + km.clone()))
                * (evn.clone() - rsa_chip::e_next(ev.clone(), &gamma, &ng, &g187, limbs)),
        );
        builder.assert_zero_ext(x(e(0) * fk.clone()) * ev.clone());
        let e187 = e(DIGEST_ROW);
        builder.assert_zero_ext(
            x(e187.clone() * kq.clone()) * rsa_chip::identity(ap.clone(), ap.clone(), ev.clone()),
        );
        builder.assert_zero_ext(
            x(e187.clone() * km.clone()) * rsa_chip::identity(ap.clone(), sc.clone(), ev.clone()),
        );
        builder.assert_zero_ext(
            x(fk.clone() * (one.clone() - bnd.clone())) * (apn.clone() - ap.clone()),
        );
        builder.assert_zero_ext(x(tr.clone() * bnd.clone() * (n(KQ) + n(KM))) * (apn - rv.clone()));
        builder
            .assert_zero_ext(x(tr.clone() * bnd.clone() * ks.clone()) * (scn.clone() - rv.clone()));
        builder
            .assert_zero_ext(x(kq.clone() + km.clone() * (one.clone() - bnd.clone())) * (scn - sc));
        // EM: constant limbs 186..24, then the digest through bit RLCs on both sides.
        builder.assert_zero(km.clone() * l(EMR) * (r - c(0x7ff) + p(PER_EMD)));
        let dw = l(DW);
        builder.assert_zero_ext(
            x(km.clone() * (lr.clone() - l(EMR)))
                * (rvn.clone() - rv.clone() * gp[11].clone() - r_g),
        );
        builder.assert_zero_ext(x(km.clone() * e(EM_CONST_ROWS)) * rv.clone());
        builder.assert_zero_ext(x(km.clone() * dw.clone()) * (rvn.clone() - rv.clone()));
        builder.assert_zero_ext(
            x(km.clone() * dw.clone())
                * (evn.clone()
                    - x(one.clone() - e187.clone()) * ev.clone() * gp[32].clone()
                    - bits_g(0, 32)),
        );
        builder.assert_zero_ext(x(km.clone() * e(DIGEST_ROW + 8)) * (rv - ev - g261));
        builder.assert_zero(
            km.clone() * dw.clone() * (chip::limb_of_signs(&all_signs[0..16]) - l(REG)),
        );
        builder.assert_zero(
            km.clone() * dw.clone() * (chip::limb_of_signs(&all_signs[16..32]) - l(REG + 1)),
        );
        // Byte Horner of the digest words (most significant byte first), for the nullifier.
        let (dg, dgn) = (a[A_DG].clone(), an[A_DG].clone());
        let word_bytes = (0..4).fold(X::<AB>::ZERO, |acc, b| {
            acc + gp[b].clone() * x(bits(8 * b, 8))
        });
        builder.assert_zero_ext(
            x(km.clone() * dw.clone())
                * (dgn.clone()
                    - x(one.clone() - e187.clone()) * dg.clone() * gp[4].clone()
                    - word_bytes),
        );
        builder.assert_zero_ext(
            x(km.clone() * (one.clone() - dw.clone()) + fc.clone() + fnn.clone())
                * (dgn - dg.clone()),
        );
        let rot = km.clone() * (dw - e(DIGEST_ROW + 7));
        for i in 0..14 {
            builder.assert_zero(rot.clone() * (n(REG + i) - l(REG + i + 2)));
        }
        for i in 0..16 {
            builder
                .assert_zero((ksq.clone() + km.clone() * lr.clone()) * (n(REG + i) - l(REG + i)));
        }

        // ---- commitment and nullifier preimages -------------------------------------------------
        // C: PREFIX_COMMIT || salt || len || address zero-padded to 120; N: PREFIX_NULLIFIER ||
        // salt || SHA-256(H). Fixed lengths (above) fix every byte's position.
        let c0 = fc.clone() * l(CB0);
        let n0 = fnn.clone() * l(CB0);
        for (k, w) in PREFIX_COMMIT.chunks(4).enumerate() {
            let w = u32::from_be_bytes(w.try_into().unwrap());
            builder.assert_zero(c0.clone() * e(0) * (l(chip::W + 2 * k) - c(w & 0xffff)));
            builder.assert_zero(c0.clone() * e(0) * (l(chip::W + 2 * k + 1) - c(w >> 16)));
        }
        builder.assert_zero(l(G) - c0.clone() * l(PRE));
        builder.assert_zero(c0.clone() * e(LEN_ROW) * (byte.clone() - l(ALEN)));
        builder.assert_zero(l(AB) - fc.clone() * l(PB) + l(G) + c0.clone() * e(LEN_ROW));
        // A_SR: Horner of the commitment's prefix and salt, held to the end of N.
        let (sr, srn) = (a[A_SR].clone(), an[A_SR].clone());
        let g = l(G);
        builder.assert_zero_ext(x(c0.clone() * e(0)) * sr.clone());
        builder.assert_zero_ext(
            x(g.clone()) * (srn.clone() - sr.clone() * gamma.clone() - x(byte.clone())),
        );
        builder.assert_zero_ext(x(fc.clone() - g + fnn.clone()) * (srn - sr.clone()));
        // A_T, A_PW: the address bytes with ascending powers, against the parser's RLC.
        let ab = l(AB);
        builder.assert_zero_ext(x(c0.clone() * e(0)) * t.clone());
        builder.assert_zero_ext(x(c0.clone() * e(0)) * (pw.clone() - X::<AB>::ONE));
        builder.assert_zero_ext(
            x(ab.clone()) * (tn.clone() - t.clone() - pw.clone() * x(byte.clone())),
        );
        builder.assert_zero_ext(x(ab.clone()) * (pwn.clone() - pw.clone() * gamma.clone()));
        let c_end = brk.clone() * fc.clone();
        builder
            .assert_zero_ext(x(fc.clone() - ab.clone() - c_end.clone()) * (tn.clone() - t.clone()));
        builder.assert_zero_ext(x(fc.clone() - ab) * (pwn - pw));
        builder.assert_zero_ext(x(c_end) * (t.clone() - ar));
        // A_T in N: Horner of the whole preimage, equal to the prefix, the commitment's salt and the
        // header digest. The commitment's prefix is pinned above, so the salt bytes match.
        builder.assert_zero_ext(x(n0 * e(0)) * t.clone());
        let pb = l(PB);
        builder.assert_zero_ext(
            x(fnn.clone() * pb.clone())
                * (tn.clone() - t.clone() * gamma.clone() - x(byte.clone())),
        );
        builder.assert_zero_ext(x(fnn.clone() * (one.clone() - pb)) * (tn - t.clone()));
        let pc = horner(X::<AB>::ZERO, &gamma, &PREFIX_COMMIT);
        let pn = horner(X::<AB>::ZERO, &gamma, &PREFIX_NULLIFIER);
        builder.assert_zero_ext(
            x(brk.clone() * fnn.clone())
                * (t - pn * g64.clone() - (sr - pc * gp[32].clone()) * gp[32].clone() - dg),
        );
    }
}
