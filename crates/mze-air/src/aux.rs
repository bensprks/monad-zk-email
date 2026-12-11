//! Aux (challenge-phase) trace: a forward pass that mirrors the extension constraints of
//! [`super::air`].

use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use super::air::{CH_BETA, CH_GAMMA, CV_N};
use super::layout::*;
use super::parser::{self, DFA_PERIOD};
use monad_pq_prover::rsa2048::arith::LIMB_BITS;
use monad_pq_prover::rsa2048::chip as rsa_chip;
use monad_pq_prover::{EF, F};

fn half_bits(row: &[F], start: usize, len: usize) -> Vec<u32> {
    (0..len)
        .map(|b| u32::from(row[X + start + b] == F::NEG_ONE))
        .collect()
}

fn bits_int(row: &[F], start: usize, len: usize) -> u64 {
    half_bits(row, start, len)
        .iter()
        .enumerate()
        .fold(0, |acc, (b, &v)| acc | u64::from(v) << b)
}

fn bits_g(row: &[F], start: usize, len: usize, gp: &[EF]) -> EF {
    half_bits(row, start, len)
        .iter()
        .enumerate()
        .filter(|&(_, &v)| v == 1)
        .fold(EF::ZERO, |acc, (b, _)| acc + gp[b])
}

fn packed_flags(row: &[F]) -> F {
    (0..parser::NUM_ACTION_FLAGS).fold(F::ZERO, |acc, k| acc + F::from_u32(1 << k) * row[FLAGS + k])
}

pub fn aux_trace(main: &RowMajorMatrix<F>, cv: &[EF], challenges: &[EF]) -> RowMajorMatrix<EF> {
    let gamma = challenges[CH_GAMMA];
    let beta = challenges[CH_BETA];
    let ng = cv[CV_N];
    let mut gp = vec![EF::ONE];
    for k in 1..=64 {
        gp.push(gp[k - 1] * gamma);
    }
    let g187 = gamma.exp_u64(187);
    let rlc = |s: &[u8]| {
        s.iter()
            .fold(EF::ONE, |acc, &b| acc * gamma + F::from_u32(u32::from(b)))
    };
    let (r_from, r_subj) = (rlc(b"from"), rlc(b"subject"));
    let periodic = periodic_columns();
    let (per_class, per_byte, per_up_in64) = (
        &periodic[PER_CLASS],
        &periodic[PER_BYTE],
        &periodic[PER_UP_IN64],
    );
    let (per_dfa_s, per_dfa_n, per_dfa_cf) = (
        &periodic[PER_DFA_S],
        &periodic[PER_DFA_N],
        &periodic[PER_DFA_CF],
    );

    let h = main.height();
    let w = main.width();
    let m = &main.values;
    let row = |i: usize| &m[(i % h) * w..(i % h + 1) * w];
    let mut aux = vec![EF::ZERO; h * AUX_WIDTH];
    aux[A_SR] = EF::ONE;
    let mut log_terms = Vec::with_capacity(4 * h);
    let end_shift = F::from_u32((parser::END_CLASS - parser::BAD) as u32);
    let c32 = F::from_u32(32);
    for i in 0..h {
        let (r, rn) = (row(i), row(i + 1));
        let j = i % BLOCK;
        let q_byte = EF::from(r[CLASS]) + gamma * r[BYTE] + gp[2] * (r[UP] + F::TWO * r[IN64]);
        let t_byte = EF::from(per_class[j]) + gamma * per_byte[j] + gp[2] * per_up_in64[j];
        let dj = i % DFA_PERIOD;
        let eff_class = r[CLASS] + end_shift * r[ENDR];
        let q_dfa = EF::from(r[STATE_ID])
            + gamma * rn[STATE_ID]
            + gp[2] * (eff_class + c32 * packed_flags(r));
        let t_dfa = EF::from(per_dfa_s[dj]) + gamma * per_dfa_n[dj] + gp[2] * per_dfa_cf[dj];
        log_terms.push(beta - q_byte);
        log_terms.push(beta - t_byte);
        log_terms.push(beta - q_dfa);
        log_terms.push(beta - t_dfa);
    }
    let inv = p3_field::batch_multiplicative_inverse(&log_terms);

    for i in 0..h {
        let (r, rn) = (row(i), row(i + 1));
        let j = i % BLOCK;
        let bnd = j == BLOCK - 1;
        let is = |c: usize| r[c] == F::ONE;
        let (fs, fh, fc, fnn, ks, kq, km) =
            (is(FS), is(FH), is(FC), is(FN), is(KS), is(KQ), is(KM));
        let fk = ks || kq || km;
        let next_is = |c: usize| rn[c] == F::ONE;
        let (cur, rest) = aux.split_at_mut((i + 1) * AUX_WIDTH);
        let a = &mut cur[i * AUX_WIDTH..];
        let mut nx: [EF; AUX_WIDTH] = core::array::from_fn(|c| a[c]);
        let byte = r[BYTE];
        let lb = byte + F::from_u32(32) * r[UP];

        // Byte LogUp and DFA LogUp.
        let byte_on = r[CM] + if bnd { r[LASTB] } else { F::ZERO };
        nx[A_LOG] = a[A_LOG] + inv[4 * i] * byte_on - inv[4 * i + 1] * r[MULT];
        let ck_sum = (0..NUM_COLON_FLAGS).fold(F::ZERO, |acc, k| acc + r[COLON_FLAGS + k]);
        let dfa_on = r[PH] - r[FH] * ck_sum + r[ENDR] * r[FH];
        nx[A_DFA] = a[A_DFA] + inv[4 * i + 2] * dfa_on - inv[4 * i + 3] * r[DFA_MULT];

        if fs {
            if is(PB) {
                nx[A_SR] = a[A_SR] * gamma + byte;
            }
            if is(BRK) {
                nx[A_T] = EF::ONE;
            }
        }
        if fh {
            let hnext = !bnd || next_is(FH);
            let ph = is(PH);
            // Name inverse.
            let t = a[A_T];
            // No inverse exists for a dishonest trace naming a From or Subject field "other".
            a[A_NI] = if is(C_OTHER) {
                ((t - r_from) * (t - r_subj))
                    .try_inverse()
                    .unwrap_or(EF::ZERO)
            } else {
                EF::ZERO
            };
            nx[A_NI] = EF::ZERO;
            // Token.
            if ph {
                let (lo, raw, rst) = (r[TOK_LO], r[TOK_RAW], r[TOK_RST]);
                nx[A_T] = (t * gamma + lb) * lo
                    + (t * gamma + byte) * raw
                    + EF::from(rst)
                    + t * (F::ONE - lo - raw - rst);
            } else if !hnext {
                nx[A_T] = EF::ZERO;
            }
            // Address RLC and power.
            let aa = r[AA];
            let ai = r[C_FANG] + r[C_FBARE];
            nx[A_AR] = a[A_AR] + a[A_PW] * lb * aa - a[A_AR] * ai;
            nx[A_PW] = if hnext {
                a[A_PW] + (a[A_PW] * gamma - a[A_PW]) * aa + (EF::ONE - a[A_PW]) * ai
            } else {
                EF::ZERO
            };
        }
        if fk {
            let lr = is(LR);
            if (ks || kq) && lr {
                let rv = F::from_u64(bits_int(r, rsa_chip::R, LIMB_BITS));
                nx[A_PW] = rsa_chip::r_next(a[A_PW], &gamma, rv);
            }
            if lr && (kq || km) {
                let limbs = rsa_chip::limbs_of_row(&r[X..X + rsa_chip::SIGNS]);
                nx[A_T] = rsa_chip::e_next(a[A_T], &gamma, &ng, &g187, limbs);
            }
            if km {
                if (EM_CONST_ROWS..LIMB_ROWS).contains(&j) {
                    nx[A_PW] = a[A_PW] * gp[11] + bits_g(r, 11, 11, &gp);
                } else if j == EM_CONST_ROWS - 1 {
                    nx[A_PW] = EF::ZERO;
                }
                if is(DW) {
                    let (keep, keep_dg) = if j == DIGEST_ROW {
                        (EF::ZERO, EF::ZERO)
                    } else {
                        (a[A_T] * gp[32], a[A_DG] * gp[4])
                    };
                    nx[A_T] = keep + bits_g(r, 0, 32, &gp);
                    let word = bits_int(r, 0, 32);
                    nx[A_DG] = (0..4).fold(keep_dg, |acc, b| {
                        acc + gp[b] * F::from_u64((word >> (8 * b)) & 0xff)
                    });
                }
            }
            if bnd {
                nx[A_T] = EF::ZERO;
                nx[A_PW] = EF::ZERO;
                if next_is(KQ) || next_is(KM) {
                    nx[A_SR] = a[A_PW];
                }
                if ks {
                    nx[A_NI] = a[A_PW];
                }
                if km {
                    // The commitment chain starts.
                    nx[A_SR] = EF::ZERO;
                    nx[A_PW] = EF::ONE;
                }
            }
        }
        if fc {
            if is(G) {
                nx[A_SR] = a[A_SR] * gamma + byte;
            }
            if is(AB) {
                nx[A_T] = a[A_T] + a[A_PW] * byte;
                nx[A_PW] = a[A_PW] * gamma;
            }
            if is(BRK) {
                nx[A_T] = EF::ZERO;
            }
        }
        if fnn && is(PB) {
            nx[A_T] = a[A_T] * gamma + byte;
        }
        if i + 1 < h {
            rest[..AUX_WIDTH].copy_from_slice(&nx);
        }
    }
    RowMajorMatrix::new(aux, AUX_WIDTH)
}
