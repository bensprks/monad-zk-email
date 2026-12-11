//! Main-trace generation from a DKIM-signed header string.

use num_bigint::BigUint;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use super::layout::*;
use super::parser::{self, State};
use super::public;
use super::rsa::{self, LIMB_BITS, LIMBS, MODULUS_BYTES};
use super::{MAX_ADDRESS, Preimages, SALT_BYTES};
use monad_pq_prover::F;
use monad_pq_prover::rsa2048::chip as rsa_chip;
use monad_pq_prover::sha256::{self, chip};

/// Private witness and the public modulus of one statement instance.
#[derive(Clone, Debug)]
pub struct DkimInput {
    /// Relaxed-canonical signed headers followed by the `DKIM-Signature` field with an empty `b=`,
    /// no final CRLF (the SHA-256 preimage of the signature).
    pub header: Vec<u8>,
    pub signature: [u8; MODULUS_BYTES],
    pub modulus: [u8; MODULUS_BYTES],
    pub salt: [u8; SALT_BYTES],
}

/// Everything the statement exposes, derived from a [`DkimInput`].
#[derive(Clone, Debug)]
pub struct Derived {
    pub run: parser::Run,
    pub domain: Vec<u8>,
    pub selector: Vec<u8>,
    pub commitment: [u8; 32],
    pub nullifier: [u8; 32],
    pub command_hash: [u8; 32],
    pub public_inputs: Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    S,
    H,
    KS,
    KQ(usize),
    KM,
    C,
    N,
    P,
}

/// Blocks after `S+ H+`: `KS KQ^16 KM C^3 N^2` and at least one padding block.
pub const FIXED_BLOCKS: usize = 1 + 16 + 1 + 3 + 2 + 1;
/// SHA-256 blocks available to the Subject value and `H` together.
pub const MAX_SHA_BLOCKS: usize = NUM_BLOCKS - FIXED_BLOCKS;

/// Parses and checks the input, and computes the public values.
pub fn derive(input: &DkimInput) -> Result<Derived, String> {
    derive_with(input, &Preimages::default())
}

pub(crate) fn derive_with(input: &DkimInput, pre: &Preimages) -> Result<Derived, String> {
    let run = parser::run(&input.header)?;
    let tag_value = |s: State| -> Vec<u8> {
        (0..input.header.len())
            .filter(|&i| run.states[i] == s && run.steps[i].token == parser::Token::Lower)
            .map(|i| input.header[i].to_ascii_lowercase())
            .collect()
    };
    let domain = tag_value(State::ValD);
    let selector = tag_value(State::ValS);
    let at = run.address.iter().position(|&b| b == b'@').ok_or("no @")?;
    if run.address[at + 1..] != domain[..] {
        return Err("From domain differs from d=".into());
    }
    if run.address.len() > MAX_ADDRESS {
        return Err("address longer than 120 bytes".into());
    }
    if domain.is_empty() || domain.len() > public::MAX_NAME {
        return Err("domain length".into());
    }
    if selector.is_empty() || selector.len() > public::MAX_NAME {
        return Err("selector length".into());
    }
    let n = BigUint::from_bytes_be(&input.modulus);
    let s = BigUint::from_bytes_be(&input.signature);
    if n.bits() != 2048 || !n.bit(0) {
        return Err("modulus must be odd and exactly 2048 bits".into());
    }
    if s >= n {
        return Err("signature is not below the modulus".into());
    }
    let digest = sha256::sha256(&input.header);
    let em = BigUint::from_bytes_be(&rsa::encoded_message(&digest));
    if s.modpow(&BigUint::from(65537u32), &n) != em {
        return Err("RSA signature does not verify".into());
    }
    let commitment = sha256::sha256(&pre.commitment(&input.salt, &run.address));
    let nullifier = sha256::sha256(&pre.nullifier(&input.salt, &digest));
    let command_hash = sha256::sha256(&run.subject);
    let public_inputs = public::public_inputs(
        &input.modulus,
        &domain,
        &selector,
        &commitment,
        &command_hash,
        &nullifier,
    );
    Ok(Derived {
        run,
        domain,
        selector,
        commitment,
        nullifier,
        command_hash,
        public_inputs,
    })
}

fn set_signs(row: &mut [F], start: usize, value: u64, n: usize) {
    for b in 0..n {
        row[X + start + b] = if (value >> b) & 1 == 1 {
            F::NEG_ONE
        } else {
            F::ONE
        };
    }
}

fn set_word(row: &mut [F], col: usize, w: u32) {
    row[col] = F::from_u32(w & 0xffff);
    row[col + 1] = F::from_u32(w >> 16);
}

/// Per-position chain state: `(inM, p80, clen, npad)` before the byte at `pos`.
fn chain_state(pos: usize, len: usize) -> [u32; 4] {
    [
        u32::from(pos < len),
        u32::from(pos > len),
        pos.min(len) as u32,
        pos.saturating_sub(len) as u32,
    ]
}

/// Builds the main trace and the public values.
pub fn main_trace(input: &DkimInput) -> Result<(RowMajorMatrix<F>, Vec<F>), String> {
    main_trace_with(input, &Preimages::default())
}

#[allow(clippy::too_many_lines)]
pub(crate) fn main_trace_with(
    input: &DkimInput,
    pre: &Preimages,
) -> Result<(RowMajorMatrix<F>, Vec<F>), String> {
    let d = derive_with(input, pre)?;
    let run = &d.run;
    let subject_blocks = sha256::pad(&run.subject);
    let header_blocks = sha256::pad(&input.header);
    let header_digest_bytes = sha256::sha256(&input.header);
    let commit_msg = pre.commitment(&input.salt, &run.address);
    let null_msg = pre.nullifier(&input.salt, &header_digest_bytes);
    let (commit_blocks, null_blocks) = (sha256::pad(&commit_msg), sha256::pad(&null_msg));
    if subject_blocks.len() + header_blocks.len() > MAX_SHA_BLOCKS {
        return Err(format!(
            "{} SHA-256 blocks do not fit ({MAX_SHA_BLOCKS} available)",
            subject_blocks.len() + header_blocks.len(),
        ));
    }
    let mut kinds = vec![Kind::S; subject_blocks.len()];
    kinds.extend(vec![Kind::H; header_blocks.len()]);
    kinds.push(Kind::KS);
    kinds.extend((0..16).map(Kind::KQ));
    kinds.push(Kind::KM);
    kinds.extend(vec![Kind::C; commit_blocks.len()]);
    kinds.extend(vec![Kind::N; null_blocks.len()]);

    kinds.resize(NUM_BLOCKS, Kind::P);
    let rows = NUM_BLOCKS * BLOCK;
    let mut t = vec![F::ZERO; rows * WIDTH];
    for row in t.chunks_exact_mut(WIDTH) {
        row[X..X + 64].fill(F::ONE);
    }

    // SHA-256 chip rows of the four chains.
    let mut chain_rows = |kind: Kind, blocks: &[[u32; 16]]| -> [u32; 8] {
        let mut rows: Vec<F> = Vec::new();
        let mut h = sha256::IV;
        for b in blocks {
            h = chip::block_rows(&mut rows, h, b, true);
        }
        let first = kinds.iter().position(|&k| k == kind).unwrap() * BLOCK;
        for (i, src) in rows.chunks_exact(chip::WIDTH).enumerate() {
            t[(first + i) * WIDTH..(first + i) * WIDTH + chip::WIDTH].copy_from_slice(src);
        }
        h
    };
    chain_rows(Kind::S, &subject_blocks);
    let header_digest = chain_rows(Kind::H, &header_blocks);
    chain_rows(Kind::C, &commit_blocks);
    chain_rows(Kind::N, &null_blocks);

    let n = BigUint::from_bytes_be(&input.modulus);
    let s = BigUint::from_bytes_be(&input.signature);
    let s_limbs = rsa::limbs(&s);
    let steps = rsa::modexp_steps(&s, &n);

    // Parser prefix counts: SEEN flags and address length before each byte.
    let hl = input.header.len();
    let mut seen = vec![[0u32; 5]; hl + 1];
    let mut alen = vec![0u32; hl + 1];
    for i in 0..hl {
        let st = run.steps[i];
        let mut sn = seen[i];
        let mut al = alen[i];
        if run.states[i] == State::Name && parser::class_of(input.header[i]) == parser::COLON {
            match st.next {
                State::AngleDisplay | State::BareLocal0 => {
                    sn[0] += 1;
                    al = 0;
                }
                State::Subject => sn[1] += 1,
                _ => {}
            }
        }
        if let Some(k) = st.tag {
            sn[2 + k] += 1;
        }
        if st.address {
            al += 1;
        }
        seen[i + 1] = sn;
        alen[i + 1] = al;
    }
    let state_at = |pos: usize| -> State { if pos < hl { run.states[pos] } else { run.end } };

    let mut mult = [0u32; BLOCK];
    let mut dfa_mult = [0u32; parser::DFA_PERIOD];
    let bytes_of = |blocks: &[[u32; 16]]| -> Vec<u8> {
        blocks
            .iter()
            .flat_map(|b| b.iter().flat_map(|w| w.to_be_bytes()))
            .collect()
    };
    let (subject_padded, header_padded) = (bytes_of(&subject_blocks), bytes_of(&header_blocks));
    let (commit_padded, null_padded) = (bytes_of(&commit_blocks), bytes_of(&null_blocks));
    let mut chain_block = 0usize;
    let mut prev = Kind::P;
    for (blk, &kind) in kinds.iter().enumerate() {
        if kind != prev {
            chain_block = 0;
        }
        let next_kind = kinds.get(blk + 1).copied().unwrap_or(Kind::P);
        for j in 0..BLOCK {
            let i = blk * BLOCK + j;
            let row = &mut t[i * WIDTH..(i + 1) * WIDTH];
            for &(col, _, _) in &RANGES {
                row[col] = F::from_bool(in_range(col, j));
            }
            let flag = match kind {
                Kind::S => Some(FS),
                Kind::H => Some(FH),
                Kind::C => Some(FC),
                Kind::N => Some(FN),
                Kind::KS => Some(KS),
                Kind::KQ(_) => Some(KQ),
                Kind::KM => Some(KM),
                Kind::P => None,
            };
            if let Some(f) = flag {
                row[f] = F::ONE;
            }
            if let Kind::KQ(k) = kind {
                row[QC] = F::from_u32(k as u32 + 1);
            }
            let brk = j == BLOCK - 1
                && match kind {
                    Kind::S => next_kind == Kind::H,
                    Kind::C => next_kind == Kind::N,
                    Kind::N => next_kind != Kind::N,
                    _ => false,
                };
            row[BRK] = F::from_bool(brk);
            let is_chain = matches!(kind, Kind::S | Kind::H | Kind::C | Kind::N);
            if is_chain && !brk {
                row[SEL + j % 4] = F::ONE;
            }
            let cb0 = matches!(kind, Kind::C | Kind::N) && chain_block == 0;
            row[CB0] = F::from_bool(cb0);
            row[G] = F::from_bool(kind == Kind::C && cb0 && in_range(PRE, j));
            // After the header chain, the parser's counters keep their final values.
            if !matches!(kind, Kind::S | Kind::H) {
                for k in 0..5 {
                    row[SEEN + k] = F::from_u32(seen[hl][k]);
                }
                if kind != Kind::P {
                    row[ALEN] = F::from_u32(alen[hl]);
                }
            }

            match kind {
                Kind::S | Kind::H | Kind::C | Kind::N => {
                    let (padded, len, nb) = match kind {
                        Kind::S => (&subject_padded, run.subject.len(), subject_blocks.len()),
                        Kind::H => (&header_padded, hl, header_blocks.len()),
                        Kind::C => (&commit_padded, commit_msg.len(), commit_blocks.len()),
                        _ => (&null_padded, null_msg.len(), null_blocks.len()),
                    };
                    let cmr = j < MSG_ROWS;
                    let pos = if cmr {
                        64 * chain_block + j
                    } else {
                        64 * (chain_block + 1)
                    };
                    let [inm, p80, clen, npad] = chain_state(pos, len);
                    row[CM] = F::from_bool(cmr);
                    row[INM] = F::from_u32(inm);
                    row[P80] = F::from_u32(p80);
                    row[CLEN] = F::from_u32(clen);
                    row[NPAD] = F::from_u32(npad);
                    let last = chain_block == nb - 1;
                    row[LASTB] = F::from_bool(last);
                    if cmr {
                        let b = padded[pos];
                        row[BYTE] = F::from_u32(u32::from(b));
                        row[CLASS] = F::from_u32(parser::class_of(b) as u32);
                        row[UP] = F::from_bool(b.is_ascii_uppercase());
                        row[IN64] = F::from_bool(b < 64);
                        mult[usize::from(b)] += 1;
                        row[PB] = F::from_u32(inm);
                        row[ENDR] = F::from_bool(inm == 0 && p80 == 0);
                        row[ZR] = F::from_bool(inm == 0 && p80 == 1);
                        row[AB] = F::from_bool(kind == Kind::C && (41..len).contains(&pos));
                    } else if last && j == BLOCK - 1 {
                        let v = (npad - 9) as u8;
                        row[BYTE] = F::from_u32(u32::from(v));
                        row[CLASS] = F::from_u32(parser::class_of(v) as u32);
                        row[UP] = F::from_bool(v.is_ascii_uppercase());
                        row[IN64] = F::ONE;
                        mult[usize::from(v)] += 1;
                    }
                    if kind == Kind::H {
                        let ph = cmr && inm == 1;
                        let endh = cmr && inm == 0 && p80 == 0;
                        row[PH] = F::from_bool(ph);
                        let state = state_at(pos);
                        row[STATE_ID] = if pos <= hl {
                            F::from_u32(state as u32)
                        } else {
                            F::ZERO
                        };
                        let p = pos.min(hl);
                        for k in 0..5 {
                            row[SEEN + k] = F::from_u32(seen[p][k]);
                        }
                        row[ALEN] = F::from_u32(alen[p]);
                        if ph {
                            let b = input.header[pos];
                            let cls = parser::class_of(b);
                            let st = run.steps[pos];
                            let ck = state == State::Name && cls == parser::COLON;
                            if ck {
                                let c_col = match st.next {
                                    State::OtherValue => C_OTHER,
                                    State::Subject => C_SUBJ,
                                    State::AngleDisplay => C_FANG,
                                    State::BareLocal0 => C_FBARE,
                                    State::TagStart => C_DKIM,
                                    other => panic!("unexpected colon target {other:?}"),
                                };
                                row[c_col] = F::ONE;
                                row[TOK_RST] = F::ONE;
                            } else {
                                let fl = parser::step_flags(st);
                                for k in 0..parser::NUM_ACTION_FLAGS {
                                    row[FLAGS + k] = F::from_u32((fl >> k) & 1);
                                }
                                let idx =
                                    parser::dfa_step_index(state, cls).expect("valid dfa step");
                                dfa_mult[idx] += 1;
                            }
                        } else if endh {
                            let fl = parser::end_flags(state);
                            for k in 0..parser::NUM_ACTION_FLAGS {
                                row[FLAGS + k] = F::from_u32((fl >> k) & 1);
                            }
                            let idx = parser::dfa_end_index(state).expect("valid dkim end state");
                            dfa_mult[idx] += 1;
                        }
                    }
                }
                Kind::KS | Kind::KQ(_) | Kind::KM => {
                    for k in 0..8 {
                        let w = if kind == Kind::KM && (DIGEST_ROW..DIGEST_ROW + 8).contains(&j) {
                            let m = j - DIGEST_ROW;
                            if k + m < 8 { header_digest[k + m] } else { 0 }
                        } else if kind == Kind::KM && j > DIGEST_ROW + 7 {
                            0
                        } else {
                            header_digest[k]
                        };
                        set_word(row, REG + 2 * k, w);
                    }
                    if j < LIMBS {
                        let k = LIMBS - 1 - j;
                        match kind {
                            Kind::KS => {
                                set_signs(row, rsa_chip::R, u64::from(s_limbs[k]), LIMB_BITS);
                            }
                            Kind::KQ(_) | Kind::KM => {
                                let idx = if let Kind::KQ(st) = kind { st } else { 16 };
                                rsa_chip::set_mul_row(
                                    &mut row[X..X + rsa_chip::SIGNS],
                                    &steps[idx].2,
                                    k,
                                );
                            }
                            _ => unreachable!(),
                        }
                    } else if kind == Kind::KM && (DIGEST_ROW..DIGEST_ROW + 8).contains(&j) {
                        set_signs(row, 0, u64::from(header_digest[j - DIGEST_ROW]), 32);
                    }
                }
                Kind::P => {}
            }
        }
        chain_block += 1;
        prev = kind;
    }
    // The chip's block-boundary step carries the final FIFO (the header digest) into KS row 0.
    let ks0 = kinds.iter().position(|&k| k == Kind::KS).unwrap() * BLOCK;
    let fifo = chip::HP..chip::HQ + 8;
    let src = t[(ks0 - 1) * WIDTH + fifo.start..(ks0 - 1) * WIDTH + fifo.end].to_vec();
    t[ks0 * WIDTH + fifo.start..ks0 * WIDTH + fifo.end].copy_from_slice(&src);
    for (j, &m) in mult.iter().enumerate() {
        t[j * WIDTH + MULT] = F::from_u32(m);
    }
    for (j, &m) in dfa_mult.iter().enumerate() {
        t[j * WIDTH + DFA_MULT] = F::from_u32(m);
    }
    let pis = d.public_inputs.iter().map(|&v| F::from_u32(v)).collect();
    Ok((RowMajorMatrix::new(t, WIDTH), pis))
}
