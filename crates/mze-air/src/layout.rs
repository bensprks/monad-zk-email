//! Column map, row map and periodic columns of the DKIM AIR.
//!
//! The trace is `2^14` rows of 256-row blocks. Committed block-type flags (constant within a block)
//! run `S+ H+ KS KQ^16 KM C^3 N^2 P+`: SHA-256 of the Subject value (`S`), SHA-256 of the header
//! string with its parser (`H`), the signature limbs (`KS`), 16 squarings (`KQ`), the final
//! multiplication and the encoded-message check (`KM`), SHA-256 of the email commitment preimage
//! (`C`) and of the nullifier preimage (`N`), and padding (`P`). Row-range indicators within a
//! block are committed columns whose changes are pinned by sparse one-hot periodic columns.
//!
//! The signature is not range-checked below `N`: any `s' = s + kN` that fits the limbs gives the
//! same `s'^65537 mod N`, intermediate results need not be reduced (each step is an integer
//! identity), and the last result is pinned to the encoded message, which is below `N`. Nothing in
//! the statement depends on the signature's representative.

use monad_pq_prover::F;
use monad_pq_prover::sha256::chip;
use p3_field::PrimeCharacteristicRing;

use super::parser::{NUM_CLASS_BITS, NUM_STATES};

pub const LOG_HEIGHT: usize = 14;
pub const BLOCK: usize = 256;
pub const NUM_BLOCKS: usize = (1 << LOG_HEIGHT) / BLOCK;

// ---- main columns ----------------------------------------------------------------------------

/// The SHA-256 chip occupies `0..chip::WIDTH`; X and Y signs double as range-checked bits in the
/// RSA blocks.
pub const SHA: usize = 0;
pub const X: usize = chip::X;
pub const Y: usize = chip::Y;
pub const REG: usize = chip::REG;

const B: usize = chip::WIDTH;
/// Block types.
pub const FS: usize = B;
pub const FH: usize = B + 1;
pub const FC: usize = B + 2;
pub const KS: usize = B + 3;
pub const KQ: usize = B + 4;
pub const KM: usize = B + 5;
/// Squaring counter, 1..16 in `KQ` blocks.
pub const QC: usize = B + 6;
/// Last row of a chain whose digest is public: `BND * (FS * FH' + FC * FN' + FN * (1 - FN'))`.
pub const BRK: usize = B + 7;
/// Committed SHA row selectors `on * periodic_j`.
pub const SEL: usize = B + 8;
/// Row-range indicators (same in every block).
pub const MSG: usize = B + 12; // 0..63: SHA message-word rounds
pub const LR: usize = B + 13; // 0..186: RSA limb rows
pub const EMR: usize = B + 14; // 0..162: EM limbs 186..24 (constants)
pub const DW: usize = B + 15; // 187..194: digest-word rows
pub const PRE: usize = B + 16; // 0..39: prefix and salt bytes of a preimage
pub const FN: usize = B + 17;
/// First block of the `C` or `N` chain.
pub const CB0: usize = B + 18;
/// `FC * CB0 * PRE`: the commitment's prefix and salt bytes.
pub const G: usize = B + 19;
// Byte lane of the SHA chains.
pub const BYTE: usize = B + 20;
pub const IND: usize = B + 21;
pub const MULT: usize = IND + NUM_CLASS_BITS;
/// `MSG * (FS + FH + FC + FN)`.
pub const CM: usize = MULT + 1;
/// The row's byte is a message byte (held across non-message rows as "the next byte's").
pub const INM: usize = CM + 1;
/// The `0x80` padding byte has been emitted.
pub const P80: usize = CM + 2;
/// Message bytes so far, and padding bytes so far.
pub const CLEN: usize = CM + 3;
pub const NPAD: usize = CM + 4;
/// Last block of its chain.
pub const LASTB: usize = CM + 5;
/// `CM * INM`, `CM * (1 - INM) * (1 - P80)`, `CM * (1 - INM) * P80`.
pub const PB: usize = CM + 6;
pub const ENDR: usize = CM + 7;
pub const ZR: usize = CM + 8;
// Parser.
pub const STATE: usize = CM + 9;
/// `PB * Name * [colon]`.
pub const CK: usize = STATE + NUM_STATES;
/// Address byte appended this step.
pub const AA: usize = CK + 1;
/// The From colon: the address accumulators restart.
pub const AI: usize = CK + 2;
/// `PB * FH`: a header byte.
pub const PH: usize = CK + 3;
/// From, Subject seen; d=, s=, c= seen.
pub const SEEN: usize = CK + 4;
pub const ALEN: usize = SEEN + 5;
/// `c=` value check row.
pub const CC: usize = ALEN + 1;
/// The commitment's address bytes (positions 41..161).
pub const AB: usize = CC + 1;
pub const WIDTH: usize = AB + 1;

// ---- column classes ------------------------------------------------------------------------------

/// Rows on which a pinned column must be boolean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    All,
    /// `FS + FH + FC + FN`.
    Chain,
    /// `CM`: message-word rows of a chain.
    Msg,
    /// `FH`.
    Header,
}

/// How each main column is constrained. Every column has exactly one class
/// (`tests::every_column_is_pinned`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Constrained by the SHA-256 chip (`sha256::chip`), including its sign and carry ranges.
    Chip,
    /// Boolean: `gate * c * (1 - c)`, emitted in [`bool_pins`] order before every other constraint.
    Bool(Gate),
    /// Equal to an expression in pinned columns (or fixed by block-boundary transitions).
    Derived,
    /// A row-range indicator pinned by one-hot periodic columns ([`RANGES`]).
    Range,
    /// A counter fixed by its increments.
    Counter,
    /// Byte or multiplicity of the byte-class lookup.
    Lookup,
}

pub const NUM_BOOL_PINS: usize = 7 + 3 + NUM_CLASS_BITS + NUM_STATES;

/// Explicit booleanity pins, in emission order.
pub const BOOL_PINS: [(usize, Gate); NUM_BOOL_PINS] = {
    let mut out = [(0, Gate::All); NUM_BOOL_PINS];
    let mut k = 0;
    let all = [FS, FH, FC, FN, KS, KQ, KM];
    let mut i = 0;
    while i < all.len() {
        out[k] = (all[i], Gate::All);
        k += 1;
        i += 1;
    }
    let chain = [INM, P80, LASTB];
    i = 0;
    while i < chain.len() {
        out[k] = (chain[i], Gate::Chain);
        k += 1;
        i += 1;
    }
    i = 0;
    while i < NUM_CLASS_BITS {
        out[k] = (IND + i, Gate::Msg);
        k += 1;
        i += 1;
    }
    i = 0;
    while i < NUM_STATES {
        out[k] = (STATE + i, Gate::Header);
        k += 1;
        i += 1;
    }
    out
};

/// Explicit booleanity pins, in emission order.
pub fn bool_pins() -> &'static [(usize, Gate)] {
    &BOOL_PINS
}

pub fn column_class(col: usize) -> Class {
    if col < chip::WIDTH {
        return Class::Chip;
    }
    if let Some(&(_, g)) = bool_pins().iter().find(|p| p.0 == col) {
        return Class::Bool(g);
    }
    if RANGES.iter().any(|r| r.0 == col) {
        return Class::Range;
    }
    match col {
        BRK | CB0 | G | CM | PB | ENDR | ZR | CK | AA | AI | PH | CC | AB => Class::Derived,
        c if (SEL..SEL + 4).contains(&c) => Class::Derived,
        QC | CLEN | NPAD | ALEN => Class::Counter,
        c if (SEEN..SEEN + 5).contains(&c) => Class::Counter,
        BYTE | MULT => Class::Lookup,
        _ => panic!("column {col} has no class"),
    }
}

// ---- aux (extension) columns -------------------------------------------------------------------

/// LogUp running sum (every row).
pub const A_LOG: usize = 0;
/// `S`: Subject RLC; `K`: `a(gamma)` of the step; `C` and `N`: the commitment's prefix-and-salt
/// Horner.
pub const A_SR: usize = 1;
/// From address RLC (`H` to `C`).
pub const A_AR: usize = 2;
/// `H`: token; `K`: `E` Horner (then the digest-bit RLC in `KM`); `C`: address RLC; `N`: Horner of
/// the nullifier preimage.
pub const A_T: usize = 3;
/// `H`: address power; `KS`/`KQ`: `r(gamma)`; `KM`: EM low-limb bit RLC; `C`: address power.
pub const A_PW: usize = 4;
/// `H`: name inverse; `K`: `s(gamma)`.
pub const A_NI: usize = 5;
/// Byte Horner of the header digest (`KM` to `N`).
pub const A_DG: usize = 6;
pub const AUX_WIDTH: usize = 7;

// ---- rows within a block -----------------------------------------------------------------------

pub const MSG_ROWS: usize = 64;
pub const LIMB_ROWS: usize = 187;
pub const EM_CONST_ROWS: usize = 163;
pub const DIGEST_ROW: usize = 187;
/// Row of the commitment's address-length byte (position 40).
pub const LEN_ROW: usize = 40;

// ---- periodic columns --------------------------------------------------------------------------

/// SHA chip periodic columns come first (`chip::periodic_columns` order).
pub const PER_SHA: usize = 0;
/// Byte-class table: `class_bits(i)` on row `i`.
pub const PER_TABLE: usize = chip::NUM_PERIODIC;
/// The byte of each table row: `i` on row `i`.
pub const PER_BYTE: usize = PER_TABLE + 1;
/// EM limb corrections `0x7ff - em_k` on rows `0..163` (sparse).
pub const PER_EMD: usize = PER_BYTE + 1;
/// Sparse one-hots (period 256), in [`ONE_HOT_ROWS`] order.
pub const PER_E: usize = PER_EMD + 1;
pub const ONE_HOT_ROWS: [usize; 13] = [0, 39, 40, 62, 63, 64, 162, 163, 186, 187, 194, 195, 255];
pub const NUM_PERIODIC: usize = PER_E + ONE_HOT_ROWS.len();

pub fn one_hot(row: usize) -> usize {
    PER_E
        + ONE_HOT_ROWS
            .iter()
            .position(|&r| r == row)
            .expect("one-hot row")
}

/// `(first, last)` rows of each committed range indicator.
pub const RANGES: [(usize, usize, usize); 5] = [
    (MSG, 0, 63),
    (LR, 0, 186),
    (EMR, 0, 162),
    (DW, 187, 194),
    (PRE, 0, 39),
];

pub fn in_range(col: usize, row: usize) -> bool {
    let &(_, a, b) = RANGES.iter().find(|r| r.0 == col).expect("range column");
    (a..=b).contains(&(row % BLOCK))
}

/// EM limbs `k = 0..187` of `00 01 FF.. 00 || DigestInfo(SHA-256) || digest` with a zero digest.
pub fn em_limbs() -> Vec<u32> {
    let mut em = vec![0xffu8; 256];
    em[0] = 0;
    em[1] = 1;
    let info: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    em[204] = 0;
    em[205..224].copy_from_slice(&info);
    em[224..].fill(0);
    super::rsa::limbs_of_be(&em)
}

pub fn periodic_columns() -> Vec<Vec<F>> {
    let mut cols = chip::periodic_columns();
    cols.push(
        (0..BLOCK)
            .map(|i| F::from_u32(super::parser::class_bits(i as u8)))
            .collect(),
    );
    cols.push((0..BLOCK).map(|i| F::from_u32(i as u32)).collect());
    let em = em_limbs();
    cols.push(
        (0..BLOCK)
            .map(|j| {
                if j < EM_CONST_ROWS {
                    F::from_u32(0x7ff - em[LIMB_ROWS - 1 - j])
                } else {
                    F::ZERO
                }
            })
            .collect(),
    );
    for &r in &ONE_HOT_ROWS {
        cols.push((0..BLOCK).map(|j| F::from_bool(j == r)).collect());
    }
    assert_eq!(cols.len(), NUM_PERIODIC);
    cols
}
