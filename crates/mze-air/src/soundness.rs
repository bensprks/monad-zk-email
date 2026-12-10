//! Soundness of the AIR's challenge phase, read off the emitted extension constraints.
//!
//! Fix a main trace that violates the statement. The aux columns other than the LogUp sum are
//! pinned row by row: each is set on some row and then carried by a recurrence `a' = c(gamma) a +
//! r(gamma)`, so every aux cell is a polynomial in `gamma` fixed by the main trace. A violation that
//! the lookup does not catch makes one check fail as a polynomial identity, and which one is fixed
//! by the main trace, before `gamma` is drawn. That check vanishes at `gamma` with probability at
//! most its degree over `|EF|` (Schwartz–Zippel), and no union bound over checks or rows is needed.
//! A violation of the lookup makes the LogUp identity, a sum of fractions `1 / (beta - q)` with `q`
//! affine in `gamma`, a nonzero rational function of `(beta, gamma)`. Cleared of denominators it has
//! total degree below the number of fractions, and the denominators vanish with probability at most
//! that number over `|EF|` again.
//!
//! [`Degrees::of`] derives every degree from the constraint DAG that the Solidity verifier is
//! generated from, so the bound follows the constraints as they change. `stark_gen::proven_bits`
//! charges the result over the list-decoding list of main traces.

use monad_pq_prover::aux_stark::{AuxAir, aux_layout};
use monad_pq_prover::stark_gen::{CHALLENGE_BITS, Dag, Node};
use monad_pq_prover::{EF, F};
use p3_air::{Air, SymbolicAirBuilder, capture_symbolic_constraints};

use super::air::{CH_BETA, CH_GAMMA};

/// Aux cells per monomial that the analysis tracks, current-row and next-row each.
const K: usize = 4;

/// A constraint as a polynomial in aux cells: the largest challenge degree of the coefficient of
/// each monomial with `kc` current-row and `kn` next-row aux cells, the aux columns it reads, and
/// whether it reads `beta`.
#[derive(Clone, Copy)]
struct Form {
    deg: [[Option<u64>; K]; K],
    aux: u64,
    beta: bool,
}

impl Form {
    fn leaf(d: u64) -> Self {
        let mut deg = [[None; K]; K];
        deg[0][0] = Some(d);
        Self {
            deg,
            aux: 0,
            beta: false,
        }
    }

    fn aux(next: bool, col: usize) -> Self {
        let mut deg = [[None; K]; K];
        deg[usize::from(!next)][usize::from(next)] = Some(0);
        Self {
            deg,
            aux: 1 << col,
            beta: false,
        }
    }

    fn add(a: Self, b: Self) -> Self {
        let mut deg = a.deg;
        for (i, row) in deg.iter_mut().enumerate() {
            for (j, d) in row.iter_mut().enumerate() {
                *d = (*d).max(b.deg[i][j]);
            }
        }
        Self {
            deg,
            aux: a.aux | b.aux,
            beta: a.beta || b.beta,
        }
    }

    fn mul(a: Self, b: Self) -> Self {
        let mut deg = [[None; K]; K];
        for (i, j, da) in a.terms() {
            for (k, l, db) in b.terms() {
                assert!(
                    i + k < K && j + l < K,
                    "a constraint multiplies more than {} aux cells",
                    K - 1
                );
                deg[i + k][j + l] = deg[i + k][j + l].max(Some(da + db));
            }
        }
        Self {
            deg,
            aux: a.aux | b.aux,
            beta: a.beta || b.beta,
        }
    }

    /// `(current-row aux cells, next-row aux cells, coefficient degree)` of each monomial.
    fn terms(&self) -> impl Iterator<Item = (usize, usize, u64)> + '_ {
        (0..K).flat_map(move |i| (0..K).filter_map(move |j| self.deg[i][j].map(|d| (i, j, d))))
    }
}

/// Forms of the DAG's roots, with `gamma` of degree 1, `beta` of degree `beta_degree` and challenge
/// value `i` of degree `cv_degree(i)`.
fn forms(dag: &Dag, beta_degree: u64, cv_degree: &dyn Fn(usize) -> u64) -> Vec<Form> {
    let mut f: Vec<Form> = Vec::with_capacity(dag.nodes.len());
    for node in &dag.nodes {
        let form = match *node {
            Node::Challenge(i) if i == CH_GAMMA => Form::leaf(1),
            Node::Challenge(i) => {
                assert_eq!(i, CH_BETA, "unknown challenge");
                Form {
                    beta: true,
                    ..Form::leaf(beta_degree)
                }
            }
            Node::ChallengeValue(i) => Form::leaf(cv_degree(i)),
            Node::Aux { next, col } => Form::aux(next, col),
            Node::Add(a, b) | Node::Sub(a, b) => Form::add(f[a], f[b]),
            Node::Neg(a) => f[a],
            Node::Mul(a, b) => Form::mul(f[a], f[b]),
            _ => Form::leaf(0),
        };
        f.push(form);
    }
    dag.roots.iter().map(|&r| f[r]).collect()
}

/// The degrees that bound the challenge phase's soundness error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Degrees {
    /// Largest `gamma`-degree a recurrence multiplies an aux cell by (`deg c`).
    pub step: u64,
    /// Largest `gamma`-degree of an aux-free term (`deg r`, and the checks' public sides).
    pub constant: u64,
    /// Per number `k` of aux cells in a term (index `k`), the largest `gamma`-degree of the term's
    /// coefficient over all constraints outside the lookup.
    pub coefficients: [Option<u64>; 2 * K - 1],
    /// LogUp fractions per row: the total `(beta, gamma)`-degree of the lookup constraints.
    pub lookup_fractions: u64,
}

impl Degrees {
    /// Reads the degrees off `air`'s emitted constraints. Panics if a constraint does not have the
    /// shape the argument above needs: a next-row aux cell must enter linearly, with a
    /// challenge-free coefficient and no current-row aux cell beside it, so that it is a
    /// polynomial in `gamma` of the previous row's cells; and only the lookup constraints read
    /// `beta`.
    pub fn of<A>(air: &A, cv_degree: &dyn Fn(usize) -> u64) -> Self
    where
        A: AuxAir<F, EF> + Air<SymbolicAirBuilder<F, EF>>,
    {
        let symbolic = capture_symbolic_constraints::<F, EF>(aux_layout(air), |b| air.eval(b));
        let dag = Dag::build_with_ext(
            symbolic.base_constraints(),
            symbolic.extension_constraints(),
            symbolic.constraint_layout(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let gamma_only = forms(&dag, 0, cv_degree);
        let total = forms(&dag, 1, cv_degree);
        let lookup_cols = gamma_only
            .iter()
            .filter(|f| f.beta)
            .fold(0, |acc, f| acc | f.aux);
        let mut d = Self {
            step: 0,
            constant: 0,
            coefficients: [None; 2 * K - 1],
            lookup_fractions: 0,
        };
        for (g, t) in gamma_only.iter().zip(&total) {
            if g.beta || g.aux & lookup_cols != 0 {
                d.lookup_fractions = d
                    .lookup_fractions
                    .max(t.terms().map(|x| x.2).max().unwrap());
                continue;
            }
            for (kc, kn, deg) in g.terms() {
                if kn > 0 {
                    assert!(
                        kn == 1 && kc == 0 && deg == 0,
                        "a next-row aux cell enters a constraint non-linearly"
                    );
                } else if kc == 0 {
                    d.constant = d.constant.max(deg);
                } else if g.terms().any(|x| x.1 > 0) {
                    assert_eq!(kc, 1, "a recurrence is not affine in the current row");
                    d.step = d.step.max(deg);
                }
                d.coefficients[kc + kn] = d.coefficients[kc + kn].max(Some(deg));
            }
        }
        d
    }

    /// The largest `gamma`-degree of an aux cell on `2^log_n` rows: `constant + 2^log_n step`.
    pub fn cell(&self, log_n: usize) -> u64 {
        self.constant + (self.step << log_n)
    }

    /// The largest `gamma`-degree of a check, and the LogUp identity's denominators plus its cleared
    /// numerator, on `2^log_n` rows.
    pub fn identities(&self, log_n: usize) -> (u64, u64) {
        let checks = (0..2 * K - 1)
            .filter_map(|k| Some(self.coefficients[k]? + k as u64 * self.cell(log_n)))
            .max()
            .unwrap_or(0);
        (checks, 2 * (self.lookup_fractions << log_n))
    }

    /// `-log2` of the challenge phase's soundness error for one main trace on `2^log_n` rows.
    pub fn bits(&self, log_n: usize) -> f64 {
        let (checks, lookup) = self.identities(log_n);
        CHALLENGE_BITS as f64 - ((checks + lookup) as f64).log2()
    }
}
