//! `mze-prove`: proves the DKIM statement for test emails signed with `mze-dkim`'s test key and
//! writes the Solidity verifier, the proofs and a fixture (`monad_pq_prover::stark_gen`).
//!
//! ```text
//! mze-prove --log-blowup B --queries Q [--log-final-poly L] [--max-log-arity A]
//!           [--query-pow N] [--ood-pow N] [--batch-pow N] [--commit-pow N] [--proofs K]
//!           [--seed S] [--contract-name NAME] [--no-program] [--no-stream]
//!           [--hook-import PATH] [--eml FILE]... [--out-dir DIR] [--sol-out FILE]
//! ```
//!
//! The verifier imports `monad-pq-zk/...` (the Foundry remapping) and its challenge-value hook from
//! `--hook-import`, relative to the generated file (default `./DkimChallengeValues.sol`). The emails
//! are `mze-dkim`'s two test emails, or the `--eml` files (verified under the test key record and
//! salt); proof `i` is of email `i` modulo their number.

use std::env;
use std::path::PathBuf;

use monad_pq_prover::FriConfig;
use monad_pq_prover::stark_gen::{Args, Randomness, run_with_hook};
use monad_pq_prover::stream::Streaming;
use mze_air::layout::LOG_HEIGHT;
use mze_air::{DkimAir, main_trace, witness};

fn main() {
    let argv: Vec<String> = env::args().skip(1).collect();
    let get = |flag: &str| argv.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone());
    let num = |flag: &str, default: usize| -> usize {
        get(flag).map_or(default, |v| {
            v.parse()
                .unwrap_or_else(|_| panic!("{flag} expects an integer"))
        })
    };
    let has = |flag: &str| argv.iter().any(|a| a == flag);
    // Regeneration command recorded in the fixture; output paths are left to the caller.
    let mut command = vec!["mze-prove".to_string()];
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == "--out-dir" || a == "--sol-out" {
            it.next();
        } else if a != "--no-stream" {
            command.push(a.clone());
        }
    }
    let args = Args {
        air: "dkim".into(),
        log_height: LOG_HEIGHT,
        fri: FriConfig {
            log_blowup: num("--log-blowup", 7),
            log_final_poly_len: num("--log-final-poly", 3),
            max_log_arity: num("--max-log-arity", 3),
            num_queries: num("--queries", 22),
            batch_pow_bits: num("--batch-pow", 0),
            commit_pow_bits: num("--commit-pow", 0),
            query_pow_bits: num("--query-pow", 24),
        },
        ood_pow_bits: num("--ood-pow", 0),
        randomness: get("--seed").map_or(Randomness::FreshOs, |s| {
            Randomness::DeterministicFixture(s.parse().expect("--seed expects an integer"))
        }),
        num_proofs: num("--proofs", 1),
        contract_name: get("--contract-name").unwrap_or_else(|| "DkimEmailVerifier".into()),
        import_prefix: "monad-pq-zk/".into(),
        sol_out: get("--sol-out").map(PathBuf::from),
        out_dir: get("--out-dir").map(PathBuf::from),
        write_layout: false,
        program: !has("--no-program"),
        command: command.join(" "),
        streaming: (!has("--no-stream")).then(Streaming::default),
        // Public inputs have mixed widths (11-bit limbs, 24-bit name elements, 16-bit digest
        // limbs); `DkimChallengeValues` checks each.
        public_value_bits: None,
    };
    let hook = get("--hook-import").unwrap_or_else(|| "./DkimChallengeValues.sol".into());
    let emls: Vec<&String> = argv
        .windows(2)
        .filter(|w| w[0] == "--eml")
        .map(|w| &w[1])
        .collect();
    let witnesses: Vec<_> = if emls.is_empty() {
        (0..witness::TEST_EMAILS.len())
            .map(witness::test_witness)
            .collect()
    } else {
        emls.iter()
            .map(|path| {
                let eml = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
                witness::test_key_witness(&eml).unwrap_or_else(|e| panic!("{path}: {e}"))
            })
            .collect()
    };
    let inputs: Vec<_> = witnesses
        .iter()
        .map(|w| witness::input(w, &witness::TEST_SALT).unwrap())
        .collect();
    run_with_hook(
        &args,
        &DkimAir::new(),
        "DkimAir",
        ("DkimChallengeValues", &hook),
        |i| main_trace(&inputs[i % inputs.len()]).expect("test statement"),
    );
}
