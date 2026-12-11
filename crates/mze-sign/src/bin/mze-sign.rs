//! `mze-sign public-key <seed>` prints the 36-byte public key.
//! `mze-sign sign <seed> <hash>...` prints one account signature per 32-byte hash: a user
//! operation hash, or an ERC-7739 digest for `isValidSignature`.
//! `mze-sign seed-from-prf <prf> [index]` prints the seed of key `index` (default 0) from a passkey's
//! PRF output for the salt `SHA-256("monad-zk-email.leansphincs.prf.v1")`.
//!
//! Hex arguments may carry a `0x` prefix. The seed is a 32-byte secret: this tool is for tests and
//! benchmarks, and a seed on a command line is visible to other local users.

use std::process::ExitCode;

use mze_sign::{Profile, SEED_LEN, SigningKey, seed_from_prf, sign};

fn bytes<const L: usize>(arg: &str) -> Result<[u8; L], String> {
    let v = hex::decode(arg.trim_start_matches("0x")).map_err(|e| format!("{arg}: {e}"))?;
    v.try_into()
        .map_err(|_| format!("{arg}: expected {L} bytes"))
}

fn run(args: &[String]) -> Result<(), String> {
    let (cmd, seed, rest) = match args {
        [cmd, seed, rest @ ..] => (cmd.as_str(), seed, rest),
        _ => {
            return Err(
                "usage: mze-sign public-key <seed> | sign <seed> <hash>... | seed-from-prf <prf> [index]"
                    .into(),
            );
        }
    };
    if cmd == "seed-from-prf" {
        let index = match rest {
            [] => 0,
            [i] => i.parse().map_err(|e| format!("{i}: {e}"))?,
            _ => return Err("seed-from-prf takes a PRF output and an optional index".into()),
        };
        println!(
            "0x{}",
            hex::encode(seed_from_prf(&bytes::<32>(seed)?, index))
        );
        return Ok(());
    }
    let key = SigningKey::from_seed(&bytes::<SEED_LEN>(seed)?, Profile::Standard);
    match cmd {
        "public-key" if rest.is_empty() => {
            println!("0x{}", hex::encode(key.verifying_key().to_bytes()))
        }
        "sign" if !rest.is_empty() => {
            for h in rest {
                let sig = sign(&key, &bytes::<32>(h)?).map_err(|e| e.to_string())?;
                println!("0x{}", hex::encode(sig));
            }
        }
        _ => return Err(format!("unknown command or arguments: {cmd}")),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mze-sign: {e}");
            ExitCode::FAILURE
        }
    }
}
