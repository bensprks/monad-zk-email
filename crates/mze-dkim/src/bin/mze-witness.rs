//! `mze-witness <email.eml> <key-record.txt> <domain> <selector> <salt-hex>`
//!
//! Verifies a raw email under a DKIM key record (the TXT value at
//! `<selector>._domainkey.<domain>`) and prints the prover witness as JSON.
//! `salt-hex` is the 32-byte seed of the owner's commitment salt.

use std::process::ExitCode;

use mze_dkim::{statement, witness};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        eprintln!("usage: mze-witness <email.eml> <key-record.txt> <domain> <selector> <salt-hex>");
        return ExitCode::from(2);
    }
    let run = || -> Result<String, String> {
        let eml = std::fs::read(&args[1]).map_err(|e| format!("{}: {e}", args[1]))?;
        let txt = std::fs::read_to_string(&args[2]).map_err(|e| format!("{}: {e}", args[2]))?;
        let seed: [u8; 32] = hex::decode(args[5].trim_start_matches("0x"))
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or("salt-hex must be 32 bytes of hex")?;
        let salt = statement::salt_from_bytes(seed);
        let w = witness::build(&eml, txt.trim(), &args[3], &args[4], &salt)
            .map_err(|e| e.to_string())?;
        serde_json::to_string_pretty(&w).map_err(|e| e.to_string())
    };
    match run() {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
