# Gas on Monad

Reproduce with `python3 scripts/gas_bench.py` (Foundry 1.9+). It starts a
disposable `anvil --network monad --enable-tx-gas-limit`, deploys everything,
and sends each transaction with `gas limit = eth_estimateGas`. Monad charges
the gas limit, so **charged gas** is read from the sender's balance change.

## Measured

The DKIM verifier and the WOTS+C/XMSS verifier are **mocks** in these runs
(`contracts/test/mocks`). The EntryPoint is a minimal stub that validates and
executes one operation; a real EntryPoint adds its own overhead.

Measured on `anvil --network monad` (Foundry 1.9.0), gas limit = estimate:

| operation | calldata bytes | gas used | charged gas |
|---|---:|---:|---:|
| deploy DkimKeyRegistry |  | 1,111,323 | 1,111,323 |
| deploy MockDkimVerifier (test only) |  | 320,900 | 320,900 |
| deploy MockHashSigVerifier (test only) |  | 223,534 | 223,534 |
| deploy MockEntryPoint (test only) |  | 413,204 | 413,204 |
| deploy EmailRecoveryModule |  | 1,853,428 | 1,853,428 |
| deploy HashSigAccount implementation |  | 784,891 | 784,891 |
| deploy HashSigAccountFactory |  | 345,058 | 345,058 |
| registry: proposeKey (stores a new 2048-bit modulus) | 516 | 204,108 | 204,108 |
| registry: activateKey (after timelock) | 36 | 59,952 | 60,756 |
| registry: storeKey (account-chosen modulus) | 324 | 140,362 | 140,362 |
| registry: setPolicy (pin) | 100 | 78,352 | 78,352 |
| factory: createAccount (clone + initialize + configure) | 260 | 187,369 | 191,630 |
| module: request (enrol; mock DKIM verifier) | 452 | 437,497 | 437,497 |
| module: execute (after timelock) | 36 | 122,276 | 123,559 |
| account: handleOp 1-wei transfer, first leaf of a bitmap word (mock WOTS verifier) | 676 | 107,173 | 109,632 |
| account: handleOp 1-wei transfer, next leaf in the same word (mock WOTS verifier) | 676 | 90,185 | 92,644 |
| module: request (recover; mock DKIM verifier) | 452 | 437,497 | 437,497 |
| account: veto via handleOp (mock WOTS verifier) | 708 | 107,436 | 109,109 |
| registry: revokeKey | 36 | 42,182 | 42,182 |

## Projected (not measured)

These come from `monad-pq-zk` v0.2.0 planning figures and are not measured
here.

| item | projection |
|---|---|
| DKIM email STARK verification (100-bit) | 4.5M–6M charged gas; proof ≈ 90–110 KB of calldata |
| WOTS+C/XMSS signature verification | 117k–122k gas per signature |

Putting them together (projections, not measurements):

| operation | measured part (mocks) | projected total |
|---|---:|---:|
| email `request` (enrol or recover) | 437k | ≈ 4.9M–6.4M |
| per-transaction auth (1-wei transfer, first leaf of a word) | 110k | ≈ 227k–232k |
| per-transaction auth (next leaf in the same word) | 93k | ≈ 210k–215k |

The per-transaction figures add the verifier projection to the measured
account path. A real WOTS+C/XMSS signature is several KB of calldata, against
64 bytes for the mock; whether the 117k–122k projection covers that calldata
is not settled, so treat these totals as lower bounds.

`request` excluding the verifier: resolving the key (registry call, cold
`EXTCODECOPY` of the modulus), splitting it into 187 limbs, building and
hashing the Subject command, passing 263 public inputs, and four new storage
slots for the pending change plus the nullifier.
