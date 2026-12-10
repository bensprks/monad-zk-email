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
| deploy DkimKeyRegistry |  | 1,050,861 | 1,050,861 |
| deploy MockDkimVerifier (test only) |  | 320,876 | 320,876 |
| deploy MockHashSigVerifier (test only) |  | 223,534 | 223,534 |
| deploy MockEntryPoint (test only) |  | 413,204 | 413,204 |
| deploy EmailRecoveryModule |  | 1,794,117 | 1,794,117 |
| deploy HashSigAccount implementation |  | 816,751 | 816,751 |
| deploy HashSigAccountFactory |  | 345,058 | 345,058 |
| registry: proposeKey (stores a new 2048-bit modulus) | 516 | 201,492 | 201,492 |
| registry: activateKey (after timelock) | 36 | 59,952 | 60,756 |
| registry: storeKey (account-chosen modulus) | 324 | 140,384 | 140,384 |
| registry: setPolicy (pin) | 100 | 78,352 | 78,352 |
| factory: createAccount (clone + initialize + configure) | 260 | 185,657 | 189,847 |
| module: request (enrol; mock DKIM verifier) | 452 | 321,557 | 321,557 |
| module: execute (after timelock) | 36 | 122,177 | 123,456 |
| account: handleOp 1-wei transfer, first leaf of a bitmap word (mock WOTS verifier) | 676 | 107,189 | 109,648 |
| account: handleOp 1-wei transfer, next leaf in the same word (mock WOTS verifier) | 676 | 90,201 | 92,660 |
| module: request (recover; mock DKIM verifier) | 452 | 321,685 | 321,685 |
| account: veto via handleOp (mock WOTS verifier) | 708 | 107,314 | 108,992 |
| registry: revokeKey | 36 | 42,182 | 42,182 |

## Projected (not measured)

None of these is measured in this repository.

| item | figure | source |
|---|---|---|
| DKIM email STARK verification (100-bit), layout v2 | ≈ 9.5M charged gas; proof ≈ 114–116 KB of calldata | projection: the layout-v1 verifier measured 11.2M charged gas on `anvil --network monad` in `monad-pq-zk`, and moving the commitment and nullifier from Rescue-24 to SHA-256 is projected to save about 1.7M |
| WOTS+C/XMSS signature verification | 117k–122k gas per signature | `monad-pq-zk` v0.2.0 planning figure |

Putting them together (projections, not measurements):

| operation | measured part (mocks) | projected total |
|---|---:|---:|
| email `request` (enrol or recover) | 322k | ≈ 9.8M |
| per-transaction auth (1-wei transfer, first leaf of a word) | 110k | ≈ 227k–232k |
| per-transaction auth (next leaf in the same word) | 93k | ≈ 210k–215k |

The `request` total adds the verifier projection to the measured module path
and so counts the transaction base cost twice; it is an upper estimate.
The per-transaction figures add the verifier projection to the measured
account path. A real WOTS+C/XMSS signature is several KB of calldata, against
64 bytes for the mock; whether the 117k–122k projection covers that calldata
is not settled, so treat these totals as lower bounds.

`request` excluding the verifier: resolving the key (registry call, cold
`EXTCODECOPY` of the modulus), splitting it into 187 limbs, building and
hashing the Subject command, writing 279 public inputs straight into the
verifier's calldata, and three new storage slots for the pending change plus
the nullifier. Before those optimizations (byte-level encoders, a separate
`uint32[]` that the ABI encoder copied, a four-slot pending record) it measured
445,575 charged gas.
