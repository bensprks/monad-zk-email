# Gas on Monad

Reproduce with `python3 scripts/gas_bench.py` (Foundry 1.9+). It starts a
disposable `anvil --network monad --enable-tx-gas-limit`, deploys everything,
and sends each transaction with `gas limit = eth_estimateGas`. Monad charges
the gas limit, so **charged gas** is read from the sender's balance change.

## Measured

The account verifies real `TargetSumXmss` `W16_V32_H14` signatures
(`monad-pq-zk`'s library, inlined), produced by a test-only signer contract on
the same node; that contract's deployment and key generation are not in the
table. The DKIM verifier is a **mock** (`contracts/test/mocks`), so the
`request` rows exclude the STARK verifier. The EntryPoint is a minimal stub
that validates and executes one operation; a real EntryPoint adds its own
overhead.

Measured on `anvil --network monad` (Foundry 1.9.0), gas limit = estimate:

| operation | calldata bytes | gas used | charged gas |
|---|---:|---:|---:|
| deploy DkimKeyRegistry |  | 1,050,861 | 1,050,861 |
| deploy MockDkimVerifier (test only) |  | 320,876 | 320,876 |
| deploy MockEntryPoint (test only) |  | 413,204 | 413,204 |
| deploy EmailRecoveryModule |  | 1,794,117 | 1,794,117 |
| deploy HashSigAccount implementation |  | 974,773 | 974,773 |
| deploy HashSigAccountFactory |  | 345,058 | 345,058 |
| registry: proposeKey (stores a new 2048-bit modulus) | 516 | 201,492 | 201,492 |
| registry: activateKey (after timelock) | 36 | 59,952 | 60,756 |
| registry: storeKey (account-chosen modulus) | 324 | 140,384 | 140,384 |
| registry: setPolicy (pin) | 100 | 78,352 | 78,352 |
| factory: createAccount (clone + initialize + configure) | 260 | 185,657 | 189,847 |
| module: request (enrol; mock DKIM verifier) | 452 | 321,557 | 321,557 |
| module: execute (after timelock) | 36 | 122,155 | 123,433 |
| account: handleOp 1-wei transfer, first leaf of a bitmap word | 2,212 | 153,355 | 155,814 |
| account: handleOp 1-wei transfer, next leaf in the same word | 2,212 | 136,288 | 138,747 |
| module: request (recover; mock DKIM verifier) | 452 | 321,685 | 321,685 |
| account: veto via handleOp | 2,244 | 153,472 | 155,150 |
| registry: revokeKey | 36 | 42,182 | 42,182 |

A user operation carries a 1,600-byte signature. The first leaf of a 256-leaf
bitmap word costs about 17k more than later leaves in the same word, because
the bitmap slot goes from zero to nonzero.

## Signature parameters (measured in `monad-pq-zk`)

`monad-pq-zk`'s signature benchmark (`test/sig/TargetSumXmssBench.sol`: a
minimal account that verifies the signature and advances a one-time-leaf
counter, on `anvil --network monad` with gas limit = estimate) measured these
charged-gas figures per transaction:

| set | library inlined | `STATICCALL` to a deployed verifier | calldata |
|---|---:|---:|---:|
| `W16_V32_H10` | 87,589 | 98,919 | 1,572 B |
| `W16_V32_H14` | 90,689 | 102,063 | 1,700 B |

So the account inlines the library. Height 14 costs about 3.1k gas and 128
bytes more per operation than height 10, and gives each key 16,384 one-time
leaves instead of 1,024.

## Projected (not measured)

None of these is measured in this repository.

| item | figure | source |
|---|---|---|
| DKIM email STARK verification (100-bit), layout v2 | ≈ 9.5M charged gas; proof ≈ 114–116 KB of calldata | projection: the layout-v1 verifier measured 11.2M charged gas on `anvil --network monad` in `monad-pq-zk`, and moving the commitment and nullifier from Rescue-24 to SHA-256 is projected to save about 1.7M |

Putting them together (a projection, not a measurement):

| operation | measured part (mock DKIM verifier) | projected total |
|---|---:|---:|
| email `request` (enrol or recover) | 322k | ≈ 9.8M |

The total adds the verifier projection to the measured module path and so
counts the transaction base cost twice; it is an upper estimate.

`request` excluding the verifier: resolving the key (registry call, cold
`EXTCODECOPY` of the modulus), splitting it into 187 limbs, building and
hashing the Subject command, writing 279 public inputs straight into the
verifier's calldata, and three new storage slots for the pending change plus
the nullifier. Before those optimizations (byte-level encoders, a separate
`uint32[]` that the ABI encoder copied, a four-slot pending record) it measured
445,575 charged gas.
