# Gas on Monad

Reproduce with `python3 scripts/gas_bench.py` (Foundry 1.9+). It starts a
disposable `anvil --network monad --enable-tx-gas-limit`, deploys everything,
and sends each transaction with `gas limit = eth_estimateGas`. Monad charges
the gas limit, so **charged gas** is read from the sender's balance change.

## Measured

The account's signature check is measured on real leanSPHINCS signatures from
upstream's Python reference signer
(`contracts/test/fixtures/lean-sphincs-vectors.json`), through
`HashSigAccountHarness.validateSignature`: the exact code `validateUserOp`
runs, with the last four message bytes as a parameter because those vectors
do not sign user operation hashes. The `handleOp` rows run a whole user
operation through the account with a **mock** leanSPHINCS verifier; their
signatures carry a real signature's bytes, so calldata costs are real. The
DKIM verifier is a **mock** (`contracts/test/mocks`), so the `request` rows
exclude the STARK verifier. The EntryPoint is a minimal stub that validates
and executes one operation; a real EntryPoint adds its own overhead.

Measured on `anvil --network monad` (Foundry 1.9.0), gas limit = estimate.
*Calldata floor* is EIP-7623's minimum charge (21,000 + 10 per calldata
token). *Execution gas* and *verifier call* come from opcode traces: the
top-level frame's gas without intrinsic or calldata cost, and the cost of the
`STATICCALL` to the signature verifier as seen by the caller (including any
cold account access).

| operation | calldata bytes | charged gas | calldata floor | execution gas | verifier call |
|---|---:|---:|---:|---:|---:|
| deploy DkimKeyRegistry |  | 1,050,645 |  |  |  |
| deploy MockDkimVerifier (test only) |  | 277,314 |  |  |  |
| deploy MockEntryPoint (test only) |  | 412,986 |  |  |  |
| deploy EmailRecoveryModule |  | 1,793,840 |  |  |  |
| deploy LeanSphincs (standalone verifier) |  | 1,814,698 |  |  |  |
| deploy HashSigAccount implementation (verifier inherited) |  | 2,488,618 |  |  |  |
| deploy HashSigAccountFactory |  | 344,842 |  |  |  |
| account: leanSPHINCS check, real signature (inherited verifier, python_key0_0) | 5,828 | 249,980 | 249,980 | 95,611 | 85,891 |
| account: leanSPHINCS check, real signature (inherited verifier, python_key0_1) | 5,828 | 249,980 | 249,980 | 95,649 | 85,929 |
| account: leanSPHINCS check, real signature (standalone verifier, python_key0_0) | 5,828 | 249,980 | 249,980 | 105,295 | 95,575 |
| account: leanSPHINCS check, real signature (standalone verifier, python_key0_1) | 5,828 | 249,980 | 249,980 | 105,333 | 95,613 |
| LeanSphincs.verify alone (standalone, reference) | 5,860 | 250,300 | 250,300 | 85,475 |  |
| registry: proposeKey (stores a new 2048-bit modulus) | 516 | 201,489 | 34,560 |  |  |
| registry: activateKey (after timelock) | 36 | 60,753 | 22,440 |  |  |
| registry: storeKey (account-chosen modulus) | 324 | 140,381 | 32,070 |  |  |
| registry: setPolicy (pin) | 100 | 78,349 | 24,040 |  |  |
| factory: createAccount (clone + initialize + configure) | 260 | 189,888 | 25,550 |  |  |
| module: request (enrol; mock DKIM verifier) | 452 | 321,528 | 29,930 |  |  |
| module: execute (after timelock) | 36 | 122,472 | 22,080 |  |  |
| account: handleOp 1-wei transfer (mock leanSPHINCS verifier) | 6,308 | 255,319 | 255,320 | 54,503 | 10,829 |
| account: handleOp 1-wei transfer again (mock leanSPHINCS verifier) | 6,308 | 255,319 | 255,320 | 54,503 | 10,829 |
| module: request (recover; mock DKIM verifier) | 452 | 321,644 | 29,930 |  |  |
| account: veto via handleOp (mock leanSPHINCS verifier) | 6,340 | 255,790 | 255,790 | 71,437 | 10,829 |
| registry: revokeKey | 36 | 42,179 | 22,410 |  |  |

### Reading the table

- **Signature bytes.** `userOp.signature` is 5,682 bytes: the 36-byte public
  key and the 5,646-byte leanSPHINCS signature.
- **The calldata floor sets the charge.** Every transaction carrying a
  leanSPHINCS signature is charged exactly its EIP-7623 calldata floor on
  this node: about 250k for the check alone and 255k for a user operation.
  Execution plus standard calldata cost is lower, so the signature check's
  execution does not change the charge. Whether Monad mainnet applies the
  EIP-7623 floor as `anvil --network monad` does is not checked here; without
  it, the charge would be the standard cost (projection below).
- **The account's check** (`validateUserOp`'s signature path) takes 95.6k
  execution gas with the inherited verifier, of which 85.9k is the
  `STATICCALL` to `verify` (upstream reports 82,952 for `verify` itself,
  warm).
- **Inherited vs standalone verifier.** With a separately deployed
  `LeanSphincs`, the call costs 95.6k instead of 85.9k: about 9.7k more, the
  cold account access. A user operation has already loaded the account's
  implementation, so the inherited verifier is the default. Deploying the
  implementation costs 2.49M with the verifier inherited, against 1.81M for a
  standalone `LeanSphincs`; both are one-time.
- **Stateless.** Repeated user operations cost the same; there is no
  one-time-leaf state to write.

## leanSPHINCS signing (projected, not measured)

No leanSPHINCS signer has been run for this repository yet; upstream ships
a pure-Python reference signer (`evm/sphincs.py`) and the Lean spec. The
figures below are **projections**: Keccak-f permutation counts read from
`evm/sphincs.py` at the pinned commit, times a measured single-thread
WASM-with-SIMD Keccak throughput of 5.06M permutations/s in a Web Worker in
headless Chrome 159 on an Apple M3 Max (**desktop only**; no mobile claim).

| operation (standard profile) | Keccak-f permutations | projected time |
|---|---:|---:|
| key generation | 565,258 | ≈ 0.11 s |
| key generation, automated profile | 144,703,488 | ≈ 29 s |
| sign, top tree cached (≈ 37 KB of signer state) | ≈ 76,707 | ≈ 15 ms |
| sign, top tree rebuilt each time | ≈ 641,965 | ≈ 127 ms |

The automated profile keeps about 9.4 MB of top tree.

## DKIM proof verification (measured in `monad-pq-zk`, not here)

The layout-v2 DKIM statement's verifier, measured in `monad-pq-zk` on top of
integration `b04f8c5` (charged gas on `anvil --network monad`; proving on an
Apple M3 Max):

| configuration (100-bit) | proof | charged gas | proving time | prover RSS |
|---|---:|---:|---:|---:|
| `lb7 q22 qp24` | 114 KB | 9.5M | 1.8 s (16 threads) | 7.8 GiB |
| `lb3 q52` | 198 KB | 13.9M | 0.39 s | 0.54 GiB |

The layout-v1 verifier, with the commitment and nullifier in Rescue-24,
measured 11.2M.

## Projected (not measured)

The module has not yet been run against the real verifier in this
repository. Adding the two measurements gives a projection:

| operation | measured part (mock DKIM verifier) | projected total |
|---|---:|---:|
| email `request` (enrol or recover) | 322k | ≈ 9.8M |

A user operation with a real leanSPHINCS signature is a projection too,
because the reference vectors do not sign user operation hashes: the
measured mock-verifier `handleOp` (execution 54,503, of which 10,829 is the
mock's call) with the measured inherited-verifier call (85,891) in its
place.

| user operation, 1-wei transfer | projected |
|---|---:|
| execution gas | ≈ 129.6k |
| standard cost (21,000 + calldata + execution) | ≈ 244.3k |
| EIP-7623 calldata floor (measured, same calldata) | 255,320 |
| charged gas on `anvil --network monad` | ≈ 255.3k |

The total adds the verifier's measured 9.5M (`lb7 q22 qp24`) to the
measured module path, so it counts the transaction base cost twice; it is an
upper estimate.

`request` excluding the verifier: resolving the key (registry call, cold
`EXTCODECOPY` of the modulus), splitting it into 187 limbs, building and
hashing the Subject command, writing 279 public inputs straight into the
verifier's calldata, and three new storage slots for the pending change plus
the nullifier. Before those optimizations (byte-level encoders, a separate
`uint32[]` that the ABI encoder copied, a four-slot pending record) it measured
445,575 charged gas.
