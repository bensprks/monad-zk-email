# Gas on Monad

Reproduce with `python3 scripts/gas_bench.py` (Foundry 1.9+). It starts a
disposable `anvil --network monad --enable-tx-gas-limit`, deploys everything,
and sends each transaction with `gas limit = eth_estimateGas`. Monad charges
the gas limit, so **charged gas** is read from the sender's balance change.

## Measured

User operations carry real leanSPHINCS signatures of their hashes, made by
`mze-sign` (`crates/mze-sign`, the pinned Rust signer, whose output matches
upstream's Python signer byte for byte), and the account's implementation
verifies them with its inherited `LeanSphincs`. The placement rows run
upstream's Python-signed vectors through `HashSigAccountHarness.validateSignature`,
the exact code `validateUserOp` runs, with the verifier inherited and with a
separately deployed `LeanSphincs`. In the module rows the DKIM verifier is a
**mock** (`contracts/test/mocks`), so the `request` rows exclude the STARK
verifier; the real `DkimEmail100Verifier` is measured on its own, on proofs
that `mze-prove` makes during the run.
The EntryPoint is a minimal stub that validates and executes one operation;
a real EntryPoint adds its own overhead.

Measured on `anvil --network monad` (Foundry 1.9.0), gas limit = estimate.
*Calldata floor* is EIP-7623's minimum charge (21,000 + 10 per calldata
token). *Execution gas* and *verifier call* come from opcode traces: the
top-level frame's gas without intrinsic or calldata cost, and the cost of the
`STATICCALL` to the signature verifier as seen by the caller (including any
cold account access).

| operation | calldata bytes | charged gas | calldata floor | execution gas | verifier call |
|---|---:|---:|---:|---:|---:|
| deploy DkimKeyRegistry |  | 1,206,913 |  |  |  |
| deploy MockDkimVerifier (test only) |  | 277,314 |  |  |  |
| deploy MockEntryPoint (test only) |  | 412,986 |  |  |  |
| deploy EmailRecoveryModule |  | 2,033,036 |  |  |  |
| deploy LeanSphincs (standalone verifier) |  | 1,814,698 |  |  |  |
| deploy HashSigAccount implementation (verifier inherited) |  | 2,634,273 |  |  |  |
| deploy HashSigAccountFactory |  | 344,842 |  |  |  |
| account: leanSPHINCS check, real signature (inherited verifier, python_key0_0) | 5,828 | 249,980 | 249,980 | 95,677 | 85,935 |
| account: leanSPHINCS check, real signature (inherited verifier, python_key0_1) | 5,828 | 249,980 | 249,980 | 95,715 | 85,973 |
| account: leanSPHINCS check, real signature (standalone verifier, python_key0_0) | 5,828 | 249,980 | 249,980 | 105,317 | 95,575 |
| account: leanSPHINCS check, real signature (standalone verifier, python_key0_1) | 5,828 | 249,980 | 249,980 | 105,355 | 95,613 |
| LeanSphincs.verify alone (standalone, reference) | 5,860 | 250,300 | 250,300 | 85,475 |  |
| deploy DkimEmail100Verifier (100-bit DKIM verifier) |  | 19,137,338 |  |  |  |
| DkimEmail100Verifier.verify (end-to-end test email 0) | 127,140 | 8,623,147 | 4,831,440 |  |  |
| DkimEmail100Verifier.verify (end-to-end test email 1) | 124,516 | 8,562,246 | 4,727,020 |  |  |
| registry: proposeKey (stores a new 2048-bit modulus) | 516 | 201,511 | 34,560 |  |  |
| registry: activateKey (after timelock) | 36 | 60,775 | 22,440 |  |  |
| registry: storeKey (account-chosen modulus) | 324 | 140,469 | 32,070 |  |  |
| registry: setPolicy (pin) | 100 | 106,808 | 24,040 |  |  |
| factory: createAccount (clone + initialize + configure) | 260 | 192,919 | 25,550 |  |  |
| module: request (enrol; mock DKIM verifier) | 452 | 331,612 | 29,900 |  |  |
| module: execute (after timelock) | 36 | 140,452 | 22,050 |  |  |
| account: handleOp 1-wei transfer (real leanSPHINCS signature) | 6,308 | 255,349 | 255,350 | 129,429 | 85,733 |
| account: handleOp 1-wei transfer again (real leanSPHINCS signature) | 6,308 | 255,349 | 255,350 | 129,429 | 85,733 |
| module: request (recover; mock DKIM verifier) | 452 | 331,740 | 29,930 |  |  |
| account: veto via handleOp (real leanSPHINCS signature) | 6,340 | 263,252 | 256,060 | 146,550 | 85,898 |
| registry: revokeKey | 36 | 42,201 | 22,410 |  |  |

### Reading the table

- **Signature bytes.** `userOp.signature` is 5,682 bytes: the 36-byte public
  key and the 5,646-byte leanSPHINCS signature.
- **The calldata floor usually sets the charge.** A transaction carrying a
  leanSPHINCS signature is charged its EIP-7623 calldata floor on this node
  whenever execution plus standard calldata cost is lower: 249,980 for the
  check alone and 255,349 for a 1-wei transfer (execution 129,429). The veto
  executes more (146,550) and rises above the floor to 263,252. Whether
  Monad mainnet applies the EIP-7623 floor as `anvil --network monad` does
  is not checked here.
- **The account's check** (`validateUserOp`'s signature path) takes 95.7k
  execution gas with the inherited verifier, of which 85.9k is the
  `STATICCALL` to `verify` (upstream reports 82,952 for `verify` itself,
  warm). Inside a user operation the call measured 85,733.
- **Inherited vs standalone verifier.** With a separately deployed
  `LeanSphincs`, the call costs 95.6k instead of 85.9k: about 9.7k more, the
  cold account access. A user operation has already loaded the account's
  implementation, so the inherited verifier is the default. Deploying the
  implementation costs 2.63M with the verifier inherited, against 1.81M for a
  standalone `LeanSphincs`; both are one-time.
- **Stateless.** Repeated user operations cost the same; there is no
  one-time-leaf state to write.

## leanSPHINCS signing (measured, desktop only)

Measured on an Apple M3 Max with `symbolicsoft/leansphincs-rs` at the pinned
commit (rustc 1.96.0). Each figure is the median of 10 signatures, every one
verified; the load average was 5.7 to 7.3 during the runs. No mobile device
has been measured, so there is no mobile claim.

| signer | profile | key generation | sign | memory |
|---|---|---:|---:|---:|
| WASM, Web Worker, headless Chrome 159, 1 thread | standard | 0.054 s | 7.65 ms (6.9–8.4) | 1.2 MiB peak |
| WASM, Web Worker, headless Chrome 159, 1 thread | automated | 13.38 s | 7.45 ms | 10.1 MiB peak |
| Rust native, 1 thread | standard | 46 ms | 7.58 ms | 2.3 MiB RSS |
| Rust native, 1 thread | automated | 12.08 s | 7.72 ms | 11.3 MiB RSS |
| Rust native, parallel key generation | standard / automated | 5.5 ms / 1.04 s | | |
| upstream Python reference (`evm/sphincs.py`, CPython 3.11) | standard | 98.4 s | 13.30 s | 17.8 MiB RSS |

The Rust signer's public keys and signatures are byte-identical to the
Python reference's. On one browser thread, automated-profile key generation
(13.4 s) misses the 10 s desktop target; the standard profile and all
signing meet it. Spreading key generation over workers would take roughly
1–2 s, which is a **projection**, not measured.

`mze-sign`'s own run on the same machine (release build, standard profile,
parallel key generation, median of 10 including process start): key
generation 13.2 ms, about 7.0 ms per signature.

## DKIM proof verification

`DkimEmail100Verifier` (`crates/mze-air`, layout v2, 100 proven bits, built
on `monad-pq-zk` tag `dkim-pin-e373110`) verifies one proof per call; the
two `verify` rows in the table above are its proofs of `mze-dkim`'s two
end-to-end test emails. Per FRI profile, the largest charged gas over 3
independent proofs, measured the same way (Foundry 1.9.0, this repository's
compiler settings), and native proving with `mze-prove --features parallel`
on an Apple M3 Max (median of 3, peak RSS over all runs; timed on `dkim-pin-c3f6a1f`, whose proofs are byte-identical):

| profile | proof | charged gas | proving, 16 threads | 1 thread | prover RSS |
|---|---:|---:|---:|---:|---:|
| 100-bit `lb7 q22 qp24` (production) | 118.1 KB | 8,623,147 | 2.31 s | 17.9 s | 0.34 GiB |
| 100-bit `lb6 q26 qp23` | 130.4 KB | 9,241,379 | 1.06 s | 7.7 s | 0.34 GiB |
| 100-bit `lb3 q52 qp23` | 200.6 KB | 12,971,278 | 0.44 s | 3.3 s | 0.28 GiB |
| 126-bit (was 128) `lb7 q30` | 153.2 KB | 10,104,001 | 2.59 s | 21.0 s | 0.34 GiB |
| 127-bit (was 128) `lb6 q38` | 179.4 KB | 11,363,213 | 0.94 s | 6.5 s | 0.34 GiB |

- **Default profile.** `lb7 q22` stays the default: it is the cheapest to
  verify. It misses the 10 s desktop-browser target (13.87 s with 4 Web
  Workers, below), so it suits server-side proving. The browser-viable
  profile is `lb6 q26` (9,241,379 gas, 9.11–9.51 s over 5 seeds). To use it,
  generate its verifier with `mze-prove --log-blowup 6 --queries 26
  --query-pow 23` (other flags as for production, see
  `crates/mze-air/README.md`), deploy that verifier, and prove with the same
  flags: each verifier accepts only its own profile's proofs.
- **Runtime** 87,427 bytes for every profile, under Monad's 128 KiB limit.
  Deploying the production verifier costs 19.1M charged gas, once.
- **Former 128-bit rows.** Their STARK terms reach 128 bits, but the
  challenge phase, charged over the list-decoding list, limits them to 126
  and 127 proven bits (`crates/mze-air/README.md`). Single-thread times are
  dominated by query-pow grinding.
- **Compiler settings.** On the previous pin, with 1,000,000 optimizer runs
  instead of 10,000 the production row measured 8,573,364 (−7.5k, −0.09%) with an 88,339-byte
  runtime; the repository keeps 10,000.
- **Browser.** This AIR, proved on fixture 0 with `monad-pq-zk`'s
  streaming prover in headless Chrome 159 on the same machine (wasm32 with
  SIMD, 4 Web Workers, seed 1, medians of 3; every proof byte-identical to
  the native prover's): 13.87 s for the production profile, above the 10 s
  desktop target, so it is a server-side option; 9.51 s for `lb6 q26` and
  6.79 s for `lb3 q52`. Over seeds 1–5, `lb6 q26` takes 9.11–9.51 s and
  `lb7 q22` 12.65–13.87 s (seeds 1–4); without query grinding they take
  9.34 s and 12.66 s. Peak wasm memory is 305 MiB (`lb7`) and 212 MiB. No
  mobile device was tested.
- **Grinding.** Each row above is one seed, and query-pow grinding varies
  with the transcript: with grinding off, the production profile takes
  10.26 s on one thread and 1.54 s on 16 (the AIR before the byte-pair
  lookup: 10.15 s and 1.53 s).
- **Before.** The layout-v1 verifier, with the commitment and nullifier in
  Rescue-24, measured 11.2M in `monad-pq-zk`; layout v2 before
  program-mode constraint evaluation measured 9.5M there.

## Projected (not measured)

The module has not yet been run against the real verifier in this
repository. Adding the two measurements gives a projection:

| operation | measured part (mock DKIM verifier) | projected total |
|---|---:|---:|
| email `request` (enrol or recover) | 332k | ≈ 9.0M |

The total adds the verifier's measured 8.62M (production profile) to the
measured module path, so it counts the transaction base cost twice; it is an
upper estimate.

`request` excluding the verifier: checking the account's module and module
epoch, resolving the key and any due rotation (registry call, cold
`EXTCODECOPY` of the modulus), splitting it into 187 limbs, building and
hashing the Subject command, writing 279 public inputs straight into the
verifier's calldata, and three new storage slots for the pending change plus
the nullifier. Before those optimizations (byte-level encoders, a separate
`uint32[]` that the ABI encoder copied, a four-slot pending record) it measured
445,575 charged gas.
