# mze-air: the DKIM email statement as a STARK

The statement: an email carries a valid DKIM signature under a published RSA-2048 key. It binds the signing domain, a command in the Subject, a salted commitment to the From address, and a nullifier. Public inputs follow layout v2 (279 elements, [`docs/public-inputs.md`](../../docs/public-inputs.md)).

The AIR runs on `monad-pq-zk`'s prover (Plonky3 uni-STARK, KoalaBear, Keccak-256 Merkle and transcript) and uses its SHA-256 and RSA-2048 chips. The witness comes from [`mze-dkim`](../mze-dkim) (`witness::input`).

| | |
|---|---|
| Statement | Strict DKIM header parse, SHA-256 of the headers, of the Subject value, of the commitment preimage and of the nullifier preimage, RSA-2048 PKCS#1 v1.5 (`e = 65537`) |
| Circuit | `DkimAir`, 222 columns + 7 extension aux columns × 2^14 rows, 517 constraints of degree ≤ 4, 8 quotient chunks (`src/`) |
| Verifier | `DkimEmail100Verifier`, 87,427 B runtime, 100-bit proven soundness; constraints run as a `ConstraintProgram` |
| Measured on local Monad | 118.1 KB proofs, 8.62M charged gas |

## Verify

Deploy [`DkimEmail100Verifier`](../../contracts/src/verifier/DkimEmail100Verifier.sol). It implements `IDkimEmailVerifier`, and `publicInputLayout()` returns `DkimPublicInputs.LAYOUT_ID`.

| Public inputs | Encoding |
|---|---|
| `[0, 187)` | RSA modulus, 11-bit limbs, least significant first |
| `187`, `[188, 209)` | domain (`d=`) length 1..63, then 3 bytes per element, big-endian, zero padded |
| `209`, `[210, 231)` | selector (`s=`), as the domain |
| `[231, 247)` | email commitment `SHA-256("MZEC" ‖ 00 00 00 02 ‖ salt ‖ len ‖ address zero-padded to 120 B)` |
| `[247, 263)` | SHA-256 of the Subject value |
| `[263, 279)` | nullifier `SHA-256("MZEN" ‖ 00 00 00 02 ‖ salt ‖ SHA-256(H))` |

Digests are 16 limbs, limb `i` the big-endian 16-bit word of bytes `2i, 2i + 1`. The salt is private; the commitment fixes it per account, so an email has one nullifier.

`DkimChallengeValues` evaluates `N(γ)` and the domain and selector byte RLCs from the public inputs, and reverts with `NonCanonicalPublicInput()` unless every modulus limb is below `2^11` (the bound the RSA chip's no-wraparound argument needs), the top limb is 2 or 3 and the modulus is odd, every digest limb is below `2^16`, and each name has length 1..63, elements below `2^24` and zero bytes past its length. The verifier itself rejects any element `≥ p`.

## Prove

`DkimInput { header, signature, modulus, salt }` holds the witness. `header` is the SHA-256 preimage of the signature: the relaxed-canonical signed fields, then the `DKIM-Signature` field with an empty `b=` and no final CRLF. `witness::input` builds it from `mze_dkim::witness::build`'s output and the salt. `derive` runs the parser and the native checks and returns the public inputs. `main_trace` builds the trace for `monad_pq_prover::aux_stark::prove`.

`mze-prove` proves `mze-dkim`'s two test emails (`dkim-statement.eml`, `dkim-statement-quoted.eml`; test-only key, salt `[7; 32]`) and writes the verifier, the proofs and a fixture. Add `--features parallel` to prove on all cores; the output is the same. From the repository root:

```bash
# Production verifier (100 proven bits).
cargo run --release -p mze-air --bin mze-prove -- --log-blowup 7 --queries 22 --max-log-arity 3 \
  --log-final-poly 3 --query-pow 24 --ood-pow 0 --batch-pow 0 --commit-pow 0 --proofs 2 --seed 42 \
  --contract-name DkimEmail100Verifier --out-dir /tmp/dkim \
  --sol-out contracts/src/verifier/DkimEmail100Verifier.sol
# Browser-viable verifier (100 proven bits, lb6 q26): same flags with --log-blowup 6 --queries 26
# --query-pow 23, and its own contract name and output file.
# Test verifier and the proof fixture the Foundry tests use (2 queries, 8 proven bits).
cargo run --release -p mze-air --bin mze-prove -- --log-blowup 1 --queries 2 --max-log-arity 3 \
  --log-final-poly 2 --query-pow 8 --ood-pow 8 --batch-pow 8 --commit-pow 8 --proofs 2 --seed 7 \
  --contract-name DkimEmailTestVerifier --hook-import ../../src/verifier/DkimChallengeValues.sol \
  --out-dir contracts/test/fixtures/dkim --sol-out contracts/test/verifier/DkimEmailTestVerifier.sol
```

**Profile choice.** The production profile (`lb7 q22`) is the default because it is the cheapest to verify (8.62M gas). It misses the 10 s desktop-browser target: 13.87 s with 4 Web Workers (Measurements). For proving in a browser, use `lb6 q26` (9.24M gas, 9.11–9.51 s over seeds 1–5). The FRI parameters are compiled into the verifier, so the prover and the deployed verifier must use the same profile: generate and deploy that profile's verifier, and prove with the same flags.

The unit tests in `src/tests.rs` check the AIR against `mze-dkim` (`mze_dkim_witnesses_match`) and against three more emails in [`fixtures/`](fixtures/README.md). They also run structured mutations: the parser, the SHA-256 and RSA chips, booleanity, preimages, and public inputs.

## What the AIR checks

- **Headers.** A one-hot automaton over 18 byte classes reads `H` (`parser.rs`; one table drives both the constraints and the witness). Fields are `name:value\r\n`. Exactly one `from:` and one `subject:` field, each at a line start. The last field is `dkim-signature:`; its `d=`, `s=` and `c=` tags occur once each at a tag-spec start (after the colon or a `;`, with at most one space, and a space allowed before and after `=`), `l=` is rejected, and `c=` is `relaxed`, `relaxed/simple` or `relaxed/relaxed`; spaces inside these three values are skipped. The From value is a bare address or `display <address>` and nothing after the `>`. An unquoted display name has no `, ; @ : > \`, controls or non-ASCII bytes; a quoted one (`"…"`) has no `\`, controls or non-ASCII bytes, so no second mailbox can precede the bound one. The address is 1..120 bytes of `0x21..0x7e` without `" ( ) , ; : < > \ [ ]`, has exactly one `@`, not first, and is lowercased. Its domain and the `d=` value (lowercased) both equal the public domain; `s=` equals the public selector. Outside the From value, field values may hold any byte, controls and non-ASCII included, but every CR in `H` starts a CRLF and every LF ends one; `mze-dkim` refuses a signed field with a bare CR, and `c=simple` headers. Each byte's 18 class bits and uppercase bit are committed beside it: the pair is looked up as `classes + γ·byte` in one LogUp column against a period-256 table of `(i, class_bits(i))`, and the class bits are one-hot on message rows. Looking up the pair, not `2^19·byte + classes` in the base field, stops a prover from moving value between a byte and its class bits (`rejects_byte_class_aliasing`).
- **SHA-256.** Four chains of the narrow SHA-256 chip (`monad-pq-zk`'s `docs/SHA256.md`): the Subject value, whose digest equals the public command hash; `H`; the commitment preimage; and the nullifier preimage, whose digests equal the public commitment and nullifier. The chip's message words, `W_0` included, are bound to the byte lane, so their limbs are canonical, and the padding (`0x80`, zeros, 64-bit length) is checked; the commitment and nullifier preimages have fixed lengths (161 and 72 bytes), fixed prefixes, the same salt, the parser's address and its length, and the header digest's bytes. The chip pins digest limbs only modulo `2^32`: the public digests are kept below `2^16` by the hook, and the header digest is re-decomposed into sign bits before the encoded-message check.
- **RSA-2048.** `monad-pq-zk`'s RSA-2048 chip (`monad_pq_prover::rsa2048`): 16 squarings and one multiplication by `s`, each `a·b − q·N − r = (X − 2^11)·c(X)` at the challenge `γ`, with `N(γ)` from the public limbs and `a(γ)` chained from the previous `r(γ)`. Limbs of `q`, `r` and `s` are 11 sign bits each and carries 20 sign bits. The last `r` equals `00 01 FF… 00 ‖ DigestInfo(SHA-256) ‖ SHA-256(H)`: limbs 186..24 are constants, the low 264 bits match the digest bits by RLC. `s` is not checked below `N`: any representative that fits the limbs gives the same result, and nothing else uses it.
- **Booleanity.** Every flag, indicator and one-hot column has an explicit pin (`layout::bool_pins`); `every_column_is_pinned` classifies every column and checks that each pin fires.

**No wraparound.** With every limb of `a, b, q, r, N` in `[0, 2^11)`, coefficient `k` of `e = a·b − q·N − r` satisfies `|e_k| ≤ 187·2047² + 2047 = 783,571,130`. The honest carries are `c_{k−1} = −Σ_{j<k} e_j·2^{−11(k−j)}` (since `e(2^11) = 0`), so `|c_k| < 783,571,130 / 2047 < 382,800 < 2^19`; the AIR range-checks `c_k + 2^19` to 20 bits. Coefficient-wise the identity is `e_k = c_{k−1} − 2^11·c_k (mod p)`, and `|e_k − c_{k−1} + 2^11·c_k| ≤ 783,571,130 + 2^19 + 2^11·2^19 = 1,857,837,242 < p = 2,130,706,433`, so it holds over the integers, and at `X = 2^11` it gives `a·b = q·N + r` exactly. Intermediate results need not be reduced below `N`: each step is an integer identity, and the last result is pinned to the encoded message.

**Challenge phase.** `γ` and `β` are drawn after the main trace commitment. `soundness.rs` reads the degrees off the emitted constraints: recurrences multiply an aux cell by at most `γ^32` and add terms of degree at most 261, so on `2^14` rows every aux cell has degree at most `261 + 32·2^14`; a check multiplies at most three aux cells; and the LogUp identity has two fractions per row. For a fixed main trace that breaks the statement, one failing identity is fixed before `γ` is drawn, so the error is at most `(3·(261 + 32·2^14) + 4·2^14) / |EF|`, which is 133.36 bits. `stark_gen::proven_bits` charges it over the list-decoding list of main traces (`L·ε`): proven bits are, per regime, the smaller of the STARK's and `133.36 − log2 L`. That leaves the 100-bit profiles at 100 and caps the former 128-bit profiles at 126 (`lb7`) and 127 (`lb6`).

## Trace

Blocks of 256 rows run `S+ H+ KS KQ^16 KM C^3 N^2 P+` (Subject SHA-256, header SHA-256 with the parser, the signature limbs, squarings, final multiplication with the encoded-message check, the commitment and nullifier SHA-256, padding). Block types are committed flags fixed by transition constraints; row ranges inside a block are committed indicators pinned by one-hot periodic columns, which the verifier evaluates as Lagrange basis polynomials with one batched inversion. The SHA chip's 137 columns double as RSA sign bits in the `K` blocks.

## Measurements

Gas and sizes are measured on `monad-pq-zk` tag `dkim-pin-e373110` (see the root `Cargo.toml`); native and browser times on `dkim-pin-c3f6a1f`, whose prover produces the same proofs byte for byte. Gas is the largest charged gas over 3 independent proofs, on `anvil --network monad` with gas limit = estimate, the verifier compiled with this repository's `contracts/foundry.toml` (solc 0.8.39, via IR, 10,000 optimizer runs); `scripts/gas_bench.py` measures the production row. Native times are whole `mze-prove --proofs 1` runs (trace, proof, Rust verification, verifier and fixture export) on an Apple M3 Max, median of 3, built with `--features parallel` and run with `RAYON_NUM_THREADS=16` or `1`. Peak RSS is the largest of the six runs. Grinding is the cheapest split that reaches the target with `p3-security`'s proven (Johnson) bound for that query count.

| Profile | FRI (log blowup, queries; grinding batch/commit/OOD/query) | Proof | Charged gas | 16 threads | 1 thread | Peak RSS |
|---|---|---:|---:|---:|---:|---:|
| 100-bit, gas-cheapest (production) | 7, 22; 0/0/0/24 | 118.1 KB | 8.62M | 2.31 s | 17.9 s | 0.34 GiB |
| 100-bit | 6, 26; 0/0/0/23 | 130.4 KB | 9.24M | 1.06 s | 7.7 s | 0.34 GiB |
| 100-bit, fastest | 3, 52; 0/0/0/23 | 200.6 KB | 12.97M | 0.44 s | 3.3 s | 0.28 GiB |
| 126-bit (was 128), gas-cheapest | 7, 30; 25/18/0/25 | 153.2 KB | 10.10M | 2.59 s | 21.0 s | 0.34 GiB |
| 127-bit (was 128) | 6, 38; 19/13/0/20 | 179.4 KB | 11.36M | 0.94 s | 6.5 s | 0.34 GiB |

Arity 8 and a final polynomial of 8 throughout; the runtime is 87,427 B for every profile. Single-thread times vary mostly with query-pow grinding, whose length depends on the transcript. The production profile's soundness terms (proven bits, `p3-security`, derived on the previous pin with one constraint fewer): FRI low-degree test 100.37, batching 100.39, DEEP-ALI 127.66, AIR 136.82, Merkle collision 128; without grinding the first four are 76.98, 84.50, 122.36 and 131.52. The challenge phase gives 133.36 bits per main trace, about 126 after the list-decoding charge (below). The two former 128-bit profiles reach 128 on the STARK terms, but the charged challenge phase limits them to 126 and 127 proven bits; they are kept, marked, until a selector-aware degree bound or a new parameter search restores 128.

**Browser.** This AIR on fixture 0, headless Chrome 159 on the same M3 Max, wasm32 with SIMD, 4 Web Workers, `monad-pq-zk`'s streaming prover, seed 1, medians of 3, proofs byte-identical to the native prover's: 13.87 s and 305 MiB for the production profile (it misses the 10 s desktop target and is kept as the server-side option), 9.51 s and 212 MiB for `lb6 q26`, 6.79 s and 212 MiB for `lb3 q52`. Over seeds 1–5, `lb6 q26` takes 9.11–9.51 s. Without query grinding, the production profile takes 12.66 s in the browser, and natively 10.26 s on one thread and 1.54 s on 16 (10.15 s and 1.53 s before the byte-pair lookup): the native table's single-seed times above vary mostly with grinding. With 16 workers every profile takes 66 to 72 s; per-row allocations in `DkimAir::eval` are the suspected cause. No mobile device was tested.

## Limits

- The Subject and `H` together use at most 40 SHA-256 blocks: `H` up to `64·(40 − b) − 9` bytes with a `b`-block Subject (2,295 B for a Subject of up to 247 bytes); the From address at most 120 bytes; the domain and selector 1..63 bytes.
- Emails signed with `simple` header canonicalization are out of scope.
- The modulus registry, the command format, single use of nullifiers and the recovery policy belong to the application.
