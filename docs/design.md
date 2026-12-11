# Design

## Goal

A Monad smart account whose day-to-day key is post-quantum (leanSPHINCS, a
stateless hash-based signature over Keccak-256), where an email from the owner's
address can **enrol** the first key or **recover** a lost one. Email is a
timelocked authority the current key can veto, never the sole authority
([threat model](threat-model.md)).

## Components

| component | role |
|---|---|
| [`HashSigAccount`](../contracts/src/HashSigAccount.sol) | Smart account built from [OpenZeppelin Contracts](https://github.com/OpenZeppelin/openzeppelin-contracts) v5.7: `Account` (ERC-4337, EntryPoint v0.9 by default), `ERC7739` (ERC-1271 `isValidSignature`) and `ERC7821` (`execute` of call batches). Adds its own signer: one slot (`signerKey`, `setSigner`) that commits to a signature scheme and a public key, checked by `LeanSphincs` (inherited by the implementation) or by an ERC-7913 verifier. Takes key changes from its recovery module, and holds ERC-721 and ERC-1155 tokens. |
| [`LeanSphincsVerifier`](../contracts/src/LeanSphincsVerifier.sol) | ERC-7913 verifier with the same check, for other accounts (for example OpenZeppelin's `SignerERC7913`). `HashSigAccount` uses its built-in check instead. |
| [`HashSigAccountFactory`](../contracts/src/HashSigAccountFactory.sol) | ERC-1167 clones at CREATE2 addresses that commit to the initial key and recovery setup. |
| [`EmailRecoveryModule`](../contracts/src/EmailRecoveryModule.sol) | Per account: email commitment, delay, nonce and at most one pending key change. Builds the DKIM statement's public inputs and calls the verifier. |
| [`DkimKeyRegistry`](../contracts/src/DkimKeyRegistry.sol) | (domain, selector) → RSA-2048 modulus, with timelocked governance, immediate revocation, and per-account pin or override. |
| [`DkimPublicInputs`](../contracts/src/lib/DkimPublicInputs.sol) | Layout v2 of the statement's public inputs and the Subject command text. |
| [`crates/mze-dkim`](../crates/mze-dkim) | Parses a raw `.eml`, canonicalizes, verifies DKIM natively, and emits the prover witness and public inputs. |
| [`packages/sdk`](../packages/sdk) | Subject command, `mailto:` link, public-input encoding, ERC-7821 calldata and ERC-7739 digests, leanSPHINCS seeds from a passkey (through Mera), export and eject. |

### Signature verifier

The signer is leanSPHINCS from
[`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs), pinned
at commit `28e21de4740a7028094fc8ceb29faa6fbd8fcdd3` (`contracts/lib/lean-sphincs`,
MIT OR Apache-2.0). It has one parameter set: FORS k = 16, a = 10; a hypertree
of layers 18 + 5 + 5; WOTS+C with 36 chains, w = 16 and target sum 340.
Chain, tree and FORS hashes are Keccak-256 truncated to 18 bytes (N = 18);
the message hash and the WOTS+C digits use full Keccak-256 outputs. The
verifier uses only Keccak-256; SHAKE256 appears only in the signer, to derive
its secrets from the seed. Upstream states 143-bit SUF-CMA security in the
random permutation model (a Lean proof) and publishes no quantum figure.
Upstream says the scheme is under audit and may change, so the pin must move
to the audited version when it is published.

| | bytes |
|---|---:|
| public key `P ‖ root` | 36 |
| leanSPHINCS signature | 5,646 |
| account signature = `verifier[20] ‖ keyLength[2] ‖ P ‖ root ‖ sig`, verifier zero | 5,704 |

- **Key.** The account stores one slot, `signerKey = keyOf(verifier, publicKey)`,
  and every signature carries the scheme and the public key. For the built-in
  scheme (`verifier = 0`) that is `keccak256(P ‖ root)`. Storing the key itself
  would take two slots and lengthen the Subject command, which carries the
  new key and shares the circuit's SHA-256 budget with the signed headers.
- **Message.** leanSPHINCS signs 36 bytes; the account signs
  `hash ‖ 00000000`, where `hash` is the user operation hash or, for ERC-1271,
  an ERC-7739 digest. The binding is therefore as strong as the 32-byte hash
  (128-bit collision resistance).
- **Verifier.** The account's signer is its own, not OpenZeppelin's
  `SignerERC7913`: it reads `signerKey` (one slot) and calls `LeanSphincs.verify`
  through `LeanSphincsCall`, after checking the signature's key against `signerKey`.
  Upstream's verifier uses memory from offset 0 and always ends in `return`,
  so it cannot be inlined as a library and is called with `STATICCALL`. By
  default the target is the implementation itself, which inherits
  `LeanSphincs` unchanged: a user operation has already loaded the
  implementation (the proxy delegates to it), so the call pays no cold account
  access. `SignerERC7913` with a separate `LeanSphincsVerifier` works too, at
  more gas (three slots and a cold call; see [gas](gas.md)).
- **Stateless.** Validation reads `signerKey` and writes nothing. A key may
  sign on any number of devices from the same seed. The scheme's lifetime
  limit is 340,000 signatures per key in its standard profile (32,610,000 in
  its automated profile); the account does not count them.

### Signature schemes

`signerKey` names the scheme as well as the key, so an account can move to
another signature scheme without a new implementation:

```text
keyOf(0, publicKey)        = keccak256(publicKey)                                  built-in leanSPHINCS, 36-byte key
keyOf(verifier, publicKey) = keccak256(abi.encode(verifier, keccak256(publicKey)))  any ERC-7913 verifier
signature                  = verifier[20] ‖ uint16(publicKey.length) ‖ publicKey ‖ schemeSignature
```

- **Moving.** `setSigner(keyOf(verifier, publicKey))` by user operation, or an
  email recovery naming that key, moves the account to `verifier`, for example
  a leanSPHINCS parameter set after an audit, or a wrapper around a future
  hash-based signature precompile. The Subject command already carries an
  opaque 32-byte key, so recovery needs no change.
- **Checking.** Verifier zero runs the built-in check on a 36-byte key and
  the message `hash ‖ 00000000`. Any other verifier is called through
  OpenZeppelin's `SignatureChecker` (ERC-7913) with the 32-byte hash; an empty
  key or a verifier without code fails.
- **Domain separation.** The two forms hash 36 and 64 bytes, and the built-in
  check takes only 36-byte keys, so a key under one scheme cannot be presented
  under the other (`test_MalformedErc7913KeysRefused`,
  `test_MoveToVerifier`).
- **Trust.** The owner chooses the verifier. A verifier that accepts forgeries
  endangers only the accounts that chose it; the account calls it with
  `STATICCALL` and reads its answer, nothing more.

### Interface awaiting `monad-pq-zk` v0.2.0

- [`IDkimEmailVerifier`](../contracts/src/interfaces/IDkimEmailVerifier.sol):
  `IStarkVerifier` plus `publicInputLayout()`. Placeholder for the DKIM email
  example; the layout is in [public inputs](public-inputs.md).

`contracts/test/EndToEndDkim.t.sol` runs recovery with nothing mocked but the
EntryPoint: the 100-bit `DkimEmail100Verifier` on production-profile proofs of
two DKIM-signed test emails, the registry, the module, and an account whose
user operations carry real leanSPHINCS signatures from `mze-sign`. It covers a
veto, a recovery, and rejection of a wrong account, changed request fields, a
stale or revoked DKIM key, mutated proofs, a replayed nullifier, an
out-of-order email and an expired one. Other flow tests use a mock DKIM
verifier (`contracts/test/mocks`); it is not a proof system. Flow tests sign
user operations with a mock leanSPHINCS verifier (`MockLeanSphincsVerifier`,
same calldata and framing, a keyed hash in place of the signature). Real signatures of user operation hashes come from
`crates/mze-sign`, over the pinned
[`symbolicsoft/leansphincs-rs`](https://github.com/symbolicsoft/leansphincs-rs)
(commit `466894536bf9032231f72fb170184fa564bf1796`, MIT OR Apache-2.0), whose
signatures `mze-sign`'s tests check byte for byte against upstream's Python
vectors. They pass `validateUserOp` in `HashSigAccount.t.sol`
(`contracts/test/fixtures/lean-sphincs-userops.json`, written by
`UPDATE_FIXTURES=1 cargo test -p mze-sign`) and sign every user operation in
`scripts/gas_bench.py`. Real signatures from upstream's Python reference signer
(`contracts/test/fixtures/lean-sphincs-vectors.json`, copied from the pinned
tests by `scripts/lean_sphincs_vectors.py`, which CI checks) run through the
account's own packing and verifier in `contracts/test/HashSigAccount.t.sol`,
including a structured mutation test that flips a bit in every byte of every
signature section. Those vectors sign arbitrary 36-byte messages, not user
operation hashes, so they go through a harness that exposes the account's
check with the last four message bytes as a parameter.

`contracts/test/EntryPointV09.t.sol` runs the account under the reference
EntryPoint v0.9 (`eth-infinitism/account-abstraction` at `v0.9.0`, deployed at
its canonical address): deployment from `initCode` through the factory with
the recovery module configured, prefund and bundler payment, a paymaster built
on OpenZeppelin's `Paymaster`, the EIP-712 user operation hash, nonces, and a
move to an ERC-7913 verifier after which the old key fails with `AA24`. The
other flow tests use a minimal mock EntryPoint.

## Flows

**Create.** `factory.createAccount(key, module, configure(commitment, delay), salt)`.
`key` may be zero for an account that will enrol by email; the account then
needs a configured module, and the factory refuses an account with neither. The commitment is
`EmailCommit(salt, address)` (SHA-256 with a 32-byte secret salt); only the
hash is ever on chain. The SDK computes it (`randomSalt`, `emailCommitment`).

**Enrol or recover.**

1. The wallet reads `module.commandFor(account, newKey, expiry)` (or builds
   it with the SDK) and opens a `mailto:` link with it as the Subject.
2. The owner sends the email. Whoever receives it runs `mze-dkim` and the
   prover, with the salt, which only the owner knows.
3. Anyone calls `module.request(req, proof)`. The module resolves the DKIM key
   the account accepts for (d, s), rebuilds the command from chain state
   (`block.chainid`, the account's nonce, its own address), checks the proof,
   spends the nullifier, advances the nonce and records the pending change.
   It refuses the request if the account's configuration is from an earlier
   module epoch, or if a registry rotation of the slot would activate before
   the timelock ends.
   The timelock is the account's `delay` for a recovery, and the fixed
   `ENROL_DELAY` for an enrolment (no key, hence no veto).
4. After the timelock, and within `EXECUTION_WINDOW`, anyone calls
   `module.execute(account)`. It re-resolves the DKIM key; if the key changed
   or was revoked, the account changed its module, or the window passed, it
   drops the request. Otherwise it sets the new key.

**Liveness.** A request that can no longer execute never blocks the account:
`execute` drops it, and `request` replaces it. Every module change on the
account advances its `moduleEpoch`, which makes the module's configuration and
any pending change stale; re-enabling requires configuring again.
`test/invariant` checks that an
account with email recovery enabled can always be recovered by a fresh email
once governance serves the slot an unrevoked key.

**Veto.** The account (its current key, through a user operation) calls
`module.veto()`.

**Rotate.** The account calls `setSigner(newKey)` on itself; email is not
involved.

## Owner mode: other contracts and sponsored gas

The account can own another contract's identity, for example a member's Lens
Account in Community Passport, where a grant registry asks the owner whether
it signed a grant and the Passport pays the gas. Both come from OpenZeppelin's
account contracts, unchanged:

- **ERC-1271 through ERC-7739.** `isValidSignature(hash, signature)` accepts a
  signature of the hash nested in an EIP-712 struct under the account's own
  domain (`HashSigAccount`, `1`, chain, account address): `TypedDataSign` for
  an app's EIP-712 digest, `PersonalSign` for an EIP-191 message hash. A
  signature for one account therefore fails on any other with the same key,
  and is not a user operation signature. The SDK and `mze-sign` compute both
  digests (`typedDataSignDigest`, `personalSignDigest`).
- **Nested structs.** ERC-7739 needs the app's contents type with every
  struct it uses, sorted by name. When the primary struct does not sort first
  (`Permit` using `Action`), the descriptor is explicit: the sorted types
  followed by the primary type's name (`contentsDescriptor` in the SDK,
  `contents_descr` in `mze-sign`). Names may not contain `(`, `)`, `,`, spaces or NUL,
  and both reject such input rather than sign a digest the account will refuse.
- **Calls through ERC-7821.** A user operation's `callData` is
  `execute(mode, abi.encode(Execution[]))` in batch mode, from the EntryPoint
  or the account itself; a failing call reverts the batch. OpenZeppelin treats
  a call to `address(0)` as a call to the account itself, so a batch built with
  an unset target calls the account rather than failing.
- **Tokens.** The account implements `onERC721Received` and the ERC-1155
  receiver hooks, so `safeTransferFrom` to it succeeds.
- **Sponsored gas.** The app submits its members' user operations to the
  EntryPoint itself (`handleOps`) and pays through a paymaster, for example
  OpenZeppelin's `Paymaster`; no public bundler is needed. The account's
  signature is the same whoever submits.

The same key, verifier and recovery module serve all of it: an email recovery
replaces the key that signs user operations and ERC-1271 messages, and the
current key can veto it.

## Keys from a passkey (Mera)

[Mera](https://github.com/category-labs/mera) turns a passkey into 32 secret
bytes, the WebAuthn PRF output, inside the browser. The SDK uses it for the
leanSPHINCS seed (`packages/sdk/src/passkey.ts`, mirrored by
`crates/mze-sign`):

```text
prfSalt      = SHA-256("monad-zk-email.leansphincs.prf.v1")
prf          = the passkey's PRF output for prfSalt                       32 bytes
seed(index)  = SHA-256("MZES" || 00000001 || prf || index[4, big-endian])  32 bytes
```

- **Separate from Mera's own keys.** The salt is not Mera's default, so the
  same passkey's Mera EVM and Solana keys are unrelated to its leanSPHINCS keys.
- **Every device.** A synced passkey gives the same seed on each of the
  member's devices. leanSPHINCS is stateless, so signing from several devices
  is safe; the lifetime limit (340,000 signatures per key) still applies.
- **Rotation.** `index` 1, 2, … give unrelated keys from the same passkey;
  `setSigner` moves the account to the next. The account stores only a hash,
  so a wallet that has lost track of the index finds it by deriving keys
  0, 1, … (about 54 ms each in a browser) until one matches `signerKey`, or
  keeps the index with the account's other settings.
- **One site.** A passkey's PRF output depends on its relying party (`rpId`).
  A wallet on another domain gets different keys from the same passkey, so
  moving the wallet means exporting the secret or ejecting first.
- **Post-quantum.** The PRF is symmetric (CTAP's `hmac-secret` is
  HMAC-SHA-256 under a secret the authenticator keeps with the credential); the
  passkey's own P-256 key signs the WebAuthn assertion but does not enter the
  seed.
- **Losing the passkey.** Losing the passkey loses its keys. Two ways out,
  both while the passkey still works: **export** (`exportPasskeySecret`)
  returns the PRF output, from which `seedFromPrf` or `mze-sign seed-from-prf`
  gives every key without the passkey, so it must be kept offline like a seed
  phrase; **eject** sends `setSigner` (`setSignerCall`) for a key that does not
  come from the passkey, after which the passkey no longer signs for the
  account. Email recovery, if enabled, also replaces the key; its salt must
  then not come from the passkey, since recovery needs it exactly when the
  passkey is gone.

The SDK has no leanSPHINCS signer: the seed goes to one, for example
`leansphincs-rs` built for WebAssembly (`crates/mze-sign` wraps the native
build), and should be held only while signing.

## Choices

- **Command in the Subject, hashed with SHA-256.** The circuit already hashes
  headers with SHA-256 for DKIM, so binding the command costs a few more
  compression blocks and no parsing of hex or decimals in the circuit. The
  contract rebuilds the exact text and uses the SHA-256 precompile.
- **The body is not proved.** The signature covers `bh=` inside the signed
  `DKIM-Signature` field, so the signed headers are authentic without hashing
  the body.
- **SHA-256 for the commitment and nullifier.** Both are computed only in
  the circuit and stored or compared on chain as `bytes32`. The circuit
  already has SHA-256 for DKIM, so they add 5 compression blocks (3 for the
  commitment, 2 for the nullifier) and no second hash. An earlier layout used
  `monad-pq-zk`'s Rescue-24, which cost about 1.86M of the verifier's gas;
  with SHA-256 on the existing rows the verifier went from 11.2M to 9.5M
  charged gas (both measured in `monad-pq-zk`). With program-mode constraint
  evaluation, `BasePolyEval` in the hook, the DFA LogUp table, and `v0.3.0`'s
  248-bit leaf salts, `DkimEmail100Verifier` measures 8.10M in this repository
  ([gas](gas.md)). The price is a smaller
  header budget: the Subject and signed headers share 40 SHA-256 blocks, which
  leaves 2295 bytes of signed headers next to the standard command.
- **Hashes.** Long-lived state uses full 32-byte Keccak-256, SHA-256, or
  `monad-pq-zk`'s Rescue-24; never Poseidon2, elliptic curves or pairings.
  Proof commitments and transcripts are Keccak-256. leanSPHINCS's 18-byte
  truncated Keccak-256 is accepted for the signature scheme only, whose
  security argument relies on second-preimage-style properties of its
  hashes. Nothing else may truncate: commitments, nullifiers, keys stored
  on chain and proof hashes stay full width.
- **Modulus as public input.** The verifier needs N in the clear to evaluate
  N(γ). The registry stores each modulus once as the code of a data contract
  (one cold account access plus `EXTCODECOPY` to read, instead of eight cold
  `SLOAD`s) and the module splits it into 187 limbs, word by word. The
  public inputs are written straight into the verifier's calldata.
- **The verifier reads no state.** `DkimChallengeValues._challengeValues`
  computes N(γ) and the domain and selector RLCs from the 279 public inputs,
  the challenges and constants only, and rejects non-canonical inputs. It
  never reads `DkimKeyRegistry` or any other storage or account: it is
  `pure`, and `test_ChallengeValuesReadOnlyTheirArguments` records no
  storage or account access during a call. Which modulus a proof may use is
  decided by the module, which reads the registry and writes the limbs into
  the public inputs.
- **One pending change per account.** A second request waits for execute or
  veto, unless the first can no longer execute. This keeps state small (three
  storage slots) and the owner's view simple.
- **Nonce advances on every request and `configure`.** An email is valid for
  exactly one nonce, so a vetoed or superseded email is dead.

## Packed keys

Every place the circuit combines several committed values into one field
element, and why distinct inputs give distinct elements. `p = 2^31 − 2^24 + 1`.
A bit is `(1 − s)/2` of a sign column with `s² = 1`. The byte-class lookup
(`A_LOG`, period 256) and the header-parser DFA lookup (`A_DFA`, period 512)
are the two lookup arguments: the SHA-256 and RSA-2048 chips of `monad-pq-zk`
use sign decompositions, a polynomial range check on the SHA-256 carries, and
identities at `γ`.

Integer packings are injective because each component is range-pinned and the
largest value stays below `p`:

| key | components, and what pins their range | range |
|---|---|---|
| SHA-256 16-bit limbs (`sha256/chip.rs`), DKIM digest words | 16 signs | `< 2^16` |
| SHA-256 Ch/Maj limbs, from doubled signs | signs | `< 2^16` |
| SHA-256 limb additions with carries | limbs `< 2^16`; carries in `[0, 3]` (quartic) | within `[−9·2^16, 2^19]` |
| byte pair `256·BYTE + BYTE' = W` limb | both bytes, by the byte lookup | `< 2^16` |
| length `256·b62 + b63 = 8·CLEN` | bytes, by the byte lookup; `CLEN` counts message rows | `< 2^16` |
| `UP + 2·IN64` (byte lookup `γ²` coordinate) | `UP`, `IN64` boolean on `Gate::Chain` (covers both `cm` and `end`); `end` pins `BYTE = NPAD − 9` and `IN64 = 1`, forcing `NPAD ∈ [9, 72]` | `< 4` |
| `eff_class + 32·flags` (DFA lookup `γ²` coordinate) | `eff_class = CLASS + 5·ENDR ∈ [0, 18] < 32` (`CLASS` pinned by byte lookup on `cm`, `BAD = 13` for `0x80` on `endh`); `flags = Σ_{k<11} 2^k flag_k < 2^11` (`flag_k` boolean on `Gate::Header`) | `< 2^16` |
| lowercased byte `lb = BYTE + 32·UP` | byte and `UP`, by the byte lookup (`UP` is set exactly for `A`..`Z`) | `< 2^8`; case folding is many-to-one by design, so the address is bound lowercased |
| RSA quotient and remainder limbs | 11 signs | `< 2^11` |
| RSA carries `Σ 2^b s_b − 2^19` | 20 signs | `[−2^19, 2^19)`; each identity coefficient is below 1,857,837,242 `< p` (`rsa2048/arith.rs`), so it holds over the integers |
| EM constant limbs `0x7ff − PER_EMD` | the remainder limb | `< 2^11` |
| digest bytes | 8 signs | `< 2^8` |
| public inputs | the hook and `public::challenge_values`: modulus limbs `< 2^11`, top limb 2 or 3, odd; digest limbs `< 2^16`; names 3 bytes per element, zero past the length, bytes in `[a-z0-9._-]` | `< 2^24`; one encoding each |

Combinations at the challenge `γ` (`EF`, degree 5, `p^5 ≈ 2^155`) are
injective except with probability at most degree over `p^5`:

| key | degree in `γ` | why distinct inputs differ |
|---|---:|---|
| byte lookup `CLASS + γ·BYTE + γ²·(UP + 2·IN64)` against `PER_CLASS + γ·PER_BYTE + γ²·PER_UP_IN64` | 2 | distinct triples are distinct quadratic forms in `γ` (`CLASS`, `BYTE`, and boolean-packed `UP + 2·IN64` are separate coefficients, so zero integer-carry aliasing is possible); a pair off the table makes the LogUp identity a nonzero rational function of `(β, γ)`, charged by `soundness.rs` (cleared numerator + denominators degree `8·2^14`, `≈ 2^−137`, included in the challenge phase's 133.30 bits). The sum is cyclic and has at most `2^14 < p` lookups |
| DFA lookup `STATE_ID + γ·STATE_ID' + γ²·(eff_class + 32·flags)` against `(PER_DFA_S, PER_DFA_N, PER_DFA_CF)` (period 512: 259 transitions + 9 `DKIM_STATES` end-of-header entries) | 2 | distinct triples are distinct quadratic forms in `γ`; `eff_class < 32` (byte lookup) and `flags < 2^11` (11 boolean pins) make the `γ²` coefficient injective below `p`; charged by `soundness.rs` identically to the byte lookup |
| Subject RLC and field-name token, seeded with 1 | ≤ 2.6k | monic in the length, so the length is encoded |
| domain and selector RLCs (`N(γ)` hook values), seeded with 1 | ≤ 63 | as above |
| From-address RLC, seeded with 0 | ≤ 120 | the length is pinned separately (`byte = ALEN`) |
| `N(γ)` and the RSA step identity `a·b − qN − r − (X − 2^11)c` | 186, 374 | integer coefficients below `p` (above); the two top carries are forced to 0 by the `X^373`, `X^374` coefficients |
| EM bits against the digest bits plus `γ^261` | 263 | 0/1 coefficients at distinct exponents |
| digest bytes, commitment prefix and salt, nullifier preimage | 31, 39, 71 | fixed lengths |

`rejects_byte_class_aliasing` (`crates/mze-air`) forges `(CLASS, UP, IN64)`
and bytes that hold every SHA-256 message limb, checked against the aux trace
an honest prover would build for the forged trace: on the pair/triple
encoding it accepts none. `rejects_single_cell_relabels` adds one-cell edits
that must also fail: a padding byte or the `0x80` end byte relabelled,
`UP`/`IN64`/`CLASS` mutated on a lower-case letter in five parser states, and
multiplicity raised by one on either table. `rejects_dfa_aliasing` tests
structured and random forgeries against the period-512 DFA lookup, including
`CLASS`/`flags` carry aliasing that holds `q_dfa` fixed, non-boolean flags,
invalid `(state, class)` transitions, non-`DKIM_STATES` end rows, non-zero
flags on idle `H` rows, `CC` on non-`H` rows, and `LASTB` on non-chain rows.
Two kinds of edit are accepted and harmless: byte-lane columns on rows that
are neither `CM` nor `end`, which no constraint reads, and multiplicity moved
between table rows with the same key (the same row of the 256- or 512-row
period, or the repeated padding rows of the DFA table), which leaves the
LogUp sums unchanged.

## Monad notes

- Monad charges the gas **limit**. Send transactions with a limit close to the
  estimate; `scripts/gas_bench.py` does this and reports charged gas.
- Cold storage and account access are priced higher than on Ethereum, which
  is why the modulus lives in contract code.
- Contract size limit is 128 KiB; none of these contracts is near it.
