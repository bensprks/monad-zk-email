# Design

## Goal

A Monad smart account whose day-to-day key is post-quantum (WOTS+C one-time
signatures under an XMSS tree, Keccak-256), where an email from the owner's
address can **enrol** the first key or **recover** a lost one. Email is a
timelocked authority the current key can veto, never the sole authority
([threat model](threat-model.md)).

## Components

| component | role |
|---|---|
| [`HashSigAccount`](../contracts/src/HashSigAccount.sol) | ERC-4337 account (EntryPoint v0.7/v0.8 `PackedUserOperation`). Verifies the user operation hash with `monad-pq-zk`'s `TargetSumXmss` (`W16_V32_H14`, library inlined), refuses a one-time leaf it has accepted before, and takes key changes from its recovery module. |
| [`HashSigAccountFactory`](../contracts/src/HashSigAccountFactory.sol) | ERC-1167 clones at CREATE2 addresses that commit to the initial key and recovery setup. |
| [`EmailRecoveryModule`](../contracts/src/EmailRecoveryModule.sol) | Per account: email commitment, delay, nonce and at most one pending key change. Builds the DKIM statement's public inputs and calls the verifier. |
| [`DkimKeyRegistry`](../contracts/src/DkimKeyRegistry.sol) | (domain, selector) → RSA-2048 modulus, with timelocked governance, immediate revocation, and per-account pin or override. |
| [`DkimPublicInputs`](../contracts/src/lib/DkimPublicInputs.sol) | Layout v2 of the statement's public inputs and the Subject command text. |
| [`crates/mze-dkim`](../crates/mze-dkim) | Parses a raw `.eml`, canonicalizes, verifies DKIM natively, and emits the prover witness and public inputs. |
| [`packages/sdk`](../packages/sdk) | Subject command, `mailto:` link, public-input encoding. |

### Signature verifier

The account inlines `TargetSumXmss.verifyEncoded` with the constant parameter
set `W16_V32_H14` rather than calling a shared `TargetSumXmssVerifier`
(`monad-pq-zk`'s `IHashSigVerifier`). `monad-pq-zk` measured the inlined
library at about 11k gas less per operation on Monad than a `STATICCALL` to
the deployed verifier, most of which it attributes to the cold account
access. The public key is `keccak256(publicSeed || root)`; the signature
carries the seed, root, leaf index, randomness, 32 chain values and 14
authentication-path nodes (1,600 bytes). The library binds the leaf index and
never reverts; the account refuses a leaf it has accepted before.

Changing parameter sets means deploying a new account implementation.

### Interface awaiting `monad-pq-zk` v0.2.0

- [`IDkimEmailVerifier`](../contracts/src/interfaces/IDkimEmailVerifier.sol):
  `IStarkVerifier` plus `publicInputLayout()`. Placeholder for the DKIM email
  example; the layout is in [public inputs](public-inputs.md).

Tests use a mock DKIM verifier (`contracts/test/mocks`); it is not a proof
system. They sign user operations with real `W16_V32_H14` signatures from a
test signer (`contracts/test/lib/TestXmss.sol`) whose keys have real one-time
leaves only at the first few indices, with fixed filler values for the rest
of the tree, so that keys generate quickly. Signatures from `monad-pq-zk`'s
Rust signer (`monad-pq-sig`, full height-14 tree) are checked against the
account in `contracts/test/EndToEnd.t.sol`, from
`contracts/test/fixtures/xmss-w16-v32-h14.json`.

## Flows

**Create.** `factory.createAccount(key, module, configure(commitment, delay), salt)`.
`key` may be zero for an account that will enrol by email. The commitment is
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
   The timelock is the account's `delay` for a recovery, and the fixed
   `ENROL_DELAY` for an enrolment (no key, hence no veto).
4. After the timelock, and within `EXECUTION_WINDOW`, anyone calls
   `module.execute(account)`. It re-resolves the DKIM key; if the key changed
   or was revoked, or the window passed, it drops the request. Otherwise it
   sets the new key, and the account starts a new key epoch and a fresh leaf
   bitmap.

**Liveness.** A request that can no longer execute never blocks the account:
`execute` drops it, and `request` replaces it. Removing the module drops the
pending change too (`onModuleRemoved`). `test/invariant` checks that an
account with email recovery enabled can always be recovered by a fresh email
once governance serves the slot an unrevoked key.

**Veto.** The account (its current key, through a user operation) calls
`module.veto()`.

**Rotate.** The account calls `setSigner(newKey)` on itself; email is not
involved.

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
  `monad-pq-zk`'s Rescue-24, which cost about 1.86M of the verifier's gas
  (measured in `monad-pq-zk`); SHA-256 on the existing rows is projected to
  save about 1.7M gas, a projection, not yet measured. The price is a smaller
  header budget: the Subject and signed headers share 40 SHA-256 blocks, which
  leaves 2295 bytes of signed headers next to the standard command.
- **Hashes.** Long-lived state uses Keccak-256, SHA-256, or `monad-pq-zk`'s
  Rescue-24; never Poseidon2, elliptic curves or pairings. Proof commitments
  and transcripts are Keccak-256.
- **Modulus as public input.** The verifier needs N in the clear to evaluate
  N(γ). The registry stores each modulus once as the code of a data contract
  (one cold account access plus `EXTCODECOPY` to read, instead of eight cold
  `SLOAD`s) and the module splits it into 187 limbs, word by word. The
  public inputs are written straight into the verifier's calldata.
- **One pending change per account.** A second request waits for execute or
  veto, unless the first can no longer execute. This keeps state small (three
  storage slots) and the owner's view simple.
- **Nonce advances on every request and `configure`.** An email is valid for
  exactly one nonce, so a vetoed or superseded email is dead.

## Monad notes

- Monad charges the gas **limit**. Send transactions with a limit close to the
  estimate; `scripts/gas_bench.py` does this and reports charged gas.
- Cold storage and account access are priced higher than on Ethereum, which
  is why the modulus lives in contract code.
- Contract size limit is 128 KiB; none of these contracts is near it.
