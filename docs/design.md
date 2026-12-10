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
| [`HashSigAccount`](../contracts/src/HashSigAccount.sol) | ERC-4337 account (EntryPoint v0.7/v0.8 `PackedUserOperation`). Validates the user operation hash with an `IHashSigVerifier`, refuses a one-time leaf it has accepted before, and takes key changes from its recovery module. |
| [`HashSigAccountFactory`](../contracts/src/HashSigAccountFactory.sol) | ERC-1167 clones at CREATE2 addresses that commit to the initial key and recovery setup. |
| [`EmailRecoveryModule`](../contracts/src/EmailRecoveryModule.sol) | Per account: email commitment, delay, nonce and at most one pending key change. Builds the DKIM statement's public inputs and calls the verifier. |
| [`DkimKeyRegistry`](../contracts/src/DkimKeyRegistry.sol) | (domain, selector) → RSA-2048 modulus, with timelocked governance, immediate revocation, and per-account pin or override. |
| [`DkimPublicInputs`](../contracts/src/lib/DkimPublicInputs.sol) | Layout v1 of the statement's public inputs and the Subject command text. |
| [`crates/mze-dkim`](../crates/mze-dkim) | Parses a raw `.eml`, canonicalizes, verifies DKIM natively, and emits the prover witness and public inputs. |
| [`packages/sdk`](../packages/sdk) | Subject command, `mailto:` link, public-input encoding. |

### Interfaces awaiting `monad-pq-zk` v0.2.0

- [`IHashSigVerifier`](../contracts/src/interfaces/IHashSigVerifier.sol):
  `verify(bytes32 publicKey, bytes32 message, bytes signature) returns (uint256 leafIndex)`,
  stateless, reverting on a bad signature. `publicKey` is a Keccak-256
  commitment to the XMSS root and public parameters. Placeholder for
  `src/sig/`.
- [`IDkimEmailVerifier`](../contracts/src/interfaces/IDkimEmailVerifier.sol):
  `IStarkVerifier` plus `publicInputLayout()`. Placeholder for the DKIM email
  example; the layout is in [public inputs](public-inputs.md).

Tests use mocks for both (`contracts/test/mocks`). They are not signature
schemes or proof systems.

## Flows

**Create.** `factory.createAccount(key, module, configure(commitment, delay), salt)`.
`key` may be zero for an account that will enrol by email. The commitment is
`EmailCommit(salt, address)` (Rescue-24); only its hash is ever on chain.

**Enrol or recover.**

1. The wallet reads `module.commandFor(account, newKey, expiry)` (or builds
   it with the SDK) and opens a `mailto:` link with it as the Subject.
2. The owner sends the email. Whoever receives it runs `mze-dkim` and the
   prover, with the salt, which only the owner knows.
3. Anyone calls `module.request(req, proof)`. The module resolves the DKIM key
   the account accepts for (d, s), rebuilds the command from chain state
   (`block.chainid`, the account's nonce, its own address), checks the proof,
   spends the nullifier, advances the nonce and records the pending change.
4. After `delay`, anyone calls `module.execute(account)`. It re-resolves the
   DKIM key and fails if it changed or was revoked, then sets the new key.
   The account starts a new key epoch and a fresh leaf bitmap.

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
- **Rescue-24 for the commitment and nullifier.** Both are computed only in
  the circuit and stored or compared on chain, and Rescue-24
  (`RESCUE(p, 24, 8)`, from `monad-pq-zk`) is the approved algebraic hash for
  long-lived state. Proof commitments and transcripts stay Keccak-256.
- **Modulus as public input.** The verifier needs N in the clear to evaluate
  N(γ). The registry stores each modulus once as the code of a data contract
  (one cold account access plus `EXTCODECOPY` to read, instead of eight cold
  `SLOAD`s) and the module splits it into 187 limbs.
- **One pending change per account.** A second request waits for execute or
  veto. This keeps state small and the owner's view simple.
- **Nonce advances on every request and `configure`.** An email is valid for
  exactly one nonce, so a vetoed or superseded email is dead.

## Monad notes

- Monad charges the gas **limit**. Send transactions with a limit close to the
  estimate; `scripts/gas_bench.py` does this and reports charged gas.
- Cold storage and account access are priced higher than on Ethereum, which
  is why the modulus lives in contract code.
- Contract size limit is 128 KiB; none of these contracts is near it.
