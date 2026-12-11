# monad-zk-email

Email enrolment and recovery for post-quantum smart accounts on
[Monad](https://monad.xyz).

The account's everyday key is a leanSPHINCS key: stateless hash-based
signatures over Keccak-256. A DKIM-signed email from the
owner's address can enrol the first key or replace a lost one. The email is
proved in zero knowledge, so the chain sees only a salted commitment to the
address, and every change waits out a timelock that the current key can veto.
DKIM keys are RSA-2048, which is not post-quantum, so email is never the sole
authority.

The signature verifier is [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs)'s
`LeanSphincs`, pinned at commit `28e21de4740a7028094fc8ceb29faa6fbd8fcdd3`
(`contracts/lib/lean-sphincs`, MIT OR Apache-2.0). The DKIM proof verifier
interface comes from [`monad-pq-zk`](https://github.com/bensprks/monad-pq-zk)
(pinned to the `integration/v0.2.0` branch until v0.2.0 is tagged).

> **Status: early scaffold.** The account verifies real leanSPHINCS
> signatures with upstream's verifier, which its authors describe as under
> audit and subject to change; the DKIM email verifier is an interface with a
> test mock until `monad-pq-zk` v0.2.0 ships it. Not audited. Do not use with
> real funds.

## What is in the repository

| path | what it is |
|---|---|
| [`contracts`](contracts) | Foundry, Monad network. `HashSigAccount` (ERC-4337), `HashSigAccountFactory`, `EmailRecoveryModule`, `DkimKeyRegistry`, `DkimPublicInputs`. |
| [`crates/mze-sign`](crates/mze-sign) | Rust: leanSPHINCS keys and `userOp.signature` for the account, over the pinned [`symbolicsoft/leansphincs-rs`](https://github.com/symbolicsoft/leansphincs-rs) signer (commit `466894536bf9032231f72fb170184fa564bf1796`), checked byte for byte against upstream's Python signer. CLI: `mze-sign`. |
| [`crates/mze-dkim`](crates/mze-dkim) | Rust: `.eml` parsing, DKIM relaxed/simple canonicalization, native verification, and the prover witness and public inputs from a raw email and its DNS key record. CLI: `mze-witness`. |
| [`packages/sdk`](packages/sdk) | TypeScript: the Subject command, a `mailto:` link, the email commitment and nullifier, the public-input encoding. |
| [`docs`](docs) | Design, threat model, DKIM pitfalls, public-input layout, gas. |
| [`scripts/gas_bench.py`](scripts/gas_bench.py) | Charged gas on `anvil --network monad`. |

## How it works

1. The owner's wallet shows a Subject line:
   `monad-zk-email: set key 0x… for account 0x… on chain 143 nonce 1 expires … via 0x…`
2. The owner emails it from the committed address. The provider signs it with
   DKIM.
3. A prover turns the email into a STARK proving that the email is DKIM-signed
   under the registry's key for (d, s), that its From address matches the
   account's commitment, and that its Subject is exactly that command.
4. Anyone submits the proof. After the timelock (the account's 1–90 day delay
   for a recovery; 1 day for an enrolment, which has no key to veto) anyone
   executes it, unless the current key vetoed it.

## Security level

- **Account key:** leanSPHINCS, upstream's single parameter set (FORS
  k = 16, a = 10; hypertree 18 + 5 + 5; WOTS+C 36 chains, w = 16). Internal
  hashes are Keccak-256 truncated to 18 bytes (N = 18), so the public key is
  36 bytes; SHAKE256 is used only by the signer, to derive its secrets.
  Upstream states 143-bit SUF-CMA security in the random permutation model
  and publishes no quantum security figure. Signature limits per key:
  340,000 for standard users, 32,610,000 for automated users. It is
  stateless, so one seed is safe on every device; the account does not count
  signatures. Upstream says the scheme is under audit and may change: the
  pin must move to the audited version when it is published. A user operation carries the 36-byte public key
  and the 5,646-byte signature of `userOpHash ‖ 00000000`, so its binding to
  the operation is bounded by the 32-byte hash (128-bit collision
  resistance).
- **Email:** DKIM is RSA-2048 and not post-quantum, which is why email can only
  start a timelocked change that the account key can veto (see the
  [threat model](docs/threat-model.md)).

Hashes: full 32-byte Keccak-256, SHA-256, or `monad-pq-zk`'s Rescue-24 for
long-lived state; proof commitments and transcripts are Keccak-256. The
18-byte truncated Keccak-256 inside leanSPHINCS is accepted for the
signature scheme only. The commitment and
nullifier are SHA-256, which the DKIM circuit already computes.

Details: [design](docs/design.md) · [threat model](docs/threat-model.md) ·
[DKIM pitfalls](docs/dkim-pitfalls.md) · [public inputs](docs/public-inputs.md) ·
[gas](docs/gas.md).

## Gas (Monad, charged = gas limit)

Measured on `anvil --network monad`. The DKIM proof verifier
(`DkimEmail100Verifier`, 100-bit, 118.1 KB proof) measures 8.62M charged gas
on its own. That is the gas-cheapest profile; it misses the 10 s
desktop-browser proving target (13.87 s), and `lb6 q26` (9.24M gas,
9.11–9.51 s) is the browser-viable one ([docs/gas.md](docs/gas.md)).
The module's tests and its `request` row use a mock verifier, so
the `request` total, which adds the two, is a projection.
A leanSPHINCS-signed transaction is charged its EIP-7623 calldata floor on
this node, which exceeds its execution plus standard calldata cost. Full
table in [docs/gas.md](docs/gas.md).

| operation | measured | projected |
|---|---:|---:|
| DKIM proof verification (`DkimEmail100Verifier.verify`) | 8.62M | |
| email `request` (enrol or recover), mock DKIM verifier | 332k | ≈ 9.0M with the real DKIM verifier |
| `execute` after the timelock | 140k | |
| account signature check, real leanSPHINCS signature: execution / charged | 95.7k / 250k | |
| user operation, 1-wei transfer, real 5,682-byte signature: charged (execution) | 255k (129k) | |
| registry `proposeKey` (new modulus) | 201k | |

## Requirements

- Foundry 1.9+ (`forge`, `anvil --network monad`)
- Rust (pinned in `rust-toolchain.toml`)
- Node 26 and pnpm 12

## Build and test

```bash
git submodule update --init --recursive
```

```bash
cd contracts && forge test
```

```bash
cargo test
```

```bash
pnpm install && pnpm typecheck && pnpm test
```

```bash
python3 scripts/gas_bench.py
```

`UPDATE_FIXTURES=1 cargo test` rewrites
`contracts/test/fixtures/dkim-statement.json`, which the Solidity and
TypeScript tests check their public-input encoding against, and
`contracts/test/fixtures/lean-sphincs-userops.json`, the real user-operation
signatures that `HashSigAccount.t.sol` verifies.

## License

MIT
