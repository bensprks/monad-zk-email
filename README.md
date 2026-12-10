# monad-zk-email

Email enrolment and recovery for post-quantum smart accounts on
[Monad](https://monad.xyz).

The account's everyday key is a hash-based signature key (WOTS+C one-time
signatures under an XMSS tree, Keccak-256). A DKIM-signed email from the
owner's address can enrol the first key or replace a lost one. The email is
proved in zero knowledge, so the chain sees only a salted commitment to the
address, and every change waits out a timelock that the current key can veto.
DKIM keys are RSA-2048, which is not post-quantum, so email is never the sole
authority.

Verifiers come from [`monad-pq-zk`](https://github.com/bensprks/monad-pq-zk)
(pinned to `release/v0.2.0` for now).

> **Status: early scaffold.** The hash-signature verifier and the DKIM email
> verifier are interfaces with test mocks until `monad-pq-zk` v0.2.0 ships
> them. Not audited. Do not use with real funds.

## What is in the repository

| path | what it is |
|---|---|
| [`contracts`](contracts) | Foundry, Monad network. `HashSigAccount` (ERC-4337), `HashSigAccountFactory`, `EmailRecoveryModule`, `DkimKeyRegistry`, `DkimPublicInputs`. |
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

- **Account key:** `TargetSumXmss` with parameter set `W16_V32` (Winternitz
  w = 16, 32 chains, Keccak-256) from `monad-pq-zk`: about 124.7 bits of
  proven classical security and 59.2 bits of proven quantum security, as
  computed in `monad-pq-zk`. The tree height is 14 by default, so one key signs
  up to 16,384 user operations before it must be rotated. Until the verifier
  ships, the tests use a mock (`contracts/test/mocks`).
- **Email:** DKIM is RSA-2048 and not post-quantum, which is why email can only
  start a timelocked change that the account key can veto (see the
  [threat model](docs/threat-model.md)).

Hashes: Keccak-256, SHA-256, or `monad-pq-zk`'s Rescue-24 for long-lived
state; proof commitments and transcripts are Keccak-256. The commitment and
nullifier are SHA-256, which the DKIM circuit already computes.

Details: [design](docs/design.md) · [threat model](docs/threat-model.md) ·
[DKIM pitfalls](docs/dkim-pitfalls.md) · [public inputs](docs/public-inputs.md) ·
[gas](docs/gas.md).

## Gas (Monad, charged = gas limit)

Measured with mock verifiers; verifier costs are projections. Full table in
[docs/gas.md](docs/gas.md).

| operation | measured (mocks) | projected with real verifiers |
|---|---:|---:|
| email `request` (enrol or recover) | 437k | ≈ 4.9M–6.4M |
| `execute` after the timelock | 124k | no verifier involved |
| per-transaction auth, 1-wei transfer | 93k–110k | ≈ 210k–232k |
| registry `proposeKey` (new modulus) | 204k | no verifier involved |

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
TypeScript tests check their public-input encoding against.

## License

MIT
