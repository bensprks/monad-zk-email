# monad-zk-email

A post-quantum smart account for [Monad](https://monad.xyz) that you can set up and recover by
sending one email. Its everyday key signs with leanSPHINCS, a hash-based signature that no quantum
computer is known to break. If you lose that key, an email from your address can install a new one,
after a delay during which your current key can cancel it. The email is proved in a STARK, so the
chain never sees your address.

> **Research prototype, unaudited.** It runs only on a local chain with Monad's rules, with test
> emails and test DKIM keys. Its zero-knowledge has not been formally reviewed, so treat the privacy
> of your email address as unreviewed. Do not use real funds.

## Features

| | |
|---|---|
| **Post-quantum key** | The account signs with leanSPHINCS over Keccak-256. A signature takes ~8 ms in a browser. The scheme is stateless, so the same seed is safe on every device. |
| **Key from a passkey** | With [Mera](https://github.com/category-labs/mera), your passkey gives the account's key in the browser, on every device the passkey syncs to. You can export the secret behind it, or move the account to a key outside the passkey. |
| **Swap the signature scheme** | The account stores one hash that names both the signature scheme and the key. A transaction, or an email recovery, can move it to another scheme behind an ERC-7913 verifier, with no new deployment. |
| **Standard smart account** | Built on [OpenZeppelin](https://github.com/OpenZeppelin/openzeppelin-contracts)'s account contracts: ERC-4337 transactions, ERC-1271 signatures (through ERC-7739) and batched calls (ERC-7821), tested under the reference EntryPoint v0.9. Other contracts can check its signatures, so it can own, for example, a Lens Account or NFTs, and an app can pay its gas. |
| **Set up or recover by email** | Send one email with a Subject line your wallet writes. No guardians to appoint. |
| **Email can't take over** | An email only starts a key change. It waits 1–90 days (your choice), and your current key can veto it at any time before then. |
| **Your address stays private** | The chain stores a salted hash of your address. The proof shows the email came from it without revealing it, and each email works once. |
| **No elliptic curves or trusted setup** | Email proofs are hash-based STARKs at 100 proven bits. Nothing in the account or its proofs depends on a curve. |
| **Anyone can submit** | Proofs and executions are permissionless. The proof binds the account, new key, chain, nonce, expiry and module, so whoever submits it can only submit or decline. |
| **DKIM key registry** | Providers' DKIM keys are added after a public delay and can be revoked at once. An account can pin a key or bring its own. |
| **Opt out** | Turn email recovery off with one call, for example once quantum attacks on RSA become credible. |

## At a glance

All figures are measured: Apple M3 Max, headless Chrome 159, gas on `anvil --network monad`.
Details are in [gas and timings](docs/gas.md).

**Security**

| | |
|---|---|
| Account signature | leanSPHINCS: 143-bit security |
| Email proof soundness | **100 bits, proven** (`100.37` RBR / `48.89` concrete CMS19 QROM) |
| Proof and transcript hash | Keccak-256 |
| Email commitment and nullifier | SHA-256, salted |
| Elliptic curves, pairings, trusted setup | **None** in the account or its proofs |
| DKIM signatures | RSA-2048, **not post-quantum**, which is why email can only start a change the key can veto |
| Zero-knowledge | `monad-pq-zk` `v0.3.0` hiding PCS with **248-bit (32 B) leaf salts** (`> 2^112` QROM salt HVZK bound; unreviewed) |

**Using the account**

| | |
|---|---|
| Sign a transaction in a browser | **6.9–8.4 ms**; key generation 54 ms |
| Prove an email in desktop Chrome | **5.6–5.9 s** on 16 Web Workers; up to 334 MiB |
| Send a transaction (user operation, transfer) | **258k gas** |
| Signature check by another contract (ERC-1271) | 109–113k gas, plus the signature's calldata |
| Create an account | 193k gas |
| Request an enrolment or recovery by email | 8.34–8.37M gas |
| Execute it after the delay | 123k gas (recovery), 141k (enrolment) |
| Veto | 267k gas |
| Email proof size | 116–118 KB |
| Signature size | 5,704 bytes |

**Limits**

| | |
|---|---|
| Signatures per key | 340,000 |
| Recovery delay | 1–90 days, set per account; enrolment waits 1 day |
| After the delay | 7 days to execute, then the request lapses |
| Email headers | Subject and signed headers up to 40 SHA-256 blocks (2,295 B of headers with the standard Subject) |
| DKIM | `rsa-sha256` with relaxed header canonicalization; no `l=` |
| From address | up to 120 bytes |
| Passkey | losing it loses its keys, unless you exported the secret, moved to another key, or set up email recovery. Keys are tied to the wallet's site: a wallet on another domain derives different ones |
| Salt | recovery needs the 32-byte salt chosen at creation, so keep it apart from the key |
| Mobile | not tested |

## How it fits together

| layer | what it does | where |
|---|---|---|
| **Mera** | Turns your passkey into a 32-byte secret, in the browser. | `packages/sdk` |
| **leanSPHINCS** | Turns that secret into the account's key, and signs 32-byte hashes with it. | `crates/mze-sign`, `ethereum/lean-sphincs` |
| **Smart account** | Holds one hash of the signature scheme and key, and checks signatures: transactions (ERC-4337), checks by other contracts (ERC-1271), key changes from email recovery. | `HashSigAccount` (OpenZeppelin) |

```mermaid
flowchart LR
    subgraph browser["Your browser"]
        passkey["Passkey"] -->|"PRF secret, through Mera"| key["leanSPHINCS key"]
    end
    key -->|"signs a transaction"| entry["EntryPoint (ERC-4337)<br/>gas paid by you or an app"]
    key -->|"signs a message"| app["Another contract<br/>e.g. a Lens Account"]
    subgraph monad["Monad"]
        entry --> account["HashSigAccount<br/>OpenZeppelin Account"]
        app -->|"isValidSignature (ERC-1271)"| account
        account -->|"checks with"| verifier["LeanSphincs<br/>(inherited, unchanged)"]
        account -.->|"or, after a scheme change"| other["ERC-7913 verifier"]
        module["EmailRecoveryModule"] -->|"new key, after the delay"| account
        module -->|"STARK proof"| dkim["DkimEmail100Verifier"]
        module -->|"DKIM key"| registry["DkimKeyRegistry"]
    end
    email["Email from your address"] -->|"proved, then submitted by anyone"| module
```

## How email recovery works

1. **Ask.** Your wallet writes a Subject line naming the new key, the account, the chain and an
   expiry, for example `monad-zk-email: set key 0x… for account 0x… on chain 143 nonce 1 …`.
2. **Send.** You email it from your address. Your provider signs it with DKIM, as it does every email.
3. **Prove.** A STARK proves that the email is DKIM-signed under a key the registry accepts, that it
   comes from the address the account committed to, and that its Subject is exactly that command.
   Anyone submits the proof.
4. **Wait.** After the delay anyone executes the change, unless your current key vetoed it.

Design: [design](docs/design.md), [threat model](docs/threat-model.md),
[DKIM pitfalls](docs/dkim-pitfalls.md), [public inputs](docs/public-inputs.md),
[gas and timings](docs/gas.md).

## Repository

| path | |
|---|---|
| [`contracts`](contracts) | `HashSigAccount` (OpenZeppelin `Account`), `LeanSphincsVerifier` (ERC-7913, for other accounts), `HashSigAccountFactory`, `EmailRecoveryModule`, `DkimKeyRegistry`, `DkimEmail100Verifier` (Foundry + Halmos). |
| [`crates/mze-air`](crates/mze-air) | The email statement as a STARK, its prover (`mze-prove`) and the generated verifier. |
| [`crates/mze-dkim`](crates/mze-dkim) | `.eml` parsing, DKIM canonicalization and verification, and the prover's witness (`mze-witness`). |
| [`crates/mze-sign`](crates/mze-sign) | leanSPHINCS keys, including from a passkey's PRF output, and account signatures (`mze-sign`). |
| [`packages/sdk`](packages/sdk) | TypeScript: the Subject command, `mailto:` link, email commitment and public-input encoding, ERC-7821 calldata, ERC-7739 signing digests, and keys from a passkey through Mera, with export and eject. |
| [`scripts`](scripts) | Gas benchmark on `anvil --network monad`. |

Built on [`monad-pq-zk`](https://github.com/bensprks/monad-pq-zk) for the STARK verifier,
[OpenZeppelin Contracts](https://github.com/OpenZeppelin/openzeppelin-contracts) v5.7 for the account, and on
[`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs) and
[`symbolicsoft/leansphincs-rs`](https://github.com/symbolicsoft/leansphincs-rs) for signatures.

## Security testing

| | |
|---|---|
| **End to end** | Recovery with real proofs, real signatures and DKIM-signed test emails, plus a veto, a replay, stale and revoked keys, and expiry. The account under the reference EntryPoint v0.9: creation from `initCode`, a paymaster, nonces. |
| **Differential** | Circuit against `mze-dkim` on a seeded email corpus; `mze-sign` against upstream's Python signer, byte for byte. |
| **Mutation** | Every byte of every signature section, every proof section, every public input, and wrong lengths are rejected. |
| **Formal and fuzzing** | Halmos proofs of the on-chain encoders; an invariant that a fresh email can always recover the account. |
| **Reproducible** | CI regenerates the verifier and fixtures and checks them byte for byte. |

## Quick start

Needs Rust, [Foundry](https://getfoundry.sh) 1.9+, Node 26 and pnpm 12.

```bash
git submodule update --init --recursive && pnpm install
```

```bash
(cd contracts && forge test) && cargo test && pnpm typecheck && pnpm test
```

`EndToEndDkim.t.sol` runs a full recovery with real proofs and signatures. To measure gas, run
`python3 scripts/gas_bench.py`. After changing the circuit or a fixture, `UPDATE_FIXTURES=1 cargo test`
rewrites the fixtures; the end-to-end proofs are regenerated with `mze-prove --eml`, as recorded in
[`fixture.json`](contracts/test/fixtures/dkim-e2e/fixture.json).

## License

[MIT](LICENSE)
