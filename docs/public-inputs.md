# DKIM statement: public inputs (layout v1)

This is the contract between this repository and the DKIM email verifier in
`monad-pq-zk`. The verifier is an `IStarkVerifier`:

```solidity
function verify(uint32[] calldata publicInputs, bytes calldata proof) external view;
function configHash() external view returns (bytes32);
function publicInputLayout() external pure returns (bytes32); // IDkimEmailVerifier only
```

`publicInputLayout()` must return
`keccak256("monad-zk-email.dkim-public-inputs.v1")`. `EmailRecoveryModule`
refuses any other verifier at deployment.

Three implementations build this vector and are tested against one fixture
(`contracts/test/fixtures/dkim-statement.json`, written by
`crates/mze-dkim/tests/end_to_end.rs`):

- Solidity: [`DkimPublicInputs.sol`](../contracts/src/lib/DkimPublicInputs.sol)
- Rust: [`statement.rs`](../crates/mze-dkim/src/statement.rs)
- TypeScript: [`publicInputs.ts`](../packages/sdk/src/publicInputs.ts)

## Layout

263 elements, each a canonical KoalaBear element (`< p = 2^31 - 2^24 + 1`).

| offset | count | field | encoding |
|---:|---:|---|---|
| 0 | 187 | RSA modulus N | 11-bit limbs, least significant first: limb i = bits [11i, 11i+11) of N |
| 187 | 1 | domain length | 1..63 |
| 188 | 21 | domain (`d=`) | 3 bytes per element, big-endian, zero padded |
| 209 | 1 | selector length | 1..63 |
| 210 | 21 | selector (`s=`) | as domain |
| 231 | 8 | email commitment | Rescue-24 digest, lane 0 first (the `bytes32` lanes of `Rescue24HintedSwar`) |
| 239 | 16 | command hash | SHA-256 digest as 16-bit limbs, most significant first |
| 255 | 8 | nullifier | Rescue-24 digest, lane 0 first |

Notes:

- **Modulus.** The registry only stores odd moduli of exactly 2048 bits, so
  limb 186 is 2 or 3 and limbs 0..185 are below 2^11. The exponent is fixed
  at 65537. The verifier evaluates N(γ) from these limbs.
- **Domain and selector** are lowercase ASCII `[a-z0-9._-]`, as in
  `DkimNames.sol`. The circuit lowercases the `d=` and `s=` values it reads
  before comparing.
- **Commitment and nullifier** lanes are each below p; the contracts reject
  any `bytes32` that is not (`PublicInputs.writeDigest`).
- **Command hash** is not reduced: 16 limbs of 16 bits carry all 256 bits.

## What the circuit must prove

Private witness: the SHA-256 preimage `H` (canonical signed headers followed by
the canonical `DKIM-Signature` field with an empty `b=`, no final CRLF), the
RSA signature `s` (256 bytes), and a salt (8 field elements).

1. **Signature.** `s < N` and `s^65537 ≡ EM (mod N)`, where
   `EM = 0x00 01 FF…FF 00 || DigestInfo(SHA-256) || SHA-256(H)`.
   `crates/mze-dkim` emits the 17 modular multiplications
   (16 squarings, then one multiplication by `s`) as `a·b = q·N + r`
   with every value in 187 limbs of 11 bits.
2. **Header canonicalization is relaxed.** The last field of `H` is the
   `DKIM-Signature` field, beginning `dkim-signature:` at the start of `H` or
   right after a CRLF, with no CRLF after it. Its `c=` tag value starts with
   `relaxed`. In relaxed form every field is `name:value\r\n` with no CR or
   LF inside the value, so splitting `H` on CRLF gives the fields exactly.
   Emails signed with `simple` header canonicalization are out of scope for v1.
3. **Signing domain and selector.** In the `DKIM-Signature` field, the value of
   the `d=` tag, lowercased, equals the public domain bytes, and the value of
   the `s=` tag, lowercased, equals the public selector bytes. A tag is matched
   only at the start of a tag-spec: right after the field's colon or after a
   `;`, optionally followed by one space. Values such as `bh=` may contain `=`.
4. **From.** Exactly one field of `H` starts with `from:` at a line start.
   The address is the text inside the last `<…>` of its value if there is one,
   otherwise the whole value; it contains no whitespace, quotes, `<`, `>` or
   `,`. It is lowercased. Its domain (after the last `@`) equals the public
   domain exactly; subdomains do not match.
5. **Commitment.** With `C(a, b, tag)` the Rescue-24 compression of
   `monad-pq-zk` (`RESCUE(p, 24, 8)`, `Rescue24HintedSwar`), and the address
   zero-padded to 120 bytes and cut into 5 blocks of 24 bytes, each block packed
   as 8 big-endian 3-byte elements:

   ```text
   h = C(salt, [len, 0, 0, 0, 0, 0, 0, 0], 0x454d4301)
   h = C(h, block_i, 0x454d4302)          for i in 0..5
   commitment = h
   ```

6. **Command.** Exactly one field of `H` starts with `subject:` at a line start;
   `SHA-256(value)` equals the public command hash, where `value` is the bytes
   between `subject:` and the CRLF. The contracts compute the expected value
   from `DkimPublicInputs.command(...)`:

   ```text
   monad-zk-email: set key 0x<64 hex> for account 0x<40 hex> on chain <dec> nonce <dec> expires <dec> via 0x<40 hex>
   ```

7. **Nullifier.** With the RSA signature zero-padded to 264 bytes and cut into
   11 blocks of 24 bytes as above, and the same salt:

   ```text
   h = C(salt, [0; 8], 0x454d4e01)
   h = C(h, block_i, 0x454d4e02)          for i in 0..11
   nullifier = h
   ```

The body is not part of the statement. `bh=` is signed as part of the
`DKIM-Signature` field, so the signature still authenticates the headers the
statement reads; the circuit never hashes the body.

The maximum length of `H` is the circuit's choice. Signed header sets from
large providers are typically 0.6–1.2 KB; 1.5 KB (24 SHA-256 blocks) is a
reasonable bound. This is an estimate, not a measurement.
