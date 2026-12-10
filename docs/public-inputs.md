# DKIM statement: public inputs (layout v2)

This is the contract between this repository and the DKIM email verifier in
`monad-pq-zk`. The verifier is an `IStarkVerifier`:

```solidity
function verify(uint32[] calldata publicInputs, bytes calldata proof) external view;
function configHash() external view returns (bytes32);
function publicInputLayout() external pure returns (bytes32); // IDkimEmailVerifier only
```

`publicInputLayout()` must return
`keccak256("monad-zk-email.dkim-public-inputs.v2")`. `EmailRecoveryModule`
refuses any other verifier at deployment.

Three implementations build this vector and are tested against one fixture
(`contracts/test/fixtures/dkim-statement.json`, written by
`crates/mze-dkim/tests/end_to_end.rs`):

- Solidity: [`DkimPublicInputs.sol`](../contracts/src/lib/DkimPublicInputs.sol)
- Rust: [`statement.rs`](../crates/mze-dkim/src/statement.rs)
- TypeScript: [`publicInputs.ts`](../packages/sdk/src/publicInputs.ts),
  [`commitment.ts`](../packages/sdk/src/commitment.ts)

## Layout

279 elements, each a canonical KoalaBear element (`< p = 2^31 - 2^24 + 1`).

| offset | count | field | encoding |
|---:|---:|---|---|
| 0 | 187 | RSA modulus N | 11-bit limbs, least significant first: limb i = bits [11i, 11i+11) of N |
| 187 | 1 | domain length | 1..63 |
| 188 | 21 | domain (`d=`) | 3 bytes per element, big-endian, zero padded |
| 209 | 1 | selector length | 1..63 |
| 210 | 21 | selector (`s=`) | as domain |
| 231 | 16 | email commitment | SHA-256 digest as 16-bit limbs, most significant first |
| 247 | 16 | command hash | SHA-256 digest as 16-bit limbs, most significant first |
| 263 | 16 | nullifier | SHA-256 digest as 16-bit limbs, most significant first |

Notes:

- **Modulus.** The registry only stores odd moduli of exactly 2048 bits, so
  limb 186 is 2 or 3 and limbs 0..185 are below 2^11. The exponent is fixed
  at 65537. The verifier evaluates N(γ) from these limbs.
- **Domain and selector** are lowercase ASCII `[a-z0-9._-]`, as in
  `DkimNames.sol`. The circuit lowercases the `d=` and `s=` values it reads
  before comparing. The verifier's challenge-value hook (and the Rust
  `public::challenge_values`) rejects any other byte within the length, so
  a name outside this set never reaches the circuit.
- **Digests** (commitment, command hash, nullifier) are 32 bytes. Limb i is
  the big-endian `uint16` at bytes [2i, 2i+2), so every limb is below 2^16
  (and p), and each `bytes32` has exactly one encoding. A single 32-bit word
  can exceed p, which is why the limbs are 16 bits. On chain the commitment
  and nullifier are the `bytes32` SHA-256 outputs.

## What the circuit must prove

Private witness: the SHA-256 preimage `H` (canonical signed headers followed by
the canonical `DKIM-Signature` field with an empty `b=`, no final CRLF), the
RSA signature `s` (256 bytes), and the owner's salt (32 secret random bytes).

**Header budget.** The circuit has 40 SHA-256 blocks for the Subject value `S`
and `H` together. A message of n bytes takes `ceil((n + 9) / 64)` blocks (the
padding needs `0x80` and the 64-bit length), so `H` may be at most
`64 · (40 − blocks(S)) − 9` bytes. The command text is 218 fixed bytes plus
the decimal chain id, nonce and expiry; with up to 29 digits between them
(chain 143, a 10-digit expiry and a nonce below 10^16) it is at most 247
bytes, 4 blocks, and `H` may be up to **2295 bytes** (36 blocks). `mze-dkim`
rejects a longer `H` with `Error::HeaderTooLong`.

1. **Signature.** `s^65537 ≡ EM (mod N)`, where
   `EM = 0x00 01 FF…FF 00 || DigestInfo(SHA-256) || SHA-256(H)`.
   `crates/mze-dkim` emits the 17 modular multiplications
   (16 squarings, then one multiplication by `s`) as `a·b = q·N + r`
   with every value in 187 limbs of 11 bits. The circuit does not require
   `s < N`: the last `r` must equal `EM`, which is built from the public
   digest, so any `s` that fits the limbs and satisfies the congruence
   proves the same statement. `s` and `s + N` give the same nullifier,
   which hashes `H`, not `s`. `mze-dkim` still rejects `s ≥ N` natively, as
   RFC 8017's RSAVP1 does.
2. **Header canonicalization is relaxed.** The last field of `H` is the
   `DKIM-Signature` field, beginning `dkim-signature:` at the start of `H` or
   right after a CRLF, with no CRLF after it. Its `c=` tag value starts with
   `relaxed`. Every CR in `H` is followed by LF and every LF follows a CR, so
   splitting `H` on CRLF gives the fields exactly. Relaxed canonicalization
   keeps a bare CR inside a value; `mze-dkim` refuses such a signed field.
   Outside the From value (rule 4) a field value may hold any other byte,
   controls and non-ASCII included. Emails signed with `simple` header
   canonicalization are out of scope, and `mze-dkim` builds no witness for
   them.
3. **Signing domain and selector.** In the `DKIM-Signature` field, the value of
   the `d=` tag, lowercased, equals the public domain bytes, and the value of
   the `s=` tag, lowercased, equals the public selector bytes. A tag is matched
   only at the start of a tag-spec: right after the field's colon or after a
   `;`, optionally followed by one space. RFC 6376 allows whitespace around
   `=`, and relaxed canonicalization leaves it as single spaces, so a space
   may follow the tag name (`d =x`), and spaces inside a `d=`, `s=` or `c=`
   value are skipped (`d= example.com ;` gives `example.com`). `l=`, with or
   without a space, is refused, and so is a duplicate `d`, `s` or `c` tag.
   Values such as `bh=` may contain `=`.
4. **From.** Exactly one field of `H` starts with `from:` at a line start.
   Its value `V` (the bytes between `from:` and the CRLF) is either:

   - **bare**: `V` holds no `<`, and `V = A`; or
   - **angle**: `V = D "<" A ">"`, with `>` the last byte of `V`. The display
     name `D` is read left to right. Outside quotes its bytes are
     `0x20..0x7e` except `,` `;` `@` `:` `>` `\`; a `"` opens a quoted part,
     and the first `<` ends `D`. Inside quotes the bytes are `0x20..0x7e`
     except `\` (there are no escapes), and the next `"` closes it.

   The address `A` is 1..120 bytes, each in `0x21..0x7e` and none of
   `" ( ) , ; : < > \ [ ]`, with exactly one `@`, neither first nor last.
   `A` is lowercased, and its domain (after the `@`) equals the public domain
   exactly; subdomains do not match.

   One value, one mailbox: address lists, groups, `attacker@x.com
   <victim@x.com>` and comments are refused, while `"Doe, John" <j@x.com>`
   and RFC 2047 encoded-words are accepted. Controls and bytes `0x7f` and
   above are refused anywhere in `V`.
   `mze-dkim` (`mail::from_address`) and the circuit implement the same rule;
   `crates/mze-dkim/tests/fixtures` holds signed test emails that exercise it.
5. **Commitment.** With the lowercased address `A` (1..120 bytes) zero-padded
   to 120 bytes, over a fixed 161-byte preimage (3 SHA-256 blocks):

   ```text
   commitment = SHA-256("MZEC" || 00000002 || salt[32] || len(A)[1] || A[120])
   ```

6. **Command.** Exactly one field of `H` starts with `subject:` at a line start;
   `SHA-256(value)` equals the public command hash, where `value` is the bytes
   between `subject:` and the CRLF. The contracts compute the expected value
   from `DkimPublicInputs.command(...)`:

   ```text
   monad-zk-email: set key 0x<64 hex> for account 0x<40 hex> on chain <dec> nonce <dec> expires <dec> via 0x<40 hex>
   ```

   The circuit does not read `h=`. Rules 4 and 6 hold of `H` itself, which
   is what the signer signed: a verifier builds `H` from exactly the fields
   `h=` names (RFC 6376 §5.4.2), so a proof shows that the signed `H` holds
   one From and one Subject field, the ones bound above. `mze-dkim`
   additionally requires `h=` to name `from` and `subject` and the message to
   have one From and one Subject field, signed or not.

7. **Nullifier.** With the same salt and the header digest `SHA-256(H)` that
   the signature signs, over a fixed 72-byte preimage (2 SHA-256 blocks):

   ```text
   nullifier = SHA-256("MZEN" || 00000002 || salt[32] || SHA-256(H))
   ```

   PKCS#1 v1.5 signing is deterministic and `H` contains `d=`, `s=` and `bh=`,
   so an email has one nullifier per salt whatever key signed it. The
   commitment fixes the salt for each account (finding a second salt for the
   same commitment would break SHA-256), and the command names the account,
   so an email has exactly one nullifier.

The prefixes `"MZEC"` (`0x4d5a4543`) and `"MZEN"` (`0x4d5a454e`), each
followed by the version as a 4-byte big-endian word (`00000002`), separate the
two hashes from each other and from any later version. The 8-byte prefix puts
the salt and `SHA-256(H)` on 32-bit word boundaries of the SHA-256 message, so
the circuit can compare them word for word. The salt makes the commitment hiding: it is
sampled uniformly at random, stays with the owner, and is needed to prove.

The body is not part of the statement. `bh=` is signed as part of the
`DKIM-Signature` field, so the signature still authenticates the headers the
statement reads; the circuit never hashes the body.

Signed header sets from large providers are typically 0.6–1.2 KB, well under
the 2295-byte budget. This range is an estimate, not a measurement over real
provider samples.
