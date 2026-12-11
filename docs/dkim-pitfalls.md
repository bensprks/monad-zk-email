# DKIM pitfalls

What goes wrong when DKIM is used as an authorization signal, and what this
repository does about each. "Native" means `crates/mze-dkim`; "circuit" means
the rules in [public inputs](public-inputs.md) that the DKIM verifier must
enforce.

## `l=` body-length tag

`l=N` signs only the first N bytes of the body, so anyone can append content
that still verifies. The statement ignores the body, so `l=` cannot change what
the proof shows, but an email with `l=` is still refused natively: a tool
that shows the body would show unsigned text.

## Duplicate From or Subject, and oversigning

A header can appear more than once. DKIM signs instances bottom-up, so an
attacker can add a second `From:` or `Subject:` that a mail client displays
while the signature covers the other. Signers defend by **oversigning**:
listing a name in `h=` once more than it occurs, so a later addition breaks
the signature.

- Native: a message with more than one From or Subject field is refused,
  whether or not it is oversigned.
- Circuit: exactly one `from:` and one `subject:` field in the signed headers
  `H`. An oversigned name that is absent contributes nothing to `H`, so this
  is well defined.

## Canonicalization

- **Relaxed vs simple.** `c=header/body`. Relaxed lowercases names, unfolds
  lines and collapses whitespace; simple keeps the bytes. The circuit
  supports relaxed header canonicalization only, because its fields split
  cleanly on CRLF. The body canonicalization does not matter to the statement.
- **Folded Subjects.** Long Subjects are folded over several lines. After
  relaxed unfolding the value has single spaces, which is what the command
  hash covers. The test email folds the command.
- **Line endings.** DKIM is computed over CRLF. `.eml` files saved by clients
  often use LF; the parser converts lone LFs to CRLF first.
- **Anchoring.** Header names must be matched at the start of a line of `H`.
  A value such as `X-Note: from:alice@victim.example` must not be read as a
  From field.
- **`b=` stripping.** The signature field is hashed with its `b=` value
  removed and every other byte kept, without its final CRLF.

## Subjects that clients change

The command must arrive byte-for-byte. Things that break it:

- replies and forwards (`Re:`, `Fwd:` prefixes): send a new message;
- non-ASCII text, which clients encode as RFC 2047 encoded-words: the command
  is ASCII only;
- mailing lists, which rewrite the Subject and re-sign with their own domain.

`packages/sdk` builds a `mailto:` link with the command prefilled.

## Alignment of `d=` and From

A message can carry several DKIM-Signatures, for example one from the
author's domain and one from an email service provider. Only a signature whose
`d=` equals the From address's domain counts, and the match is exact: a
signature by `mail.example.com` does not vouch for `alice@example.com`, nor
the reverse. The proof exposes `d=` and `s=`, and the contract looks up that
exact slot.

## Weak keys

- Keys under 2048 bits are rejected (`KeyTooShort` on chain, native too).
  1024-bit DKIM keys are still in use and are within reach of well-funded
  factoring efforts.
- Keys over 2048 bits are rejected (`UnsupportedKeySize`) because the circuit
  is fixed at 187 limbs.
- e must be 65537; even moduli are rejected.
- An empty `p=` in DNS means the domain revoked the key.
- Neither the contract nor the parser can detect keys with shared prime factors
  or from flawed generators. Governance review must check new keys against
  known weak-key sets before proposing them.

## Other tags

- **`a=`**: only `rsa-sha256`. `rsa-sha1` is refused, and the statement's
  encoded message is SHA-256 only, so a SHA-1 signature cannot pass.
- **`t=` and `x=`**: not used. Freshness comes from `expires` in the command,
  which the owner sets.
- **`i=`**: not used.
- **Duplicate tags** make a signature invalid (RFC 6376 §3.2); the parser
  refuses them.

## Address forms

From values of the form `Display Name <addr>` use the address in angle
brackets, so `"bob@evil.example" <alice@example.com>` yields
`alice@example.com`. A From value must name exactly one mailbox. A parser
that takes "the last `<...>`" is not enough: `attacker@corp.com,
<victim@corp.com>` holds two mailboxes, and `attacker@corp.com
<victim@corp.com>` is not valid syntax at all; picking the angle address
would let an employee of `corp.com` act for a colleague. So an unquoted
display name may not contain `,` `;` `@` `:` `>` or `\`, nothing may follow
the closing `>`, and a bare address may not contain spaces or specials (exact
grammar in [public-inputs](public-inputs.md), rule 4). Quoted display names
may contain commas (`"Doe, John" <john@example.com>`). Groups, address lists,
comments, quoted local parts, raw non-ASCII and internationalized (SMTPUTF8)
addresses are refused. Addresses are lowercased
before they are committed. That matches how large providers treat mailboxes,
though RFC 5321 lets the local part be case-sensitive.
