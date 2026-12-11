# Threat model

## What is protected

An account's authority is its post-quantum key: a leanSPHINCS key
(stateless hash-based signatures, Keccak-256). Email is a second, weaker authority
that can only **replace** that key, only after a **timelock**, and the current
key can **veto** it during that time.

| authority | can | cannot |
|---|---|---|
| current PQ key | everything: transfers, key rotation, veto, change recovery settings, pin or override DKIM keys | |
| DKIM email from the owner's address | start a key change (enrol or recover) | change the key before the delay; act if vetoed; reuse an email |
| registry governance | add or rotate a slot's key after its own delay; revoke a key at once | touch an account that overrides the slot; make an account that pins or overrides accept another slot; skip the account's delay |
| anyone | submit a proof; execute after the delay; activate a governance proposal after its delay | alter any field the proof binds; time an activation to kill a pending request |

## RSA is not post-quantum

DKIM keys are RSA-2048. Shor's algorithm breaks RSA, so an adversary with a
cryptographically relevant quantum computer can sign any email for any domain
and pass the statement. The design accepts this and limits the damage:

- **Timelock.** A recovery waits `delay` seconds (1 to 90 days, chosen per
  account). An enrolment (no key yet) waits the fixed `ENROL_DELAY` (1 day):
  with no key there is no veto, so a longer per-account delay would only slow
  the owner down; the fixed delay leaves registry governance and watchers a
  window to revoke a compromised DKIM key, which drops the request. The
  module takes the account's word for it: an account whose `signerKey()` is
  zero is enrolling. `HashSigAccount` cannot return to a zero key, and another
  account implementation that reported zero while holding a key would only
  shorten its own timelock.
- **Veto.** The current PQ key cancels a pending change with
  `EmailRecoveryModule.veto()`. Wallets must watch for `KeyChangeRequested`
  and alert the owner. A veto does not depend on RSA.
- **Opt out.** `setRecoveryModule(address(0))` turns email recovery off. When
  quantum attacks on RSA-2048 become credible, owners should do this or
  lengthen the delay.

Residual risks:

- An owner who has lost their PQ key cannot veto, so a forged email wins after
  the delay. Email recovery exists for exactly this case, so in a world with
  quantum adversaries it stops being safe.
- **Enrolment.** An account created with no key yet (to be enrolled by email)
  has nobody to veto. Until the first key is in place it is only as strong as
  DKIM, plus governance's chance to revoke during `ENROL_DELAY`. Fund it after
  enrolment.
- **Griefing.** A forger can start a new request after each veto. Each costs
  them a proof and gas, and the owner a veto transaction.
- **Stale requests.** A pending change can execute only within
  `EXECUTION_WINDOW` (7 days) after its timelock; after that `execute` drops
  it and a new email replaces it.
- **Module changes.** Every `setRecoveryModule` call (removal, replacement,
  or setting the same module again) advances the account's `moduleEpoch`.
  The module's configuration belongs to the epoch it was made in, so after a
  change `request` refuses the account until it configures again (which
  advances the nonce and clears any pending change), and `execute` drops a
  change pending from before. An account enables a module only if the module
  then reports it configured. None of this relies on the removed module's
  hook (`onModuleRemoved`) running, so a gas limit that starves the hook
  cannot revive an old request or an email written before; a call that
  leaves the hook less than its budget (`REMOVAL_HOOK_GAS`) reverts.
- **Accounts nobody controls.** An account must have a key, a configured
  recovery module, or both: `initialize` refuses anything else, so the
  factory cannot create an account that no key and no email could ever
  control.
- **A stolen PQ key wins.** Whoever holds the current key can veto every
  recovery and move the funds. Email recovery is for a lost key, not a stolen
  one.

## Deployment under ERC-4337

- **Staked factory.** Creating an account in a user operation's `initCode`
  calls `EmailRecoveryModule.configure`, which writes storage keyed by the new
  account in another contract. ERC-7562 (rule STO-022) lets bundlers accept
  that only from a staked factory, so the factory must be staked with the
  EntryPoint for counterfactual creation through bundlers. Creating the
  account in its own transaction (`createAccount`) needs no stake.
- **EntryPoint.** The account is OpenZeppelin's `Account` and uses
  EntryPoint v0.9 unless deployed with another (v0.7, v0.8 and v0.9 all have
  code on Monad mainnet). An app that sponsors its members can submit their
  user operations itself, with a paymaster paying the gas; no public bundler
  is needed.
- **Tested.** `EntryPointV09.t.sol` runs the account under the reference
  EntryPoint v0.9: creation from `initCode`, prefund, a paymaster and nonces.
  A bundler's ERC-7562 validation rules are not tested.

## The email account is the likelier attack

Phishing or a compromised mailbox produces genuine DKIM signatures, no quantum
computer needed. The defence is the same: timelock plus veto. A mail provider
(or an insider) can sign anything for its own domain and is in the same
position.

## Registry trust and DNS key rotation

DKIM keys live in DNS, which contracts cannot read. `DkimKeyRegistry`
mirrors them:

- **Governance adds or rotates** a (domain, selector) key with a timelock
  (`governanceDelay`, between 1 and 30 days, fixed at deployment). Anyone
  activates the proposal once the delay passes. A malicious governance must
  wait out its own delay **and** each account's delay; the lower bound is the
  module's `MIN_DELAY`.
- **Revocation is immediate** and applies to every slot and every account
  override, because a revoked key is assumed compromised. The cost: governance
  can block email recovery for a domain. The PQ key is unaffected.
- **Pin.** An account that pins a slot accepts only the key it pinned; a
  governance rotation stops its recovery until it re-pins (with its PQ key).
- **Override.** An account can use a key of its own choosing for a slot,
  independent of governance rotations (but not of revocation).
- **Pins and overrides restrict the account to its own slots.** An account
  that pins or overrides any slot accepts no slot it has not pinned or
  overridden. Otherwise governance could add a new selector for the same
  domain, with a key it controls, and every pinned account would accept it.
  When a provider moves to a new selector, such an account pins that one
  too.
- **Rotation mid-timelock.** A request records the key it was proved under.
  If the key the account accepts has changed or was revoked, the request is
  dead: `execute` drops it (`KeyChangeDropped`) instead of applying it, and a
  new email under the current key replaces it at once. The account is never
  left with a request that can neither execute nor be replaced.
- **Rotations timed against a request.** Activation is permissionless, so
  anyone could activate a due rotation right after a request to kill it. The
  module therefore refuses a request while a rotation of its slot (not
  revoked, and relevant to the account: an override ignores rotations) would
  activate before the request's timelock ends. The email stays valid; once
  the rotation is active it can be submitted if its key is still accepted,
  and otherwise the owner sends a new one. A rotation proposed after the
  request is governance's own act, which `execute` handles as above.
- **Pin or override, then revocation.** An account pinned to, or overriding
  with, a key that governance later revokes cannot recover by email until its
  PQ key changes the policy. That is the point of pinning (governance cannot
  swap the key), so an owner who pins should keep the PQ key safe or
  re-pin promptly.

DNS rotation in practice: providers publish a new selector and leave old ones
in DNS for a while, sometimes for years. Governance must:

- add new selectors before providers start signing with them, since there is a
  delay;
- revoke keys a provider has retired, especially if the private key may be
  exposed. Publishing retired DKIM private keys, so that old mail is deniable,
  has been advocated and practiced; a published key lets anyone forge under that
  selector;
- refuse weak keys (see [DKIM pitfalls](dkim-pitfalls.md)). The contract
  enforces only "exactly 2048 bits, odd"; the off-chain review must check
  e = 65537, shared factors and known weak-key generators.

## Replay

| attack | stopped by |
|---|---|
| same email, same account, again | nullifier (derived from the signed-header digest) and nonce |
| same email after a veto | nullifier |
| a second email written for a nonce already used | nonce: the module advances it on every request and every `configure` |
| email for account A used for account B | account in the command |
| email used on another chain or module | chain id and module address in the command |
| old unsent email found later | `expires` in the command |
| relayer swaps the new key | key in the command |

Account signatures:

| attack | stopped by |
|---|---|
| a user operation replayed | the EntryPoint's nonce |
| an ERC-1271 signature used on another account or chain | ERC-7739: the signed digest is under the account's own EIP-712 domain (name, version, chain, address) |
| an ERC-1271 signature used as a user operation signature, or the reverse | ERC-1271 accepts only a signature of the hash's ERC-7739 digest; matching a user operation hash would take a Keccak-256 collision |
| a signature by a key the account has since replaced | the account checks the current key only |
| a key presented under another scheme (built-in key framed for a verifier, or the reverse) | `signerKey` commits to the verifier; the two commitment forms hash 36 and 64 bytes |

## Privacy

- The From address is public only as a salted SHA-256 commitment. The salt
  (32 random bytes) must be secret; a guessable salt lets anyone test
  candidate addresses. The nullifier uses the same salt, so it does not link
  the email to the account for someone who holds the email but not the salt.
- The DKIM domain and selector are public, so observers learn the owner's
  mail provider.
- The mail provider, the recipient inbox and any relay that sees the email
  learn the account address from the Subject. Email recovery is not private
  from them.
- Hiding rests on the proof system being zero-knowledge. `monad-pq-zk` `v0.3.0`
  uses a hiding FRI PCS with **248-bit (32 B) Merkle leaf salts**
  (`SALT_ELEMS = 8`), lifting the salt-only QROM HVZK distinguishing floor on
  `DkimEmail100Verifier` (`2^14` rows, `log_blowup = 7`, 3 input trees + FRI
  rounds) from `65.65` bits (`v0.2.0`, `SALT_ELEMS = 5`) to **`112.13` bits**
  (`q · 2^-112.13`, `< 2^-48` at `2^64` quantum queries) against
  harvest-now-decrypt-later attacks on users' email addresses. The compiled
  salted-Merkle / Fiat–Shamir HVZK proof has not had external cryptographic
  review, so do not rely on this for production privacy.
- **Soundness profile.** `DkimEmail100Verifier` targets 100 proven classical
  bits (`100.37` uncapped RBR / `48.89` concrete CMS19 QROM bits). Because DKIM
  uses classical RSA-2048 signatures protected by the 1–90 day veto window, and
  because `DkimAir`'s `2^14`-row challenge-phase soundness (`133.30` bits minus
  the Johnson list-decoding list `log2 L`) caps list-decoding profiles at
  `126–127` RBR bits (below the `130.59` RBR needed for 64-bit concrete QROM
  soundness), the 100-bit profile is retained while upgrading leaf salts to 248
  bits for long-term privacy.

## Signature scheme

leanSPHINCS is stateless: there is no one-time state to persist, race or
exhaust, and the same seed is safe on every device. Its stated limit is
340,000 signatures per key in the standard profile; the account does not
count signatures, so wallets that could approach it should rotate.
Upstream's stated security is 143-bit SUF-CMA in the random permutation
model; it publishes no quantum security figure. Its internal hashes are
Keccak-256 truncated to 18 bytes. The limit for automated users (keeping the whole top tree) is
32,610,000 signatures. Upstream's README says the scheme is under audit and
may change; this repository pins one commit, has not reviewed the scheme
itself, and must move the pin to the audited version. The
signed message is `userOpHash ‖ 00000000`, so a second user operation with
the same hash would carry the same signature: the bound is 128-bit
collision resistance of the 32-byte hash. ERC-1271 signatures are of
ERC-7739 digests, under the same bound.

**Other schemes.** The account can move to any ERC-7913 verifier its owner
names, by `setSigner` or by email recovery. Such a verifier is trusted only by
the accounts that choose it: one that accepts forgeries hands those accounts
to anyone, and nobody else. The account does not vet verifiers, so a wallet
should offer only reviewed ones. Email recovery can also move an account to a
verifier, under the same timelock and veto as any key change.

**Passkey keys.** Keys derived from a passkey depend on its relying party
(`rpId`): only wallets on that site can sign. Losing the passkey, or the site,
loses the keys unless the secret was exported or the account moved to another
key first.

## Relayers

Anyone may submit `request` and `execute`. A relayer cannot change a bound
field; it can only delay or censor, and `expires` bounds the window.

A bundler or an app submitting user operations is in the same position: it
pays the gas and cannot change a signed operation, only withhold it.
