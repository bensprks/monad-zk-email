// The owner paths (ERC-7821 calls, ERC-7739 signatures), passkey-derived keys, export and eject,
// against the fixture the Solidity tests verify with real signatures (`crates/mze-sign/tests/owner.rs`).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import type { WebAuthnClient } from "@category-labs/mera";

import {
  ACCOUNT_SIGNATURE_BYTES,
  accountDomain,
  type Call,
  contentsDescriptor,
  createPasskeyKeySeed,
  domainSeparator,
  encodeCalls,
  encodeExecute,
  encodeTypedDataSignature,
  externalSignerKey,
  exportPasskeySecret,
  getPasskeyKeySeed,
  type Hex,
  personalSignDigest,
  prfSalt,
  seedFromPrf,
  setSignerCall,
  signerKey,
  typedDataHash,
  typedDataSignDigest,
} from "./index.ts";
const fixture = JSON.parse(
  readFileSync(new URL("../../../contracts/test/fixtures/owner-signatures.json", import.meta.url), "utf8"),
);
const hex = (b: Uint8Array): Hex => `0x${Buffer.from(b).toString("hex")}`;
const bytes = (h: Hex) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));
const chainId = BigInt(fixture.chainId);

test("seeds come from the PRF output, per index", async () => {
  assert.equal(hex(await prfSalt()), fixture.prfSalt);
  const prf = bytes(fixture.prfOutput);
  assert.equal(hex(await seedFromPrf(prf, 0)), fixture.key0.seed);
  assert.equal(hex(await seedFromPrf(prf, 1)), fixture.key1.seed);
  assert.equal(signerKey(fixture.key0.publicKey), fixture.key0.signerKey);
  await assert.rejects(seedFromPrf(prf.subarray(1)));
  await assert.rejects(seedFromPrf(prf, -1));
});

test("ERC-7739 digests and typed-data signature", () => {
  const account = accountDomain(chainId, fixture.account);
  assert.equal(domainSeparator(account), fixture.accountSeparator);
  const t = fixture.typedData;
  assert.equal(
    domainSeparator({ name: "CommunityPassport", version: "1", chainId, verifyingContract: t.app }),
    t.appSeparator,
  );
  assert.equal(typedDataHash(t.appSeparator, t.contentsHash), t.hash);
  assert.equal(typedDataSignDigest(account, t.appSeparator, t.contentsHash, t.contentsType, "Grant"), t.digest);
  const inner: Hex = t.signature.slice(0, 2 + 2 * ACCOUNT_SIGNATURE_BYTES);
  assert.equal(
    encodeTypedDataSignature(inner, t.appSeparator, t.contentsHash, t.contentsType, "Grant"),
    t.signature,
  );
  // A struct with a nested struct that sorts first: explicit-mode descriptor.
  const n = fixture.nestedTypedData;
  assert.equal(contentsDescriptor(n.contentsType, n.contentsName), n.descriptor);
  assert.equal(n.descriptor, `${n.contentsType}${n.contentsName}`);
  assert.equal(typedDataSignDigest(account, t.appSeparator, n.contentsHash, n.contentsType, n.contentsName), n.digest);
  const nestedInner: Hex = n.signature.slice(0, 2 + 2 * ACCOUNT_SIGNATURE_BYTES);
  assert.equal(
    encodeTypedDataSignature(nestedInner, t.appSeparator, n.contentsHash, n.contentsType, n.contentsName),
    n.signature,
  );
  // Malformed types and names are refused.
  for (const [type, name] of [
    ["Grant)", "Grant"],
    [t.contentsType, ""],
    [t.contentsType, "Gr ant"],
    [t.contentsType, "Grant)"],
    ["Grant(uint64 expiry", "Grant"],
    [t.contentsType, "Action"],
    [`X${t.contentsType}`, "Grant"],
  ] as const) {
    assert.throws(() => contentsDescriptor(type, name), `${type} / ${name}`);
    assert.throws(() => typedDataSignDigest(account, t.appSeparator, t.contentsHash, type, name));
  }

  const p = fixture.personalSign;
  assert.equal(personalSignDigest(account, p.hash), p.digest);
  assert.notEqual(personalSignDigest(accountDomain(chainId, fixture.recipient), p.hash), p.digest);
  assert.equal(p.signature.length, 2 + 2 * ACCOUNT_SIGNATURE_BYTES);
});

test("ERC-7821 callData, and eject by setSigner", () => {
  const transfer: Call = { target: fixture.recipient, value: 1n, data: "0x" };
  const rotate = setSignerCall(fixture.account, fixture.key1.signerKey);
  assert.equal(encodeExecute([transfer, rotate]), fixture.ops[0].callData);
  assert.equal(encodeExecute([transfer]), fixture.ops[1].callData);
  assert.throws(() => setSignerCall(fixture.account, `0x${"00".repeat(32)}`));
  assert.throws(() => encodeExecute([{ ...transfer, data: "0xabc" }]));
  // Calldata of 0, 31, 32 and 33 bytes pads to whole words.
  for (const n of [0, 31, 32, 33]) {
    const enc = encodeCalls([{ target: fixture.recipient, value: 0n, data: hex(new Uint8Array(n).fill(1)) }]);
    assert.equal(enc.length, 32 * (2 + 1 + 4 + Math.ceil(n / 32)));
  }
});

test("moving the account to an ERC-7913 verifier", () => {
  const k = fixture.key2;
  assert.equal(externalSignerKey(k.verifier, k.publicKey), k.signerKey);
  assert.notEqual(externalSignerKey(k.verifier, k.publicKey), signerKey(k.publicKey));
  assert.equal(encodeExecute([setSignerCall(fixture.account, k.signerKey)]), fixture.ops[3].callData);
  const op = fixture.ops[4];
  assert.equal(op.signature.slice(0, 2 + 44 + 72), `${k.verifier}0024${k.publicKey.slice(2)}`);
  assert.throws(() => externalSignerKey(`0x${"00".repeat(20)}`, k.publicKey));
  assert.throws(() => externalSignerKey(k.verifier, "0x"));
});

/** A passkey whose PRF output is the fixture's for our salt, and unrelated for any other. */
function fakePasskey(): WebAuthnClient & { salts: Uint8Array[] } {
  const salts: Uint8Array[] = [];
  const prf = async (salt: Uint8Array) => {
    salts.push(salt);
    return hex(salt) === fixture.prfSalt ? bytes(fixture.prfOutput) : new Uint8Array(32).fill(9);
  };
  const credentialId = Uint8Array.of(1, 2, 3, 4);
  return {
    salts,
    createCredential: async (r) => ({ credentialId, prfEnabled: true, prfOutput: await prf(r.prfSalt) }),
    getCredential: async (r) => ({ credentialId, prfOutput: await prf(r.prfSalt) }),
  };
}

test("Mera passkeys give the fixture's keys", async () => {
  const client = fakePasskey();
  const created = await createPasskeyKeySeed({
    rp: { id: "passport.example", name: "Passport" },
    user: { name: "member", displayName: "Member" },
    webAuthnClient: client,
  });
  assert.equal(hex(created.seed), fixture.key0.seed);
  assert.equal(created.credential.credentialId, "AQIDBA");

  const got = await getPasskeyKeySeed({ rpId: "passport.example", index: 1, webAuthnClient: client });
  assert.equal(hex(got.seed), fixture.key1.seed);
  assert.ok(client.salts.length >= 2 && client.salts.every((s) => hex(s) === fixture.prfSalt));
});

test("export gives the secret every key's seed comes from", async () => {
  const client = fakePasskey();
  const { secret } = await exportPasskeySecret({ rpId: "passport.example", webAuthnClient: client });
  assert.equal(secret, fixture.prfOutput);
  assert.equal(hex(await seedFromPrf(bytes(secret), 1)), fixture.key1.seed);
});
