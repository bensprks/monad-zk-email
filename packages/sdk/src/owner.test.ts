// The owner paths (ERC-1271, relayed calls) and passkey-derived keys, against the fixture the
// Solidity tests verify with real signatures (`crates/mze-sign/tests/owner.rs`).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import type { WebAuthnClient } from "@category-labs/mera";

import {
  type Call,
  createPasskeyKeySeed,
  encodeCalls,
  executeMessage,
  getPasskeyKeySeed,
  type Hex,
  keccak256,
  message,
  prfSalt,
  seedFromPrf,
  signedHashMessage,
  signerKey,
  Tag,
} from "./index.ts";

type Batch = {
  calls: { target: Hex; value: Hex; data: Hex }[];
  callsHash: Hex;
  nonce: number;
  deadline: number;
  m0: Hex;
};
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

test("ERC-1271 message", () => {
  const { hash, m0 } = fixture.signedHash;
  assert.equal(signedHashMessage(chainId, fixture.account, hash), m0);
  assert.notEqual(signedHashMessage(chainId + 1n, fixture.account, hash), m0);
  assert.equal(hex(message(m0, Tag.SignedHash)), `${m0}00000001`);
});

test("relayed batch messages and call encoding", () => {
  for (const b of fixture.batches as Batch[]) {
    const calls: Call[] = b.calls.map((c) => ({ target: c.target, value: BigInt(c.value), data: c.data }));
    assert.equal(hex(keccak256(encodeCalls(calls))), b.callsHash);
    assert.equal(executeMessage(chainId, fixture.account, calls, BigInt(b.nonce), BigInt(b.deadline)), b.m0);
  }
  // Calldata of 0, 31, 32 and 33 bytes pads to whole words.
  for (const n of [0, 31, 32, 33]) {
    const enc = encodeCalls([{ target: fixture.recipient, value: 0n, data: hex(new Uint8Array(n).fill(1)) }]);
    assert.equal(enc.length, 32 * (2 + 1 + 4 + Math.ceil(n / 32)));
  }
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
