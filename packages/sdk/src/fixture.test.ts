// Checks the SDK against the fixture the Rust witness generator writes and the Solidity tests read.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  commandHash,
  commandText,
  emailCommitment,
  emailNullifier,
  encodePublicInputs,
  parseCommand,
  type Command,
  type Hex,
} from "./index.ts";

const f = JSON.parse(
  readFileSync(new URL("../../../contracts/test/fixtures/dkim-statement.json", import.meta.url), "utf8"),
);

const cmd: Command = {
  newKey: f.newKey,
  account: f.account,
  chainId: BigInt(f.chainId),
  nonce: BigInt(f.nonce),
  expiry: BigInt(f.expiry),
  module: f.module,
};

const hex = (b: Uint8Array): Hex => `0x${Buffer.from(b).toString("hex")}`;

test("command text and hash match the fixture", async () => {
  assert.equal(commandText(cmd), f.command);
  assert.equal(hex(await commandHash(cmd)), f.commandHash);
  assert.deepEqual(parseCommand(f.command), cmd);
  assert.equal(parseCommand(`Re: ${f.command}`), null);
});

test("public inputs match the fixture", async () => {
  const inputs = encodePublicInputs({
    modulus: Buffer.from(f.modulus.slice(2), "hex"),
    domain: f.domain,
    selector: f.selector,
    commitment: f.commitment,
    commandHash: await commandHash(cmd),
    nullifier: f.nullifier,
  });
  assert.deepEqual(inputs, f.publicInputs);
});

test("commitment and nullifier match the fixture", async () => {
  assert.equal(await emailCommitment(f.salt, f.fromAddress), f.commitment);
  assert.equal(await emailCommitment(f.salt, f.fromAddress.toUpperCase()), f.commitment);
  assert.equal(await emailNullifier(f.salt, f.headerDigest), f.nullifier);
  await assert.rejects(emailCommitment(f.salt, "a".repeat(121)));
});
