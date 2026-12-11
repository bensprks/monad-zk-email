// The account's leanSPHINCS framing, against the reference vectors the Solidity tests verify.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  ACCOUNT_SIGNATURE_BYTES,
  encodeAccountSignature,
  type Hex,
  keccak256,
  message,
  signerKey,
} from "./index.ts";

type Vector = { P: Hex; root: Hex; m0: Hex; m1: Hex; sig: Hex };
const vectors: Vector[] = JSON.parse(
  readFileSync(new URL("../../../contracts/test/fixtures/lean-sphincs-vectors.json", import.meta.url), "utf8"),
).vectors;

const hex = (b: Uint8Array) => `0x${Buffer.from(b).toString("hex")}`;
const publicKey = (v: Vector): Hex => `0x${v.P.slice(2, 38)}${v.root.slice(2, 38)}`;

test("keccak256 matches the EVM", () => {
  const enc = new TextEncoder();
  assert.equal(hex(keccak256(new Uint8Array())), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(hex(keccak256(enc.encode("abc"))), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(
    hex(keccak256(enc.encode("a".repeat(200)))),
    "0x96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d",
  );
});

test("signerKey commits to the 36-byte public key", () => {
  const v = vectors[0]!;
  // `cast keccak` of P[18] || root[18].
  assert.equal(signerKey(publicKey(v)), "0x46a27a89d3156055cb22c7b14daadf7bf8a9e723685da9d946d5037abe6b762c");
  assert.throws(() => signerKey("0x1234"));
});

test("message and account signature framing", () => {
  const h: Hex = `0x${"ab".repeat(32)}`;
  assert.equal(hex(message(h)), `${h}00000000`);
  const v = vectors[0]!;
  const sig = encodeAccountSignature(publicKey(v), v.sig);
  assert.equal((sig.length - 2) / 2, ACCOUNT_SIGNATURE_BYTES);
  assert.equal(sig, `0x${"00".repeat(20)}0024${publicKey(v).slice(2)}${v.sig.slice(2)}`);
  assert.throws(() => encodeAccountSignature(publicKey(v), "0x00"));
  // Odd-length hex is refused, not truncated.
  assert.throws(() => encodeAccountSignature(`${publicKey(v)}0`, v.sig));
  assert.throws(() => signerKey("0xabc"));
});
